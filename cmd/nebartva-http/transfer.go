package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/client"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
)

func runTransfer(action string, args []string, output io.Writer) error {
	return runTransferWith(action, args, output, os.Stderr)
}

func runTransferWith(action string, args []string, output, diagnostics io.Writer) error {
	flags := flag.NewFlagSet("nebartva-http "+action, flag.ContinueOnError)
	metadata := flags.String("metadata", "", "transfer descriptor JSON file")
	file := flags.String("file", "", "local source or destination file")
	auth := flags.String("auth", "local", "local or ilekun")
	service := flags.String("service", "", "Nebartva destination service ID")
	origin := flags.String("origin", "", "trusted HTTPS resource origin for local mode")
	ilekunURL := flags.String("ilekun-url", "", "configured HTTPS Ilekun MCP endpoint")
	tokenFile := flags.String("ilekun-token-file", "", "private mode-0600 Ilekun token file")
	server := flags.String("server", "", "assigned Ilekun server alias")
	protocol := flags.String("mcp-version", "2026-07-28", "MCP protocol version (Ilekun, or the resource in local mode)")
	mcpPath := flags.String("mcp-path", "/mcp", "the resource's MCP endpoint path on its trusted origin (local mode)")
	keep := flags.Bool("keep", false, "do not release the transfer after a successful download")
	resume := flags.String("resume-from", "", "regular partial download file")
	overwrite := flags.Bool("overwrite", false, "replace destination after full verification")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *metadata == "" || *file == "" || (action != "upload" && action != "download") {
		return fmt.Errorf("metadata and file are required")
	}
	if action == "upload" && (*resume != "" || *overwrite || *keep) {
		return fmt.Errorf("resume-from, overwrite and keep apply only to downloads")
	}
	if !strings.HasPrefix(*mcpPath, "/") || strings.ContainsAny(*mcpPath, "?#%\\ ") {
		return fmt.Errorf("mcp-path must be an absolute path")
	}
	f, err := os.Open(*metadata)
	if err != nil {
		return fmt.Errorf("cannot open transfer metadata")
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		return fmt.Errorf("metadata must be a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, 1024*1024+1))
	f.Close()
	if err != nil || len(data) > 1024*1024 {
		return fmt.Errorf("cannot read transfer metadata")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	transport := &filetransfers.Transport{}
	var assignedServiceID string
	var maxFileBytes int64
	switch *auth {
	case "local":
		if *service == "" || filetransfers.ValidateOrigin(*origin) != nil || *ilekunURL != "" || *tokenFile != "" || *server != "" {
			return fmt.Errorf("local mode requires service and trusted origin; Ilekun flags are not accepted")
		}
		local := client.FromEnvironment()
		transport.Origin = *origin
		transport.Server = *service
		releaser := &filetransfers.ResourceReleaser{Endpoint: *origin + *mcpPath, Protocol: *protocol, HTTP: client.NewHTTPClient(30 * time.Second),
			Attest: func(ctx context.Context, pathQuery, bodySHA256 string) (string, error) {
				signed, err := local.AttestDigest(ctx, *service, "POST", pathQuery, http.Header{"Content-Type": []string{"application/json"}}, bodySHA256, "")
				if err != nil {
					return "", err
				}
				return signed.Attestation, nil
			}}
		transport.Release = releaser.Release
		transport.Sign = func(ctx context.Context, r filetransfers.SignRequest) (filetransfers.SignResponse, error) {
			headers := http.Header{"Content-Type": []string{r.ContentType}}
			if r.IdempotencyKey != "" {
				headers.Set("Idempotency-Key", r.IdempotencyKey)
			}
			signed, err := local.AttestDigest(ctx, *service, r.Method, r.PathQuery, headers, r.BodySHA256, r.IdempotencyKey)
			if err != nil {
				return filetransfers.SignResponse{}, err
			}
			return filetransfers.SignResponse{URL: *origin + r.PathQuery, HeaderName: client.HeaderName, Attestation: signed.Attestation, ExpiresAt: signed.ExpiresAt.Unix()}, nil
		}
	case "ilekun":
		if *ilekunURL == "" || *tokenFile == "" || *server == "" || *origin != "" || *service != "" {
			return fmt.Errorf("Ilekun mode requires ilekun-url, ilekun-token-file and server; local flags are not accepted")
		}
		signer := &filetransfers.IlekunSigner{Endpoint: *ilekunURL, TokenFile: *tokenFile, Protocol: *protocol, HTTP: client.NewHTTPClient(30 * time.Second)}
		services, err := signer.Services(ctx)
		if err != nil {
			return err
		}
		found := false
		for _, s := range services.Services {
			if s.Server == *server {
				if action == "upload" && (s.Access != "read_write" || !s.Capabilities.Upload) {
					return fmt.Errorf("assigned service does not allow uploads")
				}
				if action == "download" && !s.Capabilities.Download {
					return fmt.Errorf("assigned service does not allow downloads")
				}
				assignedServiceID = s.ServiceID
				maxFileBytes = s.Capabilities.MaxFileBytes
				releaseTool := s.Capabilities.Tools.Release
				transport.Release = func(ctx context.Context, transferID string) error {
					return signer.Release(ctx, releaseTool, transferID)
				}
				transport.Origin = s.Origin
				transport.Server = s.Server
				found = true
			}
		}
		if !found {
			return fmt.Errorf("assigned file service unavailable or not enabled")
		}
		transport.Sign = signer.Sign
	default:
		return fmt.Errorf("auth must be local or ilekun")
	}
	descriptor, err := filetransfers.ParseDescriptor(data, transport.Origin)
	if err != nil {
		return fmt.Errorf("invalid transfer descriptor or untrusted origin")
	}
	if assignedServiceID != "" && (descriptor.ServiceID != assignedServiceID || (descriptor.SizeBytes != nil && *descriptor.SizeBytes > maxFileBytes)) {
		return fmt.Errorf("descriptor does not match assigned service limits")
	}
	if action == "upload" {
		result, err := transport.Upload(ctx, descriptor, *file)
		if err != nil {
			return err
		}
		return json.NewEncoder(output).Encode(result)
	}
	if *keep {
		transport.Release = nil
	}
	result, err := transport.DownloadFile(ctx, descriptor, *file, filetransfers.DownloadOptions{ResumeFrom: *resume, Overwrite: *overwrite})
	if err != nil {
		return err
	}
	if result.ReleaseError != nil {
		// The file is complete and verified; the transfer's TTL still cleans up.
		fmt.Fprintf(diagnostics, "nebartva-http: downloaded, but the transfer was not released (%v); it expires on its own\n", result.ReleaseError)
	}
	return json.NewEncoder(output).Encode(map[string]any{"downloaded": true, "released": result.Released, "size_bytes": descriptor.SizeBytes, "sha256": descriptor.SHA256})
}
