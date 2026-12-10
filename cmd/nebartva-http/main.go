// nebartva-http sends a file with a request attestation, without buffering it.
package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/client"
)

//go:embed VERSION
var releaseVersion string

func printVersion(args []string, output io.Writer) bool {
	if len(args) == 1 && (args[0] == "--version" || args[0] == "version") {
		fmt.Fprintf(output, "nebartva-http v%s\n", strings.TrimSpace(releaseVersion))
		return true
	}
	return false
}

func run() error {
	if printVersion(os.Args[1:], os.Stdout) {
		return nil
	}
	if len(os.Args) > 1 && (os.Args[1] == "upload" || os.Args[1] == "download") {
		return runTransfer(os.Args[1], os.Args[2:], os.Stdout)
	}

	service := flag.String("service", "", "registered service alias")
	target := flag.String("url", "", "HTTPS resource URL")
	method := flag.String("method", "POST", "HTTP method")
	file := flag.String("body-file", "", "file to stream")
	contentType := flag.String("content-type", "application/octet-stream", "request content type")
	flag.Parse()
	u, err := url.Parse(*target)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || *service == "" || *file == "" {
		return errors.New("service, HTTPS URL, and body-file are required")
	}
	body, err := os.Open(*file)
	if err != nil {
		return errors.New("cannot open body file")
	}
	defer body.Close()
	info, err := body.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("body must be a regular file")
	}
	hash := sha256.New()
	size, err := io.Copy(hash, body)
	if err != nil {
		return errors.New("cannot hash body")
	}
	if _, err = body.Seek(0, io.SeekStart); err != nil {
		return errors.New("cannot rewind body")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, *method, u.String(), body)
	if err != nil {
		return errors.New("invalid request")
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", *contentType)
	signed, err := client.FromEnvironment().AttestDigest(ctx, *service, *method, u.RequestURI(), req.Header, base64.RawURLEncoding.EncodeToString(hash.Sum(nil)), "")
	if err != nil {
		return err
	}
	req.Header.Set(client.HeaderName, signed.Attestation)
	response, err := client.NewHTTPClient(30 * time.Minute).Do(req)
	if err != nil {
		return errors.New("resource request failed")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("resource returned HTTP %d", response.StatusCode)
	}
	_, err = io.Copy(os.Stdout, response.Body)
	return err
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
