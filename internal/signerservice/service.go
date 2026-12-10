package signerservice

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"golang.org/x/sys/unix"
)

type Service struct {
	config     *Config
	privateKey ed25519.PrivateKey
	keyID      string
	runtimes   map[string]runtimeRegistration
	http       *http.Client
	now        func() time.Time
	wait       sync.WaitGroup
}

type runtimeRegistration struct {
	uids map[uint32]bool
}

func New(cfg *Config, privateKey ed25519.PrivateKey, keyID string) *Service {
	service := &Service{
		config: cfg, privateKey: privateKey, keyID: keyID,
		runtimes: map[string]runtimeRegistration{},
		http: &http.Client{
			Timeout:       2 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now: func() time.Time { return time.Now().UTC() },
	}
	for _, item := range cfg.Runtimes {
		registration := runtimeRegistration{uids: map[uint32]bool{}}
		for _, uid := range item.AllowedUIDs {
			registration.uids[uid] = true
		}
		service.runtimes[item.ID] = registration
	}
	return service
}

func (s *Service) Serve(ctx context.Context) error {
	if err := os.MkdirAll(filepath.Dir(s.config.SocketPath), 0o750); err != nil {
		return errors.New("socket directory unavailable")
	}
	if info, err := os.Lstat(s.config.SocketPath); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("socket path occupied")
		}
		if err := os.Remove(s.config.SocketPath); err != nil {
			return errors.New("stale socket unavailable")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("socket path unavailable")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: s.config.SocketPath, Net: "unix"})
	if err != nil {
		return errors.New("socket listen failed")
	}
	defer listener.Close()
	defer os.Remove(s.config.SocketPath)
	if err := os.Chmod(s.config.SocketPath, 0o660); err != nil {
		return errors.New("socket protection failed")
	}
	go func() { <-ctx.Done(); _ = listener.Close() }()
	for {
		connection, err := listener.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				s.wait.Wait()
				return nil
			}
			return errors.New("socket accept failed")
		}
		s.wait.Add(1)
		go func() { defer s.wait.Done(); s.handle(connection) }()
	}
}

func (s *Service) handle(connection *net.UnixConn) {
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	uid, err := peerUID(connection)
	if err != nil {
		s.writeError(connection, "peer_rejected")
		return
	}
	reader := bufio.NewReaderSize(io.LimitReader(connection, int64(s.config.MaximumRequestBytes)+1), 64*1024)
	data, err := reader.ReadBytes('\n')
	if err != nil || len(data) > s.config.MaximumRequestBytes || len(data) < 2 || len(data) != reader.Buffered()+len(data) {
		s.writeError(connection, "request_rejected")
		return
	}
	data = data[:len(data)-1]
	var request requestattestation.SignerRequest
	if requestattestation.DecodeStrict(data, s.config.MaximumRequestBytes, &request) != nil {
		s.writeError(connection, "request_rejected")
		return
	}
	response, err := s.sign(uid, request)
	if err != nil {
		s.writeError(connection, "request_rejected")
		return
	}
	_ = json.NewEncoder(connection).Encode(response)
}

func (s *Service) sign(uid uint32, request requestattestation.SignerRequest) (requestattestation.SignerResponse, error) {
	peerAllowed := false
	for _, runtime := range s.runtimes {
		peerAllowed = peerAllowed || runtime.uids[uid]
	}
	if !peerAllowed {
		return requestattestation.SignerResponse{}, requestattestation.ErrInvalid
	}
	digest, err := request.Digest(s.config.MaximumBodyBytes)
	if err != nil {
		return requestattestation.SignerResponse{}, err
	}
	now := s.now().UTC()
	if now.IsZero() || now.Year() < 2024 {
		return requestattestation.SignerResponse{}, errors.New("clock rejected")
	}
	principal, _, err := s.verifyAssertion(request.Assertion, now)
	if err != nil {
		return requestattestation.SignerResponse{}, err
	}
	runtime, ok := s.runtimes[principal.RuntimeID]
	if !ok || !runtime.uids[uid] {
		return requestattestation.SignerResponse{}, requestattestation.ErrInvalid
	}
	headers := make(map[string]string, len(request.Headers))
	for name, value := range request.Headers {
		headers[strings.ToLower(name)] = value
	}
	binding := requestattestation.RequestBinding{Method: request.Method, PathQuery: request.PathQuery, Headers: headers, BodySHA256: digest, IdempotencyKey: request.IdempotencyKey}
	if headers["idempotency-key"] != request.IdempotencyKey {
		return requestattestation.SignerResponse{}, requestattestation.ErrInvalid
	}
	jtiBytes := make([]byte, 24)
	if _, err := rand.Read(jtiBytes); err != nil {
		return requestattestation.SignerResponse{}, errors.New("random unavailable")
	}
	jti := base64.RawURLEncoding.EncodeToString(jtiBytes)
	expires := now.Add(s.config.AttestationLifetime.Std()).Unix()
	claims := requestattestation.AttestationClaims{Version: requestattestation.AttestationVersion, SignerID: s.config.SignerID, Assertion: request.Assertion, ServiceID: request.DestinationServiceID(), Request: binding, JTI: jti, IssuedAt: now.Unix(), ExpiresAt: expires}
	token, err := requestattestation.SignAttestation(s.privateKey, s.keyID, claims)
	if err != nil {
		return requestattestation.SignerResponse{}, err
	}
	return requestattestation.SignerResponse{Version: requestattestation.SignerProtocolVersion, Attestation: token, CorrelationID: jti, ExpiresAt: expires}, nil
}

func (s *Service) writeError(writer io.Writer, category string) {
	_ = json.NewEncoder(writer).Encode(requestattestation.ErrorResponse{Version: requestattestation.SignerProtocolVersion, Error: category})
}

func peerUID(connection *net.UnixConn) (uint32, error) {
	raw, err := connection.SyscallConn()
	if err != nil {
		return 0, err
	}
	var credential *unix.Ucred
	var controlErr error
	if err := raw.Control(func(fd uintptr) {
		credential, controlErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if controlErr != nil || credential == nil {
		return 0, errors.New("peer unavailable")
	}
	return credential.Uid, nil
}
