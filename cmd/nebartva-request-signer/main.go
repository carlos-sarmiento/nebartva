package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/carlos-sarmiento/nebartva/internal/signerservice"
)

const configPath = "/run/nebartva-request-signer/config.yaml"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(); err != nil {
		logger.Error("nebartva request signer stopped", "error", "service_unavailable")
		os.Exit(1)
	}
}

func run() error {
	cfg, err := signerservice.Load(configPath)
	if err != nil {
		return errors.New("configuration rejected")
	}
	key, keyID, err := signerservice.LoadConfiguredPrivateKey(cfg)
	if err != nil {
		return errors.New("key rejected")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return signerservice.New(cfg, key, keyID).Serve(ctx)
}
