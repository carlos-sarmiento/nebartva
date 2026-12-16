package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/channel"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/httpapi"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

const configPath = "/run/nebartva/config.yaml"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(logger); err != nil {
		logger.Error("nebartva stopped", "error", safeError(err))
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return errors.New("configuration rejected")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	persistent, err := store.Open(ctx, cfg.Server.DataDir)
	if err != nil {
		return errors.New("control store unavailable")
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(ctx, cfg, time.Now().UTC()); err != nil {
		return errors.New("bootstrap state rejected")
	}
	if err := persistent.EnsureManagementService(ctx, cfg.Server.PublicOrigin, time.Now().UTC()); err != nil {
		return errors.New("management service unavailable")
	}
	// The operator UI is always available, so its channel needs no config.
	adapters := []channel.Adapter{channel.NewOperator()}
	if cfg.Channels.Ikat != nil {
		ikat, err := channel.NewIkat(*cfg.Channels.Ikat)
		if err != nil {
			return errors.New("Ikat adapter configuration rejected")
		}
		adapters = append(adapters, ikat)
	}
	if len(cfg.Channels.Webhooks) > 0 {
		webhook, err := channel.NewWebhook(cfg.Channels.Webhooks, cfg.Server.Origin())
		if err != nil {
			return errors.New("webhook adapter configuration rejected")
		}
		adapters = append(adapters, webhook)
	}
	grantAuthority := authority.New(cfg, persistent, adapters...)
	api, err := httpapi.New(cfg, grantAuthority)
	if err != nil {
		return errors.New("HTTP boundary configuration rejected")
	}
	// A grant request blocks on a service validation callback, so the write
	// deadline has to outlast that callback with room left to send the reply.
	// The operator can change the callback budget at runtime, so the deadline
	// covers the largest budget it accepts.
	writeTimeout := config.MaximumValidationTimeout + 30*time.Second
	// The public MCP endpoint takes a Nebartva-Request header, and a relayed
	// attestation may be 32 KiB.
	public := &http.Server{Addr: cfg.Server.PublicBind, Handler: api.PublicHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: writeTimeout, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 * 1024}
	service := &http.Server{Addr: cfg.Server.ServiceBind, Handler: api.ServiceHandler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: writeTimeout, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 * 1024}
	errorsChannel := make(chan error, 2+len(adapters))
	go serve(public, errorsChannel)
	go serve(service, errorsChannel)
	for _, adapter := range adapters {
		live, ok := adapter.(channel.LiveAdapter)
		if !ok {
			continue
		}
		go func() {
			err := live.Run(ctx, func(interactionContext context.Context, body []byte) error {
				return grantAuthority.HandleInteraction(interactionContext, live.Name(), body)
			})
			errorsChannel <- err
		}()
	}
	go maintenance(ctx, grantAuthority)
	logger.Info("nebartva ready", "public_bind", cfg.Server.PublicBind, "service_bind", cfg.Server.ServiceBind)
	select {
	case <-ctx.Done():
	case err := <-errorsChannel:
		stop()
		if err != nil {
			logger.Error("HTTP listener failed", "error", safeError(err))
		}
	}
	shutdownContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = public.Shutdown(shutdownContext)
	_ = service.Shutdown(shutdownContext)
	return nil
}

func serve(server *http.Server, result chan<- error) {
	err := server.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	result <- err
}

func maintenance(ctx context.Context, grantAuthority *authority.Authority) {
	grantAuthority.RunMaintenance(ctx)
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			grantAuthority.RunMaintenance(ctx)
		}
	}
}

func safeError(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
