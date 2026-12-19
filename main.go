// Command tinfoil-egress-sidecar is a proxy for the containers that share an
// enclave with it. It sends their outbound connections through a WireGuard
// relay run by another party, so the machine that hosts the enclave sees
// the relay and not where the connections go.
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

	"github.com/tinfoilsh/tinfoil-egress-sidecar/internal/config"
	"github.com/tinfoilsh/tinfoil-egress-sidecar/internal/proxy"
	"github.com/tinfoilsh/tinfoil-egress-sidecar/internal/tunnel"
)

const (
	// headerTimeout and maxHeaderBytes bound a request's head; a CONNECT
	// request has no more than a line and a few headers.
	headerTimeout  = 10 * time.Second
	maxHeaderBytes = 8 << 10
	// idleTimeout closes a connection kept open between requests. It does
	// not bound a tunnel, which the proxy times on its own.
	idleTimeout = time.Minute
	// shutdownTimeout bounds how long requests still connecting hold up a
	// stop.
	shutdownTimeout = 5 * time.Second
)

func main() {
	if err := run(); err != nil {
		slog.Error("stopping", "error", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.FromEnv(os.Getenv)
	if err != nil {
		return err
	}
	relay, err := tunnel.Open(cfg.Tunnel, slog.Default())
	if err != nil {
		return err
	}
	handler := proxy.New(relay, cfg.Ports, slog.Default())
	server := &http.Server{
		Addr:              cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: headerTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
		IdleTimeout:       idleTimeout,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		ending, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		server.Shutdown(ending)
	}()

	slog.Info("listening", "address", cfg.Listen, "ports", cfg.Ports, "relays", len(cfg.Tunnel.Relays))
	if err := server.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped
	// The tunnel closes only after the proxy's connections have ended, since
	// it is torn down without waiting for anything still sending through it.
	handler.Close()
	relay.Close()
	return nil
}
