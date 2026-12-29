package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/anatolyduzenko/AegisVlt/internal/api"
	"github.com/anatolyduzenko/AegisVlt/internal/db"
	"github.com/anatolyduzenko/AegisVlt/internal/envelope"
	"github.com/anatolyduzenko/AegisVlt/internal/oidc"
	"github.com/anatolyduzenko/AegisVlt/internal/vault"
)

// drainTimeout is how long running requests may take after a stop signal.
const drainTimeout = 20 * time.Second

// serve runs the API until ctx ends. It checks the master keys and the
// schema first, so that a wrong setup fails at start and not on a request.
func serve(ctx context.Context, cfg config, log *slog.Logger) error {
	keys, err := envelope.LoadKeyFile(cfg.keyFile)
	if err != nil {
		return err
	}
	pool, err := db.Open(ctx, cfg.databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.CheckSchema(ctx, pool); err != nil {
		return err
	}
	v := vault.New(pool, keys)
	if err := v.CheckKeys(ctx); err != nil {
		return err
	}
	verifier, err := oidc.NewVerifier(ctx, cfg.issuer, cfg.audience)
	if err != nil {
		return err
	}
	listener, err := net.Listen("tcp", cfg.listen)
	if err != nil {
		return err
	}

	log.Warn("no policies yet: any token from the issuer can read every secret", "issuer", cfg.issuer)
	if cfg.tlsCert == "" {
		log.Warn("serving without TLS: secrets and tokens are sent unencrypted")
	}
	log.Info("listening", "address", listener.Addr().String())
	handler := api.New(api.Config{Vault: v, Fetcher: v, Pool: pool, Verifier: verifier, Log: log})
	if err := serveHTTP(ctx, listener, handler, cfg.tlsCert, cfg.tlsKey, log); err != nil {
		return err
	}
	log.Info("stopped")
	return nil
}

// serveHTTP serves until ctx ends, then stops accepting connections and
// waits for running requests. It uses plain HTTP if certFile is empty.
func serveHTTP(ctx context.Context, listener net.Listener, handler http.Handler, certFile, keyFile string, log *slog.Logger) error {
	server := &http.Server{
		Handler:           handler,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		// Requests do not inherit ctx, so a stop signal does not cancel them.
	}
	failed := make(chan error, 1)
	go func() {
		if certFile == "" {
			failed <- server.Serve(listener)
		} else {
			failed <- server.ServeTLS(listener, certFile, keyFile)
		}
	}()

	select {
	case err := <-failed:
		listener.Close() // ServeTLS leaves it open if the certificate is bad
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
	}
	drain, cancel := context.WithTimeout(context.WithoutCancel(ctx), drainTimeout)
	defer cancel()
	if err := server.Shutdown(drain); err != nil {
		return errors.Join(fmt.Errorf("stop: requests did not finish in %v: %w", drainTimeout, err), server.Close())
	}
	return nil
}
