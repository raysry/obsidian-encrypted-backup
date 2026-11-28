package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

func main() {
	cfg, err := LoadConfig(os.Args[1:])
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	absBackupDir, err := filepath.Abs(cfg.BackupDir)
	if err != nil {
		log.Fatalf("resolve backup-dir %q: %v", cfg.BackupDir, err)
	}
	cfg.BackupDir = absBackupDir

	log.Printf("deriving encryption keys...")
	srv, err := NewServer(cfg)
	if err != nil {
		log.Fatalf("init server error: %v", err)
	}

	baseCtx, cancelBaseCtx := context.WithCancel(context.Background())
	defer cancelBaseCtx()

	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		// ReadTimeout & WriteTimeout are managed per-request via http.NewResponseController
		// so slow rate-limited chunk uploads and large archive extractions never hit static cutoffs.
		IdleTimeout: 2 * time.Minute,
		BaseContext: func(_ net.Listener) context.Context {
			return baseCtx
		},
	}

	// Background cleanup for expired upload sessions and nonce replay cache
	cleanupInterval := 10 * time.Minute
	if cfg.SessionTTL < cleanupInterval {
		cleanupInterval = cfg.SessionTTL
	}
	if cleanupInterval < 10*time.Second {
		cleanupInterval = 10 * time.Second
	}

	stopCleanup := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(cleanupInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				srv.sessions.CleanupExpired()
				srv.nonces.Cleanup(time.Now())
			case <-stopCleanup:
				return
			}
		}
	}()

	errCh := make(chan error, 1)
	go func() {
		if cfg.TLSCert != "" {
			log.Printf("encrypted-backup server v%s listening on https://%s (backup-dir=%s, max-snapshots=%d)",
				ServerVersion, cfg.Addr, cfg.BackupDir, cfg.MaxSnapshots)
			errCh <- httpServer.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			log.Printf("encrypted-backup server v%s listening on http://%s (backup-dir=%s, max-snapshots=%d)",
				ServerVersion, cfg.Addr, cfg.BackupDir, cfg.MaxSnapshots)
			errCh <- httpServer.ListenAndServe()
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("received signal %s, shutting down gracefully...", sig)
		close(stopCleanup)
		// Allow in-flight extractions/uploads up to 60s to complete gracefully before cancelling BaseContext.
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(ctx); err != nil {
			log.Printf("graceful shutdown timed out (%v), cancelling active contexts", err)
			cancelBaseCtx()
		}
		wg.Wait()
	case err := <-errCh:
		close(stopCleanup)
		cancelBaseCtx()
		wg.Wait()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}
}
