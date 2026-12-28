package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/veklom/triadd/internal/auth"
	"github.com/veklom/triadd/internal/core"
	"github.com/veklom/triadd/internal/db"
	"github.com/veklom/triadd/internal/mcp"
	triadredis "github.com/veklom/triadd/internal/redis"
)

func main() {
	var (
		listenAddr     = flag.String("listen", envOrDefault("TRIAD_DAEMON_LISTEN", "127.0.0.1:7000"), "HTTP listen address")
		redisURL       = flag.String("redis-url", os.Getenv("REDIS_URL"), "Redis connection URL (fail-closed)")
		coreBin        = flag.String("core-bin", os.Getenv("TRIAD_CORE_BIN"), "Path to compiled triad-core-mcp binary")
		kmsMode        = flag.String("kms-mode", envOrDefault("TRIAD_KMS_PROVIDER", "env-kms"), "KMS provider mode (env-kms, http-kms, pkcs11-hsm)")
		trustedProxies = flag.String("trusted-proxies", os.Getenv("TRIAD_TRUSTED_PROXIES"), "Comma-separated trusted proxy IPs/CIDRs")
		dbPath         = flag.String("db-path", "", "Optional SQLite WAL database path (default data/triad_engine.db)")
		dbURL          = flag.String("db-url", os.Getenv("TRIAD_DB_URL"), "Optional PostgreSQL HA connection URL (postgres://...); defaults to local SQLite WAL if unset")
		webDir         = flag.String("web-dir", defaultWebDir(), "Optional built Web Console dist directory to serve")
	)
	flag.Parse()

	verifier, err := auth.NewVerifierWithMode(*kmsMode, *trustedProxies)
	if err != nil {
		log.Fatalf("fail-closed startup: KMS session verifier init failed: %v", err)
	}

	var store db.Backend
	if strings.TrimSpace(*dbURL) != "" {
		pgCtx, pgCancel := context.WithTimeout(context.Background(), 6*time.Second)
		store, err = db.OpenPostgres(pgCtx, *dbURL)
		pgCancel()
		if err != nil {
			log.Fatalf("fail-closed startup: PostgreSQL HA store init failed: %v", err)
		}
	} else {
		store, err = db.Open(*dbPath)
		if err != nil {
			log.Fatalf("fail-closed startup: SQLite WAL store init failed: %v", err)
		}
	}
	defer store.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	dbHealth, err := store.VerifyHealth(ctx)
	cancel()
	if err != nil || dbHealth.Status != "ok" {
		log.Fatalf("fail-closed startup: database health check failed: err=%v health=%+v", err, dbHealth)
	}

	lockMgr, err := triadredis.NewShardedLockManager(*redisURL)
	if err != nil {
		log.Fatalf("fail-closed startup: Redis lock manager init failed: %v", err)
	}
	defer lockMgr.Close()

	pingCtx, pingCancel := context.WithTimeout(context.Background(), 3*time.Second)
	if err := lockMgr.Ping(pingCtx); err != nil {
		pingCancel()
		log.Fatalf("fail-closed startup: Redis PING failed: %v", err)
	}
	pingCancel()

	coreBridge, err := core.NewBridge(*coreBin)
	if err != nil {
		log.Fatalf("fail-closed startup: triad-core-mcp bridge init failed: %v", err)
	}
	defer coreBridge.Close()

	coreCtx, coreCancel := context.WithTimeout(context.Background(), 3*time.Second)
	if _, err := coreBridge.Health(coreCtx); err != nil {
		coreCancel()
		log.Fatalf("fail-closed startup: triad-core-mcp health check failed: %v", err)
	}
	coreCancel()

	srv := mcp.NewServer(verifier, lockMgr, coreBridge, store)
	if strings.TrimSpace(*webDir) != "" {
		srv.SetWebDir(*webDir)
	}
	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(os.Stderr, "triadd listening on %s (kms=%s, db=%s/%s, redis=ok, triad-core=ok, web=%q)\n", *listenAddr, verifier.ProviderName(), dbHealth.Engine, dbHealth.JournalMode, *webDir)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		log.Fatalf("triadd HTTP server error: %v", err)
	case sig := <-sigCh:
		fmt.Fprintf(os.Stderr, "triadd shutting down on signal %s...\n", sig)
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = httpSrv.Shutdown(shutCtx)
	}
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func defaultWebDir() string {
	if env := strings.TrimSpace(os.Getenv("TRIAD_WEB_DIR")); env != "" {
		return env
	}
	for _, candidate := range []string{"dist", filepath.Join("..", "dist")} {
		if info, err := os.Stat(filepath.Join(candidate, "index.html")); err == nil && !info.IsDir() {
			return candidate
		}
	}
	return ""
}
