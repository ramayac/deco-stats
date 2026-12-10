package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

type config struct {
	Host         string
	Password     string
	Port         string
	PollInterval time.Duration
	CacheTTL     time.Duration
}

// loadDotEnv reads KEY=VALUE pairs from path without overriding existing env vars.
func loadDotEnv(path string) error {
	f, err := os.Open(path) // #nosec G304 -- loads local .env config file
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
			v = v[1 : len(v)-1]
		}
		if k != "" && os.Getenv(k) == "" {
			_ = os.Setenv(k, v)
		}
	}
	return sc.Err()
}

func parsePositiveMinutes(name, raw string) (time.Duration, error) {
	mins, err := strconv.Atoi(raw)
	if err != nil || mins <= 0 {
		return 0, fmt.Errorf("invalid %s %q (must be a positive integer in minutes)", name, raw)
	}
	return time.Duration(mins) * time.Minute, nil
}

func loadConfig(getenv func(string) string) (config, error) {
	cfg := config{
		Host:         strings.TrimSpace(getenv("DECO_HOST")),
		Password:     getenv("DECO_PASSWORD"),
		Port:         strings.TrimSpace(getenv("PORT")),
		PollInterval: 5 * time.Minute,
		CacheTTL:     4 * time.Minute,
	}
	if cfg.Host == "" {
		return cfg, fmt.Errorf("DECO_HOST is required")
	}
	if cfg.Password == "" {
		return cfg, fmt.Errorf("DECO_PASSWORD is required")
	}
	if cfg.Port == "" {
		cfg.Port = "8080"
	}
	if rawPoll := strings.TrimSpace(getenv("POLL_INTERVAL_MINUTES")); rawPoll != "" {
		d, err := parsePositiveMinutes("POLL_INTERVAL_MINUTES", rawPoll)
		if err != nil {
			return cfg, err
		}
		cfg.PollInterval = d
	}
	if rawCache := strings.TrimSpace(getenv("CACHE_TTL_MINUTES")); rawCache != "" {
		d, err := parsePositiveMinutes("CACHE_TTL_MINUTES", rawCache)
		if err != nil {
			return cfg, err
		}
		cfg.CacheTTL = d
	}
	return cfg, nil
}

type statsFetcher interface {
	FetchStats(ctx context.Context) (Stats, error)
}

type statsCache struct {
	fetcher      statsFetcher
	ttl          time.Duration
	pollInterval time.Duration

	mu      sync.Mutex
	cached  Stats
	hasData bool
	fetched time.Time
}

func (c *statsCache) get(ctx context.Context) (Stats, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.hasData && time.Since(c.fetched) < c.ttl {
		return c.cached, nil
	}
	s, err := c.fetcher.FetchStats(ctx)
	if err != nil {
		return Stats{}, err
	}
	c.cached = s
	c.hasData = true
	c.fetched = time.Now()
	return s, nil
}

// startPolling refreshes stats immediately and then on every poll interval tick until ctx is canceled.
// It uses get so the router is never queried more often than ttl.
func (c *statsCache) startPolling(ctx context.Context) {
	interval := c.pollInterval
	if interval <= 0 {
		interval = c.ttl
	}

	pollOnce := func() {
		pollCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if _, err := c.get(pollCtx); err != nil {
			log.Printf("background poll error: %v", err)
		}
	}

	pollOnce()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pollOnce()
		}
	}
}

func newHandler(cache *statsCache) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"status":  "ok",
			"version": version,
		})
	})
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()

		stats, err := cache.get(ctx)
		if err != nil {
			log.Printf("stats fetch error: %v", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "failed to fetch deco stats"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(stats)
	})
	return mux
}

func main() {
	if err := loadDotEnv(".env"); err != nil {
		log.Fatalf("load .env: %v", err)
	}
	cfg, err := loadConfig(os.Getenv)
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	client, err := NewDecoClient(cfg.Host, cfg.Password)
	if err != nil {
		log.Fatalf("client init: %v", err)
	}
	cache := &statsCache{
		fetcher:      client,
		ttl:          cfg.CacheTTL,
		pollInterval: cfg.PollInterval,
	}

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           newHandler(cache),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go cache.startPolling(ctx)

	go func() {
		log.Printf("deco-stats %s listening on :%s (host=%s, poll_interval=%s, cache_ttl=%s)", version, cfg.Port, cfg.Host, cfg.PollInterval, cfg.CacheTTL)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	client.Logout(shutdownCtx)
}
