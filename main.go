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

type config struct {
	Host         string
	Password     string
	Port         string
	PollInterval time.Duration
}

// loadDotEnv reads KEY=VALUE pairs from path without overriding existing env vars.
func loadDotEnv(path string) error {
	f, err := os.Open(path)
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

func loadConfig(getenv func(string) string) (config, error) {
	cfg := config{
		Host:         strings.TrimSpace(getenv("DECO_HOST")),
		Password:     getenv("DECO_PASSWORD"),
		Port:         strings.TrimSpace(getenv("PORT")),
		PollInterval: 5 * time.Minute,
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
	if rawMins := strings.TrimSpace(getenv("POLL_INTERVAL_MINUTES")); rawMins != "" {
		mins, err := strconv.Atoi(rawMins)
		if err != nil || mins <= 0 {
			return cfg, fmt.Errorf("invalid POLL_INTERVAL_MINUTES %q (must be a positive integer)", rawMins)
		}
		cfg.PollInterval = time.Duration(mins) * time.Minute
	} else if rawTTL := strings.TrimSpace(getenv("CACHE_TTL")); rawTTL != "" {
		d, err := time.ParseDuration(rawTTL)
		if err != nil || d <= 0 {
			return cfg, fmt.Errorf("invalid CACHE_TTL %q", rawTTL)
		}
		cfg.PollInterval = d
	}
	return cfg, nil
}

type statsFetcher interface {
	FetchStats(ctx context.Context) (Stats, error)
}

type statsCache struct {
	fetcher statsFetcher
	ttl     time.Duration

	mu      sync.Mutex
	cached  Stats
	hasData bool
	fetched time.Time
}

func (c *statsCache) refresh(ctx context.Context) (Stats, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	s, err := c.fetcher.FetchStats(ctx)
	if err != nil {
		return Stats{}, err
	}
	c.cached = s
	c.hasData = true
	c.fetched = time.Now()
	return s, nil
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

// startPolling refreshes stats immediately and then on every interval tick until ctx is canceled.
func (c *statsCache) startPolling(ctx context.Context) {
	pollOnce := func() {
		pollCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if _, err := c.refresh(pollCtx); err != nil {
			log.Printf("background poll error: %v", err)
		}
	}

	pollOnce()
	ticker := time.NewTicker(c.ttl)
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
		_, _ = w.Write([]byte(`{"status":"ok"}`))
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
	cache := &statsCache{fetcher: client, ttl: cfg.PollInterval}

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
		log.Printf("deco-stats listening on :%s (host=%s, poll_interval=%s)", cfg.Port, cfg.Host, cfg.PollInterval)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
