package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAESRoundTrip(t *testing.T) {
	key, iv, err := generateDigitKeyIV()
	if err != nil {
		t.Fatalf("generateDigitKeyIV: %v", err)
	}
	if len(key) != 16 || len(iv) != 16 {
		t.Fatalf("expected 16-byte key/iv, got %d/%d", len(key), len(iv))
	}
	plain := []byte(`{"operation":"login","params":{"password":"abc"}}`)
	enc, err := aesEncryptBase64(plain, key, iv)
	if err != nil {
		t.Fatalf("aesEncryptBase64: %v", err)
	}
	dec, err := aesDecryptBase64(enc, key, iv)
	if err != nil {
		t.Fatalf("aesDecryptBase64: %v", err)
	}
	if string(dec) != string(plain) {
		t.Fatalf("got %q, want %q", dec, plain)
	}
}

func TestParseStats(t *testing.T) {
	perf := []byte(`{"result":{"cpu_usage":0.03,"mem_usage":0.53},"error_code":0}`)
	clients := []byte(`{"result":{"client_list":[
		{"online":true,"wire_type":"wired","down_speed":1200,"up_speed":350},
		{"online":true,"wire_type":"wireless","down_speed":"800","up_speed":"150"},
		{"online":false,"wire_type":"wireless","down_speed":999,"up_speed":999}
	]},"error_code":0}`)
	devices := []byte(`{"result":{"device_list":[
		{"inet_status":"online","group_status":"connected"},
		{"inet_status":"offline","group_status":"disconnected"}
	]},"error_code":0}`)
	wan := []byte(`{"result":{"wan":{"ip_info":{"ip":"203.0.113.10"}}},"error_code":0}`)

	now := time.Date(2026, 12, 8, 21, 0, 0, 0, time.UTC)
	s, err := parseStats(perf, clients, devices, wan, now)
	if err != nil {
		t.Fatalf("parseStats: %v", err)
	}
	if s.CPUPercent != 3 || s.MemPercent != 53 {
		t.Fatalf("unexpected cpu/mem: %+v", s)
	}
	if s.ClientsOnline != 2 || s.ClientsTotal != 3 || s.ClientsWired != 1 || s.ClientsWireless != 1 {
		t.Fatalf("unexpected client counts: %+v", s)
	}
	if s.DownloadKbps != 2000 || s.UploadKbps != 500 {
		t.Fatalf("unexpected throughput: down=%d up=%d", s.DownloadKbps, s.UploadKbps)
	}
	if s.NodesOnline != 1 || s.NodesTotal != 2 {
		t.Fatalf("unexpected node counts: %+v", s)
	}
	if s.WANIP != "203.0.113.10" {
		t.Fatalf("unexpected wan_ip: %q", s.WANIP)
	}

	// Best-effort WAN IP fallback (e.g. Access Point mode).
	sNoWAN, err := parseStats(perf, clients, devices, nil, now)
	if err != nil {
		t.Fatalf("parseStats without wan: %v", err)
	}
	if sNoWAN.WANIP != "" {
		t.Fatalf("expected empty wan_ip, got %q", sNoWAN.WANIP)
	}
}

func TestDecoClientLoginAndStatsMock(t *testing.T) {
	pwdKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate pwd RSA: %v", err)
	}
	signKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate sign RSA: %v", err)
	}

	var sessionAESKey, sessionAESIV []byte
	var logoutCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		form := r.URL.Query().Get("form")
		switch form {
		case "keys":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result":     map[string]any{"password": []string{fmt.Sprintf("%X", pwdKey.N), "010001"}},
				"error_code": 0,
			})
		case "auth":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result":     map[string]any{"key": []string{fmt.Sprintf("%X", signKey.N), "010001"}, "seq": 1000},
				"error_code": 0,
			})
		case "login":
			if got := r.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("login Content-Type = %q, want application/json", got)
			}
			body, _ := io.ReadAll(r.Body)
			vals, err := url.ParseQuery(string(body))
			if err != nil {
				t.Fatalf("parse login form: %v", err)
			}
			sigHex := vals.Get("sign")
			// Decrypt RSA signature to extract k=...&i=...
			var sigPlain strings.Builder
			modHexLen := ((signKey.N.BitLen() + 7) / 8) * 2
			for i := 0; i < len(sigHex); i += modHexLen {
				var chunk []byte
				_, _ = fmt.Sscanf(sigHex[i:i+modHexLen], "%x", &chunk)
				pt, err := rsa.DecryptPKCS1v15(rand.Reader, signKey, chunk)
				if err != nil {
					t.Fatalf("decrypt sig chunk: %v", err)
				}
				sigPlain.Write(pt)
			}
			sigVals, _ := url.ParseQuery(sigPlain.String())
			sessionAESKey = []byte(sigVals.Get("k"))
			sessionAESIV = []byte(sigVals.Get("i"))

			decData, err := aesDecryptBase64(vals.Get("data"), sessionAESKey, sessionAESIV)
			if err != nil {
				t.Fatalf("decrypt login data: %v", err)
			}
			var loginPayload struct {
				Operation string            `json:"operation"`
				Params    map[string]string `json:"params"`
			}
			if err := json.Unmarshal(decData, &loginPayload); err != nil {
				t.Fatalf("unmarshal login payload: %v", err)
			}
			if loginPayload.Operation != "login" || loginPayload.Params["password"] == "" {
				t.Fatalf("unexpected login payload: %s", string(decData))
			}

			encResp, _ := aesEncryptBase64([]byte(`{"result":{"stok":"test-stok"},"error_code":0}`), sessionAESKey, sessionAESIV)
			_ = json.NewEncoder(w).Encode(map[string]string{"data": encResp})
		case "performance":
			encResp, _ := aesEncryptBase64([]byte(`{"result":{"cpu_usage":0.12,"mem_usage":0.44},"error_code":0}`), sessionAESKey, sessionAESIV)
			_ = json.NewEncoder(w).Encode(map[string]string{"data": encResp})
		case "client_list":
			encResp, _ := aesEncryptBase64([]byte(`{"result":{"client_list":[{"online":true,"wire_type":"wired","down_speed":420,"up_speed":80}]},"error_code":0}`), sessionAESKey, sessionAESIV)
			_ = json.NewEncoder(w).Encode(map[string]string{"data": encResp})
		case "device_list":
			encResp, _ := aesEncryptBase64([]byte(`{"result":{"device_list":[{"inet_status":"online","group_status":"connected"}]},"error_code":0}`), sessionAESKey, sessionAESIV)
			_ = json.NewEncoder(w).Encode(map[string]string{"data": encResp})
		case "wan_ipv4":
			encResp, _ := aesEncryptBase64([]byte(`{"result":{"wan":{"ip_info":{"ip":"198.51.100.7"}}},"error_code":0}`), sessionAESKey, sessionAESIV)
			_ = json.NewEncoder(w).Encode(map[string]string{"data": encResp})
		case "logout":
			logoutCalls.Add(1)
			encResp, _ := aesEncryptBase64([]byte(`{"error_code":0}`), sessionAESKey, sessionAESIV)
			_ = json.NewEncoder(w).Encode(map[string]string{"data": encResp})
		default:
			http.Error(w, "unknown form", http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewDecoClient(srv.URL, "secret-pass")
	if err != nil {
		t.Fatalf("NewDecoClient: %v", err)
	}
	stats, err := client.FetchStats(context.Background())
	if err != nil {
		t.Fatalf("FetchStats: %v", err)
	}
	if stats.CPUPercent != 12 || stats.MemPercent != 44 || stats.ClientsOnline != 1 || stats.NodesOnline != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if stats.DownloadKbps != 420 || stats.UploadKbps != 80 || stats.WANIP != "198.51.100.7" {
		t.Fatalf("unexpected speed/wan stats: %+v", stats)
	}

	client.Logout(context.Background())
	client.Logout(context.Background()) // second call should be a no-op
	if got := logoutCalls.Load(); got != 1 {
		t.Fatalf("expected 1 logout call, got %d", got)
	}
}

type fakeFetcher struct {
	calls atomic.Int32
}

func (f *fakeFetcher) FetchStats(context.Context) (Stats, error) {
	f.calls.Add(1)
	return Stats{ClientsOnline: 5, CPUPercent: 10, MemPercent: 50, NodesOnline: 2, NodesTotal: 2}, nil
}

func TestStatsCacheAndHandler(t *testing.T) {
	ff := &fakeFetcher{}
	cache := &statsCache{fetcher: ff, ttl: time.Minute}
	h := newHandler(cache)

	for range 3 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/stats", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
	}
	if got := ff.calls.Load(); got != 1 {
		t.Fatalf("expected 1 upstream fetch due to cache, got %d", got)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", rec.Code)
	}
}

func TestLoadDotEnv(t *testing.T) {
	dir := t.TempDir()
	envFile := filepath.Join(dir, ".env")
	content := "# comment\nTEST_DECO_A=192.168.1.124\nTEST_DECO_B=\"quoted\"\n"
	if err := os.WriteFile(envFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Unsetenv("TEST_DECO_A")
		_ = os.Unsetenv("TEST_DECO_B")
	})
	if err := loadDotEnv(envFile); err != nil {
		t.Fatalf("loadDotEnv: %v", err)
	}
	if os.Getenv("TEST_DECO_A") != "192.168.1.124" || os.Getenv("TEST_DECO_B") != "quoted" {
		t.Fatalf("unexpected env values: A=%q B=%q", os.Getenv("TEST_DECO_A"), os.Getenv("TEST_DECO_B"))
	}
}

type failingFetcher struct{}

func (failingFetcher) FetchStats(context.Context) (Stats, error) {
	return Stats{}, fmt.Errorf("router unreachable")
}

func TestStatsHandlerError(t *testing.T) {
	cache := &statsCache{fetcher: failingFetcher{}, ttl: time.Minute}
	h := newHandler(cache)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/stats", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestLoadConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string {
		return func(k string) string { return m[k] }
	}

	if _, err := loadConfig(env(map[string]string{"DECO_PASSWORD": "pw"})); err == nil {
		t.Fatal("expected error when DECO_HOST is missing")
	}
	if _, err := loadConfig(env(map[string]string{"DECO_HOST": "192.168.1.1"})); err == nil {
		t.Fatal("expected error when DECO_PASSWORD is missing")
	}
	if _, err := loadConfig(env(map[string]string{"DECO_HOST": "192.168.1.1", "DECO_PASSWORD": "pw", "POLL_INTERVAL_MINUTES": "0"})); err == nil {
		t.Fatal("expected error for zero POLL_INTERVAL_MINUTES")
	}
	if _, err := loadConfig(env(map[string]string{"DECO_HOST": "192.168.1.1", "DECO_PASSWORD": "pw", "POLL_INTERVAL_MINUTES": "30s"})); err == nil {
		t.Fatal("expected error for non-integer POLL_INTERVAL_MINUTES")
	}
	if _, err := loadConfig(env(map[string]string{"DECO_HOST": "192.168.1.1", "DECO_PASSWORD": "pw", "CACHE_TTL_MINUTES": "0"})); err == nil {
		t.Fatal("expected error for zero CACHE_TTL_MINUTES")
	}
	if _, err := loadConfig(env(map[string]string{"DECO_HOST": "192.168.1.1", "DECO_PASSWORD": "pw", "CACHE_TTL_MINUTES": "30s"})); err == nil {
		t.Fatal("expected error for non-integer CACHE_TTL_MINUTES")
	}

	cfg, err := loadConfig(env(map[string]string{"DECO_HOST": "192.168.1.1", "DECO_PASSWORD": "pw"}))
	if err != nil {
		t.Fatalf("loadConfig defaults: %v", err)
	}
	if cfg.Port != "8080" || cfg.PollInterval != 5*time.Minute || cfg.CacheTTL != 4*time.Minute {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	cfgCustom, err := loadConfig(env(map[string]string{
		"DECO_HOST":             "192.168.1.1",
		"DECO_PASSWORD":         "pw",
		"POLL_INTERVAL_MINUTES": "10",
		"CACHE_TTL_MINUTES":     "8",
	}))
	if err != nil {
		t.Fatalf("loadConfig custom minutes: %v", err)
	}
	if cfgCustom.PollInterval != 10*time.Minute || cfgCustom.CacheTTL != 8*time.Minute {
		t.Fatalf("got poll=%s cache=%s, want 10m and 8m", cfgCustom.PollInterval, cfgCustom.CacheTTL)
	}
}

func TestStartPolling(t *testing.T) {
	ff := &fakeFetcher{}
	cache := &statsCache{fetcher: ff, ttl: 15 * time.Millisecond, pollInterval: 20 * time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		cache.startPolling(ctx)
	}()

	deadline := time.Now().Add(500 * time.Millisecond)
	for ff.calls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	if got := ff.calls.Load(); got < 2 {
		t.Fatalf("expected at least 2 background polls, got %d", got)
	}
}
