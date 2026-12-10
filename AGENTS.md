# AGENTS.md — `deco-stats`

## Purpose

`deco-stats` is a small, single-purpose Go HTTP service that reads local stats from a TP-Link Deco BE-series router (tested on Deco BE25) and exposes a flat `/stats` JSON endpoint for the Homepage `customapi` widget.

Keep this repository simple:
- Zero external Go dependencies (Go standard library only).
- Static `CGO_ENABLED=0` binary packaged in a `FROM scratch` Docker image.
- No database, no UI, and no write operations against the router.

## Architecture

- `deco.go` — TP-Link Deco BE-series local LuCI client (`form=keys`, `form=auth`, `form=login`, `performance`, `client_list`, `device_list`, best-effort `wan_ipv4`, and shutdown `logout`).
- `main.go` — `.env` loader, 12-factor config, mutex-protected TTL cache, and `GET /stats` + `GET /healthz` HTTP server.
- `deco_test.go` — `httptest` unit tests for crypto, login protocol, stats parsing, caching, and `.env` loading.

## TP-Link Deco BE-Series Protocol Rules

- **Always send `Content-Type: application/json`** on encrypted requests even though the POST body is form-encoded (`sign=<rsa_hex>&data=<url_encoded_base64>`). Sending `application/x-www-form-urlencoded` causes LuCI to return `error_code: 1 ("no such callback")`.
- **Login payload:** `{"operation":"login","params":{"password":"<1024-bit-rsa-hex>"}}`.
- **RSA sizes:** `form=keys` returns a 1024-bit RSA key for the password; `form=auth` returns a 512-bit RSA key for the signature (chunked at 53 bytes). Standard `crypto/rsa` rejects 512-bit keys, so `rsaEncryptPKCS1v15` implements PKCS#1 v1.5 directly with `math/big`.
- **Rate limit / lockout safety:** Never loop or retry logins rapidly against a live Deco router. Keep caching (`CACHE_TTL_MINUTES`, default `4`) and background polling (`POLL_INTERVAL_MINUTES`, default `5`) in whole minutes only, and space API calls by at least `150ms`.

## Configuration (`.env` / Environment Variables)

- `DECO_HOST` (required) — Router IP or hostname (for example `192.168.1.124`).
- `DECO_PASSWORD` (required) — Local Deco web admin password. Never hardcode or log this value.
- `PORT` (optional, default `8080`) — HTTP listen port.
- `POLL_INTERVAL_MINUTES` (optional, default `5`) — Background polling interval in minutes (positive integer only, for example `5` or `10`).
- `CACHE_TTL_MINUTES` (optional, default `4`) — Cache duration in minutes (positive integer only, always enabled).

## Homepage `services.yaml` Notes

- Use `http://deco-stats:8080/stats` when `deco-stats` and Homepage share a Docker network, or `http://<NAS_IP>:8080/stats` across hosts.
- Homepage `customapi` widgets display up to 4 mapped fields.
- `refreshInterval` is in milliseconds (for example `60000` for 1 minute) and only reads from the local cache; router queries are bounded by `CACHE_TTL_MINUTES` and `POLL_INTERVAL_MINUTES`.
- For a 10-minute cadence, set `POLL_INTERVAL_MINUTES=10` and `CACHE_TTL_MINUTES=9`.

## Commands

- Run tests: `go test -v ./...`
- Vet code: `go vet ./...`
- Build static binary: `CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o deco-stats .`
- Build Docker image: `docker build -t deco-stats:local .`
