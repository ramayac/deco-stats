# deco-stats

Small Go service that polls local stats from a **TP-Link Deco Wi-Fi 7 (BE25)** router (BE-series LuCI API) and exposes `/stats` as JSON for [Homepage](https://gethomepage.dev/).

![Deco Mesh widget in Homepage](docs/homepage-widget.png)

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `DECO_HOST` | — | Deco router IP or hostname (e.g. `192.168.1.124`). |
| `DECO_PASSWORD` | — | Local Deco web admin password. |
| `PORT` | `8080` | HTTP listen port. |
| `POLL_INTERVAL_MINUTES` | `5` | Background poll interval in whole minutes. |
| `CACHE_TTL_MINUTES` | `4` | Cache duration in whole minutes (always enabled). |

## Docker Compose

Copy `.env.example` to `.env`, set `DECO_HOST` and `DECO_PASSWORD`, and log in to `ghcr.io` (private image, needs a GitHub PAT with `read:packages`):

```bash
cp .env.example .env
echo "<GITHUB_PAT>" | docker login ghcr.io -u ramayac --password-stdin
docker compose up -d
```

[`docker-compose.yml`](docker-compose.yml):

```yaml
services:
  deco-stats:
    image: ghcr.io/ramayac/deco-stats:latest
    container_name: deco-stats
    restart: unless-stopped
    env_file:
      - .env
    ports:
      - "8080:8080"
    read_only: true
    security_opt:
      - no-new-privileges:true
    mem_limit: 16m
```

## Homepage Widget (`services.yaml`)

```yaml
- Network:
    - Deco Mesh:
        icon: tp-link.png
        href: http://192.168.1.124
        description: TP-Link Deco Mesh
        widgets:
          - type: customapi
            url: http://deco-stats:8080/stats
            refreshInterval: 60000
            mappings:
              - field: clients_online
                label: Clients
                format: number
              - field: cpu_percent
                label: CPU
                format: percent
              - field: mem_percent
                label: RAM
                format: percent
              - field: nodes_online
                label: Nodes
                format: number
          - type: customapi
            url: http://deco-stats:8080/stats
            refreshInterval: 60000
            mappings:
              - field: download_kbps
                label: Down (KB/s)
                format: number
              - field: upload_kbps
                label: Up (KB/s)
                format: number
              - field: clients_wired
                label: Wired
                format: number
              - field: clients_wireless
                label: Wi-Fi
                format: number
```

## Endpoints

- `GET /stats` — Cached router stats:
  ```json
  {
    "clients_online": 12,
    "clients_total": 12,
    "clients_wired": 2,
    "clients_wireless": 10,
    "download_kbps": 1420,
    "upload_kbps": 210,
    "cpu_percent": 3,
    "mem_percent": 53,
    "nodes_online": 2,
    "nodes_total": 2,
    "wan_ip": "203.0.113.10",
    "updated_at": "2026-12-08T21:22:00Z"
  }
  ```
- `GET /healthz` — Returns `{"status":"ok","version":"..."}`.
