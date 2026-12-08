# deco-stats

Minimal Go service that queries a TP-Link Deco BE-series router over its local LuCI HTTP API and exposes a `/stats` JSON endpoint for [Homepage](https://gethomepage.dev/).

## Endpoints

- `GET /stats` — Returns cached JSON stats:
  ```json
  {
    "clients_online": 12,
    "clients_total": 12,
    "clients_wired": 2,
    "clients_wireless": 10,
    "cpu_percent": 3,
    "mem_percent": 53,
    "nodes_online": 2,
    "nodes_total": 2,
    "updated_at": "2026-12-08T21:22:00Z"
  }
  ```
- `GET /healthz` — Returns `{"status":"ok"}`.

## Quick Start (Docker on NAS)

1. Copy `.env.example` to `.env` and fill in `DECO_HOST` and `DECO_PASSWORD`:
   ```bash
   cp .env.example .env
   ```
2. Start the container with `docker-compose.yml`:
   ```bash
   docker compose up -d
   ```

## Homepage Widget (`services.yaml`)

```yaml
- Deco Mesh:
    icon: tp-link.png
    href: http://192.168.1.124
    widget:
      type: customapi
      url: http://deco-stats:8080/stats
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
```
