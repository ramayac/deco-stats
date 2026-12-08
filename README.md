# deco-stats

`deco-stats` is a small Go HTTP service. It reads local statistics from a TP-Link Deco BE-series router and serves a JSON `/stats` endpoint for the [Homepage](https://gethomepage.dev/) dashboard.

![Deco Mesh widget in Homepage](docs/homepage-widget.png)

## Configuration

Set these environment variables in a `.env` file or in your container environment:

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `DECO_HOST` | Yes | — | Local IP address or hostname of the Deco router (for example, `192.168.1.124`). |
| `DECO_PASSWORD` | Yes | — | Local web admin password for the Deco router. |
| `PORT` | No | `8080` | HTTP port that the service listens on. |
| `POLL_INTERVAL_MINUTES` | No | `5` | Background polling interval in minutes (positive integer only, for example `5` or `10`). |
| `CACHE_TTL_MINUTES` | No | `4` | Cache duration in minutes (positive integer only). Always enabled to prevent frequent router queries. |

## Docker Compose

The container runs a static `FROM scratch` binary as user `65534:65534` with a read-only root filesystem.

### 1. Create the `.env` file

Copy `.env.example` to `.env` and set your router host and password:

```bash
cp .env.example .env
```

```env
DECO_HOST=192.168.1.124
DECO_PASSWORD=replace-with-your-admin-password
PORT=8080
POLL_INTERVAL_MINUTES=5
CACHE_TTL_MINUTES=4
```

### 2. Authenticate to GHCR (private repository)

Because this repository is private, the GHCR image is also private. Log in to `ghcr.io` on your Docker host with a GitHub Personal Access Token (PAT) that has the `read:packages` scope:

```bash
echo "<GITHUB_PAT>" | docker login ghcr.io -u ramayac --password-stdin
```

### 3. Configure `docker-compose.yml`

Use the included [`docker-compose.yml`](docker-compose.yml):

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

If Homepage runs on the same Docker host, attach both containers to the same Docker network so Homepage can call `http://deco-stats:8080/stats` directly without exposing port `8080` to the LAN.

### 4. Start and verify

Start the container:

```bash
docker compose up -d
```

Check the health and stats endpoints:

```bash
curl -s http://localhost:8080/healthz
curl -s http://localhost:8080/stats
```

## Homepage Dashboard Widget (`services.yaml`)

Add this entry to your Homepage `services.yaml` file. Homepage `customapi` widgets display up to 4 mapped fields:

```yaml
- Network:
    - Deco Mesh:
        icon: tp-link.png
        href: http://192.168.1.124
        description: TP-Link Deco Mesh
        widget:
          type: customapi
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
```

Notes for `services.yaml`:

- Use `http://deco-stats:8080/stats` when `deco-stats` and Homepage share a Docker network.
- Use `http://<NAS_IP>:8080/stats` when Homepage runs on a different host or network.
- Caching is enabled by default (`CACHE_TTL_MINUTES=4`) and background polling runs every `POLL_INTERVAL_MINUTES=5`. Both options accept positive integer minutes only (no seconds).
- Set `POLL_INTERVAL_MINUTES=10` and `CACHE_TTL_MINUTES=9` in `.env` if you want to poll every 10 minutes.
- Set `refreshInterval` in Homepage (in milliseconds, for example `60000` for 1 minute) to control how often the dashboard reads from the local cache.

## Endpoints

### `GET /stats`

Returns the cached router statistics as flat JSON:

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

| Field | Type | Description |
| --- | --- | --- |
| `clients_online` | integer | Connected clients that are online. |
| `clients_total` | integer | Total clients reported by the router. |
| `clients_wired` | integer | Online clients connected over Ethernet. |
| `clients_wireless` | integer | Online clients connected over Wi-Fi. |
| `cpu_percent` | integer | Main Deco CPU usage percentage (`0`–`100`). |
| `mem_percent` | integer | Main Deco memory usage percentage (`0`–`100`). |
| `nodes_online` | integer | Online Deco mesh nodes. |
| `nodes_total` | integer | Total Deco mesh nodes. |
| `updated_at` | string | UTC timestamp (RFC 3339) of the last router poll. |

### `GET /healthz`

Returns `{"status":"ok"}` with HTTP status `200`.
