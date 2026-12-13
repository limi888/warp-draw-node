# warp-draw-node

A small Node.js service that combines a background worker with a
WebSocket endpoint and a subscription endpoint. Designed to run in a
single unprivileged container (no TUN device or root required).

## Endpoints

- `GET /` — health check, returns `ok`
- `GET /sub?token=...` — base64-encoded subscription (one node)
- `GET /status?token=...` — JSON worker state
- `WS /ws` — WebSocket endpoint

## Environment variables

| Name | Required | Description |
| --- | --- | --- |
| `PORT` | no | Listen port (default `8080`) |
| `UUID` | yes | User UUID for the WebSocket endpoint |
| `SUB_TOKEN` | yes | Token for `/sub` and `/status` |
| `REMARK` | no | Node remark in the subscription |
| `DRAW_INTERVAL_MS` | no | Worker cycle interval (default `8000`) |
| `RARE` | no | Comma-separated country codes of interest |
| `AUTO_REDRAW` | no | `1` to resume cycling if state drifts |

## Run

```bash
docker build -t warp-draw-node .
docker run -e UUID=<uuid> -e SUB_TOKEN=<token> -p 8080:8080 warp-draw-node
```

Secrets are provided via environment variables only; nothing sensitive
is committed to this repository.
