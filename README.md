<p align="center">
  <img src="static/icon.png" width="96" alt="Pulse logo">
</p>

<h1 align="center">Pulse</h1>
<p align="center">
  <b>A modern, self-hosted IPAM &amp; Uptime Monitor</b><br>
  Lightweight · Docker-ready · Dark/Light mode · Real-time heartbeats
</p>

---

## Quick start (Docker)

```bash
docker compose up -d --build
```

Open <http://localhost:5000>. The SQLite database lives on the `db` volume at
`/app/instance/ipam_uptime.db`, so `docker compose down` keeps your data.

To run without compose:

```bash
docker build -t pulse:latest .
docker run -d --name pulse -p 5000:5000 \
  -v pulse_db:/app/instance \
  -v /var/run/docker.sock:/var/run/docker.sock:ro \
  pulse:latest
```

The Docker socket mount is read-only and only needed for **Docker container**
monitors. Omit it if you don't use them.

## Configuration

All settings come from environment variables; every one has a safe default.

| Variable | Default | Purpose |
|---|---|---|
| `PULSE_SECRET_KEY` | generated, persisted to `instance/secret_key` (mode 0600) | Flask session key. Set it explicitly if you run more than one replica. |
| `PULSE_DB_PATH` | `instance/ipam_uptime.db` | SQLite file location. |
| `PULSE_HOST` | `0.0.0.0` | Bind address for the dev server. |
| `PULSE_PORT` | `5000` | Bind port for the dev server. |
| `PULSE_ENGINE_ENABLED` | `1` | Run the background monitoring/scheduler thread. |
| `PULSE_CSRF_ENABLED` | `1` | Enforce CSRF tokens on state-changing requests. |

Run without Docker (needs Python 3.11+):

```bash
pip install -r requirements.txt
PULSE_SECRET_KEY=$(openssl rand -hex 32) python -m pulse
```

Under a real WSGI server, point it at `wsgi:app` — that module builds the app,
runs migrations and starts the scheduler on import:

```bash
gunicorn --bind 0.0.0.0:5000 --workers 2 --threads 8 wsgi:app
```

## Features

**IP Address Management (IPAM)**
- Flat subnet architecture with visual square-grid utilisation maps
- Circle/donut charts showing subnet usage with colour-coded thresholds
  (green < 75%, yellow 75–90%, red 90%+)
- Auto-discovery scanning with ICMP + TCP fallback for VPN/Tailscale networks
- Hostname tracking, tags, VLAN notes, and manual IP assignment/release
- Automatic cleanup: addresses marked offline after 1 missed scan, removed after 5

**Uptime Monitoring**
- Check types: **Ping**, **HTTP**, **HTTPS**, **Docker Container**
- Configurable heartbeat intervals, timeouts and retry logic with degraded states
- Live-updating status pills and uptime strips without a page refresh
- Detail view with response-time history, averages, certificate and domain expiry
- Instant check on creation, plus a manual "Check now" button

**Grouping & Organisation**
- Hierarchical monitor groups with nested subgroups and per-group colours
- Drag-and-drop sorting for groups and monitors, persisted to the database

**Notifications & Webhooks**
- Custom webhook destinations with a test button
- Trigger types: Monitor Down/Up, IP Found, Certificate Expiry, Domain Expiry
- Default webhook assignment for new monitors, optional backfill to existing ones

**Dashboard & Activity**
- Live event feed for monitor state changes, new device discoveries and expiry alerts
- Auto-pruning of old checks and events on a configurable retention window
- Responsive dark/light theme toggle

## Deployment notes

- **Upgrades never drop data.** On boot Pulse runs a guarded additive migration
  before creating tables, so a database written by v0.3.2 opens directly. Columns
  are only ever added, never removed or retyped; missing tables and empty files are
  handled without aborting startup.
- **Health check.** `GET /healthz` returns JSON with the version and scheduler
  state, and is what the image's `HEALTHCHECK` polls.
- **Permissions.** The image runs as an unprivileged user (uid 10001). Mount
  `/app/instance` on a volume it can write to.
- **Offline friendly.** Templates, styles and scripts — including the vendored
  SortableJS — are served locally. No CDN is contacted, so it works on an
  air-gapped LAN.

## Screenshots

Drop your own captures into `docs/screenshots/` and reference them here:

```html
<img src="docs/screenshots/dashboard.png" width="100%" alt="Dashboard">
<img src="docs/screenshots/ipam.png" width="100%" alt="IPAM">
<img src="docs/screenshots/monitors.png" width="100%" alt="Monitors">
<img src="docs/screenshots/monitor-detail.png" width="100%" alt="Monitor detail">
<img src="docs/screenshots/settings.png" width="100%" alt="Settings">
```

---

## License

MIT — see `LICENSE`.
