# Nexora

A real-time WiFi penetration testing and security analysis platform that converts raw wireless signal activity into structured, visual, and historical insights through a modern web dashboard.

## Run & Operate

- `pnpm --filter @workspace/api-spec run codegen` — regenerate API hooks and Zod schemas from the OpenAPI spec
- Python backend auto-starts via the "API Server" workflow
- React frontend auto-starts via the "nexora: web" workflow

## Stack

- pnpm workspaces, Node.js 24, TypeScript 5.9
- **Backend**: Python 3 + Flask 3 + Flask-SocketIO + eventlet (real-time WebSockets)
- **Frontend**: React + Vite + TailwindCSS + Recharts + Wouter
- **Packet capture**: Scapy (monitor-mode WiFi adapters) with full simulation fallback
- API codegen: Orval (from OpenAPI spec)

## Where things live

- `lib/api-spec/openapi.yaml` — API contract (source of truth for all endpoints)
- `artifacts/nexora-api/app.py` — Flask application entrypoint
- `artifacts/nexora-api/data/store.py` — In-memory state (networks, clients, packets, events, alerts)
- `artifacts/nexora-api/data/adapters.py` — WiFi adapter detection + simulated adapters
- `artifacts/nexora-api/simulator/engine.py` — Wireless simulation engine (background thread)
- `artifacts/nexora-api/modules/attacks.py` — All 18 attack module definitions + execution
- `artifacts/nexora-api/modules/security.py` — Security posture analyzer
- `artifacts/nexora-api/modules/reports.py` — Report generator
- `artifacts/nexora-api/routes/` — Flask blueprints for each API area
- `artifacts/nexora/src/` — React frontend (pages, components)
- `lib/api-client-react/src/generated/` — Auto-generated React Query hooks

## Architecture decisions

- Python Flask backend chosen over Node.js for native Scapy/WiFi hardware integration
- Simulation engine seeds realistic data and runs as a daemon thread — works without a WiFi adapter in any environment
- Flask-SocketIO broadcasts real-time events (packets, network updates, client activity, alerts) over WebSocket at `/api/socket.io`
- OpenAPI-first: all endpoints defined in `openapi.yaml`, React hooks generated via Orval
- Frontend polls every 2s via React Query invalidation for live dashboard updates

## Product

Users plug in a monitor-mode WiFi adapter, enable monitor mode, start a scan, and see:
- Live network discovery (AP BSSID, SSID, encryption, channel, signal)
- Real-time client/device tracking with vendor identification
- Packet stream inspection with type filtering
- 18 attack modules (deauth flood, evil twin, handshake capture, WPS audit, PMKID, ARP poison, DNS spoof, captive portal, and more)
- Security posture scoring (A–F grade) with actionable recommendations
- Event timeline, alerts, session history, and report generation

## User preferences

- Backend must be Python (Flask + Scapy)
- Installed locally on user's own machine (not cloud-deployed)
- Must support real WiFi adapter in monitor mode when available, with simulation fallback

## Gotchas

- Real packet capture (Scapy) requires: Linux, monitor-mode capable adapter, root/sudo privileges
- The simulation engine only starts after calling POST /api/scan/start — dashboard shows zeros until then
- Flask-SocketIO uses eventlet async mode — do not mix with threading mode
- Python path must be absolute in artifact.toml (workspace dir varies)
- After any OpenAPI spec change, run codegen before using new hooks

## Pointers

- See the `pnpm-workspace` skill for workspace structure, TypeScript setup, and package details
- Attack modules are all simulated — adapt `modules/attacks.py` to call real tools (aircrack-ng, scapy, hostapd) when running locally
