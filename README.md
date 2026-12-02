# Industrial Network Intrusion Detection System (INIDS)

![INIDS dashboard](docs/screenshots/inids-dashboard.png)

**INIDS** is an educational network-monitoring and rule-based intrusion-detection prototype for industrial and smart-building lab environments. It collects network-event metadata, maintains a basic device inventory, evaluates events against configurable detection rules, stores alerts, and presents the results in a React dashboard.

> **Project status:** Lab prototype. The dashboard screenshot above shows a simulator-driven demonstration run. This project is not a production OT/ICS security platform and must not be deployed to monitor or control safety-critical systems.

## Dashboard demonstration

The screenshot is from a successful local run of the backend and frontend with the included event simulator.

| Dashboard metric | Demonstration result |
|---|---:|
| Devices observed | 2 |
| Total alerts | 4 |
| Open alerts | 4 |
| Events ingested | 13 |

The visible alerts in this run were:
- `MODBUS_WRITE_POLICY` — Critical
- `PORT_SCAN` — High
- `UNKNOWN_DEVICE` — Medium (two alerts)

These values describe this demonstration database state. Counts can change after resetting the database, loading another demo run, changing device trust, or changing detector configuration. The simulator submits synthetic event records to the API; it does **not** perform a real port scan, send Modbus commands, or attack the listed IP addresses.

## What it does

- Accepts normalized IPv4 network-event metadata through a FastAPI endpoint.
- Tracks devices by source IP address and marks newly observed devices as untrusted by default.
- Evaluates incoming events using five rule-based detection checks.
- Persists device, event, and alert records in SQLite using SQLAlchemy.
- Exposes REST endpoints for dashboard statistics, devices, events, alerts, trust changes, and alert-status updates.
- Displays inventory and alerts in a React + TypeScript dashboard.
- Includes a simulator for repeatable testing without generating network traffic.

## Architecture

```text
                  +---------------------------+
                  |   Scapy sensor (optional) |
                  |  IPv4 packet metadata     |
                  +-------------+-------------+
                                |
                                | HTTP POST /api/events
                                |
+----------------------+        v       +----------------------+
| Python event         | HTTP JSON       | FastAPI backend      |
| simulator            +--------------->| Event ingestion      |
| synthetic test data  |                 | Device inventory     |
+----------------------+                 | Rule-based detector  |
                                         +----------+-----------+
                                                    |
                                                    v
                                         +----------------------+
                                         | SQLite database      |
                                         | Devices / Events     |
                                         | Alerts               |
                                         +----------------------+
                                                    ^
                                                    |
                                         REST API  | polling
                                                    |
                                         +----------+-----------+
                                         | React + TypeScript   |
                                         | Monitoring dashboard |
                                         +----------------------+
```

The simulator and sensor are alternative event sources. The simulator sends synthetic JSON event records. The Scapy sensor, when separately configured and run, observes IPv4 packet metadata and forwards it to the API.

## Technology stack

| Layer | Technologies |
|---|---|
| Packet metadata sensor | Python, Scapy |
| Event simulator | Python, Requests |
| Backend API | FastAPI, Pydantic, Uvicorn |
| Persistence | SQLite, SQLAlchemy |
| Frontend | React, TypeScript, Vite |
| UI utilities | Axios, Lucide React |

## Repository structure

```text
INIDS/
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── models.py
│   │   ├── database.py
│   │   ├── detector.py
│   │   └── config.py
│   ├── requirements.txt
│   └── .env.example
├── docs/
│   ├── architecture.md
│   ├── test-plan.md
│   └── screenshots/
│       └── inids-dashboard.png
├── frontend/
│   ├── src/
│   ├── package.json
│   ├── vite.config.ts
│   └── tsconfig.json
├── sensor/
│   ├── capture.py
│   ├── requirements.txt
│   └── .env.example
├── simulator/
│   └── demo_events.py
├── .gitignore
└── README.md
```

## Requirements

- Python 3.12 recommended for the tested setup.
- Node.js and npm.
- Windows 11, Linux, or another supported development environment.
- Git.
- For optional live packet capture: Scapy, a supported network-capture driver (Npcap on Windows), and appropriate capture permissions.

The simulator-only workflow does not require Npcap or live packet-capture privileges.

## Run locally on Windows (PowerShell)

Run the backend and frontend in separate terminals. Keep both terminals open while using the dashboard.

### 1. Clone the repository

```powershell
git clone https://github.com/<YOUR-GITHUB-USERNAME>/<YOUR-REPOSITORY-NAME>.git
cd <YOUR-REPOSITORY-NAME>
```

Replace the placeholders with your actual GitHub username and repository name.

### 2. Set up and start the backend

```powershell
cd backend
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

If PowerShell blocks virtual-environment activation, use this for the current terminal session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

Verify the backend:

- Health endpoint: <http://localhost:8000/api/health>
- Interactive API documentation: <http://localhost:8000/docs>

A successful health check currently returns a response similar to:

```json
{"status":"ok","service":"ot-sentinel"}
```

The `ot-sentinel` service string is a legacy internal identifier and does not change the public project name, INIDS.

### 3. Set up and start the frontend

Open a **second terminal** at the repository root:

```powershell
cd frontend
npm install
npm run dev
```

Open the Vite URL shown in the terminal, normally:

<http://localhost:5173>

If npm reports a peer-dependency conflict between Vite 6 and `@vitejs/plugin-react`, use the compatible plugin major version used during this project's local setup:

```powershell
npm install -D @vitejs/plugin-react@^5.0.0
npm install
npm run dev
```

### 4. Load demonstration events

Open a **third terminal** at the repository root:

```powershell
cd simulator
..\backend\.venv\Scripts\python.exe demo_events.py --api http://localhost:8000
```

The simulator submits 13 synthetic event records in the included demonstration scenario. Refresh the dashboard if needed.

### 5. Stop the services

Press `Ctrl+C` in each terminal running Uvicorn or Vite. The simulator exits after sending its events.

## Detection rules

The current detector implements the following rule checks:

| Rule ID | Detection | Severity | Current behavior |
|---|---|---|---|
| `OT-001` | `UNKNOWN_DEVICE` | Medium | Flags an event when its source IP is not marked as trusted in the device inventory. |
| `OT-002` | `PORT_SCAN` | High | Flags a source/destination pair after at least 10 unique destination ports are observed within a 60-second window. |
| `OT-003` | `OT_ACCESS_POLICY` | High | When an OT allowlist is configured, flags a non-allowlisted source using destination port 502, 1502, or 47808. This is a port-based heuristic, not protocol validation. |
| `OT-004` | `MODBUS_WRITE_POLICY` | Critical | Flags Modbus write function-code metadata (5, 6, 15, or 16) when the source is not in the configured allowed Modbus sources. |
| `OT-005` | `TRAFFIC_BURST` | Medium | Flags more than 40 events from one source within a rolling one-second window. This is an event-rate heuristic, not a measurement of network bandwidth. |

### Important interpretation notes

- The current sensor extracts packet metadata; it does not decode Modbus TCP function codes.
- The `MODBUS_WRITE_POLICY` rule can be exercised by the simulator because the simulator supplies synthetic `modbus_function_code` metadata. Do not describe this as live Modbus inspection.
- The OT access rule checks destination-port metadata and configured source allowlists. It does not prove that a valid Modbus, BACnet, or other OT protocol session occurred.
- Detection windows are held in backend memory and reset when the backend restarts.
- Recent duplicate alerts for the same rule and source are suppressed for a short 30-second window.
- Rule-based detections can produce false positives and require tuning for a real environment.

## Event processing flow

1. The simulator or sensor sends an event to `POST /api/events`.
2. The backend validates the event fields.
3. The backend looks up the source IP in the device inventory.
4. If the source IP is new, a device record is created and marked untrusted.
5. The event is stored in the SQLite database.
6. The detector evaluates the event against the configured rules.
7. Matching detections create alert records, subject to the duplicate-suppression window.
8. The frontend retrieves statistics, devices, events, and alerts from the API.

## API endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Backend health check |
| `GET` | `/api/stats` | Dashboard statistics |
| `GET` | `/api/devices` | Device inventory |
| `GET` | `/api/alerts` | Alert list; supports limit and severity filters |
| `GET` | `/api/events` | Recent event list |
| `POST` | `/api/events` | Ingest an event |
| `POST` | `/api/demo/seed` | Seed demonstration data |
| `PATCH` | `/api/alerts/{alert_id}/status` | Update alert status |
| `PATCH` | `/api/devices/{device_id}/trust` | Change device trust state |

See <http://localhost:8000/docs> while the backend is running for the live OpenAPI schema and request/response details.

## Configuration

Backend and sensor configuration examples are provided in their respective `.env.example` files. Review those files before enabling optional settings.

Configuration includes the optional event-ingestion API key and detector allowlists, including allowed OT and Modbus sources. The API key is sent by the sensor as the `X-API-Key` header when configured.

**Current security limitation:** the optional API-key check protects `POST /api/events` only. The other API endpoints, including trust and alert-status updates, do not currently have authentication or role-based authorization. Do not expose this development API to an untrusted network.

## Optional live packet capture

The sensor in `sensor/capture.py` uses Scapy to observe IPv4 packets and extract metadata such as timestamp, source/destination IP addresses, ports, protocol, source MAC when available, packet length, and TTL. It can forward normalized events to the backend and supports interface selection and dry-run operation.

Live capture is optional. First validate the simulator workflow.

### Live-capture limitations and safety warning

- The sensor currently handles IPv4 metadata; it does not perform TCP stream reassembly or deep protocol inspection.
- It does not decode Modbus function codes or fully parse BACnet/other industrial protocols.
- Windows packet capture requires Npcap and appropriate permissions.
- **Do not run unrestricted capture against an interface that can see the sensor's own HTTP requests to the backend.** The current capture implementation does not include a verified BPF exclusion for its own API traffic; capturing those requests can cause the sensor to repeatedly ingest its own traffic. Use an isolated lab topology and address this behavior before live testing.
- Only capture traffic on systems and networks for which you have explicit authorization.

## Testing checklist

- [ ] Backend starts and `/api/health` returns an OK response.
- [ ] Frontend starts and loads at `http://localhost:5173`.
- [ ] Frontend can retrieve dashboard statistics from the backend.
- [ ] Simulator submits its demonstration events successfully.
- [ ] Dashboard displays device inventory and generated alerts.
- [ ] Device trust action updates the inventory.
- [ ] Alert status action updates the selected alert.
- [ ] Optional live sensor is tested separately in an isolated, authorized lab after addressing the self-capture risk.

## Known limitations

This is a learning and demonstration project. The current implementation does not provide:

- Full Modbus TCP, BACnet, or other OT protocol decoding.
- TCP stream reassembly or deep packet inspection.
- Industrial asset fingerprinting or passive device classification beyond the current source-IP inventory.
- Persistent detector time windows across backend restarts.
- Authentication and role-based access control across all API endpoints.
- TLS configuration, production secret management, or production deployment hardening.
- A durable message queue, high-availability architecture, or tested high-volume ingestion.
- A comprehensive automated integration and security test suite.

The sensor's live packet-capture path has not been validated as part of the simulator-driven dashboard screenshot. The screenshot demonstrates the backend, simulator, database, detection rules, and frontend workflow.

## Roadmap

Potential future improvements:

- Add protocol-aware parsing for selected OT protocols in an isolated test environment.
- Add safe capture filters and prevent ingestion of the sensor's own API traffic.
- Add authenticated API access and role-based permissions.
- Add configurable rule management, alert acknowledgement, and audit logging.
- Add automated unit, integration, and regression tests.
- Add durable event processing and operational monitoring.
- Add deployment documentation and security hardening for a controlled lab environment.

## Responsible use

Use INIDS only in systems and networks you own or are explicitly authorized to monitor. Start with the simulator. Do not use the demo event generator as evidence that a real scan, Modbus write, or attack occurred. Do not deploy this prototype in production OT/ICS environments or use it to make safety-critical decisions.

## Author

**Ayushman Raj**

- GitHub: <https://github.com/ayushmann79>

---

*INIDS is an educational prototype intended for learning about network telemetry, asset inventory, rule-based detection, API development, and security dashboards.*
# industrial-network-intrusion-detection
