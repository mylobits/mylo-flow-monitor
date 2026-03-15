# Mylo Flow Monitor

Real-time NetFlow v9 monitoring with live topology visualization, traffic analytics, replay, and optional node correction metadata.

## What It Does
- Receives NetFlow v9 datagrams over UDP.
- Parses templates/records and enriches IP context (GeoIP + optional intel).
- Stores flow records in SQLite for replay and analytics.
- Streams live events to a web dashboard via Socket.IO.
- Builds topology automatically from observed traffic.

## Key Features
- Live flow console + timeline replay.
- Flow diagram and IP-based/interface-based topology modes.
- Node correction layer (optional): rename/retype/zone/notes/hidden.
- Alerting and suspicious-traffic analytics.
- MCP/API endpoints for integrations and automation.

## Architecture Summary
- Backend: Flask + Flask-SocketIO (`threading` mode).
- Parser: custom NetFlow v9 parser (`netflow_v9.py`).
- Storage: SQLite (`storage.py`) + async write queue.
- Services: modular engines under `mylo_app/`.
- Frontend: `templates/index.html` + `static/css` + `static/js`.

## Screenshots
- Add screenshots under `docs/screenshots/` and reference them here.

## Quick Install (Linux)
```bash
sudo bash scripts/install_linux.sh
```

## Quick Start
1. Copy env template and edit if needed:
```bash
cp .env.example .env
```
2. Ensure GeoIP DB exists at `geoip/GeoLite2-City.mmdb` (or adjust `MYLO_GEOIP_PATH`).
3. Run locally:
```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
python app.py
```
4. Open `http://localhost:5000`.

## Minimal Configuration
- Required:
  - NetFlow exporter sending v9 to `MYLO_NETFLOW_PORT` (default `2056`).
  - GeoLite2 City DB file path.
- Optional:
  - `MYLO_LOCAL_CIDRS` for local/internal classification.
  - Threat-intel/webhook/MCP config JSON files.

## Topology Discovery
- Default behavior is automatic discovery from observed flows.
- Topology graph supports interface-centric and IP-centric views.
- No manual topology map file is required.

## Node Correction Feature
- Corrections are optional metadata stored in DB (`node_overrides`).
- Raw detected identity is preserved.
- Override precedence is deterministic:
  - `node/interface > ip/destination > subnet > detected`
- Stable keys:
  - `exporter:<ip>:if:<index>`
  - `ip:<address>`
  - `subnet:<cidr>`
  - `asn:<number>`

## Limitations
- NetFlow v9 templates vary by exporter/vendor.
- Accuracy depends on exporter fields and network design.
- GeoIP/intel signals are best-effort and may be incomplete.

## Install / Run / Debug / Test Entrypoints
- Install service: `scripts/install_linux.sh`
- Uninstall service: `scripts/uninstall_linux.sh`
- Health check: `scripts/healthcheck.sh`
- Run app: `python app.py`
- Local smoke: `python scripts/smoke_endpoints.py`
- Tests: `python -m unittest discover -s tests -p "test_*.py"`

## Credits
- Project: Mylo Flow Monitor
- Maintainers and contributors: see repository history and pull requests.
- Third-party data/services may require their own terms/licenses (e.g., GeoLite2, threat-intel providers).

## License Recommendation (Short Note)
Recommended: **Apache-2.0**.
- Pros: permissive, allows commercial/community use, modifications, redistribution, and includes patent grant + warranty disclaimer.
- Tradeoff: slightly longer legal text/notice requirements than MIT.

## Disclaimer
This software is provided for defensive monitoring and observability. Operators are responsible for lawful and ethical use in their environment.

## Contributing
Contributions are welcome. Please open an issue/PR with clear reproduction steps, expected behavior, and test notes.

See also:
- [INSTALL.md](INSTALL.md)
- [CONFIGURATION.md](CONFIGURATION.md)
- [REQUIREMENTS.md](REQUIREMENTS.md)
- [SECURITY.md](SECURITY.md)
- [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)
