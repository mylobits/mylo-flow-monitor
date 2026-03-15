# Refactor Phases (Executed)

## Phase 0 - Baseline and Contract
- Defined critical payload fields in `mylo_app/contracts.py`.
- Added endpoint smoke script `scripts/smoke_endpoints.py`.

## Phase 1 - Backend Modularization
- Extracted NetFlow ingest + enrich + emit pipeline into `mylo_app/services/ingestion.py`.
- `app.py` now delegates collector loops to `NetflowIngestionService`.

## Phase 2 - Frontend Modularization
- Extracted dashboard CSS to `static/css/dashboard.css`.
- Extracted dashboard JS to `static/js/dashboard.js`.
- `templates/index.html` is now a shell that references static assets.

## Phase 3 - Quality Guardrails
- Added unit tests:
  - `tests/test_storage_utils.py`
  - `tests/test_netflow_parser.py`
- Tests pass with `python -m unittest discover -s tests -p "test_*.py"`.
