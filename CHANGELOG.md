# Changelog

All notable changes to this project will be documented in this file.

## [1.0.0] - 2026-03-15
### Added
- Public release hardening pass for open-source distribution.
- Deterministic node correction precedence and correction management UI.
- Node override export/import endpoints.
- Linux install/uninstall scripts and health-check script.
- Systemd service template for clean server installs.
- New public documentation set:
  - `INSTALL.md`
  - `CONFIGURATION.md`
  - `REQUIREMENTS.md`
  - `SECURITY.md`
  - `RELEASE_CHECKLIST.md`
- `.env.example` and `*.example.json` config templates.

### Changed
- Sanitized default local CIDR values to generic RFC1918 ranges.
- Removed private deployment defaults from remote deploy/smoke scripts.
- Expanded `.gitignore` for local artifacts, DBs, logs, caches, and GeoIP data files.
- Updated `README.md` for community onboarding and release clarity.

### Security
- Removed default embedded MCP token from `mcp_config.json`.
- Added security/disclaimer guidance for defensive usage and operator responsibility.
