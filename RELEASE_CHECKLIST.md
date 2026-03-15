# Release Checklist

## Pre-release
- [ ] Run tests: `python -m unittest discover -s tests -p "test_*.py"`
- [ ] Run smoke checks against local instance.
- [ ] Verify no secrets in repo (`rg` scan for tokens/passwords/private hosts).
- [ ] Confirm `.gitignore` excludes local/runtime artifacts.
- [ ] Ensure `.env.example` is up to date.
- [ ] Validate install/uninstall scripts on clean VM.
- [ ] Verify systemd service starts and survives reboot.
- [ ] Confirm docs are current (`README`, `INSTALL`, `CONFIGURATION`, `REQUIREMENTS`, `SECURITY`).
- [ ] Confirm license file exists and matches README.

## Release metadata
- [ ] Update `CHANGELOG.md` with release date and highlights.
- [ ] Tag release (e.g., `v1.0.0`).
- [ ] Add screenshot assets/placeholders.

## Post-release
- [ ] Open issue template for bugs/feature requests.
- [ ] Monitor first community install reports and patch quick-start friction.
