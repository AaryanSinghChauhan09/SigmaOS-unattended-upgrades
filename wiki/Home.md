# SigmaOS-unattended-upgrades

Automated security upgrade scheduler and `Origins-Pattern` validator for SigmaOS.

## Architecture
- `src/lib.rs`: `parse_origin_pattern`, `matches_origin`, `select_upgrades`, `UpgradePolicy`.
- `src/main.rs`: `sigmaos-unattended-upgrades` CLI (`--dry-run`, `--check-origin`, `--json`).
- `tests/unattended_tests.rs`: 2 AAA integration tests.
