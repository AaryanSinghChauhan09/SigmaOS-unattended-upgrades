# SigmaOS-unattended-upgrades

Automated security upgrade scheduler and `Origins-Pattern` validator for SigmaOS (`trixie-security`, `trixie-sigmaos-security`).

- Validates `Origins-Pattern` rules (rejecting floating `stable`/`testing`/`unstable` codenames), enforces blacklists, and defaults `automatic_reboot = false`.
- Provides `--dry-run`, `--check-origin`, and `--json` CLI reporting.
- `#![forbid(unsafe_code)]`, `GPL-3.0-or-later`.
