# SigmaOS-unattended-upgrades — Status, Connections & AI Agent Rules

> **Last Inspected:** 2026-12-25 · **License:** `GPL-3.0-or-later` · **Maturity:** `Beta`

## 1. Current Working Status

- **Description:** Unattended security-upgrade daemon — apt origin/pattern allow-lists, phased apt-get download+install, dry-run default, JSONL upgrade journal
- **Category / Domain:** `system` (Package Management & Distro Parity)
- **Primary Language:** `Rust` · **Source Files:** 6 (2000 non-empty LOC) · **Dedicated Test Files:** 1
- **Rust Safety Guard (`#![forbid(unsafe_code)]`):** Yes

## 2. Connections

- **Provides:** `unattended-upgrades`, `security-updates`, `auto-upgrade`
- **Depends On:** `SigmaOS-apt`

## 3. AI Agent Rules & Competitor Parity

- Read `.agents/skills/sigmaos-unattended-upgrades-maintenance/SKILL.md` before making changes.
- **Comparable Open-Source OS Benchmarks:** Arch pacman/libalpm + AUR, Debian trixie dpkg/apt/deb822/sbuild/lintian/piuparts/autopkgtest, LMDE/Mint apt-mint, NixOS declarative manifests, Fedora dnf, openSUSE zypper, FreeBSD pkg.
- Follow SigmaOS engineering standards: no stubs, SigmaOS identity only, single `main` branch, zero hardcoded secrets, AAA + FIRST tests.

<!-- sigmaos-whats-next:begin -->

## What's next

- **Declared maturity:** `Beta`
- **Next milestone:** systemd/cron timer unit, mail-on-error reporting, phased upgrades (MinimalSteps), apt-history candidate feed
- **Test evidence:** cargo test: 35 tests (27 lib + 8 integration); fmt/clippy clean; CLI e2e verified vs real apt-get/apt-cache (0 pending upgrades, clean plan)
- Declared next milestone: systemd/cron timer unit, mail-on-error reporting, phased upgrades (MinimalSteps), apt-history candidate feed
- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

<!-- sigmaos-whats-next:end -->
