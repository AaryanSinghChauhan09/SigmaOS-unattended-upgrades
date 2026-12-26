# SigmaOS-unattended-upgrades

Unattended security-upgrade daemon for SigmaOS — inspired by Debian's
`unattended-upgrades` and `APT::Periodic` machinery.

It decides **which pending package upgrades may install without a
human**, applies them through `apt-get` in two phases (download-only,
then `--only-upgrade` install), and records every decision in an
append-only JSONL journal.

## How it works

1. **Discovery** — `apt-get -s upgrade` (simulation, read-only) lists
   pending upgrades; `apt-cache policy <pkg>` supplies the candidate's
   origin metadata (`o=`/`a=`/`l=` release fields + site URI).
2. **Policy** — a package upgrades only when its candidate origin
   matches an `Allowed-Origins` pattern **and** its name is not in
   `Package-Blacklist`. Everything else is journaled as skipped.
   Security-labelled origins (`*-Security`) are allowed by default;
   main-archive upgrades require an explicit pattern.
3. **Execution** — `apt-get -y --download-only --only-upgrade install`
   then `apt-get -y --only-upgrade install`, optional
   `Remove-Unused-Dependencies` autoremove, and a
   `/var/run/reboot-required` check when `Automatic-Reboot` is set.

## Configuration

`/etc/sigmaos/unattended-upgrades.conf` (falls back to
`/etc/apt/apt.conf.d/50unattended-upgrades`). Both single-line and
block list forms are supported:

```apt-conf
Unattended-Upgrade::Allowed-Origins {
    "${distro_id}:${distro_codename}-security";
    "origin=Debian,codename=${distro_codename},label=Debian-Security";
};
Unattended-Upgrade::Package-Blacklist "libc6", "openssl";
Unattended-Upgrade::Automatic-Reboot "false";
Unattended-Upgrade::Remove-Unused-Dependencies "true";
```

`${distro_id}` / `${distro_codename}` are substituted from
`/etc/os-release` (overridable with `--distro-id`/`--codename`).
Origin entries accept `origin:codename` shorthand or
`o=/a=/l=/s=` key=value comma form.

## CLI

```
sigmaos-unattended-upgrades check    # evaluate + print plan (read-only)
sigmaos-unattended-upgrades run      # same, but journals (dry-run)
sigmaos-unattended-upgrades run --apply   # execute apt phases for real
sigmaos-unattended-upgrades status   # journal summary
sigmaos-unattended-upgrades journal  # raw journal dump
```

`run` is **dry-run by default** — `--apply` is required to touch dpkg
state. `--json` emits machine-readable plans; `--static-cand` injects
candidates for offline testing.

- Floating codenames (`stable`/`testing`/`unstable`/`sid`) in Allowed-Origins patterns are rejected — patterns must pin named suites.
- Kernel-package upgrades count toward reboot requirements alongside `/var/run/reboot-required`.

## Safety properties

- Fail-closed: malformed config entries are fatal; unknown keys warn.
- Allow-list only: nothing installs unless its origin matches.
- Blacklist globs (`*`, `?`) exclude packages even from allowed origins.
- Journal is append-only, fsynced per record, tolerant of corrupt lines.
- No `unsafe` code; all apt interaction goes through injectable
  `Runner`/`UpgradeSource` traits (fully unit-testable offline).

## Development

```sh
cargo build
cargo test
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

35 tests: config parsing (both list forms), origin/pattern matching,
upgrade planning decisions, journal round-trip, phased apt execution
via `FakeRunner`, and CLI integration.

## License

GPL-3.0-or-later — SigmaOS project.

## See Also

- [SigmaOS](https://github.com/AaryanSinghChauhan09/SigmaOS) — fleet connector & registry
- [SigmaOS-meta](https://github.com/AaryanSinghChauhan09/SigmaOS-meta) — fleet status & agent guide
- [SigmaOS-ISO](https://github.com/AaryanSinghChauhan09/SigmaOS-ISO) — bootable images + installers

## Depends on

- [SigmaOS-apt](https://github.com/AaryanSinghChauhan09/SigmaOS-apt) — declared dependency
