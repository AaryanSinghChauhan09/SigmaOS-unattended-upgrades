//! `50unattended-upgrades`-style configuration model.
//!
//! Supports the subset that drives upgrade decisions:
//! `Unattended-Upgrade::Allowed-Origins`, `Package-Blacklist`,
//! `Automatic-Reboot`, `Automatic-Reboot-WithUsers`,
//! `Remove-Unused-Dependencies`, `Download-Only`, `SyslogEnable`,
//! in both `Key "a", "b";` and `Key { "a"; "b"; };` forms.
//! Unknown keys warn, never fail.

use std::fs;
use std::path::{Path, PathBuf};

/// One `origin=...,codename=...,label=...` allow pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginPattern {
    /// `origin` field matcher (exact or glob with `*`).
    pub origin: Option<String>,
    /// `codename`/`suite` matcher.
    pub codename: Option<String>,
    /// `label` matcher.
    pub label: Option<String>,
    /// `site` matcher (mirror host).
    pub site: Option<String>,
    /// `archive` matcher alias.
    pub archive: Option<String>,
}

/// Floating suite names are forbidden in security origins — a
/// pattern like `codename=stable` silently follows whatever the mirror
/// currently serves, defeating the allow-list's pinning purpose.
fn reject_floating_codename(field: &str, v: &str) -> Result<(), String> {
    let bare = v.trim_matches(|c| c == '"' || c == '\'' || c == ';').trim();
    // Only reject literal floating names — globs and ${} vars exempt.
    if bare.contains('*') || bare.contains('?') || bare.contains("${") {
        return Ok(());
    }
    if matches!(bare, "stable" | "testing" | "unstable" | "sid") {
        return Err(format!("floating codename '{bare}' forbidden in {field}"));
    }
    Ok(())
}

impl OriginPattern {
    /// Parse an Allowed-Origins entry. Two grammars are accepted:
    /// `origin=Debian,codename=trixie,label=Debian-Security` (key=value)
    /// and the shorthand `Debian:trixie-security` (origin:codename).
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        let mut p = OriginPattern {
            origin: None,
            codename: None,
            label: None,
            site: None,
            archive: None,
        };
        if !text.contains('=') {
            // Colon shorthand: "origin:codename".
            let Some((o, c)) = text.split_once(':') else {
                return Err(format!("bad origin entry '{text}'"));
            };
            if o.trim().is_empty() || c.trim().is_empty() {
                return Err(format!("bad origin entry '{text}'"));
            }
            p.origin = Some(o.trim().to_string());
            reject_floating_codename("codename", c.trim())?;
            p.codename = Some(c.trim().to_string());
            return Ok(p);
        }
        for part in text.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let Some((k, v)) = part.split_once('=') else {
                return Err(format!("bad origin pattern segment '{part}'"));
            };
            let v = v.trim().to_string();
            match k.trim() {
                "origin" | "o" => p.origin = Some(v),
                "codename" | "suite" | "a" => {
                    reject_floating_codename("codename", &v)?;
                    p.codename = Some(v)
                }
                "archive" => {
                    reject_floating_codename("archive", &v)?;
                    p.archive = Some(v)
                }
                "label" | "l" => p.label = Some(v),
                "site" | "s" => p.site = Some(v),
                other => return Err(format!("unknown origin key '{other}'")),
            }
        }
        if p.origin.is_none()
            && p.codename.is_none()
            && p.archive.is_none()
            && p.label.is_none()
            && p.site.is_none()
        {
            return Err("origin pattern has no matchers".to_string());
        }
        Ok(p)
    }
}

/// Daemon configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// Origin patterns whose updates may install unattended.
    pub allowed_origins: Vec<OriginPattern>,
    /// Package-name globs never upgraded.
    pub package_blacklist: Vec<String>,
    /// Reboot automatically when required.
    pub automatic_reboot: bool,
    /// Reboot even with logged-in users.
    pub reboot_with_users: bool,
    /// Remove newly-unused dependencies after upgrade.
    pub remove_unused_deps: bool,
    /// Only download, never install.
    pub download_only: bool,
    /// Enable syslog-style stderr logging.
    pub syslog_enable: bool,
    /// Install upgrades one package at a time so interruption is safe.
    pub minimal_steps: bool,
    /// Optional recipient address for upgrade/error reports.
    pub mail: Option<String>,
    /// Send mail only when an error occurs (default true).
    pub mail_only_on_error: bool,
    /// Extra apt options appended verbatim.
    pub apt_options: Vec<String>,
    /// Parse warnings.
    pub warnings: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            allowed_origins: vec![OriginPattern {
                origin: None,
                codename: None,
                label: Some("*ecurity*".to_string()),
                site: None,
                archive: None,
            }],
            package_blacklist: Vec::new(),
            automatic_reboot: false,
            reboot_with_users: false,
            remove_unused_deps: false,
            download_only: false,
            syslog_enable: true,
            minimal_steps: true,
            mail: None,
            mail_only_on_error: true,
            apt_options: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

/// Errors loading config.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// I/O failure.
    #[error("cannot read config {path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Source.
        source: std::io::Error,
    },
    /// Malformed origin pattern.
    #[error("bad Allowed-Origins entry '{entry}': {reason}")]
    BadOrigin {
        /// Raw entry.
        entry: String,
        /// Reason.
        reason: String,
    },
}

fn bool_token(v: &str) -> &str {
    v.trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == ';')
        .trim()
}

fn parse_bool(v: &str) -> Option<bool> {
    match bool_token(v).to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Collect entries for keys that may appear as `Key "a", "b";` or
/// `Key { "a"; "b"; };` spanning multiple lines.
fn collect_entries(lines: &[&str], start: usize) -> (Vec<String>, usize) {
    let mut entries = Vec::new();
    let mut i = start;
    let mut in_block = false;
    // The remainder of the first line after the key.
    let first = lines[start];
    let mut rest = first;
    if let Some(pos) = first.find(char::is_whitespace) {
        rest = &first[pos..];
    }
    loop {
        // Extract all quoted strings on this line.
        let mut j = 0;
        let bytes = rest.as_bytes();
        while j < bytes.len() {
            let c = bytes[j] as char;
            if c == '"' || c == '\'' {
                let quote = c;
                if let Some(end) = rest[j + 1..].find(quote) {
                    entries.push(rest[j + 1..j + 1 + end].to_string());
                    j += end + 2;
                    continue;
                }
            }
            j += 1;
        }
        if rest.contains('{') {
            in_block = true;
        }
        if rest.contains('}') {
            break;
        }
        // Single-line form ends at the first ';' outside a block.
        if !in_block && rest.trim_end().ends_with(';') {
            break;
        }
        i += 1;
        if i >= lines.len() {
            break;
        }
        rest = lines[i];
    }
    (entries, i)
}

/// Parse config text.
pub fn parse_config(text: &str) -> Result<Config, ConfigError> {
    let mut cfg = Config::default();
    let raw_lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i < raw_lines.len() {
        let line = raw_lines[i].trim();
        i += 1;
        if line.is_empty() || line.starts_with("//") || line.starts_with('#') {
            continue;
        }
        let Some((key, _)) = line.split_once(char::is_whitespace) else {
            // Could be a bare continuation — skip.
            continue;
        };
        match key {
            "Unattended-Upgrade::Allowed-Origins" => {
                cfg.allowed_origins.clear();
                // Re-scan from this line for entries.
                let (entries, consumed) = collect_entries(&raw_lines, i - 1);
                i = consumed + 1;
                for entry in entries {
                    // Entries may be "origin=...,label=..." already
                    // unquoted, or still quoted fragments.
                    let entry = entry.trim().trim_end_matches(';').trim();
                    if entry.is_empty() {
                        continue;
                    }
                    match OriginPattern::parse(entry) {
                        Ok(p) => cfg.allowed_origins.push(p),
                        Err(reason) => {
                            return Err(ConfigError::BadOrigin {
                                entry: entry.to_string(),
                                reason,
                            });
                        }
                    }
                }
            }
            "Unattended-Upgrade::Package-Blacklist" => {
                let (entries, consumed) = collect_entries(&raw_lines, i - 1);
                i = consumed + 1;
                cfg.package_blacklist = entries
                    .iter()
                    .map(|e| e.trim().trim_end_matches(';').trim().to_string())
                    .filter(|e| !e.is_empty())
                    .collect();
            }
            "Unattended-Upgrade::Automatic-Reboot" => {
                let v = line.split_whitespace().nth(1).unwrap_or("");
                cfg.automatic_reboot = parse_bool(v).unwrap_or(false);
            }
            "Unattended-Upgrade::Automatic-Reboot-WithUsers" => {
                let v = line.split_whitespace().nth(1).unwrap_or("");
                cfg.reboot_with_users = parse_bool(v).unwrap_or(false);
            }
            "Unattended-Upgrade::Remove-Unused-Dependencies" => {
                let v = line.split_whitespace().nth(1).unwrap_or("");
                cfg.remove_unused_deps = parse_bool(v).unwrap_or(false);
            }
            "Unattended-Upgrade::Download-Only" => {
                let v = line.split_whitespace().nth(1).unwrap_or("");
                cfg.download_only = parse_bool(v).unwrap_or(false);
            }
            "Unattended-Upgrade::SyslogEnable" => {
                let v = line.split_whitespace().nth(1).unwrap_or("");
                cfg.syslog_enable = parse_bool(v).unwrap_or(false);
            }
            "Unattended-Upgrade::MinimalSteps" => {
                let v = line.split_whitespace().nth(1).unwrap_or("");
                cfg.minimal_steps = parse_bool(v).unwrap_or(true);
            }
            "Unattended-Upgrade::Mail" => {
                let v = line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .trim_end_matches(';')
                    .trim_matches('"')
                    .trim();
                cfg.mail = if v.is_empty() {
                    None
                } else {
                    Some(v.to_string())
                };
            }
            "Unattended-Upgrade::MailOnlyOnError" => {
                let v = line.split_whitespace().nth(1).unwrap_or("");
                cfg.mail_only_on_error = parse_bool(v).unwrap_or(true);
            }
            "APT::Periodic::Unattended-Upgrade" | "Unattended-Upgrade::InstallOnShutdown" => {
                // Acknowledged; no behavioral change in this component.
            }
            _ => cfg
                .warnings
                .push(format!("unknown config key '{key}' ignored")),
        }
    }
    Ok(cfg)
}

/// Load config; missing file → defaults.
pub fn load_config(path: &Path) -> Result<Config, ConfigError> {
    match fs::read_to_string(path) {
        Ok(t) => parse_config(&t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
        Err(source) => Err(ConfigError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Substitute `${distro_id}` / `${distro_codename}` style vars.
pub fn subst_vars(pattern: &str, distro_id: &str, codename: &str) -> String {
    pattern
        .replace("${distro_id}", distro_id)
        .replace("${distro_codename}", codename)
        .replace("${raw_codename}", codename)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_single_line_origins() {
        // Arrange
        let text = "Unattended-Upgrade::Allowed-Origins \"origin=Debian,label=Debian-Security\", \"origin=Debian,codename=trixie\";\nUnattended-Upgrade::Package-Blacklist \"libc6\", \"openssl\";\nUnattended-Upgrade::Automatic-Reboot \"true\";\n";
        // Act
        let c = parse_config(text).unwrap();
        // Assert
        assert_eq!(c.allowed_origins.len(), 2);
        assert_eq!(
            c.allowed_origins[0].label.as_deref(),
            Some("Debian-Security")
        );
        assert_eq!(c.package_blacklist, vec!["libc6", "openssl"]);
        assert!(c.automatic_reboot);
    }

    #[test]
    fn colon_shorthand_origin() {
        // Arrange / Act
        let p = OriginPattern::parse("${distro_id}:${distro_codename}-security").unwrap();
        // Assert
        assert_eq!(p.origin.as_deref(), Some("${distro_id}"));
        assert_eq!(p.codename.as_deref(), Some("${distro_codename}-security"));
        assert!(OriginPattern::parse("noequalsign").is_err());
    }

    #[test]
    fn parse_block_form_origins() {
        // Arrange — real 50unattended-upgrades block syntax.
        let text = "Unattended-Upgrade::Allowed-Origins {\n    \"origin=Debian,label=Debian-Security\";\n    \"origin=Debian,codename=${distro_codename}\";\n};\n";
        // Act
        let c = parse_config(text).unwrap();
        // Assert
        assert_eq!(c.allowed_origins.len(), 2);
        assert_eq!(
            c.allowed_origins[1].codename.as_deref(),
            Some("${distro_codename}")
        );
    }

    #[test]
    fn default_config_has_security_label_origin() {
        // Arrange / Act
        let c = Config::default();
        // Assert
        assert_eq!(c.allowed_origins.len(), 1);
        assert_eq!(c.allowed_origins[0].label.as_deref(), Some("*ecurity*"));
        assert!(!c.automatic_reboot);
    }

    #[test]
    fn bad_origin_entry_is_fatal() {
        // Arrange
        let text = "Unattended-Upgrade::Allowed-Origins \"bogus\";\n";
        // Act
        let r = parse_config(text);
        // Assert
        assert!(matches!(r, Err(ConfigError::BadOrigin { .. })));
    }

    #[test]
    fn floating_codename_rejected() {
        // Arrange / Act / Assert
        assert!(OriginPattern::parse("origin=Debian,codename=stable").is_err());
        assert!(OriginPattern::parse("Debian:testing").is_err());
        assert!(OriginPattern::parse("origin=Debian,codename=trixie").is_ok());
        assert!(OriginPattern::parse("origin=Debian,codename=${distro_codename}").is_ok());
    }

    #[test]
    fn subst_vars_expands() {
        // Arrange / Act / Assert
        assert_eq!(
            subst_vars(
                "origin=${distro_id},codename=${distro_codename}",
                "Debian",
                "trixie"
            ),
            "origin=Debian,codename=trixie"
        );
    }
}
