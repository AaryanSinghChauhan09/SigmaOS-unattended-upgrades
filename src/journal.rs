//! Append-only JSON-lines upgrade journal.
//!
//! One record per line:
//! `{"ts":...,"event":"...","pkg":"...","from":"...","to":"...","detail":"..."}`
//! Written atomically per record (open-append-write-close); readers
//! skip malformed lines rather than failing the whole journal.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Journal event kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Upgrade run started.
    RunStart,
    /// A package was selected for upgrade.
    Selected,
    /// A package was skipped (blacklist/origin/current).
    Skipped,
    /// apt-get download phase finished.
    Downloaded,
    /// apt-get install phase finished.
    Installed,
    /// Unused-dependency removal finished.
    Autoremove,
    /// Reboot required/triggered.
    Reboot,
    /// Run finished (ok or error detail).
    RunEnd,
}

impl Event {
    /// Stable string form.
    pub fn as_str(self) -> &'static str {
        match self {
            Event::RunStart => "run-start",
            Event::Selected => "selected",
            Event::Skipped => "skipped",
            Event::Downloaded => "downloaded",
            Event::Installed => "installed",
            Event::Autoremove => "autoremove",
            Event::Reboot => "reboot",
            Event::RunEnd => "run-end",
        }
    }
}

/// One journal record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Unix timestamp (seconds).
    pub ts: u64,
    /// Event kind.
    pub event: Event,
    /// Package name (empty for run-level events).
    pub pkg: String,
    /// Installed version ("" if n/a).
    pub from: String,
    /// Candidate/target version ("" if n/a).
    pub to: String,
    /// Free-form detail.
    pub detail: String,
}

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn unesc(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next()? {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'u' => {
                let hex: String = it.by_ref().take(4).collect();
                let cp = u32::from_str_radix(&hex, 16).ok()?;
                out.push(char::from_u32(cp)?);
            }
            _ => return None,
        }
    }
    Some(out)
}

fn field(line: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":");
    let pos = line.find(&needle)? + needle.len();
    let rest = &line[pos..];
    if rest.starts_with('"') {
        // Find closing unescaped quote.
        let bytes = rest.as_bytes();
        let mut i = 1;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'"' => return unesc(&rest[1..i]),
                _ => i += 1,
            }
        }
        None
    } else {
        let end = rest.find([',', '}']).unwrap_or(rest.len());
        rest[..end]
            .trim()
            .parse::<u64>()
            .ok()
            .map(|n| n.to_string())
            .or_else(|| Some(rest[..end].trim().to_string()))
    }
}

impl Record {
    /// Serialize to one JSON line (no trailing newline).
    pub fn to_line(&self) -> String {
        format!(
            "{{\"ts\":{},\"event\":\"{}\",\"pkg\":\"{}\",\"from\":\"{}\",\"to\":\"{}\",\"detail\":\"{}\"}}",
            self.ts,
            self.event.as_str(),
            esc(&self.pkg),
            esc(&self.from),
            esc(&self.to),
            esc(&self.detail),
        )
    }

    /// Parse one line; `None` on malformed input.
    pub fn parse(line: &str) -> Option<Self> {
        let line = line.trim();
        if !line.starts_with('{') || !line.ends_with('}') {
            return None;
        }
        let event = match field(line, "event")?.as_str() {
            "run-start" => Event::RunStart,
            "selected" => Event::Selected,
            "skipped" => Event::Skipped,
            "downloaded" => Event::Downloaded,
            "installed" => Event::Installed,
            "autoremove" => Event::Autoremove,
            "reboot" => Event::Reboot,
            "run-end" => Event::RunEnd,
            _ => return None,
        };
        Some(Record {
            ts: field(line, "ts")?.parse().ok()?,
            event,
            pkg: field(line, "pkg")?,
            from: field(line, "from")?,
            to: field(line, "to")?,
            detail: field(line, "detail")?,
        })
    }
}

/// Append-only journal bound to a path.
pub struct Journal {
    path: PathBuf,
}

impl Journal {
    /// Open (create parent dirs + file lazily on append).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Journal { path: path.into() }
    }

    /// Path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a record.
    pub fn append(&self, rec: &Record) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{}", rec.to_line())?;
        f.sync_data()
    }

    /// Read all well-formed records (malformed lines skipped).
    pub fn read(&self) -> std::io::Result<Vec<Record>> {
        match fs::read_to_string(&self.path) {
            Ok(t) => Ok(t.lines().filter_map(Record::parse).collect()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_roundtrip() {
        // Arrange
        let rec = Record {
            ts: 1700000000,
            event: Event::Installed,
            pkg: "openssl".into(),
            from: "1.0".into(),
            to: "1.1 \"sec\"".into(),
            detail: "line1\nline2".into(),
        };
        // Act
        let line = rec.to_line();
        let back = Record::parse(&line).unwrap();
        // Assert
        assert_eq!(rec, back);
    }

    #[test]
    fn malformed_lines_skipped() {
        // Arrange
        let dir = std::env::temp_dir().join(format!("uu-journal-{}", std::process::id()));
        let j = Journal::new(dir.join("j.jsonl"));
        j.append(&Record {
            ts: 1,
            event: Event::RunStart,
            pkg: String::new(),
            from: String::new(),
            to: String::new(),
            detail: String::new(),
        })
        .unwrap();
        std::fs::OpenOptions::new()
            .append(true)
            .open(j.path())
            .unwrap()
            .write_all(b"garbage\n{\"broken\":\n")
            .unwrap();
        // Act
        let recs = j.read().unwrap();
        // Assert
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].event, Event::RunStart);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
