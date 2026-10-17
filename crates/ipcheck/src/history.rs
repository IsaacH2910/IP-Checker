//! Lookup history persistence (JSON file in the repo by default).

use crate::geo::GeoData;
use crate::output::{say, section};
use serde::{Deserialize, Serialize};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const HISTORY_NAME: &str = ".ipchecker_history.json";
const HISTORY_MAX: usize = 500;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub time: String,
    pub target: String,
    pub ip: String,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub isp: String,
}

fn now_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Local-ish YYYY-MM-DD HH:MM:SS without chrono dependency: use UTC.
    let days = secs / 86400;
    let tod = secs % 86400;
    let (y, m, d) = civil_from_days(days as i64);
    let hh = tod / 3600;
    let mm = (tod % 3600) / 60;
    let ss = tod % 60;
    format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
}

/// Howard Hinnant civil_from_days (proleptic Gregorian).
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as i32, m as u32, d as u32)
}

pub fn history_path() -> PathBuf {
    if let Ok(p) = env::var("IPCHECK_HISTORY") {
        return PathBuf::from(p);
    }
    // Walk up from this crate's manifest dir (compile-time) toward monorepo root.
    let mut cur = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for _ in 0..6 {
        let parent = match cur.parent() {
            Some(p) => p.to_path_buf(),
            None => break,
        };
        if parent.join("Cargo.toml").is_file() && parent.join("pyproject.toml").is_file() {
            return parent.join(HISTORY_NAME);
        }
        cur = parent;
    }
    env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(HISTORY_NAME)
}

fn load_items(path: &Path) -> Vec<HistoryEntry> {
    match fs::read_to_string(path) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

pub fn history_add(target: &str, ip: &str, geo: Option<&GeoData>) {
    let path = history_path();
    let mut items = load_items(&path);
    items.push(HistoryEntry {
        time: now_stamp(),
        target: target.to_string(),
        ip: ip.to_string(),
        country: geo
            .and_then(|g| g.country_code.clone())
            .unwrap_or_default(),
        isp: geo.and_then(|g| g.isp.clone()).unwrap_or_default(),
    });
    if items.len() > HISTORY_MAX {
        items = items.split_off(items.len() - HISTORY_MAX);
    }
    if let Ok(body) = serde_json::to_string_pretty(&items) {
        let _ = fs::write(&path, body + "\n");
    }
}

pub fn cmd_history(n: usize, clear: bool) {
    let path = history_path();
    if clear {
        match fs::remove_file(&path) {
            Ok(()) => say(format!("History cleared ({}).", path.display())),
            Err(_) => say("No history to clear."),
        }
        return;
    }
    let items = load_items(&path);
    if items.is_empty() {
        say(format!("No history yet (will write to {}).", path.display()));
        return;
    }
    let show = n.min(items.len());
    section(&format!("History (last {show} of {})", items.len()));
    say(format!("  file: {}", path.display()));
    for it in items.iter().rev().take(show) {
        say(format!(
            "  {:19}  {:<28} {:<40} {:<3} {}",
            it.time, it.target, it.ip, it.country, it.isp
        ));
    }
}
