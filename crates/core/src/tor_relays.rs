//! Onionoo country-level relay metadata. This is infrastructure, never attack telemetry.
//! Country refers to the primary routing address, not every exit IP. No IPs are retained.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const HOST: &str = "onionoo.torproject.org";
pub const PATH: &str =
    "/details?type=relay&running=true&flag=Exit&fields=fingerprint,running,flags,country";
pub const SOURCE: &str = "https://metrics.torproject.org/onionoo.html";
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
pub const INTERVAL_MS: u64 = 60 * 60 * 1000;
pub const STALE_MS: u64 = 6 * INTERVAL_MS;
/// A publication time this far ahead is a wrong local clock, not a bad answer: kept, and shown as stale.
const MAX_AHEAD_MS: u64 = 24 * INTERVAL_MS;
/// The network has had over a thousand exit relays for years; far fewer means a broken answer.
const MIN_RELAYS: u32 = 100;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub by_country: BTreeMap<String, u32>,
    pub unknown: u32,
    pub total: u32,
    pub published_ms: u64,
    pub received_ms: u64,
    /// Last successful HTTP check; a 304 changes this, never the source publication date.
    pub checked_ms: u64,
}
impl Snapshot {
    pub fn stale(&self, now: u64) -> bool {
        self.published_ms == 0
            || self.published_ms > now
            || now.saturating_sub(self.published_ms) > STALE_MS
    }
    pub fn published_utc(&self) -> String {
        jiff::Timestamp::from_millisecond(self.published_ms as i64)
            .map(|t| t.strftime("%Y-%m-%d %H:%M UTC").to_string())
            .unwrap_or_else(|_| "unknown".into())
    }
}

/// Enabled overlay state; absent means off, including all cached markers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layer {
    pub snapshot: Option<Snapshot>,
    pub error: bool,
}

#[derive(Deserialize)]
struct Document {
    version: String,
    relays_published: String,
    #[serde(default)]
    relays_skipped: u64,
    #[serde(default)]
    relays_truncated: u64,
    relays: Vec<Relay>,
}
#[derive(Deserialize)]
struct Relay {
    fingerprint: String,
    running: bool,
    #[serde(default)]
    flags: Vec<String>,
    country: Option<String>,
}

/// A downloaded answer. One with implausibly few exit relays is an error, so that it never replaces good data.
pub fn parse(bytes: &[u8], now: u64) -> Result<Snapshot, &'static str> {
    read(bytes, now).and_then(|s| {
        if s.total < MIN_RELAYS {
            Err("implausibly few exit relays")
        } else {
            Ok(s)
        }
    })
}

fn read(bytes: &[u8], now: u64) -> Result<Snapshot, &'static str> {
    if bytes.len() > MAX_BYTES {
        return Err("response too large");
    }
    let doc: Document = serde_json::from_slice(bytes).map_err(|_| "invalid Onionoo JSON")?;
    let (major, minor) = doc
        .version
        .split_once('.')
        .ok_or("invalid protocol version")?;
    if major != "8" || minor.parse::<u32>().is_err() {
        return Err("unsupported Onionoo protocol");
    }
    if doc.relays.len() > 20_000 || doc.relays_skipped != 0 || doc.relays_truncated != 0 {
        return Err("incomplete or excessive relay response");
    }
    let published = jiff::civil::DateTime::strptime("%Y-%m-%d %H:%M:%S", &doc.relays_published)
        .ok()
        .and_then(|d| d.to_zoned_datetime(jiff::tz::TimeZone::UTC).ok())
        .and_then(|d| u64::try_from(d.timestamp().as_millisecond()).ok())
        .filter(|t| *t > 0 && *t <= now.saturating_add(MAX_AHEAD_MS))
        .ok_or("invalid source publication time")?;
    let mut out = Snapshot {
        published_ms: published,
        received_ms: now,
        checked_ms: now,
        ..Default::default()
    };
    let mut seen = BTreeSet::new();
    for r in doc.relays {
        if !r.running || !r.flags.iter().any(|f| f == "Exit") {
            continue;
        }
        if r.fingerprint.len() != 40 || !r.fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid relay fingerprint");
        }
        if !seen.insert(r.fingerprint.to_ascii_uppercase()) {
            continue;
        }
        out.total += 1;
        match r.country.filter(|c| {
            c.len() == 2
                && c.bytes().all(|b| b.is_ascii_alphabetic())
                && !c.eq_ignore_ascii_case("xz")
        }) {
            Some(c) => *out.by_country.entry(c.to_ascii_uppercase()).or_default() += 1,
            None => out.unknown += 1,
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"version":"8.3","relays_published":"2026-01-01 00:00:00","relays":[
            {"fingerprint":"A".repeat(40),"running":true,"flags":["Exit"],"country":"de","exit_addresses":["1.1.1.1","8.8.8.8"]},
            {"fingerprint":"a".repeat(40),"running":true,"flags":["Exit"],"country":"de"},
            {"fingerprint":"B".repeat(40),"running":true,"flags":["Exit"]},
            {"fingerprint":"C".repeat(40),"running":false,"flags":["Exit"],"country":"us"},
            {"fingerprint":"D".repeat(40),"running":true,"flags":["Guard"],"country":"us"}
        ]})).unwrap()
    }
    #[test]
    fn counts_relays_not_exit_ips_and_never_invents_locations() {
        let s = read(&fixture(), 1_767_225_600_000).unwrap();
        assert_eq!((s.total, s.unknown, s.by_country["DE"]), (2, 1, 1));
        assert_eq!(s.by_country.len(), 1);
        assert!(!s.stale(s.published_ms + STALE_MS));
        assert!(s.stale(s.published_ms + STALE_MS + 1));
        assert!(s.stale(s.published_ms - 1));
    }
    #[test]
    fn a_slow_local_clock_keeps_the_data_and_marks_it_stale() {
        let now = 1_767_225_600_000 - 2 * INTERVAL_MS;
        assert!(read(&fixture(), now).unwrap().stale(now));
        let days_off = 1_767_225_600_000 - MAX_AHEAD_MS - 1;
        assert!(read(&fixture(), days_off).is_err());
    }
    #[test]
    fn an_empty_or_tiny_answer_is_an_error() {
        let now = 1_767_225_600_000;
        let few = "implausibly few exit relays";
        assert_eq!(parse(&fixture(), now), Err(few));
        let empty = br#"{"version":"8.0","relays_published":"2026-01-01 00:00:00","relays":[]}"#;
        assert_eq!(parse(empty, now), Err(few));
    }
    #[test]
    fn rejects_bad_protocol_partial_data_time_and_size() {
        let doc: serde_json::Value = serde_json::from_slice(&fixture()).unwrap();
        for (k, v) in [
            ("version", serde_json::json!("9.0")),
            ("relays_truncated", serde_json::json!(1)),
            ("relays_published", serde_json::json!("bad")),
        ] {
            let mut d = doc.clone();
            d[k] = v;
            assert!(read(&serde_json::to_vec(&d).unwrap(), 1_767_225_600_000).is_err());
        }
        assert!(parse(&vec![b' '; MAX_BYTES + 1], 1_767_225_600_000).is_err());
        assert!(read(&fixture(), 1).is_err());
        assert!(parse(b"{", 1_767_225_600_000).is_err());
    }
}
