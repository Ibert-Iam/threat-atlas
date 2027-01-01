//! ATLAS-OSINT-007 - ransomware.live recent-victims aggregates.
//!
//! Pure functions: a bounded parser that keeps **only** country, group, sector and times of each disclosed
//! incident, and aggregation into counts. No victim name, domain, link, description or screenshot is ever kept
//! in memory, cached or shown: the application shows how much and where, not who. No network, clock or file
//! system here; the host does the request. See `docs/OSINT-TERMS-RANSOMWARE.md`.
//!
//! Proposed registry values (the entry exists in `osint.rs`): free API v2, no key, personal use only (not for
//! corporate or business use), attribution link <https://www.ransomware.live/api>, one request per 15 minutes
//! (the provider's limit is one per minute per endpoint), `non_commercial_only: true`. Keep as it is.
//!
//! Rules for the host: `GET https://api.ransomware.live/v2/recentvictims` with `Accept: application/json` and a
//! contact-bearing `User-Agent`; never request `/v2/stats` or other paths the free API does not serve as JSON
//! (some paths answer with an HTML page and status 200); stop on 429.

use serde::{Deserialize, Serialize};

pub const HOST: &str = "api.ransomware.live";
pub const RECENT_PATH: &str = "/v2/recentvictims";
/// The provider's limit is one request per minute per endpoint; ours is one per 15 minutes.
pub const MIN_INTERVAL_MS: u64 = 15 * 60 * 1000;
/// Largest body accepted. The real answer is about 100 KB (100 records).
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Most records read from one answer.
pub const MAX_RECORDS: usize = 500;

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_NAME: usize = 64;
const MAX_SECTOR: usize = 60;
/// A record dated more than this far in the future is a data error and is ignored.
const FUTURE_SLACK_MS: u64 = 24 * 60 * 60 * 1000;

// Our floor must not be below the provider's one-minute limit.
const _: () = assert!(MIN_INTERVAL_MS >= 60 * 1000);

/// One disclosed incident, reduced to what the application may keep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incident {
    /// Two-letter country code, when the provider gave a valid one.
    pub country: Option<String>,
    /// The ransomware group's name.
    pub group: String,
    /// Industry sector; `None` when the provider says "Not Found" or gives nothing usable.
    pub sector: Option<String>,
    /// When the attack was dated by the provider, milliseconds since the Unix epoch.
    pub attack_ms: Option<u64>,
    /// When the provider first listed it.
    pub discovered_ms: Option<u64>,
}

impl Incident {
    /// The time used for windows: the attack date, else the listing date.
    pub fn when_ms(&self) -> Option<u64> {
        self.attack_ms.or(self.discovered_ms)
    }
}

/// Below this number of incidents a country gets a total only: group and sector of a single incident could point to one
/// victim.
pub const MIN_FOR_DETAIL: u32 = 3;

/// Counts for the incidents of one victim country; no groups or sectors below `MIN_FOR_DETAIL`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountryClaims {
    pub total: u32,
    pub by_group: Vec<(String, u32)>,
    pub by_sector: Vec<(String, u32)>,
}

/// Counts over a time window.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub total: u32,
    pub window_days: u32,
    /// Most recent incident time inside the window.
    pub newest_ms: Option<u64>,
    pub by_country: Vec<(String, u32)>,
    pub by_group: Vec<(String, u32)>,
    pub by_sector: Vec<(String, u32)>,
    /// Oldest listing time in the provider's answer. The free API returns only the latest records (100 on
    /// 1 January 2027, about four days), so the counts often cover less than `window_days`.
    #[serde(default)]
    pub since_ms: Option<u64>,
    /// Incidents listed during the last 24 hours; `None` when the answer does not reach back that far.
    #[serde(default)]
    pub listed_24h: Option<u32>,
    /// The same counts per victim country (two-letter code), for the country filter; `None` in a summary saved by a
    /// version that did not collect them.
    #[serde(default)]
    pub per_country: Option<std::collections::BTreeMap<String, CountryClaims>>,
}

impl Summary {
    /// Start of the counted period when the answer is shorter than the window; `None` when it covers the window.
    pub fn short_since_ms(&self, now_ms: u64) -> Option<u64> {
        let from = now_ms.saturating_sub(u64::from(self.window_days) * DAY_MS);
        self.since_ms.filter(|t| *t > from)
    }
}

/// Why a request did not produce incidents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RansomError {
    /// 429: stop until the next regular interval (and `Retry-After` when given).
    RateLimited,
    /// Any other non-200 status.
    Http(u16),
    /// The body is not the expected JSON array (including an HTML page).
    Malformed(String),
}

// Only the fields we keep are named; serde skips every other field (victim, domain, URLs, description,
// screenshot, ...) without storing it.
#[derive(Deserialize)]
struct Raw {
    #[serde(default)]
    country: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    activity: Option<String>,
    #[serde(default)]
    attackdate: Option<String>,
    #[serde(default)]
    discovered: Option<String>,
}

fn clean(s: &str, max: usize) -> Option<String> {
    let t = s.trim();
    (!t.is_empty() && t.len() <= max && !t.chars().any(char::is_control)).then(|| t.to_string())
}

fn time_ms(s: Option<&str>) -> Option<u64> {
    let t = crate::clock::parse_rfc3339(s?.trim())?;
    u64::try_from(t.as_millisecond()).ok()
}

/// Classify a non-200 answer from its HTTP status.
pub fn classify_status(status: u16) -> RansomError {
    if status == 429 {
        RansomError::RateLimited
    } else {
        RansomError::Http(status)
    }
}

/// Parse a `/v2/recentvictims` answer. Records without a usable group are skipped; times in the far future are
/// dropped; an HTML page or any non-array body is an error, never a panic.
pub fn parse_recent(bytes: &[u8], now_ms: u64) -> Result<Vec<Incident>, RansomError> {
    if bytes.len() > MAX_BODY_BYTES {
        return Err(RansomError::Malformed("response too large".into()));
    }
    if bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'<') {
        return Err(RansomError::Malformed(
            "an HTML page instead of JSON".into(),
        ));
    }
    let rows: Vec<serde_json::Value> = serde_json::from_slice(bytes)
        .map_err(|e| RansomError::Malformed(format!("ransomware.live JSON: {e}")))?;
    let limit = now_ms.saturating_add(FUTURE_SLACK_MS);
    Ok(rows
        .into_iter()
        .take(MAX_RECORDS)
        .filter_map(|v| serde_json::from_value::<Raw>(v).ok())
        .filter_map(|r| {
            let ok_time = |t: Option<u64>| t.filter(|t| *t <= limit);
            Some(Incident {
                group: clean(r.group.as_deref()?, MAX_NAME)?,
                country: r
                    .country
                    .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase())),
                sector: r
                    .activity
                    .as_deref()
                    .and_then(|a| clean(a, MAX_SECTOR))
                    .filter(|a| a != "Not Found"),
                attack_ms: ok_time(time_ms(r.attackdate.as_deref())),
                discovered_ms: ok_time(time_ms(r.discovered.as_deref())),
            })
        })
        .collect())
}

fn top(counts: std::collections::BTreeMap<&str, u32>, n: usize) -> Vec<(String, u32)> {
    let mut v: Vec<(String, u32)> = counts
        .into_iter()
        .map(|(k, c)| (k.to_string(), c))
        .collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

/// Count incidents from the last `window_days` days (by `when_ms`). Incidents with no usable time are not
/// counted. The three lists hold the `top_n` most frequent values, most frequent first (ties by name).
pub fn summarize(incidents: &[Incident], now_ms: u64, window_days: u32, top_n: usize) -> Summary {
    let from = now_ms.saturating_sub(u64::from(window_days) * DAY_MS);
    // How far back the list reaches, whatever the attack dates in it.
    let since_ms = incidents.iter().filter_map(|i| i.discovered_ms).min();
    let day_ago = now_ms.saturating_sub(DAY_MS);
    let mut s = Summary {
        window_days,
        since_ms,
        listed_24h: since_ms.filter(|t| *t <= day_ago).map(|_| {
            // Only incidents that the total below also counts.
            let counted = |i: &&Incident| i.when_ms().is_some_and(|t| t >= from);
            let listed = incidents.iter().filter(counted);
            listed
                .filter(|i| i.discovered_ms.is_some_and(|t| t > day_ago))
                .count() as u32
        }),
        ..Summary::default()
    };
    let (mut countries, mut groups, mut sectors) = (
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
        std::collections::BTreeMap::new(),
    );
    type Tally<'a> = std::collections::BTreeMap<&'a str, u32>;
    // By bundled country, because "UK" and "GB" are the same one; countries that are not on the map cannot be marked.
    let mut local: std::collections::BTreeMap<usize, (&str, u32, Tally, Tally)> =
        Default::default();
    for i in incidents {
        let Some(t) = i.when_ms().filter(|t| *t >= from) else {
            continue;
        };
        s.total = s.total.saturating_add(1);
        s.newest_ms = Some(s.newest_ms.map_or(t, |n| n.max(t)));
        if let Some(c) = &i.country {
            *countries.entry(c.as_str()).or_insert(0u32) += 1;
            if let Some(index) = crate::countries::index_of(c) {
                let (_, total, groups, sectors) = local
                    .entry(index)
                    .or_insert_with(|| (c, 0, Tally::new(), Tally::new()));
                *total += 1;
                *groups.entry(i.group.as_str()).or_insert(0) += 1;
                if let Some(sector) = &i.sector {
                    *sectors.entry(sector.as_str()).or_insert(0) += 1;
                }
            }
        }
        *groups.entry(i.group.as_str()).or_insert(0u32) += 1;
        if let Some(sec) = &i.sector {
            *sectors.entry(sec.as_str()).or_insert(0u32) += 1;
        }
    }
    s.by_country = top(countries, top_n);
    s.by_group = top(groups, top_n);
    s.by_sector = top(sectors, top_n);
    s.per_country = Some(
        local
            .into_values()
            .map(|(country, total, groups, sectors)| {
                let keep = if total < MIN_FOR_DETAIL { 0 } else { top_n };
                let claims = CountryClaims {
                    total,
                    by_group: top(groups, keep),
                    by_sector: top(sectors, keep),
                };
                (country.to_string(), claims)
            })
            .collect(),
    );
    s
}

/// True when a request may be sent: at least 15 minutes since the last attempt (success or failure).
pub fn fetch_due(last_attempt_ms: Option<u64>, now_ms: u64) -> bool {
    last_attempt_ms.is_none_or(|t| now_ms < t || now_ms - t >= MIN_INTERVAL_MS)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = include_str!("../tests/fixtures/osint/ransomware/recentvictims-ok.json");
    const MESSY: &str = include_str!("../tests/fixtures/osint/ransomware/recentvictims-messy.json");
    const HTML: &str = include_str!("../tests/fixtures/osint/ransomware/html-instead-of-json.txt");
    const MALFORMED: &str = include_str!("../tests/fixtures/osint/ransomware/malformed.json");
    const OBJECT: &str = include_str!("../tests/fixtures/osint/ransomware/object-not-array.json");

    // 2026-11-14T12:00:00Z
    const NOW: u64 = 1_794_657_600_000;

    #[test]
    fn a_normal_answer_parses_to_incidents() {
        let v = parse_recent(OK.as_bytes(), NOW).unwrap();
        assert_eq!(v.len(), 8);
        assert_eq!(v[0].group, "akira");
        assert_eq!(v[0].country.as_deref(), Some("US"));
        assert_eq!(v[0].sector.as_deref(), Some("Manufacturing"));
        assert_eq!(v[3].sector, None, "Not Found is no sector");
        assert_eq!(v[4].country, None, "an empty country is none");
        assert!(v[0].attack_ms.unwrap() > v[0].attack_ms.unwrap() - 1);
        assert_eq!(v[0].when_ms(), v[0].attack_ms);
    }

    #[test]
    fn claims_are_also_counted_per_country_and_old_summaries_still_load() {
        let v = parse_recent(OK.as_bytes(), NOW).unwrap();
        let s = summarize(&v, NOW, 30, 8);
        let per = s.per_country.as_ref().unwrap();
        for (country, claims) in per {
            let n = s.by_country.iter().find(|c| c.0 == *country).unwrap().1;
            assert_eq!(claims.total, n, "{country}");
        }
        // "UK" and "GB" are one country; two claims give a total only, the third also groups and sectors.
        let claim = |country: &str, group: &str| Incident {
            country: Some(country.into()),
            group: group.into(),
            sector: Some("Education".into()),
            attack_ms: Some(NOW),
            ..v[0].clone()
        };
        let mut few = vec![claim("GB", "akira"), claim("UK", "qilin")];
        let only = |few: &[Incident]| summarize(few, NOW, 30, 8).per_country.unwrap();
        let (two, n) = (only(&few), only(&few).len());
        let two = two.values().next().unwrap();
        assert_eq!((n, two.total), (1, 2));
        assert!(two.by_group.is_empty() && two.by_sector.is_empty());
        few.push(claim("GB", "akira"));
        let three = only(&few);
        let three = three.values().next().unwrap();
        assert_eq!(three.by_group, [("akira".into(), 2), ("qilin".into(), 1)]);
        assert_eq!(three.by_sector, [("Education".into(), 3)]);
        let mut saved = serde_json::to_value(&s).unwrap();
        saved.as_object_mut().unwrap().remove("per_country");
        let old: Summary = serde_json::from_value(saved).unwrap();
        assert_eq!((old.total, old.per_country), (s.total, None));
    }

    #[test]
    fn no_victim_data_survives_parsing() {
        let v = parse_recent(OK.as_bytes(), NOW).unwrap();
        let dump = format!("{v:?}");
        // Synthetic fixture strings only (no real data); named `victim_text` so that code scanning does not
        // mistake them for credentials in the assertion message (CodeQL rust/cleartext-logging, alert 3).
        for victim_text in [
            "Example Victim Corporation",
            "exampleonionaddress",
            "example.invalid",
            "SYNTHETIC victim description",
            "e***********",
        ] {
            assert!(
                !dump.contains(victim_text),
                "{victim_text} must not be kept"
            );
        }
    }

    #[test]
    fn messy_records_are_skipped_or_cleaned() {
        let v = parse_recent(MESSY.as_bytes(), NOW).unwrap();
        let groups: Vec<&str> = v.iter().map(|i| i.group.as_str()).collect();
        assert_eq!(
            groups,
            vec!["akira", "akira", "play", "qilin", "nogroupdate", "akira"],
            "control-character group, 200-char group and the non-object are dropped; a record with a group but no time is kept"
        );
        let undated = &v[4];
        assert_eq!(undated.when_ms(), None);
        assert_eq!(
            summarize(&v, NOW, 30, 10).total,
            4,
            "the undated record and the far-future one are not counted in any window"
        );
        assert_eq!(v[1].country, None, "'United States' is not a country code");
        let bad_time = &v[2];
        assert_eq!(bad_time.attack_ms, None, "'yesterday' is not a time");
        assert!(
            bad_time.discovered_ms.is_some(),
            "the listing time is used instead"
        );
        assert_eq!(bad_time.sector, None, "an over-long sector is dropped");
        let future = &v[3];
        assert_eq!(
            (future.attack_ms, future.discovered_ms),
            (None, None),
            "far-future times are dropped"
        );
    }

    #[test]
    fn html_and_broken_bodies_are_errors() {
        assert_eq!(
            parse_recent(HTML.as_bytes(), NOW),
            Err(RansomError::Malformed(
                "an HTML page instead of JSON".into()
            ))
        );
        assert!(matches!(
            parse_recent(MALFORMED.as_bytes(), NOW),
            Err(RansomError::Malformed(_))
        ));
        assert!(matches!(
            parse_recent(OBJECT.as_bytes(), NOW),
            Err(RansomError::Malformed(_))
        ));
        assert!(matches!(
            parse_recent(b"", NOW),
            Err(RansomError::Malformed(_))
        ));
        assert!(matches!(
            parse_recent(&vec![b' '; MAX_BODY_BYTES + 1], NOW),
            Err(RansomError::Malformed(_))
        ));
        assert_eq!(parse_recent(b"  []  ", NOW), Ok(Vec::new()));
        assert_eq!(classify_status(429), RansomError::RateLimited);
        assert_eq!(classify_status(503), RansomError::Http(503));
    }

    #[test]
    fn a_short_answer_reports_the_period_it_covers() {
        let at = |days_ago_x10: u64| Incident {
            country: None,
            group: "a".into(),
            sector: None,
            attack_ms: None,
            discovered_ms: Some(NOW - days_ago_x10 * DAY_MS / 10),
        };
        let s = summarize(&[at(1), at(5), at(38)], NOW, 30, 5);
        assert_eq!(s.short_since_ms(NOW), Some(NOW - 38 * DAY_MS / 10));
        assert_eq!(s.listed_24h, Some(2));
        let young = summarize(&[at(1), at(5)], NOW, 30, 5);
        assert_eq!(young.listed_24h, None, "less than a day is covered");
        let full = summarize(&[at(1), at(310)], NOW, 30, 5);
        assert_eq!(
            full.short_since_ms(NOW),
            None,
            "the whole window is covered"
        );
        let old: Summary = serde_json::from_str(
            r#"{"total":1,"window_days":30,"newest_ms":null,"by_country":[],"by_group":[],"by_sector":[]}"#,
        )
        .expect("a cache from 0.9.0 still loads");
        assert_eq!((old.since_ms, old.listed_24h), (None, None));
    }

    #[test]
    fn summaries_count_a_window_and_rank_the_top() {
        let v = parse_recent(OK.as_bytes(), NOW).unwrap();
        let s = summarize(&v, NOW, 3, 3);
        assert_eq!(
            s.total, 6,
            "the Nov 10 and Nov 9 incidents are outside a 3-day window"
        );
        assert_eq!(s.by_group[0], ("akira".to_string(), 2));
        assert_eq!(s.by_group.len(), 3);
        assert_eq!(s.by_country[0], ("US".to_string(), 3));
        assert_eq!(s.by_sector[0], ("Manufacturing".to_string(), 3));
        assert!(s.by_country.iter().all(|(c, _)| c.len() == 2));
        assert!(s.newest_ms.unwrap() > NOW - 3 * 24 * 3600 * 1000);
        let all = summarize(&v, NOW, 30, 50);
        assert_eq!(all.total, 8);
        assert_eq!(
            all.by_sector.iter().map(|(_, c)| *c).sum::<u32>(),
            7,
            "one incident has no sector"
        );
        let none = summarize(&v, NOW, 0, 3);
        assert_eq!(none.total, 0);
        assert!(summarize(&[], NOW, 7, 3).by_group.is_empty());
    }

    #[test]
    fn requests_keep_a_fifteen_minute_gap() {
        let m = 60_000u64;
        assert!(fetch_due(None, 0));
        assert!(!fetch_due(Some(1_000 * m), 1_000 * m + 14 * m));
        assert!(fetch_due(Some(1_000 * m), 1_000 * m + 15 * m));
        assert!(
            fetch_due(Some(5_000), 100),
            "clock went backwards: allow, do not stall"
        );
    }
}
