//! Plain-text pages for each OSINT source, shared by hosts that show them in their own windows (macOS now,
//! Windows later). Pure: the caller passes the worker's [`View`], the clipboard text and the current time.

use crate::render::widgets::Shape;
use crate::{
    osint::{self, Source},
    osint_internetdb,
    osint_phishtank::{self, FeedStatus},
    osint_ransomware::Summary as RansomSummary,
    osint_spamhaus,
    osint_worker::{is_enabled, View},
    render::overview::{Hero, Insight, Local, LocalClaims, Stat, TopCard, Topic},
    render::soc::{IntelCard, IntelRow},
};

/// "never", "just now", "12 min ago", "3 h ago", "2 days ago".
pub fn age(updated_ms: u64, now_ms: u64) -> String {
    if updated_ms == 0 {
        return "never".into();
    }
    let secs = now_ms.saturating_sub(updated_ms) / 1000;
    match secs {
        0..=59 => "just now".into(),
        60..=3599 => format!("{} min ago", secs / 60),
        3600..=172_799 => format!("{} h ago", secs / 3600),
        _ => format!("{} days ago", secs / 86_400),
    }
}

fn join_counts(items: &[(String, u32)]) -> String {
    if items.is_empty() {
        "none".into()
    } else {
        items
            .iter()
            .map(|(k, n)| format!("{k} {n}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The page for one source. `clipboard` is what the user copied (used by the check-style sources).
pub fn page(source: Source, view: &View, clipboard: &str, now_ms: u64) -> String {
    let spec = osint::source_spec(source);
    let mut text = match source {
        Source::CisaKev | Source::Epss => kev(view, now_ms),
        Source::TorExit => format!(
            "Tor exit nodes: {}\nUpdated: {}\n\nSource: Tor Project bulk exit list. Exit nodes are public Tor infrastructure, not malicious hosts.",
            view.tor_count,
            age(view.tor_updated_ms, now_ms)
        ),
        Source::TorRelays => tor_relays(view, now_ms),
        Source::SansIsc => sans(view, now_ms),
        Source::RansomwareLive => ransomware(view, now_ms),
        Source::SpamhausDrop => spamhaus(view, clipboard, now_ms),
        Source::PhishTank => phishing(view, clipboard, now_ms),
        Source::Sslbl => sslbl(view, now_ms),
        Source::Otx => otx(view, now_ms),
        Source::Urlhaus => urlhaus(view, now_ms),
        Source::ThreatFox => threatfox(view, now_ms),
        Source::AbuseIpdb => abuseipdb(view, now_ms),
        Source::CertStream => certwatch(view, now_ms),
        Source::ShodanInternetDb => internetdb(view, now_ms),
        _ => "This source is not available in this build yet.".into(),
    };
    if let Some(note) = note_for(view, source) {
        text.push_str(&format!("\n\nLast problem: {note}"));
    }
    text.push_str(&format!(
        "\n\nSource: {} ({}). {}",
        spec.name, spec.attribution, spec.licence
    ));
    text
}

/// The last problem recorded for one source, if any.
fn note_for(view: &View, source: Source) -> Option<&str> {
    let key = match source {
        Source::CisaKev => "KEV",
        Source::Epss => "EPSS",
        Source::TorExit => "Tor",
        Source::TorRelays => "Tor relays",
        Source::SansIsc => "SANS ISC",
        Source::RansomwareLive => "ransomware.live",
        Source::PhishTank => "Phishing.Database",
        Source::Sslbl => "SSLBL",
        Source::SpamhausDrop => "Spamhaus DROP",
        Source::Otx => "OTX",
        Source::Urlhaus => "URLhaus",
        Source::ThreatFox => "ThreatFox",
        Source::AbuseIpdb => "AbuseIPDB",
        Source::CertStream => "Cert watch",
        _ => return None,
    };
    view.notes.get(key).map(String::as_str)
}

/// One line for the Settings list: what has arrived, when, or what is missing.
pub fn status(source: Source, view: &View, now_ms: u64) -> String {
    let waiting = |updated: u64, what: String| {
        if updated == 0 {
            match note_for(view, source) {
                None => "Waiting for the first download...".to_string(),
                Some(note) => format!("No data yet. Last problem: {note}"),
            }
        } else {
            format!("{what}, updated {}", age(updated, now_ms))
        }
    };
    match source {
        Source::CisaKev | Source::Epss => waiting(
            view.kev_updated_ms,
            format!("{} known-exploited vulnerabilities", view.kev.len()),
        ),
        Source::TorRelays => {
            let (checked, total) = view
                .tor_relays
                .as_ref()
                .map_or((0, 0), |s| (s.checked_ms, s.total));
            let line = waiting(checked, format!("{total} exit relays"));
            match note_for(view, source).filter(|_| checked != 0) {
                Some(note) => format!("{line}. Last problem: {note}"),
                None => line,
            }
        }
        Source::TorExit => waiting(
            view.tor_updated_ms,
            format!("{} exit nodes", view.tor_count),
        ),
        Source::SansIsc => waiting(
            view.sans_updated_ms,
            view.sans
                .as_ref()
                .map_or("top ports".into(), |r| format!("top ports for {}", r.date)),
        ),
        Source::RansomwareLive => waiting(
            view.ransom_updated_ms,
            view.ransom.as_ref().map_or(String::new(), |r| {
                format!("{} incidents, {}", r.total, ransom_period(r, now_ms))
            }),
        ),
        Source::SpamhausDrop => waiting(
            view.spamhaus.as_ref().map_or(0, |d| d.updated_ms),
            view.spamhaus.as_ref().map_or(String::new(), |d| {
                format!(
                    "{} IPv4 / {} IPv6 netblocks",
                    d.v4.entries.len(),
                    d.v6.entries.len()
                )
            }),
        ),
        Source::PhishTank => waiting(
            view.phish_state.fetched_at_ms().unwrap_or(0),
            format!("{} domains", view.phish.as_ref().map_or(0, |s| s.len())),
        ),
        Source::CertStream => {
            if view.ct.is_empty() {
                match note_for(view, source) {
                    Some(n) => n.to_string(),
                    None => "Waiting for the first poll (one request per domain and hour).".into(),
                }
            } else {
                format!(
                    "{} domains watched, {} new certificates since the baseline",
                    view.ct.len(),
                    view.ct.iter().map(|d| d.new_total).sum::<u32>()
                )
            }
        }
        Source::AbuseIpdb => match (&view.abuse, view.abuse_pending) {
            (_, true) => "Checking the address...".into(),
            (Some(a), _) => match &a.outcome {
                Ok(r) => format!("{}: score {} of 100, checked {}", a.ip, r.confidence_score, age(a.at_ms, now_ms)),
                Err(e) => e.clone(),
            },
            (None, _) => "Click-only: copy an IP address and press the button. Nothing is requested by itself.".into(),
        },
        Source::ThreatFox => waiting(
            view.threatfox_updated_ms,
            format!(
                "{} indicators in 24 h",
                view.threatfox.as_ref().map_or(0, |t| t.total)
            ),
        ),
        Source::Urlhaus => waiting(
            view.urlhaus_updated_ms,
            format!(
                "{} recent URLs",
                view.urlhaus.as_ref().map_or(0, |u| u.total)
            ),
        ),
        Source::Otx => waiting(
            view.otx_updated_ms,
            format!("{} pulses", view.otx.as_ref().map_or(0, |o| o.pulses)),
        ),
        Source::Sslbl => waiting(
            view.sslbl_updated_ms,
            format!("{} certificates", view.sslbl_total),
        ),
        Source::ShodanInternetDb => match (&view.lookup, view.lookup_pending) {
            (_, true) => "Looking up...".into(),
            (Some(l), false) => format!("Last lookup: {} ({})", l.ip, age(l.at_ms, now_ms)),
            (None, false) => "On demand: copy an IP address and press Look up.".into(),
        },
        _ => String::new(),
    }
}

/// What the source tells you, in one sentence.
pub fn what(source: Source) -> &'static str {
    match source {
        Source::CisaKev | Source::Epss => "Vulnerabilities that attackers are known to be exploiting, with a score for how likely exploitation is.",
        Source::TorRelays => "Approximate primary-relay country markers for running Tor Exit relays in Classic and Dashboard. Overview and Threats do not show this overlay. Tor infrastructure is not attack evidence.",
        Source::TorExit => "Addresses of Tor exit nodes: traffic from them is anonymised, not necessarily malicious.",
        Source::SansIsc => "The ports that internet honeypots see attacked most today.",
        Source::RansomwareLive => "How many ransomware incidents were published lately (the provider lists the latest ones, at most 30 days are counted): countries, groups and sectors. No victim names.",
        Source::ShodanInternetDb => "For an IP address you choose: open ports, software and known vulnerabilities Shodan has seen.",
        Source::SpamhausDrop => "Network ranges Spamhaus advises never to route. Check whether an IP address is inside one.",
        Source::PhishTank => "A public list of known phishing domains. Check whether a domain or link is on it.",
        Source::Sslbl => "SSL certificates abuse.ch links to botnet command servers.",
        Source::CertStream => "Tells you when a new certificate is issued for one of your own domains (up to 10), from the public certificate logs. Needs your own free SSLMate key.",
        Source::AbuseIpdb => "For an IP address you choose: how often the community reported it as abusive, with a 0 to 100 confidence score. Needs your own free AbuseIPDB key.",
        Source::ThreatFox => "How many new indicators abuse.ch ThreatFox received in the last day and which malware families they belong to. No indicators are shown. Needs your own free abuse.ch Auth-Key.",
        Source::Urlhaus => "How many malware-download links abuse.ch URLhaus lists as recent, how many are online, and the most common malware tags. No links are shown. Needs your own free abuse.ch Auth-Key.",
        Source::Otx => "Recent public threat reports from the AlienVault OTX community: malware families and targeted countries. Needs your own free API key.",
        _ => "",
    }
}

fn tor_relays(view: &View, now: u64) -> String {
    match &view.tor_relays {
        None if view.notes.contains_key("Tor relays") => "Tor exit relays: no data".into(),
        None => "Tor exit relays: waiting for first download".into(),
        Some(s) => format!("Tor exit relays: {} / {} unknown country\nSource published: {} ({})\nLast successful check: {}\nPrimary relay country is approximate, not an exit-IP position. Tor membership is not evidence of an attack. Source: Tor Project Onionoo.", s.total, s.unknown, s.published_utc(), if s.stale(now) { "stale" } else { "recent" }, age(s.checked_ms,now)),
    }
}

fn up(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_graphic() || c == ' ' {
                c.to_ascii_uppercase()
            } else {
                '?'
            }
        })
        .collect()
}

fn bars(items: &[(String, u32)], n: usize) -> Vec<IntelRow> {
    let max = items.iter().map(|(_, v)| *v).max().unwrap_or(1).max(1) as f32;
    items
        .iter()
        .take(n)
        .map(|(k, v)| IntelRow {
            label: up(k),
            fraction: Some(*v as f32 / max),
            value: v.to_string(),
        })
        .collect()
}

/// The period the ransomware counts really cover: the provider's free answer holds only its latest records.
pub fn ransom_period(sum: &RansomSummary, now_ms: u64) -> String {
    match (sum.since_ms, sum.short_since_ms(now_ms)) {
        (None, _) => "latest listed".into(),
        (_, Some(since)) => format!("since {}", day_month(since)),
        _ => format!("last {} days", sum.window_days),
    }
}

fn utc(ms: u64) -> Option<jiff::Timestamp> {
    jiff::Timestamp::from_millisecond(i64::try_from(ms).ok()?).ok()
}

/// "28 Dec", in UTC.
fn day_month(ms: u64) -> String {
    utc(ms).map_or(String::new(), |t| t.strftime("%-d %b").to_string())
}

/// The UTC date `days` days before `now_ms` as `YYYY-MM-DD`, comparable with the CISA `dateAdded` text.
fn date_back(now_ms: u64, days: u64) -> String {
    utc(now_ms.saturating_sub(days * 86_400_000))
        .map_or(String::new(), |t| t.strftime("%Y-%m-%d").to_string())
}

/// Short names of common ATT&CK techniques; other ids are shown alone.
fn technique_label(id: &str) -> String {
    const NAMES: [(&str, &str); 30] = [
        ("T1003", "CREDENTIAL DUMPING"),
        ("T1005", "LOCAL DATA"),
        ("T1018", "SYSTEM DISCOVERY"),
        ("T1021", "REMOTE SERVICES"),
        ("T1027", "OBFUSCATED FILES"),
        ("T1036", "MASQUERADING"),
        ("T1041", "EXFILTRATION OVER C2"),
        ("T1047", "WMI"),
        ("T1053", "SCHEDULED TASK"),
        ("T1055", "PROCESS INJECTION"),
        ("T1056", "INPUT CAPTURE"),
        ("T1057", "PROCESS DISCOVERY"),
        ("T1059", "COMMAND SCRIPTS"),
        ("T1068", "PRIVILEGE EXPLOIT"),
        ("T1071", "WEB PROTOCOLS C2"),
        ("T1078", "VALID ACCOUNTS"),
        ("T1082", "SYSTEM INFORMATION"),
        ("T1083", "FILE DISCOVERY"),
        ("T1105", "TOOL TRANSFER"),
        ("T1110", "BRUTE FORCE"),
        ("T1112", "MODIFY REGISTRY"),
        ("T1113", "SCREEN CAPTURE"),
        ("T1140", "DECODE FILES"),
        ("T1189", "DRIVE-BY"),
        ("T1190", "PUBLIC-FACING APP"),
        ("T1204", "USER EXECUTION"),
        ("T1218", "SYSTEM BINARY PROXY"),
        ("T1486", "DATA ENCRYPTED"),
        ("T1547", "AUTOSTART"),
        ("T1566", "PHISHING"),
    ];
    let id = up(id);
    match NAMES.iter().find(|(k, _)| *k == id) {
        Some((_, name)) => format!("{id} {name}"),
        None => id,
    }
}

/// How old the data is, once that is more than `limit_h` hours: a refused key or a PC that was offline must not
/// make old figures look current.
fn old_data(updated_ms: u64, now_ms: u64, limit_h: u64) -> Option<String> {
    let hours = now_ms.saturating_sub(updated_ms) / 3_600_000;
    (updated_ms != 0 && hours >= limit_h).then(|| {
        if hours < 48 {
            format!("OLD DATA, {hours} H AGO")
        } else {
            format!("OLD DATA, {} DAYS AGO", hours / 24)
        }
    })
}

/// "SOURCE | PERIOD". A warning comes first instead, because narrow cards cut the end of the line.
fn credit_line(source: &str, period: &str, warning: Option<&String>) -> String {
    match warning {
        Some(warning) => format!("{warning} | {source}"),
        None => format!("{source} | {period}"),
    }
}

/// Figures for the Overview and Threats layouts. A source that is off, has no key or has not answered yet says so in its card;
/// every card names its source and the period its numbers cover.
pub fn insight(view: &View, enabled: &[String], now_ms: u64) -> Insight {
    let on = |s: Source| is_enabled(enabled, s);
    let card =
        |title: &str, shape: Shape, credit: String, source: Source, rows: Option<Vec<IntelRow>>| {
            TopCard {
                on: on(source),
                shape,
                title: title.into(),
                credit,
                state: if !on(source) {
                    "OFF. TURN ON IN OSINT SETTINGS.".into()
                } else if note_for(view, source).is_some() {
                    "NO DATA. SEE OSINT SETTINGS.".into()
                } else if rows.is_none() {
                    "WAITING FOR DATA".into()
                } else if rows.as_ref().is_some_and(|r| !r.is_empty()) {
                    "NO EPSS SCORES YET".into() // only shown when no row has a figure
                } else {
                    "NOTHING LISTED".into()
                },
                rows: rows.filter(|_| on(source)).unwrap_or_default(),
                global: false,
            }
        };
    let off = |s: Source| {
        if on(s) {
            "WAITING FOR DATA"
        } else {
            "SOURCE IS OFF"
        }
    };

    let kev = (view.kev_updated_ms != 0 && on(Source::CisaKev)).then_some(&view.kev);
    let added = |days: u64| {
        let from = date_back(now_ms, days);
        kev.map_or(0, |k| k.iter().filter(|e| e.kev.date_added >= from).count())
    };
    let month = date_back(now_ms, 30);
    let product = |e: &crate::osint::KevWithEpss| {
        if e.kev.vendor.eq_ignore_ascii_case(&e.kev.product) {
            up(&e.kev.vendor)
        } else {
            up(format!("{} {}", e.kev.vendor, e.kev.product).trim())
        }
    };
    let kev_old = old_data(view.kev_updated_ms, now_ms, 48);
    // The risk figures are EPSS scores with their own download; a fresh KEV list does not make them current.
    let risk_old = old_data(view.epss_updated_ms, now_ms, 48).or_else(|| kev_old.clone());
    let exploited: Option<Vec<IntelRow>> = kev.map(|k| {
        let mut recent: Vec<_> = k.iter().filter(|e| e.kev.date_added >= month).collect();
        let score = |e: &crate::osint::KevWithEpss| e.epss.as_ref().map_or(-1., |s| s.epss);
        recent.sort_by(|a, b| score(b).total_cmp(&score(a)));
        // One row per product, with its highest score.
        let mut seen = std::collections::BTreeSet::new();
        recent
            .iter()
            .filter(|e| seen.insert(product(e)))
            .take(5)
            .map(|e| IntelRow {
                label: product(e),
                fraction: e.epss.as_ref().map(|s| s.epss as f32),
                value: e
                    .epss
                    .as_ref()
                    .map_or("-".into(), |s| format!("{}%", (s.epss * 100.).floor())),
            })
            .collect()
    });
    let ransom = view.ransom.as_ref().filter(|_| on(Source::RansomwareLive));
    let ransom_old = old_data(view.ransom_updated_ms, now_ms, 6);
    let period = ransom.map_or(String::new(), |r| up(&ransom_period(r, now_ms)));
    let ransom_credit = credit_line("RANSOMWARE.LIVE", &period, ransom_old.as_ref());
    let claims = ransom_old.as_ref().unwrap_or(&period);
    let fox = view.threatfox.as_ref().filter(|_| on(Source::ThreatFox));
    let fox_old = old_data(view.threatfox_updated_ms, now_ms, 6);
    let otx = view.otx.as_ref().filter(|_| on(Source::Otx));
    let otx_warning = old_data(view.otx_updated_ms, now_ms, 6)
        .or_else(|| otx.filter(|o| o.partial).map(|_| "PART OF 24 H".into()));

    let mut heroes = Vec::new();
    if let Some(top) = exploited
        .as_ref()
        .and_then(|rows| rows.first().filter(|top| top.fraction.is_some()))
    {
        heroes.push(Hero {
            topic: Topic::Software,
            title: "HIGHEST RISK SOFTWARE".into(),
            name: top.label.clone(),
            detail: credit_line("CISA KEV", "EPSS: 30-DAY ATTACK CHANCE", risk_old.as_ref()),
            fraction: top.fraction.unwrap_or(0.),
            figure: top.value.clone(),
            global: false,
        });
    }
    // The top group and sector of a list of claims; the same for the world and for one country.
    let claim_heroes = |total: u32, groups: &[(String, u32)], sectors: &[(String, u32)]| {
        let hero = |topic, title: &str, (name, n): &(String, u32)| Hero {
            topic,
            title: title.into(),
            name: up(name),
            detail: format!("{n} OF {total} CLAIMS | {claims}"),
            fraction: *n as f32 / total.max(1) as f32,
            figure: n.to_string(),
            global: false,
        };
        let group = groups
            .first()
            .map(|g| hero(Topic::RansomGroup, "MOST ACTIVE RANSOMWARE GROUP", g));
        let sector = sectors
            .first()
            .map(|s| hero(Topic::RansomSector, "MOST TARGETED SECTOR", s));
        group.into_iter().chain(sector).collect::<Vec<_>>()
    };
    if let Some(r) = ransom {
        heroes.extend(claim_heroes(r.total, &r.by_group, &r.by_sector));
    }
    let named = |t: &[(String, u32)]| -> Vec<(String, u32)> {
        t.iter().map(|(id, n)| (technique_label(id), *n)).collect()
    };
    let local = Local {
        period: claims.clone(),
        claims: ransom.and_then(|r| r.per_country.as_ref()).map(|all| {
            all.iter()
                .filter_map(|(code, c)| {
                    let figures = LocalClaims {
                        total: c.total,
                        groups: bars(&c.by_group, 8),
                        sectors: bars(&c.by_sector, 8),
                        heroes: claim_heroes(c.total, &c.by_group, &c.by_sector),
                    };
                    Some((crate::countries::index_of(code)?, figures))
                })
                .collect()
        }),
        techniques: otx
            .and_then(|o| o.techniques_by_country.as_ref())
            .map(|all| {
                all.iter()
                    .filter_map(|(name, t)| {
                        Some((crate::countries::index_of(name)?, bars(&named(t), 8)))
                    })
                    .collect()
            }),
    };
    let stats = [
        Stat {
            label: "NEW EXPLOITED CVES / 7 D".into(),
            value: kev.map_or("-".into(), |_| added(7).to_string()),
            note: kev.map_or(off(Source::CisaKev).into(), |_| {
                credit_line(
                    "CISA KEV",
                    &format!("{} SINCE YESTERDAY", added(1)),
                    kev_old.as_ref(),
                )
            }),
            global: false,
        },
        Stat {
            label: "RANSOMWARE CLAIMS".into(),
            value: ransom.map_or("-".into(), |r| r.total.to_string()),
            note: ransom.map_or(off(Source::RansomwareLive).into(), |r| {
                ransom_old.clone().unwrap_or_else(|| {
                    r.listed_24h
                        .map_or(period.clone(), |n| format!("{period} | {n} IN 24 H"))
                })
            }),
            global: false,
        },
    ];
    Insight {
        stats,
        heroes,
        local,
        cards: [
            card(
                "EXPLOITED SOFTWARE / RISK",
                Shape::Rings,
                credit_line("CISA KEV, FIRST EPSS", "30 DAYS", risk_old.as_ref()),
                Source::CisaKev,
                exploited,
            ),
            card(
                "RANSOMWARE GROUPS / CLAIMS",
                Shape::Tiles,
                ransom_credit.clone(),
                Source::RansomwareLive,
                ransom.map(|r| bars(&r.by_group, 8)),
            ),
            card(
                "TARGETED SECTORS / CLAIMS",
                Shape::Bars,
                ransom_credit.clone(),
                Source::RansomwareLive,
                ransom.map(|r| bars(&r.by_sector, 8)),
            ),
            card(
                "MALWARE FAMILIES",
                Shape::Bubbles,
                credit_line("ABUSE.CH THREATFOX", "24 H", fox_old.as_ref()),
                Source::ThreatFox,
                fox.map(|t| bars(&t.malware, 6)),
            ),
            card(
                "ATTACK TECHNIQUES",
                Shape::Bars,
                credit_line("ALIENVAULT OTX", "24 H", otx_warning.as_ref()),
                Source::Otx,
                otx.and_then(|o| o.techniques.as_ref())
                    .map(|t| bars(&named(t), 8)),
            ),
        ],
    }
}

/// The live cards for the SOC view, one per source that is switched on and has data. Information
/// only: nothing here uses severity colours. Order is stable so the rotation is calm.
pub fn cards(view: &View, enabled: &[String], now_ms: u64) -> Vec<IntelCard> {
    let on = |s: Source| is_enabled(enabled, s);
    let mut out = Vec::new();
    if let Some(l) = view
        .lookup
        .as_ref()
        .filter(|l| on(Source::ShodanInternetDb) && now_ms.saturating_sub(l.at_ms) < 10 * 60_000)
    {
        if let Ok(Some(h)) = &l.outcome {
            out.push(IntelCard {
                title: format!("SHODAN / {}", up(&l.ip)),
                headline: format!("{} OPEN PORTS", h.ports.len()),
                caption: if h.vulns.is_empty() {
                    "NO KNOWN CVES LISTED".into()
                } else {
                    format!("{} KNOWN CVES", h.vulns.len())
                },
                credit: "NON-COMMERCIAL · SHODAN INTERNETDB".into(),
                rows: h
                    .vulns
                    .iter()
                    .take(3)
                    .map(|v| IntelRow {
                        label: up(v),
                        fraction: None,
                        value: String::new(),
                    })
                    .collect(),
            });
        }
    }
    if let Some(s) = view.ransom.as_ref().filter(|_| on(Source::RansomwareLive)) {
        out.push(IntelCard {
            title: format!("RANSOMWARE / {}", up(&ransom_period(s, now_ms))),
            headline: format!("{} INCIDENTS", s.total),
            caption: format!(
                "TOP GROUP: {}",
                s.by_group.first().map_or("N/A".into(), |g| up(&g.0))
            ),
            credit: "NON-COMMERCIAL · RANSOMWARE.LIVE".into(),
            rows: bars(&s.by_country, 3),
        });
    }
    if view.kev_updated_ms != 0 && on(Source::CisaKev) {
        let mut top: Vec<&crate::osint::KevWithEpss> =
            view.kev.iter().filter(|k| k.epss.is_some()).collect();
        top.sort_by(|a, b| {
            b.epss
                .as_ref()
                .map_or(0., |e| e.epss)
                .total_cmp(&a.epss.as_ref().map_or(0., |e| e.epss))
        });
        out.push(IntelCard {
            title: "KNOWN EXPLOITED / CISA".into(),
            headline: format!("{} VULNERABILITIES", view.kev.len()),
            caption: "HIGHEST EXPLOIT LIKELIHOOD (EPSS)".into(),
            credit: "FIRST EPSS · CISA KEV".into(),
            rows: top
                .iter()
                .take(3)
                .map(|k| {
                    let e = k.epss.as_ref().map_or(0., |e| e.epss) as f32;
                    IntelRow {
                        label: up(&k.kev.cve),
                        fraction: Some(e),
                        value: format!("{e:.2}"),
                    }
                })
                .collect(),
        });
    }
    if let Some(r) = view.sans.as_ref().filter(|_| on(Source::SansIsc)) {
        let max = r.ports.iter().map(|p| p.records).max().unwrap_or(1).max(1) as f32;
        out.push(IntelCard {
            title: "TOP ATTACKED PORTS / DSHIELD".into(),
            headline: r
                .ports
                .first()
                .map_or("N/A".into(), |p| format!("PORT {}", p.target_port)),
            caption: format!("HONEYPOT RECORDS, {}", up(&r.date)),
            credit: "SANS ISC · CC BY-NC-SA 4.0".into(),
            rows: r
                .ports
                .iter()
                .take(5)
                .map(|p| IntelRow {
                    label: format!("PORT {}", p.target_port),
                    fraction: Some(p.records as f32 / max),
                    value: p.records.to_string(),
                })
                .collect(),
        });
    }
    if let Some(o) = view.otx.as_ref().filter(|_| on(Source::Otx)) {
        let max = o.families.iter().map(|f| f.1).max().unwrap_or(1).max(1) as f32;
        out.push(IntelCard {
            title: if o.partial {
                "OTX COMMUNITY PULSES / PART OF 24 H".into()
            } else {
                "OTX COMMUNITY PULSES / 24 H".into()
            },
            headline: format!("{} PULSES", o.pulses),
            caption: format!("{} INDICATORS, COMMUNITY REPORTS", o.indicators),
            credit: "NON-COMMERCIAL · ALIENVAULT OTX".into(),
            rows: o
                .families
                .iter()
                .take(5)
                .map(|(name, count)| IntelRow {
                    label: up(name).chars().take(16).collect(),
                    fraction: Some(*count as f32 / max),
                    value: count.to_string(),
                })
                .collect(),
        });
    }
    if let Some(u) = view.urlhaus.as_ref().filter(|_| on(Source::Urlhaus)) {
        let max = u.tags.iter().map(|t| t.1).max().unwrap_or(1).max(1) as f32;
        out.push(IntelCard {
            title: "URLHAUS MALWARE LINKS / RECENT".into(),
            headline: format!("{} LINKS", u.total),
            caption: format!("{} ONLINE NOW, COUNTS ONLY", u.online),
            credit: "FAIR USE · ABUSE.CH URLHAUS".into(),
            rows: u
                .tags
                .iter()
                .take(5)
                .map(|(name, count)| IntelRow {
                    label: up(name).chars().take(16).collect(),
                    fraction: Some(*count as f32 / max),
                    value: count.to_string(),
                })
                .collect(),
        });
    }
    if let Some(t) = view.threatfox.as_ref().filter(|_| on(Source::ThreatFox)) {
        let max = t.malware.iter().map(|m| m.1).max().unwrap_or(1).max(1) as f32;
        out.push(IntelCard {
            title: "THREATFOX INDICATORS / 24 H".into(),
            headline: format!("{} NEW", t.total),
            caption: "ABUSE.CH, COUNTS ONLY".into(),
            credit: "FAIR USE · ABUSE.CH THREATFOX".into(),
            rows: t
                .malware
                .iter()
                .take(5)
                .map(|(name, count)| IntelRow {
                    label: up(name).chars().take(16).collect(),
                    fraction: Some(*count as f32 / max),
                    value: count.to_string(),
                })
                .collect(),
        });
    }
    if !view.ct.is_empty() && on(Source::CertStream) {
        let max = view
            .ct
            .iter()
            .map(|d| d.new_total)
            .max()
            .unwrap_or(1)
            .max(1) as f32;
        let new: u32 = view.ct.iter().map(|d| d.new_total).sum();
        out.push(IntelCard {
            title: "CERTIFICATE WATCH / YOUR DOMAINS".into(),
            headline: format!("{new} NEW"),
            caption: format!("{} DOMAINS, PUBLIC CT LOGS", view.ct.len()),
            credit: "OWN DOMAINS · SSLMATE".into(),
            rows: view
                .ct
                .iter()
                .take(5)
                .map(|d| IntelRow {
                    label: up(&d.domain).chars().take(16).collect(),
                    fraction: Some(d.new_total as f32 / max),
                    value: d.new_total.to_string(),
                })
                .collect(),
        });
    }
    if view.tor_updated_ms != 0 && on(Source::TorExit) {
        out.push(IntelCard {
            title: "TOR EXIT NODES".into(),
            headline: format!("{} NODES", view.tor_count),
            caption: "ANONYMISED TRAFFIC, NOT NECESSARILY MALICIOUS".into(),
            credit: "TOR PROJECT".into(),
            rows: Vec::new(),
        });
    }
    let mut lists = Vec::new();
    let mut list_credit: Vec<&str> = Vec::new();
    let spamhaus_on = view.spamhaus.is_some() && on(Source::SpamhausDrop);
    let phish_on = view.phish.is_some() && on(Source::PhishTank);
    let sslbl_on = view.sslbl_updated_ms != 0 && on(Source::Sslbl);
    if let Some(d) = view.spamhaus.as_ref().filter(|_| spamhaus_on) {
        lists.push(IntelRow {
            label: "SPAMHAUS DROP".into(),
            fraction: None,
            value: (d.v4.entries.len() + d.v6.entries.len()).to_string(),
        });
    }
    if let Some(p) = view.phish.as_ref().filter(|_| phish_on) {
        lists.push(IntelRow {
            label: "PHISHING DOMAINS".into(),
            fraction: None,
            value: p.len().to_string(),
        });
    }
    if sslbl_on {
        lists.push(IntelRow {
            label: "BAD SSL CERTS".into(),
            fraction: None,
            value: view.sslbl_total.to_string(),
        });
    }
    if phish_on {
        list_credit.push("MIT");
    }
    if sslbl_on {
        list_credit.push("CC0");
    }
    if spamhaus_on {
        list_credit.push("SPAMHAUS");
    }
    if phish_on {
        list_credit.push("PHISHING.DATABASE");
    }
    if sslbl_on {
        list_credit.push("ABUSE.CH SSLBL");
    }
    if !lists.is_empty() {
        out.push(IntelCard {
            title: "THREAT LISTS".into(),
            headline: format!("{} LISTS LOADED", lists.len()),
            caption: "CHECK AN ITEM IN SETTINGS > VIEW".into(),
            credit: list_credit.join(" · "),
            rows: lists,
        });
    }
    out
}

fn kev(view: &View, now: u64) -> String {
    let mut text = format!(
        "CISA Known Exploited Vulnerabilities + FIRST EPSS\nKEV updated: {}\nEPSS updated: {}\n\n",
        age(view.kev_updated_ms, now),
        age(view.epss_updated_ms, now)
    );
    if view.kev.is_empty() {
        text.push_str("No data yet. The first refresh is scheduled within 24 hours.");
    }
    for item in view.kev.iter().take(12) {
        let epss = item
            .epss
            .as_ref()
            .map_or_else(|| "n/a".to_string(), |s| format!("{:.2}", s.epss));
        text.push_str(&format!(
            "{}  EPSS {}  due {}\n  {} - {}: {}\n",
            item.kev.cve, epss, item.kev.due_date, item.kev.vendor, item.kev.product, item.kev.name
        ));
    }
    text.push_str("\nContext only; not confirmation that your assets are affected.");
    text
}

fn sans(view: &View, now: u64) -> String {
    let Some(report) = &view.sans else {
        return "No SANS ISC data yet.".into();
    };
    let mut text = format!(
        "SANS ISC / DShield top target ports\nDate: {}\nUpdated: {}\n\n",
        report.date,
        age(view.sans_updated_ms, now)
    );
    for port in &report.ports {
        text.push_str(&format!(
            "#{}  port {:>5}  records {}  targets {}  sources {}\n",
            port.rank, port.target_port, port.records, port.targets, port.sources
        ));
    }
    text.push_str("\nHoneypot observations, not unique attacks.");
    text
}

fn ransomware(view: &View, now: u64) -> String {
    let Some(sum) = &view.ransom else {
        return "No data yet. The first request is made shortly after start, then at most every 15 minutes.".into();
    };
    format!(
        "Disclosed ransomware incidents, {}: {}\nUpdated: {}\n\nCountries: {}\nGroups: {}\nSectors: {}\n\nCounts of what attackers published on leak sites, not confirmed incidents. No victim names are kept or shown. Personal, non-commercial use only.",
        ransom_period(sum, now),
        sum.total,
        age(view.ransom_updated_ms, now),
        join_counts(&sum.by_country),
        join_counts(&sum.by_group),
        join_counts(&sum.by_sector)
    )
}

fn spamhaus(view: &View, clipboard: &str, now: u64) -> String {
    let Some(data) = &view.spamhaus else {
        return "The Spamhaus DROP lists have not been downloaded yet. They are fetched once a day.".into();
    };
    let mut text = format!(
        "Spamhaus DROP: {} IPv4 and {} IPv6 netblocks, {} listed AS numbers.\nDownloaded: {}\n",
        data.v4.entries.len(),
        data.v6.entries.len(),
        data.asn.entries.len(),
        age(data.updated_ms, now)
    );
    let now_s = now / 1000;
    if [data.v4.meta.as_ref(), data.v6.meta.as_ref()]
        .into_iter()
        .flatten()
        .any(|m| osint_spamhaus::is_stale(m, now_s))
    {
        text.push_str("Warning: a list is more than 7 days old; do not rely on it.\n");
    }
    match osint_internetdb::parse_ip_text(clipboard) {
        Some(ip) if osint_internetdb::is_lookup_allowed(ip) => {
            match osint_spamhaus::lookup(&[&data.v4, &data.v6], ip) {
                Some(e) => text.push_str(&format!(
                    "\n{ip} is inside a netblock listed by Spamhaus DROP: {}/{} (record {}, registry {}).\nA listing is advice not to route that space, not proof that this machine is malicious.",
                    e.cidr.network, e.cidr.len, e.sbl, e.rir
                )),
                None => text.push_str(&format!("\n{ip} is not inside any listed DROP netblock. That does not mean it is safe.")),
            }
        }
        Some(_) => {
            text.push_str("\nThe copied address is not a public address; it was not checked.")
        }
        None => text.push_str(
            "\nTo check an address, copy it and open this page again. Nothing is sent anywhere.",
        ),
    }
    text
}

fn phishing(view: &View, clipboard: &str, now: u64) -> String {
    let Some(set) = &view.phish else {
        return "The phishing domain list has not been downloaded yet. It is fetched once a day (about 11 MB).".into();
    };
    let mut text = format!("Phishing.Database: {} listed domains.\n", set.len());
    let stale = view.phish_state.status(now) == FeedStatus::Stale;
    if stale {
        text.push_str("Warning: the list has not changed for 7 days or more; the feed may have stopped. It is not used for answers.\n");
    }
    match osint_phishtank::host_from_text(clipboard) {
        Some(host) if !stale => match set.lookup(&host) {
            Some(listed) => text.push_str(&format!(
                "\n{} is on the list (matched {}). Do not open it; the list can contain errors and old entries.",
                osint_phishtank::defang(&host),
                osint_phishtank::defang(&listed)
            )),
            None => text.push_str(&format!("\n{} is not on the list. That does not mean it is safe.", osint_phishtank::defang(&host))),
        },
        Some(_) => {}
        None => text.push_str("\nTo check a domain or link, copy it and open this page again. Nothing is opened or sent."),
    }
    text
}

fn certwatch(view: &View, now: u64) -> String {
    if view.ct.is_empty() {
        return "No domains polled yet. Add up to 10 of your own domains and your SSLMate key in Settings. Each domain is asked about once an hour.".into();
    }
    let mut text = String::from("Certificates seen in the public logs for your domains:\n\n");
    for d in &view.ct {
        text.push_str(&format!(
            "{}\n  known: {}{}   new since baseline: {}   checked {}\n",
            d.domain,
            d.known,
            if d.catching_up {
                "+ (still reading older history)"
            } else {
                ""
            },
            d.new_total,
            age(d.last_poll_ms, now),
        ));
        if let Some(issuer) = &d.newest_issuer {
            text.push_str(&format!("  latest issuer: {issuer}\n"));
        }
        if !d.newest_names.is_empty() {
            text.push_str(&format!("  latest names: {}\n", d.newest_names.join(", ")));
        }
    }
    text.push_str("\nOnly domains you are authorised to watch. A new certificate you did not order may mean someone else issued one for your name.");
    text
}

fn abuseipdb(view: &View, now: u64) -> String {
    if view.abuse_pending {
        return "Checking the address... Close this window and open it again in a few seconds."
            .into();
    }
    let Some(a) = &view.abuse else {
        return "Nothing checked yet. Copy one public IP address, then press \"Check copied IP...\". The address is sent to AbuseIPDB only after you confirm. Free plan: 1,000 checks a day; AtlasSOC stops at 800.".into();
    };
    match &a.outcome {
        Err(e) => format!("{}\n\n{e}", a.ip),
        Ok(r) => format!(
            "{}\nAbuse confidence score: {} of 100\nReports: {} from {} users\nLast reported: {}\nCountry: {}\nOwner: {}\nUsage: {}\nTor exit: {}\n\nChecked {}{}.\nCommunity reports, not proof. Free Individual plan, non-commercial.",
            a.ip,
            r.confidence_score,
            r.total_reports.map_or("?".into(), |n| n.to_string()),
            r.distinct_users.map_or("?".into(), |n| n.to_string()),
            r.last_reported_at.as_deref().unwrap_or("never"),
            r.country_code.as_deref().unwrap_or("?"),
            r.isp.as_deref().unwrap_or("?"),
            r.usage_type.as_deref().unwrap_or("?"),
            if r.is_tor { "yes" } else { "no" },
            age(a.at_ms, now),
            if a.from_cache { " (kept answer, under 24 h old)" } else { "" },
        ),
    }
}

fn threatfox(view: &View, now: u64) -> String {
    let Some(t) = &view.threatfox else {
        return "No data yet. Add your free abuse.ch Auth-Key in Settings; the first poll follows."
            .into();
    };
    let list = |items: &[(String, u32)]| {
        if items.is_empty() {
            "none".to_string()
        } else {
            items
                .iter()
                .map(|(n, c)| format!("{n} ({c})"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    format!(
        "New ThreatFox indicators, last 24 hours: {}\nUpdated: {}\n\nMalware families: {}\nIndicator purposes: {}\n\nCounts only: no indicator is stored, shown or opened. Community fair-use API, non-commercial.",
        t.total,
        age(view.threatfox_updated_ms, now),
        list(&t.malware),
        list(&t.threat_types),
    )
}

fn urlhaus(view: &View, now: u64) -> String {
    let Some(u) = &view.urlhaus else {
        return "No data yet. Add your free abuse.ch Auth-Key in Settings; the first poll follows."
            .into();
    };
    let list = |items: &[(String, u32)]| {
        if items.is_empty() {
            "none".to_string()
        } else {
            items
                .iter()
                .map(|(n, c)| format!("{n} ({c})"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    format!(
        "Recent malware-download links listed by abuse.ch URLhaus: {}\nOnline now: {}\nUpdated: {}\n\nThreat types: {}\nCommon tags: {}\n\nCounts only: no link or address is stored, shown or opened. Community fair-use API, non-commercial.",
        u.total,
        u.online,
        age(view.urlhaus_updated_ms, now),
        list(&u.threats),
        list(&u.tags),
    )
}

fn otx(view: &View, now: u64) -> String {
    let Some(o) = &view.otx else {
        return "No data yet. Add your free OTX API key in Settings; the first poll follows."
            .into();
    };
    let list = |items: &[(String, u32)]| {
        if items.is_empty() {
            "none".to_string()
        } else {
            items
                .iter()
                .map(|(n, c)| format!("{n} ({c})"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    format!(
        "Public OTX pulses, {}: {}\nIndicators in them: {}\nUpdated: {}\n\nMalware families: {}\nTargeted countries: {}\n\nNewest pulses:\n  {}\n\nCommunity reports; quality varies. Indicators are not shown or fetched. Non-commercial use only.",
        if o.partial { "part of the last 24 hours" } else { "last 24 hours" },
        o.pulses,
        o.indicators,
        age(view.otx_updated_ms, now),
        list(&o.families),
        list(&o.countries),
        if o.newest.is_empty() { "none".to_string() } else { o.newest.join("\n  ") },
    )
}

fn sslbl(view: &View, now: u64) -> String {
    if view.sslbl_updated_ms == 0 {
        return "No data yet. The list is fetched shortly after start, then at most every 15 minutes.".into();
    }
    format!(
        "SSL certificates blacklisted by abuse.ch: {}\nNewest listing: {}\nUpdated: {}\n\nMost common reasons:\n  {}\n\nCertificates linked to botnet command servers; context only.",
        view.sslbl_total,
        age(view.sslbl_newest_ms, now),
        age(view.sslbl_updated_ms, now),
        view.sslbl_top
            .iter()
            .map(|(k, n)| format!("{k} {n}"))
            .collect::<Vec<_>>()
            .join("\n  ")
    )
}

fn internetdb(view: &View, now: u64) -> String {
    let mut text = match &view.lookup {
        None if view.lookup_pending => {
            "Lookup in progress. Open this page again in a few seconds.".into()
        }
        None => {
            "No lookup yet. Copy an IP address and use \"Look up the copied IP address\".".into()
        }
        Some(found) => {
            let mut t = match &found.outcome {
                Ok(Some(host)) => osint_internetdb::describe(host),
                Ok(None) => format!("{}\nShodan has no information about this address. That does not mean it is safe.\n", found.ip),
                Err(error) => format!("{}\n{error}\n", found.ip),
            };
            t.push_str(&format!(
                "\nFetched: {}{}",
                age(found.at_ms, now),
                if found.from_cache {
                    " (stored answer)"
                } else {
                    ""
                }
            ));
            t
        }
    };
    if view.lookup_pending && view.lookup.is_some() {
        text.push_str("\nA newer lookup is in progress.");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ages_read_naturally() {
        assert_eq!(age(0, 5), "never");
        assert_eq!(age(1_000, 30_000), "just now");
        assert_eq!(age(1, 61_001), "1 min ago");
        assert_eq!(age(1, 3 * 3_600_000 + 1), "3 h ago");
        assert_eq!(age(1, 3 * 86_400_000 + 1), "3 days ago");
    }

    #[test]
    fn empty_view_gives_a_page_for_every_live_source() {
        let view = View::default();
        for source in [
            Source::CisaKev,
            Source::TorExit,
            Source::SansIsc,
            Source::RansomwareLive,
            Source::SpamhausDrop,
            Source::PhishTank,
            Source::Sslbl,
            Source::ShodanInternetDb,
        ] {
            let text = page(source, &view, "", 1_000_000);
            assert!(text.contains("Source:"), "{source:?}");
        }
    }

    #[test]
    fn cards_follow_the_switches_and_the_data() {
        let mut view = View::default();
        let all: Vec<String> = ["tor-exit", "ransomware-live", "sslbl"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(
            cards(&view, &all, 1_000_000).is_empty(),
            "no data, no cards"
        );
        view.tor_count = 1259;
        view.tor_updated_ms = 500_000;
        view.ransom = Some(crate::osint_ransomware::Summary {
            total: 100,
            window_days: 30,
            by_country: vec![("US".into(), 38), ("CA".into(), 7)],
            by_group: vec![("akira".into(), 6)],
            ..Default::default()
        });
        let on = cards(&view, &all, 1_000_000);
        assert_eq!(on.len(), 2);
        assert_eq!(on[0].headline, "100 INCIDENTS");
        assert_eq!(on[0].rows[0].fraction, Some(1.0));
        assert!(on[0].rows[1].fraction.unwrap() < 0.2);
        let off = cards(&view, &["tor-exit".to_string()], 1_000_000);
        assert_eq!(off.len(), 1, "a source that is off shows no card");
        assert!(cards(&view, &[], 1_000_000).is_empty());
    }

    #[test]
    fn overview_cards_say_off_waiting_or_show_rows() {
        use crate::osint::{EpssScore, KevEntry, KevWithEpss};
        const NOW: u64 = 1_798_761_600_000; // 2027-01-01T00:00:00Z
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let off = insight(&View::default(), &[], NOW);
        assert!(off
            .cards
            .iter()
            .all(|c| c.state.starts_with("OFF.") && c.rows.is_empty() && !c.credit.is_empty()));
        assert_eq!(off.stats[0].note, "SOURCE IS OFF");

        let all = names(&["cisa-kev", "ransomware-live", "threatfox", "alienvault-otx"]);
        let waiting = insight(&View::default(), &all, NOW);
        assert!(waiting.cards.iter().all(|c| c.state == "WAITING FOR DATA"));

        let entry = |vendor: &str, date: &str, epss: Option<f64>| KevWithEpss {
            kev: KevEntry {
                cve: "CVE-2026-0001".into(),
                vendor: vendor.into(),
                product: "Thing".into(),
                name: String::new(),
                date_added: date.into(),
                due_date: String::new(),
                ransomware: String::new(),
                description: String::new(),
            },
            epss: epss.map(|epss| EpssScore {
                cve: "CVE-2026-0001".into(),
                epss,
                percentile: 0.5,
            }),
        };
        let mut view = View {
            kev_updated_ms: NOW,
            ransom_updated_ms: NOW,
            otx_updated_ms: NOW,
            kev: vec![
                entry("Old", "2026-11-01", Some(0.99)),
                entry("Low", "2026-12-31", Some(0.1)),
                entry("Low", "2026-12-26", Some(0.05)),
                entry("None", "2026-12-20", None),
                entry("High", "2026-12-26", Some(0.8)),
                entry("THING", "2026-12-26", Some(0.999)),
            ],
            ransom: Some(crate::osint_ransomware::Summary {
                total: 100,
                window_days: 30,
                by_group: vec![("akira".into(), 6)],
                since_ms: Some(NOW - 4 * 86_400_000),
                listed_24h: Some(7),
                ..Default::default()
            }),
            otx: Some(crate::osint_worker::OtxSummary {
                techniques: Some(vec![("T1059".into(), 4), ("T9999".into(), 1)]),
                ..Default::default()
            }),
            ..View::default()
        };
        let shown = insight(&view, &all, NOW);
        let labels: Vec<_> = shown.cards[0].rows.iter().map(|r| &r.label[..]).collect();
        assert_eq!(labels, ["THING", "HIGH THING", "LOW THING", "NONE THING"]);
        assert_eq!(
            shown.cards[0].rows[0].value, "99%",
            "never rounded up to 100%"
        );
        assert_eq!(shown.cards[0].rows[1].value, "80%");
        assert_eq!(shown.cards[0].rows[3].value, "-");
        assert_eq!(shown.stats[0].value, "4");
        assert!(shown.stats[0].note.contains("1 SINCE YESTERDAY"));
        assert_eq!(shown.cards[1].credit, "RANSOMWARE.LIVE | SINCE 28 DEC");
        assert_eq!(shown.stats[1].note, "SINCE 28 DEC | 7 IN 24 H");
        assert_eq!(shown.cards[2].state, "NOTHING LISTED");
        assert_eq!(shown.cards[4].rows[0].label, "T1059 COMMAND SCRIPTS");
        assert_eq!(shown.cards[4].rows[1].label, "T9999");
        assert!(cards(&view, &all, NOW)
            .iter()
            .any(|c| c.title == "RANSOMWARE / SINCE 28 DEC"));

        let names: Vec<_> = shown.heroes.iter().map(|h| &h.name[..]).collect();
        assert_eq!(names, ["THING", "AKIRA"], "the highest item of each source");
        assert_eq!(
            (&shown.heroes[1].figure[..], shown.heroes[1].fraction),
            ("6", 0.06)
        );

        // Old figures say so, and a cut-off or never collected OTX answer is not presented as complete.
        let later = insight(&view, &all, NOW + 3 * 86_400_000);
        for c in [0, 1, 4] {
            assert!(
                later.cards[c].credit.starts_with("OLD DATA, 3 DAYS AGO | "),
                "{c}"
            );
        }
        assert_eq!(later.stats[1].note, "OLD DATA, 3 DAYS AGO");
        view.otx.as_mut().unwrap().partial = true;
        view.otx.as_mut().unwrap().pulses = 250;
        let part = insight(&view, &all, NOW);
        assert_eq!(part.cards[4].credit, "PART OF 24 H | ALIENVAULT OTX");
        view.otx.as_mut().unwrap().techniques = None;
        assert_eq!(insight(&view, &all, NOW).cards[4].state, "WAITING FOR DATA");

        assert!(later.stats[0].note.starts_with("OLD DATA, 3 DAYS AGO"));

        // An EPSS outage shows on the risk figures, while the KEV counts, just confirmed, stay current.
        let mut stale = view.clone();
        stale.epss_updated_ms = NOW - 3 * 86_400_000;
        stale.notes.insert("EPSS".into(), "EPSS: HTTP 503".into());
        let stale = insight(&stale, &all, NOW);
        assert!(stale.heroes[0].detail.starts_with("OLD DATA, 3 DAYS AGO"));
        assert!(stale.cards[0].credit.starts_with("OLD DATA, 3 DAYS AGO"));
        assert_eq!(stale.stats[0].note, "CISA KEV | 1 SINCE YESTERDAY");

        // Without EPSS scores nothing is called the highest risk, and the card does not say that nothing is listed.
        let mut unscored = view.clone();
        unscored.kev.iter_mut().for_each(|e| e.epss = None);
        let unscored = insight(&unscored, &all, NOW);
        assert_eq!(unscored.cards[0].state, "NO EPSS SCORES YET");
        assert!(unscored
            .heroes
            .iter()
            .all(|h| h.title != "HIGHEST RISK SOFTWARE"));

        view.notes.insert("ThreatFox".into(), "no key".into());
        assert!(insight(&view, &all, NOW).cards[3]
            .state
            .starts_with("NO DATA."));
        // Switching a source off hides its figures at once, even though the data is still held.
        let gone = insight(&view, &[], NOW);
        assert!(gone.cards.iter().all(|c| c.rows.is_empty()));
        assert_eq!(
            (&gone.stats[0].value[..], &gone.stats[1].value[..]),
            ("-", "-")
        );
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn every_card_names_its_source_and_licence() {
        use crate::osint::{EpssScore, KevEntry, KevWithEpss, SansPort, SansReport};
        use crate::osint_abusech::{ThreatFoxSummary, UrlhausSummary};
        use crate::osint_internetdb::InternetDbHost;
        use crate::osint_phishtank::parse_list;
        use crate::osint_ransomware::Summary as RansomSummary;
        use crate::osint_worker::{CtDomain, LookupView, OtxSummary, SpamhausData};
        use std::sync::Arc;

        let mut view = View::default();
        view.kev_updated_ms = 1;
        view.kev = vec![KevWithEpss {
            kev: KevEntry {
                cve: "CVE-2024-0001".into(),
                vendor: String::new(),
                product: String::new(),
                name: String::new(),
                date_added: String::new(),
                due_date: String::new(),
                ransomware: String::new(),
                description: String::new(),
            },
            epss: Some(EpssScore {
                cve: "CVE-2024-0001".into(),
                epss: 0.5,
                percentile: 0.5,
            }),
        }];
        view.tor_updated_ms = 1;
        view.tor_count = 3;
        view.sans = Some(SansReport {
            date: "2026-01-01".into(),
            ports: vec![SansPort {
                rank: 1,
                target_port: 22,
                records: 10,
                targets: 2,
                sources: 2,
            }],
        });
        view.ransom = Some(RansomSummary {
            total: 4,
            window_days: 30,
            ..RansomSummary::default()
        });
        view.otx = Some(OtxSummary::default());
        view.urlhaus = Some(UrlhausSummary::default());
        view.threatfox = Some(ThreatFoxSummary::default());
        view.ct = vec![CtDomain {
            domain: "example.com".into(),
            new_total: 1,
            ..CtDomain::default()
        }];
        view.spamhaus = Some(Arc::new(SpamhausData::default()));
        view.phish = Some(Arc::new(parse_list(b"example.com\n").unwrap()));
        view.sslbl_updated_ms = 1;
        view.sslbl_total = 2;
        view.lookup = Some(LookupView {
            ip: "203.0.113.10".into(),
            outcome: Ok(Some(InternetDbHost {
                ip: "203.0.113.10".into(),
                ports: vec![80],
                hostnames: Vec::new(),
                cpes: Vec::new(),
                tags: Vec::new(),
                vulns: Vec::new(),
            })),
            at_ms: 1_000_000,
            from_cache: true,
        });
        let enabled = [
            "cisa-kev",
            "tor-exit",
            "sans-isc",
            "ransomware-live",
            "alienvault-otx",
            "urlhaus",
            "threatfox",
            "cert-watch",
            "spamhaus-drop",
            "phishtank",
            "sslbl",
            "shodan-internetdb",
        ]
        .map(str::to_string)
        .to_vec();
        let shown = cards(&view, &enabled, 1_000_000);
        let credit = |prefix: &str| {
            shown
                .iter()
                .find(|c| c.title.starts_with(prefix))
                .unwrap_or_else(|| panic!("missing card {prefix}"))
                .credit
                .clone()
        };
        assert!(credit("KNOWN EXPLOITED").contains("FIRST EPSS"));
        assert_eq!(credit("TOR EXIT"), "TOR PROJECT");
        let sans = credit("TOP ATTACKED PORTS");
        assert!(sans.starts_with("SANS ISC"), "{sans}");
        assert!(sans.contains("CC BY-NC-SA"), "{sans}");
        assert!(credit("RANSOMWARE").contains("NON-COMMERCIAL"));
        assert!(credit("OTX").contains("NON-COMMERCIAL"));
        assert!(credit("URLHAUS").contains("FAIR USE"));
        assert!(credit("THREATFOX").contains("FAIR USE"));
        assert!(credit("CERTIFICATE WATCH").contains("SSLMATE"));
        assert!(credit("SHODAN").contains("NON-COMMERCIAL"));
        let lists = credit("THREAT LISTS");
        assert!(lists.contains("MIT"), "{lists}");
        assert!(lists.contains("PHISHING.DATABASE"), "{lists}");
        assert!(lists.contains("CC0"), "{lists}");
        assert!(lists.contains("SPAMHAUS"), "{lists}");
        let phish_only = cards(&view, &["phishtank".to_string()], 1_000_000);
        assert_eq!(phish_only.len(), 1);
        assert!(phish_only[0].credit.starts_with("MIT"));
        assert!(phish_only[0].credit.contains("PHISHING.DATABASE"));
    }
}
