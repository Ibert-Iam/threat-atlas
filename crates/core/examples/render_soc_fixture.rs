//! Offline visual QA only: deterministic synthetic records and Radar rows, never production telemetry.
use std::{fs, path::Path};
use threat_atlas_core::{
    feed::State,
    osint::{EpssScore, KevEntry, KevWithEpss, SansPort, SansReport},
    osint_abusech::ThreatFoxSummary,
    osint_ransomware::{CountryClaims, Summary},
    osint_text,
    osint_worker::{OtxSummary, View},
    radar,
    render::soc::{SocView, Theme},
    HEIGHT, WIDTH,
};
/// Synthetic OSINT figures for the Overview and Threats layouts.
fn osint_view(now: u64) -> View {
    let list = |v: &[(&str, u32)]| v.iter().map(|(k, n)| (k.to_string(), *n)).collect();
    let kev = [
        ("Vendor A", 0.94),
        ("Vendor B", 0.88),
        ("A Vendor With A Long Name", 0.71),
        ("Vendor D", 0.5),
        ("Vendor E", 0.02),
    ];
    View {
        kev_updated_ms: now,
        kev: kev
            .iter()
            .map(|(vendor, epss)| KevWithEpss {
                kev: KevEntry {
                    cve: "CVE-2025-0000".into(),
                    vendor: vendor.to_string(),
                    product: "Example Product".into(),
                    name: String::new(),
                    date_added: "2025-12-30".into(),
                    due_date: String::new(),
                    ransomware: String::new(),
                    description: String::new(),
                },
                epss: Some(EpssScore {
                    cve: "CVE-2025-0000".into(),
                    epss: *epss,
                    percentile: 0.5,
                }),
            })
            .collect(),
        sans: Some(SansReport {
            date: "2026-01-01".into(),
            ports: [23, 22, 445, 3389]
                .iter()
                .enumerate()
                .map(|(i, port)| SansPort {
                    rank: i as u32 + 1,
                    target_port: *port,
                    records: 800_000 / (i as u64 + 1),
                    targets: 1,
                    sources: 1,
                })
                .collect(),
        }),
        ransom: Some(Summary {
            total: 100,
            window_days: 30,
            by_group: list(&[
                ("group a", 31),
                ("group b", 24),
                ("group c", 17),
                ("group d", 12),
                ("group e", 9),
            ]),
            by_sector: list(&[
                ("Manufacturing", 34),
                ("Healthcare", 22),
                ("Technology", 19),
                ("Financial Services", 13),
                ("Agriculture and Food Production", 8),
            ]),
            since_ms: Some(now - 4 * 86_400_000),
            listed_24h: Some(18),
            per_country: Some(
                [(
                    "US".to_string(),
                    CountryClaims {
                        total: 41,
                        by_group: list(&[("group b", 14), ("group a", 11), ("group d", 6)]),
                        by_sector: list(&[("Healthcare", 13), ("Manufacturing", 9)]),
                    },
                )]
                .into(),
            ),
            ..Summary::default()
        }),
        threatfox: Some(ThreatFoxSummary {
            total: 500,
            malware: list(&[
                ("Family A", 210),
                ("Family B", 165),
                ("Family C", 98),
                ("Family D", 61),
                ("Family E", 40),
            ]),
            ..ThreatFoxSummary::default()
        }),
        otx: Some(OtxSummary {
            techniques: Some(list(&[
                ("T1059", 28),
                ("T1078", 21),
                ("T1566", 19),
                ("T1071", 12),
                ("T1999", 7),
            ])),
            techniques_by_country: Some(
                [(
                    "United States".to_string(),
                    list(&[("T1566", 9), ("T1059", 4)]),
                )]
                .into(),
            ),
            ..OtxSummary::default()
        }),
        ..View::default()
    }
}
const RADAR: &str = r#"{"success":true,"result":{"meta":{"lastUpdated":"2026-01-01T00:00:00Z","normalization":"PERCENTAGE","dateRange":[{"startTime":"2025-12-31T00:00:00Z","endTime":"2026-01-01T00:00:00Z"}]},"top_0":[{"originCountryAlpha2":"BR","originCountryName":"Brazil","targetCountryAlpha2":"US","targetCountryName":"United States","value":"7.4"},{"originCountryAlpha2":"CN","originCountryName":"China","targetCountryAlpha2":"DE","targetCountryName":"Germany","value":"3.2"},{"originCountryAlpha2":"US","originCountryName":"United States","value":"4.5"},{"originCountryAlpha2":"HK","originCountryName":"Hong Kong","value":"2.1"},{"originCountryAlpha2":"BR","originCountryName":"Brazil","value":"2.5"}]}}"#;
fn main() {
    let output = std::env::args().nth(1).expect("output directory");
    fs::create_dir_all(&output).unwrap();
    let places = [
        ("US", 39., -98.),
        ("CN", 35., 104.),
        ("BR", -14., -52.),
        ("DE", 51., 10.),
        ("NL", 52., 5.),
        ("RU", 61., 100.),
        ("IN", 21., 79.),
        ("FR", 46., 2.),
        ("GB", 54., -2.),
        ("JP", 36., 138.),
    ];
    let mut state = State::default();
    let mut view = SocView::new();
    // Optional: `dashboard`, `overview` or `threats` theme (`overview-off`, `threats-off`: every source off) and a country code to focus (shows the dashboard callout).
    let dashboard = std::env::args().nth(2).as_deref() == Some("dashboard");
    let kind = std::env::args().nth(2).unwrap_or_default();
    if dashboard {
        view.options.theme = Theme::Dashboard;
    }
    if kind.starts_with("overview") || kind.starts_with("threats") {
        view.options.theme = if kind.starts_with("threats") {
            Theme::Threats
        } else {
            Theme::Overview
        };
        let on = [
            "cisa-kev",
            "sans-isc",
            "ransomware-live",
            "threatfox",
            "alienvault-otx",
        ];
        let enabled: Vec<String> = if !kind.ends_with("-off") {
            on.iter().map(|s| s.to_string()).collect()
        } else {
            Vec::new()
        };
        let now = 1_767_225_600_000;
        view.intel = osint_text::cards(&osint_view(now), &enabled, now);
        view.insight = osint_text::insight(&osint_view(now), &enabled, now);
    }
    // Optional fourth argument: frame width.
    let width = std::env::args()
        .nth(4)
        .and_then(|w| w.parse().ok())
        .map_or(WIDTH, |w| view.set_width(w));
    let focus = std::env::args().nth(3);
    let radar_data = radar::parse(RADAR.as_bytes()).unwrap();
    let start = 1_767_225_600_000u64; // 2026-01-01T00:00:00Z
    for frame in 0..80u64 {
        let now = start + frame * 125;
        for i in 0..40usize {
            let (s, d) = (places[(i + frame as usize) % 10], places[(i * 7 + 3) % 10]);
            let intention =
                ["malicious", "suspicious", "benign", "benign"][(i + frame as usize) % 4];
            let row = format!(
                r#"{{"source":{{"latitude":{},"longitude":{},"country":"{}"}},"destination":{{"latitude":{},"longitude":{},"country":"{}"}},"intention":"{intention}"}}"#,
                s.1, s.2, s.0, d.1, d.2, d.0
            );
            state.ingest(&row, now);
        }
        if frame == 0 {
            view.options.focus = focus.as_deref().and_then(|code| {
                (0..1440)
                    .step_by(4)
                    .flat_map(|x| (230..700).step_by(4).map(move |y| (x, y)))
                    .find_map(|(x, y)| {
                        let index = view.country_at(x as f32, y as f32)?;
                        (view
                            .inspect(x as f32, y as f32, None)?
                            .contains(&format!("\"code\":\"{code}\"")))
                        .then_some(index)
                    })
            });
        }
        let pixels = view
            .draw(
                &state.snapshot(now),
                state.counts(now),
                Some(&radar_data),
                start,
            )
            .to_vec();
        if frame == 79 {
            let pix = tiny_skia::Pixmap::from_vec(
                pixels,
                tiny_skia::IntSize::from_wh(width, HEIGHT).unwrap(),
            )
            .unwrap();
            if kind.starts_with("overview") {
                pix.save_png(Path::new(&output).join(format!("soc-{kind}-{width}.png")))
                    .unwrap();
                return;
            }
            pix.save_png(Path::new(&output).join(if dashboard {
                "soc-dashboard-test-fixture.png"
            } else {
                "soc-calm-test-fixture.png"
            }))
            .unwrap();
        }
    }
}
