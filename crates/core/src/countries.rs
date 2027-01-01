//! Cached country polygons and telemetry-driven country highlights.
use crate::feed::{Record, Snapshot};
use serde::Deserialize;
use std::collections::{HashMap, VecDeque};
use std::sync::OnceLock;
use tiny_skia::{FillRule, Paint, Path, PathBuilder, Pixmap, Stroke, Transform};

pub const HIGHLIGHT_MS: u64 = 6000;
#[derive(Deserialize)]
struct Geometry {
    aliases: Vec<String>,
    polygons: Vec<Vec<Vec<[f64; 2]>>>,
}
pub struct CountryMap {
    paths: Vec<Vec<Path>>,
    aliases: HashMap<String, usize>,
    /// Raw lon/lat polygons (outer ring first) for hit testing, plus display code and name.
    rings: Vec<Vec<Vec<Vec<[f64; 2]>>>>,
    labels: Vec<(String, String)>,
    /// Label point per country: area centroid of its largest landmass (lon, lat).
    anchors: Vec<Option<(f64, f64)>>,
}
fn key(name: &str) -> String {
    name.trim().to_lowercase()
}
fn bundled_geometry() -> Vec<Geometry> {
    serde_json::from_str(include_str!("../../../assets/countries.json"))
        .expect("bundled country geometry")
}
#[derive(Deserialize)]
struct AliasSource {
    aliases: Vec<String>,
}
/// Alias to bundled index. The first alias wins. Canonical overrides are applied after that.
/// Polygon geometry is not read: the name lookup must not build paths, anchors or rings.
fn alias_map<'a>(countries: impl IntoIterator<Item = &'a [String]>) -> HashMap<String, usize> {
    let mut aliases = HashMap::new();
    for (index, names) in countries.into_iter().enumerate() {
        for alias in names {
            aliases.entry(key(alias)).or_insert(index);
        }
    }
    for (alias, canonical) in [
        ("UK", "GB"),
        ("United States", "US"),
        ("USA", "US"),
        // ISO 3166 spellings that providers use; the bundled map has the short names.
        ("Viet Nam", "VN"),
        ("Korea, Republic of", "KR"),
        ("Korea, Democratic People's Republic of", "KP"),
        ("Iran, Islamic Republic of", "IR"),
        ("Türkiye", "TR"),
        ("Turkiye", "TR"),
        ("Venezuela, Bolivarian Republic of", "VE"),
        ("Bolivia, Plurinational State of", "BO"),
        ("Tanzania, United Republic of", "TZ"),
        ("Moldova, Republic of", "MD"),
        ("Syrian Arab Republic", "SY"),
        ("Lao People's Democratic Republic", "LA"),
        ("Brunei Darussalam", "BN"),
        ("Taiwan, Province of China", "TW"),
        ("Palestine, State of", "PS"),
        ("Congo, The Democratic Republic of the", "CD"),
        ("South Korea", "KR"),
        ("North Korea", "KP"),
        ("Ivory Coast", "CI"),
    ] {
        if let Some(index) = aliases.get(&key(canonical)).copied() {
            aliases.insert(key(alias), index);
        }
    }
    aliases
}
fn country_aliases() -> &'static HashMap<String, usize> {
    static ALIASES: OnceLock<HashMap<String, usize>> = OnceLock::new();
    ALIASES.get_or_init(|| {
        let rows: Vec<AliasSource> =
            serde_json::from_str(include_str!("../../../assets/countries.json"))
                .expect("bundled country aliases");
        alias_map(rows.iter().map(|row| row.aliases.as_slice()))
    })
}
/// Bundled country index for a name, ISO code or known alias. Empty and unknown names are `None`.
pub(crate) fn index_of(name: &str) -> Option<usize> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    country_aliases().get(&key(trimmed)).copied()
}
/// At most three receipt timestamps per bundled country, independent of traffic volume.
#[derive(Default)]
pub struct Activity {
    last_seen: HashMap<usize, [Option<u64>; 3]>,
}
impl Activity {
    pub fn record(&mut self, record: &Record, received_ms: u64) {
        let class = record.class();
        if class > 2 {
            return;
        }
        for location in [&record.source, &record.destination] {
            if let Some(&country) = country_aliases().get(&key(&location.country)) {
                let times = self.last_seen.entry(country).or_insert([None; 3]);
                times[class] = Some(times[class].map_or(received_ms, |last| last.max(received_ms)));
            }
        }
    }
    pub fn snapshot(&self) -> Vec<(usize, [Option<u64>; 3])> {
        let mut entries: Vec<_> = self
            .last_seen
            .iter()
            .map(|(&id, &times)| (id, times))
            .collect();
        entries.sort_by_key(|entry| entry.0);
        entries
    }
}
/// Minutes of per-country severity counts kept for the SOC view's calm summaries.
pub const COUNT_MINUTES: u64 = 5;
const TOTAL: usize = usize::MAX;
/// Counts per class for each minute, oldest first.
type Minutes = VecDeque<(u64, [u64; 3])>;
/// Per-minute malicious/suspicious/benign receipt counts for each bundled country (as source or
/// destination, once per record) and overall. Bounded: at most COUNT_MINUTES buckets per country.
#[derive(Default)]
pub struct Counts {
    minutes: HashMap<usize, Minutes>,
    /// The same counts per pair of countries, smaller index first; equal indexes for a domestic record.
    pairs: HashMap<(usize, usize), Minutes>,
    pruned_minute: u64,
}
/// One more record of `class` in this minute; minutes outside the window are dropped.
fn add(buckets: &mut Minutes, minute: u64, class: usize) {
    match buckets.back_mut() {
        Some(last) if last.0 == minute => last.1[class] += 1,
        _ => {
            let mut counts = [0; 3];
            counts[class] = 1;
            buckets.push_back((minute, counts));
        }
    }
    while buckets
        .front()
        .is_some_and(|b| b.0 + COUNT_MINUTES <= minute)
    {
        buckets.pop_front();
    }
}
/// Counts of the buckets inside the window that ends in minute `now`.
fn sum(buckets: &Minutes, now: u64) -> [u64; 3] {
    let mut total = [0; 3];
    for (minute, counts) in buckets {
        if *minute <= now && minute + COUNT_MINUTES > now {
            for class in 0..3 {
                total[class] += counts[class];
            }
        }
    }
    total
}
/// Stands for a country that is not on the bundled map (for example Singapore) as the other side of a record.
pub const OFF_MAP: usize = usize::MAX;
/// Records between two countries in the window: (one, other, counts per class).
pub type Pairs = Vec<(usize, usize, [u64; 3])>;
impl Counts {
    pub fn record(&mut self, record: &Record, received_ms: u64) {
        let class = record.class();
        if class > 2 {
            return;
        }
        let minute = received_ms / 60_000;
        let mut keys = vec![TOTAL];
        for location in [&record.source, &record.destination] {
            if let Some(&country) = country_aliases().get(&key(&location.country)) {
                if !keys.contains(&country) {
                    keys.push(country);
                }
            }
        }
        for &k in &keys {
            add(self.minutes.entry(k).or_default(), minute, class);
        }
        // With one country twice it is domestic; a place that is not on the bundled map counts as `OFF_MAP`.
        let [a, b] = [&record.source, &record.destination].map(|l| {
            let known = country_aliases().get(&key(&l.country)).copied();
            known.unwrap_or(OFF_MAP)
        });
        if a != OFF_MAP || b != OFF_MAP {
            let pair = (a.min(b), a.max(b));
            add(self.pairs.entry(pair).or_default(), minute, class);
        }
        // Once a minute, forget pairs that have gone quiet, so the table follows the window.
        if minute != self.pruned_minute {
            self.pruned_minute = minute;
            self.pairs
                .retain(|_, b| b.back().is_some_and(|b| b.0 + COUNT_MINUTES > minute));
        }
    }
    /// Records between each two countries inside the last COUNT_MINUTES minutes.
    pub fn pairs(&self, now_ms: u64) -> Pairs {
        let now = now_ms / 60_000;
        let mut pairs: Pairs = self
            .pairs
            .iter()
            .map(|(&(a, b), buckets)| (a, b, sum(buckets, now)))
            .filter(|(.., c)| c.iter().any(|&n| n > 0))
            .collect();
        pairs.sort_unstable_by_key(|p| (p.0, p.1));
        pairs
    }
    /// Counts inside the last COUNT_MINUTES minutes: per country (sorted by index) and overall.
    pub fn summary(&self, now_ms: u64) -> (Vec<(usize, [u64; 3])>, [u64; 3]) {
        let now = now_ms / 60_000;
        let mut countries: Vec<_> = self
            .minutes
            .iter()
            .filter(|(&k, _)| k != TOTAL)
            .map(|(&k, buckets)| (k, sum(buckets, now)))
            .filter(|(_, c)| c.iter().any(|&n| n > 0))
            .collect();
        countries.sort_by_key(|entry| entry.0);
        let total = self.minutes.get(&TOTAL).map_or([0; 3], |b| sum(b, now));
        (countries, total)
    }
}
/// Area-weighted centroid of the outer ring of the largest polygon (shoelace formula).
fn anchor(polygons: &[Vec<Vec<[f64; 2]>>]) -> Option<(f64, f64)> {
    let area_centroid = |ring: &[[f64; 2]]| {
        let (mut area, mut cx, mut cy) = (0., 0., 0.);
        for i in 0..ring.len() {
            let ([x0, y0], [x1, y1]) = (ring[i], ring[(i + 1) % ring.len()]);
            let cross = x0 * y1 - x1 * y0;
            area += cross;
            cx += (x0 + x1) * cross;
            cy += (y0 + y1) * cross;
        }
        (area.abs() / 2., cx / (3. * area), cy / (3. * area))
    };
    let (_, ring, (x, y)) = polygons
        .iter()
        .filter_map(|polygon| polygon.first())
        .filter(|ring| ring.len() >= 3)
        .map(|ring| (area_centroid(ring), ring))
        .filter(|((area, x, y), _)| *area > 0. && x.is_finite() && y.is_finite())
        .map(|((area, x, y), ring)| (area, ring, (x, y)))
        .max_by(|a, b| a.0.total_cmp(&b.0))?;
    if contains(ring, x, y) {
        return Some((x, y));
    }
    // Concave shapes (e.g. Norway): use the middle of the widest inside span at that latitude.
    let mut crossings: Vec<f64> = (0..ring.len())
        .filter_map(|i| {
            let ([x0, y0], [x1, y1]) = (ring[i], ring[(i + 1) % ring.len()]);
            ((y0 > y) != (y1 > y)).then_some(x0 + (y - y0) * (x1 - x0) / (y1 - y0))
        })
        .collect();
    crossings.sort_by(f64::total_cmp);
    crossings
        .as_chunks::<2>()
        .0
        .iter()
        .max_by(|a, b| (a[1] - a[0]).total_cmp(&(b[1] - b[0])))
        .map(|span| ((span[0] + span[1]) / 2., y))
        .or(Some((x, y)))
}
/// Ray-casting point-in-ring test in lon/lat degrees.
fn contains(ring: &[[f64; 2]], lon: f64, lat: f64) -> bool {
    let mut inside = false;
    let mut j = ring.len().wrapping_sub(1);
    for i in 0..ring.len() {
        let ([xi, yi], [xj, yj]) = (ring[i], ring[j]);
        if (yi > lat) != (yj > lat) && lon < (xj - xi) * (lat - yi) / (yj - yi) + xi {
            inside = !inside;
        }
        j = i;
    }
    inside
}
impl Default for CountryMap {
    fn default() -> Self {
        Self::new()
    }
}
impl CountryMap {
    pub fn new() -> Self {
        let geometry = bundled_geometry();
        let aliases = alias_map(geometry.iter().map(|country| country.aliases.as_slice()));
        let mut paths = Vec::new();
        let mut rings = Vec::new();
        let mut labels = Vec::new();
        let mut anchors = Vec::new();
        for country in geometry {
            let code = country
                .aliases
                .iter()
                .find(|a| a.len() == 2)
                .cloned()
                .unwrap_or_default();
            let name = country
                .aliases
                .iter()
                .find(|a| a.len() > 3)
                .cloned()
                .unwrap_or_else(|| code.clone());
            labels.push((code, name));
            anchors.push(anchor(&country.polygons));
            rings.push(country.polygons.clone());
            let mut polygons = Vec::new();
            for polygon in country.polygons {
                let mut builder = PathBuilder::new();
                for ring in polygon {
                    for (i, [lon, lat]) in ring.into_iter().enumerate() {
                        let (x, y) = super::render::xy(lon, lat);
                        if i == 0 {
                            builder.move_to(x, y);
                        } else {
                            builder.line_to(x, y);
                        }
                    }
                    builder.close();
                }
                if let Some(path) = builder.finish() {
                    polygons.push(path);
                }
            }
            paths.push(polygons);
        }
        Self {
            paths,
            aliases,
            rings,
            labels,
            anchors,
        }
    }
    /// Label point (lon, lat) for icons: centroid of the country's largest landmass.
    pub fn anchor(&self, index: usize) -> Option<(f64, f64)> {
        self.anchors.get(index).copied().flatten()
    }
    /// ISO alpha-2 code and display name of a bundled country.
    pub fn label(&self, index: usize) -> Option<(&str, &str)> {
        self.labels
            .get(index)
            .map(|(code, name)| (code.as_str(), name.as_str()))
    }
    /// Country containing a lon/lat point (even-odd across all rings, so holes stay outside).
    pub fn at(&self, lon: f64, lat: f64) -> Option<usize> {
        self.rings.iter().position(|polygons| {
            polygons.iter().any(|polygon| {
                polygon
                    .iter()
                    .filter(|ring| contains(ring, lon, lat))
                    .count()
                    % 2
                    == 1
            })
        })
    }
    /// Flat id image for per-pixel lookup (globe view): every country is filled with `index + 1`
    /// (red = high byte, green = low byte), no anti-aliasing, so each pixel names one country or none.
    pub(crate) fn fill_ids(&self, pixmap: &mut Pixmap) {
        let (sx, sy) = (pixmap.width() as f32 / 940., pixmap.height() as f32 / 470.);
        let transform = Transform::from_row(sx, 0., 0., sy, -45. * sx, -230. * sy);
        pixmap.fill(tiny_skia::Color::TRANSPARENT);
        for (index, paths) in self.paths.iter().enumerate() {
            let id = index as u32 + 1;
            let mut paint = Paint::default();
            paint.set_color_rgba8((id >> 8) as u8, id as u8, 0, 255);
            paint.anti_alias = false;
            for path in paths {
                pixmap.fill_path(path, &paint, FillRule::EvenOdd, transform, None);
            }
        }
    }
    /// Fill whole countries with per-country colour and opacity; borders stay on top.
    pub fn fill(&self, pixmap: &mut Pixmap, fills: &[(usize, [u8; 3], u8)]) {
        pixmap.fill(tiny_skia::Color::TRANSPARENT);
        for &(index, rgb, alpha) in fills {
            if let Some(paths) = self.paths.get(index) {
                let mut paint = Paint::default();
                paint.set_color_rgba8(rgb[0], rgb[1], rgb[2], alpha);
                for path in paths {
                    pixmap.fill_path(path, &paint, FillRule::EvenOdd, Transform::identity(), None);
                }
            }
        }
        self.borders(pixmap);
    }
    /// Emphasise country borders (used for informational layers that must not look like severity).
    pub fn outline(&self, pixmap: &mut Pixmap, outlines: &[(usize, f32, u8)], rgb: [u8; 3]) {
        for &(index, width, alpha) in outlines {
            if let Some(paths) = self.paths.get(index) {
                let mut paint = Paint::default();
                paint.set_color_rgba8(rgb[0], rgb[1], rgb[2], alpha);
                for path in paths {
                    pixmap.stroke_path(
                        path,
                        &paint,
                        &Stroke {
                            width,
                            ..Default::default()
                        },
                        Transform::identity(),
                        None,
                    );
                }
            }
        }
    }
    /// Highlight both reported endpoints. Unknown categories/countries stay neutral.
    /// Most severe observation still inside the receipt-time window wins.
    pub fn classes(&self, snapshot: &Snapshot) -> Vec<Option<usize>> {
        let mut classes = vec![None; self.paths.len()];
        for (index, times) in &snapshot.country_activity {
            if let Some(result) = classes.get_mut(*index) {
                *result = times.iter().position(|time| {
                    time.is_some_and(|received| {
                        received <= snapshot.now_ms && snapshot.now_ms - received < HIGHLIGHT_MS
                    })
                });
            }
        }
        classes
    }
    /// Bundled country index for an ISO alpha-2 code or a known alias.
    pub fn index(&self, code: &str) -> Option<usize> {
        self.aliases.get(&key(code)).copied()
    }
    /// Shade whole countries in one colour at per-country opacity; borders stay on top.
    pub fn shade(&self, pixmap: &mut Pixmap, shades: &[(usize, u8)], rgb: [u8; 3]) {
        pixmap.fill(tiny_skia::Color::TRANSPARENT);
        for &(index, alpha) in shades {
            if let Some(paths) = self.paths.get(index) {
                let mut paint = Paint::default();
                paint.set_color_rgba8(rgb[0], rgb[1], rgb[2], alpha);
                for path in paths {
                    pixmap.fill_path(path, &paint, FillRule::EvenOdd, Transform::identity(), None);
                }
            }
        }
        self.borders(pixmap);
    }
    pub fn borders(&self, pixmap: &mut Pixmap) {
        self.borders_with(pixmap, Transform::identity(), 0.65);
    }
    fn borders_with(&self, pixmap: &mut Pixmap, transform: Transform, width: f32) {
        let mut paint = Paint::default();
        paint.set_color_rgba8(70, 108, 124, 190);
        for paths in &self.paths {
            for path in paths {
                pixmap.stroke_path(
                    path,
                    &paint,
                    &Stroke {
                        width,
                        ..Default::default()
                    },
                    transform,
                    None,
                );
            }
        }
    }
    pub fn highlights(&self, pixmap: &mut Pixmap, classes: &[Option<usize>]) {
        self.highlights_with(pixmap, classes, Transform::identity(), 0.65);
    }
    /// `highlights` with a caller-supplied fill alpha (theme support).
    pub fn highlights_alpha(&self, pixmap: &mut Pixmap, classes: &[Option<usize>], alpha: u8) {
        pixmap.fill(tiny_skia::Color::TRANSPARENT);
        for (paths, class) in self.paths.iter().zip(classes) {
            if let Some(class) = class {
                let rgb = super::render::color(*class);
                let mut paint = Paint::default();
                paint.set_color_rgba8(rgb[0], rgb[1], rgb[2], alpha);
                for path in paths {
                    pixmap.fill_path(path, &paint, FillRule::EvenOdd, Transform::identity(), None);
                }
            }
        }
        self.borders_with(pixmap, Transform::identity(), 0.65);
    }
    /// `highlights` for a map drawn at another position or scale.
    pub fn highlights_with(
        &self,
        pixmap: &mut Pixmap,
        classes: &[Option<usize>],
        transform: Transform,
        border: f32,
    ) {
        pixmap.fill(tiny_skia::Color::TRANSPARENT);
        for (paths, class) in self.paths.iter().zip(classes) {
            if let Some(class) = class {
                let rgb = super::render::color(*class);
                let mut paint = Paint::default();
                paint.set_color_rgba8(rgb[0], rgb[1], rgb[2], 85);
                for path in paths {
                    pixmap.fill_path(path, &paint, FillRule::EvenOdd, transform, None);
                }
            }
        }
        // Borders remain visible above shaded country polygons.
        self.borders_with(pixmap, transform, border);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::State;
    #[test]
    fn iso_spellings_find_the_bundled_country() {
        for (name, code) in [
            ("Viet Nam", "VN"),
            ("Korea, Republic of", "KR"),
            ("Iran, Islamic Republic of", "IR"),
            ("Türkiye", "TR"),
            ("Venezuela, Bolivarian Republic of", "VE"),
            ("Syrian Arab Republic", "SY"),
            ("Tanzania, United Republic of", "TZ"),
            ("Moldova, Republic of", "MD"),
            ("Taiwan, Province of China", "TW"),
        ] {
            assert!(index_of(name).is_some(), "{name}");
            assert_eq!(index_of(name), index_of(code), "{name}");
        }
    }

    #[test]
    fn classification_conflicts_expiry_and_unknowns() {
        let map = CountryMap::new();
        let mut state = State::default();
        for (intention, time) in [("malicious", 1000), ("benign", 2000), ("suspicious", 2500)] {
            let row = serde_json::json!({"source":{"latitude":52,"longitude":5,"country":"NL"},"destination":{"latitude":40,"longitude":-100,"country":"United States"},"intention":intention});
            state.ingest(&row.to_string(), time);
        }
        let nl = map.aliases["nl"];
        let us = map.aliases["us"];
        let classes = map.classes(&state.snapshot(3000));
        assert_eq!(classes[nl], Some(0));
        assert_eq!(classes[us], Some(0));
        assert_eq!(map.classes(&state.snapshot(7000))[nl], Some(1));
        assert!(map
            .classes(&state.snapshot(8500))
            .iter()
            .all(Option::is_none));
        assert!(map
            .classes(&state.snapshot(999))
            .iter()
            .all(Option::is_none));
        state.ingest(r#"{"source":{"latitude":0,"longitude":0,"country":"??"},"destination":{"latitude":52,"longitude":5,"country":"NL"},"intention":"unknown"}"#,9000);
        assert!(map
            .classes(&state.snapshot(9000))
            .iter()
            .all(Option::is_none));
    }
    #[test]
    fn traffic_volume_does_not_expire_country_highlights() {
        let map = CountryMap::new();
        let mut state = State::default();
        let row = |source: &str, destination: &str, intention: &str| {
            serde_json::json!({
                "source":{"latitude":0,"longitude":0,"country":source},
                "destination":{"latitude":0,"longitude":0,"country":destination},
                "intention":intention
            })
            .to_string()
        };
        state.ingest(&row("NL", "DE", "malicious"), 1000);
        for _ in 0..1000 {
            state.ingest(&row("US", "SE", "benign"), 1001);
        }
        let snapshot = state.snapshot(2000);
        assert_eq!(snapshot.recent.len(), 600);
        assert_eq!(map.classes(&snapshot)[map.aliases["nl"]], Some(0));
        assert_eq!(map.classes(&snapshot)[map.aliases["de"]], Some(0));
        state.ingest(&row("NL", "Germany", "suspicious"), 3000);
        assert_eq!(
            map.classes(&state.snapshot(6999))[map.aliases["nl"]],
            Some(0)
        );
        assert_eq!(
            map.classes(&state.snapshot(7000))[map.aliases["nl"]],
            Some(1)
        );
        assert_eq!(map.classes(&state.snapshot(9000))[map.aliases["nl"]], None);
        let before = state.snapshot(9000).country_activity.len();
        for index in 0..1000 {
            state.ingest(&row(&format!("unknown-{index}"), "??", "malicious"), 9000);
        }
        assert_eq!(state.snapshot(9000).country_activity.len(), before);
    }
    #[test]
    fn polygon_holes_and_separate_parts_are_preserved() {
        let map = CountryMap::new();
        assert!(map.paths.len() > 170);
        assert!(map.paths[map.aliases["fj"]].len() > 1);
        // South Africa includes the Lesotho hole; never build each ring as a solid fill.
        assert_eq!(map.aliases["south africa"], map.aliases["za"]);
        let mut pixels = Pixmap::new(crate::WIDTH, crate::HEIGHT).unwrap();
        let mut classes = vec![None; map.paths.len()];
        classes[map.aliases["za"]] = Some(0);
        map.highlights(&mut pixels, &classes);
        let (x, y) = super::super::render::xy(28.5, -29.5);
        let i = (y as usize * crate::WIDTH as usize + x as usize) * 4;
        assert_eq!(
            pixels.data()[i + 3],
            0,
            "Lesotho interior must remain unfilled"
        );
    }
    #[test]
    fn alias_lookup_matches_the_map() {
        let map = CountryMap::new();
        assert_eq!(country_aliases(), &map.aliases);
        assert_eq!(index_of("FJ"), Some(0));
        assert_eq!(index_of("  uk "), map.index("GB"));
        assert_eq!(index_of("USA"), map.index("US"));
        assert_eq!(index_of("United States"), map.index("US"));
        assert_eq!(index_of("South Korea"), map.index("KR"));
        assert_eq!(index_of("North Korea"), map.index("KP"));
        assert_eq!(index_of("Ivory Coast"), map.index("CI"));
        assert_eq!(index_of(""), None);
        assert_eq!(index_of("   "), None);
        assert_eq!(index_of("not-a-country"), None);
    }
    #[test]
    fn alias_map_keeps_the_first_duplicate_then_applies_overrides() {
        let geometry = [
            Geometry {
                aliases: vec![" AA ".into(), "Shared".into()],
                polygons: vec![],
            },
            Geometry {
                aliases: vec!["shared".into(), "BB".into()],
                polygons: vec![],
            },
            Geometry {
                aliases: vec!["GB".into(), "United Kingdom".into()],
                polygons: vec![],
            },
        ];
        let aliases = alias_map(geometry.iter().map(|country| country.aliases.as_slice()));
        assert_eq!(aliases.get("aa"), Some(&0));
        assert_eq!(aliases.get("shared"), Some(&0));
        assert_eq!(aliases.get("bb"), Some(&1));
        assert_eq!(aliases.get("gb"), Some(&2));
        assert_eq!(aliases.get("uk"), Some(&2));
        assert_eq!(aliases.get("united kingdom"), Some(&2));
    }
}
