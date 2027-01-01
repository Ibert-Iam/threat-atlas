//! Overview layout of the SOC view: six number tiles, the shared map, countries and latest records beside it, and
//! five equal "top 5" cards from the optional OSINT sources underneath. Same map, arcs and data rules as the other
//! layouts; only the frame around the map differs. OSINT figures use the information colour, never severity colours.
use super::soc::{
    counter_text, draw_port_block, severity, short_name, top_countries, IntelCard, IntelRow, Line,
    Options, CLASSIC_PANEL, CLASS_NAMES, INFO, OTHER_PLACE, TEXT,
};
use super::widgets::{heat, Area, Shape};
use super::{Renderer, MUTED};
use crate::feed::Snapshot;
use std::{borrow::Cow, collections::BTreeMap};
use tiny_skia::*;

pub const CARDS: usize = 5;
/// The right-hand area holds two columns from this width on; narrower frames stack the two lists.
const TWO_COLUMNS_MIN: f32 = 540.;
const RIGHT_X: f32 = 1025.;
const TOP: f32 = 205.;
const BODY_H: f32 = 510.;
const CARDS_Y: f32 = 730.;
const CARDS_H: f32 = 132.;
const GAP: f32 = 15.;
// The footer line stays free.
const _: () = assert!(CARDS_Y + CARDS_H < 875.);
/// Advance of the 11 px and 12 px text, rounded up.
const CHAR_11: f32 = 7.;
const CHAR_12: f32 = 7.5;

/// A number with one line of context.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stat {
    pub label: String,
    pub value: String,
    pub note: String,
    /// A worldwide number while a country is marked: its source has no country.
    pub global: bool,
}

/// One widget. Without rows, `state` says why. Widgets whose source is off are left out.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TopCard {
    pub on: bool,
    pub shape: Shape,
    pub title: String,
    pub credit: String,
    pub rows: Vec<IntelRow>,
    pub state: String,
    /// Worldwide figures while a country is marked: shown dimmed and labelled, because the source has no country.
    pub global: bool,
}

/// Which question a hero answers; the country filter replaces the ransomware ones.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Topic {
    #[default]
    Software,
    RansomGroup,
    RansomSector,
}

/// The highest item of one source, shown large in the Threats layout.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hero {
    pub topic: Topic,
    pub title: String,
    pub name: String,
    pub detail: String,
    /// Share shown as a ring (0 to 1), with its text.
    pub fraction: f32,
    pub figure: String,
    pub global: bool,
}

/// The ransomware claims of one country.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LocalClaims {
    pub total: u32,
    pub groups: Vec<IntelRow>,
    pub sectors: Vec<IntelRow>,
    pub heroes: Vec<Hero>,
}

/// Figures per bundled country for the country filter. `None` until a source has delivered them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Local {
    /// What the claims cover, for example "SINCE 28 DEC".
    pub period: String,
    pub claims: Option<BTreeMap<usize, LocalClaims>>,
    pub techniques: Option<BTreeMap<usize, Vec<IntelRow>>>,
}

/// What the Overview and Threats layouts show from the optional OSINT sources. Empty until the host supplies it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Insight {
    pub stats: [Stat; 2],
    pub cards: [TopCard; CARDS],
    pub heroes: Vec<Hero>,
    pub local: Local,
}

/// Places in `Insight::cards` and `Insight::stats`, as the source text module fills them.
const GROUPS: usize = 1;
const SECTORS: usize = 2;
const TECHNIQUES: usize = 4;
const CLAIMS_STAT: usize = 1;
/// As in `osint_ransomware`, which is not part of the web build.
const MIN_FOR_DETAIL: u32 = 3;
const LATER: &str = "COUNTRY FIGURES COME WITH THE NEXT DOWNLOAD";

impl Insight {
    /// The same widgets for one marked country. A source without countries keeps its worldwide figures, marked as such.
    fn for_country(&self, index: usize, code: &str, name: &str) -> Insight {
        let mut out = self.clone();
        let Local {
            period,
            claims,
            techniques,
        } = &self.local;
        let none = LocalClaims::default();
        let claims = claims.as_ref().map(|all| all.get(&index).unwrap_or(&none));
        let techniques = techniques
            .as_ref()
            .map(|all| all.get(&index).map_or(&[][..], Vec::as_slice));
        // Why there is no group or sector to show.
        let silent = |sector: bool| match claims.map_or(0, |c| c.total) {
            0 => format!("NO CLAIMS FOR {name} {period}"),
            1 => format!("1 CLAIM FOR {name}: TOO FEW FOR DETAILS"),
            n if n < MIN_FOR_DETAIL => format!("{n} CLAIMS FOR {name}: TOO FEW FOR DETAILS"),
            _ if sector => format!("NO SECTOR NAMED FOR {name}"),
            _ => format!("NO GROUP NAMED FOR {name}"),
        };
        for (i, card) in out.cards.iter_mut().enumerate() {
            let (title, rows, empty) = match i {
                GROUPS => (
                    "RANSOMWARE GROUPS",
                    claims.map(|c| c.groups.as_slice()),
                    silent(false),
                ),
                SECTORS => (
                    "TARGETED SECTORS",
                    claims.map(|c| c.sectors.as_slice()),
                    silent(true),
                ),
                TECHNIQUES => (
                    "ATTACK TECHNIQUES",
                    techniques,
                    format!("NO TECHNIQUES REPORTED FOR {name} IN 24 H"),
                ),
                _ => {
                    card.global = true;
                    continue;
                }
            };
            card.title = format!("{title} / {code}");
            match rows {
                Some(rows) => {
                    card.rows = rows.to_vec();
                    card.state = empty;
                }
                // Nothing worldwide either: the card already says why.
                None if card.rows.is_empty() => {}
                None => {
                    card.rows.clear();
                    card.state = LATER.into();
                }
            }
        }
        for hero in &mut out.heroes {
            if hero.topic == Topic::Software {
                hero.global = true;
                continue;
            }
            let found = claims.and_then(|c| c.heroes.iter().find(|h| h.topic == hero.topic));
            *hero = found.cloned().unwrap_or_else(|| Hero {
                topic: hero.topic,
                name: match claims.map(|c| c.total) {
                    Some(n) if (1..MIN_FOR_DETAIL).contains(&n) => "NOT SHOWN",
                    Some(_) => "NONE",
                    None => "WAITING",
                }
                .into(),
                detail: match claims {
                    Some(_) => silent(hero.topic == Topic::RansomSector),
                    None => LATER.into(),
                },
                figure: if claims.is_some_and(|c| c.total == 0) {
                    "0"
                } else {
                    "-"
                }
                .into(),
                ..Hero::default()
            });
            hero.title = match hero.topic {
                Topic::RansomGroup => format!("MOST ACTIVE RANSOMWARE GROUP / {code}"),
                _ => format!("MOST TARGETED SECTOR / {code}"),
            };
        }
        for (i, stat) in out.stats.iter_mut().enumerate() {
            if i != CLAIMS_STAT {
                stat.global = true;
                continue;
            }
            stat.label = format!("RANSOMWARE CLAIMS / {code}");
            // "-" stays: the source is off or has not answered yet.
            if stat.value != "-" {
                match claims {
                    Some(c) => {
                        stat.value = c.total.to_string();
                        stat.note = period.clone();
                    }
                    None => {
                        stat.value = "-".into();
                        stat.note = "WITH THE NEXT DOWNLOAD".into();
                    }
                }
            }
        }
        out
    }
}

/// The marked country and what the GreyNoise counts say about it.
pub(super) struct Marked {
    code: String,
    name: String,
    /// Its records per class.
    total: [u64; 3],
    /// The countries on the other side of those records.
    partners: Vec<(usize, [u64; 3])>,
}

impl Marked {
    fn new(index: usize, r: &Renderer, s: &Snapshot, counts: &[(usize, [u64; 3])]) -> Option<Self> {
        let (code, name) = r.countries.label(index)?;
        let partner = |&(a, b, c): &(usize, usize, [u64; 3])| match (a == index, b == index) {
            (true, _) => Some((b, c)),
            (_, true) => Some((a, c)),
            _ => None,
        };
        Some(Self {
            code: code.to_uppercase(),
            name: short_name(name),
            total: counts
                .iter()
                .find(|(i, _)| *i == index)
                .map_or([0; 3], |(_, c)| *c),
            partners: s.pairs.iter().filter_map(partner).collect(),
        })
    }
}

/// "GLOBAL | TITLE" for figures that do not follow the marked country.
fn scoped(global: bool, title: &str) -> String {
    if global {
        format!("GLOBAL | {title}")
    } else {
        title.into()
    }
}

/// Lowers the contrast of a worldwide figure that is already drawn.
fn dim(r: &mut Renderer, (x, y, w, h): Area) {
    r.rect(x, y, w, h, CLASSIC_PANEL, 150);
}

/// Breaks `text` at spaces into lines of at most `chars` characters.
fn wrap(text: &str, chars: usize) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        match lines.last_mut() {
            Some(line) if line.chars().count() + 1 + word.chars().count() <= chars => {
                line.push(' ');
                line.push_str(word);
            }
            _ => lines.push(word.into()),
        }
    }
    lines
}

/// `n` equal boxes across the frame: (x, width).
fn across(n: usize, dx: f32) -> Vec<(f32, f32)> {
    let w = (1380. + dx - (n - 1) as f32 * GAP) / n as f32;
    (0..n).map(|i| (35. + i as f32 * (w + GAP), w)).collect()
}

/// Countries and records: side by side in wide frames, stacked otherwise.
fn lists(dx: f32) -> (Area, Area) {
    let w = 390. + dx;
    if w >= TWO_COLUMNS_MIN {
        let column = (w - GAP) / 2.;
        (
            (RIGHT_X, TOP, column, BODY_H),
            (RIGHT_X + column + GAP, TOP, column, BODY_H),
        )
    } else {
        let h = (BODY_H - GAP) / 2.;
        ((RIGHT_X, TOP, w, h), (RIGHT_X, TOP + h + GAP, w, h))
    }
}

/// `text` cut to `room` pixels at `advance` pixels per character.
fn fit(text: &str, room: f32, advance: f32) -> String {
    text.chars()
        .take((room / advance).max(0.) as usize)
        .collect()
}

impl Renderer {
    /// Panels and fixed headings; the caller adds the footer and keeps the result as the static base.
    pub(super) fn overview_base(&mut self) {
        self.base_map();
        self.wide_raw = true;
        let (w, h, dx) = (
            self.pix.width() as f32,
            self.pix.height() as f32,
            self.wide_dx,
        );
        // The shared base paints the Classic panels; cover the ones this layout replaces.
        let bg = self.pal.bg;
        self.rect(1006., 190., w - 1006., h - 190., bg, 255);
        self.rect(0., 716., w, h - 716., bg, 255);
        for (x, tw) in across(6, dx) {
            self.rect(x, 100., tw, 90., CLASSIC_PANEL, 255);
        }
        let (countries, records) = lists(dx);
        // The title of the countries list follows the marked country, so it is drawn with each frame.
        for ((x, y, w, h), title) in [(countries, ""), (records, "LATEST RECORDS")] {
            self.rect(x, y, w, h, CLASSIC_PANEL, 255);
            self.text(x as i32 + 19, y as i32 + 14, 14, title, INFO);
        }
        self.text(35, 28, 30, "THREAT ATLAS", [223, 241, 249]);
        self.desktop_badge(275, 31, 22);
        self.wide_raw = false;
    }

    /// Map, arcs and tints are drawn at their usual place and then moved into the map widget.
    pub(super) fn threats_base(&mut self) {
        self.base_map();
    }

    pub(super) fn right_text(
        &mut self,
        right: f32,
        y: i32,
        size: u16,
        text: &str,
        colour: [u8; 3],
    ) {
        let w = self.text_width(size, text);
        self.text(right as i32 - w, y, size, text, colour);
    }
}

/// Everything the Overview draws on top of the map and arcs.
pub(super) struct Overview<'a> {
    marked: Option<Marked>,
    insight: Cow<'a, Insight>,
    pub s: &'a Snapshot,
    pub options: &'a Options,
    pub list: &'a [Line],
    pub counts: &'a (Vec<(usize, [u64; 3])>, [u64; 3]),
    pub radar_label: &'a str,
    pub intel: &'a [IntelCard],
}

impl<'a> Overview<'a> {
    /// The frame's figures, filtered for the marked country if there is one.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        r: &Renderer,
        s: &'a Snapshot,
        options: &'a Options,
        list: &'a [Line],
        counts: &'a (Vec<(usize, [u64; 3])>, [u64; 3]),
        radar_label: &'a str,
        intel: &'a [IntelCard],
        insight: &'a Insight,
    ) -> Self {
        let marked = options
            .focus
            .and_then(|f| Some((f, Marked::new(f, r, s, &counts.0)?)));
        let insight = match &marked {
            Some((f, m)) => Cow::Owned(insight.for_country(*f, &m.code, &m.name)),
            None => Cow::Borrowed(insight),
        };
        Self {
            marked: marked.map(|(_, m)| m),
            insight,
            s,
            options,
            list,
            counts,
            radar_label,
            intel,
        }
    }

    /// Records per class and per country: of the marked country and its partners, or of the world.
    fn records_shown(&self) -> ([u64; 3], &[(usize, [u64; 3])]) {
        match &self.marked {
            Some(m) => (m.total, &m.partners),
            None => (self.counts.1, &self.counts.0),
        }
    }
}

impl Overview<'_> {
    pub(super) fn draw(&self, r: &mut Renderer) {
        r.wide_raw = true;
        self.header(r);
        self.tiles(r);
        let (countries, records) = lists(r.wide_dx);
        self.countries(r, countries);
        self.records(r, records);
        let on: Vec<&TopCard> = self.insight.cards.iter().filter(|c| c.on).collect();
        for (&(x, w), card) in across(on.len().max(1), r.wide_dx).iter().zip(&on) {
            draw_card(r, card, (x, CARDS_Y, w, CARDS_H));
        }
        if on.is_empty() {
            no_sources(r, (35., CARDS_Y, 1380. + r.wide_dx, CARDS_H));
        }
        if self.s.status != "LIVE" && !self.s.error.is_empty() {
            r.text(
                270,
                690,
                13,
                &format!("GREYNOISE {}: {}", self.s.status, self.s.error),
                MUTED,
            );
        }
        r.wide_raw = false;
    }

    fn waiting(&self) -> bool {
        self.s.status == "WAITING"
    }

    fn header(&self, r: &mut Renderer) {
        let right = 1415. + r.wide_dx;
        let (utc, local) = crate::clock::labels(self.s.now_ms);
        r.right_text(right, 24, 16, &format!("{utc} | {local}"), [218, 236, 242]);
        let feed = if self.waiting() {
            "NO RECORDS YET"
        } else {
            self.s.status.as_str()
        };
        let focus = self
            .marked
            .as_ref()
            .map_or(String::new(), |m| format!("COUNTRY: {} | ", m.name));
        let radar = if self.options.radar_layer {
            self.radar_label
        } else {
            "LAYER OFF"
        };
        let off = self.insight.cards.iter().filter(|c| !c.on).count();
        let hidden = if off > 0 {
            format!(" | {off} WIDGETS OFF")
        } else {
            String::new()
        };
        let line = format!("{focus}GREYNOISE {feed} | CLOUDFLARE RADAR {radar}{hidden}");
        r.right_text(right, 54, 12, &line, INFO);
    }

    fn tiles(&self, r: &mut Renderer) {
        let total = self.records_shown().0;
        let marked = self.marked.as_ref();
        let rate: u64 = self.s.rate.iter().rev().take(10).sum::<u64>() / 10;
        for (i, (x, w)) in across(6, r.wide_dx).into_iter().enumerate() {
            let on = i >= 3 || self.options.severities[i];
            let (label, value, note, colour, global) = match i {
                0..=2 => (
                    format!(
                        "{} / {}",
                        CLASS_NAMES[i],
                        if on { "5 MIN" } else { "HIDDEN" }
                    ),
                    counter_text(self.waiting(), total[i]),
                    marked.map_or("GREYNOISE RECORDS".to_string(), |m| {
                        format!("RECORDS WITH {}", m.name)
                    }),
                    if on { severity(i) } else { MUTED },
                    false,
                ),
                3 => (
                    "RECORDS / SECOND".to_string(),
                    counter_text(self.waiting(), rate),
                    "10 S AVERAGE".to_string(),
                    TEXT,
                    marked.is_some(),
                ),
                _ => {
                    let stat = &self.insight.stats[i - 4];
                    (
                        stat.label.clone(),
                        stat.value.clone(),
                        stat.note.clone(),
                        TEXT,
                        stat.global,
                    )
                }
            };
            let (left, room) = (x as i32 + 12, w - 20.);
            r.text(left, 128, 25, &fit(&value, room, 15.5), colour);
            r.text(left, 166, 11, &fit(&note, room, CHAR_11), MUTED);
            if global {
                dim(r, (x, 100., w, 90.));
            }
            let label = scoped(global, &label);
            r.text(left, 108, 12, &fit(&label, room, CHAR_12), MUTED);
        }
    }

    fn countries(&self, r: &mut Renderer, area: Area) {
        let (x, y, w, h) = area;
        let title = match &self.marked {
            Some(m) => format!("TOP COUNTRIES WITH {}", m.code),
            None => "TOP COUNTRIES / 5 MIN".into(),
        };
        r.text(x as i32 + 19, y as i32 + 14, 14, &title, INFO);
        // The ports block needs the full-height column; it is part of the Classic wide layout too.
        let ports = self
            .intel
            .iter()
            .find(|c| c.title.starts_with("TOP ATTACKED PORTS"))
            .filter(|_| h > 420.);
        let list_h = if ports.is_some() { h - 150. } else { h };
        top_countries(
            r,
            self.records_shown().1,
            self.options.severities,
            (x, y, w, list_h),
            y as i32 + 44,
            TEXT,
        );
        if let Some(card) = ports {
            draw_port_block(r, card, area, self.marked.is_some());
        }
    }

    fn records(&self, r: &mut Renderer, (x, y, w, h): Area) {
        let left = x as i32 + 19;
        let first = y as i32 + 44;
        if self.list.is_empty() {
            r.text(left, first, 12, "NO SELECTED RECORDS YET", MUTED);
        }
        let rows = ((h - 52.) / 38.) as usize;
        for (i, line) in self.list.iter().take(rows).enumerate() {
            let y = first + i as i32 * 38;
            r.text(left, y, 12, &fit(&line.route, w - 30., CHAR_12), TEXT);
            let when = crate::clock::labels(line.received_ms).0;
            r.text(
                left,
                y + 16,
                11,
                &format!("{} | {when}", CLASS_NAMES[line.class]),
                severity(line.class),
            );
        }
    }
}

fn draw_card(r: &mut Renderer, card: &TopCard, (x, y, w, h): Area) {
    r.rect(x, y, w, h, CLASSIC_PANEL, 255);
    let (left, top, room) = (x as i32 + 12, y as i32, w - 24.);
    if card.rows.iter().all(|row| row.fraction.is_none()) {
        let lines = wrap(&card.state, (room / CHAR_11) as usize);
        for (i, line) in lines.iter().take(4).enumerate() {
            let line = fit(line, room, CHAR_11);
            r.text(left, top + 50 + i as i32 * 16, 11, &line, MUTED);
        }
    } else {
        r.widget(card.shape, &card.rows, (x + 12., y + 42., room, h - 50.));
    }
    if card.global {
        dim(r, (x, y, w, h));
    }
    // A narrow card drops the second half of a title rather than cutting it mid-word.
    let mut title = scoped(card.global, &card.title);
    if card.global && title.chars().count() as f32 * CHAR_12 > room {
        title.truncate(title.find(" / ").unwrap_or(title.len()));
    }
    r.text(left, top + 7, 12, &fit(&title, room, CHAR_12), INFO);
    r.text(left, top + 24, 11, &fit(&card.credit, room, CHAR_11), MUTED);
}

fn no_sources(r: &mut Renderer, (x, y, w, h): Area) {
    r.rect(x, y, w, h, CLASSIC_PANEL, 255);
    for (i, line) in [
        "NO WIDGETS YET",
        "TURN ON SOURCES IN OSINT SETTINGS: CISA KEV, RANSOMWARE.LIVE, THREATFOX, OTX",
    ]
    .iter()
    .enumerate()
    {
        r.text(
            x as i32 + 12,
            y as i32 + 30 + i as i32 * 24,
            13,
            line,
            MUTED,
        );
    }
}

const WALL_TOP: f32 = 100.;
const HERO_H: f32 = 176.;
const WALL_BOTTOM: f32 = 862.;
/// The map rectangle of the shared renderer (2:1), copied into the map widget.
const MAP_FRAME: Area = (45., 230., 940., 470.);

/// Areas in the Threats layout under the heroes: the map widget first, then `n` widgets. With up to two widgets
/// there is one tall row; otherwise the map shares the first row and the rest fill the second.
fn wall(n: usize, dx: f32) -> (Area, Vec<Area>) {
    let top = WALL_TOP + HERO_H + GAP;
    let (right, all) = (1415. + dx, 1380. + dx);
    let share = |x: f32, y: f32, h: f32, count: usize| {
        let w = (right - x - (count as f32 - 1.) * GAP) / count as f32;
        (0..count).map(move |i| (x + i as f32 * (w + GAP), y, w, h))
    };
    if n <= 2 {
        let h = WALL_BOTTOM - top;
        let map = (35., top, all * 0.6, h);
        let rest = share(35. + map.2 + GAP, top, h, n.max(1)).take(n);
        return (map, rest.collect());
    }
    let second = 232.;
    let h = WALL_BOTTOM - top - second - GAP;
    let map = (35., top, (h - 46.) * 2. + 24., h);
    let beside = n / 2;
    let mut areas: Vec<Area> = share(35. + map.2 + GAP, top, h, beside).collect();
    areas.extend(share(35., top + h + GAP, second, n - beside));
    (map, areas)
}

/// Where the map picture sits inside its widget: below the title, as large as fits, centred.
fn map_picture((x, y, w, h): Area) -> Area {
    let scale = ((w - 24.) / MAP_FRAME.2).min((h - 46.) / MAP_FRAME.3);
    let (pw, ph) = (MAP_FRAME.2 * scale, MAP_FRAME.3 * scale);
    (x + (w - pw) / 2., y + 34. + (h - 46. - ph) / 2., pw, ph)
}

fn ports_card(intel: &[IntelCard]) -> Option<&IntelCard> {
    intel
        .iter()
        .find(|c| c.title.starts_with("TOP ATTACKED PORTS"))
}

/// A frame point as a point on the full-size map, given where the map picture was drawn, for hover and click.
pub(super) fn wall_to_map((x, y): (f32, f32), (px, py, pw, ph): Area) -> Option<(f32, f32)> {
    let (u, v) = ((x - px) / pw, (y - py) / ph);
    ((0. ..=1.).contains(&u) && (0. ..=1.).contains(&v))
        .then_some((MAP_FRAME.0 + u * MAP_FRAME.2, MAP_FRAME.1 + v * MAP_FRAME.3))
}

impl Overview<'_> {
    /// The Threats layout: the highest item of each source large on top, the map and the other widgets underneath.
    /// Returns where the map picture was drawn.
    pub(super) fn draw_wall(&self, r: &mut Renderer) -> Area {
        r.wide_raw = true;
        let (fx, fy, fw, fh) = MAP_FRAME;
        let map = IntRect::from_xywh(fx as i32, fy as i32, fw as u32, fh as u32)
            .and_then(|rect| r.pix.clone_rect(rect));
        let bg = r.pal.bg;
        r.pix.fill(Color::from_rgba8(bg[0], bg[1], bg[2], 255));
        r.text(35, 28, 30, "THREAT ATLAS", [223, 241, 249]);
        r.desktop_badge(275, 31, 22);
        self.header(r);
        let heroes: Vec<&Hero> = self.insight.heroes.iter().take(3).collect();
        let boxes = across(heroes.len() + 1, r.wide_dx);
        self.live_hero(r, (boxes[0].0, WALL_TOP, boxes[0].1, HERO_H));
        for (&(x, w), hero) in boxes[1..].iter().zip(heroes) {
            draw_hero(r, hero, (x, WALL_TOP, w, HERO_H));
        }
        let mut widgets: Vec<TopCard> = self
            .insight
            .cards
            .iter()
            .filter(|c| c.on)
            .cloned()
            .collect();
        if let Some(ports) = ports_card(self.intel) {
            widgets.push(TopCard {
                on: true,
                shape: Shape::Bubbles,
                title: "MOST ATTACKED PORTS / HONEYPOTS".into(),
                credit: "SANS ISC, CC BY-NC-SA 4.0".into(),
                // The title says "ports"; the bare number fits under small bubbles.
                rows: ports
                    .rows
                    .iter()
                    .map(|row| IntelRow {
                        label: row.label.trim_start_matches("PORT ").into(),
                        ..row.clone()
                    })
                    .collect(),
                state: String::new(),
                global: self.marked.is_some(),
            });
        }
        widgets.push(self.countries_card(r));
        let (map_area, areas) = wall(widgets.len(), r.wide_dx);
        let (x, y, w, h) = map_area;
        r.rect(x, y, w, h, CLASSIC_PANEL, 255);
        let title = if self.s.status != "LIVE" && !self.s.error.is_empty() {
            format!("GREYNOISE {}: {}", self.s.status, self.s.error)
        } else {
            "LIVE MAP / GREYNOISE RECORDS".into()
        };
        let title = fit(&title, w - 24., CHAR_12);
        r.text(x as i32 + 12, y as i32 + 9, 12, &title, INFO);
        if let Some(map) = map {
            let (px, py, pw, _) = map_picture(map_area);
            let scale = pw / fw;
            r.pix.draw_pixmap(
                0,
                0,
                map.as_ref(),
                &PixmapPaint {
                    quality: FilterQuality::Bilinear,
                    ..Default::default()
                },
                Transform::from_row(scale, 0., 0., scale, px, py),
                None,
            );
        }
        for (card, area) in widgets.iter().zip(areas) {
            draw_card(r, card, area);
        }
        r.wide_raw = false;
        map_picture(map_area)
    }

    fn countries_card(&self, r: &Renderer) -> TopCard {
        let mut ranked: Vec<(usize, u64)> = self
            .records_shown()
            .1
            .iter()
            .map(|(i, c)| (*i, c[0]))
            .filter(|(_, n)| *n > 0 && self.options.severities[0])
            .collect();
        ranked.sort_by_key(|(i, n)| (std::cmp::Reverse(*n), *i));
        let peak = ranked.first().map_or(1, |r| r.1).max(1) as f32;
        TopCard {
            on: true,
            shape: Shape::MaliciousTiles,
            global: false,
            title: match &self.marked {
                Some(m) => format!("MALICIOUS RECORDS WITH {} / 5 MIN", m.code),
                None => "MALICIOUS RECORDS BY COUNTRY / 5 MIN".into(),
            },
            credit: match &self.marked {
                Some(_) => "GREYNOISE | COUNTRY ON THE OTHER SIDE".into(),
                None => "GREYNOISE | AS SOURCE OR TARGET".into(),
            },
            state: match (&self.marked, self.options.severities[0]) {
                (_, false) => "MALICIOUS IS SWITCHED OFF".into(),
                (Some(m), _) => format!("NO MALICIOUS RECORDS WITH {} IN 5 MIN", m.name),
                _ => "NO MALICIOUS RECORDS YET".into(),
            },
            rows: ranked
                .iter()
                .take(8)
                .map(|(i, n)| IntelRow {
                    label: match r.countries.label(*i) {
                        Some((_, name)) => short_name(name),
                        None => OTHER_PLACE.into(),
                    },
                    fraction: Some(*n as f32 / peak),
                    value: n.to_string(),
                })
                .collect(),
        }
    }

    /// GreyNoise now: the malicious count large, and the share of each class as one bar.
    fn live_hero(&self, r: &mut Renderer, (x, y, w, h): Area) {
        r.rect(x, y, w, h, CLASSIC_PANEL, 255);
        let total = self.records_shown().0;
        let left = x as i32 + 16;
        let on = self.options.severities;
        let title = match &self.marked {
            Some(m) => format!("MALICIOUS RECORDS WITH {} / 5 MIN", m.code),
            None => "MALICIOUS RECORDS / 5 MIN".into(),
        };
        r.text(left, y as i32 + 14, 13, &fit(&title, w - 28., 8.2), MUTED);
        let value = counter_text(self.waiting(), total[0]);
        let (size, value) = r.fitted(&value, w - 32., &[54, 42, 32]);
        let colour = if on[0] { severity(0) } else { MUTED };
        r.text(left, y as i32 + 38, size, &value, colour);
        let sum = total.iter().sum::<u64>().max(1) as f32;
        let mut at = x + 16.;
        for k in 0..3 {
            let part = (w - 32.) * total[k] as f32 / sum;
            let colour = if on[k] { severity(k) } else { MUTED };
            r.rect(at, y + h - 62., part, 14., colour, 230);
            at += part;
        }
        let note = format!("SUSPICIOUS {} | BENIGN {}", total[1], total[2]);
        r.text(
            left,
            (y + h) as i32 - 38,
            11,
            &fit(&note, w - 32., CHAR_11),
            TEXT,
        );
        r.text(left, (y + h) as i32 - 22, 11, "GREYNOISE", MUTED);
    }
}

fn draw_hero(r: &mut Renderer, hero: &Hero, (x, y, w, h): Area) {
    r.rect(x, y, w, h, CLASSIC_PANEL, 255);
    let left = x as i32 + 16;
    let bright = heat(1.);
    r.rect(x, y, 4., h, bright, 255);
    // The name may take two lines beside the ring, broken at a space.
    let radius = 50.;
    let room = w - 2. * radius - 48.;
    let (one, _) = r.fitted(&hero.name, room, &[30, 24, 20]);
    let whole = r.text_width(one, &hero.name) as f32 <= room;
    let lines: Vec<String> = match hero.name.split_once(' ').filter(|_| !whole) {
        Some((a, b)) => vec![a.into(), b.into()],
        None => vec![hero.name.clone()],
    };
    for (i, line) in lines.iter().enumerate() {
        let (size, line) = r.fitted(line, room, &[30, 24, 20, 16, 13]);
        r.text(
            left,
            y as i32 + 52 + i as i32 * 36,
            size,
            &line,
            [236, 245, 250],
        );
    }
    r.text(
        left,
        (y + h) as i32 - 24,
        11,
        &fit(&hero.detail, w - 28., CHAR_11),
        TEXT,
    );
    let centre = (x + w - radius - 16., y + 42. + radius);
    r.ring(centre, radius - 7., 13., hero.fraction, bright);
    let (size, figure) = r.fitted(&hero.figure, 62., &[24, 20, 16]);
    let fw = r.text_width(size, &figure);
    r.text(
        centre.0 as i32 - fw / 2,
        (centre.1 - f32::from(size) * 0.6) as i32,
        size,
        &figure,
        [236, 245, 250],
    );
    if hero.global {
        dim(r, (x, y, w, h));
    }
    let title = scoped(hero.global, &hero.title);
    r.text(left, y as i32 + 14, 13, &fit(&title, w - 28., 8.2), MUTED);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(label: &str) -> IntelRow {
        IntelRow {
            label: label.into(),
            fraction: Some(1.),
            value: "3".into(),
        }
    }

    fn world() -> Insight {
        let mut all = Insight::default();
        for card in &mut all.cards {
            card.on = true;
            card.title = "TITLE".into();
            card.rows = vec![row("WORLD")];
        }
        for stat in &mut all.stats {
            stat.value = "100".into();
        }
        let hero = |topic| Hero {
            topic,
            name: "WORLD".into(),
            figure: "9".into(),
            ..Hero::default()
        };
        all.heroes = vec![
            hero(Topic::Software),
            hero(Topic::RansomGroup),
            hero(Topic::RansomSector),
        ];
        let claims = LocalClaims {
            total: 3,
            groups: vec![row("LOCAL")],
            sectors: Vec::new(),
            heroes: vec![Hero {
                name: "LOCAL".into(),
                ..hero(Topic::RansomGroup)
            }],
        };
        all.local = Local {
            period: "SINCE 28 DEC".into(),
            claims: Some([(7, claims)].into()),
            techniques: Some([(7, vec![row("T1")])].into()),
        };
        all
    }

    #[test]
    fn a_marked_country_filters_what_has_a_country_and_labels_the_rest_global() {
        let shown = world().for_country(7, "SE", "SWEDEN");
        assert_eq!(shown.cards[GROUPS].title, "RANSOMWARE GROUPS / SE");
        assert_eq!(shown.cards[GROUPS].rows, [row("LOCAL")]);
        assert_eq!(shown.cards[TECHNIQUES].rows, [row("T1")]);
        assert!(shown.cards[SECTORS].rows.is_empty());
        assert_eq!(shown.cards[SECTORS].state, "NO SECTOR NAMED FOR SWEDEN");
        for (i, card) in shown.cards.iter().enumerate() {
            let local = [GROUPS, SECTORS, TECHNIQUES].contains(&i);
            assert_eq!(card.global, !local, "{i}");
            assert!(local || card.rows == [row("WORLD")], "{i}");
        }
        assert_eq!(shown.stats[CLAIMS_STAT].value, "3");
        assert!(shown.stats[0].global && !shown.stats[CLAIMS_STAT].global);
        let heroes: Vec<_> = shown
            .heroes
            .iter()
            .map(|h| (&h.name[..], h.global))
            .collect();
        assert_eq!(heroes, [("WORLD", true), ("LOCAL", false), ("NONE", false)]);
        assert_eq!(scoped(true, "X"), "GLOBAL | X");
    }

    #[test]
    fn a_country_without_data_says_so_and_never_shows_world_figures() {
        let shown = world().for_country(8, "NO", "NORWAY");
        for i in [GROUPS, SECTORS] {
            assert!(shown.cards[i].rows.is_empty());
            assert_eq!(shown.cards[i].state, "NO CLAIMS FOR NORWAY SINCE 28 DEC");
        }
        assert_eq!(
            shown.cards[TECHNIQUES].state,
            "NO TECHNIQUES REPORTED FOR NORWAY IN 24 H"
        );
        assert_eq!(shown.stats[CLAIMS_STAT].value, "0");
        assert_eq!(shown.heroes[1].detail, "NO CLAIMS FOR NORWAY SINCE 28 DEC");
    }

    #[test]
    fn a_country_with_few_claims_shows_the_number_only() {
        assert_eq!(MIN_FOR_DETAIL, crate::osint_ransomware::MIN_FOR_DETAIL);
        let mut few = world();
        let claims = LocalClaims {
            total: 1,
            ..LocalClaims::default()
        };
        few.local.claims = Some([(7, claims)].into());
        let shown = few.for_country(7, "SE", "SWEDEN");
        assert_eq!(shown.stats[CLAIMS_STAT].value, "1");
        let why = "1 CLAIM FOR SWEDEN: TOO FEW FOR DETAILS";
        assert_eq!(shown.cards[GROUPS].state, why);
        assert_eq!(shown.cards[SECTORS].state, why);
        assert_eq!(shown.heroes[1].name, "NOT SHOWN");
        assert_eq!(shown.heroes[1].detail, why);
    }

    #[test]
    fn figures_saved_by_an_older_version_wait_instead_of_claiming_zero() {
        let mut old = world();
        old.local = Local::default();
        let shown = old.for_country(7, "SE", "SWEDEN");
        for i in [GROUPS, SECTORS, TECHNIQUES] {
            assert!(shown.cards[i].rows.is_empty());
            assert_eq!(shown.cards[i].state, LATER);
        }
        assert_eq!(shown.stats[CLAIMS_STAT].value, "-");
        assert_eq!(shown.heroes[1].name, "WAITING");
        // A source that is off keeps its own reason.
        old.cards[GROUPS].rows.clear();
        old.cards[GROUPS].state = "WAITING FOR DATA".into();
        old.stats[CLAIMS_STAT].value = "-".into();
        old.stats[CLAIMS_STAT].note = "SOURCE OFF".into();
        let shown = old.for_country(7, "SE", "SWEDEN");
        assert_eq!(shown.cards[GROUPS].state, "WAITING FOR DATA");
        assert_eq!(shown.stats[CLAIMS_STAT].note, "SOURCE OFF");
    }

    #[test]
    fn boxes_stay_inside_the_frame_and_apart_at_every_width() {
        for width in (1440..=4320).step_by(8) {
            let dx = (width - 1440) as f32;
            for n in [5, 6] {
                let boxes = across(n, dx);
                let (x, w) = boxes[n - 1];
                assert!((x + w - (1415. + dx)).abs() < 0.1, "{width}");
                assert!(boxes.windows(2).all(|b| b[0].0 + b[0].1 < b[1].0));
            }
            let (a, b) = lists(dx);
            assert!((b.0 + b.2 - (1415. + dx)).abs() < 0.1, "{width}");
            assert!(b.1 + b.3 <= TOP + BODY_H + 0.1);
            assert!(a.0 + a.2 < b.0 || a.1 + a.3 < b.1, "no overlap at {width}");
            assert!(a.2 >= 262. && b.2 >= 262., "readable columns at {width}");
        }
    }

    #[test]
    fn wall_widgets_stay_apart_inside_the_frame_for_any_number_of_sources() {
        for n in 1..=7 {
            for dx in [0., 160., 720., 2880.] {
                let (map, mut areas) = wall(n, dx);
                assert_eq!(areas.len(), n);
                let picture = map_picture(map);
                assert!((picture.2 / picture.3 - 2.).abs() < 0.01 && picture.2 >= 450.);
                areas.push(map);
                for (i, a) in areas.iter().enumerate() {
                    assert!(a.0 + a.2 <= 1415.1 + dx && a.1 + a.3 <= WALL_BOTTOM + 0.1);
                    assert!(a.2 >= 235. && a.3 >= 200., "{n} {dx} {a:?}");
                    for b in &areas[i + 1..] {
                        assert!(
                            a.0 + a.2 < b.0
                                || b.0 + b.2 < a.0
                                || a.1 + a.3 < b.1
                                || b.1 + b.3 < a.1
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn map_widget_points_lead_to_the_same_place_on_the_map() {
        let picture = map_picture(wall(1, 0.).0);
        let (x, y, w, h) = picture;
        let at = |u: f32, v: f32| wall_to_map((x + u * w, y + v * h), picture);
        let (mx, my) = at(0.5, 0.5).unwrap();
        assert!((mx - 515.).abs() < 0.1 && (my - 465.).abs() < 0.1);
        assert_eq!(at(1.1, 0.5), None);
        assert_eq!(at(0.5, -0.1), None);
    }

    #[test]
    fn the_character_widths_are_not_below_the_font() {
        let mut r = Renderer::new_soc();
        for (size, advance) in [(11, CHAR_11), (12, CHAR_12), (25, 15.5)] {
            let w = r.text_width(size, "MMMMMMMMMM") as f32 / 10.;
            assert!(w <= advance, "{size}px text is {w} wide, assumed {advance}");
        }
    }
}
