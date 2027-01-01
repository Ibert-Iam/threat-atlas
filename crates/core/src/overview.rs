//! Overview layout of the SOC view: six number tiles, the shared map, countries and latest records beside it, and
//! five equal "top 5" cards from the optional OSINT sources underneath. Same map, arcs and data rules as the other
//! layouts; only the frame around the map differs. OSINT figures use the information colour, never severity colours.
use super::soc::{
    counter_text, draw_port_block, severity, short_name, top_countries, IntelCard, IntelRow, Line,
    Options, CLASSIC_PANEL, CLASS_NAMES, INFO, TEXT,
};
use super::widgets::{heat, Area, Shape};
use super::{Renderer, MUTED};
use crate::feed::Snapshot;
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
}

/// The highest item of one source, shown large in the Threats layout.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hero {
    pub title: String,
    pub name: String,
    pub detail: String,
    /// Share shown as a ring (0 to 1), with its text.
    pub fraction: f32,
    pub figure: String,
}

/// What the Overview and Threats layouts show from the optional OSINT sources. Empty until the host supplies it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Insight {
    pub stats: [Stat; 2],
    pub cards: [TopCard; CARDS],
    pub heroes: Vec<Hero>,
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
        for ((x, y, w, h), title) in [
            (countries, "TOP COUNTRIES / 5 MIN"),
            (records, "LATEST RECORDS"),
        ] {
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

    fn right_text(&mut self, right: f32, y: i32, size: u16, text: &str, colour: [u8; 3]) {
        let w = self.text_width(size, text);
        self.text(right as i32 - w, y, size, text, colour);
    }
}

/// Everything the Overview draws on top of the map and arcs.
pub(super) struct Overview<'a> {
    pub s: &'a Snapshot,
    pub options: &'a Options,
    pub list: &'a [Line],
    pub counts: &'a (Vec<(usize, [u64; 3])>, [u64; 3]),
    pub radar_label: &'a str,
    pub intel: &'a [IntelCard],
    pub insight: &'a Insight,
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
            .options
            .focus
            .and_then(|f| r.countries.label(f))
            .map_or(String::new(), |(code, _)| format!(" | FOCUS {code}"));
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
        let line = format!("GREYNOISE {feed} | CLOUDFLARE RADAR {radar}{focus}{hidden}");
        r.right_text(right, 54, 12, &line, INFO);
    }

    fn tiles(&self, r: &mut Renderer) {
        let total = self.counts.1;
        let rate: u64 = self.s.rate.iter().rev().take(10).sum::<u64>() / 10;
        for (i, (x, w)) in across(6, r.wide_dx).into_iter().enumerate() {
            let on = i >= 3 || self.options.severities[i];
            let (label, value, note, colour) = match i {
                0..=2 => (
                    format!(
                        "{} / {}",
                        CLASS_NAMES[i],
                        if on { "5 MIN" } else { "HIDDEN" }
                    ),
                    counter_text(self.waiting(), total[i]),
                    "GREYNOISE RECORDS".to_string(),
                    if on { severity(i) } else { MUTED },
                ),
                3 => (
                    "RECORDS / SECOND".to_string(),
                    counter_text(self.waiting(), rate),
                    "10 S AVERAGE".to_string(),
                    TEXT,
                ),
                _ => {
                    let stat = &self.insight.stats[i - 4];
                    (
                        stat.label.clone(),
                        stat.value.clone(),
                        stat.note.clone(),
                        TEXT,
                    )
                }
            };
            let (left, room) = (x as i32 + 12, w - 20.);
            r.text(left, 108, 12, &fit(&label, room, CHAR_12), MUTED);
            r.text(left, 128, 25, &fit(&value, room, 15.5), colour);
            r.text(left, 166, 11, &fit(&note, room, CHAR_11), MUTED);
        }
    }

    fn countries(&self, r: &mut Renderer, area: Area) {
        let (x, y, w, h) = area;
        // The ports block needs the full-height column; it is part of the Classic wide layout too.
        let ports = self
            .intel
            .iter()
            .find(|c| c.title.starts_with("TOP ATTACKED PORTS"))
            .filter(|_| h > 420.);
        let list_h = if ports.is_some() { h - 150. } else { h };
        top_countries(
            r,
            &self.counts.0,
            self.options.severities,
            (x, y, w, list_h),
            y as i32 + 44,
            TEXT,
        );
        if let Some(card) = ports {
            draw_port_block(r, card, area);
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
    r.text(left, top + 7, 12, &fit(&card.title, room, CHAR_12), INFO);
    r.text(left, top + 24, 11, &fit(&card.credit, room, CHAR_11), MUTED);
    if card.rows.iter().all(|row| row.fraction.is_none()) {
        r.text(left, top + 50, 11, &fit(&card.state, room, CHAR_11), MUTED);
        return;
    }
    r.widget(card.shape, &card.rows, (x + 12., y + 42., room, h - 50.));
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
            .counts
            .0
            .iter()
            .map(|(i, c)| (*i, c[0]))
            .filter(|(_, n)| *n > 0 && self.options.severities[0])
            .collect();
        ranked.sort_by_key(|(i, n)| (std::cmp::Reverse(*n), *i));
        let peak = ranked.first().map_or(1, |r| r.1).max(1) as f32;
        TopCard {
            on: true,
            shape: Shape::MaliciousTiles,
            title: "MALICIOUS RECORDS BY COUNTRY / 5 MIN".into(),
            credit: "GREYNOISE | AS SOURCE OR TARGET".into(),
            state: if self.options.severities[0] {
                "NO MALICIOUS RECORDS YET".into()
            } else {
                "MALICIOUS IS SWITCHED OFF".into()
            },
            rows: ranked
                .iter()
                .take(8)
                .filter_map(|(i, n)| {
                    let (_, name) = r.countries.label(*i)?;
                    Some(IntelRow {
                        label: short_name(name),
                        fraction: Some(*n as f32 / peak),
                        value: n.to_string(),
                    })
                })
                .collect(),
        }
    }

    /// GreyNoise now: the malicious count large, and the share of each class as one bar.
    fn live_hero(&self, r: &mut Renderer, (x, y, w, h): Area) {
        r.rect(x, y, w, h, CLASSIC_PANEL, 255);
        let total = self.counts.1;
        let left = x as i32 + 16;
        let on = self.options.severities;
        r.text(left, y as i32 + 14, 13, "MALICIOUS RECORDS / 5 MIN", MUTED);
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
    r.text(
        left,
        y as i32 + 14,
        13,
        &fit(&hero.title, w - 28., 8.2),
        MUTED,
    );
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
