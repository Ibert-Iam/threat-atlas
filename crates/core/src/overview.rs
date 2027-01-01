//! Overview layout of the SOC view: six number tiles, the shared map, countries and latest records beside it, and
//! five equal "top 5" cards from the optional OSINT sources underneath. Same map, arcs and data rules as the other
//! layouts; only the frame around the map differs. OSINT figures use the information colour, never severity colours.
use super::soc::{
    counter_text, draw_port_block, severity, top_countries, IntelCard, IntelRow, Line, Options,
    CLASSIC_PANEL, CLASS_NAMES, INFO, TEXT,
};
use super::{Renderer, MUTED};
use crate::feed::Snapshot;

pub const CARDS: usize = 5;
/// The right-hand area holds two columns from this width on; narrower frames stack the two lists.
const TWO_COLUMNS_MIN: f32 = 540.;
const RIGHT_X: f32 = 1025.;
const TOP: f32 = 205.;
const BODY_H: f32 = 510.;
const CARDS_Y: f32 = 730.;
const CARDS_H: f32 = 132.;
const GAP: f32 = 15.;
// The fifth row and its bar end inside the card, and the footer line stays free.
const _: () = assert!(42 + 4 * 17 + 15 <= CARDS_H as i32 && CARDS_Y + CARDS_H < 875.);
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

/// One "top 5" card. Without rows, `state` says why (source off, or no data yet).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TopCard {
    pub title: String,
    pub credit: String,
    pub rows: Vec<IntelRow>,
    pub state: String,
}

/// What the Overview layout shows from the optional OSINT sources. Empty until the host supplies it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Insight {
    pub stats: [Stat; 2],
    pub cards: [TopCard; CARDS],
}

type Area = (f32, f32, f32, f32);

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
        for (x, w) in across(CARDS, dx) {
            self.rect(x, CARDS_Y, w, CARDS_H, CLASSIC_PANEL, 255);
        }
        self.text(35, 28, 30, "THREAT ATLAS", [223, 241, 249]);
        self.desktop_badge(275, 31, 22);
        self.wide_raw = false;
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
        for ((x, w), card) in across(CARDS, r.wide_dx)
            .into_iter()
            .zip(&self.insight.cards)
        {
            draw_card(r, card, x, w);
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
        let line = format!("GREYNOISE {feed} | CLOUDFLARE RADAR {radar}{focus}");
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

fn draw_card(r: &mut Renderer, card: &TopCard, x: f32, w: f32) {
    let (left, room) = (x as i32 + 12, w - 24.);
    let top = CARDS_Y as i32;
    r.text(left, top + 7, 12, &fit(&card.title, room, CHAR_12), INFO);
    r.text(left, top + 24, 11, &fit(&card.credit, room, CHAR_11), MUTED);
    if card.rows.is_empty() {
        r.text(left, top + 50, 11, &fit(&card.state, room, CHAR_11), MUTED);
    }
    for (i, row) in card.rows.iter().take(5).enumerate() {
        let y = top + 42 + i as i32 * 17;
        let value = fit(&row.value, room / 2., CHAR_11);
        let label_room = room - (value.len() + 1) as f32 * CHAR_11;
        r.text(left, y, 11, &fit(&row.label, label_room, CHAR_11), TEXT);
        r.right_text(x + w - 12., y, 11, &value, TEXT);
        if let Some(f) = row.fraction {
            r.rect(x + 12., y as f32 + 13., room, 2., INFO, 40);
            r.rect(
                x + 12.,
                y as f32 + 13.,
                (room * f.clamp(0., 1.)).max(1.),
                2.,
                INFO,
                200,
            );
        }
    }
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
    fn the_character_widths_are_not_below_the_font() {
        let mut r = Renderer::new_soc();
        for (size, advance) in [(11, CHAR_11), (12, CHAR_12), (25, 15.5)] {
            let w = r.text_width(size, "MMMMMMMMMM") as f32 / 10.;
            assert!(w <= advance, "{size}px text is {w} wide, assumed {advance}");
        }
    }
}
