//! Visual widgets for the Overview and Threats layouts: the largest value is the largest and brightest shape.
//! Sizes are proportional to the numbers, so they can be compared; every shape also carries its number.
//! Information figures use a slate-to-light-blue ramp; red is only for counts of malicious records.
use super::soc::{IntelRow, INFO, TEXT};
use super::Renderer;
use tiny_skia::*;

pub(super) type Area = (f32, f32, f32, f32);

/// How a widget draws its rows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Shape {
    /// Tiles whose area follows the value.
    #[default]
    Tiles,
    /// Tiles in the red of the malicious class, only for counts of malicious records.
    MaliciousTiles,
    /// Percentage rings, for values that are a share of 100.
    Rings,
    /// Circles whose area follows the value.
    Bubbles,
    /// Thick bars with the label inside.
    Bars,
}

/// Colour for a value relative to the largest one (0 to 1).
pub(super) fn heat(level: f32) -> [u8; 3] {
    let t = level.clamp(0., 1.);
    let (low, high) = ([20., 46., 68.], [132., 205., 240.]);
    std::array::from_fn(|i| (low[i] + (high[i] - low[i]) * t) as u8)
}

/// The same ramp towards the red of the malicious class.
fn alarm(level: f32) -> [u8; 3] {
    let t = level.clamp(0., 1.);
    let (low, high) = ([64., 26., 36.], [236., 84., 84.]);
    std::array::from_fn(|i| (low[i] + (high[i] - low[i]) * t) as u8)
}

/// Text colour that stays readable on `heat(level)` and `alarm(level)`.
fn ink(level: f32) -> [u8; 3] {
    if level > 0.45 {
        [6, 16, 26]
    } else {
        TEXT
    }
}

/// Splits `area` into one rectangle per weight, each with a proportional area, as square as the order allows
/// (squarified treemap). Weights must be positive and sorted from large to small.
pub(super) fn treemap(weights: &[f32], area: Area) -> Vec<Area> {
    let (mut x, mut y, mut w, mut h) = area;
    let total: f32 = weights.iter().sum();
    if total <= 0. || w <= 0. || h <= 0. {
        return Vec::new();
    }
    let scale = w * h / total;
    let mut out = Vec::with_capacity(weights.len());
    let mut i = 0;
    while i < weights.len() {
        let side = w.min(h).max(1.);
        let worst = |row: &[f32]| {
            let sum: f32 = row.iter().sum::<f32>() * scale;
            row.iter()
                .map(|v| {
                    let cell = v * scale;
                    (side * side * cell / (sum * sum)).max(sum * sum / (side * side * cell))
                })
                .fold(0., f32::max)
        };
        let mut n = 1;
        while i + n < weights.len() && worst(&weights[i..=i + n]) <= worst(&weights[i..i + n]) {
            n += 1;
        }
        let row = &weights[i..i + n];
        let thick = row.iter().sum::<f32>() * scale / side;
        let mut at = 0.;
        for v in row {
            let long = v * scale / thick;
            out.push(if w >= h {
                (x, y + at, thick, long)
            } else {
                (x + at, y, long, thick)
            });
            at += long;
        }
        if w >= h {
            x += thick;
            w -= thick;
        } else {
            y += thick;
            h -= thick;
        }
        i += n;
    }
    out
}

/// Radii for circles in one line of `room` pixels, at most `tallest` high, area proportional to the weight.
pub(super) fn bubble_radii(weights: &[f32], room: f32, tallest: f32, gap: f32) -> Vec<f32> {
    let roots: Vec<f32> = weights.iter().map(|w| w.max(0.).sqrt()).collect();
    let (sum, max) = (
        roots.iter().sum::<f32>(),
        roots.iter().copied().fold(0., f32::max),
    );
    if sum <= 0. {
        return Vec::new();
    }
    let free = (room - gap * (weights.len() as f32 - 1.)).max(0.);
    let scale = (free / (2. * sum)).min(tallest / (2. * max));
    roots.iter().map(|r| r * scale).collect()
}

impl Renderer {
    /// The largest size from `sizes` at which `text` fits, or the smallest size with the text cut and marked `..`.
    /// Not for numbers: see `fitted_number`.
    pub(super) fn fitted(&mut self, text: &str, room: f32, sizes: &[u16]) -> (u16, String) {
        for &size in sizes {
            if self.text_width(size, text) as f32 <= room {
                return (size, text.to_string());
            }
        }
        let size = sizes.last().copied().unwrap_or(11);
        let mut cut = text.to_string();
        while cut.pop().is_some() {
            let marked = format!("{}..", cut.trim_end());
            if self.text_width(size, &marked) as f32 <= room {
                return (size, marked);
            }
        }
        (size, String::new())
    }

    /// A number at the largest size that fits whole, else rounded down to K or M, else nothing: a number that lost
    /// its last digits would be a different number.
    pub(super) fn fitted_number(
        &mut self,
        value: &str,
        room: f32,
        sizes: &[u16],
    ) -> Option<(u16, String)> {
        let short = value.parse::<u64>().ok().and_then(|n| match n {
            1_000_000.. => Some(format!("{}M", n / 1_000_000)),
            1_000.. => Some(format!("{}K", n / 1_000)),
            _ => None,
        });
        for text in std::iter::once(value.to_string()).chain(short) {
            for &size in sizes {
                if self.text_width(size, &text) as f32 <= room {
                    return Some((size, text));
                }
            }
        }
        None
    }

    fn middle_text(&mut self, cx: f32, y: f32, size: u16, text: &str, colour: [u8; 3]) {
        let w = self.text_width(size, text) as f32;
        self.text((cx - w / 2.) as i32, y as i32, size, text, colour);
    }

    /// A ring filled clockwise from the top by `fraction`.
    pub(super) fn ring(
        &mut self,
        (cx, cy): (f32, f32),
        radius: f32,
        width: f32,
        fraction: f32,
        colour: [u8; 3],
    ) {
        for (part, colour, alpha) in [(1., INFO, 45), (fraction.clamp(0., 1.), colour, 255)] {
            let steps = (96. * part) as usize;
            if steps == 0 {
                continue;
            }
            let mut path = PathBuilder::new();
            for i in 0..=steps {
                let a = std::f32::consts::TAU * part * i as f32 / steps as f32;
                let (px, py) = (cx + radius * a.sin(), cy - radius * a.cos());
                if i == 0 {
                    path.move_to(px, py);
                } else {
                    path.line_to(px, py);
                }
            }
            if let Some(path) = path.finish() {
                let mut paint = Paint::default();
                paint.set_color_rgba8(colour[0], colour[1], colour[2], alpha);
                let stroke = Stroke {
                    width,
                    ..Default::default()
                };
                self.pix
                    .stroke_path(&path, &paint, &stroke, Transform::identity(), None);
            }
        }
    }

    /// Draws `rows` (largest first) as `shape` inside `area`, in frame coordinates.
    pub(super) fn widget(&mut self, shape: Shape, rows: &[IntelRow], area: Area) {
        let rows: Vec<(&IntelRow, f32)> = rows
            .iter()
            .filter_map(|r| r.fraction.map(|f| (r, f.clamp(0., 1.))))
            .filter(|(_, f)| *f > 0.)
            .collect();
        match shape {
            Shape::Tiles => self.tiles_widget(&rows, area, heat),
            Shape::MaliciousTiles => self.tiles_widget(&rows, area, alarm),
            Shape::Rings if area.3 >= 200. => self.ring_list(&rows, area),
            Shape::Rings => self.rings_widget(&rows, area),
            Shape::Bubbles => self.bubbles_widget(&rows, area),
            Shape::Bars => self.bars_widget(&rows, area),
        }
    }

    fn tiles_widget(&mut self, rows: &[(&IntelRow, f32)], area: Area, ramp: fn(f32) -> [u8; 3]) {
        let weights: Vec<f32> = rows.iter().map(|r| r.1).collect();
        for ((row, level), (x, y, w, h)) in rows.iter().zip(treemap(&weights, area)) {
            self.rect(x + 1., y + 1., w - 2., h - 2., ramp(*level), 255);
            let room = w - 12.;
            if room < 14. || h < 16. {
                continue;
            }
            let colour = ink(*level);
            let big = h >= 62.;
            let sizes: &[u16] = if big {
                &[24, 20, 16, 13, 11]
            } else {
                &[13, 11]
            };
            let (size, label) = self.fitted(&row.label, room, sizes);
            self.text(x as i32 + 6, y as i32 + 5, size, &label, colour);
            let below = y + 9. + f32::from(size);
            let number = if big { 20 } else { 12 };
            if below + f32::from(number) + 3. <= y + h
                && self.text_width(number, &row.value) as f32 <= room
            {
                self.text(x as i32 + 6, below as i32, number, &row.value, colour);
            }
        }
    }

    /// For tall areas: one ring per line, the highest first and largest, with the name beside it.
    fn ring_list(&mut self, rows: &[(&IntelRow, f32)], (x, y, w, h): Area) {
        const SHARE: [f32; 5] = [0.30, 0.22, 0.18, 0.16, 0.14];
        let n = rows.len().min(SHARE.len());
        let whole: f32 = SHARE[..n].iter().sum();
        let column = h * SHARE[0];
        let mut top = y;
        for ((row, level), share) in rows.iter().zip(SHARE) {
            let line = (h * share / whole).min(h * share * 1.3);
            let radius = (line - 8.) / 2.;
            let thick = (radius * 0.24).max(4.);
            let (cx, cy) = (x + column / 2., top + line / 2.);
            self.ring((cx, cy), radius - thick / 2., thick, *level, heat(*level));
            if let Some((size, value)) =
                self.fitted_number(&row.value, radius * 1.5, &[24, 18, 14, 11, 9])
            {
                self.middle_text(cx, cy - f32::from(size) * 0.6, size, &value, TEXT);
            }
            let left = x + column + 8.;
            let room = w - column - 8.;
            let sizes: &[u16] = if share > 0.2 {
                &[20, 16, 13]
            } else {
                &[14, 12]
            };
            let small = sizes[sizes.len() - 1];
            // A long name breaks at the last space that fits.
            let cut = row
                .label
                .char_indices()
                .filter(|(i, c)| {
                    *c == ' ' && self.text_width(small, &row.label[..*i]) as f32 <= room
                })
                .map(|(i, _)| i)
                .last()
                .filter(|_| self.text_width(small, &row.label) as f32 > room);
            let lines = match cut {
                Some(i) => vec![&row.label[..i], &row.label[i + 1..]],
                None => vec![&row.label[..]],
            };
            let first = cy - f32::from(small) * 0.65 * lines.len() as f32;
            for (i, text) in lines.iter().enumerate() {
                let (size, text) = self.fitted(
                    text,
                    room,
                    if cut.is_some() {
                        &sizes[sizes.len() - 1..]
                    } else {
                        sizes
                    },
                );
                let ty = first + i as f32 * f32::from(small) * 1.3;
                self.text(left as i32, ty as i32, size, &text, TEXT);
            }
            top += line;
        }
    }

    fn rings_widget(&mut self, rows: &[(&IntelRow, f32)], (x, y, w, h): Area) {
        let n = rows.len().min(if w < 420. { 3 } else { 5 });
        if n == 0 {
            return;
        }
        let cell = w / n as f32;
        let radius = ((cell - 18.) / 2.).min((h - 24.) / 2.);
        let thick = (radius * 0.24).max(4.);
        for (i, (row, level)) in rows.iter().take(n).enumerate() {
            let cx = x + cell * (i as f32 + 0.5);
            let cy = y + radius + 2.;
            self.ring((cx, cy), radius - thick / 2., thick, *level, heat(*level));
            if let Some((size, value)) =
                self.fitted_number(&row.value, radius * 1.3, &[28, 22, 16, 13, 11])
            {
                self.middle_text(cx, cy - f32::from(size) * 0.6, size, &value, TEXT);
            }
            let (size, label) = self.fitted(&row.label, cell - 8., &[13, 11]);
            self.middle_text(cx, cy + radius + 5., size, &label, TEXT);
        }
    }

    fn bubbles_widget(&mut self, rows: &[(&IntelRow, f32)], (x, y, w, h): Area) {
        const GAP: f32 = 6.;
        let rows = &rows[..rows.len().min(6)];
        let weights: Vec<f32> = rows.iter().map(|r| r.1).collect();
        let radii = bubble_radii(&weights, w, h - 18., GAP);
        let used: f32 = radii.iter().map(|r| 2. * r + GAP).sum::<f32>() - GAP;
        let mut left = x + (w - used).max(0.) / 2.;
        let tallest = radii.first().copied().unwrap_or(0.);
        let base = y + (h - 18. + 2. * tallest) / 2.;
        for ((row, level), radius) in rows.iter().zip(radii) {
            let (cx, cy) = (left + radius, base - radius);
            self.dot(cx, cy, radius, heat(*level), 255);
            let room = radius * 1.7;
            if let Some((size, value)) = self.fitted_number(&row.value, room, &[24, 18, 14, 11]) {
                self.middle_text(cx, cy - f32::from(size) * 0.6, size, &value, ink(*level));
            }
            let room = 2. * radius + GAP - 2.;
            let label = if row.label.bytes().all(|b| b.is_ascii_digit()) {
                // A port number: whole or not at all.
                let size = [13, 11, 9]
                    .into_iter()
                    .find(|&s| self.text_width(s, &row.label) as f32 <= room);
                size.map(|s| (s, row.label.clone()))
            } else {
                Some(self.fitted(&row.label, room, &[13, 11]))
            };
            if let Some((size, label)) = label {
                self.middle_text(cx, base + 4., size, &label, TEXT);
            }
            left += 2. * radius + GAP;
        }
    }

    fn bars_widget(&mut self, rows: &[(&IntelRow, f32)], (x, y, w, h): Area) {
        let n = rows.len().min((h / 17.) as usize).min(8);
        if n == 0 {
            return;
        }
        let step = (h / n as f32).min(34.);
        for (i, (row, level)) in rows.iter().take(n).enumerate() {
            let top = y + i as f32 * step;
            self.rect(x, top, w, step - 3., INFO, 28);
            // The bar is dimmed so that one text colour stays readable on and beside it.
            let c = heat(*level);
            self.rect(x, top, (w * level).max(2.), step - 3., c, 120);
            let size = if step >= 26. { 14 } else { 11 };
            let ty = (top + (step - 3. - f32::from(size) * 1.15) / 2.) as i32;
            let vw = self.text_width(size, &row.value);
            let bright = [236, 245, 250];
            self.text((x + w) as i32 - 6 - vw, ty, size, &row.value, bright);
            let (size, label) = self.fitted(&row.label, w - vw as f32 - 20., &[size, 11]);
            self.text(x as i32 + 6, ty, size, &label, bright);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiles_fill_the_area_in_proportion_without_overlap() {
        let weights = [31., 24., 17., 12., 9., 4., 1.];
        for area in [
            (10., 20., 240., 88.),
            (0., 0., 500., 220.),
            (5., 5., 90., 300.),
        ] {
            let cells = treemap(&weights, area);
            assert_eq!(cells.len(), weights.len());
            let total: f32 = weights.iter().sum();
            for (i, a) in cells.iter().enumerate() {
                let share = a.2 * a.3 / (area.2 * area.3);
                assert!((share - weights[i] / total).abs() < 0.001);
                assert!(a.0 >= area.0 - 0.1 && a.0 + a.2 <= area.0 + area.2 + 0.1);
                assert!(a.1 >= area.1 - 0.1 && a.1 + a.3 <= area.1 + area.3 + 0.1);
                for b in &cells[i + 1..] {
                    let apart = a.0 + a.2 <= b.0 + 0.1
                        || b.0 + b.2 <= a.0 + 0.1
                        || a.1 + a.3 <= b.1 + 0.1
                        || b.1 + b.3 <= a.1 + 0.1;
                    assert!(apart, "{a:?} {b:?}");
                }
            }
        }
        assert!(treemap(&[], (0., 0., 10., 10.)).is_empty());
        assert!(treemap(&[1.], (0., 0., 0., 10.)).is_empty());
    }

    #[test]
    fn bubbles_fit_the_line_and_compare_by_area() {
        let r = bubble_radii(&[1., 0.25, 0.04], 300., 90., 6.);
        assert!((r[0] / r[1] - 2.).abs() < 0.01 && r[0] <= 45.1);
        assert!(r.iter().map(|r| 2. * r).sum::<f32>() + 12. <= 300.1);
        assert!(bubble_radii(&[], 300., 90., 6.).is_empty());
    }

    #[test]
    fn numbers_are_never_cut_and_cut_names_are_marked() {
        let mut r = Renderer::new_soc();
        let (_, whole) = r.fitted_number("200000", 500., &[24, 11]).unwrap();
        assert_eq!(whole, "200000");
        let (_, short) = r.fitted_number("200000", 37., &[24, 11]).unwrap();
        assert_eq!(short, "200K");
        assert_eq!(r.fitted_number("200000", 10., &[11]), None);
        assert_eq!(r.fitted_number("99%", 10., &[11]), None);
        assert!(r.fitted("UNITED KINGDOM", 70., &[11]).1.ends_with(".."));
        assert_eq!(r.fitted("UNITED KINGDOM", 2., &[11]).1, "");
    }

    #[test]
    fn the_largest_value_is_the_brightest() {
        let sum = |c: [u8; 3]| c.iter().map(|v| u32::from(*v)).sum::<u32>();
        assert!(sum(heat(1.)) > sum(heat(0.5)) && sum(heat(0.5)) > sum(heat(0.)));
    }

    #[test]
    fn every_shape_draws_in_small_and_large_areas_without_panicking() {
        let row = |label: &str, fraction| IntelRow {
            label: label.into(),
            fraction,
            value: "123456".into(),
        };
        let rows = [
            row("A LONG LABEL THAT NEVER FITS", Some(1.)),
            row("B", Some(0.3)),
            row("C", Some(0.001)),
            row("NO VALUE", None),
            row("BROKEN", Some(f32::NAN)),
        ];
        let mut r = Renderer::new_soc();
        for shape in [
            Shape::Tiles,
            Shape::MaliciousTiles,
            Shape::Rings,
            Shape::Bubbles,
            Shape::Bars,
        ] {
            for area in [
                (10., 10., 240., 88.),
                (10., 10., 700., 260.),
                (10., 10., 20., 20.),
            ] {
                r.widget(shape, &rows, area);
                r.widget(shape, &[], area);
            }
        }
    }
}
