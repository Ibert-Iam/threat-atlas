//! Globe view (Task 1033): a slowly rotating orthographic globe with the far side beside it, day/night
//! shading, 15-degree meridians with their hour labels, and the live observation arcs. Separate from the flat
//! map on purpose: nothing in the existing frames calls this module.
//!
//! How it stays cheap: every globe pixel is mapped back to the earth once (`Disc::new`), keeping only the
//! parts that do not change while the globe turns. A frame then only adds the current centre longitude and reads
//! one pixel of a prebuilt country-id image, so the cost is bounded by the disc size, never by the data.
use super::soc::{Motion, INFO};
use super::*;

/// Narrowest globe frame (the same logical height as every SOC frame); wider windows get a wider frame.
pub const FRAME_W: u32 = 1440;
/// Top edge of both globes: low enough that the highest arc over the largest globe stays under the header text, which
/// ends at y 118.
const GLOBE_TOP: f32 = 170.;
/// Largest front radius; the globe ends above the hour row at the bottom.
const MAX_RADIUS: f32 = 330.;
const RASTER_W: usize = 1440;
const RASTER_H: usize = 720;
/// Tilt of the front globe; the far side uses the opposite tilt so the two show exactly opposite hemispheres.
const TILT_DEG: f64 = 20.0;
/// One revolution in ten minutes.
const SPIN_DEG_PER_S: f64 = 0.6;
/// The globe image is rebuilt when the centre moves by this much (the arcs and text still run every frame).
const REDRAW_STEP_DEG: f64 = 0.1;
const OCEAN: [u8; 3] = [9, 24, 38];
const NIGHT: [u8; 3] = [1, 4, 9];

/// Where everything sits in a frame of a given width: the two globes with clear space between them, and the
/// observations column at the right edge. The globes grow with the window up to the height limit; extra width
/// becomes margin and space between the globes, so the whole screen is used.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Layout {
    front: (f32, f32, f32),
    far: (f32, f32, f32),
    /// Left edge of the observations column.
    col_x: i32,
}

/// Highest point of an arc above the surface, in earth radii.
const MAX_LIFT: f64 = 0.14;
/// Height of the 12 px labels above the globes, with room for a line, a travelling dot and some air.
const LABEL_H: f32 = 20.;

/// Top of the label above a globe: clear of the highest arc that can pass there.
fn label_y((_, cy, radius): (f32, f32, f32)) -> i32 {
    (cy - radius * (1. + MAX_LIFT as f32) - LABEL_H) as i32
}

impl Layout {
    fn for_width(w: u32) -> Self {
        let w = w.max(FRAME_W) as f32;
        let col_w = 330.;
        let col_x = w - col_w - 30.;
        // Front radius 1, far radius 0.55, and a gap of 0.7 between them (all in front radii).
        let units = 2. + 0.7 + 1.1;
        let avail = col_x - 40. - 20.;
        let rf = (avail / units).min(MAX_RADIUS);
        let (rr, gap) = (rf * 0.55, rf * 0.7);
        let used = rf * units;
        let x0 = 40. + (avail - used).max(0.) / 2.;
        let cy = GLOBE_TOP + rf;
        Self {
            front: (x0 + rf, cy, rf),
            far: (x0 + 2. * rf + gap + rr, GLOBE_TOP + rr, rr),
            col_x: col_x as i32,
        }
    }
}

/// Land, country ids and edges on an equirectangular grid, built once.
struct Raster {
    land: Vec<u8>,
    ids: Vec<u16>,
    edge: Vec<u8>,
}

impl Raster {
    fn build(countries: &crate::countries::CountryMap) -> Self {
        let mut land_map = Pixmap::new(RASTER_W as u32, RASTER_H as u32).unwrap();
        let mut paint = Paint::default();
        paint.set_color_rgba8(255, 255, 255, 255);
        paint.anti_alias = false;
        let to_raster = |lon: f64, lat: f64| {
            (
                ((lon + 180.) / 360. * RASTER_W as f64) as f32,
                ((90. - lat) / 180. * RASTER_H as f64) as f32,
            )
        };
        let land: serde_json::Value =
            serde_json::from_str(include_str!("../../../assets/land.json")).unwrap();
        for feature in land["features"].as_array().into_iter().flatten() {
            let g = &feature["geometry"];
            let polygons = if g["type"] == "Polygon" {
                vec![g["coordinates"].clone()]
            } else {
                g["coordinates"].as_array().cloned().unwrap_or_default()
            };
            let mut builder = PathBuilder::new();
            for polygon in &polygons {
                for ring in polygon.as_array().into_iter().flatten() {
                    for (i, point) in ring.as_array().into_iter().flatten().enumerate() {
                        let (Some(lon), Some(lat)) = (point[0].as_f64(), point[1].as_f64()) else {
                            continue;
                        };
                        let (x, y) = to_raster(lon, lat);
                        if i == 0 {
                            builder.move_to(x, y);
                        } else {
                            builder.line_to(x, y);
                        }
                    }
                    builder.close();
                }
            }
            if let Some(path) = builder.finish() {
                land_map.fill_path(
                    &path,
                    &paint,
                    FillRule::EvenOdd,
                    Transform::identity(),
                    None,
                );
            }
        }
        let mut id_map = Pixmap::new(RASTER_W as u32, RASTER_H as u32).unwrap();
        countries.fill_ids(&mut id_map);
        let land: Vec<u8> = land_map.pixels().iter().map(|p| p.alpha()).collect();
        let ids: Vec<u16> = id_map
            .pixels()
            .iter()
            .map(|p| {
                if p.alpha() == 0 {
                    0
                } else {
                    u16::from(p.red()) << 8 | u16::from(p.green())
                }
            })
            .collect();
        // A coast or border where a pixel differs from its right or lower neighbour (wrapping in longitude).
        let mut edge = vec![0u8; land.len()];
        for y in 0..RASTER_H {
            for x in 0..RASTER_W {
                let i = y * RASTER_W + x;
                let right = y * RASTER_W + (x + 1) % RASTER_W;
                let below = (y + 1).min(RASTER_H - 1) * RASTER_W + x;
                let differs = |j: usize| land[i] != land[j] || ids[i] != ids[j];
                edge[i] = u8::from(differs(right) || differs(below));
            }
        }
        Self { land, ids, edge }
    }
}

/// Colours for one paint pass.
struct Look<'a> {
    land: [u8; 3],
    edge: [u8; 3],
    /// Tint per country index (by activity class), if any.
    tint: &'a [Option<[u8; 3]>],
}

/// One globe pixel, reduced to what does not change while the globe turns.
struct Px {
    /// Index of the pixel in the frame (not the byte offset).
    at: u32,
    /// Raster row of the point under this pixel.
    row: u16,
    /// Longitude offset from the centre, in raster columns, with its sine and cosine for the night shade.
    cols: f32,
    sin_d: f32,
    cos_d: f32,
    sin_lat: f32,
    cos_lat: f32,
    /// Limb darkening, 0..=255.
    shade: u8,
    /// Edge coverage, 0..=255 (the antialiased rim).
    cover: u8,
}

/// An orthographic disc: screen placement plus the per-pixel table for one tilt.
struct Disc {
    cx: f32,
    cy: f32,
    r: f32,
    sin_tilt: f64,
    cos_tilt: f64,
    px: Vec<Px>,
}

impl Disc {
    fn new((cx, cy, r): (f32, f32, f32), tilt_deg: f64, frame_w: u32) -> Self {
        let tilt = tilt_deg.to_radians();
        let (sin_tilt, cos_tilt) = tilt.sin_cos();
        let mut px = Vec::new();
        let (x0, x1) = (
            (cx - r - 1.).floor().max(0.) as u32,
            (cx + r + 1.).ceil() as u32,
        );
        let (y0, y1) = (
            (cy - r - 1.).floor().max(0.) as u32,
            (cy + r + 1.).ceil() as u32,
        );
        for y in y0..y1.min(HEIGHT) {
            for x in x0..x1.min(frame_w) {
                let nx = (x as f32 + 0.5 - cx) / r;
                let ny = (cy - (y as f32 + 0.5)) / r;
                let d2 = nx * nx + ny * ny;
                if d2 >= 1. {
                    continue;
                }
                let nz = (1. - d2).sqrt();
                let sin_lat = (f64::from(nz) * sin_tilt + f64::from(ny) * cos_tilt).clamp(-1., 1.);
                let lat = sin_lat.asin();
                let delta =
                    f64::from(nx).atan2(f64::from(nz) * cos_tilt - f64::from(ny) * sin_tilt);
                let (sin_d, cos_d) = delta.sin_cos();
                let row = ((90. - lat.to_degrees()) / 180. * RASTER_H as f64)
                    .clamp(0., RASTER_H as f64 - 1.) as u16;
                px.push(Px {
                    at: y * frame_w + x,
                    row,
                    cols: (delta.to_degrees() / 360. * RASTER_W as f64) as f32,
                    sin_d: sin_d as f32,
                    cos_d: cos_d as f32,
                    sin_lat: sin_lat as f32,
                    cos_lat: lat.cos() as f32,
                    shade: (150. + 105. * nz) as u8,
                    cover: ((1. - d2.sqrt()) * r).clamp(0., 1.).mul_add(255., 0.) as u8,
                });
            }
        }
        Self {
            cx,
            cy,
            r,
            sin_tilt,
            cos_tilt,
            px,
        }
    }
    /// Screen position of a point, and its depth (positive = facing the viewer), for a given centre longitude.
    fn project(&self, lon_deg: f64, lat_deg: f64, centre_deg: f64) -> (f32, f32, f64) {
        let (sin_lat, cos_lat) = lat_deg.to_radians().sin_cos();
        let (sin_d, cos_d) = (lon_deg - centre_deg).to_radians().sin_cos();
        let x = cos_lat * sin_d;
        let y = self.cos_tilt * sin_lat - self.sin_tilt * cos_lat * cos_d;
        let z = self.sin_tilt * sin_lat + self.cos_tilt * cos_lat * cos_d;
        (self.cx + self.r * x as f32, self.cy - self.r * y as f32, z)
    }
    /// Paints the disc into `frame` (premultiplied RGBA, opaque): land, country tint, borders, night, limb.
    fn paint(
        &self,
        frame: &mut [u8],
        raster: &Raster,
        centre_deg: f64,
        sun: (f64, f64),
        look: &Look,
    ) {
        // Raster column 0 is longitude -180.
        let base = ((centre_deg + 180.) / 360. * RASTER_W as f64) as f32;
        let (sun_lat, sun_lon) = sun;
        let (sin_sl, cos_sl) = sun_lat.sin_cos();
        let (sin_off, cos_off) = (centre_deg.to_radians() - sun_lon).sin_cos();
        let (sin_off, cos_off) = (sin_off as f32, cos_off as f32);
        let wrap = RASTER_W as f32;
        for p in &self.px {
            let c = p.cols + base;
            let col = ((c - (c / wrap).floor() * wrap) as usize).min(RASTER_W - 1);
            let i = p.row as usize * RASTER_W + col;
            let mut rgb = OCEAN;
            if raster.land[i] != 0 {
                rgb = look.land;
                if let Some(Some(t)) = raster.ids[i]
                    .checked_sub(1)
                    .and_then(|id| look.tint.get(usize::from(id)))
                {
                    rgb = mix(rgb, *t, 0.45);
                }
            }
            if raster.edge[i] != 0 {
                rgb = mix(rgb, look.edge, 0.75);
            }
            let cos_dl = cos_off * p.cos_d - sin_off * p.sin_d;
            let cz =
                f64::from(p.sin_lat) * sin_sl + f64::from(p.cos_lat) * cos_sl * f64::from(cos_dl);
            let night = Renderer::night_from_cos_zenith(cz) as f32 * 1.4;
            if night > 0. {
                rgb = mix(rgb, NIGHT, night.min(0.8));
            }
            let o = p.at as usize * 4;
            for k in 0..3 {
                let lit = u32::from(rgb[k]) * u32::from(p.shade) / 255;
                let under = u32::from(frame[o + k]);
                frame[o + k] =
                    ((lit * u32::from(p.cover) + under * (255 - u32::from(p.cover))) / 255) as u8;
            }
        }
    }
}

fn mix(a: [u8; 3], b: [u8; 3], t: f32) -> [u8; 3] {
    let f = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t) as u8;
    [f(a[0], b[0]), f(a[1], b[1]), f(a[2], b[2])]
}

/// Centre longitude of the front globe `elapsed_ms` after it was at `start_deg`: the earth turns east, so the
/// longitude under the viewer decreases.
pub fn centre_longitude(start_deg: f64, elapsed_ms: u64) -> f64 {
    wrap_deg(start_deg - SPIN_DEG_PER_S * elapsed_ms as f64 / 1000.)
}

/// Longitude in `-180..180`.
fn wrap_deg(deg: f64) -> f64 {
    (deg + 180.).rem_euclid(360.) - 180.
}

/// What the viewer chose in the host's controls; the globe honours the same severity filter and motion mode as
/// the flat map (Robert, 12 Dec 2026). Focus and Radar stay flat-map only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GlobeOptions {
    pub severities: [bool; 3],
    pub motion: Motion,
}

impl Default for GlobeOptions {
    fn default() -> Self {
        Self {
            severities: [true; 3],
            motion: Motion::Realtime,
        }
    }
}

/// Most arcs drawn at once in Calm motion (the most severe first).
const CALM_MAX_ARCS: usize = 12;

type ArcRow = ((f32, f32), (f32, f32), u64, usize);

/// The arcs to draw: only the selected severities; none when Still; in Calm a few, most severe first.
fn visible_arcs(mut rows: Vec<ArcRow>, options: GlobeOptions) -> Vec<ArcRow> {
    rows.retain(|r| r.3 < 3 && options.severities[r.3]);
    match options.motion {
        Motion::Still => rows.clear(),
        Motion::Calm => {
            rows.sort_by_key(|r| (r.3, std::cmp::Reverse(r.2)));
            rows.truncate(CALM_MAX_ARCS);
        }
        Motion::Realtime => {}
    }
    rows
}

pub struct GlobeView {
    pub options: GlobeOptions,
    r: Renderer,
    raster: Raster,
    layout: Layout,
    front: Disc,
    far: Disc,
    start: Option<(u64, f64)>,
    /// Key of the cached globe layer: centre in redraw steps, minute, country classes.
    key: Option<(i64, u64, Vec<Option<usize>>)>,
    layer: Pixmap,
}

impl Default for GlobeView {
    fn default() -> Self {
        Self::new()
    }
}

impl GlobeView {
    pub fn new() -> Self {
        Self::sized(FRAME_W, None)
    }
    fn sized(w: u32, raster: Option<Raster>) -> Self {
        let mut r = Renderer::blank_sized(w, HEIGHT, SaverTheme::Classic);
        r.web_mode = true;
        r.pix.fill(Color::from_rgba8(
            r.pal.bg[0],
            r.pal.bg[1],
            r.pal.bg[2],
            255,
        ));
        let raster = raster.unwrap_or_else(|| Raster::build(&r.countries));
        let layout = Layout::for_width(w);
        let front = Disc::new(layout.front, TILT_DEG, w);
        let far = Disc::new(layout.far, -TILT_DEG, w);
        let layer = r.pix.clone();
        Self {
            options: GlobeOptions::default(),
            r,
            raster,
            layout,
            front,
            far,
            start: None,
            key: None,
            layer,
        }
    }
    pub fn width(&self) -> u32 {
        self.r.pix.width()
    }
    /// Lays the frame out for a new width (no-op when it is the same); the rotation carries on where it was.
    pub fn set_width(&mut self, w: u32) {
        let w = w.max(FRAME_W);
        if w == self.width() {
            return;
        }
        let start = self.start;
        let options = self.options;
        let raster = std::mem::replace(
            &mut self.raster,
            Raster {
                land: Vec::new(),
                ids: Vec::new(),
                edge: Vec::new(),
            },
        );
        let mut next = Self::sized(w, Some(raster));
        next.start = start;
        next.options = options;
        *self = next;
    }
    /// One frame as RGBA bytes. `viewer_lon` is where the globe starts on its first frame.
    pub fn draw(&mut self, s: &Snapshot, viewer_lon: f64) -> &[u8] {
        let now = s.now_ms;
        let (start_ms, start_lon) = *self.start.get_or_insert((now, viewer_lon));
        let centre = centre_longitude(start_lon, now.saturating_sub(start_ms));
        let selected = self.options.severities;
        let classes: Vec<_> = self
            .r
            .countries
            .classes(s)
            .into_iter()
            .map(|c| c.filter(|c| *c < 3 && selected[*c]))
            .collect();
        let step = (centre / REDRAW_STEP_DEG).floor() as i64;
        let key = (step, now / 60_000, classes);
        if self.key.as_ref() != Some(&key) {
            self.paint_globes(centre, now, &key.2);
            self.key = Some(key);
        }
        self.r.pix.data_mut().copy_from_slice(self.layer.data());
        self.r.update_routes(s, |lon, lat| (lon as f32, lat as f32));
        self.draw_arcs(now, centre);
        self.draw_text(s, centre);
        self.r.pix.data()
    }
    /// Background, both globes, meridians and their hour labels: everything that only changes when the
    /// globe has turned a little, the minute changes or the country colours change.
    fn paint_globes(&mut self, centre: f64, now: u64, classes: &[Option<usize>]) {
        let pal = self.r.pal;
        let bg = pal.bg;
        self.r.pix.fill(Color::from_rgba8(bg[0], bg[1], bg[2], 255));
        let tint: Vec<Option<[u8; 3]>> = classes.iter().map(|c| c.map(|c| pal.color(c))).collect();
        let sun = crate::solar::subsolar_point(now);
        let sun = (sun.0.to_radians(), sun.1.to_radians());
        let frame = self.r.pix.data_mut();
        let look = Look {
            land: pal.land,
            edge: pal.coast,
            tint: &tint,
        };
        self.front.paint(frame, &self.raster, centre, sun, &look);
        self.far
            .paint(frame, &self.raster, wrap_deg(centre + 180.), sun, &look);
        for (disc, c) in [(&self.front, centre), (&self.far, wrap_deg(centre + 180.))] {
            draw_rim(&mut self.r, disc.cx, disc.cy, disc.r);
            draw_meridians(&mut self.r, disc, c);
        }
        self.layer.data_mut().copy_from_slice(self.r.pix.data());
    }
    /// Great-circle arcs, lifted a little above the surface, on whichever globe shows them.
    fn draw_arcs(&mut self, now: u64, centre: f64) {
        let Self {
            r,
            front,
            far,
            options,
            ..
        } = self;
        let travelling = options.motion == Motion::Realtime;
        let routes = visible_arcs(
            r.routes
                .iter()
                .map(|x| (x.a, x.b, x.time, x.class))
                .collect(),
            *options,
        );
        for (a, b, time, class) in routes {
            let age = now.saturating_sub(time) as f32 / 6000.;
            let c = r.pal.color(class);
            let alpha = ((1. - age) * 200.) as u8;
            let (a, b) = (
                (f64::from(a.0), f64::from(a.1)),
                (f64::from(b.0), f64::from(b.1)),
            );
            for (disc, centre) in [(&*front, centre), (&*far, wrap_deg(centre + 180.))] {
                let mut prev: Option<(f32, f32)> = None;
                const STEPS: u32 = 32;
                for i in 0..=STEPS {
                    let t = f64::from(i) / f64::from(STEPS);
                    let (lon, lat, lift) = great_circle(a, b, t);
                    let (x, y, z) = disc.project_lifted(lon, lat, centre, lift);
                    if z > 0. {
                        if let Some(p) = prev {
                            r.line(p.0, p.1, x, y, c, 1.2, alpha);
                        }
                        prev = Some((x, y));
                    } else {
                        prev = None;
                    }
                }
                if travelling {
                    let (lon, lat, lift) = great_circle(a, b, f64::from((age * 3.).fract()));
                    let (x, y, z) = disc.project_lifted(lon, lat, centre, lift);
                    if z > 0. {
                        r.dot(x, y, 3., c, 240);
                    }
                }
            }
        }
    }
    fn draw_text(&mut self, s: &Snapshot, centre: f64) {
        let Self {
            r,
            front,
            far,
            layout,
            options,
            ..
        } = self;
        let (far_c, front_c, col_x) = (layout.far, layout.front, layout.col_x);
        let pal = r.pal;
        let now = s.now_ms;
        let (utc, local) = crate::clock::labels(now);
        r.text(35, 24, 18, &utc, pal.clock);
        r.text(35, 50, 18, &local, pal.clock);
        let source = format!("GREYNOISE {} | GLOBE PREVIEW", s.status);
        r.text(35, 84, 13, &source, INFO);
        let notice = "RECEIVED OBSERVATIONS, NOT CONFIRMED ATTACKS";
        r.text(35, 106, 11, notice, MUTED);
        let header_w = r.text_width(13, &source).max(r.text_width(11, notice));
        // Centred over the far-side globe.
        let far_w = r.text_width(12, "FAR SIDE");
        r.text(
            far_c.0 as i32 - far_w / 2,
            label_y(far_c),
            12,
            "FAR SIDE",
            pal.muted,
        );
        let front_label = format!(
            "FRONT  CENTRE {:>5.1} {}",
            centre.abs(),
            if centre < 0. { "W" } else { "E" }
        );
        // Centred over the front globe, or beside the header text where that reaches in from the left.
        let label_w = r.text_width(12, &front_label);
        r.text(
            (front_c.0 as i32 - label_w / 2).max(35 + header_w + 24),
            label_y(front_c),
            12,
            &front_label,
            pal.muted,
        );
        // Hour of every 15-degree band on the equator of both globes, the viewer's band in gold.
        let offset = crate::clock::local_offset_seconds();
        let viewer = crate::timezones::viewer_longitude(None, offset);
        for (lon, hour, local) in crate::timezones::labels(now, Some((viewer, offset))) {
            let colour = if local { pal.gold } else { pal.text };
            for (disc, c, size) in [
                (&*front, centre, 11u16),
                (&*far, wrap_deg(centre + 180.), 9u16),
            ] {
                let (x, y, z) = disc.project(lon, 0., c);
                if z > 0.35 {
                    r.text(
                        x as i32 - 6,
                        y as i32 - 14,
                        size,
                        &format!("{hour:02}"),
                        colour,
                    );
                }
            }
        }
        let y = 872;
        for (i, (_, hour, local)) in crate::timezones::labels(now, Some((viewer, offset)))
            .iter()
            .enumerate()
        {
            let colour = if *local { pal.gold } else { pal.muted };
            r.text(60 + i as i32 * 27, y, 10, &format!("{hour:02}"), colour);
        }
        r.text(740, y, 10, "LOCAL HOUR PER TIME ZONE", pal.muted);
        // Recent observations.
        r.text(col_x, 150, 13, "RECENT OBSERVATIONS", INFO);
        for (i, x) in s
            .recent
            .iter()
            .rev()
            .filter(|x| x.record.class() < 3 && options.severities[x.record.class()])
            .take(14)
            .enumerate()
        {
            let route = format!(
                "{} > {}",
                x.record.source.country.chars().take(14).collect::<String>(),
                x.record
                    .destination
                    .country
                    .chars()
                    .take(14)
                    .collect::<String>()
            );
            r.text(
                col_x,
                182 + i as i32 * 24,
                13,
                &route,
                pal.color(x.record.class()),
            );
        }
        let rate: u64 = s.rate.iter().rev().take(10).sum::<u64>() / 10;
        // Counters under the far-side globe.
        let (sx, sy) = (
            far_c.0 as i32 - far_c.2 as i32,
            far_c.1 as i32 + far_c.2 as i32 + 40,
        );
        r.text(sx, sy, 13, &format!("RECEIPTS {}", s.records), pal.text);
        r.text(sx, sy + 24, 13, &format!("RATE {rate}/S"), pal.text);
        r.text(sx, sy + 48, 13, &format!("BATCHES {}", s.batches), pal.text);
    }
}

fn draw_rim(r: &mut Renderer, cx: f32, cy: f32, radius: f32) {
    let c = r.pal.cyan;
    if let Some(path) = PathBuilder::from_circle(cx, cy, radius) {
        let mut paint = Paint::default();
        paint.set_color_rgba8(c[0], c[1], c[2], 90);
        let stroke = Stroke {
            width: 1.2,
            ..Default::default()
        };
        r.pix
            .stroke_path(&path, &paint, &stroke, Transform::identity(), None);
    }
}
/// A meridian every 15 degrees (the time zones) and the equator, drawn only on the visible half.
fn draw_meridians(r: &mut Renderer, disc: &Disc, centre: f64) {
    let grid = r.pal.grid;
    let mut lines: Vec<[(f32, f32); 2]> = Vec::new();
    for k in 0..24 {
        let lon = -180. + 15. * f64::from(k);
        let mut prev: Option<(f32, f32)> = None;
        for step in 0..=36 {
            let lat = -90. + 5. * f64::from(step);
            let (x, y, z) = disc.project(lon, lat, centre);
            if z > 0. {
                if let Some(p) = prev {
                    lines.push([p, (x, y)]);
                }
                prev = Some((x, y));
            } else {
                prev = None;
            }
        }
    }
    let mut prev: Option<(f32, f32)> = None;
    for step in 0..=72 {
        let (x, y, z) = disc.project(centre - 90. + 2.5 * f64::from(step), 0., centre);
        if z > 0. {
            if let Some(p) = prev {
                lines.push([p, (x, y)]);
            }
            prev = Some((x, y));
        } else {
            prev = None;
        }
    }
    for [a, b] in lines {
        r.line(a.0, a.1, b.0, b.1, grid, 1., 120);
    }
}

impl Disc {
    /// Like `project`, for a point `lift` earth radii above the surface (arcs rise above the globe); the depth stays that of the surface point, so an arc ends at the horizon.
    fn project_lifted(&self, lon: f64, lat: f64, centre: f64, lift: f64) -> (f32, f32, f64) {
        let (x, y, z) = self.project(lon, lat, centre);
        let k = 1. + lift as f32;
        (self.cx + (x - self.cx) * k, self.cy + (y - self.cy) * k, z)
    }
}

/// Point at fraction `t` of the great circle from `a` to `b` (lon, lat in degrees) and its lift above the
/// surface, in earth radii (zero at both ends, highest in the middle, higher for longer arcs).
fn great_circle(a: (f64, f64), b: (f64, f64), t: f64) -> (f64, f64, f64) {
    let v = |(lon, lat): (f64, f64)| {
        let (sl, cl) = lat.to_radians().sin_cos();
        let (so, co) = lon.to_radians().sin_cos();
        [cl * co, cl * so, sl]
    };
    let (p, q) = (v(a), v(b));
    let dot = (p[0] * q[0] + p[1] * q[1] + p[2] * q[2]).clamp(-1., 1.);
    let angle = dot.acos();
    let (wp, wq) = if angle < 1e-6 {
        (1. - t, t)
    } else {
        (
            ((1. - t) * angle).sin() / angle.sin(),
            (t * angle).sin() / angle.sin(),
        )
    };
    let m = [
        wp * p[0] + wq * q[0],
        wp * p[1] + wq * q[1],
        wp * p[2] + wq * q[2],
    ];
    let lat = m[2].clamp(-1., 1.).asin().to_degrees();
    let lon = m[1].atan2(m[0]).to_degrees();
    (
        lon,
        lat,
        MAX_LIFT * (angle / std::f64::consts::PI) * (t * std::f64::consts::PI).sin(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn disc() -> Disc {
        Disc::new(Layout::for_width(FRAME_W).front, 20., FRAME_W)
    }

    #[test]
    fn the_centre_longitude_faces_the_viewer_and_the_opposite_side_does_not() {
        let d = disc();
        let (_, _, z) = d.project(10., 20., 10.);
        assert!((z - 1.).abs() < 1e-9, "the tilt point is dead centre: {z}");
        let (_, _, z) = d.project(190., -20., 10.);
        assert!(
            (z + 1.).abs() < 1e-9,
            "its antipode is behind the globe: {z}"
        );
    }

    #[test]
    fn the_two_globes_show_opposite_hemispheres() {
        let layout = Layout::for_width(FRAME_W);
        let front = Disc::new(layout.front, TILT_DEG, FRAME_W);
        let far = Disc::new(layout.far, -TILT_DEG, FRAME_W);
        for (lon, lat) in [(0., 0.), (50., 60.), (-120., -35.), (179., 10.)] {
            let a = front.project(lon, lat, 25.).2;
            let b = far.project(lon, lat, wrap_deg(25. + 180.)).2;
            assert!((a + b).abs() < 1e-9, "({lon},{lat}): {a} vs {b}");
        }
    }

    #[test]
    fn projected_points_stay_inside_the_disc() {
        let d = disc();
        for lon in (-180..180).step_by(15) {
            for lat in (-90..=90).step_by(15) {
                let (x, y, z) = d.project(f64::from(lon), f64::from(lat), 33.);
                if z > 0. {
                    let dist = ((x - d.cx).powi(2) + (y - d.cy).powi(2)).sqrt();
                    assert!(dist <= d.r + 0.01, "{lon},{lat}: {dist}");
                }
            }
        }
    }

    #[test]
    fn the_globe_turns_east_once_in_ten_minutes_and_wraps() {
        assert_eq!(centre_longitude(0., 0), 0.);
        assert!((centre_longitude(0., 1_000) + 0.6).abs() < 1e-9);
        assert!((centre_longitude(0., 600_000)).abs() < 1e-9);
        assert!((centre_longitude(170., 100_000) - wrap_deg(170. - 60.)).abs() < 1e-9);
        assert!((centre_longitude(-179., 10_000) - 175.).abs() < 1e-9);
    }

    #[test]
    fn a_great_circle_starts_and_ends_on_its_points_and_never_dives_below_the_surface() {
        let (a, b) = ((10., 50.), (-100., 40.));
        let (lon, lat, lift) = great_circle(a, b, 0.);
        assert!((lon - a.0).abs() < 1e-6 && (lat - a.1).abs() < 1e-6 && lift.abs() < 1e-9);
        let (lon, lat, lift) = great_circle(a, b, 1.);
        assert!((lon - b.0).abs() < 1e-6 && (lat - b.1).abs() < 1e-6 && lift.abs() < 1e-9);
        for i in 0..=20 {
            assert!(great_circle(a, b, f64::from(i) / 20.).2 >= 0.);
        }
        // Identical endpoints must not divide by zero.
        let (lon, lat, lift) = great_circle(a, a, 0.5);
        assert!((lon - a.0).abs() < 1e-6 && (lat - a.1).abs() < 1e-6 && lift.abs() < 1e-9);
    }

    #[test]
    fn a_frame_draws_both_globes_and_is_deterministic() {
        let mut view = GlobeView::new();
        let snapshot = crate::feed::State::default().snapshot(1_800_000_000_000);
        let first = view.draw(&snapshot, 10.).to_vec();
        assert_eq!(first.len(), FRAME_W as usize * HEIGHT as usize * 4);
        let lit = |frame: &[u8], cx: f32, cy: f32| {
            let o = (cy as usize * FRAME_W as usize + cx as usize) * 4;
            frame[o] as u32 + frame[o + 1] as u32 + frame[o + 2] as u32
        };
        let l = Layout::for_width(FRAME_W);
        assert!(
            lit(&first, l.front.0, l.front.1) > 20,
            "front globe is drawn"
        );
        assert!(
            lit(&first, l.far.0, l.far.1) > 20,
            "far-side globe is drawn"
        );
        let again = view.draw(&snapshot, 10.).to_vec();
        assert_eq!(first, again, "same time and state give the same frame");
    }

    #[test]
    fn severity_and_motion_choices_shape_the_arcs() {
        let row = |class: usize, time: u64| ((0., 0.), (1., 1.), time, class);
        let rows = vec![row(2, 1), row(0, 2), row(1, 3), row(0, 4)];
        let all = GlobeOptions::default();
        assert_eq!(visible_arcs(rows.clone(), all).len(), 4);
        let no_benign = GlobeOptions {
            severities: [true, true, false],
            ..all
        };
        assert!(visible_arcs(rows.clone(), no_benign)
            .iter()
            .all(|r| r.3 < 2));
        let still = GlobeOptions {
            motion: Motion::Still,
            ..all
        };
        assert!(visible_arcs(rows.clone(), still).is_empty());
        let calm = GlobeOptions {
            motion: Motion::Calm,
            ..all
        };
        let many: Vec<_> = (0..40).map(|i| row(i % 3, i as u64)).collect();
        let shown = visible_arcs(many, calm);
        assert_eq!(shown.len(), CALM_MAX_ARCS);
        assert!(shown.iter().all(|r| r.3 == 0), "most severe first");
    }

    #[test]
    fn options_survive_a_resize() {
        let mut view = GlobeView::new();
        view.options.motion = Motion::Still;
        view.options.severities = [false, true, true];
        view.set_width(1920);
        assert_eq!(view.options.motion, Motion::Still);
        assert_eq!(view.options.severities, [false, true, true]);
    }

    #[test]
    fn the_layout_leaves_space_between_the_globes_and_fits_every_width() {
        for w in [1440u32, 1728, 1920, 2160] {
            let l = Layout::for_width(w);
            let (f, r) = (l.front, l.far);
            let gap = (r.0 - r.2) - (f.0 + f.2);
            assert!(gap >= f.2 * 0.6, "w {w}: gap {gap} between the globes");
            assert!(f.0 - f.2 >= 40., "w {w}: front inside the left margin");
            assert!(
                r.0 + r.2 < l.col_x as f32,
                "w {w}: far side clear of the column"
            );
            assert!(
                f.1 + f.2 <= 830. && r.1 - r.2 >= 100.,
                "w {w}: inside the height"
            );
            // The highest possible arc is a circle around the globe; no text above a globe may touch it.
            for (cx, cy, radius) in [f, r] {
                let reach = radius * (1. + MAX_LIFT as f32) + 4.;
                let label = label_y((cx, cy, radius)) as f32;
                assert!(label >= 76. && label + 12. <= cy - reach, "w {w}: label");
                // Header: 44 characters of 11 px text from x 35, down to y 118.
                let dx = (cx - 375.).max(0.);
                let top = cy - (reach * reach - dx * dx).max(0.).sqrt();
                assert!(top >= 118. || dx >= reach, "w {w}: arcs reach {top}");
            }
        }
    }

    #[test]
    fn a_wider_frame_keeps_the_rotation_and_has_that_width() {
        let mut view = GlobeView::new();
        let snapshot = crate::feed::State::default().snapshot(1_800_000_000_000);
        view.draw(&snapshot, 10.);
        view.set_width(1920);
        assert_eq!(view.width(), 1920);
        let frame = view.draw(&snapshot, 99.).to_vec();
        assert_eq!(frame.len(), 1920 * HEIGHT as usize * 4);
        assert_eq!(view.start.map(|(_, lon)| lon), Some(10.));
    }
}
