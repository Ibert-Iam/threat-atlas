use crate::{feed::Snapshot, HEIGHT, WIDTH};
use std::collections::{HashMap, VecDeque};
use tiny_skia::*;
/// Rotating globe with a far-side view (Task 1033); a child module so it shares the renderer's helpers.
#[path = "globe.rs"]
pub mod globe;
/// Overview layout of the SOC view (tiles, map, lists and five source cards).
#[path = "overview.rs"]
pub mod overview;
/// Wide two-display layout; a child module so it shares the renderer's drawing helpers.
#[path = "panorama.rs"]
pub mod panorama;
/// Calm interactive SOC view; a child module so it shares the renderer's map and helpers.
#[path = "soc.rs"]
pub mod soc;
/// Visual widgets (tiles, rings, bubbles, bars) for the Overview and Threats layouts.
#[path = "widgets.rs"]
pub mod widgets;
const CYAN: [u8; 3] = [68, 220, 225];
const MUTED: [u8; 3] = [100, 139, 159];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SaverTheme {
    #[default]
    Classic,
    Seeker,
}

#[derive(Clone, Copy)]
pub(crate) struct Palette {
    bg: [u8; 3],
    panel: [u8; 3],
    panel_border: Option<([u8; 3], u8)>,
    grid: [u8; 3],
    grid_alpha: u8,
    land: [u8; 3],
    coast: [u8; 3],
    coast_alpha: u8,
    text: [u8; 3],
    clock: [u8; 3],
    body: [u8; 3],
    muted: [u8; 3],
    cyan: [u8; 3],
    gold: [u8; 3],
    red: [u8; 3],
    amber: [u8; 3],
    green: [u8; 3],
    neutral: [u8; 3],
    counter: [u8; 3],
    counter_border: Option<([u8; 3], u8)>,
    seeker: bool,
}

impl Palette {
    pub(crate) const fn classic() -> Self {
        Self {
            bg: [5, 12, 21],
            panel: [10, 23, 36],
            panel_border: None,
            grid: [22, 43, 57],
            grid_alpha: 180,
            land: [22, 49, 63],
            coast: [48, 90, 106],
            coast_alpha: 220,
            text: [223, 241, 249],
            clock: [218, 236, 242],
            body: [203, 222, 235],
            muted: [100, 139, 159],
            cyan: [68, 220, 225],
            gold: [224, 179, 106],
            red: [255, 93, 115],
            amber: [255, 190, 82],
            green: [76, 215, 163],
            neutral: [116, 151, 189],
            counter: [12, 28, 42],
            counter_border: None,
            seeker: false,
        }
    }
    const fn seeker() -> Self {
        Self {
            bg: [4, 14, 22],
            panel: [8, 26, 36],
            panel_border: Some(([120, 92, 52], 170)),
            grid: [26, 58, 68],
            grid_alpha: 150,
            land: [12, 36, 48],
            coast: [168, 196, 186],
            coast_alpha: 150,
            text: [232, 246, 250],
            clock: [228, 238, 234],
            body: [210, 228, 230],
            muted: [130, 154, 160],
            cyan: [68, 220, 225],
            gold: [224, 179, 106],
            red: [255, 93, 115],
            amber: [255, 190, 82],
            green: [76, 215, 163],
            neutral: [116, 151, 189],
            counter: [9, 26, 36],
            counter_border: Some(([120, 92, 52], 130)),
            seeker: true,
        }
    }
    fn color(&self, i: usize) -> [u8; 3] {
        match i {
            0 => self.red,
            1 => self.amber,
            2 => self.green,
            _ => self.neutral,
        }
    }
}

pub(crate) fn color(i: usize) -> [u8; 3] {
    match i {
        0 => [255, 93, 115],
        1 => [255, 190, 82],
        2 => [76, 215, 163],
        _ => [116, 151, 189],
    }
}
pub(crate) fn xy(lon: f64, lat: f64) -> (f32, f32) {
    (
        45. + ((lon + 180.) / 360.) as f32 * 940.,
        230. + ((90. - lat) / 180.) as f32 * 470.,
    )
}
struct Route {
    a: (f32, f32),
    b: (f32, f32),
    time: u64,
    class: usize,
}
pub struct Renderer {
    pix: Pixmap,
    base: Pixmap,
    font: fontdue::Font,
    glyphs: HashMap<(char, u16), (fontdue::Metrics, Vec<u8>)>,
    routes: VecDeque<Route>,
    last: u64,
    countries: crate::countries::CountryMap,
    country_classes: Vec<Option<usize>>,
    country_overlay: Pixmap,
    panorama: Option<panorama::View>,
    /// Wide SOC frame (macOS window wider than 16:10): extra pixels inserted at `WIDE_SPLIT`.
    /// Everything drawn at x >= WIDE_SPLIT moves right by this amount unless `wide_raw` is set.
    /// Zero for the screensaver and the standard 1440x900 SOC frame, which stay unchanged.
    pub(crate) wide_dx: f32,
    pub(crate) wide_raw: bool,
    theme: SaverTheme,
    pal: Palette,
    local_location: Option<(f64, f64)>,
    /// The SOC frame is painted for the screensaver: no "SOC DESKTOP" badge and the saver's own version.
    pub(crate) saver_identity: bool,
    /// Cached once-per-minute solar night/twilight tint; the mask is not recomputed per frame.
    night: Option<(u64, Pixmap)>,
    /// Web page (GreyNoise only): no Radar wording in the static frame.
    pub(crate) web_mode: bool,
}
/// Column boundary between the map and the right-hand panels in the 1440x900 layout.
pub(crate) const WIDE_SPLIT: f32 = 1015.;
/// Map viewport inside the frame (x, y, width, height). Shared by the panel layout and
/// `ring_clipped`, so the ring clipping can never drift from the map it is drawn on.
pub(crate) const MAP_X: f32 = 25.;
pub(crate) const MAP_Y: f32 = 205.;
pub(crate) const MAP_W: f32 = 980.;
pub(crate) const MAP_H: f32 = 510.;
impl Default for Renderer {
    fn default() -> Self {
        Self::new()
    }
}
pub(crate) fn release_label(release: &str) -> String {
    let release: serde_json::Value = serde_json::from_str(release).unwrap_or_default();
    let version = release["version"]
        .as_str()
        .unwrap_or(env!("CARGO_PKG_VERSION"));
    let suffix = release["prerelease"]
        .as_str()
        .map(|value| format!("-{value}"))
        .unwrap_or_default();
    let build = release["build"]
        .as_u64()
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unknown".into());
    format!("v{version}{suffix} | b{build}")
}
impl Renderer {
    pub fn new() -> Self {
        Self::new_with_theme(SaverTheme::Classic)
    }
    /// Renderer for an explicit visual theme. Layout, data and semantics are identical.
    pub fn new_with_theme(theme: SaverTheme) -> Self {
        let mut r = Self::blank_sized(WIDTH, HEIGHT, theme);
        r.base_map();
        let pal = r.pal;
        r.text(35, 28, 30, "THREAT ATLAS", pal.text);
        if pal.seeker {
            r.text(392, 30, 22, "// THE SEEKER", pal.gold);
            r.text(
                36,
                70,
                14,
                "SECURITY OPERATIONS / GLOBAL TELEMETRY / NAUTICAL THEME",
                pal.muted,
            );
            r.text(1044, 225, 17, "RECENT OBSERVATIONS", pal.gold);
            r.text(45, 750, 14, "RECEIVED RECORDS / SECOND", pal.muted);
            r.text(35,875,12,"GREYNOISE PUBLIC THREAT MAP | RECEIPT TIMES UTC | COUNTS ARE RECEIVED RECORDS, NOT UNIQUE ATTACKS | THE SEEKER THEME",pal.muted);
        } else {
            r.text(
                36,
                70,
                14,
                "SECURITY OPERATIONS / GLOBAL TELEMETRY",
                pal.muted,
            );
            r.text(1044, 225, 17, "RECENT OBSERVATIONS", pal.cyan);
            r.text(45, 750, 14, "RECEIVED RECORDS / SECOND", pal.muted);
            r.text(35,875,12,"GREYNOISE PUBLIC THREAT MAP | RECEIPT TIMES UTC | COUNTS ARE RECEIVED RECORDS, NOT UNIQUE ATTACKS",pal.muted);
        }
        r.version_label();
        r.base = r.pix.clone();
        r
    }
    /// Standalone SOC view: the same map, panels and font, labelled for Cloudflare Radar aggregates.
    pub fn new_radar() -> Self {
        let mut r = Self::blank();
        r.base_map();
        r.text(35, 28, 30, "THREAT ATLAS", [223, 241, 249]);
        r.text(
            36,
            70,
            14,
            "SECURITY OPERATIONS / CLOUDFLARE RADAR AGGREGATES",
            MUTED,
        );
        r.text(1044, 225, 17, "TOP ROWS / ORIGIN -> TARGET", CYAN);
        r.text(45, 750, 14, "PROVIDER WINDOW / FRESHNESS", MUTED);
        r.text(35,875,12,"CLOUDFLARE RADAR | LAYER 3 TOP ATTACKS | AGGREGATE SHARES, NOT INDIVIDUAL ATTACKS | NO ROUTES DRAWN",MUTED);
        r.desktop_version_label();
        r.base = r.pix.clone();
        r
    }
    fn blank() -> Self {
        Self::blank_sized(WIDTH, HEIGHT, SaverTheme::Classic)
    }
    fn blank_sized(width: u32, height: u32, theme: SaverTheme) -> Self {
        let pix = Pixmap::new(width, height).unwrap();
        let pal = match theme {
            SaverTheme::Classic => Palette::classic(),
            SaverTheme::Seeker => Palette::seeker(),
        };
        let base = pix.clone();
        let font = fontdue::Font::from_bytes(
            include_bytes!("../../../assets/mono.ttf") as &[u8],
            fontdue::FontSettings::default(),
        )
        .unwrap();
        Self {
            pix,
            base,
            font,
            glyphs: HashMap::new(),
            routes: VecDeque::new(),
            last: 0,
            countries: crate::countries::CountryMap::new(),
            country_classes: Vec::new(),
            country_overlay: Pixmap::new(width, height).unwrap(),
            panorama: None,
            wide_dx: 0.,
            wide_raw: false,
            theme,
            pal,
            local_location: None,
            saver_identity: false,
            night: None,
            web_mode: false,
        }
    }
    /// Frame x for a layout x: right-hand column shifted in a wide SOC frame.
    pub(crate) fn wx(&self, x: f32) -> f32 {
        if !self.wide_raw && self.wide_dx > 0. && x >= WIDE_SPLIT {
            x + self.wide_dx
        } else {
            x
        }
    }
    /// Resize the frame for the wide SOC layout (height stays 900); callers repaint the base.
    pub(crate) fn resize_wide(&mut self, width: u32) {
        let width = width.max(WIDTH);
        self.pix = Pixmap::new(width, HEIGHT).unwrap();
        self.base = self.pix.clone();
        // The SOC view paints its country layer into a short-lived pixmap of its own (see `SocView::draw`).
        self.country_overlay = Pixmap::new(1, 1).unwrap();
        self.wide_dx = (width - WIDTH) as f32;
    }
    /// The theme this renderer was created with.
    pub fn theme(&self) -> SaverTheme {
        self.theme
    }
    /// The user's actual position, used to centre the Seeker rings and the viewer marker.
    /// Non-finite or out-of-range values are ignored, so a bad call draws nothing and
    /// does not replace a position the host already passed.
    pub fn set_local_location(&mut self, lat: f64, lon: f64) {
        if !lat.is_finite()
            || !lon.is_finite()
            || !(-90.0..=90.0).contains(&lat)
            || !(-180.0..=180.0).contains(&lon)
        {
            return;
        }
        self.local_location = Some((lat, lon));
    }
    /// Drop a position the host passed earlier. The next frame draws no marker.
    pub fn clear_local_location(&mut self) {
        self.local_location = None;
    }
    /// A typed city from settings. The first bundled match is the marker; anything else clears it.
    /// The text is not logged.
    pub fn set_viewer_city(&mut self, typed: &str) {
        match crate::cities::place(typed) {
            Some((lat, lon)) => self.set_local_location(lat, lon),
            None => self.clear_local_location(),
        }
    }
    /// Frame size in pixels; `WIDTH` x `HEIGHT` except in the panorama layout.
    pub fn size(&self) -> (u32, u32) {
        (self.pix.width(), self.pix.height())
    }
    fn version_label(&mut self) {
        self.draw_release_label(include_str!("../../../version.json"));
    }
    /// The Desktop app has its own identity, independent of the screensaver's version.json.
    fn desktop_version_label(&mut self) {
        if self.saver_identity {
            self.draw_release_label(include_str!("../../../version.json"));
            return;
        }
        self.draw_release_label(include_str!("../../../atlassoc-beta-version.json"));
    }
    fn draw_release_label(&mut self, release: &str) {
        self.text(1120, 875, 12, &release_label(release), MUTED);
    }
    /// Night shade at one map point. `sun_lat` and `sun_lon` are radians.
    /// 0.45 on the night side, a linear falloff through civil twilight, 0 in daylight.
    fn night_alpha(lat_deg: f64, lon_deg: f64, sun_lat: f64, sun_lon: f64) -> f64 {
        let cz = lat_deg.to_radians().sin() * sun_lat.sin()
            + lat_deg.to_radians().cos() * sun_lat.cos() * (lon_deg.to_radians() - sun_lon).cos();
        Self::night_from_cos_zenith(cz)
    }
    /// The same shade from the cosine of the sun's zenith angle (also used by the globe view).
    pub(crate) fn night_from_cos_zenith(cz: f64) -> f64 {
        let twilight = (-6.0f64).to_radians().sin();
        if cz < twilight {
            0.45
        } else if cz < 0.0 {
            0.45 * (cz / twilight).clamp(0.0, 1.0)
        } else {
            0.0
        }
    }
    /// Rebuild the cached mask when the minute or the map size changes.
    /// `at` maps a mask pixel to (latitude, longitude) in degrees.
    pub(super) fn fill_night_mask(
        &mut self,
        now_ms: u64,
        w: u32,
        h: u32,
        at: impl Fn(u32, u32) -> (f64, f64),
    ) {
        if w == 0 || h == 0 {
            return;
        }
        let minute = now_ms / 60_000;
        if self
            .night
            .as_ref()
            .is_some_and(|(m, mask)| *m == minute && mask.width() == w && mask.height() == h)
        {
            return;
        }
        let mut mask = Pixmap::new(w, h).unwrap();
        let (sub_lat, sub_lon) = crate::solar::subsolar_point(now_ms);
        let sun_lat = sub_lat.to_radians();
        let sun_lon = sub_lon.to_radians();
        let data = mask.data_mut();
        for y in 0..h {
            for x in 0..w {
                let (lat, lon) = at(x, y);
                let alpha = Self::night_alpha(lat, lon, sun_lat, sun_lon);
                if alpha > 0.0 {
                    let a = (alpha * 255.0) as u8;
                    let i = (y as usize * w as usize + x as usize) * 4;
                    // Premultiplied RGBA, matching tiny-skia's Pixmap format.
                    data[i] = (2.0 * alpha) as u8;
                    data[i + 1] = (6.0 * alpha) as u8;
                    data[i + 2] = (13.0 * alpha) as u8;
                    data[i + 3] = a;
                }
            }
        }
        self.night = Some((minute, mask));
    }
    fn blit_night_at(&self, target: &mut Pixmap, x: i32, y: i32) {
        if let Some((_, mask)) = &self.night {
            target.draw_pixmap(
                x,
                y,
                mask.as_ref(),
                &PixmapPaint::default(),
                Transform::identity(),
                None,
            );
        }
    }
    /// Classic and SOC equirectangular map: 940 by 470 pixels at (45, 230).
    pub(super) fn fill_classic_night(&mut self, now_ms: u64) {
        const W: u32 = 940;
        const H: u32 = 470;
        self.fill_night_mask(now_ms, W, H, |x, y| {
            let lat = 90.0 - 180.0 * (y as f64 + 0.5) / H as f64;
            let lon = -180.0 + 360.0 * (x as f64 + 0.5) / W as f64;
            (lat, lon)
        });
    }
    /// Draw the cached night/twilight tint over the classic map, below country highlights, routes and labels.
    fn draw_night(&mut self, now_ms: u64) {
        self.fill_classic_night(now_ms);
        if let Some((_, mask)) = &self.night {
            self.pix.draw_pixmap(
                45,
                230,
                mask.as_ref(),
                &PixmapPaint::default(),
                Transform::identity(),
                None,
            );
        }
    }
    /// Same tint, onto a pixmap that is not `self.pix` (the SOC composed frame).
    pub(super) fn paint_classic_night_on(&mut self, target: &mut Pixmap, now_ms: u64) {
        const X: i32 = 45;
        const Y: i32 = 230;
        self.fill_classic_night(now_ms);
        self.blit_night_at(target, X, Y);
    }

    /// Background, panels, graticule and land shared by the screensaver and the standalone SOC view.
    fn base_map(&mut self) {
        let pal = self.pal;
        self.pix
            .fill(Color::from_rgba8(pal.bg[0], pal.bg[1], pal.bg[2], 255));
        for (x, y, w, h) in [
            (MAP_X, MAP_Y, MAP_W, MAP_H),
            (1025., 205., 390., 650.),
            (25., 735., 980., 120.),
        ] {
            self.rect(x, y, w, h, pal.panel, 255);
            if let Some((c, a)) = pal.panel_border {
                self.rect_outline(x, y, w, h, c, a, 1.);
            }
        }
        for lon in (-180..=180).step_by(30) {
            let (a, b) = xy(lon as f64, 90.);
            let (c, d) = xy(lon as f64, -90.);
            self.line(a, b, c, d, pal.grid, 1., pal.grid_alpha);
        }
        for lat in (-90..=90).step_by(30) {
            let (a, b) = xy(-180., lat as f64);
            let (c, d) = xy(180., lat as f64);
            self.line(a, b, c, d, pal.grid, 1., pal.grid_alpha);
        }
        Self::draw_land(&mut self.pix, Transform::identity(), 0.7, &pal);
        self.draw_compass(120.0, 570.0, 55.0);
    }

    #[allow(clippy::too_many_arguments)]
    fn rect_outline(&mut self, x: f32, y: f32, w: f32, h: f32, c: [u8; 3], a: u8, width: f32) {
        if let Some(rect) = Rect::from_xywh(x, y, w, h) {
            let mut p = Paint::default();
            p.set_color_rgba8(c[0], c[1], c[2], a);
            let path = PathBuilder::from_rect(rect);
            self.pix.stroke_path(
                &path,
                &p,
                &Stroke {
                    width,
                    ..Default::default()
                },
                Transform::identity(),
                None,
            );
        }
    }

    fn poly(&mut self, pts: &[(f32, f32)], c: [u8; 3], a: u8) {
        if pts.len() < 3 {
            return;
        }
        let mut b = PathBuilder::new();
        b.move_to(pts[0].0, pts[0].1);
        for p in &pts[1..] {
            b.line_to(p.0, p.1);
        }
        b.close();
        if let Some(path) = b.finish() {
            let mut p = Paint::default();
            p.set_color_rgba8(c[0], c[1], c[2], a);
            self.pix
                .fill_path(&path, &p, FillRule::Winding, Transform::identity(), None);
        }
    }

    fn ring_clipped(&mut self, cx: f32, cy: f32, r: f32, c: [u8; 3], a: u8, width: f32) {
        let inside = |x: f32, y: f32| {
            (MAP_X..=MAP_X + MAP_W).contains(&x) && (MAP_Y..=MAP_Y + MAP_H).contains(&y)
        };
        let mut prev: Option<(f32, f32)> = None;
        for i in 0..=360 {
            let ang = (i as f32).to_radians();
            let p = (cx + r * ang.cos(), cy + r * ang.sin());
            if let Some(q) = prev {
                if inside(q.0, q.1) && inside(p.0, p.1) {
                    self.line(q.0, q.1, p.0, p.1, c, width, a);
                }
            }
            prev = Some(p);
        }
    }

    /// Shared map compass: one compass rose for the standard saver, Seeker and AtlasSOC.
    fn draw_compass(&mut self, ccx: f32, ccy: f32, cr: f32) {
        let gold = self.pal.gold;
        let cyan = self.pal.cyan;
        for r in [cr, cr * 0.78] {
            self.ring_clipped(ccx, ccy, r, gold, 55, 1.2);
        }
        for deg in (0..360).step_by(10) {
            let a = (deg as f32).to_radians();
            let r1 = cr;
            let r2 = if deg % 30 == 0 { cr - 16. } else { cr - 9. };
            let alpha = if deg % 30 == 0 { 170 } else { 90 };
            self.line(
                ccx + r1 * a.cos(),
                ccy + r1 * a.sin(),
                ccx + r2 * a.cos(),
                ccy + r2 * a.sin(),
                gold,
                1.2,
                alpha,
            );
        }
        for k in 0..8 {
            let a = (k as f32 * 45.0).to_radians();
            let long = if k % 2 == 0 { cr * 0.72 } else { cr * 0.44 };
            let wdt = if k % 2 == 0 { 6.5 } else { 4.2 };
            let perp = a + std::f32::consts::FRAC_PI_2;
            let tip = (ccx + long * a.cos(), ccy + long * a.sin());
            let l = (ccx + wdt * perp.cos(), ccy + wdt * perp.sin());
            let r = (
                ccx + wdt * (a - std::f32::consts::FRAC_PI_2).cos(),
                ccy + wdt * (a - std::f32::consts::FRAC_PI_2).sin(),
            );
            let col = if k % 2 == 0 { gold } else { cyan };
            self.poly(&[tip, l, r], col, if k % 2 == 0 { 70 } else { 45 });
        }
        self.text(ccx as i32 - 3, ccy as i32 - cr as i32 - 20, 10, "N", gold);
        self.text(ccx as i32 + cr as i32 + 6, ccy as i32 - 5, 10, "E", gold);
        self.text(ccx as i32 - 3, ccy as i32 + cr as i32 + 8, 10, "S", gold);
        self.text(ccx as i32 - cr as i32 - 16, ccy as i32 - 5, 10, "W", gold);
    }

    /// Hourly 0-23 zone labels along the map bottom, each on its zone's meridian. The viewer's own
    /// zone (from the location the host resolved, or else the local UTC offset) shows the real local
    /// hour from the system clock, in gold, so civil time and daylight saving time are right there.
    fn draw_hour_zones(&mut self, now_ms: u64) {
        let pal = self.pal;
        let y = (MAP_Y + MAP_H - 14.) as i32;
        let offset = crate::clock::local_offset_seconds();
        let lon =
            crate::timezones::viewer_longitude(self.local_location.map(|(_, lon)| lon), offset);
        for (lon, hour, local) in crate::timezones::labels(now_ms, Some((lon, offset))) {
            let (x, _) = xy(lon, 90.);
            let x = (x - 7.).clamp(MAP_X + 2., MAP_X + MAP_W - 22.);
            let colour = if local { pal.gold } else { pal.muted };
            self.text(x as i32, y, 10, &format!("{hour:02}"), colour);
        }
    }

    fn seeker_overlay(&mut self) {
        let gold = self.pal.gold;
        let cyan = self.pal.cyan;
        self.rect_outline(14., 14., 1412., 872., gold, 150, 2.);

        // Compass is drawn once by base_map(), shared with AtlasSOC.

        // Radar rings originate from the user's actual position.
        let (lat, lon) = match self.local_location {
            Some(pos) => pos,
            None => {
                // Fallback only when the host has not resolved a location yet.
                let offset = crate::clock::local_offset_seconds();
                let mut fallback = (offset as f64 / 3600.0) * 15.0;
                if fallback > 180.0 {
                    fallback -= 360.0;
                }
                if fallback < -180.0 {
                    fallback += 360.0;
                }
                (0.0, fallback)
            }
        };
        let (rcx, rcy) = xy(lon, lat);
        for (r, a) in [(90.0f32, 70u8), (180.0, 55), (270.0, 42), (360.0, 30)] {
            self.ring_clipped(rcx, rcy, r, cyan, a, 1.3);
        }
        self.dot(rcx, rcy, 4., cyan, 220);
        self.ring_clipped(rcx, rcy, 8., gold, 160, 1.2);
        let ns = if lat >= 0.0 { "N" } else { "S" };
        let ew = if lon >= 0.0 { "E" } else { "W" };
        self.text(
            rcx as i32 + 10,
            rcy as i32 - 8,
            8,
            &format!(
                "LOCAL POSITION {:.1}°{} {:.1}°{}",
                lat.abs(),
                ns,
                lon.abs(),
                ew
            ),
            gold,
        );
    }

    fn draw_land(target: &mut Pixmap, transform: Transform, outline: f32, pal: &Palette) {
        let land: serde_json::Value =
            serde_json::from_str(include_str!("../../../assets/land.json")).unwrap();
        for feature in land["features"].as_array().unwrap() {
            let g = &feature["geometry"];
            let polys = if g["type"] == "Polygon" {
                vec![g["coordinates"].clone()]
            } else {
                g["coordinates"].as_array().unwrap().clone()
            };
            for poly in polys {
                for ring in poly.as_array().unwrap() {
                    let mut pb = PathBuilder::new();
                    let mut first = true;
                    for point in ring.as_array().unwrap() {
                        let (x, y) = xy(point[0].as_f64().unwrap(), point[1].as_f64().unwrap());
                        if first {
                            pb.move_to(x, y);
                            first = false
                        } else {
                            pb.line_to(x, y)
                        }
                    }
                    pb.close();
                    if let Some(path) = pb.finish() {
                        let mut paint = Paint::default();
                        paint.set_color_rgba8(pal.land[0], pal.land[1], pal.land[2], 255);
                        target.fill_path(&path, &paint, FillRule::EvenOdd, transform, None);
                        paint.set_color_rgba8(
                            pal.coast[0],
                            pal.coast[1],
                            pal.coast[2],
                            pal.coast_alpha,
                        );
                        target.stroke_path(
                            &path,
                            &paint,
                            &Stroke {
                                width: outline,
                                ..Default::default()
                            },
                            transform,
                            None,
                        );
                    }
                }
            }
        }
    }
    /// Standalone SOC frame for Cloudflare Radar aggregates: whole countries shaded by each
    /// origin's largest provider row, small places as rings, ranked rows listed as supplied.
    /// No routes, events or summed totals; stale snapshots are dimmed and labelled.
    pub fn draw_radar(
        &mut self,
        data: Option<&crate::radar::Aggregate>,
        received_ms: u64,
        now_ms: u64,
    ) -> &[u8] {
        use crate::radar::{freshness, small_place, Freshness};
        const AMBER: [u8; 3] = [255, 190, 82];
        let pal = Palette::classic();
        self.pix.data_mut().copy_from_slice(self.base.data());
        let state = freshness(data, received_ms, now_ms);
        let dim = if state == Freshness::Stale { 0.5 } else { 1. };
        let largest = data.map_or(0., |d| d.largest());
        let share = |value: f64| {
            if largest > 0. {
                (value / largest).sqrt()
            } else {
                0.
            }
        };
        let origins = data.map(|d| d.origins()).unwrap_or_default();
        let mut shades = Vec::new();
        let mut rings = Vec::new();
        let mut unplaced = Vec::new();
        for origin in &origins {
            let alpha = ((40. + 130. * share(origin.largest)) * dim) as u8;
            match (
                self.countries.index(&origin.code),
                small_place(&origin.code),
            ) {
                (Some(index), _) => shades.push((index, alpha)),
                (None, Some((lon, lat))) => {
                    rings.push((xy(lon, lat), share(origin.largest), alpha))
                }
                (None, None) => unplaced.push(origin.code.chars().take(8).collect::<String>()),
            }
        }
        self.countries
            .shade(&mut self.country_overlay, &shades, AMBER);
        self.pix.draw_pixmap(
            0,
            0,
            self.country_overlay.as_ref(),
            &PixmapPaint::default(),
            Transform::identity(),
            None,
        );
        for ((x, y), share, alpha) in rings {
            let r = 3. + 9. * share as f32;
            self.dot(x, y, r, AMBER, alpha);
            if let Some(path) = PathBuilder::from_circle(x, y, r) {
                let mut p = Paint::default();
                p.set_color_rgba8(AMBER[0], AMBER[1], AMBER[2], (230. * dim) as u8);
                self.pix.stroke_path(
                    &path,
                    &p,
                    &Stroke {
                        width: 1.2,
                        ..Default::default()
                    },
                    Transform::identity(),
                    None,
                );
            }
        }
        let (utc, local) = crate::clock::labels(now_ms);
        self.text(1044, 24, 18, &utc, pal.clock);
        self.text(1044, 50, 18, &local, pal.clock);
        let (status, status_color) = match state {
            Freshness::NoData => ("NO DATA", MUTED),
            Freshness::Empty => ("EMPTY RESPONSE", MUTED),
            Freshness::Current => ("CURRENT SNAPSHOT", color(2)),
            Freshness::Stale => ("STALE SNAPSHOT", AMBER),
        };
        self.text(
            1044,
            80,
            14,
            &format!("CLOUDFLARE / {status}"),
            status_color,
        );
        let received = i64::try_from(received_ms)
            .ok()
            .and_then(|ms| jiff::Timestamp::from_millisecond(ms).ok())
            .filter(|_| data.is_some())
            .map_or("-".into(), |t| t.strftime("%H:%M UTC").to_string());
        let boxes = [
            (
                "ROWS",
                data.map_or("-".into(), |d| d.rows.len().to_string()),
            ),
            (
                "ORIGINS",
                data.map_or("-".into(), |_| origins.len().to_string()),
            ),
            (
                "NORMALIZATION",
                data.map_or("-".into(), |d| d.normalization.clone()),
            ),
            (
                "PROVIDER UPDATED",
                data.map_or("-".into(), |d| d.last_updated.clone()),
            ),
            ("RECEIVED", received),
        ];
        for (i, (label, value)) in boxes.iter().enumerate() {
            let x = 35 + i as i32 * 280;
            self.rect(x as f32, 112., 265., 70., pal.counter, 255);
            if let Some((c, a)) = pal.counter_border {
                self.rect_outline(x as f32, 112., 265., 70., c, a, 1.);
            }
            self.text(x + 12, 119, 12, label, pal.muted);
            let value: String = value.chars().take(22).collect();
            self.text(
                x + 12,
                145,
                17,
                &value,
                if i < 2 { CYAN } else { [203, 222, 235] },
            );
        }
        if let Some(data) = data {
            for (i, (row, &value)) in data.rows.iter().zip(&data.values).take(20).enumerate() {
                let y = 258 + i as i32 * 29;
                let origin: String = row.origin_country_alpha2.trim().chars().take(8).collect();
                let target: String = row
                    .target_country_alpha2
                    .as_deref()
                    .map_or("target not supplied".into(), |t| {
                        t.trim().chars().take(8).collect()
                    });
                self.text(
                    1044,
                    y,
                    13,
                    &format!("{:>2}. {origin} -> {target}", i + 1),
                    [203, 222, 235],
                );
                let label: String = data.value_label(i).chars().take(16).collect();
                self.text(1300, y, 13, &label, AMBER);
                let width = if largest > 0. {
                    (340. * value / largest) as f32
                } else {
                    0.
                };
                self.rect(1044., (y + 18) as f32, width, 3., AMBER, (180. * dim) as u8);
            }
            if let Some(window) = data.windows.first() {
                let line = format!("WINDOW {} - {}", window.start_time, window.end_time);
                self.text(45, 778, 13, &line, [203, 222, 235]);
            }
            let line = format!(
                "EACH VALUE IS ONE ROW'S SHARE OF ALL LAYER 3 ATTACKS | ROWS NOT SUMMED | {status}"
            );
            self.text(45, 802, 13, &line, status_color);
            if !unplaced.is_empty() {
                self.text(
                    45,
                    826,
                    13,
                    &format!("NOT ON MAP: {}", unplaced.join(", ")),
                    MUTED,
                );
            }
        } else {
            self.text(
                270,
                450,
                16,
                "NO CLOUDFLARE DATA RECEIVED | NO SAMPLE TELEMETRY SHOWN",
                MUTED,
            );
        }
        if state == Freshness::Empty {
            self.text(330, 450, 16, "PROVIDER RETURNED NO COUNTRY ROWS", MUTED);
        }
        self.pix.data()
    }
    fn rect(&mut self, x: f32, y: f32, w: f32, h: f32, c: [u8; 3], a: u8) {
        let x = self.wx(x);
        let mut p = Paint::default();
        p.set_color_rgba8(c[0], c[1], c[2], a);
        if let Some(rect) = Rect::from_xywh(x, y, w, h) {
            self.pix.fill_rect(rect, &p, Transform::identity(), None);
        }
    }
    #[allow(clippy::too_many_arguments)] // Explicit coordinates keep drawing call sites readable.
    fn line(&mut self, x: f32, y: f32, xx: f32, yy: f32, c: [u8; 3], w: f32, a: u8) {
        let (x, xx) = (self.wx(x), self.wx(xx));
        let mut b = PathBuilder::new();
        b.move_to(x, y);
        b.line_to(xx, yy);
        if let Some(path) = b.finish() {
            let mut p = Paint::default();
            p.set_color_rgba8(c[0], c[1], c[2], a);
            self.pix.stroke_path(
                &path,
                &p,
                &Stroke {
                    width: w,
                    ..Default::default()
                },
                Transform::identity(),
                None,
            );
        }
    }
    /// Gold dot at a host-supplied position. No position, and no time-zone guess: nothing.
    /// The panorama layout uses its own map placement; every other frame uses the shared `xy`.
    fn draw_viewer_marker(&mut self) {
        let Some((lat, lon)) = self.local_location else {
            return;
        };
        let (x, y) = match self.panorama {
            Some(view) => view.xy(lon, lat),
            None => xy(lon, lat),
        };
        self.dot(x, y, 3.5, self.pal.gold, 255);
    }
    fn dot(&mut self, x: f32, y: f32, r: f32, c: [u8; 3], a: u8) {
        let x = self.wx(x);
        if let Some(path) = PathBuilder::from_circle(x, y, r) {
            let mut p = Paint::default();
            p.set_color_rgba8(c[0], c[1], c[2], a);
            self.pix
                .fill_path(&path, &p, FillRule::Winding, Transform::identity(), None);
        }
    }
    /// Pixel width of `text` as `text` draws it (same glyphs, same 160-character limit).
    fn text_width(&mut self, size: u16, text: &str) -> i32 {
        let mut width = 0;
        for ch in text.chars().take(160) {
            let ch = if ch.is_ascii_graphic() || ch == ' ' {
                ch
            } else {
                '?'
            };
            let (m, _) = self
                .glyphs
                .entry((ch, size))
                .or_insert_with(|| self.font.rasterize(ch, size as f32));
            width += m.advance_width.round() as i32;
        }
        width
    }
    fn text(&mut self, x: i32, y: i32, size: u16, text: &str, c: [u8; 3]) {
        let mut pen = self.wx(x as f32) as i32;
        let (width, height) = self.size();
        // A network peer must not grow the glyph cache with arbitrary Unicode.
        // Limit work to visible text; unsupported/control characters render as '?'.
        for ch in text.chars().take(160) {
            let ch = if ch.is_ascii_graphic() || ch == ' ' {
                ch
            } else {
                '?'
            };
            let (m, b) = self
                .glyphs
                .entry((ch, size))
                .or_insert_with(|| self.font.rasterize(ch, size as f32));
            for yy in 0..m.height {
                for xx in 0..m.width {
                    let px = pen + m.xmin + xx as i32;
                    let py = y + size as i32 - m.ymin - m.height as i32 + yy as i32;
                    if px >= 0 && py >= 0 && px < width as i32 && py < height as i32 {
                        let a = b[yy * m.width + xx] as u32;
                        let i = (py as usize * width as usize + px as usize) * 4;
                        let data = self.pix.data_mut();
                        for k in 0..3 {
                            data[i + k] =
                                ((c[k] as u32 * a + data[i + k] as u32 * (255 - a)) / 255) as u8;
                        }
                    }
                }
            }
            pen += m.advance_width.round() as i32;
        }
    }
    /// Take a bounded sample of new records as routes and expire routes older than six seconds.
    fn update_routes(&mut self, s: &Snapshot, project: impl Fn(f64, f64) -> (f32, f32)) {
        let fresh: Vec<_> = s
            .recent
            .iter()
            .filter(|r| r.sequence > self.last && s.now_ms.saturating_sub(r.received_ms) < 6000)
            .collect();
        for r in fresh.iter().step_by((fresh.len() / 8).max(1)).take(10) {
            self.routes.push_back(Route {
                a: project(r.record.source.longitude, r.record.source.latitude),
                b: project(
                    r.record.destination.longitude,
                    r.record.destination.latitude,
                ),
                time: r.received_ms,
                class: r.record.class(),
            });
        }
        self.last = s.records;
        self.routes
            .retain(|r| s.now_ms.saturating_sub(r.time) < 6000);
        while self.routes.len() > 240 {
            self.routes.pop_front();
        }
    }
    /// Animated arcs, kept below `top` and raised by at most `lift` pixels.
    fn draw_routes(&mut self, now_ms: u64, top: f32, lift: f32) {
        let routes: Vec<_> = self
            .routes
            .iter()
            .map(|r| (r.a, r.b, r.time, r.class))
            .collect();
        for (a, b, t, class) in routes {
            let age = now_ms.saturating_sub(t) as f32 / 6000.;
            let c = self.pal.color(class);
            let alpha = ((1. - age) * 160.) as u8;
            let cy = (a.1.min(b.1) - ((b.0 - a.0).abs() * 0.18).min(lift)).max(top);
            let point = |t: f32| {
                let q = 1. - t;
                (
                    q * q * a.0 + 2. * q * t * (a.0 + b.0) / 2. + t * t * b.0,
                    q * q * a.1 + 2. * q * t * cy + t * t * b.1,
                )
            };
            let mut prev = a;
            for i in 1..25 {
                let p = point(i as f32 / 24.);
                self.line(prev.0, prev.1, p.0, p.1, c, 1., alpha);
                prev = p;
            }
            let p = point((age * 3.).fract());
            self.dot(p.0, p.1, 3., c, 240);
            self.dot(b.0, b.1, 2., c, alpha);
        }
    }
    pub fn draw(&mut self, s: &Snapshot) -> &[u8] {
        if self.panorama.is_some() {
            return self.draw_panorama(s);
        }
        self.pix.data_mut().copy_from_slice(self.base.data());
        self.draw_night(s.now_ms);
        let pal = self.pal;
        let classes = self.countries.classes(s);
        if classes != self.country_classes {
            if pal.seeker {
                self.countries
                    .highlights_alpha(&mut self.country_overlay, &classes, 30);
            } else {
                self.countries
                    .highlights(&mut self.country_overlay, &classes);
            }
            self.country_classes = classes;
        }
        self.pix.draw_pixmap(
            0,
            0,
            self.country_overlay.as_ref(),
            &PixmapPaint::default(),
            Transform::identity(),
            None,
        );
        if pal.seeker {
            self.seeker_overlay();
        }
        // Above the base map and the country tint, under arcs and labels. Small on purpose.
        self.draw_viewer_marker();
        self.update_routes(s, xy);
        self.draw_routes(s.now_ms, 212., 100.);
        self.draw_hour_zones(s.now_ms);
        let (utc, local) = crate::clock::labels(s.now_ms);
        self.text(1044, 24, 18, &utc, pal.clock);
        self.text(1044, 50, 18, &local, pal.clock);
        self.text(
            1044,
            80,
            14,
            &format!("FEED / {}", s.status),
            if s.status == "LIVE" {
                pal.color(2)
            } else {
                pal.color(1)
            },
        );
        for (i, (label, value)) in [
            ("RECORDS", s.records),
            ("MALICIOUS", s.counts[0]),
            ("SUSPICIOUS", s.counts[1]),
            ("BENIGN", s.counts[2]),
            ("BATCHES", s.batches),
        ]
        .iter()
        .enumerate()
        {
            let x = 35 + i as i32 * 280;
            self.rect(x as f32, 112., 265., 70., pal.counter, 255);
            if let Some((c, a)) = pal.counter_border {
                self.rect_outline(x as f32, 112., 265., 70., c, a, 1.);
            }
            self.text(x + 12, 119, 12, label, pal.muted);
            self.text(
                x + 12,
                142,
                25,
                &value.to_string(),
                if i > 0 && i < 4 {
                    pal.color(i - 1)
                } else {
                    pal.cyan
                },
            );
        }
        for (i, r) in s.recent.iter().take(9).enumerate() {
            let y = 265 + i as i32 * 56;
            let src: String = r.record.source.country.chars().take(19).collect();
            let dst: String = r.record.destination.country.chars().take(19).collect();
            self.text(1044, y, 13, &format!("{} > {}", src, dst), pal.body);
            self.text(
                1044,
                y + 19,
                11,
                &format!(
                    "{} / {} / spoofable:{}",
                    r.sequence, r.record.intention, r.record.spoofable
                ),
                pal.color(r.record.class()),
            );
        }
        self.text(
            1044,
            787,
            12,
            &format!("CHANGED PAYLOADS {}", s.changed_batches),
            pal.cyan,
        );
        self.text(
            1044,
            812,
            11,
            &format!(
                "SHA256 {}",
                s.last_digest.chars().take(25).collect::<String>()
            ),
            pal.muted,
        );
        let max = *s.rate.iter().max().unwrap_or(&1);
        for (i, v) in s.rate.iter().enumerate() {
            let h = *v as f32 / max.max(1) as f32 * 55.;
            self.rect(
                45. + i as f32 * 10.4,
                835. - h,
                7.,
                h.max(1.),
                pal.cyan,
                180,
            );
        }
        if s.status != "LIVE" {
            self.rect(210., 430., 600., 70., [5, 12, 21], 235);
            self.text(
                230,
                450,
                18,
                &format!("{} / waiting for fresh telemetry", s.status),
                pal.color(1),
            );
        }
        self.pix.data()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::State;
    #[test]
    fn untrusted_text_has_bounded_glyph_cache() {
        let mut renderer = Renderer::new();
        let initial = renderer.glyphs.len();
        let text: String = (0x1000..0x2000).filter_map(char::from_u32).collect();
        renderer.text(0, 0, 13, &text, CYAN);
        assert!(renderer.glyphs.len() <= initial + 1);
    }
    #[test]
    fn empty_and_expiring_routes() {
        let mut r = Renderer::new();
        let mut state = State::default();
        let a = r.draw(&state.snapshot(1000)).to_vec();
        state.ingest(r#"[{"source":{"latitude":50,"longitude":4,"country":"NL"},"destination":{"latitude":30,"longitude":80,"country":"IN"},"intention":"malicious"}]"#,1000);
        let b = r.draw(&state.snapshot(2000)).to_vec();
        assert_ne!(a, b);
        assert_eq!(r.routes.len(), 1);
        r.draw(&state.snapshot(8000));
        assert!(r.routes.is_empty());
    }

    #[test]
    fn theme_defaults_to_classic() {
        let r = Renderer::new();
        assert_eq!(r.theme(), SaverTheme::Classic);
        assert!(!r.pal.seeker);
    }

    /// Guards "classic unchanged" in CI: the Classic frame for a fixed snapshot must hash to the
    /// pinned value. The local clock uses a fixed offset for this thread only, and the release
    /// label is blanked, so neither the machine's time zone nor a version bump changes the hash.
    #[test]
    fn classic_frame_matches_pinned_hash() {
        use sha2::{Digest, Sha256};
        crate::clock::TEST_OFFSET.with(|o| o.set(Some(0)));
        let mut r = Renderer::new();
        let mut state = State::default();
        state.ingest(
            r#"[{"source":{"latitude":52,"longitude":5,"country":"NL"},"destination":{"latitude":40,"longitude":-100,"country":"US"},"intention":"malicious"}]"#,
            1000,
        );
        let snap = state.snapshot(1500);
        let mut px = r.draw(&snap).to_vec();
        crate::clock::TEST_OFFSET.with(|o| o.set(None));
        for y in 868..HEIGHT as usize {
            let row = y * WIDTH as usize * 4;
            px[row + 1110 * 4..row + WIDTH as usize * 4].fill(0);
        }
        let hex: String = Sha256::digest(&px)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex, "648b06947ac397aee806942af2ebee12d04bfeadae4cb7d2bdc37cf8cd2bbb7b",
            "Classic frame changed"
        );
    }

    /// 2026-03-20 12:07 UTC. The sun is near Greenwich, so the Atlantic pixel is day and the
    /// Pacific pixel is night. The hash pins that whole classic frame.
    #[test]
    fn classic_frame_at_equinox_noon_pins_the_night_side() {
        use sha2::{Digest, Sha256};
        const EQUINOX_NOON_MS: u64 = 1_774_008_420_000;
        crate::clock::TEST_OFFSET.with(|o| o.set(Some(0)));
        let mut renderer = Renderer::new();
        let mut state = State::default();
        state.ingest(
            r#"[{"source":{"latitude":52,"longitude":5,"country":"NL"},"destination":{"latitude":40,"longitude":-100,"country":"US"},"intention":"malicious"}]"#,
            1000,
        );
        let mut px = renderer.draw(&state.snapshot(EQUINOX_NOON_MS)).to_vec();
        crate::clock::TEST_OFFSET.with(|o| o.set(None));
        let rgb = |x: usize, y: usize| {
            let i = (y * WIDTH as usize + x) * 4;
            px[i] as u16 + px[i + 1] as u16 + px[i + 2] as u16
        };
        // Equator: longitude -30 (day) and 170 (night), both open ocean on this map.
        assert!(
            rgb(959, 465) + 20 < rgb(437, 465),
            "night pixel {} should be darker than day pixel {}",
            rgb(959, 465),
            rgb(437, 465)
        );
        for y in 868..HEIGHT as usize {
            let row = y * WIDTH as usize * 4;
            px[row + 1110 * 4..row + WIDTH as usize * 4].fill(0);
        }
        let hex: String = Sha256::digest(&px)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            hex, "76223cc12214b7a7702be087ecb3df4b2a21ad9560909afb519772b0c3751277",
            "Classic equinox frame changed"
        );
    }
    fn pinned_classic_frame(set_location: impl FnOnce(&mut Renderer)) -> Vec<u8> {
        crate::clock::TEST_OFFSET.with(|o| o.set(Some(0)));
        let mut renderer = Renderer::new();
        set_location(&mut renderer);
        let mut state = State::default();
        state.ingest(
            r#"[{"source":{"latitude":52,"longitude":5,"country":"NL"},"destination":{"latitude":40,"longitude":-100,"country":"US"},"intention":"malicious"}]"#,
            1000,
        );
        let pixels = renderer.draw(&state.snapshot(1500)).to_vec();
        crate::clock::TEST_OFFSET.with(|o| o.set(None));
        pixels
    }

    fn rgb(pixels: &[u8], x: usize, y: usize) -> [u8; 3] {
        let i = (y * WIDTH as usize + x) * 4;
        [pixels[i], pixels[i + 1], pixels[i + 2]]
    }

    /// Sydney city centre (a public place). The projection is the map's own formula,
    /// and the expected pixel is the one whose centre is closest to that point.
    #[test]
    fn viewer_marker_is_the_gold_dot_at_the_city_centre() {
        const LAT: f64 = -33.8688;
        const LON: f64 = 151.2093;
        const X: usize = 909;
        const Y: usize = 553;
        let plain = pinned_classic_frame(|_| {});
        let marked = pinned_classic_frame(|renderer| renderer.set_local_location(LAT, LON));
        assert_eq!(rgb(&marked, X, Y), [224, 179, 106]);
        assert_ne!(rgb(&plain, X, Y), [224, 179, 106]);
        // The hour-zone label also turns gold when a longitude is set. That is outside this
        // window, so a change here is the marker and nothing else.
        let mut outside = 0usize;
        for y in (Y - 20)..(Y + 20) {
            for x in (X - 20)..(X + 20) {
                let dx = x as f32 + 0.5 - 909.8243;
                let dy = y as f32 + 0.5 - 553.4352;
                if dx * dx + dy * dy > 36.0 && rgb(&plain, x, y) != rgb(&marked, x, y) {
                    outside += 1;
                }
            }
        }
        assert_eq!(outside, 0, "marker changed pixels outside its dot");
    }

    #[test]
    fn bad_coordinates_draw_no_marker() {
        let plain = pinned_classic_frame(|_| {});
        let bad = pinned_classic_frame(|renderer| {
            renderer.set_local_location(f64::NAN, 0.0);
            renderer.set_local_location(f64::INFINITY, 0.0);
            renderer.set_local_location(91.0, 0.0);
            renderer.set_local_location(-91.0, 0.0);
            renderer.set_local_location(0.0, 181.0);
            renderer.set_local_location(0.0, -181.0);
        });
        assert_eq!(plain, bad);
    }

    #[test]
    fn seeker_theme_renders_a_full_frame() {
        let mut r = Renderer::new_with_theme(SaverTheme::Seeker);
        assert_eq!(r.theme(), SaverTheme::Seeker);
        let mut state = State::default();
        state.ingest(r#"[{"source":{"latitude":52,"longitude":5,"country":"NL"},"destination":{"latitude":40,"longitude":-100,"country":"US"},"intention":"malicious"}]"#, 1000);
        let snap = state.snapshot(1500);
        let px = r.draw(&snap).to_vec();
        assert_eq!(px.len(), (WIDTH * HEIGHT * 4) as usize);
    }
}
