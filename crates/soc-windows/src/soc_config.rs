//! Disk state has no tokens or live telemetry; the Radar cache is Cloudflare's published aggregate. Consent is independent of resettable UI settings.
#![cfg_attr(not(windows), allow(dead_code))]
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::Path,
    time::{Duration, Instant},
};

pub const VERSION: &str = env!("ATLAS_SOC_VERSION");
include!(concat!(env!("OUT_DIR"), "/soc_build.rs"));
pub const MAX_STATE_BYTES: u64 = 16 * 1024;

#[derive(Deserialize)]
pub struct Terms {
    pub notice: String,
    pub notice_sha256: String,
    pub legal_sha256: String,
    pub notice_url: String,
    pub license_url: String,
    pub scope: String,
}
impl Terms {
    pub fn reviewed() -> Self {
        serde_json::from_str(include_str!("../../../docs/CLOUDFLARE-LICENSE.json"))
            .expect("embedded reviewed licence record")
    }
    pub fn key(&self, version: &str, build: u32) -> String {
        format!(
            "{version}+{build}:{}:{}",
            self.notice_sha256, self.legal_sha256
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Motion {
    Calm,
    Still,
    #[default]
    Realtime,
}

/// Layout theme around the shared map (ATLAS-SOC-LAYOUT-001). Classic stays the default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    Classic,
    Dashboard,
    Overview,
    Threats,
}
impl Theme {
    /// The next layout for the L key: Classic, Dashboard, Overview, Threats, Classic.
    pub fn next(self) -> Self {
        match self {
            Theme::Classic => Theme::Dashboard,
            Theme::Dashboard => Theme::Overview,
            Theme::Overview => Theme::Threats,
            Theme::Threats => Theme::Classic,
        }
    }
    pub fn is_classic(&self) -> bool {
        *self == Theme::Classic
    }
}

/// What ends the screensaver (read by the saver, edited here). Any input stays the default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SaverDismiss {
    #[default]
    Any,
    /// Mouse movement and clicks are ignored; only a key press ends the saver. Serialised as `"keys"`, the value
    /// `threat_atlas_core::saver_config::Dismiss::KEYS_ONLY_VALUE` reads.
    Keys,
}
impl SaverDismiss {
    pub fn is_any(&self) -> bool {
        *self == SaverDismiss::Any
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub schema_version: u32,
    pub width: u32,
    pub height: u32,
    pub fullscreen: bool,
    pub always_on_top: bool,
    pub fps: u32,
    pub severities: [bool; 3],
    pub motion: Motion,
    pub mirror_all_displays: bool,
    /// Omitted while Classic, so settings files stay readable by earlier builds.
    #[serde(skip_serializing_if = "Theme::is_classic")]
    pub theme: Theme,
    pub radar_layer: bool,
    /// Ids of the OSINT sources the user has turned on. A source that is not listed makes no request.
    pub enabled_sources: Vec<String>,
    /// Domains watched in the certificate logs (at most 10, the user's own).
    pub watch_domains: Vec<String>,
    /// Omitted while Any, so settings files stay readable by earlier builds.
    #[serde(skip_serializing_if = "SaverDismiss::is_any")]
    pub saver_dismiss: SaverDismiss,
    /// Settings → Updates channel. Omitted while it follows the installed build, so settings files stay
    /// readable by earlier builds.
    #[serde(skip_serializing_if = "crate::soc_updates::UpdateChannel::is_build")]
    pub update_channel: crate::soc_updates::UpdateChannel,
    /// City name for the map marker. Omitted while empty, so earlier builds still read the file.
    /// The text is not logged.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub viewer_city: String,
    /// Screensaver focus. `"all"` shows every arc. A country name or code shows only that country's arcs.
    /// Omitted while it is all arcs, so earlier builds still read the file. The text is not logged.
    #[serde(skip_serializing_if = "saver_focus_is_default")]
    pub saver_focus: String,
    /// Keep the screen on while a SOC window is visible. Off by default, because the screensaver may be what locks
    /// the PC. Omitted while off, so earlier builds still read the file.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub keep_screen_on: bool,
    /// Globe instead of the flat map. Omitted while off, so earlier builds still read the file.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub globe_view: bool,
    /// Left, top and width of the window when it was last moved, so the app opens on the same display every time, also
    /// in full screen. Kept in its own file (`load_place`), because earlier builds reject an unknown field here.
    #[serde(skip)]
    pub window_place: Option<[i32; 3]>,
}

fn saver_focus_is_default(value: &str) -> bool {
    threat_atlas_core::saver_config::focus_is_all(value)
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            schema_version: 1,
            width: 1280,
            height: 800,
            fullscreen: false,
            always_on_top: false,
            fps: 10,
            severities: [true; 3],
            motion: Motion::Realtime,
            mirror_all_displays: false,
            theme: Theme::Classic,
            radar_layer: true,
            enabled_sources: threat_atlas_core::osint::default_enabled_ids(),
            watch_domains: Vec::new(),
            saver_dismiss: SaverDismiss::Any,
            update_channel: crate::soc_updates::UpdateChannel::Build,
            viewer_city: String::new(),
            saver_focus: threat_atlas_core::saver_config::FOCUS_ALL.to_owned(),
            keep_screen_on: false,
            globe_view: false,
            window_place: None,
        }
    }
}
impl Settings {
    /// The saved display, as an index into `displays`, and where to open the window on it. None when no place is saved
    /// or that display is gone; the window then opens where Windows puts it. A maximized window starts a little above
    /// and left of its display; tao ignores such a place, so it is moved inside.
    pub fn opening_place(&self, displays: &[Area]) -> Option<(usize, [i32; 2])> {
        let place = self.window_place?;
        let index = display_of(place, displays)?;
        let (left, top, ..) = displays[index];
        Some((index, [place[0].max(left), place[1].max(top)]))
    }
    pub fn load_place(path: &Path) -> Option<[i32; 3]> {
        serde_json::from_slice(&read_bounded(path).ok()?).ok()
    }
    /// Whether to ask Windows to keep the screen on now. `minimized` has one entry per SOC window.
    pub fn wants_screen_on(&self, minimized: impl IntoIterator<Item = bool>) -> bool {
        self.keep_screen_on && minimized.into_iter().any(|hidden| !hidden)
    }
    /// Wake while every SOC window is minimized. Bounded, so a stale frame time cannot busy-spin,
    /// and a missed restore still draws within this wait.
    pub const MINIMIZED_IDLE: Duration = Duration::from_millis(500);
    /// True only when there is at least one window and every window is minimized.
    pub fn all_minimized(minimized: impl IntoIterator<Item = bool>) -> bool {
        let mut seen = false;
        for hidden in minimized {
            seen = true;
            if !hidden {
                return false;
            }
        }
        seen
    }
    /// Next wake. Minimized waits are always after `now`. A visible window keeps the frame clock,
    /// which may already be due.
    pub fn presentation_deadline(
        all_minimized: bool,
        now: Instant,
        last_frame: Instant,
        frame: Duration,
    ) -> Instant {
        if all_minimized {
            now + Self::MINIMIZED_IDLE
        } else {
            last_frame + frame
        }
    }
    /// `(draw a new frame, copy it to the windows)`. Nothing is drawn or copied while every window
    /// is minimized. Pause keeps the last frame. The first frame is drawn even if pause is already on.
    pub fn presentation(
        all_minimized: bool,
        paused: bool,
        has_frame: bool,
        elapsed: Duration,
        frame: Duration,
    ) -> (bool, bool) {
        if all_minimized || elapsed < frame {
            return (false, false);
        }
        (!paused || !has_frame, true)
    }
    pub fn validate(&self) -> bool {
        self.schema_version == 1
            && (640..=3840).contains(&self.width)
            && (400..=2160).contains(&self.height)
            && [5, 10, 20].contains(&self.fps)
    }
    pub fn load(path: &Path) -> (Self, Option<String>) {
        match read_bounded(path) {
            Ok(bytes) => match serde_json::from_slice::<Self>(&bytes) {
                Ok(mut value) if value.validate() => {
                    value.saver_focus =
                        threat_atlas_core::saver_config::normalize_focus(&value.saver_focus);
                    (value, None)
                }
                _ => (Self::default(), Some("Invalid settings; using defaults. Original file preserved until you save a change.".into())),
            },
            Err(error) if error.kind() == io::ErrorKind::NotFound => (Self::default(), None),
            Err(_) => (Self::default(), Some("Settings unavailable or too large; using defaults.".into())),
        }
    }
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if !self.validate() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Invalid settings",
            ));
        }
        write_atomic(path, &serde_json::to_vec_pretty(self)?)
    }

    /// Write the settings file. On failure, `saver_focus` is put back to the last committed
    /// value and that committed value is left as it was. Other fields stay in memory.
    pub fn save_keeping_committed_focus(
        &mut self,
        path: &Path,
        committed_focus: &mut String,
    ) -> io::Result<()> {
        match self.save(path) {
            Ok(()) => {
                *committed_focus = self.saver_focus.clone();
                Ok(())
            }
            Err(error) => {
                self.saver_focus = committed_focus.clone();
                Err(error)
            }
        }
    }
}

/// A display: left, top, width, height.
pub type Area = (i32, i32, u32, u32);

/// The display that holds the middle of the window's title bar, for a window at left, top, width.
pub fn display_of([left, top, width]: [i32; 3], displays: &[Area]) -> Option<usize> {
    let (x, y) = (i64::from(left) + i64::from(width / 2), i64::from(top) + 16);
    displays.iter().position(|&(left, top, width, height)| {
        let (left, top) = (i64::from(left), i64::from(top));
        (left..left + i64::from(width)).contains(&x) && (top..top + i64::from(height)).contains(&y)
    })
}

/// Decides which window moves to remember. When a display goes away or comes back, Windows moves windows by itself;
/// such a move must not replace the place the user chose. Every other move onto a display counts.
pub struct Places {
    displays: Vec<Area>,
    ignore_until: Option<Instant>,
}
impl Places {
    const SETTLE: Duration = Duration::from_secs(5);
    /// `missing`: a place is saved, but its display is not there at the start.
    pub fn new(displays: Vec<Area>, missing: bool, now: Instant) -> Self {
        Self {
            displays,
            ignore_until: missing.then(|| now + Self::SETTLE),
        }
    }
    /// Call often, and before `accepts`, with the displays that are connected now.
    pub fn update(&mut self, displays: Vec<Area>, now: Instant) {
        if displays != self.displays {
            self.displays = displays;
            self.ignore_until = Some(now + Self::SETTLE);
        }
    }
    /// Whether to remember a window that came to `place` at `moved`.
    pub fn accepts(&self, place: [i32; 3], moved: Instant) -> bool {
        self.ignore_until.is_none_or(|until| moved >= until)
            && display_of(place, &self.displays).is_some()
    }
}

pub fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let file = fs::File::open(path)?;
    let mut bytes = Vec::new();
    file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "State too large",
        ));
    }
    Ok(bytes)
}

pub fn accepted(path: &Path, key: &str) -> bool {
    read_bounded(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|value| {
            value
                .get("consent_key")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
        .is_some_and(|saved| saved == key)
}

/// Called only after an affirmative native user action. No CLI consent bypass exists.
pub fn record_acceptance(path: &Path, key: &str) -> io::Result<()> {
    write_atomic(
        path,
        &serde_json::to_vec_pretty(&serde_json::json!({"consent_key": key}))?,
    )
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension(format!("{}.tmp", std::process::id()));
    let result = (|| {
        use std::io::Write;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Storage::FileSystem::{
                MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
            };
            let from: Vec<u16> = temporary.as_os_str().encode_wide().chain(Some(0)).collect();
            let to: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
            if unsafe {
                MoveFileExW(
                    from.as_ptr(),
                    to.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        #[cfg(not(windows))]
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

/// UI mapping uses integer bounds so tiny/minimized and letterboxed windows are safe.
/// Standard 1440x900 fit; the host uses `layout_frame` with the current frame width.
#[cfg(test)]
pub fn layout(width: u32, height: u32) -> (u32, u32, u32, u32) {
    layout_frame(width, height, 1440, 900)
}

/// Logical pixels for a panel of `pixels` at a scale of `percent` (100, 125, 150).
/// Test-only: the Windows host keeps its fixed minimum, which already fits these areas.
#[cfg(test)]
fn logical_pixels(pixels: u32, percent: u32) -> u32 {
    pixels.saturating_mul(100) / percent.max(1)
}

/// Aspect-fit a `frame_w` x `frame_h` frame inside a `width` x `height` window: (w, h, x, y).
pub fn layout_frame(width: u32, height: u32, frame_w: u32, frame_h: u32) -> (u32, u32, u32, u32) {
    let (fw, fh) = (u64::from(frame_w.max(1)), u64::from(frame_h.max(1)));
    let (w, h) = if u64::from(width) * fh <= u64::from(height) * fw {
        (width, (u64::from(width) * fh / fw) as u32)
    } else {
        ((u64::from(height) * fw / fh) as u32, height)
    };
    (w, h, (width - w) / 2, (height - h) / 2)
}
/// SOC frame width for a window's shape (height 900): at least the standard 1440, at most 2160
/// (2.4:1, covers 21:9 ultrawide), in steps of 8 px. Wider windows keep side margins rather than
/// an oversized countries column.
pub fn frame_width(width: u32, height: u32) -> u32 {
    if width == 0 || height == 0 {
        return 1440;
    }
    let wanted = (u64::from(width) * 900 / u64::from(height) / 8 * 8) as u32;
    wanted.clamp(1440, 2160)
}

pub fn inspection_label(body: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let mut label = format!(
        "{} ({}) - {} malicious / {} suspicious / {} benign in {} minutes",
        value.get("name")?.as_str()?,
        value.get("code")?.as_str()?,
        value.get("malicious")?.as_u64()?,
        value.get("suspicious")?.as_u64()?,
        value.get("benign")?.as_u64()?,
        value.get("window_minutes")?.as_u64()?
    );
    if let Some(tor) = value.get("tor_relays").filter(|v| !v.is_null()) {
        if let Some(count) = tor.get("count").and_then(|v| v.as_u64()) {
            let published = tor
                .get("published_utc")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let state = match (
                tor.get("stale").and_then(|v| v.as_bool()).unwrap_or(true),
                tor.get("error").and_then(|v| v.as_bool()).unwrap_or(false),
            ) {
                (true, true) => "stale, refresh error",
                (true, false) => "stale",
                (false, true) => "refresh error",
                (false, false) => "recent",
            };
            label.push_str(&format!(" / {count} Tor exit relays (approx primary country; not attacks) / Onionoo {published} ({state})"));
        }
    }
    Some(label)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scratch(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("atlas-soc-{}-{name}", std::process::id()))
    }
    #[test]
    fn the_screen_is_kept_on_only_when_asked_and_a_window_is_visible() {
        let mut settings = Settings::default();
        assert!(!settings.keep_screen_on);
        assert!(!settings.wants_screen_on([false]));
        assert!(!serde_json::to_string(&settings)
            .unwrap()
            .contains("keep_screen_on"));
        settings.keep_screen_on = true;
        assert!(settings.wants_screen_on([false]));
        assert!(settings.wants_screen_on([true, false]));
        assert!(!settings.wants_screen_on([true, true]));
        assert!(!settings.wants_screen_on([]));
        assert!(!Settings::all_minimized(std::iter::empty()));
        assert!(!Settings::all_minimized([false]));
        assert!(!Settings::all_minimized([true, false]));
        assert!(Settings::all_minimized([true, true]));
        let frame = Duration::from_millis(100);
        let now = Instant::now();
        let stale = now - Duration::from_secs(30);
        let idle = Settings::presentation_deadline(true, now, stale, frame);
        assert_eq!(idle, now + Settings::MINIMIZED_IDLE);
        assert!(idle > now);
        assert_eq!(
            Settings::presentation_deadline(false, now, stale, frame),
            stale + frame
        );
        assert_eq!(
            Settings::presentation(true, false, true, frame, frame),
            (false, false)
        );
        assert_eq!(
            Settings::presentation(false, false, true, frame, frame),
            (true, true)
        );
        assert_eq!(
            Settings::presentation(false, false, false, frame - Duration::from_millis(1), frame),
            (false, false)
        );
        assert_eq!(
            Settings::presentation(false, true, true, frame, frame),
            (false, true)
        );
        assert_eq!(
            Settings::presentation(false, true, false, frame, frame),
            (true, true)
        );
        let text = serde_json::to_string(&settings).unwrap();
        assert!(
            serde_json::from_str::<Settings>(&text)
                .unwrap()
                .keep_screen_on
        );
    }
    #[test]
    fn the_window_returns_to_its_display_unless_that_display_is_gone() {
        let displays = [(0, 0, 1920, 1080), (1920, 0, 1920, 1080)];
        let mut settings = Settings::default();
        let mut open = |place, displays: &[Area]| {
            settings.window_place = place;
            settings.opening_place(displays)
        };
        assert_eq!(open(None, &displays), None);
        assert_eq!(
            open(Some([2000, 50, 1280]), &displays),
            Some((1, [2000, 50]))
        );
        assert_eq!(open(Some([2000, 50, 1280]), &displays[..1]), None);
        // A maximized window on the second display.
        assert_eq!(
            open(Some([1912, -8, 1920]), &displays),
            Some((1, [1920, 0]))
        );
        assert_eq!(open(Some([i32::MAX, i32::MIN, i32::MAX]), &displays), None);
        let path = scratch("place");
        write_atomic(&path, b"[2000,50,1280]").unwrap();
        assert_eq!(Settings::load_place(&path), Some([2000, 50, 1280]));
        fs::write(&path, "[1]").unwrap();
        assert_eq!(Settings::load_place(&path), None);
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn only_moves_the_user_makes_are_remembered() {
        let both = vec![(0, 0, 1920, 1080), (1920, 0, 1920, 1080)];
        let one = both[..1].to_vec();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let (home, primary) = ([2000, 40, 1280], [100, 100, 1280]);
        let mut places = Places::new(both.clone(), false, start);
        assert!(places.accepts(home, start));
        // Mostly off screen is not remembered, and does not stop later moves.
        assert!(!places.accepts([3700, 40, 1280], at(1)));
        assert!(places.accepts(primary, at(2)));
        // The second display goes away and comes back; Windows moves the window around both times.
        places.update(one.clone(), at(10));
        assert!(!places.accepts(primary, at(9)) && !places.accepts(primary, at(11)));
        places.update(both, at(100));
        assert!(!places.accepts(home, at(101)));
        // A display that is gone for good: moves by the user count again.
        places.update(one.clone(), at(200));
        assert!(places.accepts(primary, at(206)));
        // Started while the saved display is off.
        let places = Places::new(one, true, start);
        assert!(!places.accepts(primary, at(1)) && places.accepts(primary, at(6)));
    }
    #[test]
    fn a_soc_screen_set_up_once_starts_the_same_way_again() {
        let path = scratch("remembered");
        let plain = serde_json::to_string(&Settings {
            window_place: Some([5, 5, 5]),
            ..Settings::default()
        })
        .unwrap();
        assert!(!plain.contains("globe_view") && !plain.contains("window_place"));
        let settings = Settings {
            fullscreen: true,
            severities: [true, false, true],
            motion: Motion::Calm,
            theme: Theme::Dashboard,
            radar_layer: false,
            globe_view: true,
            keep_screen_on: true,
            ..Settings::default()
        };
        settings.save(&path).unwrap();
        assert_eq!(Settings::load(&path), (settings, None));
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn licence_identity_invalidates_every_changed_component() {
        let mut terms = Terms::reviewed();
        let key = terms.key(VERSION, BUILD);
        assert_ne!(key, terms.key("0.7.1", BUILD));
        assert_ne!(key, terms.key(VERSION, BUILD + 1));
        terms.notice_sha256.push('x');
        assert_ne!(key, terms.key(VERSION, BUILD));
        terms.notice_sha256.pop();
        terms.legal_sha256.push('x');
        assert_ne!(key, terms.key(VERSION, BUILD));
    }
    #[test]
    fn consent_starts_closed_and_malformed_or_old_records_do_not_open_it() {
        let path = scratch("consent.json");
        let _ = fs::remove_file(&path);
        let key = Terms::reviewed().key(VERSION, BUILD);
        assert!(!accepted(&path, &key));
        // Synthetic store only; no user consent is recorded by this test.
        record_acceptance(&path, "synthetic-old-consent").unwrap();
        assert!(!accepted(&path, &key));
        record_acceptance(&path, "synthetic-test-consent").unwrap();
        assert!(accepted(&path, "synthetic-test-consent"));
        fs::write(&path, b"not json").unwrap();
        assert!(!accepted(&path, &key));
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn relay_layer_toggle_survives_reload_without_changing_other_sources() {
        let path = scratch("tor-relay-toggle.json");
        let mut settings = Settings::default();
        assert!(!settings.enabled_sources.iter().any(|id| id == "tor-relays"));
        let original = settings.enabled_sources.clone();
        settings.enabled_sources.push("tor-relays".into());
        settings.save(&path).unwrap();
        let (mut restored, error) = Settings::load(&path);
        assert!(error.is_none());
        assert_eq!(restored, settings);
        restored.enabled_sources.retain(|id| id != "tor-relays");
        restored.save(&path).unwrap();
        assert_eq!(Settings::load(&path).0.enabled_sources, original);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn settings_roundtrip_reset_and_invalid_recovery() {
        let path = scratch("settings.json");
        let settings = Settings {
            motion: Motion::Still,
            fps: 5,
            fullscreen: true,
            ..Settings::default()
        };
        settings.save(&path).unwrap();
        assert_eq!(Settings::load(&path).0, settings);
        Settings::default().save(&path).unwrap();
        assert_eq!(Settings::load(&path).0, Settings::default());
        let invalid = br#"{"schema_version":100,"fps":999999999}"#;
        fs::write(&path, invalid).unwrap();
        assert!(Settings::load(&path).1.is_some());
        assert_eq!(fs::read(&path).unwrap(), invalid);
        fs::write(&path, vec![b'x'; MAX_STATE_BYTES as usize + 1]).unwrap();
        assert!(Settings::load(&path).1.is_some());
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn overview_persists_and_the_l_key_visits_every_layout() {
        let path = scratch("overview.json");
        let overview = Settings {
            theme: Theme::Classic.next().next(),
            ..Settings::default()
        };
        assert_eq!(overview.theme, Theme::Overview);
        assert_eq!(overview.theme.next(), Theme::Threats);
        assert_eq!(overview.theme.next().next(), Theme::Classic);
        overview.save(&path).unwrap();
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains(r#""theme": "overview""#));
        assert_eq!(Settings::load(&path), (overview, None));
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn layout_theme_persists_and_classic_files_stay_readable_by_older_builds() {
        let path = scratch("theme.json");
        // Classic is the default and is not written, so pre-theme builds still accept the file.
        Settings::default().save(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("theme"), "{text}");
        let dashboard = Settings {
            theme: Theme::Dashboard,
            ..Settings::default()
        };
        dashboard.save(&path).unwrap();
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains(r#""theme": "dashboard""#));
        assert_eq!(Settings::load(&path), (dashboard, None));
        // Files from earlier builds (no theme key) load as Classic.
        fs::write(&path, br#"{"schema_version":1,"motion":"calm"}"#).unwrap();
        assert_eq!(Settings::load(&path).0.theme, Theme::Classic);
        fs::write(&path, br#"{"schema_version":1,"theme":"neon"}"#).unwrap();
        assert!(
            Settings::load(&path).1.is_some(),
            "unknown theme falls back to defaults"
        );
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn update_channel_roundtrips_and_stays_out_of_default_files() {
        use crate::soc_updates::UpdateChannel;
        use threat_atlas_core::saver_config::{Dismiss, SaverSettings};
        let path = scratch("update-channel.json");
        Settings::default().save(&path).unwrap();
        assert!(!fs::read_to_string(&path)
            .unwrap()
            .contains("update_channel"));
        let rc = Settings {
            update_channel: UpdateChannel::Rc,
            ..Settings::default()
        };
        rc.save(&path).unwrap();
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains("\"update_channel\": \"rc\""));
        assert_eq!(Settings::load(&path).0, rc);
        // The screensaver reads the same file and must not trip over the new field.
        assert_eq!(SaverSettings::load(&path).dismiss, Dismiss::AnyInput);
        fs::write(&path, br#"{"update_channel":"nightly"}"#).unwrap();
        assert_eq!(
            Settings::load(&path).0,
            Settings::default(),
            "unknown channel falls back to defaults"
        );
        let _ = fs::remove_file(&path);
    }
    #[test]
    fn saver_dismissal_roundtrips_and_the_saver_reads_it() {
        use threat_atlas_core::saver_config::{Dismiss, SaverSettings};
        let path = scratch("dismiss.json");
        // Default: not written, so earlier builds still read the file, and the saver keeps any-input dismissal.
        Settings::default().save(&path).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("saver_dismiss"));
        assert_eq!(SaverSettings::load(&path).dismiss, Dismiss::AnyInput);
        let keys = Settings {
            saver_dismiss: SaverDismiss::Keys,
            ..Settings::default()
        };
        keys.save(&path).unwrap();
        assert!(fs::read_to_string(&path).unwrap().contains(&format!(
            r#""saver_dismiss": "{}""#,
            Dismiss::KEYS_ONLY_VALUE
        )));
        // Survives a restart (reload) and is what the saver sees.
        assert_eq!(Settings::load(&path), (keys.clone(), None));
        let saver = SaverSettings::load(&path);
        assert_eq!(saver.dismiss, Dismiss::KeysOnly);
        assert_eq!(saver.enabled_sources, keys.enabled_sources);
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn viewer_city_is_omitted_until_it_is_set() {
        use threat_atlas_core::saver_config::SaverSettings;
        let path = scratch("viewer-city.json");
        Settings::default().save(&path).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains("viewer_city"));
        assert_eq!(SaverSettings::load(&path).viewer_city, "");
        let marked = Settings {
            viewer_city: "Stockholm".into(),
            ..Settings::default()
        };
        marked.save(&path).unwrap();
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains(r#""viewer_city": "Stockholm""#));
        assert_eq!(Settings::load(&path).0.viewer_city, "Stockholm");
        assert_eq!(SaverSettings::load(&path).viewer_city, "Stockholm");
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn saver_focus_is_omitted_until_a_country_is_set() {
        use threat_atlas_core::saver_config::{SaverSettings, FOCUS_ALL};
        let path = scratch("saver-focus.json");
        Settings::default().save(&path).unwrap();
        let saved = fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("saver_focus"));
        assert_eq!(SaverSettings::load(&path).saver_focus, FOCUS_ALL);
        let sweden = Settings {
            saver_focus: "Sweden".into(),
            ..Settings::default()
        };
        sweden.save(&path).unwrap();
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains(r#""saver_focus": "Sweden""#));
        assert_eq!(Settings::load(&path).0.saver_focus, "Sweden");
        assert_eq!(SaverSettings::load(&path).saver_focus, "Sweden");
        let code = Settings {
            saver_focus: "SE".into(),
            ..Settings::default()
        };
        code.save(&path).unwrap();
        assert_eq!(Settings::load(&path).0.saver_focus, "SE");
        let mut unknown: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        unknown["saver_focus"] = serde_json::json!("Narnia");
        fs::write(&path, serde_json::to_vec_pretty(&unknown).unwrap()).unwrap();
        let (loaded, warning) = Settings::load(&path);
        assert_eq!(warning, None);
        assert_eq!(loaded.saver_focus, FOCUS_ALL);
        assert_eq!(SaverSettings::load(&path).saver_focus, FOCUS_ALL);
        assert_eq!(loaded.enabled_sources, Settings::default().enabled_sources);
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn failed_focus_save_keeps_the_committed_focus_and_other_fields() {
        let path = scratch("saver-focus-ok.json");
        let mut settings = Settings {
            saver_focus: "Sweden".into(),
            viewer_city: "Stockholm".into(),
            ..Settings::default()
        };
        let mut committed = settings.saver_focus.clone();
        settings
            .save_keeping_committed_focus(&path, &mut committed)
            .unwrap();
        assert_eq!(committed, "Sweden");
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains(r#""saver_focus": "Sweden""#));
        // A later edit that cannot be written must not replace the committed focus.
        // The destination is a directory, so the rename fails. The scratch file above stays.
        settings.saver_focus = "Norway".into();
        settings.viewer_city = "Oslo".into();
        let blocked = scratch("saver-focus-blocked.json");
        fs::create_dir_all(&blocked).unwrap();
        let error = settings
            .save_keeping_committed_focus(&blocked, &mut committed)
            .unwrap_err();
        assert!(!error.to_string().is_empty());
        assert_eq!(settings.saver_focus, "Sweden");
        assert_eq!(committed, "Sweden");
        assert_eq!(settings.viewer_city, "Oslo");
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains(r#""saver_focus": "Sweden""#));
        assert!(!fs::read_to_string(&path).unwrap().contains("Norway"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir_all(&blocked);
    }
    #[test]
    fn scaled_laptop_frames_stay_inside_the_window() {
        for (width, height, percent) in [
            (1920, 1080, 125),
            (1366, 768, 100),
            (1366, 768, 125),
            (1366, 768, 150),
        ] {
            let (lw, lh) = (
                logical_pixels(width, percent),
                logical_pixels(height, percent),
            );
            let frame_w = frame_width(lw, lh);
            let (dw, dh, x, y) = layout_frame(lw, lh, frame_w, 900);
            assert!(dw > 0 && dh > 0 && x + dw <= lw && y + dh <= lh);
            // The fixed Windows minimum already fits these work areas, so it is left unchanged.
            assert!(640 <= lw && 400 <= lh, "{lw}x{lh}");
        }
    }

    #[test]
    fn resolution_mapping_fits_portrait_ultrawide_and_tiny_windows() {
        for (w, h) in [
            (1, 1),
            (0, 0),
            (1280, 800),
            (1920, 1080),
            (1080, 1920),
            (3440, 1440),
        ] {
            let (dw, dh, x, y) = layout(w, h);
            assert!(dw + x <= w && dh + y <= h);
            assert!(w - dw - x <= x + 1 && h - dh - y <= y + 1);
        }
    }

    #[test]
    fn wide_windows_get_a_frame_of_their_shape() {
        assert_eq!(frame_width(1440, 900), 1440);
        assert_eq!(frame_width(1280, 1024), 1440); // narrower than 16:10: standard frame, letterboxed
        assert_eq!(frame_width(1920, 1080), 1600); // 16:9 fills edge to edge
        assert_eq!(frame_width(3440, 1440), 2144); // 21:9 ultrawide fills
        assert_eq!(frame_width(5120, 1440), 2160); // 32:9 super-ultrawide: capped
        assert_eq!(frame_width(0, 0), 1440);
        assert_eq!(frame_width(100_000, 10), 2160); // 32:9 and wider: margins
        assert_eq!(layout_frame(1920, 1080, 1600, 900), (1920, 1080, 0, 0));
        assert_eq!(layout_frame(1920, 1080, 1440, 900), layout(1920, 1080));
    }

    #[test]
    fn country_inspection_has_readable_counts_and_rejects_invalid_data() {
        assert_eq!(inspection_label(r#"{"name":"India","code":"IN","malicious":2,"suspicious":3,"benign":4,"window_minutes":5}"#).as_deref(),
            Some("India (IN) - 2 malicious / 3 suspicious / 4 benign in 5 minutes"));
        assert!(inspection_label("not json").is_none());
        assert!(inspection_label("{}").is_none());
    }
    #[test]
    fn every_window_shape_keeps_the_frame_inside_and_centered() {
        // Tiny, portrait, ultrawide, 4K, and the persisted size limits.
        for (w, h) in [
            (640, 400),
            (800, 2000),
            (1080, 1920),
            (3440, 1440),
            (5120, 1440),
            (3840, 2160),
            (2160, 3840),
        ] {
            let (dw, dh, x, y) = layout(w, h);
            assert!(dw > 0 && dh > 0, "{w}x{h}");
            assert!(x + dw <= w && y + dh <= h, "{w}x{h}");
            assert!(
                x.abs_diff(w - dw - x) <= 1 && y.abs_diff(h - dh - y) <= 1,
                "{w}x{h}"
            );
            let ratio = f64::from(dw) / f64::from(dh);
            assert!((ratio - 1.6).abs() < 0.01, "{w}x{h}: {ratio}");
        }
    }
}
