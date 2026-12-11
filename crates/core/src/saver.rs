//! Non-interactive AtlasSOC view for screensaver hosts (ATLAS-SAVER-PARITY-001, package SP1).
//!
//! It reuses the SOC renderer (`render::soc::SocView`): the same map, arcs, countries, rotating OSINT
//! cards and ports block. A screensaver has no mouse or keyboard. Focus comes from the `saver_focus`
//! setting: all arcs, or one country, the same filter as an AtlasSOC click. Decisions of 16 November 2026:
//! no Cloudflare Radar in the saver (D2), settings are read from the shared settings (D4), the existing
//! `Session` stays as it is. The timed country rotation was removed on 11 Dec 2026.

use crate::{
    feed::{self, Feed, Snapshot},
    osint_ffi::OsintHandle,
    osint_text,
    render::soc::{IntelCard, Motion, SocView, Theme},
    saver_config::{self, FOCUS_ALL},
};
use std::sync::Arc;

/// Fixed options for a screensaver: realtime motion, every severity, the classic layout, no Radar.
fn apply_saver_options(view: &mut SocView) {
    view.options.severities = [true; 3];
    view.options.motion = Motion::Realtime;
    view.options.theme = Theme::Classic;
    view.options.radar_layer = false;
    view.options.focus = None;
    view.options.saver_identity = true;
}

/// Frame width for a window's shape (the frame is always 900 high): at least the standard 1440, at most 2160
/// (2.4:1, covers 21:9 ultrawide), in steps of 8 px. This is the same rule AtlasSOC on Windows uses.
pub fn frame_width_for_window(width: u32, height: u32) -> u32 {
    if width == 0 || height == 0 {
        return 1440;
    }
    // Clamp in u64 before narrowing, so an extreme window shape cannot wrap.
    let wanted = u64::from(width) * 900 / u64::from(height) / 8 * 8;
    wanted.clamp(1440, 2160) as u32
}

pub struct SaverSession {
    feed: Arc<Feed>,
    view: SocView,
    /// Monotonic start of the session. Hosts call `frame`; tests pass an elapsed time to `draw_at`.
    started: std::time::Instant,
}
impl Default for SaverSession {
    fn default() -> Self {
        Self::new()
    }
}
impl SaverSession {
    pub fn new() -> Self {
        let mut view = SocView::new();
        apply_saver_options(&mut view);
        Self {
            feed: Feed::shared(),
            view,
            started: std::time::Instant::now(),
        }
    }
    /// A typed city from AtlasSOC settings. The first bundled match is the marker; anything else clears it.
    /// The text is not logged.
    pub fn set_viewer_city(&mut self, typed: &str) {
        self.view.set_viewer_city(typed);
    }
    /// Screensaver focus from AtlasSOC settings. `"all"`, blank or an unknown name shows every arc.
    /// A known country name or code shows only that country's arcs. The text is not logged.
    pub fn set_focus(&mut self, typed: &str) {
        let focus = saver_config::normalize_focus(typed);
        self.view.options.focus = if focus == FOCUS_ALL {
            None
        } else {
            crate::countries::index_of(&focus)
        };
    }
    /// Replace the OSINT cards (an empty list keeps the plain layout).
    pub fn set_cards(&mut self, cards: Vec<IntelCard>) {
        self.view.intel = cards;
    }
    /// Pulls the current cards from a running OSINT worker. Call about once a second.
    pub fn set_intel(&mut self, osint: &crate::osint_worker::Osint) {
        self.set_cards(osint_text::cards(
            &osint.view(),
            &osint.enabled(),
            feed::now_ms(),
        ));
    }
    /// Draw one frame. `elapsed_ms` is the session clock the host would have reached; focus does not use it.
    /// Hosts call `frame`; this exists so drawing can be tested without a live feed or a real clock.
    pub fn draw_at(
        &mut self,
        _elapsed_ms: u64,
        snapshot: &Snapshot,
        counts: (Vec<(usize, [u64; 3])>, [u64; 3]),
    ) -> &[u8] {
        self.view.draw(snapshot, counts, None, 0)
    }
    pub fn frame(&mut self) -> &[u8] {
        let snapshot = self.feed.snapshot();
        let counts = self.feed.counts();
        let elapsed = self.started.elapsed().as_millis() as u64;
        self.draw_at(elapsed, &snapshot, counts)
    }
    /// Frame width in pixels (height is always 900).
    pub fn width(&self) -> u32 {
        self.view.width()
    }
    /// Lay the frame out for a window of this physical size (width and height in pixels). Returns the frame width.
    pub fn fit_window(&mut self, width: u32, height: u32) -> u32 {
        self.view.set_width(frame_width_for_window(width, height))
    }
    /// Set the frame width directly (1440 to 4320). Hosts that know the window shape use `fit_window`.
    pub fn fit(&mut self, width: u32) -> u32 {
        self.view.set_width(width)
    }
    #[cfg(test)]
    fn options(&self) -> &crate::render::soc::Options {
        &self.view.options
    }
}

#[no_mangle]
pub extern "C" fn ta_saver_new() -> *mut SaverSession {
    std::panic::catch_unwind(|| Box::into_raw(Box::new(SaverSession::new())))
        .unwrap_or(std::ptr::null_mut())
}
/// Place or clear the viewer marker from a city name. Null, empty and unknown names clear it.
/// The text is not logged.
/// # Safety
/// `session` must be null or a live pointer from `ta_saver_new`. `city` must be null or a valid
/// NUL-terminated string. Same thread as every other `ta_saver_*` call on this session.
#[no_mangle]
pub unsafe extern "C" fn ta_saver_set_viewer_city(
    session: *mut SaverSession,
    city: *const std::ffi::c_char,
) {
    let Some(session) = session.as_mut() else {
        return;
    };
    let text = if city.is_null() {
        ""
    } else {
        std::ffi::CStr::from_ptr(city).to_str().unwrap_or("")
    };
    session.set_viewer_city(text);
}
/// Place or clear the screensaver focus. Null, empty, `"all"` and unknown names show every arc.
/// A known country name or code shows only that country's arcs. The text is not logged.
/// # Safety
/// `session` must be null or a live pointer from `ta_saver_new`. `focus` must be null or a valid
/// NUL-terminated string. Same thread as every other `ta_saver_*` call on this session.
#[no_mangle]
pub unsafe extern "C" fn ta_saver_set_focus(
    session: *mut SaverSession,
    focus: *const std::ffi::c_char,
) {
    let Some(session) = session.as_mut() else {
        return;
    };
    let text = if focus.is_null() {
        ""
    } else {
        std::ffi::CStr::from_ptr(focus).to_str().unwrap_or("")
    };
    session.set_focus(text);
}
/// Pulls the current OSINT cards from the worker into the view. Call about once a second.
/// # Safety
/// `session` and `osint` must be live pointers (or null, then nothing happens). Same thread as every other
/// `ta_saver_*` call on this session, never concurrently.
#[no_mangle]
pub unsafe extern "C" fn ta_saver_set_intel(session: *mut SaverSession, osint: *mut OsintHandle) {
    if let (Some(s), Some(o)) = (session.as_mut(), osint.as_ref()) {
        s.set_intel(o.osint());
    }
}
/// Lays the frame out for a window of `width` x `height` physical pixels; returns the frame width (height is always
/// 900). Prefer this to `ta_saver_fit`.
/// # Safety
/// `session` must be null or a live pointer from `ta_saver_new`. Same thread as every other `ta_saver_*` call on
/// this session, never concurrently.
#[no_mangle]
pub unsafe extern "C" fn ta_saver_fit_window(
    session: *mut SaverSession,
    width: u32,
    height: u32,
) -> u32 {
    match session.as_mut() {
        Some(s) => s.fit_window(width, height),
        None => 0,
    }
}
/// Sets the frame width directly (clamped to 1440..4320); returns it. The height is always 900.
/// # Safety
/// `session` must be null or a live pointer from `ta_saver_new`. Same thread as every other `ta_saver_*` call on
/// this session, never concurrently.
#[no_mangle]
pub unsafe extern "C" fn ta_saver_fit(session: *mut SaverSession, window_width: u32) -> u32 {
    match session.as_mut() {
        Some(s) => s.fit(window_width),
        None => 0,
    }
}
/// # Safety
/// `session` must be a live pointer from `ta_saver_new`. All `ta_saver_*` calls on one session (`set_intel`, `fit`,
/// `frame`, `drop`) must come from a single thread, never concurrently.
/// The returned RGBA buffer stays valid only until the next `ta_saver_frame`, `ta_saver_fit_window` or
/// `ta_saver_fit` (a resize can
/// reallocate the buffer and invalidate the pointer) or `ta_saver_drop`. Copy it out before calling any of them.
#[no_mangle]
pub unsafe extern "C" fn ta_saver_frame(session: *mut SaverSession) -> *const u8 {
    if session.is_null() {
        return std::ptr::null();
    }
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        (&mut *session).frame().as_ptr()
    }))
    .unwrap_or(std::ptr::null())
}
/// # Safety
/// `session` must be null or a pointer from `ta_saver_new`, dropped exactly once, on the same thread as every other
/// `ta_saver_*` call on this session and not concurrently with one.
#[no_mangle]
pub unsafe extern "C" fn ta_saver_drop(session: *mut SaverSession) {
    if !session.is_null() {
        drop(Box::from_raw(session));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn focus_applies_a_known_country_and_clears_for_all_or_unknown() {
        let mut session = SaverSession::new();
        assert_eq!(session.options().focus, None);
        session.set_focus("SE");
        let sweden = session.options().focus;
        assert!(sweden.is_some());
        session.set_focus("Sweden");
        assert_eq!(session.options().focus, sweden);
        for clear in ["all", " ALL ", "", "no such country"] {
            session.set_focus("SE");
            session.set_focus(clear);
            assert_eq!(session.options().focus, None, "{clear}");
        }
        session.set_focus("SE");
        let snap = feed::State::default().snapshot(0);
        let counts = (vec![(2, [5, 0, 0])], [5, 0, 0]);
        session.draw_at(0, &snap, counts.clone());
        session.draw_at(60_000, &snap, counts);
        assert_eq!(session.options().focus, sweden);
    }

    #[test]
    fn c_api_null_session_is_ignored_and_null_text_clears_focus() {
        let mut session = SaverSession::new();
        session.set_focus("SE");
        let raw = &mut session as *mut SaverSession;
        unsafe {
            ta_saver_set_focus(std::ptr::null_mut(), std::ptr::null());
            ta_saver_set_focus(raw, std::ptr::null());
        }
        assert_eq!(session.options().focus, None);
        let text = std::ffi::CString::new("SE").unwrap();
        unsafe { ta_saver_set_focus(raw, text.as_ptr()) };
        assert!(session.options().focus.is_some());
    }

    #[test]
    fn saver_options_are_fixed_and_exclude_radar() {
        let mut view = SocView::new();
        view.options.severities = [false; 3];
        view.options.motion = Motion::Still;
        view.options.radar_layer = true;
        view.options.focus = Some(3);
        apply_saver_options(&mut view);
        assert_eq!(view.options.severities, [true; 3]);
        assert_eq!(view.options.motion, Motion::Realtime);
        assert_eq!(view.options.theme, Theme::Classic);
        assert!(!view.options.radar_layer);
        assert!(view.options.saver_identity);
        assert_eq!(view.options.focus, None);
    }

    #[test]
    fn a_frame_is_drawn_without_changing_focus() {
        let mut session = SaverSession::new();
        let counts = (vec![(2, [5, 0, 0]), (6, [3, 0, 0])], [8, 0, 0]);
        let snap = feed::State::default().snapshot(0);
        let len = session.draw_at(0, &snap, counts.clone()).len();
        assert_eq!(len, session.width() as usize * 900 * 4);
        assert_eq!(session.options().focus, None);
        session.set_focus("SE");
        let sweden = session.options().focus;
        session.draw_at(20_000, &snap, counts);
        assert_eq!(session.options().focus, sweden);
    }

    #[test]
    fn frame_width_follows_the_window_shape() {
        assert_eq!(frame_width_for_window(0, 0), 1440);
        assert_eq!(frame_width_for_window(1280, 800), 1440);
        assert_eq!(frame_width_for_window(1920, 1080), 1600);
        assert_eq!(frame_width_for_window(3440, 1440), 2144);
        assert_eq!(frame_width_for_window(7680, 1080), 2160);
    }

    #[test]
    fn extreme_window_shapes_do_not_wrap() {
        assert_eq!(frame_width_for_window(u32::MAX, 1), 2160);
        assert_eq!(frame_width_for_window(1, u32::MAX), 1440);
        assert_eq!(frame_width_for_window(u32::MAX, u32::MAX), 1440);
    }

    #[test]
    fn cards_can_be_set_and_cleared() {
        let mut session = SaverSession::new();
        session.set_cards(vec![IntelCard {
            title: "KEV".into(),
            ..IntelCard::default()
        }]);
        assert_eq!(session.view.intel.len(), 1);
        session.set_cards(Vec::new());
        assert!(session.view.intel.is_empty());
    }

    /// SP1 budget measurement: `cargo test -p threat-atlas-core --release saver_frame_time -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn saver_frame_time_against_the_classic_saver() {
        let counts = (
            vec![(2, [50, 9, 1]), (6, [30, 4, 2]), (11, [20, 1, 0])],
            [100, 14, 3],
        );
        let snap = |now| feed::State::default().snapshot(now);
        let mut classic =
            crate::render::Renderer::new_with_theme(crate::render::SaverTheme::Classic);
        let mut saver = SaverSession::new();
        let time = |f: &mut dyn FnMut(u64)| {
            f(1); // warm-up
            let t = std::time::Instant::now();
            for i in 0..120u64 {
                f(1_000 + i * 33);
            }
            t.elapsed().as_secs_f64() * 1000.0 / 120.0
        };
        let a = time(&mut |now| {
            classic.draw(&snap(now));
        });
        let b = time(&mut |now| {
            saver.draw_at(now, &snap(now), counts.clone());
        });
        println!(
            "classic saver: {a:.2} ms/frame, saver view: {b:.2} ms/frame, ratio {:.2}",
            b / a
        );
    }

    /// Memory measurement: `cargo test -p threat-atlas-core --release saver_memory -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn saver_memory_against_the_classic_saver() {
        fn rss_mb() -> f64 {
            let out = std::process::Command::new("ps")
                .args(["-o", "rss=", "-p", &std::process::id().to_string()])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout)
                .trim()
                .parse::<f64>()
                .unwrap_or(0.0)
                / 1024.0
        }
        let counts = (vec![(2, [50, 9, 1]), (6, [30, 4, 2])], [100, 14, 3]);
        let snap = feed::State::default().snapshot(1000);
        let base = rss_mb();
        let mut classic =
            crate::render::Renderer::new_with_theme(crate::render::SaverTheme::Classic);
        for i in 0..20 {
            classic.draw(&feed::State::default().snapshot(1000 + i * 100));
        }
        let after_classic = rss_mb();
        let mut saver = SaverSession::new();
        saver.fit_window(1920, 1080);
        for i in 0..20 {
            saver.draw_at(i * 100, &snap, counts.clone());
        }
        let after_saver = rss_mb();
        println!(
            "rss MB: start {base:.1}, classic renderer +{:.1}, saver view +{:.1}",
            after_classic - base,
            after_saver - after_classic
        );
    }
}
