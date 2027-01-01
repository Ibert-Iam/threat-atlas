//! Visual QA / capture: renders the globe view from the real public feed (never invented records) into numbered
//! PNG frames. Usage: render_globe_live <output dir> [frame width] [seconds] [fps]
use std::{thread::sleep, time::Duration};
use threat_atlas_core::{feed::Feed, render::globe::GlobeView};
fn main() {
    let dir = std::path::PathBuf::from(std::env::args().nth(1).expect("output dir"));
    let width: u32 = std::env::args().nth(2).map_or(1600, |v| v.parse().unwrap());
    let seconds: u64 = std::env::args().nth(3).map_or(10, |v| v.parse().unwrap());
    let fps: u64 = std::env::args().nth(4).map_or(20, |v| v.parse().unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    let feed = Feed::shared();
    let mut view = GlobeView::new();
    view.set_width(width);
    // Let the live feed fill the arcs and counters first.
    for _ in 0..600 {
        let snapshot = feed.snapshot();
        view.draw(&snapshot, 10.);
        sleep(Duration::from_millis(50));
    }
    eprintln!("status {}", feed.snapshot().status);
    let (w, h) = (view.width(), threat_atlas_core::HEIGHT);
    let step = Duration::from_millis(1000 / fps);
    for n in 0..seconds * fps {
        let t = std::time::Instant::now();
        let snapshot = feed.snapshot();
        let pixels = view.draw(&snapshot, 10.).to_vec();
        tiny_skia::Pixmap::from_vec(pixels, tiny_skia::IntSize::from_wh(w, h).unwrap())
            .unwrap()
            .save_png(dir.join(format!("f{n:04}.png")))
            .unwrap();
        if let Some(rest) = step.checked_sub(t.elapsed()) {
            sleep(rest);
        }
    }
}
