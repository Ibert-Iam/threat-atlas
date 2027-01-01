//! Offline visual check. Artificial relay counts; never presented as live Tor data.
use std::{fs, path::Path};
use threat_atlas_core::{
    feed::State,
    render::soc::{SocView, Theme},
    tor_relays::{Layer, Snapshot},
    HEIGHT,
};

fn main() {
    let output = std::env::args().nth(1).expect("output directory");
    fs::create_dir_all(&output).unwrap();
    let now = 1_767_225_600_000;
    let state = State::default();
    for (name, theme) in [
        ("classic", Theme::Classic),
        ("dashboard", Theme::Dashboard),
        ("overview", Theme::Overview),
        ("threats", Theme::Threats),
    ] {
        for width in [1440, 2160] {
            let mut view = SocView::new();
            view.set_width(width);
            view.options.theme = theme;
            view.options.radar_layer = false;
            view.set_tor_layer(Some(Layer {
                snapshot: Some(Snapshot {
                    by_country: [
                        ("DE".into(), 200),
                        ("US".into(), 75),
                        ("NL".into(), 40),
                        ("FR".into(), 16),
                    ]
                    .into(),
                    unknown: 3,
                    total: 334,
                    published_ms: now,
                    received_ms: now,
                    checked_ms: now,
                }),
                error: false,
            }));
            let data = view
                .draw(&state.snapshot(now), state.counts(now), None, 0)
                .to_vec();
            let pix = tiny_skia::Pixmap::from_vec(
                data,
                tiny_skia::IntSize::from_wh(width, HEIGHT).unwrap(),
            )
            .unwrap();
            pix.save_png(Path::new(&output).join(format!("tor-fixture-{name}-{width}.png")))
                .unwrap();
        }
    }
}
