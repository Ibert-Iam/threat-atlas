# AtlasSOC Desktop 0.9.0 — Stable · Windows and macOS

Product 0.9.0, build 18. Released 30 December 2026.

## Install

| File | For |
|---|---|
| `AtlasSOC-Setup-0.9.0-build18.exe` | Windows x64 installer: **Just me** (no administrator rights) or **Everyone**. Upgrades an earlier AtlasSOC in place. **Unsigned**: SmartScreen may warn; do not disable OS protections |
| `AtlasSOC-Windows-x64-v0.9.0-build18.zip` | Windows portable: extract to your own folder and run `AtlasSOC.exe`. Unsigned |
| `AtlasSOC-macOS-universal-v0.9.0-build18.zip` | macOS 14+ (Apple silicon and Intel): unzip and copy `AtlasSOC.app` to Applications. Developer ID signed (Robert Ibert, team 7NXP86HMVH), notarised by Apple and stapled |

## What changes

- Globe button, G key and View menu select a slowly rotating globe with the far side beside it.
  Globe view is off by default and its setting is remembered between starts. Click, hover and country focus work on the flat map only.
- Day/night shading and an optional gold city marker. The typed city is resolved offline and stored locally.
- Settings lets the Windows and macOS screensaver show all arcs or one country.
- "Keep the screen on" is off by default. While enabled for an active SOC window, it prevents the screensaver
  and its associated automatic lock. Manual locking remains available. On Windows, a covered window also
  counts; minimize or close the window to end this.
- Settings are remembered between starts. macOS also restores severity, motion, Cloudflare, hidden countries,
  globe, table view and fullscreen; Windows also restores globe and the window's display.
  Pause and a clicked country are cleared on start.
- macOS restores the toolbar after one Esc leaves fullscreen; Control-Command-F toggles fullscreen.
- Realtime arcs use the measured interval between batches for continuous playback.
- Minimum window sizes fit smaller screens; a waiting state replaces initial zero counters.
- The app uses the Threat Atlas globe logo.
- Provider-key requests refuse redirects. Dependencies include serde_json 1.0.157 and rustls 0.23.49.

## Checksums

Compare each download with `AtlasSOC-v0.9.0-SHA256SUMS.txt` on the release page before
running it.

## Credits

GreyNoise public threat-map feed supplies received observations and classifications.
Provider availability and freshness vary. Third-party notices and font licences remain in
[THIRD-PARTY-NOTICES.txt](../THIRD-PARTY-NOTICES.txt).

## Limits

"Keep the screen on" prevents the screensaver and the lock associated with it. A company policy that locks
the computer after a period without input may still lock it. This company-policy case is **not tested**.

Checked on Windows: install, upgrade, globe view, remembered settings, "Keep the screen on" and a one-hour run without memory growth. On macOS, the screensaver in full screen used a median 35.5 % of one core over about two hours, against about 44 % recorded for 0.8.1. AtlasSOC on macOS ran for one hour without memory growth. **Not tested:** Windows with a second display, and Intel Mac hardware.
See [known bugs](KNOWN-BUGS.md#090).

Two automated source checks are red for this version. Neither changes what the packages do, and both are fixed for the
next version: a newer Rust linter asks for a different style on one line in `crates/core/src/countries.rs`, and the author of
`field-offset` 0.3.6 withdrew that version. It is listed in `Cargo.lock` but is not compiled into any package here.

## Sources

Cloudflare Radar supplies past-day aggregates, separate from GreyNoise live observations.
Optional OSINT providers retain their [attributions](OSINT-ATTRIBUTION.md).
The separate Linux Desktop preview has its own feature and platform limits.
