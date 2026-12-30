# Threat Atlas screensaver 0.9.0 — Stable · Windows, macOS and Linux preview

Product 0.9.0, build 21. Released 30 December 2026.

## Install

| File | For |
|---|---|
| `ThreatAtlas-0.9.0-x64.msi` | Windows 10/11 x64, all users. **Unsigned**: SmartScreen may warn; do not disable OS protections |
| `ThreatAtlas-Windows-v0.9.0.zip` | Windows portable. Unsigned |
| `ThreatAtlas-macOS-signed.zip` | macOS 12+ (Apple silicon and Intel). Developer ID signed (Robert Ibert, team 7NXP86HMVH), notarised by Apple and stapled |
| `ThreatAtlas-Linux-0.9.0-x86_64.tar.gz` | Linux x86_64 windowed preview: extract and run `AppRun` |

## What changes

- Replaces automatic country rotation (every 20 seconds in 0.8.1) with all arcs or one country chosen in
  AtlasSOC Settings. Windows two-screen panorama, small preview and classic view show all arcs.
- The legend reads "FOCUS: ATLAS SETTINGS".
- Day/night shading and an optional gold marker for the city typed in AtlasSOC. City lookup is offline.
- macOS sends sRGB frames and their colour profile to the graphics chip for display colour conversion.
- macOS: lower CPU use in full screen, about 35.5 % of one core (median over about two hours) against about 44 % recorded
  for 0.8.1, because the colour conversion moved to the graphics chip.
- Provider-key requests refuse redirects.
- Dependency updates include serde_json 1.0.157 and rustls 0.23.49.

## Checksums

Compare each download with `ThreatAtlas-v0.9.0-SHA256SUMS.txt` on the release page before
running it.

## Credits

GreyNoise public threat-map feed supplies received observations and classifications.
Provider availability and freshness vary. Third-party notices and font licences remain in
[THIRD-PARTY-NOTICES.txt](../THIRD-PARTY-NOTICES.txt).

## Limits

Checked on Windows: install, upgrade, globe view, remembered settings, "Keep the screen on" and a one-hour run without memory growth. On macOS, the screensaver in full screen used a median 35.5 % of one core over about two hours, against about 44 % recorded for 0.8.1. AtlasSOC on macOS ran for one hour without memory growth. **Not tested:** Windows with a second display, and Intel Mac hardware.
See [known bugs](KNOWN-BUGS.md#090).

Two automated source checks are red for this version. Neither changes what the packages do, and both are fixed for the
next version: a newer Rust linter asks for a different style on one line in `crates/core/src/countries.rs`, and the author of
`field-offset` 0.3.6 withdrew that version. It is listed in `Cargo.lock` but is not compiled into any package here.

## Sources

Optional OSINT sources retain their [attributions](SAVER-ATTRIBUTION.md).
Cloudflare Radar and click-only lookups remain outside the saver.
Linux is a windowed preview with separate integration limits.
