## Unreleased

AtlasSOC Desktop:

- New optional map layer: Tor exit relays per country, in Classic and Dashboard. Off by default. Relays are network
  infrastructure, not attacks, and the country is approximate. While it is on, the app asks the Tor Project's Onionoo
  service at most once an hour.
- Click a country on the map in Overview or Threats and the widgets follow it: records, partner countries, ransomware
  groups, sectors and claims, and attack techniques. Sources without countries stay dimmed and are marked GLOBAL. Click
  the country again, or the sea, to see the world. It needs no extra downloads; only counts per country are kept.
- Windows: nothing is drawn while every AtlasSOC window is minimized. The feed keeps running.
- Also in the screensaver: provider keys are checked by one shared rule before they are saved and before any request: at least 16 printable
  characters, no spaces or line breaks.
- Globe view: the text above the globes no longer runs into the arcs.

## Screensaver 0.10.0 — 1 January 2027

Build 22, on the same shared code as AtlasSOC Desktop 0.10.0. Windows is unsigned; macOS is Developer ID signed and notarised.

- Source cards: ransomware counts name the period they cover, AlienVault OTX (Windows, own key) looks back 24 hours or
  says that it covers part of them, and new EPSS scores are used every day.
- The picture is the same as in 0.9.0. The Overview and Threats layouts are AtlasSOC Desktop only.

## AtlasSOC Desktop 0.10.0 — 1 January 2027

Build 19. Windows is unsigned; macOS is Developer ID signed and notarised.

AtlasSOC Desktop:

- Two new layouts beside Classic and Dashboard (toolbar on macOS, right-click menu or the L key on Windows). Classic
  stays the default.
  - Overview: six number tiles, the map with countries and the latest records, and a row of widgets.
  - Threats: the highest item of each source large on top, and a wall of widgets underneath, the live map being one.
- The widgets show exploited software, ransomware groups, targeted sectors, malware families and attack techniques as
  rings, tiles, bubbles and bars: the larger the number, the larger and brighter the shape. They come from optional
  sources that you turn on yourself (malware families and attack techniques need your own free keys); a widget whose
  source is off is left out. Figures that have not been updated for a while say "old data".
- Ransomware counts now name the period they cover. The provider's free list holds only the latest incidents, often a
  few days, but the card said "last 30 days".
- The AlienVault OTX card now looks back 24 hours, as its title says, or says that it covers part of them. After the
  first request it counted only the time since the previous one.
- New EPSS scores are used every day, also on days when CISA does not change its list.

## Screensaver 0.9.0 and AtlasSOC Desktop 0.9.0 — 30 December 2026

Screensaver build 21, AtlasSOC Desktop build 18. Windows is unsigned; macOS is Developer ID signed and notarised.

AtlasSOC Desktop:

- Globe view (G key, Globe button or View menu): a slowly rotating globe with the far side beside it. Off by default; the selected view is remembered between starts. Click, hover and country focus stay on the flat map.
- Day and night shading on the map, and an optional gold marker at a city you type in Settings. The city is looked up
  offline and stays on your computer.
- Screensaver focus in Settings: let the screensaver show every arc or only the arcs of one country.
- New setting, off by default: keep the screen on while AtlasSOC is open and visible, for a SOC screen that someone
  watches. The screensaver does not start and the computer does not lock by itself; locking by hand still works. On
  Windows a window behind other windows also counts; minimize or close it to end this.
- Set up a SOC screen once: AtlasSOC now starts the way it was left. macOS also remembers the severity filters, motion,
  Cloudflare layer, hidden countries, globe, table view and full screen; Windows also remembers the globe and which
  display the window was on. Pause and a clicked country are still cleared on start.
- macOS: one Esc leaves full screen and brings the toolbar back; Control-Command-F also toggles full screen.
- Realtime arcs are spread over the measured time between batches, so they flow instead of pulsing.
- The window's minimum size fits small screens, and a waiting state replaces zeroed counters before the first records.
- New app mark: the Threat Atlas globe.

Screensaver:

- Replaces the automatic country change (every 20 seconds in 0.8.1) with all arcs or one country chosen in
  AtlasSOC Settings (Windows and macOS). Windows two-screen panorama, small preview and classic view show all arcs.
- The screensaver legend reads "FOCUS: ATLAS SETTINGS".
- Day and night shading, and the gold city marker when a city is set in AtlasSOC.
- macOS: sRGB frames carry their colour profile to the graphics chip for conversion to the display colour space.

Security and dependencies:

- A request that carries a provider key never follows a redirect, so a key cannot be forwarded to another address.
- serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650), rustls 0.23.49 and other dependency updates.

## Screensaver 0.8.0 — shared saver core

- macOS screensaver moves to the shared AtlasSOC saver core and the same SOC view as Windows.
- Optional OSINT cards appear when the source is enabled in AtlasSOC. On Windows, sources that need a key use the key
  AtlasSOC saved in Credential Manager; the macOS saver never reads the Keychain, so those stay off there.
- Cloudflare Radar and click-only lookups are not part of the screensaver.
- 0.4.x users need one manual 0.8.0 install. After that, the screensaver's settings (Windows dialog, macOS Options
  sheet) check the signed feed and offer **Update**; on macOS the verified file is shown in Finder to open.

## AtlasSOC Desktop 0.8.0 — stable, 26 November 2026, build 17

Stable release for Windows x64 (unsigned) and macOS 14+ (Developer ID signed and notarised). It is the tested 0.8.0-rc.2
code (candidate `1b52a34`) with only the version identity changed; rc.2 was not published separately. Everything
below under 0.8.0-rc.2 and 0.8.0-rc.1 is in this release.

## AtlasSOC Desktop 0.8.0-rc.2 — release candidate 2, 26 November 2026, build 16

Pre-release (not the latest stable) for Windows x64 (unsigned) and macOS 14+ (Developer ID signed and notarised).

- Settings → Updates on Windows and macOS: a daily check of the signed update feed (Ed25519, offline owner key with
  delegated signing key), channels Stable / Release Candidates / Betas, and a clear result for every outcome. A failed
  check is never shown as "up to date".
- Download and verify: the installer or app named in the signed feed is downloaded only after a click and checked
  for exact size and SHA-256. On macOS it must also carry the official Developer ID and pass Gatekeeper. The Windows
  installer opens in its normal window, and on macOS the checked app is shown in Finder. Nothing installs silently.
- Stability: the feed worker stops promptly even when DNS is slow.
- Realtime mode: sampled real observation arcs are spread across incoming batches, with at most one second of visual
  delay; receipt counters and source timestamps remain unchanged.
- Dependencies: webpki-roots 1.0.12 (TLS root certificates) and tao 0.37.3 (Windows window layer).
- Map: compass and hourly time-zone labels, each on its zone's meridian; the viewer's own zone shows the real local hour from the system clock (civil time zone and daylight saving time), in gold.
- Fixes: help links in the Windows and macOS apps point to the public repository.
- Hardening: dependency audit in CI.
- Not in this release: Windows code signing.

## AtlasSOC Desktop 0.8.0-rc.1 — release candidate 1, 16 November 2026, build 15

- Pre-release (not the latest stable) for Windows x64 (installer and portable ZIP, unsigned) and macOS 14+. No Linux build.
- Adds 13 optional, non-commercial OSINT sources with a switch each (off = no request): CISA KEV + FIRST EPSS, Tor exits,
  SANS ISC top ports, ransomware.live, Spamhaus DROP, abuse.ch SSLBL, Phishing.Database and Shodan InternetDB (click-only)
  without an account; AlienVault OTX, abuse.ch URLhaus and ThreatFox, AbuseIPDB (click-only) and SSLMate certificate watch
  with the user's own free key.
- Keys are stored in the macOS Keychain or Windows Credential Manager, held in memory by the data worker and sent only to
  their own provider. A "Last problem" line per source; a most-attacked-ports block under the top countries.
- Adds an optional AI help prompt for getting the free keys (the customer does every step), the key guide, the privacy
  and attribution texts, and a voluntary Ko-fi support link with a page on where the money goes.
- Fixes: the most-attacked-ports bar no longer runs under its number on narrow columns; the portable ZIP and on-screen
  stamp carry `rc.1`; the installer file name is unchanged because the update check parses it.
- Hardening: parser robustness tests for every network-facing OSINT parser (random, mutated and pathological input),
  frame-time measurements and a dependency audit in CI; evidence in docs/QUALITY.md.
- Not in this release: Team Cymru ASN, MaxMind GeoLite2, RIPE RIS, the 1920x1080 base scaling, the multi-screen option and
  Windows code signing.

## AtlasSOC Desktop 0.7.0 — Linux x86_64 preview, published 12 November 2026

- First AtlasSOC Desktop build for Linux: the shared SOC view in a resizable X11/XWayland window, with keyboard controls, country focus by click and the wide layout. See docs/ATLAS-SOC-LINUX.md.
- Preview scope: no Cloudflare Radar, update check, saved settings or fullscreen toggle. Checked by CI under a virtual display only; not tested on a physical Linux desktop.
- Windows and macOS packages and the stable 0.7.0 release are unchanged.

## 0.4.8 — stable, 11 November 2026, build 16

- Stable release for Windows x64 (MSI and portable ZIP), the Linux x86_64 windowed preview and macOS 12+ (Developer ID signed and notarized), by owner decision of 11 November 2026.
- Promotes the 0.4.7-rc.1 implementation: the two-display Windows panorama and the renderer shared with AtlasSOC Desktop. The Classic look is unchanged and now pinned by an automated test.
- The numeric version advances to 0.4.8 because the Windows installer payload changed (MSI upgrade identity).
- Contains the code for an optional Seeker theme; it is not selectable in release builds.
- Released together with AtlasSOC Desktop 0.7.0 stable, build 13 (same code as 0.7.0 RC1 plus the macOS packaging fix for notarization).
- Lockfile: rustix 1.1.4 to 1.1.6 for advisory RUSTSEC-2026-0486 (published 11 November 2026). The crate is not compiled into the Windows, macOS or Linux x86_64 packages.
- Windows packages stay unsigned.

## 0.4.7-rc.1 — release candidate 1, 10 November 2026, build 15

- Release candidate for Windows x64 (MSI and portable ZIP) and the Linux x86_64 windowed preview, built from current main.
- Same screensaver behaviour as 0.4.6-beta.1, including the two-display Windows panorama. The shared renderer now also serves the AtlasSOC Desktop wide layout; that offset is zero in screensaver mode.
- Advance the numeric version to 0.4.7 because the Windows installer payload changed (MSI upgrade identity).
- macOS stays excluded until trusted signing/Gatekeeper is resolved.

## 0.4.6-beta.1 — release candidate, 7 November 2026, build 14

- Add an owner-approved Windows panorama layout for two matching side-by-side displays.
- Keep the map undistorted, place the seam over the Atlantic and keep information panels on one display.
- Correct the panorama window position after physical testing found an eight-pixel left-edge gap.
- Preserve the standard single-display rendering and fall back to it for unsupported display layouts.
- Prepare Windows-only beta packaging; macOS and Linux packages are excluded from this candidate.

## 0.4.5 — 4 November 2026

- Promote the owner-approved 0.4.4 RC implementation to stable for Windows x64 and Linux x86_64 preview.
- Advance installer/version identity and document unsigned distribution, no MSI automatic updater and remaining manual test gaps.
- Exclude macOS pending Gatekeeper trust; preserve previous releases.

# AtlasSOC standalone 0.7.0-beta.1 / build10

- Separate Windows x64 and macOS14+ universal standalone SOC on the shared real-data renderer.
- Provider-classified received records, country focus/inspection, severity filters and Realtime/Calm/Still.
- Windows persistent controls/mirroring and offline native smoke; macOS optional Radar aggregates, version/build/terms consent before network startup.
- Sentinel working identity, pinned Node24 CI actions and platform-specific installation/privacy/known limits.
- Portable Windows beta; final installer/upgrade, physical wall/soak/trusted signing remain incomplete. No Windows Radar or Linux standalone. Existing screensaver release metadata/assets unchanged.

# Changelog

## 0.4.2-rc.1 — beta preparation, 31 October 2026, build 10

- Add country borders and expiring classification shading; preserve country activity independently of the bounded recent-record buffer.
- Add a native Linux windowed preview and archive packaging/hosted smoke check.
- Display the embedded installed product/prerelease/build version in the renderer.
- Integrate Windows scaling/layout coverage and advance MSI ProductVersion to 0.4.2.
- Keep TLS validation, unsigned-update rejection and earlier releases unchanged.

Physical platform, signing, idle/lock and multi-monitor limits remain disclosed in release notes.

## 0.4.1-rc.1 — beta, 29 October 2026, build 9

- Start the next patch development version without changing published 0.4.0 assets.
- Clarify published versus development versions, signing status, update restrictions
  and outstanding platform acceptance in the documentation.

This version/documentation update introduces no runtime feature changes.

## 0.4.0 — 29 October 2026, build 8

- Display UTC and the system local clock with its current UTC offset and DST rules.
- Add optional per-user, publisher-verified automatic updates for Windows/macOS;
  trusted signed releases are required. Unsigned previews cannot enable updates.
- Fix PowerShell 5.1 security-module loading when launched from PowerShell 7.
- Repair macOS first-frame and host lifecycle handling; add screenshot thumbnails.
- Add updater, native rendering and installer regression checks.
- Centralize release metadata and correct outdated documentation/settings text.

On-device Mac Settings acceptance and signed upgrade validation remain pending.
Official unsigned release: Windows files unsigned; macOS ad-hoc signed and
unnotarized. Automatic updates remain unavailable without trusted signing.

## 0.3.0-rc.1 — published 28 October 2026

- Public Rust screensaver preview for Windows x64 and Intel/Apple Silicon Mac.
- Per-user Windows MSI and macOS ZIP distributions.
- GreyNoise live telemetry, bounded rendering/feed processing and quality checks.
- Windows artifacts unsigned; macOS bundles ad-hoc signed.

This published preview predates the clock/updater/macOS repairs listed above.
