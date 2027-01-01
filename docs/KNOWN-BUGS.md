# Known bugs and limitations

Entries for 0.9.0 and earlier were checked against the 0.9.0 source. Current stable releases are
[screensaver 0.10.0 / build 22](https://github.com/Ibert-Iam/threat-atlas/releases/tag/v0.10.0) and
[AtlasSOC Desktop 0.10.0 / build 19](https://github.com/Ibert-Iam/threat-atlas/releases/tag/atlassoc-v0.10.0).
The separate [Linux Desktop 0.10.0 preview](https://github.com/Ibert-Iam/threat-atlas/releases/tag/atlassoc-v0.10.0-linux)
remains a preview.

## Screensaver 0.10.0 and AtlasSOC Desktop 0.10.0

**Fixed in 0.10.0:** the ransomware card said "last 30 days" although it covered only a few days, and the AlienVault OTX
card said "24 H" although it counted only the time since the previous request. Both are in 0.9.0 and earlier versions.

**Not tested:** screensaver 0.10.0 on a physical Windows PC, its in-app update from 0.9.0, the new Desktop layouts on a
physical Windows PC, a long run with them, and real ThreatFox and OTX keys in the
new widgets.

## 0.9.0

The following are **fixed in 0.9.0**.

| Area | Change and evidence |
|---|---|
| Realtime arc bursts | Playback uses the measured intervals between batches; see `crates/core/src/soc.rs`, `batch_intervals`. |
| macOS fullscreen toolbar | Fullscreen transitions restore the toolbar; see `private-beta/cloudflare-macos/RadarApp.swift`. |
| macOS saver wide-gamut colour | The saver host uses named sRGB in `macos/ThreatAtlasView.m` in the [saver repository](https://github.com/Ibert-Iam/threat-atlas-saver). |
| Small screens | macOS adapts its minimum window size to available space; Windows permits a 640×400 physical-pixel minimum. This does not close physical scaling or multi-display gaps. See `RadarApp.swift` and the Windows host. |
| Initial zero counters | A waiting state appears before telemetry; see `counter_text` in `crates/core/src/soc.rs`. |
| Saver country focus | Windows and macOS hosts apply the shared `saver_focus` setting through the core. Windows two-screen panorama, small preview and classic view show all arcs. |

Globe view is off by default and its setting is remembered between starts. Click, hover and country focus work on the flat map only.
Checked on Windows: install, upgrade, globe view, remembered settings, "Keep the screen on" and a one-hour run without memory growth. On macOS, the screensaver in full screen used a median 35.5 % of one core over about two hours, against about 44 % recorded for 0.8.1. AtlasSOC on macOS ran for one hour without memory growth. **Not tested:** Windows with a second display, and Intel Mac hardware.
"Keep the screen on" prevents the screensaver and its associated lock; a company inactivity-lock policy
may still lock the computer. That policy case is **not tested**.
On one Windows test PC, uninstalling 0.9.0 left `C:\Windows\System32\ThreatAtlas.scr` behind. A clean
machine (0.8.1 → 0.9.0 → uninstall) removes everything, and the shared-file count on that PC showed that the
file was left from an earlier manual delete. It is not a fault in 0.9.0.

Two automated source checks are red for this version. Neither changes what the packages do, and both are fixed for the
next version: a newer Rust linter asks for a different style on one line in `crates/core/src/countries.rs`, and the author of
`field-offset` 0.3.6 withdrew that version. It is listed in `Cargo.lock` but is not compiled into any package here.

The macOS Updates cosmetic status issue below remains open.

## Current release limits

- Screensaver 0.9.0 and Desktop 0.9.0 macOS downloads are Developer ID signed, notarized and stapled according to the published release records. Their assets are listed on GitHub.
- Windows packages remain unsigned. The screensaver has an all-users MSI and ZIP; Desktop has a Just me / Everyone installer and portable ZIP. Trusted Windows code signing is not planned; SmartScreen or policy may warn. Automated installer checks are distinct from physical install/upgrade acceptance.
- AtlasSOC 0.8.0 (build 17) is the previous stable release; it is the rc.2 code, and its exact limits are in the rc.2 section below and in [RELEASE-0.8.0-rc.2.md](RELEASE-0.8.0-rc.2.md).
- Windows panorama supports two matching side-by-side displays. Mixed DPI/resolution, hot-plug, physical 150/200% scaling and physical ultrawide acceptance remain incomplete.
- Desktop's historical beta.2 F11 fullscreen report has not been re-verified on Windows with 0.9.0. Do not infer resolution from the existence of an F11 command.
- Intel Mac hardware remains untested; Rosetta results are not physical Intel acceptance.
- Linux Desktop is a separate preview. 0.10.0 is built from the same commit as the stable Desktop tag. No Radar, optional sources, saved settings, updater, fullscreen toggle or native Wayland. CI/Xvfb offline smoke does not establish physical Linux, live feed, manual pointer/hover, GPU, HiDPI or long-run acceptance.
- Feed DNS resolution is bounded to 5 s and the worker is stop-aware; a blocked resolver thread may finish in the background but the worker stops within 100 ms while DNS is pending. Full idle/lock, extended soak and signed update/rollback acceptance are not established for these exact packages.

## Historical distribution review — 31 October 2026

The distribution and Windows troubleshooting sections below describe 0.4.0,
0.4.1-rc.1 and 0.4.2-rc.1 unless stated otherwise. They do not describe current
macOS trust or withdraw the current 0.4.8 Windows MSI.

## AtlasSOC Desktop 0.8.0 (build 17, stable; the 0.8.0-rc.2 code)

Stable release (the tested 0.8.0-rc.2 code). Windows is unsigned; trusted Windows code signing is not planned. The Settings → Updates view and
the signed feed replace the old release-page-only button. The macOS release asset is Developer ID signed and notarised;
macOS and Windows acceptance passed (see QUALITY.md). The full list is in the rc.1 table below; the fixed rows are marked.

Known in 0.8.0:
- **Realtime arcs come in bursts.** Each GreyNoise batch is drawn within about one second, so when batches arrive every few seconds the arcs pulse instead of flowing. Counters and data are not affected. Fixed in 0.9.0; the fix spreads each batch over the measured interval between batches (see above).
- **Settings → Updates on macOS** can show "Not checked yet" next to an earlier "Last check" time until the first check of the session. Cosmetic.

## AtlasSOC Desktop 0.8.0-rc.1 (build 15)

Release candidate. These are the known limits of this build, not a claim that no other bugs exist.

| Area | Limitation / expected behavior | Status |
|---|---|---|
| Windows signing | Windows packages are unsigned and may trigger SmartScreen or organisational policy. Do not disable protections. | Expected; trusted Windows signing is not planned. |
| Small and scaled screens | The layout is the older fixed 1440x900 design that only grows in width. On small or scaled laptop screens (for example 1920x1080 at 125 %) the bottom of the window can be cropped. | Known. The 1920x1080 base scaling is designed in SOC-RESOLUTIONS.md and not built yet. Workaround: use fullscreen (F11) or a larger window. |
| Multiple screens | There is no option yet to span or mirror the SOC view over several screens. | Planned. |
| Windows testing | Install, upgrade, the menus, OTX and abuse.ch key entry in Credential Manager (save, restart, remove) and a 74-minute soak were checked on physical PCs. AbuseIPDB and SSLMate key entry on Windows, other Windows versions and long soaks were not. | See QUALITY.md. |
| macOS | Keyed sources were checked live on macOS with the maintainer's own keys. First use of a key asks once for Keychain access ("Always Allow"). | Checked. |
| ransomware.live | Depends on the provider. Its certificate was expired on 14 November 2026, which showed as "no data" on Windows until the provider fixed it. | Provider-side. |
| Phishing.Database | The public list may be stalled; the app marks it stale after 7 days and stops using it. | Known feed risk. |
| Cert Spotter | The free tier allows 100 single-hostname and 10 full-domain queries per hour; the app uses at most 8 full-domain queries/hour and 10 watched domains. The provider may change the API. | Free-tier limits. |
| Keys and privacy | Every keyed source needs the user's own key. Click lookups send the clicked public IP to the provider; certificate watch sends the watched domains. The app never fetches a URL/domain/IP from threat data. | Documented in PRIVACY.md. |
| AI help prompt | The prompt was tested with Claude models only (including one simulating a small model), never with a real Hugging Face, DeepSeek or local model, and not against live provider pages. Assistants can be wrong; the guide and your screen win. | Disclosed. |
| Spamhaus naming | The DROP terms forbid using the Spamhaus name in marketing/promotional material. Product docs and the in-app label may name it factually. | Marketing restriction. |
| Not included | Team Cymru ASN, MaxMind GeoLite2 file reading and RIPE RIS/BGPStream are not in this release. | Not in scope. |
| macOS Settings text | Settings → Updates said "This beta is not Developer ID signed yet" even though the macOS build is Developer ID signed and notarised. | Fixed in 0.8.0-rc.2; the installed version, build and real signing state are shown. |
| Updates | There was no automatic update or channel choice; Settings → Updates only opened the GitHub releases page. | Fixed in 0.8.0-rc.2: signed feed, Stable / RC / Beta, daily check, click-to-download and size/SHA-256 verification. |

## Known behavior requiring improvement

| Item | Effect | Workaround / status |
|---|---|---|
| OS DNS lookup can delay feed-worker shutdown | A blocking OS lookup may finish in a detached thread, and a TCP connect already in progress can take up to 5 s. | Fixed in 0.8.0-rc.2 (PR 148): the worker stops within 100 ms while DNS is pending; the remaining 5 s connect bound is stated. See [quality review](QUALITY.md#still-requiring-acceptance-testing). |
| Old macOS saver can remain selected after upgrading | A legacy 0.2 bundle can show a blank preview while the new saver is installed. This does not establish a defect in the new bundle. | Back up duplicate legacy bundles, select **Threat Atlas SOC**, then reopen System Settings; see [installation guidance](../README.md#install). |

## Distribution limitations

- For the historical versions above, Windows binaries/MSI are unsigned; macOS bundles are ad-hoc signed and unnotarized. OS installation warnings or blocking are expected. Do not disable security protections.
- Automatic updates intentionally reject unsigned builds and prereleases. Use manual installation.
- Published 0.4.0 and 0.4.1-rc.1 have no Linux package. A planned Linux build is not an available download.

## Windows installation troubleshooting

The 0.4.2-rc.1 Windows MSI download was withdrawn 31 October 2026 pending installation-path/integration validation. The standalone Windows ZIP remains available for manual evaluation; no SCR executable defect is established. Existing published package bytes and source/tag remain unchanged.

The hosted MSI lifecycle check establishes file/shortcut installation, preference preservation and uninstall. It does not establish interactive Screen Saver Settings discovery after a browser download. Follow [Windows installation troubleshooting](WINDOWS-INSTALLATION.md) for missing Settings entries, deliberate file-specific Unblock handling, and the System32/SysWOW64 architecture distinction. The current 0.4.8 MSI instead installs one x64 SCR into System32, documents into Program Files and Start Menu items. Its published hosted lifecycle result does not close historical interactive-install reports or establish a fresh physical retest. Do not copy binaries into both system directories.

## Testing gaps, not confirmed bugs

On-device Settings preview, idle/lock transitions, multiple displays/HiDPI, Intel Mac hardware, extended soak and interactive upgrade/rollback acceptance remain incomplete for these published releases. See [QUALITY.md](QUALITY.md#still-requiring-acceptance-testing). Candidate-only test reports do not establish acceptance of a published version.

## Report and resolve

[Report a reproducible bug](https://github.com/ibert-ai/threat-atlas/issues/new) with the exact version/build, OS/architecture, steps, expected/actual behavior and redacted logs. Follow [SECURITY.md](../SECURITY.md) for security concerns.

For each confirmed issue, record affected versions, issue link, workaround, status and the first release containing a verified fix. Keep unverified reports and testing gaps labelled separately. Every release note must include its own **Known bugs** section describing that exact release; do not infer a fix from a later candidate.
