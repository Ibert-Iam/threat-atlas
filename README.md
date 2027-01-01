> **AtlasSOC Desktop:** Windows x64 and universal macOS 14+ packages are documented in [docs/ATLAS-SOC-BETA.md](docs/ATLAS-SOC-BETA.md); the stable 0.9.0 release is described below. This is separate from the screensaver; Windows is unsigned and both platforms have hardware limits. A separate [Linux x86_64 preview](docs/ATLAS-SOC-LINUX.md) (0.7.0) is available without Cloudflare Radar.

# Threat Atlas SOC

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/brand/ta/dark/full-logo.svg">
  <img alt="Threat Atlas" src="assets/brand/ta/light/full-logo.svg">
</picture>

Native Rust SOC screensaver for macOS 12+ and Windows 10/11 x64. It draws a world
map, animated routes, receipt counters and a recent-observations log from the
GreyNoise public threat-map feed. The header shows both UTC and the computer's local time, including its current UTC offset, using the operating system's timezone and daylight-saving rules. No embedded website, cookies, login or API key.

<p align="center"><a href="https://ibert.se/AtlasSOC/globe/"><img src="assets/readme/web-globe-live.jpg" alt="AtlasSOC web globe: a rotating globe and its far side with live GreyNoise observations" width="720"></a><br><sub>Live capture of the <a href="https://ibert.se/AtlasSOC/globe/">web globe preview</a> (11 December 2026): received observations from the GreyNoise public feed, not confirmed attacks.</sub></p>

<p align="center"><img src="docs/images/screensaver-0.9.0.gif" alt="Threat Atlas screensaver: world map with moving routes, receipt counters, top countries and the latest records" width="720"><br><sub>Screensaver 0.9.0 on macOS, 15 seconds of live GreyNoise observations (30 December 2026). The source cards are optional; choose them in AtlasSOC Settings.</sub></p>

<p align="center"><img src="docs/images/atlassoc-desktop-0.9.0.png" alt="AtlasSOC Desktop: world map with routes from all countries, and the top countries of the last five minutes" width="720"><br><sub>AtlasSOC Desktop 0.9.0 on macOS: the map and the top countries (part of the window).</sub></p>

<p align="center"><img src="docs/images/atlassoc-desktop-0.9.0-country.png" alt="AtlasSOC Desktop with Sweden selected: only routes to and from Sweden are drawn" width="720"><br><sub>The same view with one country selected, here Sweden.</sub></p>

## New in 0.10.0

AtlasSOC Desktop, build 19, 1 January 2027: two new layouts beside Classic and Dashboard: **Threats**, a wall of widgets with the highest
threats largest and the live map as one of them, and **Overview**, the large map with a row of widgets. The widgets use
the optional sources you turn on yourself. Notes, corrections and test limits:
[AtlasSOC Desktop 0.10.0](docs/RELEASE-0.10.0-atlassoc.md).

Screensaver, build 22, 1 January 2027: the same shared code, with corrected figures on the optional source cards. The
picture is unchanged. Notes: [screensaver 0.10.0](docs/RELEASE-0.10.0-saver.md).

<p align="center"><img src="docs/images/atlassoc-desktop-0.10.0-threats.png" alt="AtlasSOC Desktop, Threats layout: the highest risks as large figures, the live map, and widgets for exploited software, attacked ports and malicious records by country" width="720"><br><sub>The Threats layout with three sources on.</sub></p>

## New in 0.9.0

Screensaver 0.9.0 (build 21) and AtlasSOC Desktop 0.9.0 (build 18) were released on 30 December 2026.
Notes: [screensaver](docs/RELEASE-0.9.0-saver.md), [AtlasSOC Desktop](docs/RELEASE-0.9.0-atlassoc.md).

Desktop adds an optional rotating globe with its far side beside it, day/night shading and a locally resolved city marker.
Globe view is off by default and its setting is remembered between starts. Click, hover and country focus work on the flat map only.
AtlasSOC Settings also lets the Windows and macOS saver show all arcs or one country.
Windows two-screen panorama, small preview and classic saver view show all arcs.
The macOS saver sends sRGB frames to the graphics chip for colour conversion.
Desktop can remember its view settings and offers "Keep the screen on" (off by default).
Company inactivity-lock policies may still apply; that case is not tested. Checked on Windows: install, upgrade, globe view, remembered settings, "Keep the screen on" and a one-hour run without memory growth. On macOS, the screensaver in full screen used a median 35.5 % of one core over about two hours, against about 44 % recorded for 0.8.1. AtlasSOC on macOS ran for one hour without memory growth. **Not tested:** Windows with a second display, and Intel Mac hardware.
See [known limits](docs/KNOWN-BUGS.md#090).

## Quick start

Download from the [v0.10.0 release](https://github.com/Ibert-Iam/threat-atlas/releases/tag/v0.10.0) (checksums: `ThreatAtlas-v0.10.0-SHA256SUMS.txt`).

| OS | Get | Then |
|---|---|---|
| Windows 10/11 x64 | `ThreatAtlas-0.10.0-x64.msi` (unsigned; SmartScreen may warn) | Run it, open **Set up Threat Atlas**, choose the saver, Apply |
| macOS 12+ | `ThreatAtlas-macOS-signed.zip` (Developer ID signed, notarised) | Extract, double-click `ThreatAtlasSOC.saver`, then pick it in System Settings → Screen Saver |
| Linux x86_64 | `ThreatAtlas-Linux-0.10.0-x86_64.tar.gz` | Extract and start `AppRun` in the AppDir; windowed preview, no idle or lock integration ([Linux notes](https://github.com/Ibert-Iam/threat-atlas-saver/blob/main/docs/LINUX.md)) |

Nothing to sign up for: no account, cookies or API key. Short answers: [FAQ](docs/FAQ.md). Full steps and older versions: [Install](#install).

## Maintainer

Threat Atlas SOC and AtlasSOC Desktop are free and open source software under the [MIT licence](LICENSE), maintained by Robert Ibert ([Ibert Consulting](https://ibert.se)) in this repository, [github.com/ibert-ai/threat-atlas](https://github.com/ibert-ai/threat-atlas). Releases are published here and the software is free to use.

| Repository | Holds |
|---|---|
| [`threat-atlas`](https://github.com/Ibert-Iam/threat-atlas) (this one) | shared core, AtlasSOC desktop and its installers and updater, signed feed, **all releases** |
| [`threat-atlas-saver`](https://github.com/Ibert-Iam/threat-atlas-saver) | Windows/macOS screensaver hosts, Linux preview, their build scripts and MSI |
| [`atlassoc-web`](https://github.com/Ibert-Iam/atlassoc-web) | AtlasSOC Web (`ibert.se/AtlasSOC`) and its static build |

Releases and the feed stay in this repository; the other two build artifacts only.

## Release status

| Product | Latest stable | Released | Downloads |
|---|---|---|---|
| **Threat Atlas screensaver** | **0.10.0**, build **22**: Windows 10/11 x64 (MSI + ZIP, unsigned), macOS 12+ (Developer ID signed and notarised), Linux x86_64 windowed preview | 1 Jan 2027 | [v0.10.0](https://github.com/Ibert-Iam/threat-atlas/releases/tag/v0.10.0) |
| **AtlasSOC Desktop** | **0.10.0**, build **19**: Windows x64 (unsigned), macOS 14+ (signed and notarised) | 1 Jan 2027 | [atlassoc-v0.10.0](https://github.com/Ibert-Iam/threat-atlas/releases/tag/atlassoc-v0.10.0) |
| AtlasSOC Desktop Linux | 0.10.0 preview, build 19 (no Radar, optional sources, saved settings or update check) | 1 Jan 2027 | [atlassoc-v0.10.0-linux](https://github.com/Ibert-Iam/threat-atlas/releases/tag/atlassoc-v0.10.0-linux) |

**The screensaver (0.8.0 and later)** runs on the shared AtlasSOC saver core with the same SOC view on Windows and macOS. Optional OSINT
cards are available when enabled in AtlasSOC; the macOS saver never reads the Keychain, so keyed sources stay off there,
while Windows can use keys already saved in Credential Manager. Cloudflare Radar and click-only lookups are not part of
the saver. 0.8.1 cuts macOS CPU use in full screen (about 44 % of one M1 core instead of 64–74 %) and adds two small input limits from the security review. Users of 0.4.x need one
manual install (see below). [0.8.1 notes](docs/RELEASE-0.8.1-saver.md), [0.8.0 notes](docs/RELEASE-0.8.0-saver.md),
[attribution](docs/SAVER-ATTRIBUTION.md), [privacy](PRIVACY.md).

Stable is the maintainer's release decision, not a claim that every hardware/manual check passed; see each release's
notes for test limits. Windows packages are unsigned: SmartScreen or policy may warn; do not disable OS protections.

Earlier releases stay available on the [releases page](https://github.com/Ibert-Iam/threat-atlas/releases): screensaver
0.9.0, 0.8.1, 0.8.0, 0.4.8, 0.4.5 and 0.4.0 (the first, unsigned release), and AtlasSOC Desktop 0.9.0, 0.8.0 and 0.7.0. Release and version handling:
[docs/RELEASING.md](docs/RELEASING.md); change history: [CHANGELOG.md](CHANGELOG.md); limits: [docs/QUALITY.md](docs/QUALITY.md).

## AtlasSOC Desktop 0.8.0 (earlier stable)

**AtlasSOC Desktop 0.8.0** (build 17) was the stable release before 0.9.0, for Windows x64 (unsigned) and macOS 14+ (Developer ID signed and notarised). It
keeps the 13 optional OSINT sources and adds a real **Settings → Updates** view: a daily check of the signed update
feed (Ed25519, offline recovery key with a delegated signer), channels Stable / Release Candidates / Betas, and a
clear result for every outcome. A failed check is never shown as "up to date".

Downloads happen only after a click. The installer or app is checked for exact size and SHA-256; on macOS it must
also carry the official Developer ID, notarization and a Gatekeeper pass. The Windows installer opens normally and
the macOS app is shown in Finder. Nothing installs silently. Windows builds remain unsigned: trusted Windows code
signing is not possible at present (paid certificate; open-source programmes declined), so SmartScreen or policy may
warn; do not disable OS protections.

The release also includes prompt feed-worker shutdown with slow DNS, smoother realtime arcs, time-zone labels on
their zone's meridian (the viewer's own zone shows the real local hour in gold, including daylight saving time),
corrected help links, webpki-roots 1.0.12 and tao 0.37.3, and a dependency audit in CI. [Release notes](docs/RELEASE-0.8.0-rc.2.md),
[what is still limited](docs/KNOWN-BUGS.md) and [update channels](docs/UPDATE-CHANNELS.md).

## AtlasSOC Desktop 0.8.0 release candidate 1 (previous)

**AtlasSOC Desktop 0.8.0-rc.1** (build 15) is a pre-release for Windows x64 (unsigned) and macOS 14+. It adds 13
optional OSINT sources next to the live map: known-exploited vulnerabilities (CISA KEV + FIRST EPSS), Tor exits,
SANS ISC / DShield most attacked ports, ransomware.live, Spamhaus DROP, abuse.ch SSLBL, Phishing.Database and Shodan
InternetDB (click-only) without an account; AlienVault OTX, abuse.ch URLhaus and ThreatFox, AbuseIPDB (click-only) and
SSLMate certificate watch with your own free key. Every source has a switch (off = no request); keys stay in the
macOS Keychain or Windows Credential Manager. All sources are non-commercial; click lookups send only the public
address you click.

[Release notes](docs/RELEASE-0.8.0-rc.1.md), [downloads](https://github.com/ibert-ai/threat-atlas/releases/tag/atlassoc-v0.8.0-rc.1),
[source guide](docs/OSINT-SOURCES.md), [privacy policy](PRIVACY.md) and [what is still limited](docs/KNOWN-BUGS.md).
It is superseded by AtlasSOC Desktop 0.8.0 (stable). Team Cymru ASN, MaxMind GeoLite2, RIPE RIS and
Windows code signing are not in this release.

## FAQ

Short answers on data, privacy, licence, signing, Linux and updates: [docs/FAQ.md](docs/FAQ.md).

## Known bugs

See [known bugs and limitations](docs/KNOWN-BUGS.md) for affected versions,
workarounds and testing gaps. Report reproducible issues through GitHub Issues;
follow the security policy for security concerns.

## Install

**Windows:** the 0.4.2-rc.1 MSI download is temporarily withdrawn while installation-path/integration behavior is investigated. The standalone Windows ZIP remains available for manual evaluation; a SCR executable defect is not established. See [Windows troubleshooting](docs/WINDOWS-INSTALLATION.md). The corrected all-users MSI is available in 0.4.5: use the MSI matching the release you downloaded. The corrected installer asks for administrator approval,
installs one 64-bit `ThreatAtlas.scr` into `System32` and adds a **Threat Atlas SOC** Start
Menu folder. Open **Set up Threat Atlas**, choose the saver, set the wait time,
and Apply. **Preview Threat Atlas** opens a normal window. No manual copying is required. For manual System32 copying, open the copying tool with **Run as administrator**; see the Windows guide.
Before uninstalling via Settings → Apps,
select another screen saver. The installer preserves idle, lock and password
settings. See [Windows setup](https://github.com/Ibert-Iam/threat-atlas-saver/blob/main/installer/INSTALL.txt) and [Windows installation troubleshooting](docs/WINDOWS-INSTALLATION.md), including missing Settings entries, downloaded-file Unblock and system-directory architecture.

**macOS:** extract the macOS ZIP, double-click `ThreatAtlasSOC.saver`, and install
for your user account. Quit and reopen System Settings, then open Wallpaper →
Screen Saver → Custom → Other → Show All and select **Threat Atlas SOC**. The ZIP
also contains **Threat Atlas SOC.app**, a windowed preview. The universal bundle
supports Intel and Apple Silicon. Keep bundles zipped when syncing through cloud
storage: changing bundle contents or metadata can invalidate signatures.
If an upgrade shows a blank **Threat Atlas** preview, check that you selected
**Threat Atlas SOC**, rather than the old 0.2 bundle. Older copies named
`ThreatAtlas.saver` may remain in both `~/Library/Screen Savers` and
`/Library/Screen Savers`; back them up before removing duplicates. The new bundle
uses a distinct class/identifier and includes screenshot thumbnails. Reopen
System Settings after installing. These historical packages predate the signed feed; see
Automatic updates below for 0.8.0 behaviour.

Current Windows packages are unsigned; the macOS packages since 0.4.8 are Developer ID
signed, notarized and stapled. Historical ad-hoc packages remain unchanged.
The signing process is described in [signing instructions](docs/SIGNING.md). Do not disable
OS security protections to run an untrusted download.

## Screensaver 0.4.x users: one-time manual upgrade

The 0.4.x screensaver updaters pin the old release URLs and cannot follow the signed feed. Install the current
screensaver **manually once**. Keep a working 0.4.x copy until the new saver has been
previewed and tested.

After that, on Windows the screensaver's settings window checks the signed feed when you open it and offers **Update**;
nothing installs without your approval. On macOS the screensaver's Options sheet does the same check; **Update**
downloads the file, verifies it against the signed feed and shows it in Finder, where you open it to install.

## Automatic updates

AtlasSOC Desktop 0.8.0 and later checks the signed update feed from **Settings → Updates** on Windows and macOS. The feed is a
pointer, not an authorisation: the app verifies its detached Ed25519 signature (offline recovery key with an expiring
delegated signing key), then the channel (Stable, Release Candidates or Betas), then the exact size and SHA-256 of the
download. On macOS it also requires Developer ID, notarization and Gatekeeper. A failed check keeps the installed
version and is never reported as up to date.

The check runs daily and on demand; it downloads only after a click. The Windows installer opens in its normal window,
and the macOS app is shown in Finder after verification. **Nothing installs silently.** Windows builds stay unsigned,
so SmartScreen or policy may warn; do not disable OS protections. See [update channels](docs/UPDATE-CHANNELS.md) and
[release requirements](docs/UPDATES.md).

## Data and privacy

The telemetry runtime connects to GreyNoise's public threat-map WebSocket,
`wss://threat-map-api.greynoise.io/ws`, using certificate-validated TLS. GreyNoise
receives your IP address and normal connection metadata. No analytics or observed
IP-address scanning is added. See [GreyNoise's privacy policy](https://www.greynoise.io/privacy-policy).
This independent project is not endorsed by GreyNoise.

The feed supplies no event IDs or event timestamps. Times are local UTC receipt
times; counters are received records, not unique attacks. Routes are a bounded
visual sample and expire after six seconds. LIVE means a valid record arrived
within ten seconds. Stale/offline feeds are labelled and reconnect with backoff.
This viewer cannot verify provider event age or authenticity. Availability and
schema may change. Review the provider's terms before redistributing or using
its feed commercially; the MIT license covers this project's code, not telemetry.

**Your own API keys (optional).** Some data sources need a free key of your own. The
[key guide](docs/OSINT-API-KEYS.md) shows how to get and add one. If you want help
with the steps, it also contains a [copy-and-paste prompt for any AI assistant](docs/OSINT-API-KEYS.md#ai-guide),
with a plain list of [what the prompt does and does not do](docs/OSINT-API-KEYS.md#ai-guide-limits).
Never paste a key into a chat.

## Build and check

Install Python 3.9+ and current stable Rust. macOS requires Xcode Command Line Tools; Windows
requires MSVC C++ Build Tools and the Windows SDK.

```sh
python3 scripts/version.py --check
cargo fmt --all --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo install cargo-audit --version 0.22.2 --locked
cargo audit --deny warnings
bash scripts/build-linux-soc.sh   # AtlasSOC Linux preview
```

The screensaver (`.scr`, `.saver`, MSI, Linux preview) builds in
[threat-atlas-saver](https://github.com/Ibert-Iam/threat-atlas-saver) and AtlasSOC Web in
[atlassoc-web](https://github.com/Ibert-Iam/atlassoc-web); both pin `threat-atlas-core` to a commit on `main` here.
AtlasSOC for Windows builds with `scripts/build-windows-soc.ps1` (workflow `windows-soc.yml`).

GitHub Actions runs the quality checks and builds AtlasSOC on Linux and Windows. Workflows use read-only
repository permissions and pinned action commits. Releases are made by the publisher from exact-commit CI
artifacts (docs/RELEASING.md).
Release signing is deliberately separate
from untrusted pull-request builds. Enable GitHub private vulnerability reporting
and branch protection after creating the repository.

`cargo run --release --locked -p threat-atlas-core --example verify_live -- audit-run`
checks the external feed for increasing records and changed payloads, producing
frames and JSON. It needs network access and is not an offline CI test.

[Quality review and limitations](docs/QUALITY.md) · [Security policy](SECURITY.md)

## Support the project

Threat Atlas is free and runs without profit. If you want to help cover
code-signing certificates and licences, you can leave a voluntary tip on
[Ko-fi](https://ko-fi.com/threatatlas). Tips give no extra features, support or
rights, and are not required to use the software. All money goes back into the
project; see [where the money goes](docs/SUPPORT.md).

## License

Source: MIT. Bundled JetBrains Mono: SIL OFL; see `assets/FONT-LICENSE.txt`.
Natural Earth land outlines are public domain. See `assets/ATTRIBUTION.md`.
Third-party Rust crates retain their own licenses. Provider content is not MIT.

## Country map and Linux development

[Country borders and observation shading](docs/COUNTRY-MAP.md) and the [screensaver-family Linux windowed preview](docs/LINUX.md) are included in the published source. Linux remains a windowed application, not native idle/lock-screen integration. The separate [AtlasSOC Desktop Linux preview](docs/ATLAS-SOC-LINUX.md) has its own release and limitations.
