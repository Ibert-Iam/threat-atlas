# AtlasSOC Desktop 0.10.0 — user guide

AtlasSOC Desktop 0.10.0 (build 19) is the standalone SOC view for Windows x64 and macOS 14+ (Apple silicon and Intel). It is separate from the Threat Atlas screensaver. The screensaver has its own 0.10.0 release, and there is a separate [Linux preview](ATLAS-SOC-LINUX.md) of AtlasSOC 0.10.0.

## What it does

AtlasSOC shows received observations from GreyNoise's public threat-map feed on a world map. Records are received observations, not confirmed attacks or unique incidents. The app shows country focus and inspection, severity filters, a recent-observations view and optional Cloudflare Radar past-day aggregates. It does not probe, resolve or connect to addresses taken from threat data.

Choose the view from the toolbar on macOS, or with a right-click or the L key on Windows:

- **Classic** is the default view.
- **Dashboard** is the earlier layout.
- **Overview** has six number tiles, the large map with countries and latest records, and a row of widgets.
- **Threats** puts the highest item of each source large on top, with a wall of widgets below; the live map is one widget. Hover and click on a country still work.
- **Globe** is an optional slowly rotating globe with its far side beside it. It is off by default and the selected view is remembered between starts. Click, hover and country focus work on the flat map only.

The widgets use the optional sources you switch on yourself: CISA KEV with EPSS, SANS ISC, ransomware.live, ThreatFox and AlienVault OTX. ThreatFox and OTX need your own free keys. A widget whose source is off is left out, and the header says how many are off. This update turns no source on.

## Install

| File | Use |
|---|---|
| `AtlasSOC-Setup-0.10.0-build19.exe` | Windows x64 installer. Choose **Just me** (no administrator rights) or **Everyone**. It upgrades an earlier AtlasSOC in place. The package is unsigned; SmartScreen or policy may warn. Do not disable OS protections. |
| `AtlasSOC-Windows-x64-v0.10.0-build19.zip` | Windows portable package. Extract to a folder you own and run `AtlasSOC.exe`. Unsigned. |
| `AtlasSOC-macOS-universal-v0.10.0-build19.zip` | macOS 14+ (Apple silicon and Intel). Unzip and copy `AtlasSOC.app` to Applications. Developer ID signed (Robert Ibert, team 7NXP86HMVH), notarised by Apple and stapled. |

Compare each download with `AtlasSOC-v0.10.0-SHA256SUMS.txt` on the release page before running it. The Windows installer is separate from the screensaver installers.

## First start, consent and keys

The base view needs no account, cookies or API key. Before the GreyNoise worker starts, accept the displayed version/build and terms notice. If you decline, the app exits. A changed build or reviewed terms requires acceptance again.

Optional Cloudflare Radar country values need a user-supplied Radar Read token and acceptance of the Cloudflare Radar notice/CC BY-NC 4.0 terms for this exact version/build. The token is stored in macOS Keychain or Windows Credential Manager, never in an AtlasSOC file, and is sent only to `api.cloudflare.com`. Radar is aggregated past-day data, not individual live events; requests are limited to at most one every 15 minutes.

Optional OSINT sources use their own switches. A source that is off makes no request. Keyless sources need no account; keyed sources use your own key, stored in the operating system credential store and sent only to that provider. Click-only lookups run only after you explicitly choose that address. See [docs/OSINT-SOURCES.md](OSINT-SOURCES.md) for each source, its licence and its limits.

AtlasSOC stores settings, consent and source cache locally (`%LOCALAPPDATA%\ThreatAtlasSOC` on Windows or Application Support on macOS). They are not uploaded. Removing the app does not necessarily remove the data folder; removing the folder clears it. The full data flow is in [PRIVACY.md](../PRIVACY.md).

## Look up an address (Shodan InternetDB, Windows)

1. Switch on Shodan InternetDB in the sources menu, and copy one public IPv4 or IPv6 address.
2. Right-click in AtlasSOC and choose **Look up IP from clipboard (Shodan InternetDB)...**.
3. Check the address and select **Yes**. Shodan then receives that address and your own public IP address. **No** cancels.
4. After a few seconds, choose **Show last InternetDB result**.

An empty result only means that Shodan has no information about the address. Answers can be old and are kept locally for up to 24 hours. The free lookup is for non-commercial use and needs no account.

## What changed in 0.10.0

- New **Threats** and **Overview** layouts; Classic remains the default.
- Widgets show rings, tiles, bubbles and bars. Red is used only for malicious records.
- The ransomware card now names its real period instead of saying "last 30 days"; its counts are the groups' own claims.
- AlienVault OTX looks back 24 hours instead of counting only time since the previous request. On very busy days the widget says it covers only part of them.
- New EPSS scores are used daily, even when CISA does not change its list.
- Figures in the new layouts that have not been updated for a while say "old data".

## Known limits

Automated checks passed on Windows, macOS and Linux, including install and upgrade of the Windows package. The new layouts were drawn from live public data. **Not tested:** the new layouts on a physical Windows PC, a long run with the new layouts, real ThreatFox and OTX keys in the new widgets, a second display on Windows, and Intel Mac hardware.

Windows packages are unsigned. macOS packages are Developer ID signed and notarised, but organisational policy may still restrict them. The screensaver and AtlasSOC are separate products and are installed separately. See [docs/KNOWN-BUGS.md](KNOWN-BUGS.md) for the exact tested and untested limits.

## Updates and rollback

On Windows and macOS, **Settings → Updates** checks the signed update feed once a day and on demand. It offers Stable, Release Candidate and Beta channels. The check verifies the feed signature and channel, then the download's exact size and SHA-256; on macOS it also requires Developer ID, notarisation and a Gatekeeper pass. Nothing installs without your click. A failed check keeps the installed version and is never reported as up to date.

To roll back, keep a copy of the previous working package and replace only the app folder or bundle. Settings and credential-store data may remain; remove them separately only if you intend to. The screensaver's signed updater is a separate product and does not install AtlasSOC.

## Linux 0.10.0 preview

The separate Linux x86_64 preview is also version 0.10.0 (build 19). It has the Classic and Dashboard layouts and the globe (G key), but not Overview or Threats, Cloudflare Radar, the optional sources, saved settings or an update check. It is a window, not a screensaver or lock screen. See [ATLAS-SOC-LINUX.md](ATLAS-SOC-LINUX.md).

## More information

- Release notes: [docs/RELEASE-0.10.0-atlassoc.md](RELEASE-0.10.0-atlassoc.md)
- Known bugs and limits: [docs/KNOWN-BUGS.md](KNOWN-BUGS.md)
- Optional sources: [docs/OSINT-SOURCES.md](OSINT-SOURCES.md)
- Privacy: [PRIVACY.md](../PRIVACY.md)
- Main README and download links: [README.md](../README.md)

Report a reproducible problem with the exact version/build, operating system, steps and redacted logs. Never attach tokens or raw private telemetry.
