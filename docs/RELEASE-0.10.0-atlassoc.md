# AtlasSOC Desktop 0.10.0 — Stable · Windows and macOS

Product 0.10.0, build 19. Released 1 January 2027. The screensaver stays at 0.9.0.

## Install

| File | For |
|---|---|
| `AtlasSOC-Setup-0.10.0-build19.exe` | Windows x64 installer: **Just me** (no administrator rights) or **Everyone**. Upgrades an earlier AtlasSOC in place. **Unsigned**: SmartScreen may warn; do not disable OS protections |
| `AtlasSOC-Windows-x64-v0.10.0-build19.zip` | Windows portable: extract to your own folder and run `AtlasSOC.exe`. Unsigned |
| `AtlasSOC-macOS-universal-v0.10.0-build19.zip` | macOS 14+ (Apple silicon and Intel): unzip and copy `AtlasSOC.app` to Applications. Developer ID signed (Robert Ibert, team 7NXP86HMVH), notarised by Apple and stapled |

## What is new

- **Threats layout:** the highest item of each source large on top, and a wall of widgets underneath. The live map is
  one of the widgets; hover and click on a country still work.
- **Overview layout:** six number tiles, the large map with countries and latest records, and a row of widgets.
- **Widgets you read at a glance:** rings, tiles, bubbles and bars. The larger the number, the larger the shape. Red is
  used only for malicious records.
- Choose the layout in the toolbar on macOS, or with a right-click or the L key on Windows. Classic stays the default.

The widgets use the optional sources you turn on yourself: CISA KEV with EPSS, SANS ISC, ransomware.live, ThreatFox and
AlienVault OTX. ThreatFox and OTX need your own free keys. A widget whose source is off is left out, and the header says
how many are off. No source is turned on by this update.

## What is corrected

- **Ransomware period:** the card said "last 30 days", but the provider's free list holds only its latest incidents,
  often a few days. It now names the real period, for example "since 28 Dec". The counts are the groups' own claims.
- **AlienVault OTX:** the card said "24 H", but after the first request it counted only the time since the previous one.
  It now looks back 24 hours. On very busy days the new widget says that it covers only part of them.
- New EPSS scores are used every day, also when CISA does not change its list.
- In the new layouts, figures that have not been updated for a while say "old data".

## Checksums

Compare each download with `AtlasSOC-v0.10.0-SHA256SUMS.txt` on the release page before running it.

## Limits

- Automated checks passed on Windows, macOS and Linux, including install and upgrade of the Windows package. The new
  layouts were also drawn from live public data.
- **Not tested:** the new layouts on a physical Windows PC, a long run with the new layouts, real ThreatFox and OTX
  keys in the new widgets, a second display on Windows, and Intel Mac hardware.
- The Linux preview does not have the new layouts, because it has no optional sources.

See [known bugs](KNOWN-BUGS.md).

## Credits and sources

GreyNoise's public threat-map feed supplies received observations and classifications; records are not unique attacks.
Cloudflare Radar supplies past-day aggregates. Optional sources keep their [attributions](OSINT-ATTRIBUTION.md).
Third-party notices and font licences are in [THIRD-PARTY-NOTICES.txt](../THIRD-PARTY-NOTICES.txt).
