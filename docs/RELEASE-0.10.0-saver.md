# Threat Atlas screensaver 0.10.0 — Stable · Windows, macOS and Linux preview

Product 0.10.0, build 22. Released 1 January 2027.

## Install

| File | For |
|---|---|
| `ThreatAtlas-0.10.0-x64.msi` | Windows 10/11 x64, all users. **Unsigned**: SmartScreen may warn; do not disable OS protections |
| `ThreatAtlas-Windows-v0.10.0.zip` | Windows portable. Unsigned |
| `ThreatAtlas-macOS-signed.zip` | macOS 12+ (Apple silicon and Intel). Developer ID signed (Robert Ibert, team 7NXP86HMVH), notarised by Apple and stapled |
| `ThreatAtlas-Linux-0.10.0-x86_64.tar.gz` | Linux x86_64 windowed preview: extract and run `AppRun` |

## What changes

- The screensaver and AtlasSOC Desktop now have the same version number and the same shared code.
- Corrected source cards, for sources you turned on yourself in AtlasSOC:
  - Ransomware counts name the period they cover. The card said "last 30 days", but the provider's free list often covers
    only a few days.
  - The AlienVault OTX card (Windows only, with your own key) looks back 24 hours, or says that it covers part of them. It counted only the time since the
    previous request.
  - New EPSS scores are used every day, also on days when CISA does not change its list.
- The withdrawn `field-offset` 0.3.6 and the linter remark named in the 0.9.0 notes are gone.
- The picture is the same as in 0.9.0. The new AtlasSOC layouts Overview and Threats are not part of the screensaver.

## Checksums

Compare each download with `ThreatAtlas-v0.10.0-SHA256SUMS.txt` on the release page before
running it.

## Credits

GreyNoise public threat-map feed supplies received observations and classifications.
Provider availability and freshness vary. Third-party notices and font licences remain in
[THIRD-PARTY-NOTICES.txt](../THIRD-PARTY-NOTICES.txt).

## Limits

Automated checks passed on Windows, macOS and Linux, including install, upgrade and uninstall of the Windows package.
**Not tested for 0.10.0:** the package on a physical Windows PC, a long run, the in-app update from 0.9.0, Windows with a
second display, and Intel Mac hardware. The one-hour Windows run and the macOS measurements were made with 0.9.0.
See [known bugs](KNOWN-BUGS.md).

## Sources

Optional OSINT sources retain their [attributions](SAVER-ATTRIBUTION.md).
Cloudflare Radar and click-only lookups remain outside the saver.
Linux is a windowed preview with separate integration limits.
