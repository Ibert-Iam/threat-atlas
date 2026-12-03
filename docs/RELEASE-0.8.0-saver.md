# Threat Atlas screensaver 0.8.0 — Stable · Windows + Linux + macOS

Product 0.8.0, build 19. Stable release by the maintainer's decision of 27 November 2026 (no RC). It replaces 0.4.8 as
the latest stable.

## Included platforms

- Windows 10/11 x64: all-users MSI and portable ZIP. Unsigned.
- Linux x86_64: windowed preview archive (extract and run `AppRun`).
- macOS 12+ (Apple silicon and Intel): `ThreatAtlas-macOS-signed.zip`, signed with Developer ID (Robert Ibert, team
  7NXP86HMVH), notarized by Apple and stapled. Built on the maintainer's Mac from the same product code and attached
  after the automated Windows/Linux publication, with its own SHA-256 file.

This is the release note for the screensaver on the shared AtlasSOC saver core. Windows and macOS use the same view;
the macOS version runs inside Apple's screen-saver host.

## What changes

- The macOS screensaver now uses the shared saver core and the same SOC view as Windows.
- Optional OSINT cards appear when the corresponding source is enabled in AtlasSOC. Off still means no request.
- Windows reads the keys AtlasSOC saved in Credential Manager for enabled keyed sources. The macOS screensaver never
  reads the Keychain and never asks for an API key, so keyed sources stay off there.
- Cloudflare Radar and click-only lookups are not part of the screensaver.
- Screensaver attribution and privacy text are updated; see [SAVER-ATTRIBUTION.md](SAVER-ATTRIBUTION.md) and
  [PRIVACY.md](../PRIVACY.md).
- macOS: the full-screen saver draws every frame again, so arcs show (build 18 skipped hidden-window frames in full
  screen too). The System Settings preview still skips frames while hidden.
- The macOS package no longer builds or signs the old Swift updater (`ThreatAtlasUpdater`). The screensaver's signed-feed check is unchanged. Do not add a replacement updater in this package.

## Upgrading from 0.4.x — one time only

The 0.4.x updaters pin the old release URLs and cannot follow the new signed feed. Install the 0.8.0 package
**manually once**. After that, the Windows settings window and the macOS Options sheet check the signed feed when
opened and offer **Update** (macOS shows the verified file in Finder to open). Keep a working 0.4.x copy until the new saver has been previewed and tested in System
Settings or Screen Saver Settings.

## Already installed macOS update agent

An install that turned on automatic updates can still have `~/Library/LaunchAgents/dev.threatatlas.updater.plist`. That agent starts `~/Applications/Threat Atlas SOC.app/Contents/MacOS/ThreatAtlasUpdater`. This package does not contain that binary and does not remove the agent, so launchd fails the next time the agent runs. Unload it, then delete the plist:

```
launchctl bootout "gui/$(id -u)" "$HOME/Library/LaunchAgents/dev.threatatlas.updater.plist"
rm "$HOME/Library/LaunchAgents/dev.threatatlas.updater.plist"
```

## Limits

- macOS full screen at Retina size uses about half of one CPU core while shown; it stops when dismissed.
- The sandboxed screen-saver host may not see AtlasSOC's `settings.json`; optional sources then remain off.
- Windows packages remain unsigned; macOS signing/notarization is stated on the exact release asset.
- Source freshness and provider availability remain provider-dependent.
