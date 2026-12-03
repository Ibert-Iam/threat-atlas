# Threat Atlas screensaver 0.8.1 — Stable · Windows + Linux + macOS

Product 0.8.1, build 20. A small follow-up to 0.8.0. Installs that already run 0.8.0 are offered it in the
screensaver settings (signed feed); 0.4.x installs need one manual install, as described for 0.8.0.

## Included platforms

- Windows 10/11 x64: all-users MSI and portable ZIP. Unsigned.
- Linux x86_64: windowed preview archive (extract and run `AppRun`).
- macOS 12+ (Apple silicon and Intel): `ThreatAtlas-macOS-signed.zip`, signed with Developer ID (Robert Ibert, team
  7NXP86HMVH), notarized by Apple and stapled. Built on the maintainer's Mac from the same product code and attached
  after the automated Windows/Linux publication, with its own SHA-256 file.

## What changes

- macOS: much lower CPU use in full screen. Each frame is handed to the display in the display's own colour space and
  scaled by Core Animation, so macOS no longer colour-matches every frame on the CPU. On an M1, about 44 % of one core
  instead of 64-74 % (0.8.0).
- The update-state file is read with a size limit before it is parsed (security review, low severity).
- Windows: the display-mode setting file is read with a 64-byte limit; anything else means Standard (security review,
  low severity).

## Limits

- Windows packages remain unsigned; macOS signing/notarization is stated on the exact release asset.
- The macOS full-screen saver still draws 20 frames per second while shown; it stops when dismissed or when the
  display sleeps.
- Source freshness and provider availability remain provider-dependent.
