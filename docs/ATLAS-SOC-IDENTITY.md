# AtlasSOC product mark — Threat Atlas logo

Robert decided on 3 Dec 2026: AtlasSOC uses the Threat Atlas logo, not the Sentinel icon. The mark is the Threat Atlas globe. On a dark surface it is the ice-blue globe with the mint arc. On a light surface it is the same globe in ink. The README follows the page: ink when the page is light, ice when the page is dark. This is the product mark for the next version. It is not release approval.

## Instructions for implementation agents

- **CL / macOS:** use the exact checked-in `assets/brand/ta/dark/ThreatAtlas.icns` in the standalone app's `Contents/Resources` and set `CFBundleIconFile` to `AtlasSOC.icns` before signing. Add the resource through the build, not by patching a previously signed release. Re-sign only newly built development artifacts. Verify both app architectures, bundle resource/hash and signature, then Finder/Dock appearance at the next coordinated launch. Do not start another telemetry worker to check an icon.
- **Billy / Windows:** embed `assets/brand/ta/dark/ThreatAtlas.ico` in the standalone EXE and use the same file for the installer (`installer/AtlasSOC.iss`). The ICO holds 16, 20, 24, 30, 32, 36, 40, 48, 64, 96, 128 and 256 px. The Windows package manifest records that file as `ta_ico_sha256`. The smoke check records `icon_loaded`. Check title bar, taskbar, Alt-Tab, Explorer, shortcut and uninstall icon identity at relevant DPI and theme settings. Use the installer scope and shortcut rules in [ATLAS-SOC-INSTALLER.md](ATLAS-SOC-INSTALLER.md). If the source or package changes, revalidate that candidate. Do not reuse old Sentinel evidence.
- **MAC:** reviews the look. Report exact source, version and package hashes and limits. This document does not grant merge, tag, release or publication.
- **Linux:** `scripts/build-linux-soc.sh` copies `assets/brand/ta/dark/ta-globe-plate.svg` to `atlassoc.svg` beside `linux/atlassoc.desktop`. The screensaver icon `linux/threat-atlas.svg` and the macOS thumbnails are in threat-atlas-saver. The Linux preview does not set a window icon.

This document governs the product mark and the installer icon only. It does not change the SOC map, and it does not weaken release, telemetry, TLS, consent, credential or platform-scope rules. Leave existing releases as they are. Do not patch a public package in place.

## Visual layout

Use the Threat Atlas globe as one mark. On a dark surface use the ice globe and its mint arc. On a light surface use the ink globe. Do not redraw them. Alt text, where the logo is an image: `Threat Atlas`. In a compact Dock, taskbar or title bar, use the ice globe on the dark plate.

Product label: **AtlasSOC**. Publisher text: **Ibert Consulting**. In installer, About and docs, place the mark to the left of the product name, with `by Ibert Consulting` as secondary text. Do not shrink the publisher name into a small icon. The publisher text is not a claim of certificate signing.

## Asset provenance and verification

`assets/brand/ta/manifest.json` records SHA-256 hashes. The SVG files are the approved Threat Atlas symbols and the two full logos. The ice symbol is for a dark surface. The ink symbol is for a light surface, and it includes the same small dot as the ice symbol. Robert decided on 8 Dec 2026 that the app icons use a dark plate: the ice globe, not redrawn, on a `#08151E` rounded square. `ThreatAtlas.ico` holds that plate at 16, 20, 24, 30, 32, 36, 40, 48, 64, 96, 128 and 256 px. `ThreatAtlas.icns` holds the same plate in the Apple icon slots. The Linux AppDir icon is `ta-globe-plate.svg`. The transparent ice symbol stays `ta-globe.svg`. The macOS screensaver thumbnails in threat-atlas-saver are that ice globe on #08151E. The screensaver Linux icon there is the same plate at 128 by 128. The README header in this repo follows the page colour. Native Windows and Linux shell acceptance is still pending. Asset acceptance is not release acceptance.

## Reference guidance

- [Microsoft icon construction](https://learn.microsoft.com/en-us/windows/apps/design/iconography/app-icon-construction)
- [Apple iconset slots](https://developer.apple.com/library/archive/documentation/Xcode/Reference/xcode_ref-Asset_Catalog_Format/IconSetType.html)
- [Freedesktop icon theme specification](https://specifications.freedesktop.org/icon-theme/)
