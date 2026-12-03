# AtlasSOC product mark — Threat Atlas logo

Robert decided on 3 Dec 2026: AtlasSOC uses the Threat Atlas logo (Logo Pack 1.0), not the Sentinel icon. Dark is the default. Use the light files only on a light surface. This is the product mark for the next version. It is not release approval.

## Instructions for implementation agents

- **CL / macOS:** use the exact checked-in `assets/brand/ta/dark/ThreatAtlas.icns` in the standalone app's `Contents/Resources` and set `CFBundleIconFile` to `AtlasSOC.icns` before signing. Add the resource through the build, not by patching a previously signed release. Re-sign only newly built development artifacts. Verify both app architectures, bundle resource/hash and signature, then Finder/Dock appearance at the next coordinated launch. Do not start another telemetry worker to check an icon.
- **Billy / Windows:** embed `assets/brand/ta/dark/ThreatAtlas.ico` in the standalone EXE and use the same file for the installer (`installer/AtlasSOC.iss`). The ICO holds 16, 24, 32, 48, 64, 96, 128 and 256 px. Check title bar, taskbar, Alt-Tab, Explorer, shortcut and uninstall icon identity at relevant DPI and theme settings. Use the installer scope and shortcut rules in [ATLAS-SOC-INSTALLER.md](ATLAS-SOC-INSTALLER.md). If the source or package changes, revalidate that candidate. Do not reuse old Sentinel evidence.
- **MAC:** reviews the look. Report exact source, version and package hashes and limits. This document does not grant merge, tag, release or publication.
- **Linux:** the desktop icons are the dark TA globe, `linux/threat-atlas.svg` and the copy made by `scripts/build-linux-soc.sh`. The Linux preview does not set a window icon.

This document governs the product mark and the installer icon only. It does not change the SOC map, and it does not weaken release, telemetry, TLS, consent, credential or platform-scope rules. Leave existing releases as they are. Do not patch a public package in place.

## Visual layout

Use the TA monogram, the open globe and the three signal points as one mark. Do not redraw them. Alt text, where the logo is an image: `Threat Atlas Project - Open Source`. In a compact Dock, taskbar or title bar, use the globe alone.

Product label: **AtlasSOC**. Publisher text: **Ibert Consulting**. In installer, About and docs, place the mark to the left of the product name, with `by Ibert Consulting` as secondary text. Do not shrink the publisher name into a small icon. The publisher text is not a claim of certificate signing.

## Asset provenance and verification

`assets/brand/ta/manifest.json` records SHA-256 hashes. The SVG, ICNS, favicon and dark globe PNGs are Logo Pack 1.0 bytes. `ThreatAtlas.ico` is built from the dark globe PNGs at 16 through 256 px. The macOS screensaver thumbnails (`macos/thumbnail.png`, `macos/thumbnail@2x.png`) are that globe on `#08151E`. The README header is the light full logo, because the README page is a light surface. Native Windows and Linux shell acceptance is still pending. Asset acceptance is not release acceptance.

## Reference guidance

- [Microsoft icon construction](https://learn.microsoft.com/en-us/windows/apps/design/iconography/app-icon-construction)
- [Apple iconset slots](https://developer.apple.com/library/archive/documentation/Xcode/Reference/xcode_ref-Asset_Catalog_Format/IconSetType.html)
- [Freedesktop icon theme specification](https://specifications.freedesktop.org/icon-theme/)
