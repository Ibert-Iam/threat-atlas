# FAQ

Short answers about Threat Atlas (screensaver 0.8.1, AtlasSOC Desktop 0.8.0). The authoritative text is in [PRIVACY.md](../PRIVACY.md) and the [README](../README.md).

## Is this really live?

It shows received observations from the GreyNoise public threat-map feed. They are observations, not confirmed attacks.

## Do you track me?

The web preview sets no cookies, uses no storage and has no analytics. The browser connects directly to GreyNoise; GreyNoise sees your IP.

## Licence?

MIT. The source is in `Ibert-Iam/threat-atlas`.

## Why is the Windows installer unsigned?

The Windows installer is not code-signed. Every release publishes SHA-256 checksums (`ThreatAtlas-v<version>-SHA256SUMS.txt`) so you can verify the download, and Windows SmartScreen may warn before you run it. macOS is Developer ID signed and notarized.

## Linux?

A windowed preview, without idle or lock-screen integration.

## Cloudflare Radar?

Not in the public build; no Radar data is shown. The desktop app has optional OSINT cards, but the public release does not include Radar.

## How is this different from vendor maps?

No account, no vendor dashboard, no claim that every dot is an attack; it is a small open-source view.

## Does it probe the addresses?

No. It never resolves, scans or connects to displayed addresses.

## Which version?

Screensaver 0.8.1 build 20; AtlasSOC Desktop 0.8.0 build 17; web preview is beta.

## Updates?

Both screensavers check the signed feed when you open their settings and only install with your approval; on macOS the update is downloaded, verified and shown in Finder for you to open. The feed and every release stay in `Ibert-Iam/threat-atlas`.
