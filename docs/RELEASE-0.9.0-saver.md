# Threat Atlas screensaver 0.9.0 — Candidate · Windows, macOS and Linux preview

Product 0.9.0, build 21. In preparation; release assets and update offers are pending.

## Install

Planned targets are Windows 10/11 x64, macOS 12+ universal and the Linux x86_64 windowed preview.
Exact release asset names and signing status will be recorded after packaging.
Current stable install instructions remain in the [README](../README.md#quick-start).

## What changes

- Replaces automatic country rotation (every 20 seconds in 0.8.1) with all arcs or one country chosen in
  AtlasSOC Settings. Windows two-screen panorama, small preview and classic view show all arcs.
- The legend reads "FOCUS: ATLAS SETTINGS".
- Day/night shading and an optional gold marker for the city typed in AtlasSOC. City lookup is offline.
- macOS sends sRGB frames and their colour profile to the graphics chip for display colour conversion.
- macOS: lower CPU use in full screen, about 35.5 % of one core (median over about two hours) against about 44 % recorded
  for 0.8.1, because the colour conversion moved to the graphics chip.
- Provider-key requests refuse redirects.
- Dependency updates include serde_json 1.0.157 and rustls 0.23.49.

## Checksums

Release assets and their SHA-256 manifest are pending. Verify each downloaded package against the published
manifest before running it. Candidate source identity alone does not verify a downloaded package.

## Credits

GreyNoise public threat-map feed supplies received observations and classifications.
Provider availability and freshness vary. Third-party notices and font licences remain in
[THIRD-PARTY-NOTICES.txt](../THIRD-PARTY-NOTICES.txt).

## Limits

Checked on the candidate: Windows install, upgrade, globe view, remembered settings, "Keep the screen on" and a one-hour run without memory growth; macOS screensaver CPU in full screen (median 35.5 % of one core over about two hours, compared with about 44 % recorded for 0.8.1). Still open: the one-hour AtlasSOC run on macOS, Windows checks on a second display, and an uninstall leftover seen on one Windows PC (see known bugs).
Final package signing, notarization, checksums and install/upgrade acceptance remain pending.
See [known bugs](KNOWN-BUGS.md#090-candidate).

## Release checks (delete before publishing)

- [ ] Verify final version, build, assets and signing state.
- [ ] Complete platform acceptance and record remaining limits.
- [ ] Attach and verify package checksums.
- [ ] Obtain release approval and synchronize the README release table.

Optional OSINT sources retain their [attributions](SAVER-ATTRIBUTION.md).
Cloudflare Radar and click-only lookups remain outside the saver.
Linux is a windowed preview with separate integration limits.
