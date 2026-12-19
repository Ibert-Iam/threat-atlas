# AtlasSOC Desktop 0.9.0 — Candidate · Windows and macOS

Product 0.9.0, build 18. In preparation; release assets and update offers are pending.

## Install

Planned targets are Windows x64 and universal macOS 14+.
Exact release asset names and signing status will be recorded after packaging.
Current stable install instructions remain in the [README](../README.md).

## What changes

- Globe button, G key and View menu select a slowly rotating globe with the far side beside it.
  Globe view is off at every start. Click, hover and country focus work on the flat map only.
- Day/night shading and an optional gold city marker. The typed city is resolved offline and stored locally.
- Settings lets the Windows and macOS screensaver show all arcs or one country.
- macOS restores the toolbar after one Esc leaves fullscreen; Control-Command-F toggles fullscreen.
- Realtime arcs use the measured interval between batches for continuous playback.
- Minimum window sizes adapt to small screens; a waiting state replaces initial zero counters.
- The app uses the Threat Atlas globe mark.
- Provider-key requests refuse redirects. Dependencies include serde_json 1.0.157 and rustls 0.23.49.

## Checksums

Release assets and their SHA-256 manifest are pending. Verify each downloaded package against the published
manifest before running it. Candidate source identity alone does not verify a downloaded package.

## Credits

GreyNoise public threat-map feed supplies received observations and classifications.
Provider availability and freshness vary. Third-party notices and font licences remain in
[THIRD-PARTY-NOTICES.txt](../THIRD-PARTY-NOTICES.txt).

## Limits

Windows globe, 0.9.0 CPU use and the candidate soak are **not tested**.
Final package signing, notarization, checksums and install/upgrade acceptance remain pending.
See [known bugs](KNOWN-BUGS.md#090-candidate).

## Release checks (delete before publishing)

- [ ] Verify final version, build, assets and signing state.
- [ ] Complete platform acceptance and record remaining limits.
- [ ] Attach and verify package checksums.
- [ ] Obtain release approval and synchronize the README release table.

Cloudflare Radar supplies past-day aggregates, separate from GreyNoise live observations.
Optional OSINT providers retain their [attributions](OSINT-ATTRIBUTION.md).
The separate Linux Desktop preview has its own feature and platform limits.
