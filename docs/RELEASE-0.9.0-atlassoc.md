# AtlasSOC Desktop 0.9.0 — Candidate · Windows and macOS

Product 0.9.0, build 18. In preparation; release assets and update offers are pending.

## Install

Planned targets are Windows x64 and universal macOS 14+.
Exact release asset names and signing status will be recorded after packaging.
Current stable install instructions remain in the [README](../README.md).

## What changes

- Globe button, G key and View menu select a slowly rotating globe with the far side beside it.
  Globe view is off by default and its setting is remembered between starts. Click, hover and country focus work on the flat map only.
- Day/night shading and an optional gold city marker. The typed city is resolved offline and stored locally.
- Settings lets the Windows and macOS screensaver show all arcs or one country.
- "Keep the screen on" is off by default. While enabled for an active SOC window, it prevents the screensaver
  and its associated automatic lock. Manual locking remains available. On Windows, a covered window also
  counts; minimize or close the window to end this.
- Settings are remembered between starts. macOS also restores severity, motion, Cloudflare, hidden countries,
  globe, table view and fullscreen; Windows also restores globe and the window's display.
  Pause and a clicked country start cleared.
- macOS restores the toolbar after one Esc leaves fullscreen; Control-Command-F toggles fullscreen.
- Realtime arcs use the measured interval between batches for continuous playback.
- Minimum window sizes fit smaller screens; a waiting state replaces initial zero counters.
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

"Keep the screen on" prevents the screensaver and the lock associated with it. A company policy that locks
the computer after a period without input may still lock it. This company-policy case is **not tested**.

Checked on the candidate: Windows install, upgrade, globe view, remembered settings, "Keep the screen on" and a one-hour run without memory growth; macOS screensaver CPU in full screen (median 35.5 % of one core over about two hours, compared with about 44 % recorded for 0.8.1). Still open: the one-hour AtlasSOC run on macOS, Windows checks on a second display, and an uninstall leftover seen on one Windows PC (see known bugs).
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
