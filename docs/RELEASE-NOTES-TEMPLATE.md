# Release notes template

Copy this file to `docs/RELEASE-<version>-<product>.md`, fill every section, delete the hints. Keep it short and
factual: no claim a test or the release assets do not back. Launch plan Task 1030, item 0.3.

---

# Threat Atlas <screensaver | AtlasSOC Desktop> <version> — <Stable | Beta> · <platforms>

Product <version>, build <n>. One or two sentences: what kind of release this is and who is offered it
(signed-feed update from which versions, or a manual install).

## Install

One line per OS, naming the exact asset (as attached to the release):

- Windows 10/11 x64: `<asset>.msi` (unsigned; SmartScreen may warn). Hint: first step after installing.
- macOS <min version>: `<asset>.zip` (Developer ID signed, notarised; state it only if this asset is).
- Linux x86_64: `<asset>.tar.gz`, windowed preview.

## What changes

- User-visible change first, with a number when there is one (measured, with the machine named).
- Security-review findings fixed, with their severity.
- Anything removed or changed in behaviour.

## Checksums

Every asset's SHA-256 is in `ThreatAtlas-v<version>-SHA256SUMS.txt` (macOS also in its own file). Verify before
running: `shasum -a 256 -c <file>`.

## Credits

- Data: GreyNoise public threat-map feed (received observations, not confirmed attacks); any OSINT source this
  release adds, with its attribution line from `docs/OSINT-ATTRIBUTION.md`.
- Third-party code or fonts added: name and licence (`THIRD-PARTY-NOTICES.txt` updated).
- Contributors and reporters, by the name they chose.

## Limits

- Platform and signing limits that still apply.
- Known bugs: link `docs/KNOWN-BUGS.md`.
- Source freshness and provider availability remain provider-dependent.

## Release checks (delete before publishing)

- [ ] Version, build and date match `version.json` and the README release table.
- [ ] README quick start and FAQ name the new assets.
- [ ] `PRIVACY.md` updated if network behaviour changed.
- [ ] Checksum files attached and verified after upload.
