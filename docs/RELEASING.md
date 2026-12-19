# Versions and releases

`version.json` is the authoritative release manifest. The official unsigned
release is 0.4.0, build 8. Stable status does not imply trusted signatures.
The current manifest is the screensaver 0.9.0 candidate, build 21, for Windows x64, the Linux preview and macOS;
it is not published. It is published only after exact-source automated checks, package validation and the owner's
approval. Until then 0.8.1, build 20 (3 December 2026), is the latest stable. Historical assets remain unchanged.

Feature-by-version history, the current planned release and the two public-release gates are in
[VERSION-FEATURES.md](VERSION-FEATURES.md). Those gates apply to every public release, not only the first
OSINT release.

The maintainer authorized unsigned publication on 29 October 2026. For 0.4.0,
the signing and manual acceptance gates below remain incomplete and must be
disclosed in release notes. All six automated checks must pass for the exact
published commit. Keep updater signature enforcement unchanged.

- `version`: numeric major.minor.patch shared by Rust, macOS and MSI. It must fit
  MSI limits (255.255.65535). Increase it for every new public installer version.
- `build`: monotonically increasing positive integer for macOS CFBundleVersion.
- `prerelease`: `beta.N` or `rc.N` for a preview, or JSON `null` for a stable
  release. The tag is derived as `v<version>-<prerelease>` or `v<version>`.

After editing the manifest, run `python3 scripts/version.py --write`, then
`python3 scripts/version.py --check`. Commit the manifest and generated Cargo,
lockfile, macOS and MSI metadata together. Workspace crates inherit the shared
Cargo version. Build/packaging scripts read the manifest; CI rejects stale metadata.
Update the release status and changelog at the same time. Re-running the sync is
idempotent. Historical release/evidence versions must remain unchanged.

A prerelease suffix is not supported by MSI ProductVersion. Do not ship several
public MSIs with different payloads under the same numeric version: changing only
`rc.N` or the Mac build number will not create a newer Windows upgrade. Advance the
numeric version as well when publishing another installer payload. The first
signed 1.0.0 installer will use a newer numeric version than these previews.

## Public-release gates (14 November 2026)

A public release is not published until both gates in [VERSION-FEATURES.md](VERSION-FEATURES.md) are met for the
exact code being released:

1. **Optimisation and hardening round, then new tests.** Baseline numbers, evidence-based optimisation, safety and
   best-practice checks, new tests after the optimisation (fuzz and property tests for every parser, soak where
   applicable), CI green on the exact commit and independent review.
2. **Documentation complete for every new feature.** User-facing description, source/licence/attribution/rate
   limits, `PRIVACY.md`, `THIRD-PARTY-NOTICES.txt`, known limits and unverified points, the version map,
   `CHANGELOG.md`, release notes, README and wishlist/bug statuses.

This gate applies to **all public releases**, not only the first OSINT release. Preparing or merging a version
does not authorize publication.

## Where the artifacts come from (repo split, 8 Dec 2026)

- **AtlasSOC** (Windows, macOS, Linux) and the shared core build here.
- **Screensaver** (Windows `.scr` and MSI, macOS `.saver` ZIP, Linux preview) builds in
  [threat-atlas-saver](https://github.com/Ibert-Iam/threat-atlas-saver), pinned to a core commit on `main` here.
  The publisher downloads the artifacts of that repo's green CI run for the exact release commit
  (`gh run download <run-id> -R Ibert-Iam/threat-atlas-saver`), checks the SHA-256 and attaches them to the release
  **here**. The saver repository creates no tag, release or feed entry.
- **AtlasSOC Web** builds in [atlassoc-web](https://github.com/Ibert-Iam/atlassoc-web) and is uploaded to ibert.se;
  it is not a desktop release.
- Release notes name the core commit and, for the saver, the saver-repo commit and CI run each product was built from.

## Publish checklist

1. Update manifest, sync metadata, changelog and release notes on a PR; confirm `VERSION-FEATURES.md` is current and both public-release gates are met.
2. Pass all required CI checks and perform platform acceptance, including the
   actual Mac Settings preview, idle/lock behavior and signed upgrade tests.
3. Build from the exact reviewed commit; sign and verify final artifacts as
   described in SIGNING.md. Keep signing credentials out of PR builds.
4. Create the derived tag and a GitHub release for that same commit. Mark it as
   a prerelease whenever `prerelease` is non-null. Never relabel a preview as a
   stable update or claim signing approval before it exists.
5. Upload matching Windows MSI, macOS ZIP, Linux preview archive, source archive and SHA-256 checksums.
   Include the source commit, product version, Mac build, signing/notarization
   status and known acceptance limits in the notes. Verify the public links.
6. **Update the signed feed** (publisher CL only, docs/UPDATE-CHANNELS.md section 4): run
   `python3 -I scripts/update_feed.py from-github --out feed.json --keep-from <current feed>`, then
   `python3 -I scripts/sign_feed.py feed.json --out-dir <dir>` on the publisher's Mac, which signs with the
   Keychain key and refuses anything the apps would reject. Publish `feed.json` and `feed.json.sig` together
   on the `update-feed` branch. A release is not "published" in the project's records until the feed points
   to it. Other agents never sign, edit or push the feed. If the script warns that the delegation expires
   soon, prepare the renewal for the owner the same day.

The updater accepts stable releases only. Its macOS asset name stays
`ThreatAtlas-macOS.zip`; Windows uses `ThreatAtlas-<version>-x64.msi`. Source and
Windows ZIP names include the derived tag. See UPDATES.md for signature/key rules.
Do not overwrite old release assets with new payloads under an old tag/version.
Keep previous downloads available and publish a new preview when the checks pass.

The current manual publication job is restricted to v0.8.1 and creates the
Windows + Linux stable release as latest. AtlasSOC releases share this repository:
always create them with `--latest=false`, because the screensaver updaters read
`releases/latest`. Preparing or merging
the version does not authorize publication. Review its exact tag guard, release
notes, prerelease flag and acceptance evidence before manually dispatching it.

## Known bugs in every release

Include a **Known bugs** section for the exact release version and platforms.
List confirmed defects, affected versions, issue links and workarounds; identify
unverified reports and incomplete acceptance separately. Update
[KNOWN-BUGS.md](KNOWN-BUGS.md) when a fix is verified and name its first released
version. Do not describe a candidate fix as available in an older download.

## OS-by-OS beta publication —4 November2026
Robert directs each OS to ship its next beta after applicable checks pass,without waiting for another OS. A release may initially contain only one platform. List included/excluded assets and exact commit/version/test limits explicitly. Add a platform only from the same tagged source with matching metadata and accepted evidence;otherwise use a new version/tag rather than changing source of an existing release. Preserve historical binaries and signing/update restrictions. Old manual workflow remains guarded for0.4.2 and must not be used for this new release;MAC handles reviewed platform-specific publication.

## Stable decision — 4 November 2026

Robert authorizes Windows/Linux stable0.4.5/build13 from the approved0.4.4RC implementation after final exact-source checks. The numeric version advances for new MSI payload identity;prerelease=null. macOS is excluded while Gatekeeper trust is unresolved. Unsigned publication and disclosed manual/hardware test limits remain explicitly accepted;stable status does not manufacture missing results or weaken updater signing enforcement. The earlier prerelease-only checklist applies to previews;this scoped owner decision authorizes this stable publication.

## Stable decision — 11 November 2026

Robert (owner) orders the stable release now instead of Friday 13 November: screensaver 0.4.8/build 16 and AtlasSOC Desktop 0.7.0/build 13, built from main after the Seeker theme merge (not selectable in release builds). The screensaver's numeric version advances from 0.4.7-rc.1 for MSI payload identity; prerelease=null for both. Windows stays unsigned; macOS packages are Developer ID signed and notarized. Disclosed hardware/manual test limits remain accepted and are listed in the release notes; stable status does not manufacture missing results.
