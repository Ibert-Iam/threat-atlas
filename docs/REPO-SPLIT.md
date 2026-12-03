# Repo split plan

Status: plan, phase 0. Owner: CL. Started 3 Dec 2026 on Robert's order ("start the repo split"), after #105 merged.

## Goal
Three repos instead of one, one shared version and tag scheme:

| Repo | Holds |
|---|---|
| `Ibert-Iam/threat-atlas` | `crates/core`, AtlasSOC desktop (Windows, macOS, Linux), installers, updater, signed feed (`update-feed` branch), **all releases** |
| `Ibert-Iam/threat-atlas-saver` | Screensaver hosts: Windows saver (`main.rs`, `saver_host.rs`, `saver_update.rs`, `windows.rs`), macOS saver (`macos/`), saver build scripts |
| `Ibert-Iam/atlassoc-web` | `crates/web`, `web/` (ibert.se/AtlasSOC), `scripts/build-web.sh` |

## Hard constraint: installed apps
Installed apps pin these URLs in code (`crates/core/src/update_feed.rs`, `update_ffi.rs`, `update_package.rs`, `crates/windows/src/soc_updates.rs`):

- feed: `https://raw.githubusercontent.com/Ibert-Iam/threat-atlas/update-feed/feed.json` (+ `.sig`)
- downloads: only `https://github.com/Ibert-Iam/threat-atlas/releases/download/<tag>/<name>`

So the feed and **every release, saver included, stay in `threat-atlas`**. The saver repo builds artifacts in CI; the publisher (CL) attaches them to a `threat-atlas` release and signs the feed as today. No updater URL changes in this split.

## Shared code and versions
- `threat-atlas-core` stays in `threat-atlas`. The other repos depend on it as a git dependency pinned to a commit on `main`: `threat-atlas-core = { git = "https://github.com/Ibert-Iam/threat-atlas", rev = "<sha>" }`. Tags need Robert's approval (AGENTS.md), so no tag is needed to bump core; bump `rev` + `cargo update -p threat-atlas-core` in a PR.
- One version number for all three (workspace `version`, today 0.8.0). Release tags keep today's names in `threat-atlas` (`atlassoc-vX`, `vX` for the saver). Release notes name the core commit each product was built from.
- Dependabot and `audit.yml` run in each repo.

## Phases (one PR each, AGENTS.md rules apply)
0. This plan (PR 207). New repos created **private and empty**; they go public only on Robert's OK.
1. In `threat-atlas`: split `crates/windows` into `crates/soc-windows` (bin `threat-atlas-soc`) and `crates/saver-windows` (saver `.scr`). No behaviour change; CI must build the same artifacts. Touches update code, so a second agent reviews.
2. Web out first (3 Dec 2026: `Ibert-Iam/atlassoc-web` created with history, core at `8a9f7e8`, CI green, wasm identical apart from crate-hash symbol names; removal from here follows after PR 208) (lowest risk, no updater): copy `crates/web` + `web/` + `scripts/build-web.sh` with history into `atlassoc-web` (`git filter-repo --path ...`), core as git dep, own CI. Remove from `threat-atlas` after the new CI is green and a test build matches the live page.
3. Saver out: same method for `crates/saver-windows`, `macos/`, saver scripts and docs. Saver CI uploads build artifacts; release jobs stay in `threat-atlas`.
4. Clean up `threat-atlas`: remove moved paths, update `build.yml`, `README.md`, `RELEASING.md`, `AGENTS.md` (repo list), board/project settings.

## Links that must keep working
ibert.se and the status page link to these `main` paths in `threat-atlas`; they stay here, and phase 4 must not move or rename them (checked 3 Dec 2026, all 200): `LICENSE`, `PRIVACY.md`, `README.md` (anchor `#install`), `docs/ATLAS-SOC-BETA.md`, `docs/ATLAS-SOC-LINUX.md`. Release, tag, issue and PR links are unaffected. Before phase 4 merges, re-run the link check over `ibert-ai/ibert-se`, `ibert-ai/threat-atlas-status-page` and the live pages.

## Out of scope
No change to feed format, signing, keys, release URLs or tag names. No publishing. Private projects stay private.

## Open for Robert
- Make `threat-atlas-saver` and `atlassoc-web` public (after phase 2/3), or keep private.
