# Automatic updates

The next signed release includes optional per-user updates. Existing unsigned
Unsigned 0.3 previews and official 0.4.0 need one final manual install of that signed release to establish
publisher trust and install the updater. No release has been signed by this change.

## Behavior

Windows installs the updater with the MSI. Start Menu shortcuts enable, disable,
or check updates. Enabling registers a limited, interactive-user Scheduled Task
at noon daily, with missed runs caught up when the user next signs in. No password,
elevation or execution-policy bypass is used. Managed execution policies may
require signing the PowerShell script as well as the SCR and MSI.

macOS no longer ships that Swift helper or the preview menu that installed it.
The package does not contain `ThreatAtlasUpdater` and does not install a LaunchAgent.
The screensaver's signed-feed check, opened from the Options sheet, is unchanged.

Windows uses the fixed public `ibert-ai/threat-atlas` GitHub latest-stable-release API,
HTTPS, strict three-part versions, and rejects prereleases and downgrades. Failed
checks leave the current installation in place. Windows defers when ThreatAtlas
runs, so an update may wait for a later daily check. No lock, idle or password
preferences are changed and no process is forcibly terminated. Windows uses MSI
transaction rollback.

## Release contract and trust

- Publish stable tags `vMAJOR.MINOR.PATCH` only after quality and installer checks.
- Windows asset: `ThreatAtlas-MAJOR.MINOR.PATCH-x64.msi`. Sign SCR and MSI using
  the same trusted signing key; timestamp signatures. The updater requires valid
  Authenticode signatures and pins the installed SCR's signing public key.
  A changed signing key requires a manual trusted upgrade, even when the publisher
  name stays the same. Update MSI ProductVersion and DocsVersion every release;
  keep the UpgradeCode.
- Mac asset: `ThreatAtlas-macOS.zip`, containing `ThreatAtlasSOC.saver` and
  `Threat Atlas SOC.app`. The app does not embed `ThreatAtlasUpdater`. Both bundle
  versions must match the release tag. Sign nested components before the app using
  a Developer ID Application identity; notarize and staple the app before packaging.
  Keep the saver bundle identifier stable. A Team ID change requires a manual trusted upgrade.
- GitHub API metadata/checksums alone never authorize installation. Unsigned,
  ad-hoc-signed, wrong-publisher or rejected artifacts fail closed. Never disable
  these checks to ship a preview. CI artifacts are not update sources.

## Status and removal

Windows: `%LOCALAPPDATA%\ThreatAtlas\update-status.txt`. The all-users MSI does not install the updater or its Start Menu items: the updater runs per-user and cannot replace a per-machine install, so Windows automatic updates need a redesign before a signed release. Use **Disable automatic
updates** before uninstalling. If omitted, the orphaned task removes itself at
its next run when it finds the saver absent.

macOS: the preview menu no longer enables or disables updates. An older install
that did enable them can still have `~/Library/LaunchAgents/dev.threatatlas.updater.plist`
pointing at `~/Applications/Threat Atlas SOC.app/Contents/MacOS/ThreatAtlasUpdater`.
This package does not contain that binary and does not remove the agent. Unload it
with `launchctl bootout`, then delete the plist. `~/Library/Logs/ThreatAtlas-update.log`
may remain from the old helper. Removing the agent does not remove the installed app or saver.

## Required release validation

In addition to compile/parser/version tests, test a signed N → N+1 upgrade on a
clean Windows user and Intel/Apple Silicon Mac. On macOS, confirm the package contains
no `ThreatAtlasUpdater`. Verify enabled/disabled scheduling,
existing saver selection and password settings, active saver deferral, offline
retry, unchanged-version no-op, rejected unsigned/wrong-signer/older/prerelease
artifacts, interrupted download, failed install rollback, and uninstall cleanup.
These end-to-end signed tests require signing credentials and two signed versions;
unsigned CI does not demonstrate that automatic installation works end to end.
