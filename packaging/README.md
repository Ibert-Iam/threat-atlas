# Packaging drafts (not submitted)

Drafts for one-command installs. Nothing here is published; submitting to winget-pkgs or a Homebrew tap needs the owner's yes (Task 1030, step 1.1/1.2).

- `winget/`: manifests for `IbertConsulting.ThreatAtlas` 0.10.0 (schema 1.6.0). Hash taken from the v0.8.1 release asset and re-checked after download. Before submitting: run `winget validate` and the winget-pkgs sandbox test on Windows (not possible on the Mac lane). The 0.10.0 MSI hashes match the release checksum. The `ProductCode` is not yet extracted from this MSI; winget-pkgs may ask for it, so add it before submission. `winget validate` and the sandbox test still need a Windows run.
- `homebrew/threat-atlas.rb`: cask for the notarised saver zip (`screen_saver`). Needs `brew audit --cask --new` and `brew install --cask` on a Mac before use; first home is a Robert-owned tap, `homebrew-cask` only if its rules allow a self-submitted app.
- On every release: bump `version`, URL hashes (`ThreatAtlas-v<ver>-SHA256SUMS.txt`) and re-test.
