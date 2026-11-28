//! SP4: pieces the Windows screensaver needs to run the shared SOC view and the OSINT worker.
//! The saver only reads, and it reads no credentials: like the macOS screensaver it runs with
//! `NoKeys`, so a screen-lock surface never touches Windows Credential Manager. Keyed OSINT
//! sources therefore make no request from the saver; keyless sources keep working.
use std::path::PathBuf;

/// AtlasSOC's settings file (read only) and the saver's own cache folder.
/// Separate caches mean a running AtlasSOC and a saver never write the same files.
pub fn paths() -> Option<(PathBuf, PathBuf)> {
    let root = PathBuf::from(std::env::var_os("LOCALAPPDATA")?);
    Some((
        root.join("ThreatAtlasSOC").join("settings.json"),
        root.join("ThreatAtlasSaver"),
    ))
}
