//! WP5 (#92): the screensaver's update banner and Update button, the platform-neutral part. The saver's
//! settings dialog runs one check through [`crate::update_check::check`] (signed feed only, no fallback),
//! shows one line for the result and, only after the user clicks Update, downloads the offered package and
//! checks it against the signed feed ([`crate::update_package`]). The host then opens the normal installer,
//! where the operating system asks for approval. Nothing here installs anything, and nothing runs while the
//! screensaver itself is showing (decision Q10).
use crate::feed_signature::TrustRoot;
use crate::update_check::{check, CheckError, CheckState, Installed, Outcome};
use crate::update_feed::{Channel, FeedError, Kind, Selected};
use crate::update_package;
use crate::update_test_feed::{FeedSource, FEED_HOST};

/// The feed parser refuses anything larger; the signature is one short line.
pub const MAX_FEED_BYTES: usize = crate::update_feed::MAX_FEED_BYTES;
pub const MAX_SIGNATURE_BYTES: usize = crate::feed_signature::MAX_SIGNATURE_BYTES;
/// Feed product name of the screensaver.
pub const PRODUCT: &str = "screensaver";

const IDENTITY: &str = include_str!("../../../version.json");
const DOWNLOAD_FAILED: &str = "download failed";

/// `host, path, max_bytes` → `(status, body)`, or `None` when the transfer failed. HTTPS only.
pub type Get<'a> = &'a dyn Fn(&str, &str, usize) -> Option<(u16, Vec<u8>)>;

/// The installed screensaver from `version.json`: `(version text, build, channel)`, e.g. `("0.8.0", 17, Stable)`
/// or `("0.8.0-rc.1", 17, Rc)`.
pub fn installed() -> (String, Option<u32>, Channel) {
    identity(IDENTITY)
}

fn identity(text: &str) -> (String, Option<u32>, Channel) {
    let value: serde_json::Value = serde_json::from_str(text).unwrap_or_default();
    let numeric = value
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("0.0.0");
    let build = value
        .get("build")
        .and_then(|b| b.as_u64())
        .and_then(|b| u32::try_from(b).ok());
    let pre = value
        .get("prerelease")
        .and_then(|p| p.as_str())
        .filter(|p| !p.is_empty());
    let version = match pre {
        Some(pre) => format!("{numeric}-{pre}"),
        None => numeric.to_string(),
    };
    let channel = match pre {
        Some(pre) if pre.starts_with("rc") => Channel::Rc,
        Some(_) => Channel::Beta,
        None => Channel::Stable,
    };
    (version, build, channel)
}

/// One check of the signed feed for this screensaver build. Without a trust root nothing is downloaded and the
/// result is "unavailable"; without the feed or its signature the result is "failed", never "up to date".
pub fn run(
    get: Get,
    source: &FeedSource,
    now: jiff::Timestamp,
    platform: &str,
    kind: Kind,
    state: &mut CheckState,
) -> Outcome {
    let (version, build, channel) = installed();
    run_as(
        get, source, now, &version, build, channel, platform, kind, state,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_as(
    get: Get,
    source: &FeedSource,
    now: jiff::Timestamp,
    version: &str,
    build: Option<u32>,
    channel: Channel,
    platform: &str,
    kind: Kind,
    state: &mut CheckState,
) -> Outcome {
    let installed = Installed {
        product: PRODUCT,
        version,
        build,
        channel,
        platform,
        kind,
    };
    let root: Option<&TrustRoot> = source.root.as_ref();
    if root.is_none() {
        return check(&[], &[], None, now, &installed, state);
    }
    let fetch = |path: &str, max: usize| {
        get(FEED_HOST, path, max)
            .filter(|(status, _)| *status == 200)
            .map(|(_, body)| body)
    };
    // The signature is fetched only after the feed arrived, so an offline dialog waits for one attempt.
    let feed = fetch(&source.feed_path, MAX_FEED_BYTES);
    let signature = match feed {
        Some(_) => fetch(&source.signature_path, MAX_SIGNATURE_BYTES),
        None => None,
    };
    let (Some(feed), Some(signature)) = (feed, signature) else {
        state.last_check = Some(now.to_string());
        state.last_result = Some("failed".into());
        return Outcome::Failed(CheckError::Feed(FeedError::Invalid(DOWNLOAD_FAILED.into())));
    };
    check(&feed, &signature, root, now, &installed, state)
}

/// The version the Update button installs: a newer version in the build's channel, or the safer
/// alternative to a withdrawn installed version. `None` means no button.
pub fn offer(outcome: &Outcome) -> Option<&Selected> {
    match outcome {
        Outcome::Available(found) => Some(found),
        Outcome::Withdrawn { alternative } => alternative.as_ref(),
        _ => None,
    }
}

/// One line for the settings dialog (the banner).
pub fn describe(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Unavailable => "Update checks are not available in this build.".into(),
        Outcome::UpToDate => "You have the newest screensaver version.".into(),
        Outcome::Available(found) => format!("Update available: {}.", label(found)),
        Outcome::Withdrawn {
            alternative: Some(found),
        } => format!(
            "This version was withdrawn. Safer version: {}.",
            label(found)
        ),
        Outcome::Withdrawn { alternative: None } => {
            "This version was withdrawn. No safer version is offered yet.".into()
        }
        Outcome::Failed(CheckError::Feed(FeedError::Invalid(why))) if why == DOWNLOAD_FAILED => {
            "Could not download the update list; your version is unchanged.".into()
        }
        Outcome::Failed(_) => {
            "The update list did not pass its checks; your version is unchanged.".into()
        }
    }
}

fn label(found: &Selected) -> String {
    let channel = match found.channel {
        Channel::Stable => "stable",
        Channel::Rc => "release candidate",
        Channel::Beta => "beta",
    };
    format!(
        "{}{} ({channel})",
        found.version,
        found.build.map_or(String::new(), |b| format!(" build {b}"))
    )
}

/// After the user clicked Update: downloads the offered package from the release address the signed feed
/// names and returns its bytes only when the size and SHA-256 match the feed. The host writes them to a
/// private, fresh folder, checks the file once more with [`update_package::verify`] and opens the installer.
pub fn download(get: Get, offer: &Selected) -> Result<Vec<u8>, String> {
    let (host, path) = update_package::download_target(offer).map_err(|e| e.text())?;
    let max = usize::try_from(offer.asset.size).map_err(|_| "the file is too large".to_string())?;
    let (status, body) = get(host, &path, max).ok_or("the download failed or was interrupted")?;
    if status != 200 {
        return Err(format!("the server answered {status}"));
    }
    update_package::verify(offer, &body).map_err(|e| e.text())?;
    Ok(body)
}

/// Writes verified package bytes to a fresh, unguessable folder under `updates` (earlier downloads there are
/// removed first), reads the file back and checks it once more against the offer. Returns the file's path.
pub fn save_verified(
    updates: &std::path::Path,
    offer: &Selected,
    bytes: &[u8],
) -> Result<std::path::PathBuf, String> {
    use std::io::{Read, Write};
    update_package::verify(offer, bytes).map_err(|e| e.text())?;
    let _ = std::fs::remove_dir_all(updates);
    let folder = updates.join(format!("{:016x}", random_u64()));
    std::fs::create_dir_all(&folder).map_err(|e| e.to_string())?;
    let file = folder.join(&offer.asset.name);
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file)
        .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()));
    let mut saved = Vec::new();
    let reread = written.and_then(|()| {
        std::fs::File::open(&file)?
            .take(offer.asset.size + 1)
            .read_to_end(&mut saved)
    });
    if let Err(error) = reread {
        let _ = std::fs::remove_dir_all(&folder);
        return Err(error.to_string());
    }
    if let Err(error) = update_package::verify(offer, &saved) {
        let _ = std::fs::remove_dir_all(&folder);
        return Err(error.text());
    }
    Ok(file)
}

/// 64 bits from the standard library's per-process random hash keys (seeded by the OS) mixed with the clock:
/// only to make the download folder name unguessable, not for cryptography.
fn random_u64() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    h.finish()
}

/// C hosts (the macOS screensaver's settings sheet) keep one check's offer in this handle between the check
/// and the user's click on Update.
pub struct UpdateHandle {
    offer: Option<Selected>,
}

fn core_get(host: &str, path: &str, max: usize) -> Option<(u16, Vec<u8>)> {
    crate::osint_net::https_get(host, path, "", max).map(|reply| (reply.status, reply.body))
}

unsafe fn c_text<'a>(ptr: *const std::ffi::c_char) -> Option<&'a str> {
    if ptr.is_null() {
        None
    } else {
        std::ffi::CStr::from_ptr(ptr).to_str().ok()
    }
}

/// Copies `text` and a NUL into `out` when it fits; returns the text length (without NUL) either way.
unsafe fn c_out(text: &str, out: *mut u8, cap: usize) -> usize {
    if !out.is_null() && text.len() < cap {
        std::ptr::copy_nonoverlapping(text.as_ptr(), out, text.len());
        *out.add(text.len()) = 0;
    }
    text.len()
}

#[no_mangle]
pub extern "C" fn ta_saver_update_new() -> *mut UpdateHandle {
    Box::into_raw(Box::new(UpdateHandle { offer: None }))
}

/// Runs one check (network: the signed feed only) for `platform` (e.g. `macos-universal`) and saves the state
/// at `state_path`. Writes the banner line to `line` and returns 1 when an Update button should be shown, 0
/// otherwise, -1 on bad input. Blocking: call it off the main thread.
/// # Safety
/// `handle` from `ta_saver_update_new`, not used concurrently; strings NUL-terminated UTF-8; `line` has `cap`
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn ta_saver_update_check(
    handle: *mut UpdateHandle,
    state_path: *const std::ffi::c_char,
    platform: *const std::ffi::c_char,
    line: *mut u8,
    cap: usize,
) -> i32 {
    let (Some(h), Some(state_path), Some(platform)) =
        (handle.as_mut(), c_text(state_path), c_text(platform))
    else {
        return -1;
    };
    let state_path = std::path::PathBuf::from(state_path);
    let platform = platform.to_owned();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // Read at most one byte past the limit, so an oversized state file is never loaded whole.
        let mut state = std::fs::File::open(&state_path)
            .ok()
            .and_then(|file| {
                use std::io::Read;
                let mut bytes = Vec::new();
                file.take(crate::update_check::MAX_STATE_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .ok()?;
                Some(bytes)
            })
            .filter(|b| b.len() <= crate::update_check::MAX_STATE_BYTES)
            .map(|b| CheckState::from_json(&b))
            .unwrap_or_default();
        let source = crate::update_test_feed::feed_source();
        let outcome = run(
            &core_get,
            &source,
            jiff::Timestamp::now(),
            &platform,
            Kind::Auto,
            &mut state,
        );
        if let Some(parent) = state_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let temporary = state_path.with_extension(format!("{}.tmp", std::process::id()));
        if std::fs::write(&temporary, state.to_json()).is_ok()
            && std::fs::rename(&temporary, &state_path).is_err()
        {
            let _ = std::fs::remove_file(&temporary);
        }
        (describe(&outcome), offer(&outcome).cloned())
    }));
    let Ok((text, found)) = result else {
        h.offer = None;
        c_out(
            "The update check failed; your version is unchanged.",
            line,
            cap,
        );
        return 0;
    };
    c_out(&text, line, cap);
    h.offer = found;
    i32::from(h.offer.is_some())
}

/// After the user clicked Update: downloads the offered package, checks it against the signed feed and saves it
/// under `updates_dir` (see [`save_verified`]). Writes the saved file's path (or the reason it failed) to `out`
/// and returns 1 on success, 0 on failure. Never installs anything. Blocking: call it off the main thread.
/// # Safety
/// As for [`ta_saver_update_check`].
#[no_mangle]
pub unsafe extern "C" fn ta_saver_update_download(
    handle: *mut UpdateHandle,
    updates_dir: *const std::ffi::c_char,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let (Some(h), Some(dir)) = (handle.as_mut(), c_text(updates_dir)) else {
        return 0;
    };
    let Some(found) = h.offer.clone() else {
        c_out("No update is offered.", out, cap);
        return 0;
    };
    let dir = std::path::PathBuf::from(dir);
    let result = std::panic::catch_unwind(|| {
        download(&core_get, &found).and_then(|bytes| save_verified(&dir, &found, &bytes))
    })
    .unwrap_or_else(|_| Err("the download failed".into()));
    match result {
        Ok(path) => {
            let text = path.to_string_lossy();
            if text.len() >= cap {
                c_out("The download path is too long.", out, cap);
                return 0;
            }
            c_out(&text, out, cap);
            1
        }
        Err(why) => {
            c_out(&why, out, cap);
            0
        }
    }
}

/// # Safety
/// `handle` null or from `ta_saver_update_new`, freed once.
#[no_mangle]
pub unsafe extern "C" fn ta_saver_update_free(handle: *mut UpdateHandle) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed_signature::{delegation_message, key_id, FEED_CONTEXT};
    use crate::update_test_feed::FEED_PATH;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use sha2::{Digest, Sha256};
    use std::cell::RefCell;

    const SAMPLE: &str = include_str!("../testdata/update-feed-sample.json");

    fn keypair() -> Ed25519KeyPair {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
    fn public(k: &Ed25519KeyPair) -> [u8; 32] {
        k.public_key().as_ref().try_into().unwrap()
    }

    /// A test source with a throwaway root, and the sample feed signed for it. `package` replaces the
    /// screensaver RC's Windows installer hash and size, so a download can be checked against it.
    fn signed(package: &[u8]) -> (FeedSource, Vec<u8>, Vec<u8>) {
        let (recovery, signing) = (keypair(), keypair());
        let mut value: serde_json::Value = serde_json::from_str(SAMPLE).unwrap();
        value["generated_at"] = "2026-11-23T06:00:00Z".into();
        let asset = &mut value["products"]["screensaver"]["releases"][0]["assets"][0];
        asset["sha256"] = hex(&Sha256::digest(package)).into();
        asset["size"] = package.len().into();
        let expires = "2027-02-21";
        let delegation = recovery.sign(&delegation_message(&public(&signing), expires));
        value["signing_keys"] = serde_json::json!([{
            "key": hex(&public(&signing)),
            "expires": expires,
            "recovery_signature": hex(delegation.as_ref()),
        }]);
        let feed = serde_json::to_vec(&value).unwrap();
        let mut message = FEED_CONTEXT.to_vec();
        message.extend_from_slice(&feed);
        let sig = format!(
            "ed25519 {} {}\n",
            key_id(&public(&signing)),
            hex(signing.sign(&message).as_ref())
        );
        let source = FeedSource {
            feed_path: FEED_PATH.into(),
            signature_path: format!("{FEED_PATH}.sig"),
            root: Some(TrustRoot {
                recovery: public(&recovery),
            }),
            test: true,
        };
        (source, feed, sig.into_bytes())
    }

    fn now() -> jiff::Timestamp {
        "2026-11-23T12:00:00Z".parse().unwrap()
    }

    fn check_as(
        get: Get,
        source: &FeedSource,
        version: &str,
        channel: Channel,
        state: &mut CheckState,
    ) -> Outcome {
        run_as(
            get,
            source,
            now(),
            version,
            None,
            channel,
            "windows-x64",
            Kind::Installer,
            state,
        )
    }

    #[test]
    fn identity_follows_version_json() {
        assert_eq!(
            identity(r#"{"version":"0.8.0","build":17,"prerelease":null}"#),
            ("0.8.0".into(), Some(17), Channel::Stable)
        );
        assert_eq!(
            identity(r#"{"version":"0.8.0","build":17,"prerelease":"rc.1"}"#),
            ("0.8.0-rc.1".into(), Some(17), Channel::Rc)
        );
        assert_eq!(
            identity(r#"{"version":"0.9.0","prerelease":"beta.2"}"#).2,
            Channel::Beta
        );
        let (version, _, _) = installed();
        assert!(crate::update_feed::SemVer::parse(&version).is_some());
    }

    #[test]
    fn no_trust_root_means_unavailable_and_no_download() {
        let calls = RefCell::new(0);
        let get = |_: &str, _: &str, _: usize| {
            *calls.borrow_mut() += 1;
            None
        };
        let source = FeedSource {
            root: None,
            ..FeedSource::official()
        };
        let mut state = CheckState::default();
        let outcome = check_as(&get, &source, "0.4.8", Channel::Stable, &mut state);
        assert_eq!(outcome, Outcome::Unavailable);
        assert_eq!(*calls.borrow(), 0);
        assert!(offer(&outcome).is_none());
    }

    #[test]
    fn failed_download_is_failed_not_up_to_date() {
        let (source, _, _) = signed(b"x");
        let get = |_: &str, _: &str, _: usize| Some((404, Vec::new()));
        let mut state = CheckState::default();
        let outcome = check_as(&get, &source, "0.4.8", Channel::Stable, &mut state);
        assert!(matches!(outcome, Outcome::Failed(_)));
        assert!(describe(&outcome).starts_with("Could not download"));
        assert_eq!(state.last_result.as_deref(), Some("failed"));
        assert!(state.newest_feed.is_none());
        assert!(offer(&outcome).is_none());
    }

    #[test]
    fn signed_feed_offers_the_rc_and_the_download_is_verified() {
        let package = b"pretend msi bytes".to_vec();
        let (source, feed, sig) = signed(&package);
        let requests = RefCell::new(Vec::new());
        let served = package.clone();
        let get = |host: &str, path: &str, _: usize| {
            requests.borrow_mut().push(format!("{host}{path}"));
            Some(match path {
                FEED_PATH => (200, feed.clone()),
                p if p == source.signature_path => (200, sig.clone()),
                _ => (200, served.clone()),
            })
        };
        let mut state = CheckState::default();
        // A stable user is up to date on 0.4.8; an RC user is offered 0.4.9-rc.1.
        let stable = check_as(&get, &source, "0.4.8", Channel::Stable, &mut state);
        assert_eq!(stable, Outcome::UpToDate);
        assert!(offer(&stable).is_none());
        let rc = check_as(&get, &source, "0.4.8", Channel::Rc, &mut state);
        let found = offer(&rc).expect("an RC is offered").clone();
        assert_eq!(found.version, "0.4.9-rc.1");
        assert_eq!(
            describe(&rc),
            "Update available: 0.4.9-rc.1 (release candidate)."
        );
        // Nothing is downloaded until the host calls `download` (the user's click).
        assert!(requests
            .borrow()
            .iter()
            .all(|r| r.starts_with("raw.githubusercontent.com/")));
        assert_eq!(download(&get, &found).unwrap(), package);
        assert_eq!(
            requests.borrow().last().unwrap(),
            "github.com/Ibert-Iam/threat-atlas/releases/download/v0.4.9-rc.1/ThreatAtlas-0.4.9-x64.msi"
        );
    }

    #[test]
    fn a_wrong_or_short_package_is_refused() {
        let (source, feed, sig) = signed(b"the real package");
        let body = RefCell::new(b"a tampered package".to_vec());
        let get = |_: &str, path: &str, _: usize| {
            Some(match path {
                FEED_PATH => (200, feed.clone()),
                p if p.ends_with(".sig") => (200, sig.clone()),
                _ => (200, body.borrow().clone()),
            })
        };
        let mut state = CheckState::default();
        let outcome = check_as(&get, &source, "0.4.8", Channel::Rc, &mut state);
        let found = offer(&outcome).unwrap().clone();
        assert!(download(&get, &found).unwrap_err().contains("wrong size"));
        *body.borrow_mut() = b"the fake package".to_vec(); // same length, other bytes
        assert!(download(&get, &found).unwrap_err().contains("SHA-256"));
        let refused = |_: &str, _: &str, _: usize| Some((403, Vec::new()));
        assert_eq!(
            download(&refused, &found).unwrap_err(),
            "the server answered 403"
        );
    }

    #[test]
    fn every_outcome_has_a_line() {
        for outcome in [
            Outcome::Unavailable,
            Outcome::UpToDate,
            Outcome::Withdrawn { alternative: None },
            Outcome::Failed(CheckError::Rollback),
        ] {
            assert!(describe(&outcome).ends_with('.'));
            assert!(offer(&outcome).is_none());
        }
    }
    #[test]
    fn saved_package_is_verified_again_and_old_downloads_are_removed() {
        let package = b"pretend zip".to_vec();
        let (source, feed, sig) = signed(&package);
        let get = |_: &str, path: &str, _: usize| {
            Some(match path {
                FEED_PATH => (200, feed.clone()),
                p if p.ends_with(".sig") => (200, sig.clone()),
                _ => (200, Vec::new()),
            })
        };
        let mut state = CheckState::default();
        let outcome = check_as(&get, &source, "0.4.8", Channel::Rc, &mut state);
        let found = offer(&outcome).unwrap().clone();
        let updates = std::env::temp_dir().join(format!("atlas-saver-update-{}", random_u64()));
        let first = save_verified(&updates, &found, &package).unwrap();
        assert_eq!(std::fs::read(&first).unwrap(), package);
        assert!(first.starts_with(&updates));
        let second = save_verified(&updates, &found, &package).unwrap();
        assert!(!first.exists(), "earlier download removed");
        assert_ne!(first, second);
        assert!(save_verified(&updates, &found, b"other bytes").is_err());
        let _ = std::fs::remove_dir_all(&updates);
    }

    #[test]
    fn ffi_refuses_bad_input_and_download_needs_an_offer() {
        unsafe {
            let h = ta_saver_update_new();
            let mut out = [0u8; 64];
            assert_eq!(
                ta_saver_update_check(h, std::ptr::null(), std::ptr::null(), out.as_mut_ptr(), 64),
                -1
            );
            let dir = std::ffi::CString::new("/nonexistent/atlas").unwrap();
            assert_eq!(
                ta_saver_update_download(h, dir.as_ptr(), out.as_mut_ptr(), 64),
                0
            );
            let text = std::ffi::CStr::from_ptr(out.as_ptr().cast())
                .to_str()
                .unwrap();
            assert_eq!(text, "No update is offered.");
            ta_saver_update_free(h);
            ta_saver_update_free(std::ptr::null_mut());
        }
    }
}
