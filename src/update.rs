//! Signed updates (docs/release-key.md).
//!
//! The channel file (`<CHANNEL_BASE>/<channel>.json`) is `{ "payload": <base64>, "signature": <base64> }`. The
//! signature is ed25519, by the release key pinned below, over `SIGNING_CONTEXT || payload`. Only after it
//! verifies is the payload parsed. It names the version and, per target, the download's URL, size and SHA-256.
//!
//! The client refuses:
//! - a channel file whose signature does not verify;
//! - one for another product or channel;
//! - one whose version is not strictly newer than its own (no downgrade, no replay of the current release);
//! - a download outside `CHANNEL_BASE`;
//! - a download whose size or hash differs.

use std::fmt;
use std::io::Read as _;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

/// The release public key (base64 of 32 bytes). PLACEHOLDER: the owner generates the real key offline and puts its
/// public half here before the first release (docs/release-key.md). Until then every update is refused.
pub const RELEASE_PUBLIC_KEY: &str = "PLACEHOLDER-REPLACE-WITH-THE-RELEASE-PUBLIC-KEY";
pub const CHANNEL_BASE: &str = "https://downloads.clouduxe.com/mirage-connect/";
pub const SIGNING_CONTEXT: &[u8] = b"mirage-connect release v1\n";
const MAX_CHANNEL: u64 = 16 * 1024;
const MAX_BINARY: u64 = 64 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum UpdateError {
    NoReleaseKey,
    BadSignature,
    Invalid(&'static str),
    NotNewer {
        offered: String,
        current: String,
    },
    /// The signed channel file is past its `expires` (or claims a lifetime over a year): a stale or replayed file.
    Expired,
    NoTarget,
    Download(String),
    Mismatch,
}

impl fmt::Display for UpdateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            UpdateError::NoReleaseKey => f.write_str("this build has no release key, so it never updates itself"),
            UpdateError::BadSignature => f.write_str("the release is not signed by the Mirage release key; ignored"),
            UpdateError::Invalid(m) => write!(f, "the release channel file is not valid: {m}"),
            UpdateError::NotNewer { offered, current } => {
                write!(f, "no newer release ({offered} offered, {current} running)")
            }
            UpdateError::Expired => f.write_str("the release channel file has expired; ignored"),
            UpdateError::NoTarget => f.write_str("the release has no build for this platform"),
            UpdateError::Download(m) => write!(f, "could not download the release: {m}"),
            UpdateError::Mismatch => f.write_str("the downloaded release does not match its signed size and hash"),
        }
    }
}

impl std::error::Error for UpdateError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

impl Version {
    pub fn parse(s: &str) -> Option<Self> {
        let mut it = s.split('.');
        let mut part = || -> Option<u32> {
            let p = it.next()?;
            if p.is_empty()
                || p.len() > 9
                || !p.bytes().all(|b| b.is_ascii_digit())
                || (p.len() > 1 && p.starts_with('0'))
            {
                return None;
            }
            p.parse().ok()
        };
        let v = Version(part()?, part()?, part()?);
        it.next().is_none().then_some(v)
    }

    pub fn current() -> Self {
        Self::parse(env!("CARGO_PKG_VERSION")).expect("the crate version is a plain x.y.z")
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    signature: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    product: String,
    channel: String,
    version: String,
    /// Unix seconds after which this channel file must not be trusted (about 30 days after signing).
    expires: u64,
    targets: std::collections::BTreeMap<String, Target>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub url: String,
    pub size: u64,
    pub sha256: String,
    /// Files shipped beside the binary that update with it: on Windows, the Wintun and WinDivert libraries and
    /// driver. Each is checked exactly as the binary is.
    #[serde(default)]
    pub files: std::collections::BTreeMap<String, Artifact>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub url: String,
    pub size: u64,
    pub sha256: String,
}

/// The only files that may update beside the binary, per target: nothing on Linux.
pub fn companion_names(target: &str) -> &'static [&'static str] {
    if target.ends_with("-pc-windows-msvc") {
        &["wintun.dll", "WinDivert.dll", "WinDivert64.sys"]
    } else {
        &[]
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    pub target: Target,
}

/// A verified release, downloaded: the binary and its companion files, every one matching its signed size and hash.
pub struct Download {
    pub binary: Vec<u8>,
    pub files: Vec<(String, Vec<u8>)>,
}

/// The rules every download in a channel file follows: under the channel base, a plain path, a sane size, a
/// SHA-256 in lowercase hex.
fn check_artifact(url: &str, size: u64, sha256: &str) -> Result<(), UpdateError> {
    let rest = url.strip_prefix(CHANNEL_BASE).ok_or(UpdateError::Invalid("download outside the channel"))?;
    if rest.is_empty()
        || rest.contains("..")
        || !rest.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/'))
    {
        return Err(UpdateError::Invalid("download path"));
    }
    if size == 0 || size > MAX_BINARY {
        return Err(UpdateError::Invalid("size"));
    }
    if sha256.len() != 64 || !sha256.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(UpdateError::Invalid("sha256"));
    }
    Ok(())
}

pub fn this_target() -> &'static str {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "x86_64-unknown-linux-gnu"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "aarch64-unknown-linux-gnu"
    } else if cfg!(all(windows, target_arch = "x86_64")) {
        "x86_64-pc-windows-msvc"
    } else {
        "unsupported"
    }
}

fn release_key(b64: &str) -> Result<VerifyingKey, UpdateError> {
    let bytes = STANDARD.decode(b64).map_err(|_| UpdateError::NoReleaseKey)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| UpdateError::NoReleaseKey)?;
    VerifyingKey::from_bytes(&arr).map_err(|_| UpdateError::NoReleaseKey)
}

/// The longest lifetime a channel file may claim.
const MAX_LIFETIME_S: u64 = 400 * 24 * 3600;

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Verifies a channel file and picks this platform's build. `key` is the pinned key (a parameter for the tests).
pub fn verify_channel(
    file: &[u8],
    key: &str,
    channel: &str,
    current: Version,
    target: &str,
) -> Result<Release, UpdateError> {
    verify_channel_at(file, key, channel, current, target, now_unix())
}

pub fn verify_channel_at(
    file: &[u8],
    key: &str,
    channel: &str,
    current: Version,
    target: &str,
    now: u64,
) -> Result<Release, UpdateError> {
    let key = release_key(key)?;
    let env: Envelope = serde_json::from_slice(file).map_err(|_| UpdateError::Invalid("envelope"))?;
    let payload = STANDARD.decode(env.payload).map_err(|_| UpdateError::Invalid("payload encoding"))?;
    let sig = STANDARD.decode(env.signature).map_err(|_| UpdateError::BadSignature)?;
    let sig: [u8; 64] = sig.try_into().map_err(|_| UpdateError::BadSignature)?;
    let mut signed = Vec::with_capacity(SIGNING_CONTEXT.len() + payload.len());
    signed.extend_from_slice(SIGNING_CONTEXT);
    signed.extend_from_slice(&payload);
    key.verify_strict(&signed, &Signature::from_bytes(&sig)).map_err(|_| UpdateError::BadSignature)?;

    let p: Payload = serde_json::from_slice(&payload).map_err(|_| UpdateError::Invalid("payload"))?;
    if p.product != "mirage-connect" {
        return Err(UpdateError::Invalid("product"));
    }
    if p.channel != channel {
        return Err(UpdateError::Invalid("channel"));
    }
    // Checked before the version: an expired file says nothing, not even "no newer release".
    if now > p.expires || p.expires - now > MAX_LIFETIME_S {
        return Err(UpdateError::Expired);
    }
    let version = Version::parse(&p.version).ok_or(UpdateError::Invalid("version"))?;
    if version <= current {
        return Err(UpdateError::NotNewer { offered: version.to_string(), current: current.to_string() });
    }
    let t = p.targets.get(target).ok_or(UpdateError::NoTarget)?.clone();
    check_artifact(&t.url, t.size, &t.sha256)?;
    let allowed = companion_names(target);
    for (name, a) in &t.files {
        if !allowed.contains(&name.as_str()) {
            return Err(UpdateError::Invalid("file name"));
        }
        check_artifact(&a.url, a.size, &a.sha256)?;
    }
    Ok(Release { version, target: t })
}

pub fn check_download(bytes: &[u8], t: &Target) -> Result<(), UpdateError> {
    check_bytes(bytes, t.size, &t.sha256)
}

fn check_bytes(bytes: &[u8], size: u64, sha256: &str) -> Result<(), UpdateError> {
    let hex: String = Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect();
    if bytes.len() as u64 != size || hex != sha256 {
        return Err(UpdateError::Mismatch);
    }
    Ok(())
}

fn fetch(agent: &ureq::Agent, url: &str, limit: u64) -> Result<Vec<u8>, UpdateError> {
    let resp = agent.get(url).call().map_err(|e| UpdateError::Download(e.to_string()))?;
    if resp.status().as_u16() != 200 {
        return Err(UpdateError::Download(format!("HTTP {}", resp.status().as_u16())));
    }
    let mut body = Vec::new();
    resp.into_body()
        .into_reader()
        .take(limit + 1)
        .read_to_end(&mut body)
        .map_err(|e| UpdateError::Download(e.to_string()))?;
    if body.len() as u64 > limit {
        return Err(UpdateError::Download("too large".into()));
    }
    Ok(body)
}

fn agent() -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder().unversioned_rustls_crypto_provider(crate::api::tls_provider()).build();
    ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(300)))
        .tls_config(tls)
        .build()
        .into()
}

/// Whether this build carries a release key (a build with the placeholder never updates itself).
pub fn has_release_key() -> bool {
    release_key(RELEASE_PUBLIC_KEY).is_ok()
}

/// Present only in lab builds, so the release tooling can refuse one (`tools/release.py` looks for it).
#[cfg(feature = "lab")]
#[used]
pub static LAB_BUILD_MARKER: [u8; 30] = *b"MIRAGE-CONNECT-LAB-BUILD-NEVER";

/// Checks the channel and, when a newer signed release exists, downloads and verifies it. Returns the new binary;
/// the caller swaps it in and restarts the service.
pub fn fetch_release(channel: &str) -> Result<(Release, Download), UpdateError> {
    release_key(RELEASE_PUBLIC_KEY)?;
    let agent = agent();
    let file = fetch(&agent, &format!("{CHANNEL_BASE}{channel}.json"), MAX_CHANNEL)?;
    let rel = verify_channel(&file, RELEASE_PUBLIC_KEY, channel, Version::current(), this_target())?;
    // Everything is downloaded and checked before anything on this server is replaced.
    let binary = fetch(&agent, &rel.target.url, rel.target.size)?;
    check_download(&binary, &rel.target)?;
    let mut files = Vec::with_capacity(rel.target.files.len());
    for (name, a) in &rel.target.files {
        let bytes = fetch(&agent, &a.url, a.size)?;
        check_bytes(&bytes, a.size, &a.sha256)?;
        files.push((name.clone(), bytes));
    }
    Ok((rel, Download { binary, files }))
}

/// Puts `bin` in place of the running executable. Linux renames over it (the running image stays mapped); Windows
/// cannot replace a running .exe, so the old one is renamed aside first and removed at the next start.
pub fn install_release(dl: &Download) -> std::io::Result<()> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or_else(|| std::io::Error::other("no install directory"))?.to_path_buf();
    let mut swaps = vec![(exe.clone(), &dl.binary[..])];
    for (name, bytes) in &dl.files {
        // Names were checked against `companion_names` when the channel file was verified.
        swaps.push((dir.join(name), &bytes[..]));
    }
    install_files(&swaps)
}

/// Writes every new file beside its target first (`<name>.new`), and only then swaps them all in: a failed write
/// leaves the old set untouched. Linux renames over the running binary (its image stays mapped); Windows cannot
/// replace a file in use (the running .exe, a loaded DLL or driver), so each is renamed aside to `<name>.old`
/// first, removed at the next start.
fn install_files(swaps: &[(std::path::PathBuf, &[u8])]) -> std::io::Result<()> {
    use std::io::Write as _;
    let new_of = |p: &std::path::Path| {
        let mut n = p.as_os_str().to_owned();
        n.push(".new");
        std::path::PathBuf::from(n)
    };
    for (path, bytes) in swaps {
        // Unlinked first and made O_EXCL|O_NOFOLLOW: a planted link at <name>.new is never followed.
        let mut f = crate::state::create_exclusive(&new_of(path), 0o755)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    for (path, _) in swaps {
        #[cfg(windows)]
        if path.exists() {
            let mut old = path.as_os_str().to_owned();
            old.push(".old");
            let _ = std::fs::remove_file(&old);
            std::fs::rename(path, &old)?;
        }
        std::fs::rename(new_of(path), path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn signer() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn public() -> String {
        STANDARD.encode(signer().verifying_key().to_bytes())
    }

    fn sign_with(key: &SigningKey, payload: &str) -> Vec<u8> {
        let mut m = SIGNING_CONTEXT.to_vec();
        m.extend_from_slice(payload.as_bytes());
        let sig = key.sign(&m);
        serde_json::json!({"payload": STANDARD.encode(payload), "signature": STANDARD.encode(sig.to_bytes())})
            .to_string()
            .into_bytes()
    }

    fn payload(version: &str, url: &str) -> String {
        payload_expiring(version, url, now_unix() + 30 * 24 * 3600)
    }

    fn payload_expiring(version: &str, url: &str, expires: u64) -> String {
        serde_json::json!({
            "product": "mirage-connect", "channel": "stable", "version": version, "expires": expires,
            "targets": {"x86_64-unknown-linux-gnu": {"url": url, "size": 3,
                "sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"}}
        })
        .to_string()
    }

    const FOO: &str = "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae";
    const WIN: &str = "x86_64-pc-windows-msvc";

    fn windows_payload(files: serde_json::Value) -> String {
        serde_json::json!({
            "product": "mirage-connect", "channel": "stable", "version": "0.2.0",
            "expires": now_unix() + 3600,
            "targets": {WIN: {"url": "https://downloads.clouduxe.com/mirage-connect/0.2.0/mc.exe", "size": 3,
                "sha256": FOO, "files": files}}
        })
        .to_string()
    }

    fn file(url: &str, size: u64, sha: &str) -> serde_json::Value {
        serde_json::json!({"url": url, "size": size, "sha256": sha})
    }

    const DLL: &str = "https://downloads.clouduxe.com/mirage-connect/0.2.0/wintun.dll";

    #[test]
    fn windows_driver_files_update_under_the_same_rules() {
        let cur = Version(0, 1, 0);
        let ok = windows_payload(serde_json::json!({
            "wintun.dll": file(DLL, 3, FOO),
            "WinDivert.dll": file("https://downloads.clouduxe.com/mirage-connect/0.2.0/WinDivert.dll", 3, FOO),
            "WinDivert64.sys": file("https://downloads.clouduxe.com/mirage-connect/0.2.0/WinDivert64.sys", 3, FOO),
        }));
        let r = verify_channel(&sign_with(&signer(), &ok), &public(), "stable", cur, WIN).unwrap();
        assert_eq!(r.target.files.len(), 3);
        let a = &r.target.files["wintun.dll"];
        assert!(check_bytes(b"foo", a.size, &a.sha256).is_ok());
        assert_eq!(check_bytes(b"fop", a.size, &a.sha256), Err(UpdateError::Mismatch));
        // Any other name (a path, another DLL), a download outside the channel, a bad size or hash: refused.
        for (name, f) in [
            ("evil.dll", file(DLL, 3, FOO)),
            ("..\\\\wintun.dll", file(DLL, 3, FOO)),
            ("wintun.dll", file("https://evil.example/wintun.dll", 3, FOO)),
            ("wintun.dll", file("https://downloads.clouduxe.com/mirage-connect/../wintun.dll", 3, FOO)),
            ("wintun.dll", file(DLL, 0, FOO)),
            ("wintun.dll", file(DLL, 3, "ABC")),
        ] {
            let p = windows_payload(serde_json::json!({ name: f }));
            let e = verify_channel(&sign_with(&signer(), &p), &public(), "stable", cur, WIN);
            assert!(matches!(e, Err(UpdateError::Invalid(_))), "{name}: {e:?}");
        }
        // Linux updates the binary alone: a file next to it is refused.
        let linux = serde_json::json!({
            "product": "mirage-connect", "channel": "stable", "version": "0.2.0", "expires": now_unix() + 3600,
            "targets": {T: {"url": URL, "size": 3, "sha256": FOO, "files": {"wintun.dll": file(DLL, 3, FOO)}}}
        })
        .to_string();
        assert_eq!(
            verify_channel(&sign_with(&signer(), &linux), &public(), "stable", cur, T),
            Err(UpdateError::Invalid("file name"))
        );
    }

    #[test]
    fn a_failed_write_leaves_the_old_files() {
        let d = std::env::temp_dir().join(format!("mirage-connect-upd-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (a, b) = (d.join("a.bin"), d.join("missing-dir").join("b.dll"));
        std::fs::write(&a, b"old").unwrap();
        // The second file cannot be written (its folder does not exist): the first must stay the old one.
        assert!(install_files(&[(a.clone(), &b"new"[..]), (b, &b"new"[..])]).is_err());
        assert_eq!(std::fs::read(&a).unwrap(), b"old");
        assert!(install_files(&[(a.clone(), &b"new"[..])]).is_ok());
        assert_eq!(std::fs::read(&a).unwrap(), b"new");
    }

    #[test]
    fn refuses_an_expired_or_never_expiring_channel_file() {
        let now = now_unix();
        let cur = Version(0, 1, 0);
        let past = sign_with(&signer(), &payload_expiring("0.2.0", URL, now - 1));
        assert_eq!(verify_channel(&past, &public(), "stable", cur, T), Err(UpdateError::Expired));
        // Expired comes before "no newer release": a stale file says nothing at all.
        let stale_same = sign_with(&signer(), &payload_expiring("0.1.0", URL, now - 1));
        assert_eq!(verify_channel(&stale_same, &public(), "stable", cur, T), Err(UpdateError::Expired));
        let forever = sign_with(&signer(), &payload_expiring("0.2.0", URL, now + 2 * 365 * 24 * 3600));
        assert_eq!(verify_channel(&forever, &public(), "stable", cur, T), Err(UpdateError::Expired));
        // The same file is fine until it expires, then refused.
        let soon = sign_with(&signer(), &payload_expiring("0.2.0", URL, now + 3600));
        assert!(verify_channel_at(&soon, &public(), "stable", cur, T, now).is_ok());
        assert_eq!(verify_channel_at(&soon, &public(), "stable", cur, T, now + 3601), Err(UpdateError::Expired));
        // A file without `expires` is not a valid payload.
        let none =
            serde_json::json!({"product": "mirage-connect", "channel": "stable", "version": "0.2.0", "targets": {}});
        let f = sign_with(&signer(), &none.to_string());
        assert_eq!(verify_channel(&f, &public(), "stable", cur, T), Err(UpdateError::Invalid("payload")));
    }

    const URL: &str = "https://downloads.clouduxe.com/mirage-connect/0.2.0/mirage-connect-x86_64-unknown-linux-gnu";
    const T: &str = "x86_64-unknown-linux-gnu";

    #[test]
    fn accepts_a_signed_newer_release() {
        let f = sign_with(&signer(), &payload("0.2.0", URL));
        let r = verify_channel(&f, &public(), "stable", Version(0, 1, 0), T).unwrap();
        assert_eq!(r.version, Version(0, 2, 0));
        check_download(b"foo", &r.target).unwrap();
        assert_eq!(check_download(b"fop", &r.target), Err(UpdateError::Mismatch));
        assert_eq!(check_download(b"fooo", &r.target), Err(UpdateError::Mismatch));
    }

    #[test]
    fn refuses_downgrade_and_replay() {
        let f = sign_with(&signer(), &payload("0.1.0", URL));
        assert!(matches!(
            verify_channel(&f, &public(), "stable", Version(0, 1, 0), T),
            Err(UpdateError::NotNewer { .. })
        ));
        let f = sign_with(&signer(), &payload("0.0.9", URL));
        assert!(matches!(
            verify_channel(&f, &public(), "stable", Version(0, 1, 0), T),
            Err(UpdateError::NotNewer { .. })
        ));
        // 0.10.0 is newer than 0.9.0 (numeric, not text, order).
        let f = sign_with(&signer(), &payload("0.10.0", URL));
        assert!(verify_channel(&f, &public(), "stable", Version(0, 9, 0), T).is_ok());
    }

    #[test]
    fn refuses_other_signers_and_tampering() {
        let other = SigningKey::from_bytes(&[9u8; 32]);
        let f = sign_with(&other, &payload("0.2.0", URL));
        assert_eq!(verify_channel(&f, &public(), "stable", Version(0, 1, 0), T), Err(UpdateError::BadSignature));
        // A payload swapped under a valid signature.
        let good = sign_with(&signer(), &payload("0.2.0", URL));
        let mut v: serde_json::Value = serde_json::from_slice(&good).unwrap();
        v["payload"] = STANDARD.encode(payload("9.0.0", URL)).into();
        assert_eq!(
            verify_channel(v.to_string().as_bytes(), &public(), "stable", Version(0, 1, 0), T),
            Err(UpdateError::BadSignature)
        );
        // Signed without the context prefix.
        let p = payload("0.2.0", URL);
        let raw = serde_json::json!({"payload": STANDARD.encode(&p), "signature": STANDARD.encode(signer().sign(p.as_bytes()).to_bytes())});
        assert_eq!(
            verify_channel(raw.to_string().as_bytes(), &public(), "stable", Version(0, 1, 0), T),
            Err(UpdateError::BadSignature)
        );
    }

    #[test]
    fn refuses_bad_payloads() {
        let cur = Version(0, 1, 0);
        for url in [
            "https://evil.example/x",
            "http://downloads.clouduxe.com/mirage-connect/x",
            "https://downloads.clouduxe.com/mirage-connect/../x",
            "https://downloads.clouduxe.com/mirage-connect/",
        ] {
            let f = sign_with(&signer(), &payload("0.2.0", url));
            assert!(matches!(verify_channel(&f, &public(), "stable", cur, T), Err(UpdateError::Invalid(_))), "{url}");
        }
        let f = sign_with(&signer(), &payload("0.2.0", URL));
        assert_eq!(verify_channel(&f, &public(), "beta", cur, T), Err(UpdateError::Invalid("channel")));
        assert_eq!(verify_channel(&f, &public(), "stable", cur, "x86_64-pc-windows-msvc"), Err(UpdateError::NoTarget));
        for v in ["0.2", "0.2.0.1", "v0.2.0", "0.02.0", "0.2.0-rc1", ""] {
            let f = sign_with(&signer(), &payload(v, URL));
            assert_eq!(verify_channel(&f, &public(), "stable", cur, T), Err(UpdateError::Invalid("version")), "{v}");
        }
    }

    #[test]
    fn placeholder_key_refuses_everything() {
        if !RELEASE_PUBLIC_KEY.starts_with("PLACEHOLDER") {
            return;
        }
        let f = sign_with(&signer(), &payload("0.2.0", URL));
        assert_eq!(
            verify_channel(&f, RELEASE_PUBLIC_KEY, "stable", Version(0, 1, 0), T),
            Err(UpdateError::NoReleaseKey)
        );
        assert!(matches!(fetch_release("stable"), Err(UpdateError::NoReleaseKey)));
    }

    /// A channel file made exactly as docs/release-key.md says (openssl 3 `pkeyutl -sign -rawin` with a throwaway
    /// Ed25519 key, over the context and the payload): the client accepts what the documented tooling makes.
    #[test]
    fn accepts_an_openssl_signed_channel() {
        let public = "2M0fhq1tfD+WLXw8/WrOHphIGIwvmgyPbOrdT2s719M=";
        let file = serde_json::json!({
            "payload": "eyJjaGFubmVsIjoic3RhYmxlIiwiZXhwaXJlcyI6MTgwMDAwMDAwMCwicHJvZHVjdCI6Im1pcmFnZS1jb25uZWN0IiwidGFyZ2V0cyI6eyJ4ODZfNjQtdW5rbm93bi1saW51eC1nbnUiOnsic2hhMjU2IjoiMmMyNmI0NmI2OGZmYzY4ZmY5OWI0NTNjMWQzMDQxMzQxMzQyMmQ3MDY0ODNiZmEwZjk4YTVlODg2MjY2ZTdhZSIsInNpemUiOjMsInVybCI6Imh0dHBzOi8vZG93bmxvYWRzLmNsb3VkdXhlLmNvbS9taXJhZ2UtY29ubmVjdC8wLjIuMC9taXJhZ2UtY29ubmVjdC14ODZfNjQtdW5rbm93bi1saW51eC1tdXNsIn19LCJ2ZXJzaW9uIjoiMC4yLjAifQ==",
            "signature": "it4oEh0gdcEmUTjWP/MC42tXTVqdSpwMN4b+L+chOYjmF0z2W6QsgiIA23WgHl8oh06c6KoTQW8irGboMepLAw==",
        })
        .to_string();
        // Signed to expire at 1800000000; checked as of a day before.
        let r = verify_channel_at(file.as_bytes(), public, "stable", Version(0, 1, 0), T, 1_799_913_600).unwrap();
        assert_eq!(r.version, Version(0, 2, 0));
        check_download(b"foo", &r.target).unwrap();
    }

    #[test]
    fn crate_version_parses() {
        assert!(Version::current() >= Version(0, 1, 0));
    }
}
