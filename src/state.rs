//! The state directory: this server's tunnel key, the client token and the last good config. Readable by root
//! only on Linux (0700 directory, 0600 files); by SYSTEM and Administrators only on Windows (a protected ACL with
//! no inherited entries). Every write goes to a temporary file in the same directory, then is renamed over.

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::api::valid_token;
use crate::config::{TunnelConfig, WireConfig};
use crate::keys::PrivateKey;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub client_token: String,
    pub config: TunnelConfig,
    /// The port lock: on unless the customer chose --no-lock.
    pub lock: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct StateFile {
    client_token: String,
    lock: bool,
    tunnel: WireConfig,
}

pub fn default_dir() -> PathBuf {
    // Lab builds only: a release build always uses the fixed, locked-down directory.
    #[cfg(feature = "lab")]
    if let Some(d) = std::env::var_os("MIRAGE_CONNECT_DIR") {
        return PathBuf::from(d);
    }
    #[cfg(windows)]
    {
        let base = std::env::var_os("ProgramData").map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
        base.join("Mirage Connect")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/mirage-connect")
    }
}

pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn open_default() -> Self {
        Self::new(default_dir())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join("tunnel.key")
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    /// Creates the directory if needed and (re)applies its owner-only permissions.
    /// Creates the directory (its parents normally) and locks it down, or refuses a directory someone else made.
    pub fn ensure_dir(&self) -> io::Result<()> {
        if let Some(parent) = self.dir.parent() {
            fs::create_dir_all(parent)?;
        }
        lock_down(&self.dir)
    }

    fn write_private(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        self.ensure_dir()?;
        let tmp = path.with_extension("tmp");
        {
            let mut f = create_private(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)
    }

    /// The existing key, or a new one (made here, never sent anywhere).
    pub fn key_or_create(&self) -> io::Result<PrivateKey> {
        if let Some(k) = self.key()? {
            return Ok(k);
        }
        let k = PrivateKey::generate()?;
        self.write_private(&self.key_path(), format!("{}\n", k.to_base64()).as_bytes())?;
        Ok(k)
    }

    pub fn key(&self) -> io::Result<Option<PrivateKey>> {
        #[cfg(unix)]
        if let Ok(m) = fs::symlink_metadata(self.key_path()) {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            // A key anyone else could read, or that is not this user's own file, is not trusted.
            if !m.file_type().is_file() || m.permissions().mode() & 0o077 != 0 || m.uid() != current_uid()? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the stored tunnel key is not a private file of this user (mode 0600); enroll again",
                ));
            }
        }
        match fs::read_to_string(self.key_path()) {
            Ok(s) => PrivateKey::from_base64(&s)
                .map(Some)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "the stored tunnel key is damaged")),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn load(&self) -> io::Result<Option<State>> {
        let bytes = match fs::read(self.state_path()) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, format!("state.json: {m}"));
        let f: StateFile = serde_json::from_slice(&bytes).map_err(|e| bad(&e.to_string()))?;
        if !valid_token(&f.client_token) {
            return Err(bad("client token"));
        }
        let config = TunnelConfig::from_wire(f.tunnel).map_err(|e| bad(&e.0))?;
        Ok(Some(State { client_token: f.client_token, config, lock: f.lock }))
    }

    pub fn save(&self, s: &State) -> io::Result<()> {
        let f = StateFile { client_token: s.client_token.clone(), lock: s.lock, tunnel: s.config.to_wire() };
        let mut data = serde_json::to_vec_pretty(&f).map_err(io::Error::other)?;
        data.push(b'\n');
        self.write_private(&self.state_path(), &data)
    }
}

/// Made 0700 in one step; an existing directory is trusted only if it is a real directory (not a link) owned by
/// this user (root, for the service).
#[cfg(unix)]
fn lock_down(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => return Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.file_type().is_symlink() || m.uid() != current_uid()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{} is not a directory owned by this user; remove it and run the command again", dir.display()),
        ));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(target_os = "linux")]
fn current_uid() -> io::Result<u32> {
    // SAFETY: geteuid has no preconditions.
    Ok(unsafe { libc::geteuid() })
}

#[cfg(all(unix, not(target_os = "linux")))]
fn current_uid() -> io::Result<u32> {
    use std::os::unix::fs::MetadataExt as _;
    // Without libc here: the owner of a file this process just made.
    let p = std::env::temp_dir().join(format!("mirage-connect-uid-{}", std::process::id()));
    fs::write(&p, b"")?;
    let uid = fs::metadata(&p)?.uid();
    let _ = fs::remove_file(&p);
    Ok(uid)
}

/// Creates `path` fresh: whatever is there (a file, or a link someone planted) is unlinked first, and the new file
/// is made with O_CREAT|O_EXCL|O_NOFOLLOW, so a write can never land somewhere else.
#[cfg(unix)]
pub fn create_exclusive(path: &Path, mode: u32) -> io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    fs::OpenOptions::new().write(true).create_new(true).custom_flags(libc_nofollow()).mode(mode).open(path)
}

#[cfg(target_os = "linux")]
fn libc_nofollow() -> i32 {
    libc::O_NOFOLLOW
}

#[cfg(all(unix, not(target_os = "linux")))]
fn libc_nofollow() -> i32 {
    0x100 // O_NOFOLLOW on the BSDs and macOS (development builds only)
}

#[cfg(unix)]
fn create_private(path: &Path) -> io::Result<fs::File> {
    create_exclusive(path, 0o600)
}

#[cfg(windows)]
fn lock_down(dir: &Path) -> io::Result<()> {
    crate::windows::acl::protect(dir)
}

/// Windows: unlinked first, then CREATE_NEW, which fails on anything (a link included) already at the path.
#[cfg(windows)]
pub fn create_exclusive(path: &Path, _mode: u32) -> io::Result<fs::File> {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    fs::OpenOptions::new().write(true).create_new(true).open(path)
}

#[cfg(windows)]
fn create_private(path: &Path) -> io::Result<fs::File> {
    // The directory's protected ACL is inherited by every file made in it.
    create_exclusive(path, 0o600)
}

// The Windows side of the directory's protection is tested in windows/acl.rs.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::config::tests::svc_tunnel;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("mirage-connect-test-{}-{name}", std::process::id()));
        let _ = fs::create_dir_all(&d);
        d.join("state")
    }

    #[test]
    fn round_trips_and_keeps_the_key() {
        let st = Store::new(scratch("rt"));
        assert!(st.load().unwrap().is_none());
        let k1 = st.key_or_create().unwrap();
        let k2 = st.key_or_create().unwrap();
        assert_eq!(k1.bytes(), k2.bytes());
        let s = State { client_token: "a".repeat(43), config: svc_tunnel(), lock: true };
        st.save(&s).unwrap();
        assert_eq!(st.load().unwrap().unwrap(), s);
    }

    #[test]
    fn files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let st = Store::new(scratch("perm"));
        st.key_or_create().unwrap();
        let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(st.dir().to_path_buf()), 0o700);
        assert_eq!(mode(st.key_path()), 0o600);
    }

    #[test]
    fn a_planted_link_is_replaced_never_followed() {
        let st = Store::new(scratch("planted"));
        st.ensure_dir().unwrap();
        let victim = scratch("planted-victim").with_file_name("victim");
        fs::write(&victim, b"untouched").unwrap();
        std::os::unix::fs::symlink(&victim, st.dir().join("tunnel.tmp")).unwrap();
        st.key_or_create().unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        // And the same for create_exclusive itself.
        let p = st.dir().join("x.new");
        std::os::unix::fs::symlink(&victim, &p).unwrap();
        use std::io::Write as _;
        create_exclusive(&p, 0o600).unwrap().write_all(b"new").unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert!(!fs::symlink_metadata(&p).unwrap().file_type().is_symlink());
    }

    #[test]
    fn refuses_a_key_others_can_read() {
        use std::os::unix::fs::PermissionsExt as _;
        let st = Store::new(scratch("loosekey"));
        st.key_or_create().unwrap();
        fs::set_permissions(st.key_path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(st.key().unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn refuses_a_linked_state_dir() {
        let target = scratch("link-target");
        fs::create_dir_all(&target).unwrap();
        let link = scratch("link").with_file_name("state-link");
        let _ = std::os::unix::fs::symlink(&target, &link);
        let e = Store::new(link).ensure_dir().unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn refuses_a_tampered_state() {
        let st = Store::new(scratch("bad"));
        st.ensure_dir().unwrap();
        fs::write(st.state_path(), br#"{"clientToken":"x","lock":true,"tunnel":{}}"#).unwrap();
        assert!(st.load().is_err());
    }
}
