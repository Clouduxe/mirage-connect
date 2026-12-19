//! The state directory: owned by Administrators, readable and writable by SYSTEM and Administrators only, with a
//! protected ACL (nothing inherited from ProgramData, where any user may create folders).
//!
//! A directory that does not exist yet is created with that security descriptor in the same call, so there is no
//! moment when it exists with other rights. A directory that already exists is trusted only if it is not a link
//! and is owned by SYSTEM or Administrators, and so is every entry in it: a user who made the folder first (and so
//! owns it, and could always rewrite its ACL) is refused, never adopted.

use std::io;
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::MetadataExt as _;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, IsWellKnownSid, WinBuiltinAdministratorsSid,
    WinLocalSystemSid, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

/// Owner Administrators (BA); full control for SYSTEM (SY) and Administrators, inherited by files and folders;
/// `P` drops every inherited entry.
pub const SDDL: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

pub fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

/// A security descriptor made by LocalAlloc, freed on drop.
struct Sd(PSECURITY_DESCRIPTOR);

impl Drop for Sd {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the descriptor came from LocalAlloc (inside a Win32 call) and is freed once.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn from_sddl(s: &str) -> io::Result<Sd> {
    let w = wide(s.as_ref());
    let mut sd = ptr::null_mut();
    // SAFETY: w is NUL-terminated; sd receives a LocalAlloc'd descriptor owned by the returned Sd.
    if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w.as_ptr(), 1, &mut sd, ptr::null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Sd(sd))
}

fn trusted_sid(sid: PSID) -> bool {
    // SAFETY: sid points into a live descriptor.
    !sid.is_null()
        && unsafe {
            IsWellKnownSid(sid, WinLocalSystemSid) != 0 || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0
        }
}

/// Whether `path` is owned by SYSTEM or Administrators.
pub fn owner_trusted(path: &Path) -> io::Result<bool> {
    let w = wide(path.as_os_str());
    let mut owner: PSID = ptr::null_mut();
    let mut sd = ptr::null_mut();
    // SAFETY: w is NUL-terminated; owner points into sd, which the Sd guard frees after the check.
    let e = unsafe {
        GetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    let sd = Sd(sd);
    if e != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(e as i32));
    }
    let ok = trusted_sid(owner);
    drop(sd);
    Ok(ok)
}

fn refuse(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} {why}; remove it (as an administrator) and run the command again", path.display()),
    )
}

fn is_link(path: &Path) -> io::Result<bool> {
    Ok(std::fs::symlink_metadata(path)?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

pub fn protect(dir: &Path) -> io::Result<()> {
    let sd = from_sddl(SDDL)?;
    let w = wide(dir.as_os_str());
    if std::fs::symlink_metadata(dir).is_err() {
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        // SAFETY: w is NUL-terminated; sa and the descriptor it points at live until return.
        if unsafe { CreateDirectoryW(w.as_ptr(), &sa) } != 0 {
            return Ok(());
        }
        // Lost a race with another creator: fall through and judge what is there now.
    }
    if is_link(dir)? || !std::fs::symlink_metadata(dir)?.is_dir() {
        return Err(refuse(dir, "is not a plain folder"));
    }
    if !owner_trusted(dir)? {
        return Err(refuse(dir, "is owned by a user other than SYSTEM or Administrators"));
    }
    for entry in std::fs::read_dir(dir)? {
        let p = entry?.path();
        if is_link(&p)? {
            return Err(refuse(&p, "is a link"));
        }
        if !owner_trusted(&p)? {
            return Err(refuse(&p, "is owned by a user other than SYSTEM or Administrators"));
        }
    }
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let (mut present, mut defaulted) = (0, 0);
    // SAFETY: sd is a valid descriptor; the out-pointers are valid and point into sd.
    let ok = unsafe {
        GetSecurityDescriptorOwner(sd.0, &mut owner, &mut defaulted) != 0
            && GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) != 0
    };
    if !ok {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: w is NUL-terminated; owner and dacl point into sd, alive until return. Setting the DACL also
    // re-applies its inheritable entries to every child.
    let e = unsafe {
        SetNamedSecurityInfoW(
            w.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            owner,
            ptr::null_mut(),
            dacl,
            ptr::null(),
        )
    };
    if e != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(e as i32));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("mirage-connect-acl-{}-{name}", std::process::id()))
    }

    /// A folder made first by an ordinary user is refused, never adopted. (Run unelevated, the folder this test
    /// makes is the user's own; run elevated, Windows makes Administrators its owner, which is trusted.)
    #[test]
    fn a_pre_created_user_folder_is_refused() {
        let d = scratch("hostile");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("tunnel.key"), b"planted").unwrap();
        let user_owned = !owner_trusted(&d).unwrap();
        let r = protect(&d);
        if user_owned {
            let e = r.unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{e}");
        } else {
            assert!(r.is_ok(), "{r:?}");
            assert!(owner_trusted(&d).unwrap());
        }
    }

    #[test]
    fn a_new_folder_is_created_owned_by_administrators_or_not_at_all() {
        let d = scratch("fresh");
        match protect(&d) {
            Ok(()) => assert!(owner_trusted(&d).unwrap()),
            // Unelevated, Windows refuses to make Administrators the owner: nothing is created.
            Err(_) => assert!(std::fs::symlink_metadata(&d).is_err()),
        }
    }

    #[test]
    fn sddl_parses() {
        assert!(from_sddl(SDDL).is_ok());
    }
}
