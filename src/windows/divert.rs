//! WinDivert 2.x, loaded at run time from the install directory (never from the search path). It is used
//! unmodified and dynamically, under its LGPL-3.0 licence, which ships beside it.

use std::ffi::{c_void, CString};
use std::io;
use std::path::Path;

use libloading::{Library, Symbol};

type Handle = *mut c_void;
const LAYER_NETWORK: u32 = 0;
const SHUTDOWN_BOTH: u32 = 3;
/// WINDIVERT_FLAG_DROP: matching packets are dropped in the driver, none reaches this process.
pub const FLAG_DROP: u64 = 0x0002;

/// WINDIVERT_ADDRESS: 80 bytes, kept opaque.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct Address([u8; 80]);

impl Address {
    pub fn zeroed() -> Self {
        Self([0; 80])
    }
}

type OpenFn = unsafe extern "C" fn(*const std::ffi::c_char, u32, i16, u64) -> Handle;
type RecvFn = unsafe extern "C" fn(Handle, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type SendFn = unsafe extern "C" fn(Handle, *const c_void, u32, *mut u32, *const Address) -> i32;
type ShutdownFn = unsafe extern "C" fn(Handle, u32) -> i32;
type CloseFn = unsafe extern "C" fn(Handle) -> i32;

pub struct Divert {
    _lib: Library,
    handle: Handle,
    recv: RecvFn,
    send: SendFn,
    shutdown: ShutdownFn,
    close: CloseFn,
}

// SAFETY: a WinDivert handle may be used from several threads (the manual's own multi-threaded example does);
// the struct only holds the handle and function pointers.
unsafe impl Send for Divert {}
// SAFETY: as above.
unsafe impl Sync for Divert {}

impl Divert {
    /// Opens a network-layer handle at priority 0 for `filter` (flags 0: capture; FLAG_DROP: drop in the driver).
    pub fn open(dir: &Path, filter: &str, flags: u64) -> io::Result<Self> {
        let path = dir.join("WinDivert.dll");
        // SAFETY: loading the signed library shipped beside this binary, by full path.
        let lib = unsafe { Library::new(&path) }.map_err(|e| io::Error::other(format!("{}: {e}", path.display())))?;
        // SAFETY: the symbol types match WinDivert 2.x's exported C functions.
        let (open, recv, send, shutdown, close) = unsafe {
            let open: Symbol<OpenFn> = lib.get(b"WinDivertOpen\0").map_err(io::Error::other)?;
            let recv: Symbol<RecvFn> = lib.get(b"WinDivertRecv\0").map_err(io::Error::other)?;
            let send: Symbol<SendFn> = lib.get(b"WinDivertSend\0").map_err(io::Error::other)?;
            let shutdown: Symbol<ShutdownFn> = lib.get(b"WinDivertShutdown\0").map_err(io::Error::other)?;
            let close: Symbol<CloseFn> = lib.get(b"WinDivertClose\0").map_err(io::Error::other)?;
            (*open, *recv, *send, *shutdown, *close)
        };
        let f = CString::new(filter).map_err(io::Error::other)?;
        // SAFETY: f is NUL-terminated and outlives the call.
        let handle = unsafe { open(f.as_ptr(), LAYER_NETWORK, 0, flags) };
        if handle.is_null() || handle as isize == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { _lib: lib, handle, recv, send, shutdown, close })
    }

    pub fn recv(&self, buf: &mut [u8], addr: &mut Address) -> io::Result<usize> {
        let mut n = 0u32;
        // SAFETY: buf and addr are valid for writes of the given sizes.
        let ok = unsafe { (self.recv)(self.handle, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n, addr) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }

    /// Re-injects a packet unchanged, with the address it was captured with.
    pub fn send(&self, pkt: &[u8], addr: &Address) -> io::Result<()> {
        let mut n = 0u32;
        // SAFETY: pkt and addr are valid for reads of the given sizes.
        let ok = unsafe { (self.send)(self.handle, pkt.as_ptr().cast(), pkt.len() as u32, &mut n, addr) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Wakes any thread blocked in `recv` (it then fails) and stops capturing.
    pub fn shutdown(&self) {
        // SAFETY: the handle is open until drop.
        unsafe { (self.shutdown)(self.handle, SHUTDOWN_BOTH) };
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed exactly once.
        unsafe { (self.close)(self.handle) };
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn address_is_windivert_sized() {
        assert_eq!(std::mem::size_of::<super::Address>(), 80);
    }
}
