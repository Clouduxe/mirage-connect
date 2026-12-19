//! The Windows data plane (docs/windows-dataplane.md): the Mirage adapter (Wintun), the tunnel protocol in user
//! space, the packet capture (WinDivert) and the port lock (WFP). The packet decisions are `xlate`'s.

pub mod acl;
mod divert;
pub mod svc;
mod wfp;

use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

use windows_sys::Win32::Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateUnicastIpAddressEntry, GetIpInterfaceEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    SetIpInterfaceEntry, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::Networking::WinSock::{IpDadStatePreferred, AF_INET};

use crate::config::TunnelConfig;
use crate::engine::EngineSlot;
use crate::keys::PrivateKey;
use crate::plane::{DataPlane, PlaneError, PlaneStats};
use crate::xlate::{divert_filter, inbound_lock_filter, Inbound, Outbound, Xlate};

const ADAPTER_NAME: &str = "Mirage";
#[allow(clippy::unusual_byte_groupings)] // a GUID, in its usual 8-4-4-4-12 grouping
const ADAPTER_GUID: u128 = 0x4d1ac0de_7a11_4e5b_9c3e_00000000ada9;
const ADAPTER_METRIC: u32 = 9999;

/// The directory of the running binary: the drivers' libraries are loaded from here only, never from the search
/// path.
pub fn install_dir() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    exe.parent().map(PathBuf::from).ok_or_else(|| io::Error::other("no install directory"))
}

/// This server's own address: the source Windows picks for the default route (no packet is sent), unless
/// MIRAGE_LOCAL_IP names it.
pub fn local_ip() -> Result<Ipv4Addr, PlaneError> {
    if let Ok(v) = std::env::var("MIRAGE_LOCAL_IP") {
        return v.parse().map_err(|_| PlaneError::new("no-local-address", "MIRAGE_LOCAL_IP is not an IPv4 address"));
    }
    let s = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("1.1.1.1:53").map(|()| s));
    match s.and_then(|s| s.local_addr()) {
        Ok(SocketAddr::V4(a)) if !a.ip().is_unspecified() => Ok(*a.ip()),
        _ => Err(PlaneError::new("no-local-address", "could not find this server's own address; set MIRAGE_LOCAL_IP")),
    }
}

fn win32(what: &str, code: u32) -> PlaneError {
    PlaneError::new("driver-failed", format!("{what}: {}", io::Error::from_raw_os_error(code as i32)))
}

/// Address, MTU, weak host receive, no default routes, a high metric: through IP Helper only, never netsh.
fn configure_adapter(luid: u64, cfg: &TunnelConfig) -> Result<(), PlaneError> {
    // SAFETY: plain data, initialised by the API's own initialiser before use.
    let mut a: MIB_UNICASTIPADDRESS_ROW = unsafe { std::mem::zeroed() };
    // SAFETY: a is a valid row.
    unsafe { InitializeUnicastIpAddressEntry(&mut a) };
    a.InterfaceLuid.Value = luid;
    a.Address.Ipv4.sin_family = AF_INET;
    a.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(cfg.inner.octets());
    a.OnLinkPrefixLength = 31;
    a.DadState = IpDadStatePreferred;
    // SAFETY: a is fully initialised.
    let e = unsafe { CreateUnicastIpAddressEntry(&a) };
    if e != NO_ERROR && e != ERROR_OBJECT_ALREADY_EXISTS {
        return Err(win32("could not set the Mirage adapter's address", e));
    }
    // SAFETY: as above.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    // SAFETY: row is a valid row.
    unsafe { InitializeIpInterfaceEntry(&mut row) };
    row.Family = AF_INET;
    row.InterfaceLuid.Value = luid;
    // SAFETY: Family and InterfaceLuid are set, as the API requires.
    let e = unsafe { GetIpInterfaceEntry(&mut row) };
    if e != NO_ERROR {
        return Err(win32("could not read the Mirage adapter", e));
    }
    row.SitePrefixLength = 0;
    row.NlMtu = u32::from(cfg.mtu);
    row.WeakHostReceive = true;
    row.WeakHostSend = false;
    row.UseAutomaticMetric = false;
    row.Metric = ADAPTER_METRIC;
    row.DisableDefaultRoutes = true;
    // SAFETY: row came from GetIpInterfaceEntry, with SitePrefixLength 0 for IPv4.
    let e = unsafe { SetIpInterfaceEntry(&mut row) };
    if e != NO_ERROR {
        return Err(win32("could not configure the Mirage adapter", e));
    }
    Ok(())
}

struct Running {
    cfg: TunnelConfig,
    lock: bool,
    slot: Arc<EngineSlot>,
    session: Arc<wintun::Session>,
    divert: Arc<divert::Divert>,
    /// Drops inbound game-port packets that did not come through the tunnel (only while the lock is on).
    _lock_drop: Option<divert::Divert>,
    _adapter: Arc<wintun::Adapter>,
    luid: u64,
    workers: Vec<JoinHandle<()>>,
}

pub struct Windows {
    running: Option<Running>,
}

impl Windows {
    pub fn new() -> Self {
        Self { running: None }
    }

    fn start(&mut self, cfg: &TunnelConfig, key: &PrivateKey, lock: bool) -> Result<(), PlaneError> {
        let host = cfg.host_key.expect("checked by the caller");
        let local = local_ip()?;
        let dir = install_dir().map_err(|e| PlaneError::new("driver-missing", e.to_string()))?;
        // SAFETY: loads the signed wintun.dll shipped beside this binary, by full path.
        let wt = unsafe { wintun::load_from_path(dir.join("wintun.dll")) }
            .map_err(|e| PlaneError::new("driver-missing", format!("wintun.dll: {e}")))?;
        let adapter = match wintun::Adapter::open(&wt, ADAPTER_NAME) {
            Ok(a) => a,
            Err(_) => wintun::Adapter::create(&wt, ADAPTER_NAME, ADAPTER_NAME, Some(ADAPTER_GUID))
                .map_err(|e| PlaneError::new("driver-failed", format!("could not create the Mirage adapter: {e}")))?,
        };
        // SAFETY: NET_LUID_LH is a union over one u64; Value is always initialised.
        let luid = unsafe { adapter.get_luid().Value };
        configure_adapter(luid, cfg)?;
        let session = Arc::new(
            adapter
                .start_session(wintun::MAX_RING_CAPACITY)
                .map_err(|e| PlaneError::new("driver-failed", format!("could not start the Mirage adapter: {e}")))?,
        );
        let xlate = Arc::new(Mutex::new(Xlate::new(cfg, local)));

        // Tunnel to stack: checked and rewritten by xlate, then written to the adapter.
        let (x_in, s_in) = (Arc::clone(&xlate), Arc::clone(&session));
        let deliver = Arc::new(move |p: &mut [u8]| {
            let verdict = x_in.lock().unwrap_or_else(std::sync::PoisonError::into_inner).inbound(p, Instant::now());
            if verdict == Inbound::Deliver {
                if let Ok(mut out) = s_in.allocate_send_packet(p.len() as u16) {
                    out.bytes_mut().copy_from_slice(p);
                    s_in.send_packet(out);
                }
            }
        });
        let slot = EngineSlot::start(key, &host, cfg.endpoint, deliver)
            .map_err(|e| PlaneError::new("endpoint-unreachable", e.to_string()))?;

        let filter = divert_filter(cfg, local);
        let divert = Arc::new(
            divert::Divert::open(&dir, &filter, 0)
                .map_err(|e| PlaneError::new("driver-failed", format!("could not start the packet capture: {e}")))?,
        );
        let mut workers = Vec::new();
        // Stack to tunnel: replies to tunnel players and announcements go in; anything else back out unchanged.
        let (x_out, d_out, slot_out) = (Arc::clone(&xlate), Arc::clone(&divert), Arc::clone(&slot));
        workers.push(std::thread::spawn(move || {
            let mut pkt = vec![0u8; 65_535];
            let mut buf = vec![0u8; 65_535 + 64];
            let mut addr = divert::Address::zeroed();
            while let Ok(n) = d_out.recv(&mut pkt, &mut addr) {
                let verdict =
                    x_out.lock().unwrap_or_else(std::sync::PoisonError::into_inner).outbound(&pkt[..n], Instant::now());
                match verdict {
                    Outbound::Tunnel(pkts) => pkts.iter().for_each(|p| slot_out.send_packet(p, &mut buf)),
                    Outbound::Pass => drop(d_out.send(&pkt[..n], &addr)),
                }
            }
        }));
        // Whatever the stack routes into the adapter itself has nowhere to go: drained and dropped.
        let s_drain = Arc::clone(&session);
        workers.push(std::thread::spawn(move || while s_drain.receive_blocking().is_ok() {}));

        let lock_drop =
            if lock {
                wfp::apply(cfg, luid).map_err(|e| PlaneError::new("firewall-failed", e.to_string()))?;
                // The same lock again below Windows' flow layer, so no flow state can carry a packet past it.
                let ifidx = adapter
                    .get_adapter_index()
                    .map_err(|e| PlaneError::new("driver-failed", format!("the Mirage adapter's index: {e}")))?;
                Some(divert::Divert::open(&dir, &inbound_lock_filter(cfg, ifidx), divert::FLAG_DROP).map_err(|e| {
                    PlaneError::new("firewall-failed", format!("could not start the inbound lock: {e}"))
                })?)
            } else {
                wfp::remove().map_err(|e| PlaneError::new("firewall-failed", e.to_string()))?;
                None
            };
        self.running = Some(Running {
            cfg: cfg.clone(),
            lock,
            slot,
            session,
            divert,
            _lock_drop: lock_drop,
            _adapter: adapter,
            workers,
            luid,
        });
        Ok(())
    }

    fn stop_running(&mut self) {
        if let Some(r) = self.running.take() {
            r.divert.shutdown();
            let _ = r.session.shutdown();
            r.slot.stop();
            for w in r.workers {
                let _ = w.join();
            }
        }
    }
}

impl Default for Windows {
    fn default() -> Self {
        Self::new()
    }
}

impl DataPlane for Windows {
    fn kind(&self) -> &'static str {
        "windows"
    }

    fn apply(&mut self, cfg: &TunnelConfig, key: &PrivateKey, lock: bool) -> Result<(), PlaneError> {
        if let Some(r) = &self.running {
            if r.cfg == *cfg && r.lock == lock {
                return Ok(());
            }
            // Only the host key changed: a new engine for the new peer, the old one stopped and joined first. (A new
            // endpoint restarts everything, since the capture filter names the endpoint.)
            let mut same_rest = r.cfg.clone();
            same_rest.host_key = cfg.host_key;
            same_rest.key_gen = cfg.key_gen;
            if same_rest == *cfg && r.lock == lock {
                let host = cfg.host_key.expect("checked by the caller");
                r.slot
                    .retarget(key, &host, cfg.endpoint)
                    .map_err(|e| PlaneError::new("endpoint-unreachable", e.to_string()))?;
                if let Some(r) = &mut self.running {
                    r.cfg = cfg.clone();
                }
                return Ok(());
            }
            self.stop_running();
        }
        let r = self.start(cfg, key, lock);
        if r.is_err() {
            self.stop_running();
        }
        r
    }

    fn stats(&mut self) -> PlaneStats {
        self.running.as_ref().map_or_else(PlaneStats::default, |r| {
            let s = r.slot.current().stats();
            PlaneStats { handshake_age: s.handshake_age, rx: s.rx, tx: s.tx }
        })
    }

    fn kick(&mut self) {
        if let Some(r) = &self.running {
            r.slot.current().kick();
        }
    }

    fn down(&mut self) {
        self.stop_running();
        let _ = wfp::remove();
    }

    fn verify(&mut self) -> Result<bool, PlaneError> {
        let Some(r) = &self.running else { return Ok(false) };
        if !r.lock || wfp::present().map_err(|e| PlaneError::new("firewall-failed", e.to_string()))? {
            return Ok(false);
        }
        wfp::apply(&r.cfg, r.luid).map_err(|e| PlaneError::new("firewall-failed", e.to_string()))?;
        Ok(true)
    }
}
