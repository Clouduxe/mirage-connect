//! The Linux data plane: what the Mirage setup script (`up`, `down`, `status`) does, with the same interface,
//! mark, table, rule preferences and firewall table, so a server can move from the script to the app and back.
//!
//! The tunnel is the kernel's (driven over netlink). A kernel without it gets the user-space engine on a TUN
//! device of the same name. The firewall table is loaded with `nft -f -` from a fixed path and fixed arguments;
//! the table text goes on stdin and is built only from typed values (`nft::Rules`).

pub mod netlink;
mod tun;

use std::fs;
use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use crate::config::{TunnelConfig, IFNAME, KEEPALIVE_S, MARK, PREF, TABLE};
use crate::engine::EngineSlot;
use crate::keys::PrivateKey;
use crate::nft;
use crate::plane::{DataPlane, PlaneError, PlaneStats};

use netlink::{RuleMatch, Socket, WireGuard};

const NFT_PATHS: [&str; 4] = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"];

fn nft_path() -> Option<&'static str> {
    NFT_PATHS.iter().copied().find(|p| fs::metadata(p).is_ok())
}

/// Loads a ruleset with `nft -f -`.
pub fn nft_load(text: &str) -> Result<(), PlaneError> {
    let nft =
        nft_path().ok_or_else(|| PlaneError::new("firewall-failed", "nftables (the nft command) is not installed"))?;
    let mut child = Command::new(nft)
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env_clear()
        .spawn()
        .map_err(|e| PlaneError::new("firewall-failed", format!("could not run nft: {e}")))?;
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(text.as_bytes())
        .map_err(|e| PlaneError::new("firewall-failed", e.to_string()))?;
    let out = child.wait_with_output().map_err(|e| PlaneError::new("firewall-failed", e.to_string()))?;
    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stderr);
        return Err(PlaneError::new("firewall-failed", format!("nft refused the table: {}", msg.trim())));
    }
    Ok(())
}

fn sysctl_path(name: &str) -> String {
    format!("/proc/sys/net/ipv4/conf/{name}/rp_filter")
}

/// Players arrive on the tunnel from addresses this server routes elsewhere, so strict reverse-path filtering would
/// drop them. The kernel applies max(all, interface): loose (2) on the tunnel is enough.
fn rp_filter_ok(rt: &mut Socket, index: i32) -> Result<(), PlaneError> {
    // Set over netlink: the service runs with /proc/sys read-only (ProtectKernelTunables).
    let _ = netlink::set_rp_filter(rt, index, 2);
    let read = |n: &str| fs::read_to_string(sysctl_path(n)).ok().and_then(|s| s.trim().parse::<u8>().ok()).unwrap_or(0);
    if read("all").max(read(IFNAME)) == 1 {
        return Err(PlaneError::new(
            "rp-filter-strict",
            format!("reverse-path filtering is strict on {IFNAME} and could not be relaxed"),
        ));
    }
    Ok(())
}

/// This server's own address: the source of its default route (the script's `ip -4 route get 1.1.1.1`), unless
/// MIRAGE_LOCAL_IP names it.
pub fn local_ip() -> Result<Ipv4Addr, PlaneError> {
    if let Ok(v) = std::env::var("MIRAGE_LOCAL_IP") {
        return v.parse().map_err(|_| PlaneError::new("no-local-address", "MIRAGE_LOCAL_IP is not an IPv4 address"));
    }
    let mut s = Socket::route().map_err(|e| PlaneError::new("network-setup-failed", e.to_string()))?;
    netlink::route_src(&mut s, Ipv4Addr::new(1, 1, 1, 1))
        .map_err(|e| PlaneError::new("network-setup-failed", e.to_string()))?
        .ok_or_else(|| {
            PlaneError::new("no-local-address", "could not find this server's own address; set MIRAGE_LOCAL_IP")
        })
}

enum Mode {
    Kernel(WireGuard),
    User { slot: Arc<EngineSlot>, _tun: Arc<tun::Tun>, closing: Arc<std::sync::atomic::AtomicBool> },
}

pub struct Linux {
    mode: Option<Mode>,
    index: i32,
    host_key: [u8; 32],
    /// The table last loaded, and whether it carries the lock: what `verify` checks for and restores.
    rules: Option<(String, bool)>,
    /// Set by the nftables change watcher.
    nft_changed: Arc<AtomicBool>,
    watching: bool,
}

/// The parts of the loaded table that must all still be there, rule bodies included (a flushed chain keeps its
/// name). The lock's chain only when the lock is on.
fn intact(listing: &str, lock: bool) -> bool {
    let always = [
        "chain tunnel_in",
        "\"mirage tunnel guard\"",
        "chain pre_mark",
        "chain pre_nat",
        "dnat ip to",
        "chain out_route",
        "chain post_nat",
        "snat ip to",
        "chain post_mss",
    ];
    always.iter().all(|m| listing.contains(m))
        && (!lock || (listing.contains("chain lock") && listing.contains("\"mirage lock\"")))
}

/// `nft list table inet mirage`, or None when the table is not there.
fn nft_list() -> Option<String> {
    let nft = nft_path()?;
    let out = Command::new(nft)
        .args(["list", "table", "inet", "mirage"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .output()
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn nl(e: io::Error) -> PlaneError {
    PlaneError::new("network-setup-failed", e.to_string())
}

impl Linux {
    pub fn new() -> Self {
        Self {
            mode: None,
            index: 0,
            host_key: [0; 32],
            rules: None,
            nft_changed: Arc::new(AtomicBool::new(false)),
            watching: false,
        }
    }

    fn make_link(&mut self, rt: &mut Socket, cfg: &TunnelConfig, key: &PrivateKey) -> Result<(), PlaneError> {
        let host = cfg.host_key.expect("checked by the caller");
        if let Some(Mode::User { slot, .. }) = &self.mode {
            // A new host key or endpoint: a new engine for the new peer; the old one is stopped and joined before
            // this returns, so a rotated-out key is never trusted again.
            slot.retarget(key, &host, cfg.endpoint)
                .map_err(|e| PlaneError::new("no-tunnel-support", format!("could not restart the tunnel: {e}")))?;
            self.host_key = host;
            return Ok(());
        }
        let mut existing = netlink::if_index(IFNAME);
        // As the script does: creating the link first also loads the kernel's tunnel module on demand, on a host
        // where nothing has loaded it yet (after a reboot).
        if existing.is_none() && netlink::link_add(rt, IFNAME, "wireguard").is_ok() {
            existing = netlink::if_index(IFNAME);
        }
        let wg = WireGuard::open().map_err(nl)?;
        if let Some(mut wg) = wg {
            if existing.is_none() {
                netlink::link_add(rt, IFNAME, "wireguard").map_err(nl)?;
            }
            let index =
                netlink::if_index(IFNAME).ok_or_else(|| nl(io::Error::other("the tunnel interface vanished")))?;
            // Replaces the peer list: a new host key or endpoint takes the old peer's place at once.
            wg.set(index, key.bytes(), &host, cfg.endpoint, KEEPALIVE_S).map_err(nl)?;
            self.index = index;
            self.mode = Some(Mode::Kernel(wg));
        } else {
            if let Some(i) = existing {
                // A leftover link of another kind (an earlier run's): remove it, then start over.
                let _ = netlink::link_del(rt, i);
            }
            let t = Arc::new(tun::Tun::open(IFNAME).map_err(|e| {
                PlaneError::new(
                    "no-tunnel-support",
                    format!("no tunnel support in this kernel, and no TUN device: {e}"),
                )
            })?);
            let writer = Arc::clone(&t);
            let slot = EngineSlot::start(key, &host, cfg.endpoint, Arc::new(move |p: &mut [u8]| drop(writer.write(p))))
                .map_err(|e| PlaneError::new("no-tunnel-support", e.to_string()))?;
            let closing = Arc::new(std::sync::atomic::AtomicBool::new(false));
            spawn_reader(&slot, &t, &closing);
            self.index = netlink::if_index(IFNAME).ok_or_else(|| nl(io::Error::other("the TUN interface vanished")))?;
            self.mode = Some(Mode::User { slot, _tun: t, closing });
        }
        self.host_key = host;
        Ok(())
    }
}

impl Default for Linux {
    fn default() -> Self {
        Self::new()
    }
}

/// Packets the kernel routes into the TUN device go to whichever engine is current.
fn spawn_reader(slot: &Arc<EngineSlot>, t: &Arc<tun::Tun>, closing: &Arc<std::sync::atomic::AtomicBool>) {
    let (slot, t, closing) = (Arc::clone(slot), Arc::clone(t), Arc::clone(closing));
    std::thread::spawn(move || {
        let mut pkt = vec![0u8; 65_535];
        let mut buf = vec![0u8; 65_535 + 64];
        while !closing.load(std::sync::atomic::Ordering::SeqCst) {
            match t.read(&mut pkt) {
                Ok(n) if n > 0 => slot.send_packet(&pkt[..n], &mut buf),
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
    });
}

impl DataPlane for Linux {
    fn kind(&self) -> &'static str {
        match self.mode {
            Some(Mode::User { .. }) => "userspace",
            _ => "kernel",
        }
    }

    fn apply(&mut self, cfg: &TunnelConfig, key: &PrivateKey, lock: bool) -> Result<(), PlaneError> {
        let local = local_ip()?;
        let mut rt = Socket::route().map_err(nl)?;
        self.make_link(&mut rt, cfg, key)?;
        netlink::link_set(&mut rt, self.index, u32::from(cfg.mtu), true).map_err(nl)?;
        netlink::addr_replace(&mut rt, self.index, cfg.inner, 31).map_err(nl)?;
        rp_filter_ok(&mut rt, self.index)?;
        // Players come from anywhere, but no route is added for them in the main table: this server's own traffic
        // keeps its path, and only tunnel flows (marked, or from the inner address) use the tunnel's table.
        netlink::default_route_replace(&mut rt, self.index, TABLE).map_err(nl)?;
        netlink::rule_del_all(&mut rt, PREF).map_err(nl)?;
        netlink::rule_del_all(&mut rt, PREF + 1).map_err(nl)?;
        netlink::rule_add(&mut rt, PREF, RuleMatch::FwMark(MARK), TABLE).map_err(nl)?;
        netlink::rule_add(&mut rt, PREF + 1, RuleMatch::From(cfg.inner), TABLE).map_err(nl)?;
        let text = nft::Rules { cfg, local, lock, ifname: IFNAME, mark: MARK }.render();
        nft_load(&text)?;
        self.rules = Some((text, lock));
        if !self.watching {
            // Any change to the nftables ruleset (a `flush ruleset`, an nftables.service reload) wakes `verify`.
            self.watching = netlink::watch_nftables(Arc::clone(&self.nft_changed)).is_ok();
        }
        if let Ok(Some(name)) = netlink::default_route_ifname() {
            if ["docker", "br-", "pterodactyl"].iter().any(|p| name.starts_with(p)) {
                eprintln!(
                    "mirage-connect: warning: this server's default route leaves through {name}, a container bridge \
                     name the lock exempts; the lock does not protect the game ports on that interface"
                );
            }
        }
        Ok(())
    }

    fn verify(&mut self) -> Result<bool, PlaneError> {
        let Some((text, lock)) = &self.rules else { return Ok(false) };
        if nft_list().is_some_and(|l| intact(&l, *lock)) {
            return Ok(false);
        }
        nft_load(text)?;
        match nft_list() {
            Some(l) if intact(&l, *lock) => Ok(true),
            _ => Err(PlaneError::new("firewall-failed", "the firewall table was removed and could not be restored")),
        }
    }

    fn firewall_changed(&self) -> bool {
        self.nft_changed.swap(false, Ordering::SeqCst)
    }

    fn stats(&mut self) -> PlaneStats {
        match &mut self.mode {
            Some(Mode::Kernel(wg)) => {
                let peers = wg.get(self.index).unwrap_or_default();
                let (_, st) = peers.into_iter().find(|(k, _)| *k == self.host_key).unwrap_or_default();
                PlaneStats {
                    handshake_age: st.last_handshake.and_then(|t| SystemTime::now().duration_since(t).ok()),
                    rx: st.rx,
                    tx: st.tx,
                }
            }
            Some(Mode::User { slot, .. }) => {
                let s = slot.current().stats();
                PlaneStats { handshake_age: s.handshake_age, rx: s.rx, tx: s.tx }
            }
            None => PlaneStats::default(),
        }
    }

    fn kick(&mut self) {
        if let Some(Mode::User { slot, .. }) = &self.mode {
            slot.current().kick();
        }
        // The kernel path re-sends the peer on the next apply, which the caller does on reconnect.
    }

    fn down(&mut self) {
        self.rules = None;
        let user = self.mode.take();
        if let Some(Mode::User { slot, closing, .. }) = &user {
            closing.store(true, std::sync::atomic::Ordering::SeqCst);
            slot.stop();
        }
        // Deleting the link wakes the reader (its read fails) and it sees `closing`.
        teardown();
        drop(user);
    }
}

/// Removes everything `apply` made (the script's `down`); the key stays.
pub fn teardown() {
    let _ = nft_load(nft::REMOVE);
    if let Ok(mut rt) = Socket::route() {
        let _ = netlink::rule_del_all(&mut rt, PREF);
        let _ = netlink::rule_del_all(&mut rt, PREF + 1);
        let _ = netlink::default_route_del(&mut rt, TABLE);
        if let Some(i) = netlink::if_index(IFNAME) {
            let _ = netlink::link_del(&mut rt, i);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(lock: bool) -> String {
        let cfg = crate::config::tests::svc_tunnel();
        nft::Rules { cfg: &cfg, local: Ipv4Addr::new(198, 51, 100, 20), lock, ifname: IFNAME, mark: MARK }.render()
    }

    #[test]
    fn a_damaged_table_is_noticed() {
        assert!(intact(&table(true), true));
        assert!(intact(&table(false), false));
        assert!(!intact(&table(false), true), "the lock is missing");
        assert!(!intact("", false));
        // A flushed chain keeps its name but loses its rules.
        let flushed = table(true).replace("counter drop comment \"mirage lock\"", "");
        assert!(!intact(&flushed, true));
        let no_dnat = table(true).replace("dnat ip to", "");
        assert!(!intact(&no_dnat, true));
    }
}
