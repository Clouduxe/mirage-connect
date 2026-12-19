//! Just enough netlink for the tunnel: rtnetlink (link, address, route, rule) and the WireGuard generic netlink
//! family. Every message is built from typed values; nothing is parsed from text.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const NETLINK_ROUTE: i32 = 0;
const NETLINK_GENERIC: i32 = 16;

const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_MULTI: u16 = 0x2;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLA_F_NESTED: u16 = 0x8000;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;

const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;
const FRA_SRC: u16 = 2;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;

const AF_INET: u8 = 2;
const IFF_UP: u32 = 1;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RTN_UNICAST: u8 = 1;
const FR_ACT_TO_TBL: u8 = 1;

const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;
const WGDEVICE_A_IFINDEX: u16 = 1;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_PEERS: u16 = 8;
const WGDEVICE_F_REPLACE_PEERS: u32 = 1;
const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// A netlink message under construction: header, fixed family header, attributes.
pub struct Msg {
    buf: Vec<u8>,
    nests: Vec<usize>,
}

impl Msg {
    fn new(kind: u16, flags: u16, fixed: &[u8]) -> Self {
        let mut buf = vec![0u8; 16];
        buf[4..6].copy_from_slice(&kind.to_ne_bytes());
        buf[6..8].copy_from_slice(&(flags | NLM_F_REQUEST).to_ne_bytes());
        buf.extend_from_slice(fixed);
        buf.resize(align4(buf.len()), 0);
        Self { buf, nests: Vec::new() }
    }

    fn attr(&mut self, kind: u16, data: &[u8]) -> &mut Self {
        let len = 4 + data.len();
        self.buf.extend_from_slice(&(len as u16).to_ne_bytes());
        self.buf.extend_from_slice(&kind.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.buf.resize(align4(self.buf.len()), 0);
        self
    }

    fn u32(&mut self, kind: u16, v: u32) -> &mut Self {
        self.attr(kind, &v.to_ne_bytes())
    }

    fn begin(&mut self, kind: u16) -> &mut Self {
        self.nests.push(self.buf.len());
        self.buf.extend_from_slice(&[0, 0]);
        self.buf.extend_from_slice(&(kind | NLA_F_NESTED).to_ne_bytes());
        self
    }

    fn end(&mut self) -> &mut Self {
        let at = self.nests.pop().expect("nest begun");
        let len = (self.buf.len() - at) as u16;
        self.buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
        self
    }

    fn finish(&mut self, seq: u32) -> &[u8] {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        &self.buf
    }
}

/// Wipes a message that carried the private key.
impl Drop for Msg {
    fn drop(&mut self) {
        for b in self.buf.iter_mut() {
            // SAFETY: a plain write to memory this value owns; volatile so it is not optimised away.
            unsafe { std::ptr::write_volatile(b, 0) }
        }
    }
}

pub struct Attrs<'a>(&'a [u8]);

impl<'a> Iterator for Attrs<'a> {
    type Item = (u16, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        if self.0.len() < 4 {
            return None;
        }
        let len = usize::from(u16::from_ne_bytes([self.0[0], self.0[1]]));
        let kind = u16::from_ne_bytes([self.0[2], self.0[3]]) & 0x3fff;
        if len < 4 || len > self.0.len() {
            return None;
        }
        let data = &self.0[4..len];
        self.0 = &self.0[align4(len).min(self.0.len())..];
        Some((kind, data))
    }
}

pub struct Socket {
    fd: OwnedFd,
    seq: u32,
}

impl Socket {
    fn open(proto: i32) -> io::Result<Self> {
        // SAFETY: plain socket(2); the fd is owned below.
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, proto) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is a fresh descriptor nobody else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let tv = libc::timeval { tv_sec: 5, tv_usec: 0 };
        // SAFETY: setsockopt with a correctly sized timeval.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as u32,
            );
        }
        Ok(Self { fd, seq: 1 })
    }

    pub fn route() -> io::Result<Self> {
        Self::open(NETLINK_ROUTE)
    }

    pub fn generic() -> io::Result<Self> {
        Self::open(NETLINK_GENERIC)
    }

    /// Sends a request and collects the answer's payloads (after each nlmsghdr) until ACK or DONE.
    fn call(&mut self, msg: &mut Msg) -> io::Result<Vec<Vec<u8>>> {
        self.seq = self.seq.wrapping_add(1);
        let seq = self.seq;
        let data = msg.finish(seq);
        // SAFETY: data is a valid buffer; the kernel is the default destination of an unbound netlink socket.
        let n = unsafe { libc::send(self.fd.as_raw_fd(), data.as_ptr().cast(), data.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut out = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            // SAFETY: recv into an owned buffer of the given size.
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut p = &buf[..n as usize];
            while p.len() >= 16 {
                let len = u32::from_ne_bytes([p[0], p[1], p[2], p[3]]) as usize;
                let kind = u16::from_ne_bytes([p[4], p[5]]);
                let flags = u16::from_ne_bytes([p[6], p[7]]);
                let rseq = u32::from_ne_bytes([p[8], p[9], p[10], p[11]]);
                if len < 16 || len > p.len() {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "short netlink message"));
                }
                let body = &p[16..len];
                p = &p[align4(len).min(p.len())..];
                if rseq != seq {
                    continue;
                }
                match kind {
                    NLMSG_ERROR => {
                        let code = i32::from_ne_bytes([body[0], body[1], body[2], body[3]]);
                        if code != 0 {
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                        return Ok(out);
                    }
                    NLMSG_DONE => return Ok(out),
                    _ => {
                        out.push(body.to_vec());
                        if flags & NLM_F_MULTI == 0 {
                            return Ok(out);
                        }
                    }
                }
            }
        }
    }
}

fn ifinfo(index: i32, flags: u32, change: u32) -> [u8; 16] {
    let mut h = [0u8; 16];
    h[4..8].copy_from_slice(&index.to_ne_bytes());
    h[8..12].copy_from_slice(&flags.to_ne_bytes());
    h[12..16].copy_from_slice(&change.to_ne_bytes());
    h
}

pub fn if_index(name: &str) -> Option<i32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: c is a valid NUL-terminated string.
    let i = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (i != 0).then_some(i as i32)
}

pub fn link_add(s: &mut Socket, name: &str, kind: &str) -> io::Result<()> {
    let mut m = Msg::new(RTM_NEWLINK, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &ifinfo(0, 0, 0));
    m.attr(IFLA_IFNAME, format!("{name}\0").as_bytes());
    m.begin(IFLA_LINKINFO).attr(IFLA_INFO_KIND, kind.as_bytes()).end();
    s.call(&mut m).map(drop)
}

pub fn link_set(s: &mut Socket, index: i32, mtu: u32, up: bool) -> io::Result<()> {
    let mut m = Msg::new(RTM_NEWLINK, NLM_F_ACK, &ifinfo(index, if up { IFF_UP } else { 0 }, IFF_UP));
    m.u32(IFLA_MTU, mtu);
    s.call(&mut m).map(drop)
}

const IFLA_AF_SPEC: u16 = 26;
const IFLA_INET_CONF: u16 = 1;
const IPV4_DEVCONF_RP_FILTER: u16 = 8;

/// `sysctl net.ipv4.conf.<if>.rp_filter=<value>`, over netlink (IFLA_AF_SPEC / AF_INET / IFLA_INET_CONF), so the
/// service needs no write access to /proc/sys.
pub fn set_rp_filter(s: &mut Socket, index: i32, value: u32) -> io::Result<()> {
    let mut m = Msg::new(RTM_NEWLINK, NLM_F_ACK, &ifinfo(index, 0, 0));
    m.begin(IFLA_AF_SPEC)
        .begin(u16::from(AF_INET))
        .begin(IFLA_INET_CONF)
        .u32(IPV4_DEVCONF_RP_FILTER, value)
        .end()
        .end()
        .end();
    s.call(&mut m).map(drop)
}

pub fn link_del(s: &mut Socket, index: i32) -> io::Result<()> {
    let mut m = Msg::new(RTM_DELLINK, NLM_F_ACK, &ifinfo(index, 0, 0));
    s.call(&mut m).map(drop)
}

/// `ip addr replace <addr>/<prefix> dev <index>`
pub fn addr_replace(s: &mut Socket, index: i32, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
    let mut h = [0u8; 8];
    h[0] = AF_INET;
    h[1] = prefix;
    h[3] = RT_SCOPE_UNIVERSE;
    h[4..8].copy_from_slice(&(index as u32).to_ne_bytes());
    let mut m = Msg::new(RTM_NEWADDR, NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, &h);
    m.attr(IFA_LOCAL, &addr.octets()).attr(IFA_ADDRESS, &addr.octets());
    s.call(&mut m).map(drop)
}

fn rtmsg(table: u32, scope: u8) -> [u8; 12] {
    [AF_INET, 0, 0, 0, if table < 256 { table as u8 } else { 0 }, RTPROT_BOOT, scope, RTN_UNICAST, 0, 0, 0, 0]
}

/// `ip route replace default dev <index> table <table>`
pub fn default_route_replace(s: &mut Socket, index: i32, table: u32) -> io::Result<()> {
    let mut m = Msg::new(RTM_NEWROUTE, NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE, &rtmsg(table, RT_SCOPE_LINK));
    m.u32(RTA_TABLE, table).u32(RTA_OIF, index as u32);
    s.call(&mut m).map(drop)
}

/// `ip route del default table <table>`; absent is fine.
pub fn default_route_del(s: &mut Socket, table: u32) -> io::Result<()> {
    // As `ip route del` does: scope NOWHERE, protocol and type 0, so any default route in the table matches.
    let mut h = rtmsg(table, 255);
    h[5] = 0;
    h[7] = 0;
    let mut m = Msg::new(RTM_DELROUTE, NLM_F_ACK, &h);
    m.u32(RTA_TABLE, table);
    ignore(s.call(&mut m), &[libc::ESRCH, libc::ENOENT])
}

pub enum RuleMatch {
    FwMark(u32),
    From(Ipv4Addr),
}

fn rule_hdr(table: u32, src_len: u8) -> [u8; 12] {
    [AF_INET, 0, src_len, 0, if table < 256 { table as u8 } else { 0 }, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0]
}

/// `ip rule add pref <pref> (fwmark <m> | from <a>) lookup <table>`
pub fn rule_add(s: &mut Socket, pref: u32, what: RuleMatch, table: u32) -> io::Result<()> {
    let src_len = if matches!(what, RuleMatch::From(_)) { 32 } else { 0 };
    let mut m = Msg::new(RTM_NEWRULE, NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, &rule_hdr(table, src_len));
    m.u32(FRA_PRIORITY, pref).u32(FRA_TABLE, table);
    match what {
        RuleMatch::FwMark(mark) => m.u32(FRA_FWMARK, mark),
        RuleMatch::From(a) => m.attr(FRA_SRC, &a.octets()),
    };
    s.call(&mut m).map(drop)
}

/// `ip rule del pref <pref>`, repeated until none is left.
pub fn rule_del_all(s: &mut Socket, pref: u32) -> io::Result<()> {
    for _ in 0..64 {
        let mut m = Msg::new(RTM_DELRULE, NLM_F_ACK, &rule_hdr(0, 0));
        m.u32(FRA_PRIORITY, pref);
        match s.call(&mut m) {
            Ok(_) => {}
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT) | Some(libc::ESRCH)) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// `ip -4 route get <dst>`: the source address the kernel would use (this server's own address).
pub fn route_src(s: &mut Socket, dst: Ipv4Addr) -> io::Result<Option<Ipv4Addr>> {
    let mut h = [0u8; 12];
    h[0] = AF_INET;
    h[1] = 32;
    let mut m = Msg::new(RTM_GETROUTE, NLM_F_ACK, &h);
    m.attr(RTA_DST, &dst.octets());
    for body in s.call(&mut m)? {
        if body.len() < 12 {
            continue;
        }
        for (k, v) in Attrs(&body[12..]) {
            if k == RTA_PREFSRC && v.len() == 4 {
                return Ok(Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])));
            }
        }
    }
    Ok(None)
}

/// The name of the interface this server's default route leaves through (`ip -4 route get 1.1.1.1`'s `dev`).
pub fn default_route_ifname() -> io::Result<Option<String>> {
    let mut s = Socket::route()?;
    let mut h = [0u8; 12];
    h[0] = AF_INET;
    h[1] = 32;
    let mut m = Msg::new(RTM_GETROUTE, NLM_F_ACK, &h);
    m.attr(RTA_DST, &[1, 1, 1, 1]);
    for body in s.call(&mut m)? {
        for (k, v) in Attrs(body.get(12..).unwrap_or_default()) {
            if k == RTA_OIF && v.len() == 4 {
                let index = u32::from_ne_bytes([v[0], v[1], v[2], v[3]]);
                let mut name = [0 as libc::c_char; libc::IF_NAMESIZE];
                // SAFETY: name is IF_NAMESIZE bytes, as if_indextoname requires.
                let p = unsafe { libc::if_indextoname(index, name.as_mut_ptr()) };
                if p.is_null() {
                    return Ok(None);
                }
                // SAFETY: on success the buffer holds a NUL-terminated name.
                let c = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
                return Ok(Some(c.to_string_lossy().into_owned()));
            }
        }
    }
    Ok(None)
}

const NETLINK_NETFILTER: i32 = 12;
const NFNLGRP_NFTABLES: u32 = 7;

/// Watches nftables ruleset changes (the NFNLGRP_NFTABLES multicast group) and sets `flag` on every one. The
/// messages themselves are never parsed: they only say "look again".
pub fn watch_nftables(flag: std::sync::Arc<std::sync::atomic::AtomicBool>) -> io::Result<()> {
    let sock = Socket::open(NETLINK_NETFILTER)?;
    // SAFETY: an all-zero sockaddr_nl is valid; the fields set are plain integers.
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    sa.nl_groups = 1 << (NFNLGRP_NFTABLES - 1);
    // SAFETY: bind with a correctly sized sockaddr_nl.
    let r = unsafe {
        libc::bind(
            sock.fd.as_raw_fd(),
            (&sa as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            // SAFETY: recv into an owned buffer of the given size.
            let n = unsafe { libc::recv(sock.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n > 0 {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            } else if n < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ENOBUFS) {
                    // Missed some: look anyway.
                    flag.store(true, std::sync::atomic::Ordering::SeqCst);
                } else if !matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
                ) {
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
    });
    Ok(())
}

fn ignore(r: io::Result<Vec<Vec<u8>>>, codes: &[i32]) -> io::Result<()> {
    match r {
        Ok(_) => Ok(()),
        Err(e) if e.raw_os_error().is_some_and(|c| codes.contains(&c)) => Ok(()),
        Err(e) => Err(e),
    }
}

fn genl_hdr(cmd: u8) -> [u8; 4] {
    [cmd, 1, 0, 0]
}

pub struct WireGuard {
    sock: Socket,
    family: u16,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PeerStats {
    pub last_handshake: Option<SystemTime>,
    pub rx: u64,
    pub tx: u64,
}

impl WireGuard {
    /// None when the kernel has no WireGuard.
    pub fn open() -> io::Result<Option<Self>> {
        let mut sock = Socket::generic()?;
        let mut m = Msg::new(GENL_ID_CTRL, NLM_F_ACK, &genl_hdr(CTRL_CMD_GETFAMILY));
        m.attr(CTRL_ATTR_FAMILY_NAME, b"wireguard\0");
        let answer = match sock.call(&mut m) {
            Ok(a) => a,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(None),
            Err(e) => return Err(e),
        };
        for body in answer {
            for (k, v) in Attrs(body.get(4..).unwrap_or_default()) {
                if k == CTRL_ATTR_FAMILY_ID && v.len() >= 2 {
                    return Ok(Some(Self { sock, family: u16::from_ne_bytes([v[0], v[1]]) }));
                }
            }
        }
        Ok(None)
    }

    /// `wg set <if> private-key K peer H endpoint E allowed-ips 0.0.0.0/0 persistent-keepalive N`, replacing any
    /// other peer.
    pub fn set(
        &mut self,
        index: i32,
        private: &[u8; 32],
        peer: &[u8; 32],
        endpoint: SocketAddrV4,
        keepalive: u16,
    ) -> io::Result<()> {
        let mut sa = [0u8; 16];
        sa[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        sa[2..4].copy_from_slice(&endpoint.port().to_be_bytes());
        sa[4..8].copy_from_slice(&endpoint.ip().octets());
        let mut m = Msg::new(self.family, NLM_F_ACK, &genl_hdr(WG_CMD_SET_DEVICE));
        m.u32(WGDEVICE_A_IFINDEX, index as u32)
            .attr(WGDEVICE_A_PRIVATE_KEY, private)
            .u32(WGDEVICE_A_FLAGS, WGDEVICE_F_REPLACE_PEERS)
            .begin(WGDEVICE_A_PEERS)
            .begin(0)
            .attr(WGPEER_A_PUBLIC_KEY, peer)
            .u32(WGPEER_A_FLAGS, WGPEER_F_REPLACE_ALLOWEDIPS)
            .attr(WGPEER_A_ENDPOINT, &sa)
            .attr(WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL, &keepalive.to_ne_bytes())
            .begin(WGPEER_A_ALLOWEDIPS)
            .begin(0)
            .attr(WGALLOWEDIP_A_FAMILY, &(libc::AF_INET as u16).to_ne_bytes())
            .attr(WGALLOWEDIP_A_IPADDR, &[0, 0, 0, 0])
            .attr(WGALLOWEDIP_A_CIDR_MASK, &[0])
            .end()
            .end()
            .end()
            .end();
        self.sock.call(&mut m).map(drop)
    }

    /// The peer's handshake time and byte counts, and the device's peer keys.
    pub fn get(&mut self, index: i32) -> io::Result<Vec<([u8; 32], PeerStats)>> {
        let mut m = Msg::new(self.family, NLM_F_DUMP, &genl_hdr(WG_CMD_GET_DEVICE));
        m.u32(WGDEVICE_A_IFINDEX, index as u32);
        let mut out = Vec::new();
        for body in self.sock.call(&mut m)? {
            for (k, v) in Attrs(body.get(4..).unwrap_or_default()) {
                if k != WGDEVICE_A_PEERS {
                    continue;
                }
                for (_, peer) in Attrs(v) {
                    let mut key = [0u8; 32];
                    let mut st = PeerStats::default();
                    for (pk, pv) in Attrs(peer) {
                        match pk {
                            WGPEER_A_PUBLIC_KEY if pv.len() == 32 => key.copy_from_slice(pv),
                            WGPEER_A_LAST_HANDSHAKE_TIME if pv.len() == 16 => {
                                let sec = i64::from_ne_bytes(pv[0..8].try_into().expect("8 bytes"));
                                if sec > 0 {
                                    st.last_handshake = Some(UNIX_EPOCH + Duration::from_secs(sec as u64));
                                }
                            }
                            WGPEER_A_RX_BYTES if pv.len() == 8 => st.rx = u64::from_ne_bytes(pv.try_into().expect("8")),
                            WGPEER_A_TX_BYTES if pv.len() == 8 => st.tx = u64::from_ne_bytes(pv.try_into().expect("8")),
                            _ => {}
                        }
                    }
                    out.push((key, st));
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_attributes_are_sized_and_aligned() {
        let mut m = Msg::new(RTM_NEWLINK, 0, &ifinfo(0, 0, 0));
        m.attr(IFLA_IFNAME, b"mirage0\0");
        m.begin(IFLA_LINKINFO).attr(IFLA_INFO_KIND, b"wireguard").end();
        let b = m.finish(7).to_vec();
        assert_eq!(u32::from_ne_bytes(b[0..4].try_into().unwrap()) as usize, b.len());
        assert_eq!(b.len() % 4, 0);
        let attrs: Vec<_> = Attrs(&b[32..]).collect();
        assert_eq!(attrs[0], (IFLA_IFNAME, &b"mirage0\0"[..]));
        assert_eq!(attrs[1].0, IFLA_LINKINFO);
        let inner: Vec<_> = Attrs(attrs[1].1).collect();
        assert_eq!(inner, [(IFLA_INFO_KIND, &b"wireguard"[..])]);
    }

    #[test]
    fn attrs_stop_at_garbage() {
        assert_eq!(Attrs(&[8, 0, 1, 0, 1, 2]).count(), 0);
        assert_eq!(Attrs(&[2, 0, 1, 0]).count(), 0);
    }
}
