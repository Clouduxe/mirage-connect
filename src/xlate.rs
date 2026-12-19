//! The Windows data plane's packet decisions, kept free of any driver so they are tested on every platform
//! (docs/windows-dataplane.md).
//!
//! Inbound, from the tunnel: only TCP and UDP to a game port of this server's inner address pass. The player's
//! flow is recorded, a SYN's MSS is clamped, and the destination is rewritten to the server's own address L (the
//! Linux path's `dnat ip to L`), then the packet is delivered to the stack through the Mirage adapter.
//!
//! Outbound, from the capture: a packet from L and a game port is a reply to a tunnel flow, or a server-list
//! announcement (UDP from a game port to an announce port). Either way its source is rewritten to the inner
//! address, a SYN-ACK's MSS is clamped, it is cut to the tunnel MTU if the stack handed over a large send, and it
//! goes into the tunnel. Anything else goes back to the stack unchanged.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use crate::config::{is_public_unicast, PortRange, Proto, TunnelConfig};
use crate::flows::{FlowKey, FlowTable, CAPACITY};
use crate::packet::{self, TCP, UDP};

const FRAG_TTL: Duration = Duration::from_secs(5);
const FRAG_MAX: usize = 4096;
/// Above this many ranges the capture filter matches one span per transport and this module does the exact test,
/// which keeps the filter well inside the driver's size limit.
const FILTER_RANGES_MAX: usize = 16;

#[derive(Debug, PartialEq, Eq)]
pub enum Inbound {
    Deliver,
    Drop(&'static str),
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outbound {
    Tunnel(Vec<Vec<u8>>),
    Pass,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Counters {
    pub delivered: u64,
    pub dropped: u64,
    pub tunneled: u64,
    pub passed: u64,
}

pub struct Xlate {
    inner: Ipv4Addr,
    local: Ipv4Addr,
    udp: Vec<PortRange>,
    tcp: Vec<PortRange>,
    announce: Vec<PortRange>,
    mss: u16,
    mtu: usize,
    flows: FlowTable,
    frags: HashMap<(Ipv4Addr, u16), Instant>,
    pub counters: Counters,
}

fn in_ranges(ranges: &[PortRange], port: u16) -> bool {
    ranges.iter().any(|r| r.contains(port))
}

impl Xlate {
    pub fn new(cfg: &TunnelConfig, local: Ipv4Addr) -> Self {
        Self::with_capacity(cfg, local, CAPACITY)
    }

    pub fn with_capacity(cfg: &TunnelConfig, local: Ipv4Addr, cap: usize) -> Self {
        Self {
            inner: cfg.inner,
            local,
            udp: cfg.ranges(Proto::Udp),
            tcp: cfg.ranges(Proto::Tcp),
            announce: cfg.announce_ranges(),
            mss: cfg.mss(),
            mtu: usize::from(cfg.mtu),
            flows: FlowTable::new(cap),
            frags: HashMap::new(),
            counters: Counters::default(),
        }
    }

    pub fn flows(&self) -> usize {
        self.flows.len()
    }

    fn game_port(&self, proto: Proto, port: u16) -> bool {
        match proto {
            Proto::Tcp => in_ranges(&self.tcp, port),
            Proto::Udp => in_ranges(&self.udp, port),
        }
    }

    fn drop(&mut self, why: &'static str) -> Inbound {
        self.counters.dropped += 1;
        Inbound::Drop(why)
    }

    /// A packet the tunnel delivered. Rewritten in place when it is to be delivered.
    pub fn inbound(&mut self, p: &mut [u8], now: Instant) -> Inbound {
        let Some(ip) = packet::parse(p) else { return self.drop("not ipv4") };
        if ip.dst != self.inner {
            return self.drop("not this server's tunnel address");
        }
        if !is_public_unicast(ip.src) || ip.src == self.local {
            return self.drop("source");
        }
        let proto = match ip.proto {
            TCP => Proto::Tcp,
            UDP => Proto::Udp,
            _ => return self.drop("protocol"),
        };
        if ip.frag_offset != 0 {
            // A later fragment carries no ports; the stack reassembles it with the first, which was checked.
            packet::rewrite_addr(p, true, self.local);
            self.counters.delivered += 1;
            return Inbound::Deliver;
        }
        let Some(l4) = ip.l4 else { return self.drop("short") };
        if !self.game_port(proto, l4.dport) {
            return self.drop("not a game port");
        }
        let key = FlowKey { proto, local_port: l4.dport, peer: SocketAddrV4::new(ip.src, l4.sport) };
        if !self.flows.seen(key, l4.flags, now) {
            return self.drop("flow table full");
        }
        if proto == Proto::Tcp {
            packet::clamp_mss(p, self.mss);
        }
        packet::rewrite_addr(p, true, self.local);
        self.counters.delivered += 1;
        Inbound::Deliver
    }

    fn pass(&mut self) -> Outbound {
        self.counters.passed += 1;
        Outbound::Pass
    }

    /// A packet the stack is sending. `Tunnel` carries what to encrypt and send (the original is then dropped).
    pub fn outbound(&mut self, p: &[u8], now: Instant) -> Outbound {
        let Some(ip) = packet::parse(p) else { return self.pass() };
        if ip.src != self.local || (ip.proto != TCP && ip.proto != UDP) {
            return self.pass();
        }
        if ip.frag_offset != 0 {
            self.frags.retain(|_, t| now.saturating_duration_since(*t) < FRAG_TTL);
            if !self.frags.contains_key(&(ip.dst, ip.id)) {
                return self.pass();
            }
            let mut q = p[..ip.total].to_vec();
            packet::rewrite_addr(&mut q, false, self.inner);
            packet::ip_checksum(&mut q);
            return self.tunnel(packet::fragment(&q, self.mtu));
        }
        let Some(l4) = ip.l4 else { return self.pass() };
        let proto = if ip.proto == TCP { Proto::Tcp } else { Proto::Udp };
        if !self.game_port(proto, l4.sport) {
            return self.pass();
        }
        let key = FlowKey { proto, local_port: l4.sport, peer: SocketAddrV4::new(ip.dst, l4.dport) };
        let reply = self.flows.reply(key, l4.flags, now);
        let announce = !reply
            && proto == Proto::Udp
            && in_ranges(&self.announce, l4.dport)
            && ip.dst != self.local
            && self.flows.seen(key, 0, now);
        if !reply && !announce {
            return self.pass();
        }
        let mut q = p[..ip.total].to_vec();
        if ip.is_fragment() {
            // A first fragment: its TCP/UDP checksum covers the whole datagram, so only an incremental update
            // is right; the stack fills checksums in full before it fragments.
            packet::rewrite_addr(&mut q, false, self.inner);
            packet::ip_checksum(&mut q);
            if self.frags.len() < FRAG_MAX {
                self.frags.insert((ip.dst, ip.id), now);
            }
            return self.tunnel(packet::fragment(&q, self.mtu));
        }
        // Checksum offload: the stack may not have filled the checksums yet, so they are computed in full.
        q[12..16].copy_from_slice(&self.inner.octets());
        if proto == Proto::Tcp {
            packet::clamp_mss(&mut q, self.mss);
        }
        packet::recompute(&mut q);
        let out = if q.len() <= self.mtu {
            vec![q]
        } else if proto == Proto::Tcp {
            packet::segment_tcp(&q, usize::from(self.mss))
        } else {
            packet::fragment(&q, self.mtu)
        };
        self.tunnel(out)
    }

    fn tunnel(&mut self, pkts: Vec<Vec<u8>>) -> Outbound {
        self.counters.tunneled += 1;
        Outbound::Tunnel(pkts)
    }
}

/// `dir` is "SrcPort" or "DstPort". With `exact` false, many ranges collapse to one span (the capture filter, where
/// `Xlate` re-checks); a filter that drops on its own must be exact.
fn port_clause(proto: &str, dir: &str, ranges: &[PortRange], exact: bool) -> String {
    let field = format!("{proto}.{dir}");
    if !exact && ranges.len() > FILTER_RANGES_MAX {
        let lo = ranges.iter().map(|r| r.start).min().unwrap_or(1);
        let hi = ranges.iter().map(|r| r.end).max().unwrap_or(65535);
        return format!("({proto} and {field} >= {lo} and {field} <= {hi})");
    }
    let mut parts = Vec::with_capacity(ranges.len());
    for r in ranges {
        if r.start == r.end {
            parts.push(format!("{field} == {}", r.start));
        } else {
            parts.push(format!("({field} >= {} and {field} <= {})", r.start, r.end));
        }
    }
    format!("({proto} and ({}))", parts.join(" or "))
}

/// The capture filter: outgoing IPv4 from this server's own address and a game port (plus later fragments,
/// which carry no ports), never loopback, never the tunnel's own packets to Mirage. Built only from typed values.
pub fn divert_filter(cfg: &TunnelConfig, local: Ipv4Addr) -> String {
    let mut games = Vec::new();
    let udp = cfg.ranges(Proto::Udp);
    let tcp = cfg.ranges(Proto::Tcp);
    if !udp.is_empty() {
        games.push(port_clause("udp", "SrcPort", &udp, false));
    }
    if !tcp.is_empty() {
        games.push(port_clause("tcp", "SrcPort", &tcp, false));
    }
    // `fragment` is the manual's own field for an IP fragment (later fragments carry no ports to match).
    games.push("fragment".into());
    let mut f = String::new();
    let _ = write!(
        f,
        "outbound and !loopback and ip and ip.SrcAddr == {local} and ({}) and !(udp and ip.DstAddr == {} and udp.DstPort == {})",
        games.join(" or "),
        cfg.endpoint.ip(),
        cfg.endpoint.port()
    );
    f
}

/// The lock below the firewall's flow layer (WinDivert, drop flag: no packet ever reaches user space): every
/// inbound TCP or UDP packet to a game port that did not arrive on the Mirage adapter is dropped, IPv4 and IPv6,
/// whatever flow state Windows holds for it. Packets the tunnel delivers arrive on the Mirage adapter.
pub fn inbound_lock_filter(cfg: &TunnelConfig, mirage_if: u32) -> String {
    let mut games = Vec::new();
    let udp = cfg.ranges(Proto::Udp);
    let tcp = cfg.ranges(Proto::Tcp);
    if !udp.is_empty() {
        games.push(port_clause("udp", "DstPort", &udp, true));
    }
    if !tcp.is_empty() {
        games.push(port_clause("tcp", "DstPort", &tcp, true));
    }
    format!("inbound and !loopback and ifIdx != {mirage_if} and ({})", games.join(" or "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::svc_tunnel;
    use crate::packet::tests::{checksums_ok, tcp, udp};
    use crate::packet::{parse, SYN};

    const PLAYER: [u8; 4] = [22, 33, 44, 7];
    const INNER: [u8; 4] = [100, 127, 0, 1];
    const LOCAL: [u8; 4] = [198, 51, 100, 20];
    const LIST: [u8; 4] = [22, 33, 45, 9];

    fn x() -> Xlate {
        Xlate::new(&svc_tunnel(), LOCAL.into())
    }

    #[test]
    fn udp_round_trip_keeps_the_player_address() {
        let mut x = x();
        let now = Instant::now();
        let mut p = udp(PLAYER, 5000, INNER, 28015, b"join");
        assert_eq!(x.inbound(&mut p, now), Inbound::Deliver);
        let ip = parse(&p).unwrap();
        assert_eq!((ip.src, ip.dst), (Ipv4Addr::from(PLAYER), Ipv4Addr::from(LOCAL)));
        assert!(checksums_ok(&p));
        // The game, bound to 0.0.0.0, answers from L: that goes into the tunnel from the inner address.
        let reply = udp(LOCAL, 28015, PLAYER, 5000, b"welcome");
        let Outbound::Tunnel(out) = x.outbound(&reply, now) else { panic!("reply not tunneled") };
        assert_eq!(out.len(), 1);
        let ip = parse(&out[0]).unwrap();
        assert_eq!((ip.src, ip.dst), (Ipv4Addr::from(INNER), Ipv4Addr::from(PLAYER)));
        assert!(checksums_ok(&out[0]));
    }

    #[test]
    fn replies_to_players_who_came_directly_stay_on_the_nic() {
        let mut x = x();
        let now = Instant::now();
        assert_eq!(x.outbound(&udp(LOCAL, 28015, PLAYER, 5000, b"hi"), now), Outbound::Pass);
        // Not a game port, or not from L: never touched.
        assert_eq!(x.outbound(&udp(LOCAL, 40000, PLAYER, 5000, b"hi"), now), Outbound::Pass);
        assert_eq!(x.outbound(&udp([198, 51, 100, 21], 28015, PLAYER, 5000, b"hi"), now), Outbound::Pass);
    }

    #[test]
    fn inbound_refuses_everything_but_game_ports() {
        let mut x = x();
        let now = Instant::now();
        let cases = [
            (udp(PLAYER, 5000, INNER, 22, b"x"), "not a game port"),
            (udp(PLAYER, 5000, INNER, 7777, b"x"), "not a game port"), // 7777 is TCP only
            (udp(PLAYER, 5000, LOCAL, 28015, b"x"), "not this server's tunnel address"),
            (udp([10, 0, 0, 5], 5000, INNER, 28015, b"x"), "source"),
            (udp(LOCAL, 5000, INNER, 28015, b"x"), "source"),
        ];
        for (mut p, why) in cases {
            assert_eq!(x.inbound(&mut p, now), Inbound::Drop(why));
        }
        let mut icmp = udp(PLAYER, 5000, INNER, 28015, b"x");
        icmp[9] = 1;
        assert_eq!(x.inbound(&mut icmp, now), Inbound::Drop("protocol"));
        assert_eq!(x.counters.dropped, 6);
    }

    #[test]
    fn tcp_syn_is_clamped_both_ways() {
        let mut x = x();
        let now = Instant::now();
        let mut syn = tcp(PLAYER, 6000, INNER, 7777, SYN, Some(1460), b"");
        assert_eq!(x.inbound(&mut syn, now), Inbound::Deliver);
        assert_eq!(u16::from_be_bytes([syn[44], syn[45]]), 1380);
        assert!(checksums_ok(&syn));
        let synack = tcp(LOCAL, 7777, PLAYER, 6000, SYN | 0x10, Some(1460), b"");
        let Outbound::Tunnel(out) = x.outbound(&synack, now) else { panic!() };
        assert_eq!(u16::from_be_bytes([out[0][44], out[0][45]]), 1380);
        assert!(checksums_ok(&out[0]));
    }

    #[test]
    fn large_send_is_cut_to_the_tunnel_mtu() {
        let mut x = x();
        let now = Instant::now();
        let mut syn = tcp(PLAYER, 6000, INNER, 28015, SYN, Some(1460), b"");
        x.inbound(&mut syn, now);
        let big: Vec<u8> = (0..9000u32).map(|i| i as u8).collect();
        let Outbound::Tunnel(out) = x.outbound(&tcp(LOCAL, 28015, PLAYER, 6000, 0x10, None, &big), now) else {
            panic!()
        };
        assert_eq!(out.len(), 7);
        assert!(out.iter().all(|s| s.len() <= 1420 && checksums_ok(s)));
        // A big UDP reply is fragmented instead.
        let mut p = udp(PLAYER, 5000, INNER, 28015, b"q");
        x.inbound(&mut p, now);
        let Outbound::Tunnel(out) = x.outbound(&udp(LOCAL, 28015, PLAYER, 5000, &big[..3000]), now) else { panic!() };
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|f| f.len() <= 1420 && parse(f).unwrap().src == Ipv4Addr::from(INNER)));
    }

    #[test]
    fn offloaded_checksums_are_filled_in() {
        let mut x = x();
        let now = Instant::now();
        let mut p = udp(PLAYER, 5000, INNER, 28015, b"q");
        x.inbound(&mut p, now);
        let mut reply = udp(LOCAL, 28015, PLAYER, 5000, b"answer");
        reply[26] = 0x12; // what an offloaded send looks like: a partial (pseudo-header only) sum
        reply[27] = 0x34;
        reply[10] = 0;
        reply[11] = 0;
        let Outbound::Tunnel(out) = x.outbound(&reply, now) else { panic!() };
        assert!(checksums_ok(&out[0]));
    }

    #[test]
    fn announcements_go_through_the_tunnel() {
        let mut x = x();
        let now = Instant::now();
        // UDP from a game port to an announce port: into the tunnel, and its answer comes back in.
        let hb = udp(LOCAL, 27015, LIST, 27900, b"heartbeat");
        assert!(matches!(x.outbound(&hb, now), Outbound::Tunnel(_)));
        let mut ack = udp(LIST, 27900, INNER, 27015, b"ack");
        assert_eq!(x.inbound(&mut ack, now), Inbound::Deliver);
        // Not from a game port, not to an announce port, or TCP: the stack keeps it.
        assert_eq!(x.outbound(&udp(LOCAL, 40000, LIST, 27900, b"x"), now), Outbound::Pass);
        assert_eq!(x.outbound(&udp(LOCAL, 27015, LIST, 9001, b"x"), now), Outbound::Pass);
        assert_eq!(x.outbound(&tcp(LOCAL, 28015, LIST, 27900, SYN, None, b""), now), Outbound::Pass);
    }

    #[test]
    fn full_flow_table_drops_new_players_instead_of_leaking_replies() {
        let mut x = Xlate::with_capacity(&svc_tunnel(), LOCAL.into(), 1);
        let now = Instant::now();
        assert_eq!(x.inbound(&mut udp(PLAYER, 1, INNER, 28015, b"a"), now), Inbound::Deliver);
        assert_eq!(x.inbound(&mut udp(PLAYER, 2, INNER, 28015, b"b"), now), Inbound::Drop("flow table full"));
    }

    #[test]
    fn filter_is_built_from_the_config() {
        let f = divert_filter(&svc_tunnel(), LOCAL.into());
        assert_eq!(
            f,
            "outbound and !loopback and ip and ip.SrcAddr == 198.51.100.20 and \
             ((udp and ((udp.SrcPort >= 27015 and udp.SrcPort <= 27020) or udp.SrcPort == 28015)) or \
             (tcp and (tcp.SrcPort == 7777 or tcp.SrcPort == 28015)) or fragment) and \
             !(udp and ip.DstAddr == 11.22.33.245 and udp.DstPort == 51820)"
        );
    }

    #[test]
    fn inbound_lock_filter_is_exact() {
        assert_eq!(
            inbound_lock_filter(&svc_tunnel(), 17),
            "inbound and !loopback and ifIdx != 17 and \
             ((udp and ((udp.DstPort >= 27015 and udp.DstPort <= 27020) or udp.DstPort == 28015)) or \
             (tcp and (tcp.DstPort == 7777 or tcp.DstPort == 28015)))"
        );
        // Never a span, however many ranges: a drop filter must not take ports between them.
        let ports: Vec<_> = (0..20)
            .map(|i| serde_json::json!({"protocol": "udp", "portStart": 30000 + i * 10, "portEnd": 30000 + i * 10}))
            .collect();
        let mut v: serde_json::Value = serde_json::from_str(&crate::config::tests::svc_tunnel_json()).unwrap();
        v["ports"] = serde_json::Value::Array(ports);
        let cfg = TunnelConfig::from_json(v.to_string().as_bytes()).unwrap();
        let f = inbound_lock_filter(&cfg, 3);
        assert!(!f.contains(">="), "{f}");
        assert_eq!(f.matches("udp.DstPort ==").count(), 20);
    }

    #[test]
    fn many_ranges_make_a_span_filter() {
        let ports: Vec<_> = (0..20)
            .map(|i| serde_json::json!({"protocol": "udp", "portStart": 30000 + i * 10, "portEnd": 30000 + i * 10}))
            .collect();
        let mut v: serde_json::Value = serde_json::from_str(&crate::config::tests::svc_tunnel_json()).unwrap();
        v["ports"] = serde_json::Value::Array(ports);
        let cfg = TunnelConfig::from_json(v.to_string().as_bytes()).unwrap();
        let f = divert_filter(&cfg, LOCAL.into());
        assert!(f.contains("(udp and udp.SrcPort >= 30000 and udp.SrcPort <= 30190)"), "{f}");
        let mut x = Xlate::new(&cfg, LOCAL.into());
        assert_eq!(
            x.inbound(&mut udp(PLAYER, 1, INNER, 30005, b"x"), Instant::now()),
            Inbound::Drop("not a game port")
        );
    }
}
