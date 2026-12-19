//! The tunnel config the backend sends (docs/backend-wire.md, section 4), checked field by field before anything
//! on the server is touched. Nothing here is ever passed to a shell: every value that reaches a rule is a typed
//! address, port or key.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

/// The interface, firewall mark, routing table and rule preference: the same values the setup script uses, so a
/// server moved from the script to the app keeps one set of rules.
pub const IFNAME: &str = "mirage0";
pub const MARK: u32 = 0x4d1;
pub const TABLE: u32 = 5180;
pub const PREF: u32 = 5180;
pub const KEEPALIVE_S: u16 = 25;

const MAX_PORT_RULES: usize = 64;
const MAX_ANNOUNCE: usize = 8;
const NEVER_ANNOUNCE: [u16; 4] = [25, 123, 465, 587];
/// Game ports start above the well-known range (which also keeps 22 out) and never take remote-admin ports.
const MIN_GAME_PORT: u16 = 1024;
const MAX_RANGE_WIDTH: u32 = 100;
const NEVER_GAME_PORT: [u16; 3] = [3389, 5985, 5986];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid tunnel config: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

fn bad<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn new(start: u16, end: u16) -> Option<Self> {
        (start >= 1 && start <= end).then_some(Self { start, end })
    }

    pub fn single(port: u16) -> Self {
        Self { start: port, end: port }
    }

    pub fn contains(&self, port: u16) -> bool {
        self.start <= port && port <= self.end
    }

    pub fn overlaps(&self, other: &Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn number(self) -> u8 {
        match self {
            Proto::Tcp => 6,
            Proto::Udp => 17,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
    Both,
}

impl Transport {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "tcp" => Some(Transport::Tcp),
            "udp" => Some(Transport::Udp),
            "tcp+udp" => Some(Transport::Both),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
            Transport::Both => "tcp+udp",
        }
    }

    pub fn carries(self, proto: Proto) -> bool {
        matches!((self, proto), (Transport::Both, _) | (Transport::Tcp, Proto::Tcp) | (Transport::Udp, Proto::Udp))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortRule {
    pub transport: Transport,
    pub range: PortRange,
}

/// One protected service's tunnel, as this server needs it.
#[derive(Clone, PartialEq, Eq)]
pub struct TunnelConfig {
    pub service: String,
    /// The protected (Mirage) address players connect to.
    pub address: Ipv4Addr,
    pub endpoint: SocketAddrV4,
    /// The Mirage host's public key; None until the host has applied this server's key.
    pub host_key: Option<[u8; 32]>,
    /// This server's own public key, as the backend registered it.
    pub peer_key: [u8; 32],
    /// This server's end of the /31 (the odd address).
    pub inner: Ipv4Addr,
    /// The Mirage host's end (the even address).
    pub inner_peer: Ipv4Addr,
    pub mtu: u16,
    pub key_gen: u32,
    pub ports: Vec<PortRule>,
    pub announce: Vec<PortRange>,
}

impl fmt::Debug for TunnelConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelConfig")
            .field("service", &self.service)
            .field("address", &self.address)
            .field("endpoint", &self.endpoint)
            .field("inner", &self.inner)
            .field("mtu", &self.mtu)
            .field("key_gen", &self.key_gen)
            .field("ports", &self.ports)
            .field("announce", &self.announce)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WireConfig {
    pub service: String,
    pub address: String,
    pub endpoint: String,
    pub host_key: Option<String>,
    pub peer_key: String,
    pub subnet: String,
    pub mtu: u16,
    pub key_gen: u32,
    pub ports: Vec<WirePort>,
    pub announce_ports: Vec<WireRange>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WirePort {
    pub protocol: String,
    pub port_start: u16,
    pub port_end: u16,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct WireRange {
    pub port_start: u16,
    pub port_end: u16,
}

/// A public, routable unicast IPv4 address: what the protected address and the tunnel endpoint must be.
pub fn is_public_unicast(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let in_net = |net: [u8; 4], len: u32| {
        let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
        (u32::from(ip) & mask) == (u32::from_be_bytes(net) & mask)
    };
    !(o[0] == 0
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || in_net([100, 64, 0, 0], 10)
        || in_net([192, 0, 0, 0], 24)
        || in_net([192, 0, 2, 0], 24)
        || in_net([198, 18, 0, 0], 15)
        || in_net([198, 51, 100, 0], 24)
        || in_net([203, 0, 113, 0], 24)
        || o[0] >= 240)
}

pub fn decode_key(s: &str) -> Option<[u8; 32]> {
    if s.len() != 44 || !s.ends_with('=') {
        return None;
    }
    let bytes = STANDARD.decode(s).ok()?;
    let key: [u8; 32] = bytes.try_into().ok()?;
    (key != [0u8; 32]).then_some(key)
}

pub fn encode_key(key: &[u8; 32]) -> String {
    STANDARD.encode(key)
}

fn parse_ipv4(what: &str, s: &str) -> Result<Ipv4Addr, ConfigError> {
    if s.len() > 15 {
        return bad(format!("{what} is not an IPv4 address"));
    }
    s.parse().or_else(|_| bad(format!("{what} is not an IPv4 address")))
}

fn parse_subnet(s: &str) -> Result<(Ipv4Addr, Ipv4Addr), ConfigError> {
    let Some(base) = s.strip_suffix("/31") else {
        return bad("subnet must be a /31");
    };
    let base = parse_ipv4("subnet", base)?;
    let n = u32::from(base);
    if n & 1 != 0 {
        return bad("subnet base must be even");
    }
    if n & 0xffc0_0000 != 0x6440_0000 {
        return bad("subnet must be inside 100.64.0.0/10");
    }
    Ok((Ipv4Addr::from(n + 1), base))
}

fn valid_service(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl TunnelConfig {
    pub fn from_json(bytes: &[u8]) -> Result<Self, ConfigError> {
        let wire: WireConfig =
            serde_json::from_slice(bytes).map_err(|e| ConfigError(format!("not a schema 1 document ({e})")))?;
        Self::from_wire(wire)
    }

    pub fn from_wire(w: WireConfig) -> Result<Self, ConfigError> {
        if !valid_service(&w.service) {
            return bad("service id");
        }
        let address = parse_ipv4("address", &w.address)?;
        if !is_public_unicast(address) {
            return bad("address is not a public unicast address");
        }
        let endpoint: SocketAddrV4 = match w.endpoint.split_once(':') {
            Some((ip, port)) if !port.is_empty() && port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) => {
                let ip = parse_ipv4("endpoint", ip)?;
                let port: u16 = port.parse().or_else(|_| bad("endpoint port"))?;
                SocketAddrV4::new(ip, port)
            }
            _ => return bad("endpoint must be address:port"),
        };
        if !is_public_unicast(*endpoint.ip()) || endpoint.port() < 1024 {
            return bad("endpoint must be a public address and a port from 1024");
        }
        let host_key = match &w.host_key {
            None => None,
            Some(k) => Some(decode_key(k).ok_or_else(|| ConfigError("hostKey".into()))?),
        };
        let peer_key = decode_key(&w.peer_key).ok_or_else(|| ConfigError("peerKey".into()))?;
        let (inner, inner_peer) = parse_subnet(&w.subnet)?;
        if !(1280..=1420).contains(&w.mtu) {
            return bad("mtu must be 1280 to 1420");
        }
        if w.key_gen == 0 {
            return bad("keyGen must be 1 or more");
        }
        if w.ports.is_empty() || w.ports.len() > MAX_PORT_RULES {
            return bad("ports must have 1 to 64 entries");
        }
        let mut ports = Vec::with_capacity(w.ports.len());
        for p in &w.ports {
            let transport = Transport::parse(&p.protocol).ok_or_else(|| ConfigError("port protocol".into()))?;
            let range = PortRange::new(p.port_start, p.port_end).ok_or_else(|| ConfigError("port range".into()))?;
            // The same bounds the Mirage host enforces, checked again here: the lock drops new connections to
            // these ports on every address of this server, so a bad config must never reach SSH or RDP.
            if range.start < MIN_GAME_PORT {
                return bad("game ports start at 1024");
            }
            if u32::from(range.end - range.start) >= MAX_RANGE_WIDTH {
                return bad("a game port range is at most 100 ports wide");
            }
            if NEVER_GAME_PORT.iter().any(|&p| range.contains(p)) {
                return bad("game ports may never include 3389, 5985 or 5986");
            }
            for prev in &ports {
                let prev: &PortRule = prev;
                let shared =
                    [Proto::Tcp, Proto::Udp].iter().any(|&pr| transport.carries(pr) && prev.transport.carries(pr));
                if shared && prev.range.overlaps(&range) {
                    return bad("port ranges overlap");
                }
            }
            ports.push(PortRule { transport, range });
        }
        if w.announce_ports.len() > MAX_ANNOUNCE {
            return bad("at most 8 announce entries");
        }
        let mut announce = Vec::with_capacity(w.announce_ports.len());
        for a in &w.announce_ports {
            let range = PortRange::new(a.port_start, a.port_end).ok_or_else(|| ConfigError("announce range".into()))?;
            if NEVER_ANNOUNCE.iter().any(|&p| range.contains(p)) {
                return bad("announce ports may never include 25, 123, 465 or 587");
            }
            announce.push(range);
        }
        Ok(Self {
            service: w.service,
            address,
            endpoint,
            host_key,
            peer_key,
            inner,
            inner_peer,
            mtu: w.mtu,
            key_gen: w.key_gen,
            ports,
            announce,
        })
    }

    pub fn to_wire(&self) -> WireConfig {
        WireConfig {
            service: self.service.clone(),
            address: self.address.to_string(),
            endpoint: self.endpoint.to_string(),
            host_key: self.host_key.as_ref().map(encode_key),
            peer_key: encode_key(&self.peer_key),
            subnet: format!("{}/31", self.inner_peer),
            mtu: self.mtu,
            key_gen: self.key_gen,
            ports: self
                .ports
                .iter()
                .map(|p| WirePort {
                    protocol: p.transport.as_str().into(),
                    port_start: p.range.start,
                    port_end: p.range.end,
                })
                .collect(),
            announce_ports: self.announce.iter().map(|r| WireRange { port_start: r.start, port_end: r.end }).collect(),
        }
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.to_wire()).expect("config serializes")
    }

    /// The game port ranges of one transport, sorted and without repeats (the script's per-transport set).
    pub fn ranges(&self, proto: Proto) -> Vec<PortRange> {
        let mut v: Vec<PortRange> = self.ports.iter().filter(|p| p.transport.carries(proto)).map(|p| p.range).collect();
        v.sort();
        v.dedup();
        v
    }

    pub fn announce_ranges(&self) -> Vec<PortRange> {
        let mut v = self.announce.clone();
        v.sort();
        v.dedup();
        v
    }

    pub fn is_game_port(&self, proto: Proto, port: u16) -> bool {
        self.ports.iter().any(|p| p.transport.carries(proto) && p.range.contains(port))
    }

    pub fn is_announce_port(&self, port: u16) -> bool {
        self.announce.iter().any(|r| r.contains(port))
    }

    /// TCP MSS for SYNs crossing the tunnel: the tunnel MTU less 40 bytes of IPv4 and TCP headers.
    pub fn mss(&self) -> u16 {
        self.mtu - 40
    }

    /// What players see in messages: "tcp+udp/28015 udp/27015-27020".
    pub fn ports_label(&self) -> String {
        self.ports.iter().map(|p| format!("{}/{}", p.transport.as_str(), p.range)).collect::<Vec<_>>().join(" ")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub const PEER: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    pub const HOST: &str = "Hm9jKk8z0Wb7Qe2Vn4Xr6Ts1Ld3Fg5Ja7Pc9Uy2Bw0A=";

    /// The service of tests/golden/svc-tunnel.tunnel.json, as the backend would send it.
    pub fn svc_tunnel_json() -> String {
        format!(
            r#"{{"service":"svc-tunnel","address":"11.22.33.245","endpoint":"11.22.33.245:51820",
            "hostKey":"{HOST}","peerKey":"{PEER}","subnet":"100.127.0.0/31","mtu":1420,"keyGen":1,
            "ports":[{{"protocol":"tcp+udp","portStart":28015,"portEnd":28015}},
                     {{"protocol":"udp","portStart":27015,"portEnd":27020}},
                     {{"protocol":"tcp","portStart":7777,"portEnd":7777}}],
            "announcePorts":[{{"portStart":27010,"portEnd":27015}},{{"portStart":27900,"portEnd":27900}}]}}"#
        )
    }

    pub fn svc_tunnel() -> TunnelConfig {
        TunnelConfig::from_json(svc_tunnel_json().as_bytes()).unwrap()
    }

    fn with(edit: impl FnOnce(&mut serde_json::Value)) -> Result<TunnelConfig, ConfigError> {
        let mut v: serde_json::Value = serde_json::from_str(&svc_tunnel_json()).unwrap();
        edit(&mut v);
        TunnelConfig::from_json(v.to_string().as_bytes())
    }

    #[test]
    fn parses_the_fixture() {
        let c = svc_tunnel();
        assert_eq!(c.inner, Ipv4Addr::new(100, 127, 0, 1));
        assert_eq!(c.inner_peer, Ipv4Addr::new(100, 127, 0, 0));
        assert_eq!(c.endpoint.to_string(), "11.22.33.245:51820");
        assert_eq!(c.mss(), 1380);
        let udp: Vec<String> = c.ranges(Proto::Udp).iter().map(ToString::to_string).collect();
        let tcp: Vec<String> = c.ranges(Proto::Tcp).iter().map(ToString::to_string).collect();
        assert_eq!(udp, ["27015-27020", "28015"]);
        assert_eq!(tcp, ["7777", "28015"]);
        assert!(c.is_game_port(Proto::Udp, 27017));
        assert!(!c.is_game_port(Proto::Tcp, 27017));
        assert_eq!(c.ports_label(), "tcp+udp/28015 udp/27015-27020 tcp/7777");
    }

    #[test]
    fn round_trips() {
        let c = svc_tunnel();
        assert_eq!(TunnelConfig::from_json(c.to_json().as_bytes()).unwrap(), c);
    }

    #[test]
    fn host_key_may_be_pending() {
        let c = with(|v| v["hostKey"] = serde_json::Value::Null).unwrap();
        assert!(c.host_key.is_none());
    }

    #[test]
    fn refuses_unknown_and_missing_keys() {
        assert!(with(|v| v["command"] = "reboot".into()).is_err());
        assert!(with(|v| {
            v.as_object_mut().unwrap().remove("mtu");
        })
        .is_err());
        assert!(with(|v| v["ports"][0]["exec"] = "x".into()).is_err());
    }

    #[test]
    fn refuses_bad_addresses() {
        for a in [
            "10.0.0.1",
            "127.0.0.1",
            "100.64.1.1",
            "192.168.1.1",
            "0.1.2.3",
            "224.0.0.1",
            "1.2.3",
            "01.2.3.4",
            "1.2.3.4; reboot",
            "203.0.113.9",
            "255.255.255.255",
        ] {
            assert!(with(|v| v["address"] = a.into()).is_err(), "{a}");
        }
        for e in [
            "11.22.33.245",
            "11.22.33.245:80",
            "11.22.33.245:99999",
            "11.22.33.245:+5000",
            "10.0.0.1:51820",
            "11.22.33.245:51820:1",
            "[::1]:51820",
        ] {
            assert!(with(|v| v["endpoint"] = e.into()).is_err(), "{e}");
        }
    }

    #[test]
    fn refuses_bad_subnets() {
        for s in ["100.127.0.1/31", "100.127.0.0/30", "10.0.0.0/31", "100.128.0.0/31", "100.127.0.0", "x/31"] {
            assert!(with(|v| v["subnet"] = s.into()).is_err(), "{s}");
        }
    }

    #[test]
    fn refuses_bad_keys() {
        for k in [
            "",
            "AAAA",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg",
            "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg==",
            "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8D!=",
        ] {
            assert!(with(|v| v["peerKey"] = k.into()).is_err(), "{k}");
            assert!(with(|v| v["hostKey"] = k.into()).is_err(), "{k}");
        }
    }

    #[test]
    fn refuses_bad_ports() {
        assert!(with(|v| v["ports"] = serde_json::json!([])).is_err());
        assert!(with(|v| v["ports"][0]["protocol"] = "icmp".into()).is_err());
        assert!(with(|v| v["ports"][0]["portStart"] = 0.into()).is_err());
        assert!(with(|v| v["ports"][0]["portStart"] = 70000.into()).is_err());
        assert!(with(|v| v["ports"][0]["portStart"] = 28016.into()).is_err());
        // 27018 udp overlaps 27015-27020 udp; the same port on tcp only does not.
        assert!(
            with(|v| v["ports"][0] = serde_json::json!({"protocol":"udp","portStart":27018,"portEnd":27018})).is_err()
        );
        assert!(
            with(|v| v["ports"][0] = serde_json::json!({"protocol":"tcp","portStart":27018,"portEnd":27018})).is_ok()
        );
        let many: Vec<_> =
            (0..65).map(|i| serde_json::json!({"protocol":"tcp","portStart":20000+i,"portEnd":20000+i})).collect();
        assert!(with(|v| v["ports"] = serde_json::Value::Array(many)).is_err());
    }

    /// A backend bug or compromise must never get SSH, RDP or WinRM locked (or a whole port space).
    #[test]
    fn refuses_admin_ports_and_wide_ranges() {
        let port = |a: u16, b: u16| {
            move |v: &mut serde_json::Value| {
                v["ports"][0] = serde_json::json!({"protocol": "tcp", "portStart": a, "portEnd": b})
            }
        };
        for (a, b) in [
            (22, 22),
            (1, 65535),
            (80, 80),
            (1023, 1023),
            (3389, 3389),
            (3380, 3390),
            (5985, 5986),
            (5986, 5986),
            (30000, 30100),
            (1024, 65535),
        ] {
            assert!(with(port(a, b)).is_err(), "{a}-{b}");
        }
        for (a, b) in [(1024, 1024), (30000, 30099), (25565, 25565)] {
            assert!(with(port(a, b)).is_ok(), "{a}-{b}");
        }
    }

    #[test]
    fn refuses_bad_announce_ports() {
        for (a, b) in [(25, 25), (100, 200), (460, 470), (580, 600), (0, 5), (30, 20)] {
            assert!(
                with(|v| v["announcePorts"][0] = serde_json::json!({"portStart":a,"portEnd":b})).is_err(),
                "{a}-{b}"
            );
        }
        let many: Vec<_> = (0..9).map(|i| serde_json::json!({"portStart":30000+i,"portEnd":30000+i})).collect();
        assert!(with(|v| v["announcePorts"] = serde_json::Value::Array(many)).is_err());
    }

    #[test]
    fn refuses_bad_scalars() {
        assert!(with(|v| v["mtu"] = 1500.into()).is_err());
        assert!(with(|v| v["mtu"] = 1000.into()).is_err());
        assert!(with(|v| v["keyGen"] = 0.into()).is_err());
        assert!(with(|v| v["service"] = "svc tunnel".into()).is_err());
        assert!(with(|v| v["service"] = "../etc".into()).is_err());
        assert!(with(|v| v["service"] = "a".repeat(65).into()).is_err());
    }
}
