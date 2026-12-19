//! The Linux firewall table, `inet mirage`: the table the Mirage setup script (mirage-tunnel.sh) loads, checked byte
//! for byte against that script's own output in tests/golden, tunnel guard (`tunnel_in`) included: it admits only
//! players' game traffic from the tunnel.
//!
//! Every variable part is a typed value (an address, a port range, a mark), so the text handed to `nft -f -` can
//! never carry anything the backend chose beyond numbers.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

use crate::config::{PortRange, Proto, TunnelConfig};

pub struct Rules<'a> {
    pub cfg: &'a TunnelConfig,
    /// The address the game answers on: this server's own (the source of its default route).
    pub local: Ipv4Addr,
    pub lock: bool,
    pub ifname: &'a str,
    pub mark: u32,
}

/// Sources that are never a player: the same reserved ranges `config::is_public_unicast` refuses.
const NOT_PUBLIC: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, \
192.0.0.0/24, 192.0.2.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/3";

fn set(ranges: &[PortRange]) -> String {
    ranges.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
}

impl Rules<'_> {
    fn udp(&self) -> String {
        set(&self.cfg.ranges(Proto::Udp))
    }

    fn tcp(&self) -> String {
        set(&self.cfg.ranges(Proto::Tcp))
    }

    fn mark(&self) -> String {
        format!("{:#x}", self.mark)
    }

    /// The script's `announce_rule`: one line, or an empty line when the game announces nothing.
    fn announce_rule(&self, prefix: &str) -> String {
        let (udp, ann) = (self.udp(), set(&self.cfg.announce_ranges()));
        if udp.is_empty() || ann.is_empty() {
            return String::new();
        }
        format!("\t\t{prefix} udp sport {{ {udp} }} udp dport {{ {ann} }} ct mark set {}", self.mark())
    }

    /// The script's `game_ports`: one line per transport that has game ports.
    fn game_ports(&self, prefix: &str, dir: &str, suffix: &str) -> String {
        let mut out = String::new();
        for (name, ports) in [("udp", self.udp()), ("tcp", self.tcp())] {
            if !ports.is_empty() {
                let lead = if prefix.is_empty() { String::new() } else { format!("{prefix} ") };
                let _ = writeln!(out, "\t\t{lead}{name} {dir} {{ {ports} }} {suffix}");
            }
        }
        out
    }

    fn lock_chain(&self) -> String {
        if !self.lock {
            return String::new();
        }
        let ifname = self.ifname;
        let mut s = String::new();
        s.push_str(
            "\t# The lock: new connections to the game ports on this server's own addresses are dropped unless they\n",
        );
        s.push_str("\t# came through Mirage (or from this server itself, or a local container bridge).\n");
        s.push_str("\tchain lock {\n");
        s.push_str("\t\ttype filter hook prerouting priority mangle - 5; policy accept;\n");
        let _ = writeln!(s, "\t\tiifname {{ \"{ifname}\", \"lo\" }} return");
        s.push_str("\t\tiifname \"docker*\" return\n");
        s.push_str("\t\tiifname \"br-*\" return\n");
        s.push_str("\t\tiifname \"pterodactyl*\" return\n");
        s.push_str("\t\tfib daddr type != local return\n");
        s.push_str("\t\tct state established,related return\n");
        // IPv4 and IPv6 alike: Mirage is IPv4, so an IPv6 address must never be a way to reach the game around the
        // tunnel.
        s.push_str(&self.game_ports("", "dport", "counter drop comment \"mirage lock\""));
        s.push_str("\t}");
        s
    }

    /// What may come in through the tunnel, before anything else sees it: TCP and UDP from a public address to this
    /// server's tunnel address, and new flows only to a game port of that transport. Replies to this server's own
    /// announcements (established) pass. Mirage itself forwards nothing else, so this only matters if the Mirage
    /// side were ever compromised: the tunnel must never be a way into other ports or the network behind.
    fn tunnel_guard(&self) -> String {
        let ifname = self.ifname;
        let mut s = String::new();
        s.push_str(
            "\t# Only players' game traffic comes in through the tunnel: TCP and UDP from public addresses, to\n",
        );
        s.push_str("\t# this server's tunnel address, new flows only to the game ports.\n");
        s.push_str("\tchain tunnel_in {\n");
        s.push_str("\t\ttype filter hook prerouting priority mangle - 10; policy accept;\n");
        let _ = writeln!(s, "\t\tiifname != \"{ifname}\" return");
        s.push_str("\t\tmeta nfproto != ipv4 counter drop comment \"mirage tunnel guard\"\n");
        let _ = writeln!(s, "\t\tip daddr != {} counter drop comment \"mirage tunnel guard\"", self.cfg.inner);
        let _ = writeln!(s, "\t\tip saddr {{ {NOT_PUBLIC} }} counter drop comment \"mirage tunnel guard\"");
        s.push_str("\t\tct state established,related return\n");
        s.push_str(&self.game_ports("ct state new", "dport", "return"));
        s.push_str("\t\tcounter drop comment \"mirage tunnel guard\"\n");
        s.push_str("\t}\n");
        s
    }

    pub fn render(&self) -> String {
        let ifname = self.ifname;
        let mark = self.mark();
        let inner = self.cfg.inner;
        let local = self.local;
        let mss = self.cfg.mss();
        let mut s = String::new();
        s.push_str("table inet mirage {}\n");
        s.push_str("delete table inet mirage\n");
        s.push_str("table inet mirage {\n");
        s.push_str(&self.tunnel_guard());
        s.push_str(
            "\t# Flows that came in through the tunnel are marked; every packet of theirs (replies from this server,\n",
        );
        s.push_str(
            "\t# or from a container behind it) takes the tunnel's routing table, so replies leave through Mirage.\n",
        );
        s.push_str("\t# So does a new flow a container behind this server starts FROM a game port (its server-list\n");
        s.push_str("\t# announcement), so the list sees the protected address.\n");
        s.push_str("\tchain pre_mark {\n");
        s.push_str("\t\ttype filter hook prerouting priority mangle; policy accept;\n");
        let _ = writeln!(s, "\t\tiifname \"{ifname}\" ct state new ct mark set {mark}");
        let _ = writeln!(
            s,
            "{}",
            self.announce_rule(&format!("iifname != \"{ifname}\" ct state new fib daddr type != local"))
        );
        let _ = writeln!(s, "\t\tiifname != \"{ifname}\" ct mark {mark} meta mark set ct mark");
        s.push_str("\t}\n");
        let _ = writeln!(s, "{}", self.lock_chain());
        s.push_str(
            "\t# The game answers on this server's own address, so a game bound to 0.0.0.0 replies from the address\n",
        );
        s.push_str(
            "\t# conntrack expects, and the reply is rewritten back to the tunnel address. Runs after Docker's own\n",
        );
        s.push_str("\t# port publishing (priority dstnat), which then takes the packet first and keeps the player's address.\n");
        s.push_str("\tchain pre_nat {\n");
        s.push_str("\t\ttype nat hook prerouting priority dstnat + 10; policy accept;\n");
        let _ = writeln!(s, "\t\tiifname \"{ifname}\" ip daddr {inner} dnat ip to {local}");
        s.push_str("\t}\n");
        s.push_str(
            "\t# This server's own game, answering players through the tunnel; and its announcements to server\n",
        );
        s.push_str("\t# lists, new flows FROM a game port, which go through the tunnel too (Mirage allows only those, capped).\n");
        s.push_str("\tchain out_route {\n");
        s.push_str("\t\ttype route hook output priority mangle; policy accept;\n");
        let _ = writeln!(s, "{}", self.announce_rule("ct state new fib daddr type != local"));
        let _ = writeln!(s, "\t\tct mark {mark} meta mark set ct mark");
        s.push_str("\t}\n");
        s.push_str("\t# An announcement leaves with the tunnel's own address, the only source Mirage accepts.\n");
        s.push_str("\tchain post_nat {\n");
        s.push_str("\t\ttype nat hook postrouting priority srcnat; policy accept;\n");
        let _ = writeln!(s, "\t\toifname \"{ifname}\" ip saddr != {inner} snat ip to {inner}");
        s.push_str("\t}\n");
        s.push_str("\tchain post_mss {\n");
        s.push_str("\t\ttype filter hook postrouting priority mangle; policy accept;\n");
        let _ = writeln!(
            s,
            "\t\toifname \"{ifname}\" tcp flags syn tcp option maxseg size > {mss} tcp option maxseg size set {mss}"
        );
        s.push_str("\t}\n");
        s.push_str("}\n");
        s
    }
}

/// Removes the table (and nothing else): what `down` loads.
pub const REMOVE: &str = "table inet mirage {}\ndelete table inet mirage\n";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{TunnelConfig, IFNAME, MARK};

    const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);

    fn check(name: &str, wire: &str, locked: &str, unlocked: &str) {
        let cfg = TunnelConfig::from_json(wire.as_bytes()).unwrap();
        for (lock, want) in [(true, locked), (false, unlocked)] {
            let got = Rules { cfg: &cfg, local: LOCAL, lock, ifname: IFNAME, mark: MARK }.render();
            assert_eq!(got, want, "{name}, lock {lock}: differs from the setup script's own table");
        }
    }

    #[test]
    fn the_lock_covers_ipv6_too() {
        let cfg = crate::config::tests::svc_tunnel();
        let t = Rules { cfg: &cfg, local: LOCAL, lock: true, ifname: IFNAME, mark: MARK }.render();
        assert!(t.contains("\t\tudp dport { 27015-27020, 28015 } counter drop comment \"mirage lock\"\n"));
        assert!(t.contains("\t\ttcp dport { 7777, 28015 } counter drop comment \"mirage lock\"\n"));
    }

    #[test]
    fn the_tunnel_admits_only_game_traffic_to_the_tunnel_address() {
        let cfg = crate::config::tests::svc_tunnel();
        let t = Rules { cfg: &cfg, local: LOCAL, lock: false, ifname: IFNAME, mark: MARK }.render();
        let guard = &t[t.find("\tchain tunnel_in {").unwrap()..];
        let guard = &guard[..guard.find("\n\t}\n").unwrap() + 1];
        let want = [
            "\t\ttype filter hook prerouting priority mangle - 10; policy accept;",
            "\t\tiifname != \"mirage0\" return",
            "\t\tmeta nfproto != ipv4 counter drop comment \"mirage tunnel guard\"",
            "\t\tip daddr != 100.127.0.1 counter drop comment \"mirage tunnel guard\"",
            "\t\tct state established,related return",
            "\t\tct state new udp dport { 27015-27020, 28015 } return",
            "\t\tct state new tcp dport { 7777, 28015 } return",
            "\t\tcounter drop comment \"mirage tunnel guard\"",
        ];
        for line in want {
            assert!(guard.contains(&format!("{line}\n")), "missing: {line}\n{guard}");
        }
        assert!(guard.contains("ip saddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10,"));
        // Present whether or not the lock is on, and before the mark and the lock (lower priority runs first).
        assert!(t.find("chain tunnel_in").unwrap() < t.find("chain pre_mark").unwrap());
    }

    #[test]
    fn matches_the_setup_script_svc_tunnel() {
        check(
            "svc-tunnel",
            include_str!("../tests/golden/svc-tunnel.tunnel.json"),
            include_str!("../tests/golden/svc-tunnel.locked.nft"),
            include_str!("../tests/golden/svc-tunnel.unlocked.nft"),
        );
    }

    #[test]
    fn matches_the_setup_script_lab() {
        check(
            "lab",
            include_str!("../tests/golden/lab.tunnel.json"),
            include_str!("../tests/golden/lab.locked.nft"),
            include_str!("../tests/golden/lab.unlocked.nft"),
        );
    }

    #[test]
    fn matches_the_setup_script_tcp_only() {
        check(
            "tcp-only",
            include_str!("../tests/golden/tcp-only.tunnel.json"),
            include_str!("../tests/golden/tcp-only.locked.nft"),
            include_str!("../tests/golden/tcp-only.unlocked.nft"),
        );
    }
}
