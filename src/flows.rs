//! The Windows data plane's flow table: which players reached a game port through the tunnel, so the game's
//! replies to exactly those players go back through it. The Linux path gets the same from conntrack's mark.
//!
//! Bounded: when the table is full (after dropping expired entries) a NEW flow is refused, which drops the
//! player's first packet. It never evicts a live flow, since an untracked reply would leave through the server's
//! own address.

use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

use crate::config::Proto;
use crate::packet::{FIN, RST};

pub const CAPACITY: usize = 262_144;
const UDP_IDLE: Duration = Duration::from_secs(180);
const TCP_IDLE: Duration = Duration::from_secs(2 * 3600);
const TCP_CLOSING: Duration = Duration::from_secs(60);
const SWEEP_EVERY: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: Proto,
    pub local_port: u16,
    pub peer: SocketAddrV4,
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    last: Instant,
    closing: bool,
}

impl Entry {
    fn expired(&self, proto: Proto, now: Instant) -> bool {
        let idle = match (proto, self.closing) {
            (Proto::Udp, _) => UDP_IDLE,
            (Proto::Tcp, false) => TCP_IDLE,
            (Proto::Tcp, true) => TCP_CLOSING,
        };
        now.saturating_duration_since(self.last) > idle
    }
}

pub struct FlowTable {
    map: HashMap<FlowKey, Entry>,
    cap: usize,
    last_sweep: Option<Instant>,
    pub refused: u64,
}

impl FlowTable {
    pub fn new(cap: usize) -> Self {
        Self { map: HashMap::new(), cap, last_sweep: None, refused: 0 }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    fn sweep(&mut self, now: Instant, force: bool) {
        if !force && self.last_sweep.is_some_and(|t| now.saturating_duration_since(t) < SWEEP_EVERY) {
            return;
        }
        self.last_sweep = Some(now);
        self.map.retain(|k, e| !e.expired(k.proto, now));
    }

    /// A packet from a player arrived through the tunnel. False when it is a new flow and the table is full.
    pub fn seen(&mut self, key: FlowKey, tcp_flags: u8, now: Instant) -> bool {
        self.sweep(now, false);
        if !self.map.contains_key(&key) && self.map.len() >= self.cap {
            self.sweep(now, true);
            if self.map.len() >= self.cap {
                self.refused += 1;
                return false;
            }
        }
        let e = self.map.entry(key).or_insert(Entry { last: now, closing: false });
        e.last = now;
        if key.proto == Proto::Tcp && tcp_flags & (FIN | RST) != 0 {
            e.closing = true;
        }
        true
    }

    /// Is this outgoing packet a reply to a tunnel flow? Refreshes the flow when it is.
    pub fn reply(&mut self, key: FlowKey, tcp_flags: u8, now: Instant) -> bool {
        match self.map.get_mut(&key) {
            Some(e) if !e.expired(key.proto, now) => {
                e.last = now;
                if key.proto == Proto::Tcp && tcp_flags & (FIN | RST) != 0 {
                    e.closing = true;
                }
                true
            }
            Some(_) => {
                self.map.remove(&key);
                false
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::SYN;

    fn key(proto: Proto, port: u16) -> FlowKey {
        FlowKey { proto, local_port: 28015, peer: SocketAddrV4::new([22, 33, 44, 7].into(), port) }
    }

    #[test]
    fn tracks_replies_until_idle() {
        let t0 = Instant::now();
        let mut f = FlowTable::new(16);
        assert!(!f.reply(key(Proto::Udp, 5000), 0, t0));
        assert!(f.seen(key(Proto::Udp, 5000), 0, t0));
        assert!(f.reply(key(Proto::Udp, 5000), 0, t0 + Duration::from_secs(100)));
        assert!(f.reply(key(Proto::Udp, 5000), 0, t0 + Duration::from_secs(250)));
        assert!(!f.reply(key(Proto::Udp, 5000), 0, t0 + Duration::from_secs(500)));
        assert!(f.is_empty());
        // Another port or transport is another flow.
        f.seen(key(Proto::Udp, 5000), 0, t0);
        assert!(!f.reply(key(Proto::Tcp, 5000), 0, t0));
        assert!(!f.reply(key(Proto::Udp, 5001), 0, t0));
    }

    #[test]
    fn tcp_close_shortens_the_life() {
        let t0 = Instant::now();
        let mut f = FlowTable::new(16);
        f.seen(key(Proto::Tcp, 6000), SYN, t0);
        assert!(f.reply(key(Proto::Tcp, 6000), 0, t0 + Duration::from_secs(3000)));
        f.seen(key(Proto::Tcp, 6000), FIN, t0 + Duration::from_secs(3000));
        assert!(!f.reply(key(Proto::Tcp, 6000), 0, t0 + Duration::from_secs(3100)));
    }

    #[test]
    fn full_table_refuses_new_flows_but_keeps_live_ones() {
        let t0 = Instant::now();
        let mut f = FlowTable::new(2);
        assert!(f.seen(key(Proto::Udp, 1), 0, t0));
        assert!(f.seen(key(Proto::Udp, 2), 0, t0));
        assert!(!f.seen(key(Proto::Udp, 3), 0, t0));
        assert_eq!(f.refused, 1);
        assert!(f.seen(key(Proto::Udp, 1), 0, t0), "a known flow still passes");
        assert!(f.reply(key(Proto::Udp, 2), 0, t0));
        // Once the old flows expire there is room again.
        assert!(f.seen(key(Proto::Udp, 3), 0, t0 + Duration::from_secs(400)));
    }
}
