//! The tunnel protocol in user space (boringtun): used on Windows, and on a Linux kernel without the tunnel module.
//! One UDP socket to the Mirage endpoint; every datagram from any other address is ignored.

use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::PublicKey;

use crate::config::KEEPALIVE_S;
use crate::keys::PrivateKey;

const BUF: usize = 65_535 + 64;

pub struct Engine {
    tunn: Mutex<Tunn>,
    sock: UdpSocket,
    host_key: [u8; 32],
    endpoint: SocketAddrV4,
    stop: AtomicBool,
    created: Instant,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct EngineStats {
    pub handshake_age: Option<Duration>,
    pub rx: u64,
    pub tx: u64,
}

impl Engine {
    pub fn new(key: &PrivateKey, host_key: &[u8; 32], endpoint: SocketAddrV4) -> io::Result<Self> {
        let index = {
            let mut b = [0u8; 4];
            getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
            u32::from_ne_bytes(b) >> 8
        };
        let tunn = Tunn::new(key.secret(), PublicKey::from(*host_key), None, Some(KEEPALIVE_S), index, None);
        let sock = UdpSocket::bind("0.0.0.0:0")?;
        sock.connect(endpoint)?;
        sock.set_read_timeout(Some(Duration::from_millis(500)))?;
        Ok(Self {
            tunn: Mutex::new(tunn),
            sock,
            host_key: *host_key,
            endpoint,
            stop: AtomicBool::new(false),
            created: Instant::now(),
        })
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// The peer this engine talks to, and only to: the host key and the endpoint it was built with.
    pub fn peer(&self) -> ([u8; 32], SocketAddrV4) {
        (self.host_key, self.endpoint)
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    fn tunn(&self) -> std::sync::MutexGuard<'_, Tunn> {
        self.tunn.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Encrypts one IPv4 packet and sends it to Mirage (or queues it behind a handshake).
    pub fn send_packet(&self, pkt: &[u8], buf: &mut [u8]) {
        if self.stopped() {
            return;
        }
        let r = self.tunn().encapsulate(pkt, buf);
        if let TunnResult::WriteToNetwork(d) = r {
            let _ = self.sock.send(d);
        }
    }

    /// Receives from Mirage until stopped; `deliver` gets every decrypted IPv4 packet.
    pub fn recv_loop(&self, mut deliver: impl FnMut(&mut [u8])) {
        let mut rx = vec![0u8; BUF];
        let mut out = vec![0u8; BUF];
        let peer = IpAddr::V4(*self.endpoint.ip());
        while !self.stopped() {
            let n = match self.sock.recv_from(&mut rx) {
                Ok((n, SocketAddr::V4(from))) if from == self.endpoint => n,
                Ok(_) => continue,
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => continue,
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            let mut t = self.tunn();
            match t.decapsulate(Some(peer), &rx[..n], &mut out) {
                TunnResult::WriteToNetwork(d) => {
                    let _ = self.sock.send(d);
                    // Packets queued behind the handshake go out now.
                    while let TunnResult::WriteToNetwork(d) = t.decapsulate(None, &[], &mut out) {
                        let _ = self.sock.send(d);
                    }
                }
                TunnResult::WriteToTunnelV4(p, _) => {
                    drop(t);
                    deliver(p);
                }
                _ => {}
            }
        }
    }

    /// Runs the protocol's timers (handshake retries, keepalives) until stopped.
    pub fn timer_loop(&self) {
        let mut buf = vec![0u8; 256];
        while !self.stopped() {
            let r = self.tunn().update_timers(&mut buf);
            if let TunnResult::WriteToNetwork(d) = r {
                let _ = self.sock.send(d);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }

    /// Starts a handshake now (what `wg set` with an endpoint does on the kernel path).
    pub fn kick(&self) {
        let mut buf = vec![0u8; 256];
        if let TunnResult::WriteToNetwork(d) = self.tunn().format_handshake_initiation(&mut buf, true) {
            let _ = self.sock.send(d);
        }
    }

    pub fn stats(&self) -> EngineStats {
        let (age, tx, rx, _, _) = self.tunn().stats();
        EngineStats { handshake_age: age, rx: rx as u64, tx: tx as u64 }
    }

    pub fn uptime(&self) -> Duration {
        self.created.elapsed()
    }
}

type Deliver = Arc<dyn Fn(&mut [u8]) + Send + Sync>;

/// The running engine, replaced whole when the peer changes. A host key rotation or a move to another Mirage host
/// builds a new engine for the new peer and stops (and joins) the old one, so the old key is never trusted again:
/// boringtun binds a session to one peer key, so changing the key in place is not possible.
pub struct EngineSlot {
    cur: RwLock<Arc<Engine>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    deliver: Deliver,
}

impl EngineSlot {
    /// Starts an engine for the peer; `deliver` gets every decrypted packet.
    pub fn start(
        key: &PrivateKey,
        host_key: &[u8; 32],
        endpoint: SocketAddrV4,
        deliver: Deliver,
    ) -> io::Result<Arc<Self>> {
        let engine = Arc::new(Engine::new(key, host_key, endpoint)?);
        let slot = Arc::new(Self { cur: RwLock::new(Arc::clone(&engine)), workers: Mutex::new(Vec::new()), deliver });
        let w = slot.spawn(&engine);
        *slot.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = w;
        Ok(slot)
    }

    fn spawn(&self, engine: &Arc<Engine>) -> Vec<JoinHandle<()>> {
        let (e1, e2, d) = (Arc::clone(engine), Arc::clone(engine), Arc::clone(&self.deliver));
        vec![std::thread::spawn(move || e1.recv_loop(|p| d(p))), std::thread::spawn(move || e2.timer_loop())]
    }

    pub fn current(&self) -> Arc<Engine> {
        Arc::clone(&self.cur.read().unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    pub fn peer(&self) -> ([u8; 32], SocketAddrV4) {
        self.current().peer()
    }

    /// Points the tunnel at a (possibly) new peer. Nothing changes when it is the same peer. Otherwise the new
    /// engine is running before this returns, and the old one is stopped and its threads joined.
    pub fn retarget(&self, key: &PrivateKey, host_key: &[u8; 32], endpoint: SocketAddrV4) -> io::Result<()> {
        if self.peer() == (*host_key, endpoint) {
            return Ok(());
        }
        let engine = Arc::new(Engine::new(key, host_key, endpoint)?);
        let new_workers = self.spawn(&engine);
        let old = std::mem::replace(&mut *self.cur.write().unwrap_or_else(std::sync::PoisonError::into_inner), engine);
        old.stop();
        let old_workers = std::mem::replace(
            &mut *self.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner),
            new_workers,
        );
        for w in old_workers {
            let _ = w.join();
        }
        Ok(())
    }

    pub fn send_packet(&self, pkt: &[u8], buf: &mut [u8]) {
        self.current().send_packet(pkt, buf);
    }

    pub fn stop(&self) {
        self.current().stop();
        let workers = std::mem::take(&mut *self.workers.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        for w in workers {
            let _ = w.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tests::udp;
    use std::sync::mpsc;

    /// A stand-in Mirage host: one UDP socket, the test drives its protocol state by hand.
    struct Host {
        sock: UdpSocket,
        key: PrivateKey,
    }

    impl Host {
        fn new() -> Self {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
            Self { sock, key: PrivateKey::generate().unwrap() }
        }

        fn addr(&self) -> SocketAddrV4 {
            match self.sock.local_addr().unwrap() {
                SocketAddr::V4(a) => a,
                SocketAddr::V6(_) => unreachable!(),
            }
        }

        fn tunn(&self, client: &PrivateKey, index: u32) -> Tunn {
            Tunn::new(self.key.secret(), PublicKey::from(client.public()), None, None, index, None)
        }

        /// Answers what arrives for up to `wait`; returns the first decrypted packet.
        fn serve(&self, t: &mut Tunn, wait: Duration) -> Option<Vec<u8>> {
            let end = Instant::now() + wait;
            let (mut rx, mut out) = (vec![0u8; BUF], vec![0u8; BUF]);
            while Instant::now() < end {
                let Ok((n, from)) = self.sock.recv_from(&mut rx) else { continue };
                match t.decapsulate(Some(from.ip()), &rx[..n], &mut out) {
                    TunnResult::WriteToNetwork(d) => {
                        self.sock.send_to(d, from).unwrap();
                        while let TunnResult::WriteToNetwork(d) = t.decapsulate(None, &[], &mut out) {
                            self.sock.send_to(d, from).unwrap();
                        }
                    }
                    TunnResult::WriteToTunnelV4(p, _) => return Some(p.to_vec()),
                    _ => {}
                }
            }
            None
        }

        /// Whether anything at all arrives within `wait`.
        fn hears_anything(&self, wait: Duration) -> bool {
            let end = Instant::now() + wait;
            let mut rx = vec![0u8; BUF];
            while Instant::now() < end {
                if self.sock.recv_from(&mut rx).is_ok() {
                    return true;
                }
            }
            false
        }
    }

    #[test]
    fn host_key_rotation_drops_the_old_peer() {
        let client = PrivateKey::generate().unwrap();
        let (old, new) = (Host::new(), Host::new());
        let (tx, rx) = mpsc::channel::<Vec<u8>>();
        let tx = Mutex::new(tx);
        let deliver: Deliver = Arc::new(move |p: &mut [u8]| {
            let _ = tx.lock().unwrap().send(p.to_vec());
        });
        let pkt = udp([100, 127, 0, 1], 28015, [22, 33, 44, 7], 5000, b"hello");
        let mut buf = vec![0u8; BUF];

        // Before: the old host completes a handshake and gets the packet.
        let slot = EngineSlot::start(&client, &old.key.public(), old.addr(), deliver).unwrap();
        let mut t_old = old.tunn(&client, 1);
        slot.send_packet(&pkt, &mut buf);
        assert_eq!(old.serve(&mut t_old, Duration::from_secs(3)).as_deref(), Some(&pkt[..]));

        // Rotate to the new key (and another endpoint).
        slot.retarget(&client, &new.key.public(), new.addr()).unwrap();
        assert_eq!(slot.peer(), (new.key.public(), new.addr()));
        let me = SocketAddr::from(([127, 0, 0, 1], slot.current().local_addr().unwrap().port()));

        // The old key, even sent from the new host's own address, gets no answer and delivers nothing.
        let mut impostor = new_with_key(&old.key, &client, 2);
        let mut hs = vec![0u8; 256];
        if let TunnResult::WriteToNetwork(d) = impostor.format_handshake_initiation(&mut hs, true) {
            new.sock.send_to(d, me).unwrap();
        }
        assert!(!new.hears_anything(Duration::from_millis(800)), "the old key's handshake was answered");
        assert!(rx.try_recv().is_err());
        // Nor does anything go to the old host any more (the old engine is stopped and joined).
        slot.send_packet(&pkt, &mut buf);
        assert!(!old.hears_anything(Duration::from_millis(300)), "traffic still went to the old host");

        // The new key works both ways.
        let mut t_new = new.tunn(&client, 3);
        slot.send_packet(&pkt, &mut buf);
        assert_eq!(new.serve(&mut t_new, Duration::from_secs(3)).as_deref(), Some(&pkt[..]));
        let reply = udp([22, 33, 44, 7], 5000, [100, 127, 0, 1], 28015, b"welcome");
        let mut out = vec![0u8; BUF];
        if let TunnResult::WriteToNetwork(d) = t_new.encapsulate(&reply, &mut out) {
            new.sock.send_to(d, me).unwrap();
        }
        assert_eq!(rx.recv_timeout(Duration::from_secs(3)).unwrap(), reply);
        slot.stop();
    }

    fn new_with_key(host: &PrivateKey, client: &PrivateKey, index: u32) -> Tunn {
        Tunn::new(host.secret(), PublicKey::from(client.public()), None, None, index, None)
    }
}
