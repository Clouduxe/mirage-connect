//! The service's loop: keep the tunnel to the last good config, keep it healthy, report heartbeats, pick up
//! config changes and signed updates. The backend's answers are only ever data (a config, checked in full);
//! nothing it sends is a command.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::api::{ApiError, Client, Heartbeat};
use crate::config::TunnelConfig;
use crate::keys::PrivateKey;
use crate::plane::{DataPlane, PlaneStats};
use crate::state::{State, Store};
use crate::update;

pub static STOP: AtomicBool = AtomicBool::new(false);

/// Exit code that asks the service manager to start the (updated) binary again.
pub const EXIT_RESTART: i32 = 75;

const TICK: Duration = Duration::from_secs(1);
const STATS_EVERY: Duration = Duration::from_secs(5);
/// After this many days without a fresh, valid signed channel file, each failed check logs a warning.
const STALE_UPDATES_DAYS: u64 = 14;

fn fresh_path(store: &Store) -> std::path::PathBuf {
    store.dir().join("update-fresh")
}

/// Records that a valid, unexpired channel file was just seen.
fn mark_fresh(store: &Store) {
    use std::io::Write as _;
    let p = fresh_path(store);
    if let Ok(mut f) = crate::state::create_exclusive(&p, 0o600) {
        let _ = writeln!(f, "{}", update::now_unix());
    }
}

/// Days since the last fresh channel file (counted from the first check when there has never been one).
fn days_since_fresh(store: &Store) -> u64 {
    let last = std::fs::read_to_string(fresh_path(store)).ok().and_then(|s| s.trim().parse::<u64>().ok());
    match last {
        Some(t) => update::now_unix().saturating_sub(t) / 86_400,
        None => {
            mark_fresh(store);
            0
        }
    }
}

/// The firewall rules are checked this often, and at once on a ruleset change the system reports.
const VERIFY_EVERY: Duration = Duration::from_secs(30);
const HEARTBEAT_EVERY: Duration = Duration::from_secs(60);
/// While waiting for the host key, the config is polled after 10, 20, 40, then every 60 s (for 15 minutes, then at
/// the steady 5 minutes): at most about 13 polls in any 10 minutes, well under the API's rate limit.
const CONFIG_FAST: Duration = Duration::from_secs(10);
const CONFIG_WAIT_MAX: Duration = Duration::from_secs(60);
const CONFIG_FAST_FOR: Duration = Duration::from_secs(15 * 60);
const CONFIG_SLOW: Duration = Duration::from_secs(5 * 60);

/// The next poll while waiting for the host key: 10 s, then doubling, at most 60 s.
pub fn waiting_poll(prev: Duration) -> Duration {
    if prev.is_zero() {
        CONFIG_FAST
    } else {
        (prev * 2).clamp(CONFIG_FAST, CONFIG_WAIT_MAX)
    }
}

/// The next poll after a 429: the backend's Retry-After when it sent one, else twice the last interval; between
/// 10 s and an hour. A 429 is never an error.
pub fn rate_limited_poll(retry_after: Option<Duration>, prev: Duration) -> Duration {
    retry_after.unwrap_or(prev * 2).clamp(CONFIG_FAST, CONFIG_REFUSED)
}

/// The steady config refresh. A lab build may shorten it (MIRAGE_CONNECT_REFRESH_S, 1 to 300 s) so the lab can
/// rotate the host key and watch the switch; a release build always uses 5 minutes.
fn config_slow() -> Duration {
    #[cfg(feature = "lab")]
    if let Some(s) = std::env::var("MIRAGE_CONNECT_REFRESH_S").ok().and_then(|v| v.parse::<u64>().ok()) {
        return Duration::from_secs(s.clamp(1, 300));
    }
    CONFIG_SLOW
}
const CONFIG_REFUSED: Duration = Duration::from_secs(3600);
const UPDATE_EVERY: Duration = Duration::from_secs(6 * 3600);
/// A handshake older than this means the tunnel is down (the script's `status` uses the same 180 s).
const STALE: Duration = Duration::from_secs(180);
const BACKOFF_MIN: Duration = Duration::from_secs(15);
const BACKOFF_MAX: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TunnelState {
    Up,
    Down,
    Waiting,
    KeyMismatch,
    Error,
}

impl TunnelState {
    pub fn as_str(self) -> &'static str {
        match self {
            TunnelState::Up => "up",
            TunnelState::Down => "down",
            TunnelState::Waiting => "waiting",
            TunnelState::KeyMismatch => "key-mismatch",
            TunnelState::Error => "error",
        }
    }
}

/// What `mirage-connect status` shows; written by the service to the state directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub version: String,
    pub data_plane: String,
    pub state: TunnelState,
    pub handshake_age_s: Option<u64>,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub lock: bool,
    pub service: String,
    pub address: String,
    pub ports: String,
    pub error: Option<String>,
    pub error_code: Option<String>,
    pub updated_unix: u64,
}

pub fn status_path(store: &Store) -> std::path::PathBuf {
    store.dir().join("status.json")
}

pub fn read_status(store: &Store) -> io::Result<Status> {
    let b = std::fs::read(status_path(store))?;
    serde_json::from_slice(&b).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// The state a set of stats means.
pub fn judge(stats: &PlaneStats) -> TunnelState {
    match stats.handshake_age {
        None => TunnelState::Waiting,
        Some(a) if a > STALE => TunnelState::Down,
        Some(_) => TunnelState::Up,
    }
}

/// Doubles from 15 s to 5 minutes.
pub fn next_backoff(cur: Duration) -> Duration {
    if cur.is_zero() {
        BACKOFF_MIN
    } else {
        (cur * 2).min(BACKOFF_MAX)
    }
}

/// Why a config cannot be brought up on this server, or None.
pub fn refuse(cfg: &TunnelConfig, key: &PrivateKey) -> Option<TunnelState> {
    if cfg.peer_key != key.public() {
        Some(TunnelState::KeyMismatch)
    } else if cfg.host_key.is_none() {
        Some(TunnelState::Waiting)
    } else {
        None
    }
}

struct Loop<'a> {
    plane: &'a mut dyn DataPlane,
    store: &'a Store,
    client: Client,
    key: PrivateKey,
    st: State,
    applied: Option<TunnelConfig>,
    state: TunnelState,
    error: Option<(&'static str, String)>,
    stats: PlaneStats,
    started: Instant,
    backoff: Duration,
    retry_at: Instant,
    reported: Option<(TunnelState, Option<&'static str>)>,
    /// The current wait between config polls while there is no host key (0 when not waiting).
    wait_poll: Duration,
    /// The interval most recently chosen, which a 429 without Retry-After doubles.
    last_poll: Duration,
}

impl Loop<'_> {
    fn log(&self, msg: &str) {
        eprintln!("mirage-connect: {msg}");
    }

    fn bring_up(&mut self, now: Instant) {
        if let Some(why) = refuse(&self.st.config, &self.key) {
            if self.state != why {
                self.log(match why {
                    TunnelState::KeyMismatch => {
                        "this server's key is not the one registered for the service; enroll again from the panel"
                    }
                    _ => "waiting for Mirage to apply this server's key",
                });
            }
            // A config this server must not run (another key registered, or the host key withdrawn) also ends the
            // tunnel it was running: the old peer is never kept on after the backend stopped naming it.
            if self.applied.take().is_some() {
                self.log("taking the tunnel down until Mirage sends a config this server can use");
                self.plane.down();
                self.stats = PlaneStats::default();
            }
            self.state = why;
            self.error = None;
            return;
        }
        if self.applied.as_ref() == Some(&self.st.config) || now < self.retry_at {
            return;
        }
        match self.plane.apply(&self.st.config, &self.key, self.st.lock) {
            Ok(()) => {
                self.applied = Some(self.st.config.clone());
                self.error = None;
                self.log(&format!(
                    "tunnel set up ({}); players reach {} ({}); game ports {}",
                    self.plane.kind(),
                    self.st.config.address,
                    self.st.config.ports_label(),
                    if self.st.lock { "locked to Mirage" } else { "NOT locked" }
                ));
                self.plane.kick();
                self.state = TunnelState::Waiting;
            }
            Err(e) => {
                self.backoff = next_backoff(self.backoff);
                self.retry_at = now + self.backoff;
                self.log(&format!("{e} (retrying in {} s)", self.backoff.as_secs()));
                self.state = TunnelState::Error;
                self.error = Some((e.code, e.message));
            }
        }
    }

    fn check_health(&mut self, now: Instant) {
        if self.applied.is_none() {
            return;
        }
        self.stats = self.plane.stats();
        let s = judge(&self.stats);
        if s == TunnelState::Up {
            self.backoff = Duration::ZERO;
            self.retry_at = now;
        } else if now >= self.retry_at && now.duration_since(self.started) > Duration::from_secs(20) {
            // Reconnect: send the peer again and start a handshake, backing off while it keeps failing.
            self.backoff = next_backoff(self.backoff);
            self.retry_at = now + self.backoff;
            self.applied = None;
        }
        self.state = s;
    }

    /// The interval to the next refresh, from what the config now is: backing off while it has no host key.
    fn regular_poll(&mut self) -> Duration {
        if self.st.config.host_key.is_none() && self.started.elapsed() < CONFIG_FAST_FOR {
            self.wait_poll = waiting_poll(self.wait_poll);
            self.wait_poll
        } else {
            if self.st.config.host_key.is_some() {
                // The next wait (a withdrawn key, say) starts again from 10 s.
                self.wait_poll = Duration::ZERO;
            }
            config_slow()
        }
    }

    fn refresh_config(&mut self) -> Duration {
        let next = match self.client.config(&self.st.client_token) {
            Ok(cfg) => {
                if cfg != self.st.config {
                    self.log(&format!("new config from Mirage (key generation {})", cfg.key_gen));
                    self.st.config = cfg;
                    if let Err(e) = self.store.save(&self.st) {
                        self.log(&format!("could not save the new config: {e}"));
                    }
                }
                self.regular_poll()
            }
            Err(ApiError::RateLimited(retry_after)) => {
                let next = rate_limited_poll(retry_after, self.last_poll);
                self.log(&format!("Mirage asked for fewer config checks; next in {} s", next.as_secs()));
                next
            }
            Err(ApiError::Refused(code)) => {
                self.log(&format!(
                    "Mirage no longer accepts this server's token (HTTP {code}); keeping the last config"
                ));
                CONFIG_REFUSED
            }
            Err(e) => {
                self.log(&format!("config refresh failed: {e}; keeping the last good config"));
                self.regular_poll()
            }
        };
        self.last_poll = next;
        next
    }

    fn status(&self) -> Status {
        Status {
            version: env!("CARGO_PKG_VERSION").into(),
            data_plane: self.plane.kind().into(),
            state: self.state,
            handshake_age_s: self.stats.handshake_age.map(|d| d.as_secs()),
            rx_bytes: self.stats.rx,
            tx_bytes: self.stats.tx,
            lock: self.st.lock,
            service: self.st.config.service.clone(),
            address: self.st.config.address.to_string(),
            ports: self.st.config.ports_label(),
            error: self.error.as_ref().map(|e| e.1.clone()),
            error_code: self.error.as_ref().map(|e| e.0.to_owned()),
            updated_unix: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
        }
    }

    fn heartbeat(&mut self) {
        let hb = Heartbeat {
            version: env!("CARGO_PKG_VERSION"),
            os: std::env::consts::OS,
            data_plane: self.plane.kind(),
            state: self.state.as_str(),
            handshake_age_s: self.stats.handshake_age.map(|d| d.as_secs()),
            rx_bytes: self.stats.rx,
            tx_bytes: self.stats.tx,
            lock: self.st.lock,
            key_gen: self.st.config.key_gen,
            error: self.error.as_ref().map(|e| e.0),
        };
        if let Err(e) = self.client.status(&self.st.client_token, &hb) {
            if !matches!(e, ApiError::Refused(_) | ApiError::RateLimited(_)) {
                self.log(&format!("heartbeat failed: {e}"));
            }
        }
        self.reported = Some((self.state, hb.error));
    }

    /// The lock, the tunnel guard and the address rewrite must never silently go missing (an `nft flush ruleset`,
    /// a firewall service reload): put them back, or take the tunnel down and say so.
    fn verify_firewall(&mut self, now: Instant) {
        match self.plane.verify() {
            Ok(false) => {}
            Ok(true) => self.log("the firewall rules were removed or changed by something else; restored them"),
            Err(e) => {
                self.log(&format!("{e}; taking the tunnel down until the rules can be restored"));
                self.plane.down();
                self.applied = None;
                self.stats = PlaneStats::default();
                self.backoff = next_backoff(self.backoff);
                self.retry_at = now + self.backoff;
                self.state = TunnelState::Error;
                self.error = Some((e.code, e.message));
            }
        }
    }

    fn write_status(&self) {
        let path = status_path(self.store);
        let tmp = path.with_extension("status-tmp");
        if let Ok(b) = serde_json::to_vec_pretty(&self.status()) {
            use std::io::Write as _;
            let ok = crate::state::create_exclusive(&tmp, 0o600).and_then(|mut f| f.write_all(&b)).is_ok();
            if ok {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    }
}

/// Runs until STOP is set (then takes the tunnel down, as the script's `down` does) or an update was installed
/// (then returns EXIT_RESTART, leaving the tunnel up for the new binary to take over).
pub fn run(plane: &mut dyn DataPlane, store: &Store) -> Result<i32, String> {
    let key = store
        .key()
        .map_err(|e| e.to_string())?
        .ok_or("this server is not enrolled yet: run `mirage-connect enroll`")?;
    let st = store
        .load()
        .map_err(|e| e.to_string())?
        .ok_or("this server is not enrolled yet: run `mirage-connect enroll`")?;
    let now = Instant::now();
    let mut l = Loop {
        plane,
        store,
        client: Client::new(),
        key,
        st,
        applied: None,
        state: TunnelState::Waiting,
        error: None,
        stats: PlaneStats::default(),
        started: now,
        backoff: Duration::ZERO,
        retry_at: now,
        reported: None,
        wait_poll: Duration::ZERO,
        last_poll: Duration::ZERO,
    };
    let (mut next_stats, mut next_hb, mut next_cfg, mut next_upd) = (now, now, now, now + Duration::from_secs(120));
    let mut next_verify = now + VERIFY_EVERY;
    if !update::has_release_key() {
        l.log("self-update is off: this build carries no release key (install new versions by hand)");
    }
    loop {
        if STOP.load(Ordering::SeqCst) {
            l.log("stopping: taking the tunnel down (the key stays)");
            l.plane.down();
            l.state = TunnelState::Down;
            l.write_status();
            return Ok(0);
        }
        let now = Instant::now();
        l.bring_up(now);
        let changed_fw = l.plane.firewall_changed();
        if l.applied.is_some() && (now >= next_verify || changed_fw) {
            l.verify_firewall(now);
            next_verify = now + VERIFY_EVERY;
        }
        if now >= next_stats {
            l.check_health(now);
            l.write_status();
            next_stats = now + STATS_EVERY;
        }
        let changed = l.reported != Some((l.state, l.error.as_ref().map(|e| e.0)));
        if now >= next_hb || changed {
            l.heartbeat();
            next_hb = now + HEARTBEAT_EVERY;
        }
        if now >= next_cfg {
            next_cfg = now + l.refresh_config();
        }
        if now >= next_upd {
            next_upd = now + UPDATE_EVERY;
            let result = update::fetch_release("stable");
            if matches!(result, Ok(_) | Err(update::UpdateError::NotNewer { .. })) {
                mark_fresh(store);
            }
            match result {
                Ok((rel, dl)) => match update::install_release(&dl) {
                    Ok(()) => {
                        l.log(&format!("updated to {}; restarting", rel.version));
                        return Ok(EXIT_RESTART);
                    }
                    Err(e) => l.log(&format!("could not install update {}: {e}", rel.version)),
                },
                Err(update::UpdateError::NoReleaseKey) | Err(update::UpdateError::NotNewer { .. }) => {}
                Err(e) => {
                    l.log(&e.to_string());
                    let days = days_since_fresh(store);
                    if days >= STALE_UPDATES_DAYS {
                        l.log(&format!(
                            "warning: no fresh signed release information for {days} days; this server may be \
                             missing updates (check that it can reach downloads.clouduxe.com)"
                        ));
                    }
                }
            }
        }
        std::thread::sleep(TICK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::tests::svc_tunnel;

    #[test]
    fn judges_handshake_age() {
        let s = |a: Option<u64>| PlaneStats { handshake_age: a.map(Duration::from_secs), rx: 0, tx: 0 };
        assert_eq!(judge(&s(None)), TunnelState::Waiting);
        assert_eq!(judge(&s(Some(20))), TunnelState::Up);
        assert_eq!(judge(&s(Some(180))), TunnelState::Up);
        assert_eq!(judge(&s(Some(181))), TunnelState::Down);
    }

    #[test]
    fn backoff_doubles_to_a_cap() {
        let mut b = Duration::ZERO;
        let mut seen = Vec::new();
        for _ in 0..7 {
            b = next_backoff(b);
            seen.push(b.as_secs());
        }
        assert_eq!(seen, [15, 30, 60, 120, 240, 300, 300]);
    }

    #[test]
    fn refuses_a_config_for_another_key_or_without_a_host_key() {
        let key = PrivateKey::generate().unwrap();
        let mut cfg = svc_tunnel();
        assert_eq!(refuse(&cfg, &key), Some(TunnelState::KeyMismatch));
        cfg.peer_key = key.public();
        assert_eq!(refuse(&cfg, &key), None);
        cfg.host_key = None;
        assert_eq!(refuse(&cfg, &key), Some(TunnelState::Waiting));
    }

    #[test]
    fn waiting_for_the_host_key_stays_under_the_rate_limit() {
        // 10, 20, 40, then 60 s each.
        let mut p = Duration::ZERO;
        let mut seen = Vec::new();
        for _ in 0..6 {
            p = waiting_poll(p);
            seen.push(p.as_secs());
        }
        assert_eq!(seen, [10, 20, 40, 60, 60, 60]);
        // Polls in any 10-minute window (the first one included) stay few: at most 15.
        let (mut t, mut p, mut times) = (0u64, Duration::ZERO, vec![0u64]);
        while t < 15 * 60 {
            p = waiting_poll(p);
            t += p.as_secs();
            times.push(t);
        }
        let most = times.iter().map(|&s| times.iter().filter(|&&x| x >= s && x < s + 600).count()).max().unwrap();
        assert!(most <= 15, "{most} polls in 10 minutes");
    }

    #[test]
    fn a_429_slows_down_and_is_never_an_error() {
        let s = Duration::from_secs;
        assert_eq!(rate_limited_poll(Some(s(37)), s(10)), s(37));
        assert_eq!(rate_limited_poll(None, s(40)), s(80));
        assert_eq!(rate_limited_poll(None, Duration::ZERO), s(10));
        assert_eq!(rate_limited_poll(None, s(3000)), s(3600));
        assert_eq!(rate_limited_poll(Some(s(1)), s(60)), s(10));
    }

    /// Answers every request with `answer`, on a local port.
    fn one_answer_server(answer: &'static str) -> String {
        use std::io::{Read as _, Write as _};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut s = s;
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(answer.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn the_loop_honours_retry_after_and_keeps_its_state() {
        let key = PrivateKey::generate().unwrap();
        let mut cfg = svc_tunnel();
        cfg.peer_key = key.public();
        cfg.host_key = None;
        let store = Store::new(std::env::temp_dir().join(format!("mirage-connect-429-{}", std::process::id())));
        let mut plane = Fake::default();
        let now = Instant::now();
        let base = one_answer_server("HTTP/1.1 429 Too Many Requests\r\nRetry-After: 42\r\nContent-Length: 0\r\n\r\n");
        let mut l = Loop {
            plane: &mut plane,
            store: &store,
            client: Client::with_base(base),
            key,
            st: State { client_token: "a".repeat(43), config: cfg, lock: true },
            applied: None,
            state: TunnelState::Waiting,
            error: None,
            stats: PlaneStats::default(),
            started: now,
            backoff: Duration::ZERO,
            retry_at: now,
            reported: None,
            wait_poll: Duration::ZERO,
            last_poll: Duration::ZERO,
        };
        l.bring_up(now);
        assert_eq!(l.refresh_config(), Duration::from_secs(42));
        assert_eq!(l.state, TunnelState::Waiting);
        assert!(l.error.is_none());
        // Without Retry-After: twice the last interval.
        l.client = Client::with_base(one_answer_server("HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n"));
        assert_eq!(l.refresh_config(), Duration::from_secs(84));
    }

    /// A data plane that only records what it was asked to do.
    #[derive(Default)]
    struct Fake {
        applied: Vec<Option<[u8; 32]>>,
        downs: usize,
        up: bool,
        /// What `verify` answers: None = intact, Some(true) = restored, Some(false) = could not restore.
        firewall: Option<bool>,
    }

    impl DataPlane for Fake {
        fn kind(&self) -> &'static str {
            "fake"
        }
        fn apply(&mut self, cfg: &TunnelConfig, _: &PrivateKey, _: bool) -> Result<(), crate::plane::PlaneError> {
            self.applied.push(cfg.host_key);
            self.up = true;
            Ok(())
        }
        fn stats(&mut self) -> PlaneStats {
            PlaneStats { handshake_age: self.up.then_some(Duration::from_secs(5)), rx: 1, tx: 1 }
        }
        fn kick(&mut self) {}
        fn down(&mut self) {
            self.downs += 1;
            self.up = false;
        }
        fn verify(&mut self) -> Result<bool, crate::plane::PlaneError> {
            match self.firewall {
                None => Ok(false),
                Some(true) => Ok(true),
                Some(false) => Err(crate::plane::PlaneError::new("firewall-failed", "could not restore")),
            }
        }
    }

    #[test]
    fn lost_firewall_rules_are_restored_or_the_tunnel_comes_down() {
        let key = PrivateKey::generate().unwrap();
        let mut cfg = svc_tunnel();
        cfg.peer_key = key.public();
        let store = Store::new(std::env::temp_dir().join(format!("mirage-connect-fw-{}", std::process::id())));
        let mut plane = Fake::default();
        let now = Instant::now();
        let mut l = Loop {
            plane: &mut plane,
            store: &store,
            client: Client::with_base("http://127.0.0.1:9".into()),
            key,
            st: State { client_token: "a".repeat(43), config: cfg, lock: true },
            applied: None,
            state: TunnelState::Waiting,
            error: None,
            stats: PlaneStats::default(),
            started: now,
            backoff: Duration::ZERO,
            retry_at: now,
            reported: None,
            wait_poll: Duration::ZERO,
            last_poll: Duration::ZERO,
        };
        l.bring_up(now);
        l.check_health(now);
        assert_eq!(l.state, TunnelState::Up);
        l.verify_firewall(now);
        assert_eq!(l.state, TunnelState::Up);
        // Could not be restored: the tunnel comes down, reported as firewall-failed, retried later.
        let mut failing = Fake { firewall: Some(false), ..Fake::default() };
        l.plane = &mut failing;
        l.bring_up(now);
        l.verify_firewall(now);
        assert_eq!(l.state, TunnelState::Error);
        assert_eq!(l.error.as_ref().map(|e| e.0), Some("firewall-failed"));
        assert!(l.applied.is_none());
        assert!(l.retry_at > now);
        drop(l);
        assert_eq!(failing.downs, 1);
    }

    #[test]
    fn a_withdrawn_or_foreign_config_takes_the_running_tunnel_down() {
        let key = PrivateKey::generate().unwrap();
        let mut cfg = svc_tunnel();
        cfg.peer_key = key.public();
        let dir = std::env::temp_dir().join(format!("mirage-connect-svc-{}", std::process::id()));
        let store = Store::new(dir);
        let mut plane = Fake::default();
        let now = Instant::now();
        let mut l = Loop {
            plane: &mut plane,
            store: &store,
            client: Client::with_base("http://127.0.0.1:9".into()),
            key,
            st: State { client_token: "a".repeat(43), config: cfg.clone(), lock: true },
            applied: None,
            state: TunnelState::Waiting,
            error: None,
            stats: PlaneStats::default(),
            started: now,
            backoff: Duration::ZERO,
            retry_at: now,
            reported: None,
            wait_poll: Duration::ZERO,
            last_poll: Duration::ZERO,
        };
        l.bring_up(now);
        l.check_health(now);
        assert_eq!(l.state, TunnelState::Up);

        // The backend withdraws the host key: the tunnel goes down and stays down, and says why.
        l.st.config.host_key = None;
        l.bring_up(now);
        l.check_health(now);
        assert_eq!(l.state, TunnelState::Waiting);
        assert!(l.applied.is_none());

        // A config registered to another key: down too (once), and reported as such.
        l.st.config = cfg.clone();
        l.bring_up(now);
        l.st.config.peer_key = PrivateKey::generate().unwrap().public();
        l.bring_up(now);
        l.check_health(now);
        assert_eq!(l.state, TunnelState::KeyMismatch);
        drop(l);
        assert_eq!(plane.downs, 2);
        assert_eq!(plane.applied.len(), 2);
    }

    #[test]
    fn status_wire_names() {
        assert_eq!(serde_json::to_string(&TunnelState::KeyMismatch).unwrap(), "\"key-mismatch\"");
    }
}
