//! mirage-connect: the command line.

use std::process::ExitCode;

use mirage_connect::api::{ApiError, Client};
use mirage_connect::service::{self, TunnelState};
use mirage_connect::state::{State, Store};
use mirage_connect::{install, update};

const USAGE: &str = "Mirage Connect: True IP for your game server, through Clouduxe Mirage.

usage: mirage-connect <command>

  enroll [--no-lock] [--no-service] [--token-file <file>]
                 connect this server with the token from the panel (read from standard input or
                 MIRAGE_CONNECT_TOKEN), and install the service
  status         is the tunnel connected
  lock on|off    answer the game ports only through Mirage (on, the default), or also directly
  update         install a newer signed release now, if there is one
  down           take the tunnel down until the service starts again (the key stays)
  uninstall      remove the service and the tunnel (the key stays)
  key            print this server's public tunnel key
  rules          print the firewall table the tunnel loads (Linux)
  version        print the version
  run            the service itself (started by the system)
";

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("mirage-connect: {msg}");
    ExitCode::from(1)
}

#[cfg(target_os = "linux")]
fn need_admin() -> Result<(), ExitCode> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Err(fail("run this as root (sudo)"));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn need_admin() -> Result<(), ExitCode> {
    Ok(())
}

/// The enrollment token: from MIRAGE_CONNECT_TOKEN, from a root-only file, or the first line of standard input.
/// Never from the command line, where any local user could read it (and race the enrollment with their own key).
fn read_token(file: Option<&str>) -> Result<String, String> {
    if let Ok(t) = std::env::var("MIRAGE_CONNECT_TOKEN") {
        return Ok(t.trim().to_owned());
    }
    if let Some(path) = file {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
            let m = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
            if m.permissions().mode() & 0o077 != 0 || m.uid() != 0 {
                return Err(format!("{path} must be owned by root and readable by root only (chmod 600)"));
            }
        }
        let s = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        return Ok(s.lines().next().unwrap_or_default().trim().to_owned());
    }
    use std::io::IsTerminal as _;
    if std::io::stdin().is_terminal() {
        eprint!("Paste the token from the panel: ");
    }
    let mut line = String::new();
    std::io::stdin().read_line(&mut line).map_err(|e| e.to_string())?;
    Ok(line.trim().to_owned())
}

fn enroll(args: &[String]) -> ExitCode {
    let (mut lock, mut service, mut file) = (true, true, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--no-lock" => lock = false,
            "--no-service" => service = false,
            "--token-file" => match it.next() {
                Some(f) => file = Some(f.clone()),
                None => return fail("--token-file needs a path"),
            },
            other if !other.starts_with('-') => {
                return fail("the token is never taken from the command line: pipe it in, or use MIRAGE_CONNECT_TOKEN or --token-file")
            }
            other => return fail(format!("unknown option: {other}")),
        }
    }
    if let Err(c) = need_admin() {
        return c;
    }
    let token = match read_token(file.as_deref()) {
        Ok(t) if !t.is_empty() => t,
        Ok(_) => return fail("no token: paste the token from the panel"),
        Err(e) => return fail(e),
    };
    let store = Store::open_default();
    let key = match store.key_or_create() {
        Ok(k) => k,
        Err(e) => return fail(format!("could not create the tunnel key in {}: {e}", store.dir().display())),
    };
    let enrolled = match Client::new().enroll(token.trim(), &key.public_base64()) {
        Ok(e) => e,
        Err(ApiError::Refused(_)) => {
            return fail(
                "Mirage did not accept this token. Each token works once and expires: make a new one in the panel",
            )
        }
        Err(e) => return fail(e),
    };
    if enrolled.config.peer_key != key.public() {
        return fail("Mirage registered a different key for this service; make a new token in the panel and try again");
    }
    let st = State { client_token: enrolled.client_token, config: enrolled.config, lock };
    if let Err(e) = store.save(&st) {
        return fail(format!("could not save the tunnel config: {e}"));
    }
    #[cfg(feature = "lab")]
    if let Ok(v) = std::env::var("MIRAGE_CONNECT_API") {
        let _ = std::fs::write(store.dir().join("lab-api"), v);
    }
    println!(
        "mirage-connect: enrolled for {} ({}): players will reach {}",
        st.config.service,
        st.config.ports_label(),
        st.config.address
    );
    if !service {
        println!("mirage-connect: start it with `mirage-connect run`");
        return ExitCode::SUCCESS;
    }
    match install::install() {
        Ok(()) => {
            println!("mirage-connect: service installed and started; check it with `mirage-connect status`");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn status() -> ExitCode {
    let store = Store::open_default();
    let s = match service::read_status(&store) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return fail("not set up: run `mirage-connect enroll`"),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return fail("run this as root (sudo) or as an administrator")
        }
        Err(e) => return fail(e),
    };
    let age = s.handshake_age_s.map_or("never".to_owned(), |a| format!("{a}s ago"));
    let line = match s.state {
        TunnelState::Up => {
            format!("connected: last handshake {age}; received {} bytes, sent {} bytes", s.rx_bytes, s.tx_bytes)
        }
        TunnelState::Waiting => "waiting: no handshake with Mirage yet".to_owned(),
        TunnelState::Down => format!("down: last handshake {age}"),
        TunnelState::KeyMismatch => {
            "this server's key is not the one registered: enroll again with a new token".to_owned()
        }
        TunnelState::Error => format!("error: {}", s.error.as_deref().unwrap_or("unknown")),
    };
    println!("mirage-connect: {line}");
    println!(
        "  service {} on {} ({}), data plane {}, version {}",
        s.service, s.address, s.ports, s.data_plane, s.version
    );
    println!(
        "  game ports {}",
        if s.lock {
            "locked: they answer only through Mirage"
        } else {
            "NOT locked: players can still reach this server's own address"
        }
    );
    if s.state == TunnelState::Up {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn set_lock(args: &[String]) -> ExitCode {
    let on = match args.first().map(String::as_str) {
        Some("on") => true,
        Some("off") => false,
        _ => return fail("usage: mirage-connect lock on|off"),
    };
    if let Err(c) = need_admin() {
        return c;
    }
    let store = Store::open_default();
    let mut st = match store.load() {
        Ok(Some(s)) => s,
        Ok(None) => return fail("not set up: run `mirage-connect enroll`"),
        Err(e) => return fail(e),
    };
    st.lock = on;
    if let Err(e) = store.save(&st).and_then(|()| install::restart()) {
        return fail(e);
    }
    println!("mirage-connect: game ports {}", if on { "locked to Mirage" } else { "unlocked" });
    ExitCode::SUCCESS
}

fn do_update() -> ExitCode {
    if let Err(c) = need_admin() {
        return c;
    }
    match update::fetch_release("stable") {
        Ok((rel, dl)) => match update::install_release(&dl).and_then(|()| install::restart()) {
            Ok(()) => {
                println!("mirage-connect: updated to {}", rel.version);
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Err(update::UpdateError::NotNewer { current, .. }) => {
            println!("mirage-connect: {current} is the newest release");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn key() -> ExitCode {
    match Store::open_default().key() {
        Ok(Some(k)) => {
            println!("{}", k.public_base64());
            ExitCode::SUCCESS
        }
        Ok(None) => fail("no key yet: run `mirage-connect enroll`"),
        Err(e) => fail(e),
    }
}

#[cfg(target_os = "linux")]
fn rules() -> ExitCode {
    use mirage_connect::config::{IFNAME, MARK};
    let st = match Store::open_default().load() {
        Ok(Some(s)) => s,
        Ok(None) => return fail("not set up: run `mirage-connect enroll`"),
        Err(e) => return fail(e),
    };
    let local = match mirage_connect::linux::local_ip() {
        Ok(l) => l,
        Err(e) => return fail(e),
    };
    print!(
        "{}",
        mirage_connect::nft::Rules { cfg: &st.config, local, lock: st.lock, ifname: IFNAME, mark: MARK }.render()
    );
    ExitCode::SUCCESS
}

#[cfg(not(target_os = "linux"))]
fn rules() -> ExitCode {
    fail("the firewall table is the Linux data plane's; on Windows see `mirage-connect status`")
}

#[cfg(target_os = "linux")]
fn run() -> ExitCode {
    extern "C" fn on_signal(_: libc::c_int) {
        service::STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
    }
    let mut plane = mirage_connect::linux::Linux::new();
    match service::run(&mut plane, &Store::open_default()) {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => fail(e),
    }
}

#[cfg(windows)]
fn run() -> ExitCode {
    mirage_connect::windows::svc::dispatch()
}

#[cfg(not(any(target_os = "linux", windows)))]
fn run() -> ExitCode {
    fail("Mirage Connect runs on Linux and Windows")
}

#[cfg(target_os = "linux")]
fn down() -> ExitCode {
    // The running service would bring the tunnel straight back, so it is stopped (it takes the tunnel down itself
    // on the way out); whatever is left, or a host without the service, is torn down here.
    if let Err(e) = install::stop_service() {
        return fail(e);
    }
    mirage_connect::linux::teardown();
    println!("mirage-connect: tunnel down (the key is kept); `systemctl start mirage-connect` brings it back");
    ExitCode::SUCCESS
}

#[cfg(windows)]
fn down() -> ExitCode {
    match mirage_connect::windows::svc::stop() {
        Ok(()) => {
            println!("mirage-connect: tunnel down (the key is kept); `sc start MirageConnect` brings it back");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn down() -> ExitCode {
    fail("Mirage Connect runs on Linux and Windows")
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rest = args.get(1..).unwrap_or_default();
    match args.first().map(String::as_str) {
        Some("enroll") => enroll(rest),
        Some("status") => status(),
        Some("lock") => set_lock(rest),
        Some("update") => do_update(),
        Some("down") => need_admin().map_or_else(|c| c, |()| down()),
        Some("uninstall") => need_admin().map_or_else(
            |c| c,
            |()| match install::uninstall() {
                Ok(()) => {
                    println!("mirage-connect: removed (the key in {} is kept)", Store::open_default().dir().display());
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            },
        ),
        Some("key") => key(),
        Some("rules") => rules(),
        Some("run") => run(),
        Some("version" | "--version" | "-V") => {
            println!("mirage-connect {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("help" | "--help" | "-h") | None => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprint!("{USAGE}");
            fail(format!("unknown command: {other}"))
        }
    }
}
