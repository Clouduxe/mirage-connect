//! Installing the app as a service, and removing it again.

use std::io;

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::process::Command;

    pub const LIB_DIR: &str = "/usr/local/lib/mirage-connect";
    pub const BIN: &str = "/usr/local/lib/mirage-connect/mirage-connect";
    pub const LINK: &str = "/usr/local/sbin/mirage-connect";
    pub const UNIT: &str = "/etc/systemd/system/mirage-connect.service";

    /// Runs as root (it manages a network interface, routes and a firewall table) but with only the capability that
    /// needs, a read-only system apart from its own two directories, and no new privileges.
    pub const UNIT_TEXT: &str = "[Unit]
Description=Mirage Connect (True IP for your game)
Documentation=https://github.com/clouduxe/mirage-connect
Wants=network-online.target
After=network-online.target nftables.service

[Service]
Type=simple
ExecStart=/usr/local/lib/mirage-connect/mirage-connect run
Restart=always
RestartSec=5
CapabilityBoundingSet=CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/etc/mirage-connect /usr/local/lib/mirage-connect
ProtectKernelTunables=yes
ProtectProc=invisible
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw
ProtectHome=yes
PrivateTmp=yes
ProtectControlGroups=yes
ProtectKernelModules=yes
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
UMask=0077

[Install]
WantedBy=multi-user.target
";

    fn systemctl(args: &[&str]) -> io::Result<bool> {
        Ok(Command::new("systemctl").args(args).status()?.success())
    }

    pub fn has_systemd() -> bool {
        Path::new("/run/systemd/system").is_dir()
    }

    /// Copies this binary into place and starts the service.
    pub fn install() -> io::Result<()> {
        fs::create_dir_all(LIB_DIR)?;
        fs::set_permissions(LIB_DIR, fs::Permissions::from_mode(0o755))?;
        let me = std::env::current_exe()?;
        if me != Path::new(BIN) {
            let tmp = format!("{BIN}.new");
            fs::copy(&me, &tmp)?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))?;
            fs::rename(&tmp, BIN)?;
        }
        if fs::symlink_metadata(LINK).is_err() {
            std::os::unix::fs::symlink(BIN, LINK)?;
        }
        if !has_systemd() {
            return Err(io::Error::other(format!("no systemd here: run `{BIN} run` at boot yourself")));
        }
        fs::write(UNIT, UNIT_TEXT)?;
        fs::set_permissions(UNIT, fs::Permissions::from_mode(0o644))?;
        systemctl(&["daemon-reload"])?;
        systemctl(&["enable", "--quiet", "mirage-connect.service"])?;
        if !systemctl(&["restart", "mirage-connect.service"])? {
            return Err(io::Error::other("the service did not start: see `journalctl -u mirage-connect`"));
        }
        Ok(())
    }

    pub fn restart() -> io::Result<()> {
        if has_systemd() && Path::new(UNIT).exists() {
            systemctl(&["restart", "mirage-connect.service"])?;
        }
        Ok(())
    }

    /// Stops the service: through systemd when it is installed, otherwise by signalling any `mirage-connect run`
    /// process (a host without systemd, where it was started by hand), and waits for it to finish.
    pub fn stop_service() -> io::Result<()> {
        if has_systemd() && Path::new(UNIT).exists() {
            systemctl(&["stop", "mirage-connect.service"])?;
            return Ok(());
        }
        let me = std::process::id();
        let running = || -> Vec<i32> {
            let Ok(dir) = fs::read_dir("/proc") else { return Vec::new() };
            dir.filter_map(|e| e.ok()?.file_name().to_str()?.parse::<i32>().ok())
                .filter(|&pid| pid as u32 != me)
                .filter(|pid| {
                    let Ok(cmd) = fs::read(format!("/proc/{pid}/cmdline")) else { return false };
                    let mut args = cmd.split(|&b| b == 0);
                    let exe = args.next().unwrap_or_default();
                    exe.ends_with(b"mirage-connect") && args.next() == Some(&b"run"[..])
                })
                .collect()
        };
        for pid in running() {
            // SAFETY: kill(2) with a pid read from /proc; at worst the process is already gone.
            unsafe { libc::kill(pid, libc::SIGTERM) };
        }
        for _ in 0..40 {
            if running().is_empty() {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        Err(io::Error::other("the service did not stop within 10 seconds"))
    }

    /// Stops and removes the service and the binary. The state directory (the key) stays.
    pub fn uninstall() -> io::Result<()> {
        if has_systemd() && Path::new(UNIT).exists() {
            let _ = systemctl(&["disable", "--now", "--quiet", "mirage-connect.service"]);
            fs::remove_file(UNIT)?;
            let _ = systemctl(&["daemon-reload"]);
        }
        crate::linux::teardown();
        if fs::read_link(LINK).is_ok_and(|t| t == Path::new(BIN)) {
            fs::remove_file(LINK)?;
        }
        let _ = fs::remove_file(BIN);
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use super::*;

    pub fn install() -> io::Result<()> {
        crate::windows::svc::install()
    }

    pub fn restart() -> io::Result<()> {
        crate::windows::svc::restart()
    }

    pub fn uninstall() -> io::Result<()> {
        crate::windows::svc::uninstall()
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod imp {
    use super::*;

    fn unsupported() -> io::Error {
        io::Error::other("Mirage Connect runs on Linux and Windows")
    }

    pub fn install() -> io::Result<()> {
        Err(unsupported())
    }

    pub fn restart() -> io::Result<()> {
        Err(unsupported())
    }

    pub fn uninstall() -> io::Result<()> {
        Err(unsupported())
    }
}

#[cfg(target_os = "linux")]
pub use imp::stop_service;
pub use imp::{install, restart, uninstall};

#[cfg(all(test, target_os = "linux"))]
mod tests {
    #[test]
    fn unit_runs_the_installed_binary_with_one_capability() {
        let u = super::imp::UNIT_TEXT;
        assert!(u.contains(&format!("ExecStart={} run\n", super::imp::BIN)));
        assert!(u.contains("CapabilityBoundingSet=CAP_NET_ADMIN\n"));
        assert!(u.contains("ReadWritePaths=/etc/mirage-connect /usr/local/lib/mirage-connect\n"));
    }
}
