//! The Windows service: "MirageConnect", running `mirage-connect.exe run` as LocalSystem (the adapter, the packet
//! capture and the firewall filters all need it), restarted by the service manager when it fails or updates.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::time::Duration;

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept, ServiceDependency,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
    ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::service::{self, STOP};
use crate::state::Store;

pub const NAME: &str = "MirageConnect";
/// What ships beside the binary and is copied with it.
const FILES: [&str; 4] = ["mirage-connect.exe", "wintun.dll", "WinDivert.dll", "WinDivert64.sys"];

fn err(e: windows_service::Error) -> io::Error {
    io::Error::other(e.to_string())
}

pub fn program_dir() -> PathBuf {
    let base = std::env::var_os("ProgramFiles").map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from);
    base.join("Mirage Connect")
}

define_windows_service!(ffi_service_main, service_main);

/// `mirage-connect run`: hands the process to the service manager.
pub fn dispatch() -> ExitCode {
    match service_dispatcher::start(NAME, ffi_service_main) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mirage-connect: `run` is started by the service manager ({e}); use `mirage-connect enroll`");
            ExitCode::from(1)
        }
    }
}

fn status(state: ServiceState, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: if code == 0 { ServiceExitCode::Win32(0) } else { ServiceExitCode::ServiceSpecific(code) },
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    }
}

fn service_main(_args: Vec<OsString>) {
    let handler = |c| match c {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            STOP.store(true, Ordering::SeqCst);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let Ok(h) = service_control_handler::register(NAME, handler) else { return };
    // What an update left behind (Windows cannot replace a running .exe or a loaded DLL, so each was renamed aside).
    if let Ok(dir) = super::install_dir() {
        for f in FILES {
            let _ = std::fs::remove_file(dir.join(format!("{f}.old")));
        }
    }
    let _ = h.set_service_status(status(ServiceState::Running, 0));
    let mut plane = super::Windows::new();
    let code = match service::run(&mut plane, &Store::open_default()) {
        Ok(0) => 0,
        Ok(c) => c as u32,
        Err(e) => {
            eprintln!("mirage-connect: {e}");
            1
        }
    };
    // A non-zero exit (an installed update, or a failure) is restarted by the failure actions set at install.
    let _ = h.set_service_status(status(ServiceState::Stopped, code));
}

/// Copies the binary and its two drivers' libraries into Program Files and (re)creates the service.
pub fn install() -> io::Result<()> {
    let from = super::install_dir()?;
    let to = program_dir();
    std::fs::create_dir_all(&to)?;
    if from != to {
        for f in FILES {
            std::fs::copy(from.join(f), to.join(f))
                .map_err(|e| io::Error::other(format!("{f}: {e} (keep it beside mirage-connect.exe)")))?;
        }
    }
    let m = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(err)?;
    let info = ServiceInfo {
        name: NAME.into(),
        display_name: "Mirage Connect".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: to.join("mirage-connect.exe"),
        launch_arguments: vec!["run".into()],
        dependencies: vec![ServiceDependency::Service("BFE".into())],
        account_name: None,
        account_password: None,
    };
    let access =
        ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP | ServiceAccess::CHANGE_CONFIG;
    let svc = match m.open_service(NAME, access) {
        Ok(s) => {
            let _ = s.stop();
            wait_stopped(&s);
            s.change_config(&info).map_err(err)?;
            s
        }
        Err(_) => m.create_service(&info, access).map_err(err)?,
    };
    svc.set_description(
        "Connects this server to Clouduxe Mirage, so players reach your game with their own IP address",
    )
    .map_err(err)?;
    let restart = ServiceAction { action_type: ServiceActionType::Restart, delay: Duration::from_secs(5) };
    svc.update_failure_actions(ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 3600)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart.clone(), restart.clone(), restart]),
    })
    .map_err(err)?;
    svc.set_failure_actions_on_non_crash_failures(true).map_err(err)?;
    svc.start(&[] as &[&OsStr]).map_err(err)?;
    Ok(())
}

fn wait_stopped(s: &windows_service::service::Service) {
    for _ in 0..60 {
        match s.query_status() {
            Ok(st) if st.current_state != ServiceState::Stopped => std::thread::sleep(Duration::from_millis(500)),
            _ => return,
        }
    }
}

fn open(access: ServiceAccess) -> io::Result<windows_service::service::Service> {
    let m = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(err)?;
    m.open_service(NAME, access).map_err(err)
}

/// Stops the service, which takes the tunnel down.
pub fn stop() -> io::Result<()> {
    let s = open(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP)?;
    let _ = s.stop();
    wait_stopped(&s);
    Ok(())
}

pub fn restart() -> io::Result<()> {
    let s = open(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::START)?;
    let _ = s.stop();
    wait_stopped(&s);
    s.start(&[] as &[&OsStr]).map_err(err)
}

/// Stops and deletes the service and removes the port lock. Program Files keeps the binary (it may be the one
/// running this command); the state directory keeps the key.
pub fn uninstall() -> io::Result<()> {
    if let Ok(s) = open(ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE) {
        let _ = s.stop();
        wait_stopped(&s);
        s.delete().map_err(err)?;
    }
    super::wfp::remove()
}
