//! What the service asks of a platform's data plane.

use std::fmt;
use std::time::Duration;

use crate::config::TunnelConfig;
use crate::keys::PrivateKey;

/// A failure, with one of the fixed codes the heartbeat reports (docs/backend-wire.md, section 5) and a message
/// for this server's own log and `status`. Only the code ever leaves the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaneError {
    pub code: &'static str,
    pub message: String,
}

impl PlaneError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

impl fmt::Display for PlaneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for PlaneError {}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlaneStats {
    pub handshake_age: Option<Duration>,
    pub rx: u64,
    pub tx: u64,
}

pub trait DataPlane {
    /// `kernel`, `userspace` or `windows`.
    fn kind(&self) -> &'static str;
    /// Brings the tunnel, routing and firewall to `cfg` (safe to call again with the same or a new config).
    fn apply(&mut self, cfg: &TunnelConfig, key: &PrivateKey, lock: bool) -> Result<(), PlaneError>;
    fn stats(&mut self) -> PlaneStats;
    /// Starts a new handshake now.
    fn kick(&mut self);
    /// Removes everything `apply` made.
    fn down(&mut self);
    /// Checks that the firewall rules `apply` made (the lock, the tunnel guard, the address rewrite) are still all
    /// there, and puts them back if something else removed them. Ok(true) when they had to be restored; an error
    /// when they could not be.
    fn verify(&mut self) -> Result<bool, PlaneError> {
        Ok(false)
    }
    /// Whether the system reported a firewall change since the last call (checked sooner than the periodic check).
    fn firewall_changed(&self) -> bool {
        false
    }
}
