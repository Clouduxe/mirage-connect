//! Mirage Connect: connects a game server to Clouduxe Mirage in tunnel mode, so players reach the game with their
//! own IP address (True IP).
//!
//! The platform-free parts (the backend's config and calls, the Linux firewall table, the Windows packet
//! decisions, keys, signed updates, the service loop) live here and are tested on every platform; the data planes
//! are in `linux` and `windows`.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod api;
pub mod config;
pub mod engine;
pub mod flows;
pub mod install;
pub mod keys;
pub mod nft;
pub mod packet;
pub mod plane;
pub mod service;
pub mod state;
pub mod update;
pub mod xlate;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(windows)]
pub mod windows;
