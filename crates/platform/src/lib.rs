//! Everything Fastwarden needs from the Linux desktop, without knowing what a vault is.
//!
//! Each module is a handle plus a channel of events. Nothing here is global, and
//! nothing here calls into the rest of Fastwarden: requests that need an answer carry
//! a reply channel.

#[cfg(feature = "activation")]
pub mod activation;
pub mod autostart;
pub mod autotype;
pub mod browser;
pub mod browser_profiles;
pub mod clipboard;
#[cfg(feature = "fido2")]
pub mod fido2;
pub mod hardening;
pub mod polkit;
pub mod portal;
pub mod process;
pub mod session;
pub mod single_instance;
pub mod ssh_agent;
pub mod tray;

mod files;
mod socket;
mod sys;
mod wayland;

pub use files::write_private;
pub use process::{ClientProcess, ProcessInfo};

/// The application id, shared by the desktop file, the portals and polkit.
pub const APP_ID: &str = "org.fastwarden.Fastwarden";

/// `$XDG_RUNTIME_DIR/fastwarden`, where every socket of Fastwarden lives.
pub fn runtime_dir() -> std::io::Result<std::path::PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join("fastwarden"))
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "XDG_RUNTIME_DIR is not set")
        })
}
