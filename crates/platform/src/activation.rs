//! Bringing a window to the front with a token from another program.
//!
//! A Wayland compositor only lets a window take the focus when it shows an
//! `xdg_activation_v1` token, which the program the user clicked in got for us:
//! a launcher, the tray, the portal of the global shortcuts. The interface
//! library can only use the token the process was started with, so this speaks to
//! the compositor over its connection, for its surface.
#![allow(unsafe_code)]

use std::{ffi::c_void, ptr::NonNull};

use wayland_backend::client::{Backend, ObjectId};
use wayland_client::{
    Connection, Proxy as _, delegate_noop, globals::registry_queue_init,
    protocol::wl_surface::WlSurface,
};
use wayland_protocols::xdg::activation::v1::client::xdg_activation_v1::XdgActivationV1;

pub use crate::wayland::WaylandError;
use crate::wayland::ignore_registry;

struct State;

ignore_registry!(State);
delegate_noop!(State: XdgActivationV1);

/// Asks the compositor to focus `surface`. It may refuse, silently: tokens expire
/// and work once.
///
/// # Safety
///
/// `display` is the `wl_display` and `surface` a `wl_surface` of libwayland-client,
/// as the window's raw handle gives them. Both live until this returns.
pub unsafe fn activate(
    display: NonNull<c_void>,
    surface: NonNull<c_void>,
    token: String,
) -> Result<(), WaylandError> {
    // SAFETY: the caller promises a live display. A foreign backend does not close
    // it when dropped, and it has an event queue of its own, so nothing here takes
    // events away from the owner.
    let backend = unsafe { Backend::from_foreign_display(display.as_ptr().cast()) };
    let connection = Connection::from_backend(backend);
    let (globals, queue) =
        registry_queue_init::<State>(&connection).map_err(WaylandError::connection)?;
    let activation: XdgActivationV1 = globals
        .bind(&queue.handle(), 1..=1, ())
        .map_err(|_| WaylandError::Unsupported("xdg_activation_v1"))?;
    // SAFETY: the caller promises a live wl_surface. The library checks the interface.
    let id = unsafe { ObjectId::from_ptr(WlSurface::interface(), surface.as_ptr().cast()) }
        .map_err(WaylandError::connection)?;
    let surface = WlSurface::from_id(&connection, id).map_err(WaylandError::connection)?;
    activation.activate(token, &surface);
    activation.destroy();
    connection.flush().map_err(WaylandError::connection)
}
