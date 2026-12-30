use std::{collections::HashMap, time::Duration};

use wayland_client::{
    Connection, Dispatch, EventQueue, Proxy, QueueHandle, backend::ObjectId, event_created_child,
    globals::registry_queue_init,
};
use wayland_protocols_wlr::foreign_toplevel::v1::client::{
    zwlr_foreign_toplevel_handle_v1::{self, ZwlrForeignToplevelHandleV1},
    zwlr_foreign_toplevel_manager_v1::{self, ZwlrForeignToplevelManagerV1},
};

use super::{WaylandDisplay, WaylandError, ignore_registry};

/// A compositor that needs longer than this is busy, and the caller should go on.
const PATIENCE: Duration = Duration::from_millis(300);

/// The window that has the focus. The title is whatever its program says, and in
/// a browser whatever the page says, so it proves nothing about either.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ActiveWindow {
    pub app_id: String,
    pub title: String,
}

/// Without the title, which can be private.
impl std::fmt::Debug for ActiveWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ActiveWindow")
            .field("app_id", &self.app_id)
            .finish_non_exhaustive()
    }
}

impl ActiveWindow {
    /// `None` when no window has the focus. Works on Hyprland, Sway and other
    /// compositors with `zwlr_foreign_toplevel_manager_v1`, not on GNOME or KDE.
    pub async fn find(display: &WaylandDisplay) -> Result<Option<Self>, WaylandError> {
        let display = display.clone();
        let asked = tokio::task::spawn_blocking(move || ask(&display));
        match tokio::time::timeout(PATIENCE, asked).await {
            Ok(answer) => answer.map_err(WaylandError::connection)?,
            Err(_) => Err(WaylandError::Connection("no answer in time".into())),
        }
    }
}

fn ask(display: &WaylandDisplay) -> Result<Option<ActiveWindow>, WaylandError> {
    let connection = display.connect()?;
    let (globals, mut queue): (_, EventQueue<State>) =
        registry_queue_init(&connection).map_err(WaylandError::connection)?;
    let _manager: ZwlrForeignToplevelManagerV1 = globals
        .bind(&queue.handle(), 1..=1, ())
        .map_err(|_| WaylandError::Unsupported("zwlr_foreign_toplevel_manager_v1"))?;
    let mut state = State::default();
    // One for the list of windows, and one for what each of them is.
    for _ in 0..2 {
        queue
            .roundtrip(&mut state)
            .map_err(WaylandError::connection)?;
    }
    Ok(state
        .windows
        .into_values()
        .find_map(|(window, active)| active.then_some(window)))
}

#[derive(Default)]
struct State {
    windows: HashMap<ObjectId, (ActiveWindow, bool)>,
}

ignore_registry!(State);

impl Dispatch<ZwlrForeignToplevelManagerV1, ()> for State {
    fn event(
        _: &mut Self,
        _: &ZwlrForeignToplevelManagerV1,
        _: zwlr_foreign_toplevel_manager_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }

    event_created_child!(State, ZwlrForeignToplevelManagerV1, [
        zwlr_foreign_toplevel_manager_v1::EVT_TOPLEVEL_OPCODE => (ZwlrForeignToplevelHandleV1, ()),
    ]);
}

impl Dispatch<ZwlrForeignToplevelHandleV1, ()> for State {
    fn event(
        state: &mut Self,
        handle: &ZwlrForeignToplevelHandleV1,
        event: zwlr_foreign_toplevel_handle_v1::Event,
        (): &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        use zwlr_foreign_toplevel_handle_v1::{Event, State as Flag};
        let (window, active) = state.windows.entry(handle.id()).or_default();
        match event {
            Event::Title { title } => window.title = title,
            Event::AppId { app_id } => window.app_id = app_id,
            Event::State { state } => {
                let (flags, _) = state.as_chunks();
                *active = flags
                    .iter()
                    .any(|flag| u32::from_ne_bytes(*flag) == Flag::Activated as u32);
            }
            Event::Closed => {
                state.windows.remove(&handle.id());
            }
            _ => {}
        }
    }
}
