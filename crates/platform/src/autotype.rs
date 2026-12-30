//! Typing a login into the focused window.
//!
//! The text goes to whatever window has the focus, so only start this when the
//! user asks for it, and only once their shortcut keys are released.

use std::{
    collections::BTreeSet,
    fmt::Write as _,
    io::Write as _,
    os::fd::AsFd,
    time::{Duration, Instant},
};

use ashpd::desktop::{
    PersistMode, Session,
    remote_desktop::{DeviceType, KeyState, RemoteDesktop, SelectDevicesOptions},
};
use tokio::sync::oneshot;
use wayland_client::{
    Connection, QueueHandle, delegate_noop, protocol::wl_keyboard::KeymapFormat,
    protocol::wl_seat::WlSeat,
};
use wayland_protocols_misc::zwp_virtual_keyboard_v1::client::{
    zwp_virtual_keyboard_manager_v1::ZwpVirtualKeyboardManagerV1,
    zwp_virtual_keyboard_v1::ZwpVirtualKeyboardV1,
};
use zeroize::Zeroizing;

use crate::{
    portal::Portal,
    wayland::{Client, Worker, ignore_registry},
};
pub use crate::{
    portal::PortalError,
    wayland::{WaylandDisplay, WaylandError, active_window::ActiveWindow},
};

/// Programs that poll their input drop keys that arrive in one burst.
const KEY_PAUSE: Duration = Duration::from_millis(4);
/// Time for the focused window to load a new keymap.
const KEYMAP_PAUSE: Duration = Duration::from_millis(60);

#[derive(Debug, thiserror::Error)]
pub enum AutotypeError {
    #[error("the text has a character that no key can type")]
    Untypable,
    #[error(transparent)]
    Wayland(#[from] WaylandError),
    #[error("the desktop portal refused: {0}")]
    Portal(#[from] PortalError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    /// `zwp_virtual_keyboard_v1`, on wlroots compositors, Hyprland and others.
    VirtualKeyboard,
    /// The RemoteDesktop portal, on GNOME and KDE.
    Portal,
}

impl From<ashpd::Error> for AutotypeError {
    fn from(error: ashpd::Error) -> Self {
        Self::Portal(error.into())
    }
}

/// A way to type.
#[derive(Debug)]
pub struct Autotype {
    way: Way,
}

#[derive(Debug)]
enum Way {
    VirtualKeyboard(Worker<Job>),
    Portal {
        portal: RemoteDesktop,
        session: Session<RemoteDesktop>,
        restore_token: Option<String>,
    },
}

type Job = (Zeroizing<String>, oneshot::Sender<Result<(), WaylandError>>);

/// What to type for a login: the username, Tab, the password, and Enter if
/// `submit`. Control characters inside the fields are left out, because an item
/// that someone shared could otherwise press Enter in a terminal.
pub fn login_text(username: &str, password: &str, submit: bool) -> Zeroizing<String> {
    // Allocated once, so that no copy stays behind.
    let mut text = Zeroizing::new(String::with_capacity(username.len() + password.len() + 2));
    text.extend(username.chars().filter(|c| !c.is_control()));
    if !username.is_empty() && !password.is_empty() {
        text.push('\t');
    }
    text.extend(password.chars().filter(|c| !c.is_control()));
    if submit {
        text.push('\n');
    }
    text
}

impl Autotype {
    /// Uses the virtual keyboard when the compositor has one, else the portal.
    pub async fn start(
        display: &WaylandDisplay,
        restore_token: Option<&str>,
    ) -> Result<Self, AutotypeError> {
        match Self::virtual_keyboard(display).await {
            Err(AutotypeError::Wayland(WaylandError::Unsupported(_))) => {
                Self::portal(&Portal::connect().await?, restore_token).await
            }
            other => other,
        }
    }

    pub async fn virtual_keyboard(display: &WaylandDisplay) -> Result<Self, AutotypeError> {
        let worker = Worker::start(
            "fastwarden-autotype",
            display,
            |connection, globals, queue: &QueueHandle<State>| {
                let unsupported = |_| WaylandError::Unsupported("zwp_virtual_keyboard_manager_v1");
                let manager = globals.bind(queue, 1..=1, ()).map_err(unsupported)?;
                let seat = globals
                    .bind(queue, 1..=1, ())
                    .map_err(|_| WaylandError::Unsupported("wl_seat"))?;
                Ok(State {
                    connection: connection.clone(),
                    manager,
                    seat,
                })
            },
        );
        Ok(Self {
            way: Way::VirtualKeyboard(worker.await?),
        })
    }

    /// Asks the user for permission, unless `restore_token` stands for an earlier yes.
    pub async fn portal(
        portal: &Portal,
        restore_token: Option<&str>,
    ) -> Result<Self, AutotypeError> {
        let portal = RemoteDesktop::with_connection(portal.connection().clone()).await?;
        let session = portal.create_session(Default::default()).await?;
        let options = SelectDevicesOptions::default()
            .set_devices(DeviceType::KEYBOARD)
            .set_persist_mode(PersistMode::ExplicitlyRevoked)
            .set_restore_token(restore_token);
        portal.select_devices(&session, options).await?.response()?;
        let granted = portal
            .start(&session, None, Default::default())
            .await?
            .response()?;
        let restore_token = granted.restore_token().map(ToOwned::to_owned);
        Ok(Self {
            way: Way::Portal {
                portal,
                session,
                restore_token,
            },
        })
    }

    /// Ends the permission of the portal, and with it the sign that some desktops
    /// show while it lasts.
    pub async fn close(self) {
        if let Way::Portal { session, .. } = self.way
            && let Err(error) = session.close().await
        {
            tracing::debug!(%error, "the portal session was gone");
        }
    }

    pub fn method(&self) -> Method {
        match self.way {
            Way::VirtualKeyboard(_) => Method::VirtualKeyboard,
            Way::Portal { .. } => Method::Portal,
        }
    }

    /// Saves the next start from asking again. A token works once, so store the
    /// new one each time.
    pub fn restore_token(&self) -> Option<&str> {
        match &self.way {
            Way::VirtualKeyboard(_) => None,
            Way::Portal { restore_token, .. } => restore_token.as_deref(),
        }
    }

    /// Types `text`, where a tab and a newline press the keys Tab and Enter.
    pub async fn type_text(&self, text: Zeroizing<String>) -> Result<(), AutotypeError> {
        if text
            .chars()
            .any(|c| c.is_control() && c != '\t' && c != '\n')
        {
            return Err(AutotypeError::Untypable);
        }
        match &self.way {
            Way::VirtualKeyboard(worker) => {
                let (done, typed) = oneshot::channel();
                worker.send((text, done))?;
                Ok(typed
                    .await
                    .map_err(|_| WaylandError::Connection("the compositor is gone".into()))??)
            }
            Way::Portal {
                portal, session, ..
            } => {
                for c in text.chars() {
                    for state in [KeyState::Pressed, KeyState::Released] {
                        portal
                            .notify_keyboard_keysym(session, keysym(c), state, Default::default())
                            .await?;
                    }
                    tokio::time::sleep(KEY_PAUSE).await;
                }
                Ok(())
            }
        }
    }
}

/// The X11 key symbol of a character.
fn keysym(c: char) -> i32 {
    match c {
        '\t' => 0xff09,
        '\n' => 0xff0d,
        ' '..='~' | '\u{a0}'..='\u{ff}' => c as i32,
        // Characters end at 0x10ffff, so this fits.
        _ => 0x0100_0000 | c as i32,
    }
}

const TAB: u32 = 15;
const ENTER: u32 = 28;

/// The kernel's codes for the keys that type a character on a real keyboard. Some
/// programs look at the code too, and would take code 1 for Escape.
fn character_keys() -> impl Iterator<Item = u32> {
    (2..=13).chain(16..=27).chain(30..=41).chain(43..=53)
}

/// A keymap where each of `characters` has a key of its own.
fn keymap(characters: &BTreeSet<char>) -> Zeroizing<String> {
    let mut keymap = Zeroizing::new(String::with_capacity(8192));
    let mut keys = vec![(TAB, '\t'), (ENTER, '\n')];
    keys.extend(character_keys().zip(characters.iter().copied()));
    keymap.push_str("xkb_keymap {\nxkb_keycodes \"fastwarden\" {\nminimum = 8;\nmaximum = 255;\n");
    for (code, _) in &keys {
        // xkb counts from 8. Writing to a string cannot fail.
        let _ = writeln!(keymap, "<K{code}> = {};", code + 8);
    }
    keymap.push_str("};\nxkb_types \"fastwarden\" { include \"complete\" };\n");
    keymap.push_str(
        "xkb_compatibility \"fastwarden\" { include \"complete\" };\nxkb_symbols \"fastwarden\" {\n",
    );
    for (code, c) in &keys {
        let _ = writeln!(keymap, "key <K{code}> {{ [ {:#x} ] }};", keysym(*c));
    }
    keymap.push_str("};\n};\n");
    keymap
}

struct State {
    connection: Connection,
    manager: ZwpVirtualKeyboardManagerV1,
    seat: WlSeat,
}

impl State {
    fn type_text(&self, text: &str, queue: &QueueHandle<Self>) -> Result<(), WaylandError> {
        // Made for each text, so that the user's own layout is back afterwards.
        let keyboard = self.manager.create_virtual_keyboard(&self.seat, queue, ());
        let typed = self.type_with(&keyboard, text);
        keyboard.destroy();
        self.flush()?;
        typed
    }

    fn type_with(&self, keyboard: &ZwpVirtualKeyboardV1, text: &str) -> Result<(), WaylandError> {
        let start = Instant::now();
        let time = || start.elapsed().as_millis() as u32;
        let mut rest = text;
        while !rest.is_empty() {
            let (part, characters) = split(rest);
            rest = &rest[part.len()..];
            self.load(keyboard, &keymap(&characters))?;
            std::thread::sleep(KEYMAP_PAUSE);
            for c in part.chars() {
                let code = match c {
                    '\t' => TAB,
                    '\n' => ENTER,
                    _ => match character_keys()
                        .zip(&characters)
                        .find(|(_, known)| **known == c)
                    {
                        Some((code, _)) => code,
                        None => continue,
                    },
                };
                for pressed in [1, 0] {
                    keyboard.key(time(), code, pressed);
                    self.flush()?;
                    std::thread::sleep(KEY_PAUSE);
                }
            }
            // The window has to read these keys before the keymap changes.
            std::thread::sleep(KEYMAP_PAUSE);
        }
        Ok(())
    }

    fn load(&self, keyboard: &ZwpVirtualKeyboardV1, keymap: &str) -> Result<(), WaylandError> {
        let file = rustix::fs::memfd_create("fastwarden-keymap", rustix::fs::MemfdFlags::CLOEXEC)
            .map_err(WaylandError::connection)?;
        let mut file = std::fs::File::from(file);
        file.write_all(keymap.as_bytes())
            .and_then(|()| file.write_all(&[0]))
            .map_err(WaylandError::connection)?;
        keyboard.keymap(
            KeymapFormat::XkbV1 as u32,
            file.as_fd(),
            keymap.len() as u32 + 1,
        );
        keyboard.modifiers(0, 0, 0, 0);
        self.flush()
    }

    fn flush(&self) -> Result<(), WaylandError> {
        self.connection.flush().map_err(WaylandError::connection)
    }
}

/// The longest start of `text` that fits one keymap, and its characters.
fn split(text: &str) -> (&str, BTreeSet<char>) {
    let room = character_keys().count();
    let mut characters = BTreeSet::new();
    for (index, c) in text.char_indices() {
        if c.is_control() || characters.contains(&c) {
            continue;
        }
        if characters.len() == room {
            return (&text[..index], characters);
        }
        characters.insert(c);
    }
    (text, characters)
}

impl Client for State {
    type Command = Job;

    fn command(&mut self, (text, done): Job, queue: &QueueHandle<Self>) {
        let _ = done.send(self.type_text(&text, queue));
    }
}

ignore_registry!(State);
delegate_noop!(State: ZwpVirtualKeyboardManagerV1);
delegate_noop!(State: ZwpVirtualKeyboardV1);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_items_cannot_press_enter() {
        assert_eq!(
            *login_text("me\n", "rm -rf\r\n\u{1b}x", false),
            "me\trm -rfx"
        );
        assert_eq!(*login_text("", "pw", true), "pw\n");
    }

    #[test]
    fn long_texts_are_split_at_the_keymap_limit() {
        let text: String = ('!'..='~').collect();
        let (first, characters) = split(&text);
        assert_eq!(first.len(), character_keys().count());
        assert_eq!(characters.len(), first.len());
        assert_eq!(split(&text[first.len()..]).0, &text[first.len()..]);
    }
}
