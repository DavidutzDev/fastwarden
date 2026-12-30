//! Phosphor icons, and the asset source that serves them.
//!
//! To add one: put the SVG from the official release in `assets/icons/regular`
//! (and `fill` when it has a selected state) and add a line to `icons!`.

use std::borrow::Cow;

use gpui_kit::{
    component::{self, IconNamed},
    *,
};

use super::u;

macro_rules! icons {
    ($($(#[$note:meta])* $name:ident $file:literal $($fill:ident)?,)*) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum Icon { $($(#[$note])* $name,)* }

        impl Icon {
            /// The regular weight.
            pub fn regular(self) -> &'static str {
                match self { $(Self::$name => concat!("icons/regular/", $file, ".svg"),)* }
            }

            /// The filled weight, for a selected state. Icons without one keep
            /// the regular weight.
            pub fn filled(self) -> &'static str {
                match self { $(Self::$name => icons!(@fill $file $($fill)?),)* }
            }
        }

        fn load(path: &str) -> Option<&'static [u8]> {
            match path {
                $(
                    concat!("icons/regular/", $file, ".svg") => Some(include_bytes!(concat!(
                        env!("CARGO_MANIFEST_DIR"), "/../../assets/icons/regular/", $file, ".svg"
                    ))),
                    $(icons!(@path $file $fill) => Some(include_bytes!(concat!(
                        env!("CARGO_MANIFEST_DIR"), "/../../assets/icons/fill/", $file, ".svg"
                    ))),)?
                )*
                _ => None,
            }
        }
    };
    (@fill $file:literal fill) => { concat!("icons/fill/", $file, ".svg") };
    (@fill $file:literal) => { concat!("icons/regular/", $file, ".svg") };
    (@path $file:literal fill) => { concat!("icons/fill/", $file, ".svg") };
}

icons! {
    AllItems "squares-four" fill,
    Archive "archive" fill,
    ArrowLeft "arrow-left",
    Bank "bank" fill,
    Buildings "buildings" fill,
    CalendarX "calendar-x",
    Card "credit-card" fill,
    CaretDown "caret-down",
    CaretLeft "caret-left",
    CaretRight "caret-right",
    CaretUp "caret-up",
    CaretUpDown "caret-up-down",
    Check "check",
    CheckCircle "check-circle" fill,
    Clock "clock",
    Clipboard "clipboard-text" fill,
    Close "x",
    CloudSlash "cloud-slash",
    Copy "copy",
    Devices "devices",
    Dice "dice-five" fill,
    Dots "dots-three-vertical",
    Download "download-simple",
    Envelope "envelope-simple",
    Eye "eye",
    EyeSlash "eye-slash",
    File "file" fill,
    FileText "file-text" fill,
    Fingerprint "fingerprint",
    Folder "folder" fill,
    FolderPlus "folder-plus",
    Gauge "gauge",
    Globe "globe-simple" fill,
    HardDrives "hard-drives",
    Identity "identification-card" fill,
    Info "info",
    Key "key" fill,
    License "steering-wheel" fill,
    Link "link-simple",
    LinkBreak "link-break",
    Lock "lock-key" fill,
    /// Our own, drawn for Fastwarden.
    Mark "fastwarden-mark",
    Minus "minus",
    Note "note" fill,
    Open "arrow-square-out",
    Paperclip "paperclip",
    Passport "airplane-tilt" fill,
    Password "password",
    Pencil "pencil-simple",
    PaperPlane "paper-plane-tilt" fill,
    Plugs "plugs",
    Plus "plus",
    Prohibit "prohibit",
    Search "magnifying-glass",
    ShieldCheck "shield-check",
    Sidebar "sidebar-simple",
    SignOut "sign-out",
    Sliders "sliders-horizontal",
    Spinner "spinner-gap",
    Star "star" fill,
    Sync "arrows-clockwise",
    Trash "trash" fill,
    Undo "arrow-counter-clockwise",
    Upload "upload-simple" fill,
    Usb "usb",
    User "user" fill,
    UserPlus "user-plus",
    Users "users-three" fill,
    Vault "vault" fill,
    Warning "warning",
    WarningCircle "warning-circle" fill,
}

impl Icon {
    /// The glyph at `size`, in the color of the text around it unless
    /// `text_color` says otherwise.
    pub fn draw(self, size: f32) -> component::Icon {
        component::Icon::default()
            .path(self.regular())
            .size(u(size))
    }

    pub fn draw_filled(self, size: f32) -> component::Icon {
        component::Icon::default().path(self.filled()).size(u(size))
    }

    /// Filled when `on`, so a selected state does not depend on color.
    pub fn draw_state(self, on: bool, size: f32) -> component::Icon {
        if on {
            self.draw_filled(size)
        } else {
            self.draw(size)
        }
    }
}

impl IconNamed for Icon {
    fn path(self) -> SharedString {
        self.regular().into()
    }
}

/// Serves our icons, and answers the component library's own icon names with
/// Phosphor glyphs, so its menus and dialogs match the rest.
pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> anyhow::Result<Option<Cow<'static, [u8]>>> {
        let bytes = load(path).or_else(|| {
            let icon = match path.strip_prefix("icons/")?.strip_suffix(".svg")? {
                "check" => Icon::Check,
                "chevron-down" => Icon::CaretDown,
                "chevron-left" => Icon::CaretLeft,
                "chevron-right" => Icon::CaretRight,
                "chevron-up" => Icon::CaretUp,
                "chevrons-up-down" => Icon::CaretUpDown,
                "circle-check" => Icon::CheckCircle,
                "circle-x" | "circle-alert" => Icon::WarningCircle,
                "close" | "delete" => Icon::Close,
                "copy" => Icon::Copy,
                "external-link" => Icon::Open,
                "eye" => Icon::Eye,
                "eye-off" => Icon::EyeSlash,
                "info" => Icon::Info,
                "loader" | "loader-circle" => Icon::Spinner,
                "minus" => Icon::Minus,
                "plus" => Icon::Plus,
                "search" => Icon::Search,
                "triangle-alert" => Icon::Warning,
                _ => return None,
            };
            load(icon.regular())
        });
        Ok(bytes.map(Cow::Borrowed))
    }

    fn list(&self, _: &str) -> anyhow::Result<Vec<SharedString>> {
        Ok(Vec::new())
    }
}
