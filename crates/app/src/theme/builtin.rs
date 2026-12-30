//! The themes that ship. Where a published palette misses the contrast
//! `DESIGN.md` asks for, `secondary` is moved towards its text color.

use gpui_kit::{Rgba, rgb};

use super::Palette;

type Build = fn() -> Palette;

pub const BUILT_IN: [(&str, Build); 10] = [
    ("Catppuccin Mocha", dark),
    ("Catppuccin Latte", light),
    ("Cobalt", cobalt),
    ("Brass", brass),
    ("Brass Light", brass_light),
    ("Nord", nord),
    ("Tokyo Night", tokyo_night),
    ("Rosé Pine", rose_pine),
    ("Gruvbox", gruvbox),
    ("Gruvbox Light", gruvbox_light),
];

/// In the order of the roles, `window` to `success`.
fn palette(dark: bool, colors: [u32; 15]) -> Palette {
    let [
        window,
        panel,
        surface,
        surface_hover,
        surface_active,
        outline,
        text,
        secondary,
        dim,
        accent,
        accent_hover,
        on_accent,
        danger,
        warning,
        success,
    ] = colors.map(rgb);
    let computed = Rgba::default();
    Palette {
        dark,
        window,
        panel,
        surface,
        surface_hover,
        surface_active,
        outline,
        text,
        secondary,
        dim,
        accent,
        accent_hover,
        on_accent,
        danger,
        warning,
        success,
        control: computed,
        focus: computed,
        danger_text: computed,
        danger_on_hover: computed,
        warning_text: computed,
        success_text: computed,
        accent_text: computed,
    }
    .derive()
}

fn brass() -> Palette {
    palette(
        true,
        [
            0x0f1115, 0x15181d, 0x1d2128, 0x262b34, 0x303641, 0x2b313a, 0xf1f2f4, 0xaab1bc,
            0x7f8794, 0xe3b75f, 0xedc77a, 0x1c1406, 0xf27d86, 0xf0955a, 0x6fcf97,
        ],
    )
}

fn brass_light() -> Palette {
    palette(
        false,
        [
            0xf6f5f2, 0xffffff, 0xeceae5, 0xe2dfd8, 0xd6d2c9, 0xd9d5cc, 0x191a1d, 0x4f535c,
            0x6b6f79, 0x8a6212, 0x76530d, 0xffffff, 0xb92d3b, 0xa34f12, 0x1c7342,
        ],
    )
}

fn cobalt() -> Palette {
    palette(
        true,
        [
            0x0c1424, 0x101a2e, 0x17243d, 0x1f2f4e, 0x293c62, 0x25365a, 0xf0f4fb, 0xadbad1,
            0x7c8ba6, 0x7ba7f7, 0x97baf9, 0x08132a, 0xf58a94, 0xf2a262, 0x74d3a2,
        ],
    )
}

pub fn dark() -> Palette {
    palette(
        true,
        [
            0x11111b, 0x181825, 0x1e1e2e, 0x2a2b3c, 0x3b3c50, 0x313244, 0xcdd6f4, 0xa9b1cf,
            0x7f849c, 0xcba6f7, 0xb4befe, 0x11111b, 0xf38ba8, 0xfab387, 0xa6e3a1,
        ],
    )
}

pub fn light() -> Palette {
    palette(
        false,
        [
            0xeff1f5, 0xf9fafc, 0xe6e9ef, 0xdce0e8, 0xccd0da, 0xccd0da, 0x3a3d54, 0x4c4f69,
            0x7c7f93, 0x7a35d6, 0x6a2bbf, 0xffffff, 0xd20f39, 0xb4500a, 0x2f7d1f,
        ],
    )
}

fn nord() -> Palette {
    palette(
        true,
        [
            0x2e3440, 0x333945, 0x3b4252, 0x434c5e, 0x4c566a, 0x4c566a, 0xeceff4, 0xd2d8e3,
            0x8f98a9, 0x88c0d0, 0x9bccd9, 0x242933, 0xe08a92, 0xe0a189, 0xa3be8c,
        ],
    )
}

fn tokyo_night() -> Palette {
    palette(
        true,
        [
            0x16161e, 0x1a1b26, 0x222433, 0x2a2d3f, 0x363a50, 0x32354a, 0xc0caf5, 0xa3abd0,
            0x737aa2, 0x7aa2f7, 0x92b3f9, 0x16161e, 0xf7768e, 0xff9e64, 0x9ece6a,
        ],
    )
}

fn rose_pine() -> Palette {
    palette(
        true,
        [
            0x191724, 0x1f1d2e, 0x26233a, 0x302d45, 0x403d52, 0x403d52, 0xe0def4, 0xb5b1cc,
            0x908caa, 0xebbcba, 0xf0cdcb, 0x191724, 0xeb6f92, 0xf6c177, 0x9ccfd8,
        ],
    )
}

fn gruvbox() -> Palette {
    palette(
        true,
        [
            0x1d2021, 0x232627, 0x2e2b29, 0x3a3634, 0x47413d, 0x45403d, 0xebdbb2, 0xc8b99a,
            0x928374, 0xfabd2f, 0xfcca55, 0x1d2021, 0xfb6a58, 0xfe8019, 0xb8bb26,
        ],
    )
}

fn gruvbox_light() -> Palette {
    palette(
        false,
        [
            0xfbf1c7, 0xfdf6d8, 0xf2e5bc, 0xebdbb2, 0xdfcda5, 0xdccba3, 0x3c3836, 0x504945,
            0x7c6f64, 0x8f3f05, 0x7a3403, 0xfdf6d8, 0x9d0006, 0x8f3f05, 0x5f5a06,
        ],
    )
}
