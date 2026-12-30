//! Our roles, on the component library's names. The library draws menus,
//! dialogs, inputs and scrollbars from these.

use std::time::Duration;

use gpui_kit::{
    component::{Theme, ThemeMode, ThemeRegistry, scroll::ScrollbarMode},
    *,
};

use super::{MONO, Palette, SANS};

/// Starts the component library with our fonts, which have to be loaded.
///
/// By itself it looks for a fixed-width font of the system first. That ends the
/// program on systems that have none of the common fonts.
pub fn start(cx: &mut App) {
    let mut theme = Theme::default();
    theme.font_family = SANS.into();
    theme.mono_font_family = MONO.into();
    cx.set_global(theme);
    gpui_kit::init(cx);
    // The library only sets these on a theme it made itself.
    let registry = ThemeRegistry::global(cx);
    let light = registry.default_light_theme().clone();
    let dark = registry.default_dark_theme().clone();
    Theme::update(cx, |theme| {
        theme.light_theme = light;
        theme.dark_theme = dark;
    });
}

pub fn apply(palette: &Palette, zoom: f32, cx: &mut App) {
    Theme::change(
        if palette.dark {
            ThemeMode::Dark
        } else {
            ThemeMode::Light
        },
        None,
        cx,
    );
    let c = |color: Rgba| Hsla::from(color);
    let p = *palette;
    Theme::update(cx, |theme| {
        theme.font_family = SANS.into();
        theme.mono_font_family = MONO.into();
        theme.font_size = px(16. * zoom.clamp(0.5, 3.));
        theme.mono_font_size = px(14. * zoom.clamp(0.5, 3.));
        theme.radius = px(8.);
        theme.radius_lg = px(12.);
        theme.shadow = false;
        theme.scrollbar_mode = ScrollbarMode::Scrolling;
        theme.motion.duration_fast = Duration::from_millis(120);
        theme.motion.duration_normal = Duration::from_millis(120);
        theme.motion.duration_slow = Duration::from_millis(120);
        theme.notification.placement = Anchor::BottomCenter;
        theme.notification.width = px(360.);
        theme.notification.max_items = 3;

        let t = &mut theme.colors;
        t.background = c(p.panel);
        t.foreground = c(p.text);
        t.border = c(p.outline);
        t.muted = c(p.surface);
        t.muted_foreground = c(p.secondary);
        // The library's "accent" is the hovered row of a menu or list.
        t.accent = c(p.surface_hover);
        t.accent_foreground = c(p.text);
        t.primary = c(p.accent);
        t.primary_hover = c(p.accent_hover);
        t.primary_active = c(p.accent_hover);
        t.primary_foreground = c(p.on_accent);
        t.button_primary = c(p.accent);
        t.button_primary_hover = c(p.accent_hover);
        t.button_primary_active = c(p.accent_hover);
        t.button_primary_foreground = c(p.on_accent);
        t.secondary = c(p.surface);
        t.secondary_hover = c(p.surface_hover);
        t.secondary_active = c(p.surface_active);
        t.secondary_foreground = c(p.text);
        t.button_secondary = c(p.surface);
        t.button_secondary_hover = c(p.surface_hover);
        t.button_secondary_active = c(p.surface_active);
        t.button_secondary_foreground = c(p.text);
        t.button = c(p.surface);
        t.button_hover = c(p.surface_hover);
        t.button_active = c(p.surface_active);
        t.button_foreground = c(p.text);
        t.danger = c(p.danger_text);
        t.warning = c(p.warning_text);
        t.success = c(p.success_text);
        t.info = c(p.secondary);
        t.input = c(p.control);
        t.ring = c(p.focus);
        t.caret = c(p.text);
        t.selection = c(p.accent).opacity(0.35);
        t.link = c(p.accent_text);
        t.link_hover = c(p.text);
        t.link_active = c(p.text);
        t.popover = c(p.surface);
        t.popover_foreground = c(p.text);
        t.list = c(p.window);
        t.list_hover = c(p.surface_hover);
        t.list_active = c(p.surface_active);
        t.skeleton = c(p.surface_hover);
        t.scrollbar = transparent_black();
        t.scrollbar_thumb = c(p.dim).opacity(0.55);
        t.scrollbar_thumb_hover = c(p.dim);
        t.drag_border = c(p.control);
        t.switch = c(p.control);
        t.switch_thumb = c(p.panel);
        t.title_bar = c(p.panel);
        t.title_bar_border = c(p.outline);
        t.window_border = c(p.outline);
        t.overlay = hsla(0., 0., 0., if p.dark { 0.6 } else { 0.35 });
    });
}
