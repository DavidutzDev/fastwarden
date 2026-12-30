# Design

A desktop password vault for people who open it many times a day, in the visual
language of a native music player. Balanced and dense, with very little motion.

The brief: the layout of the official Bitwarden desktop app, so nobody
has to relearn it, with the finish of Spotifast (dense, quiet dark panels, bold
page titles, artwork-like tiles, themes as small JSON files). Colors, icons, texts
and the logo are Fastwarden's own.

## Identity

- **Name.** Fastwarden. Never "Bitwarden" in the logo, app name or
  app id. "Works with Bitwarden and Vaultwarden servers" is a statement of fact.
- **Motif: the tile.** Every item is a rounded square, like album art: the
  website's icon on a surface tile, or the item's initial or type glyph on a color
  derived from its name. The same tile appears in the list, the detail header, the
  SSH prompt, the quick access window and the sidebar's organizations.
- **Tinted detail header.** The detail pane's header fades from the tile's main
  color at low strength into the panel. Reason: it ties the pane to the selected
  row at a glance. It is the only gradient in the app.
- **Accent: Catppuccin mauve** (`#cba6f7` on dark, `#7a35d6` on light, darkened
  from Latte's own for contrast). Reason: Catppuccin is the default palette, and
  mauve is its own accent. Only on the primary
  button, the selected navigation glyph, focus, the TOTP ring and our mark.
- **Logo.** A shield that leans forward, with a keyhole and two notches in its
  back edge. The shield is the warden, the lean and the
  notches are the speed. Mauve on Mocha's base, and never the official logo's
  blue or its half-filled drawing. In the tray it is full when locked, an
  outline when open. Plain paths only: some trays cannot draw SVG masks.

## Color roles

Theme files are Spotifast's format, so its themes work unchanged: `base` is
`dark` or `light`, `colors` overrides any of `window`, `panel`, `surface`,
`surface_hover`, `surface_active`, `outline`, `text`, `secondary`, `dim`,
`accent`, `accent_hover`, `on_accent`, `danger`, `warning`, and optionally
`success`. Files in `~/.config/fastwarden/themes/` load live.

| Role | Dark | Light | Use |
| --- | --- | --- | --- |
| window | `#11111b` | `#eff1f5` | List area, page background |
| panel | `#181825` | `#f9fafc` | Sidebar, detail pane |
| surface | `#1e1e2e` | `#e6e9ef` | Cards, inputs, tiles |
| surface_hover | `#2a2b3c` | `#dce0e8` | Hover |
| surface_active | `#3b3c50` | `#ccd0da` | Selected row |
| outline | `#313244` | `#ccd0da` | Hairlines. Control borders use a stronger mix, 3:1 |
| text | `#cdd6f4` | `#3a3d54` | Text |
| secondary | `#a9b1cf` | `#4c4f69` | Second lines, 4.5:1 everywhere |
| dim | `#7f849c` | `#7c7f93` | Disabled text and decoration only |
| accent | `#cba6f7` | `#7a35d6` | See above |
| danger | `#f38ba8` | `#d20f39` | Delete, errors, always with text or a glyph |
| warning | `#fab387` | `#b4500a` | Weak password, http |
| success | `#a6e3a1` | `#2f7d1f` | Confirmation, always with text or a glyph |

Built in: Catppuccin Mocha and Latte (the default pair), Cobalt (blue, for people
who miss the official look), Brass and Brass Light, Nord, Tokyo Night, Rosé Pine,
Gruvbox. `System` follows the desktop's light or dark preference live. A unit
test holds every built-in theme to 4.5:1 for text and secondary on every surface
they sit on, and 3:1 for control borders and focus.

## Type

Inter, bundled (OFL). Reason: tabular figures and a clear distinction between
`I`, `l` and `1` with the `ss02`/`zero` features, which matter when reading
account names. JetBrains Mono (OFL) for passwords, codes and keys only.
Passwords color digits with the accent and symbols with danger-free `warning`,
and wrap by character.

Page title 26 bold. Section title 13 semibold in secondary. Body 14. Second line
12.5. No uppercase tracking.

## Shape and space

Radius 8 for tiles, cards, inputs and buttons; 12 for dialogs and the login card;
pills for filter chips only. Reason: chips are toggles, and the shape says so.
Shadow only on things that float: menus, dialogs, toasts. No blur.
Base unit 4. Row height 56, compact 44. Sidebar 240, collapsible to 60, resizable.
Detail pane 420, resizable.

## Icons

Phosphor (MIT), regular weight, fill weight for the selected state. Reason: the
two weights show selection without color, and it has every object a vault needs
(vault, key, identification card, steering wheel, bank). Not the Lucide set the
component library ships.

## Motion

120 ms ease-out for hover, menus, dialogs and the detail pane's content fade.
The TOTP ring moves because time does. A copied field shows a check for 1.2 s.
Nothing loops except a spinner. `reduce_motion` and the desktop setting turn
all of it off.

## Layout

```text
+-----------+--------------------------------+-------------------+
| logo      | Title           [+ New] (AM)   |  tinted header    |
| Vault     | [search ...................]   |  tile  name       |
|  All items| (chips: vault, folder, sort)   |  cards of fields  |
|  Favorites| row  tile name        actions  |                   |
|  Login .. | row       username             |                   |
| Archive   | ...                            |                   |
| Trash     |                                |                   |
| Folders   |                                |                   |
| Send      |                                |                   |
| Generator |                                |                   |
| Import    |                                |                   |
| Export    |                                | [Edit]   arch del |
+-----------+--------------------------------+-------------------+
```

- The focal point is the search field: it has focus on open, and typing anywhere
  searches. Enter copies the password of the selected row, or what fits its kind.
- Under 900 px the detail pane covers the list with a back button. Under 640 the
  sidebar collapses. Down to 360 wide nothing overflows, because tiling
  compositors make narrow windows.
- Rows show their quick actions on hover, on selection and on keyboard focus.

## States

Every list says why it is empty and offers the action that fills it: a new vault,
no match, an empty folder, a locked vault and an offline server are different
texts. A failed action keeps the user's input and says what to do. Offline is a
quiet line in the sidebar with the time of the last sync.

## Words

Short, plain, second person, no marketing. Buttons name the action: "Save login",
"Copy password", "Move to trash". English and French from the start, in
`crates/app/locales/*.ftl`.
