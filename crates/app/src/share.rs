//! What Send, import, export and the reports have in common.

pub mod backend;

use std::{
    collections::HashMap,
    fs, io,
    io::{Read as _, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use gpui_kit::{
    component::{
        Sizable as _,
        button::Button,
        input::{Input, InputState, Textarea, TextareaState},
    },
    prelude::FluentBuilder as _,
    *,
};

use fastwarden_core::model::Secret;
use fastwarden_transfer::health::TwoStepDirectory;
use zeroize::Zeroizing;

use crate::{
    kit::{Icon, TextScale as _, Tone, button, button::icon_button, input::error_line, toast, u},
    page_frame, reports, send,
    theme::{MONO, p},
    tr,
    vault::FocusSearch,
};

actions!(share, [New]);

pub fn bind(cx: &mut App) {
    cx.bind_keys(
        ["SharePage", "SharePage > Input", "VaultSearch > Input"]
            .map(|context| KeyBinding::new("ctrl-f", FocusSearch, Some(context))),
    );
    cx.bind_keys([KeyBinding::new("ctrl-n", New, Some("SharePage"))]);
}

/// What these screens keep while the user is on another one. Part of the
/// vault's model, so a lock wipes it.
#[derive(Default)]
pub struct Kept {
    pub send: send::Place,
    pub report: reports::Kind,
    /// How often each checked password is in known breaches. By password, so
    /// that a changed one counts as unchecked.
    pub exposed: HashMap<Secret, u64>,
    /// Fetched when the user asks for the report.
    pub two_step: Option<Arc<TwoStepDirectory>>,
}

/// Room for a list and a pane beside each other.
const SIDE_BY_SIDE: f32 = 680.;

pub fn has_room(window: &Window, cx: &App) -> bool {
    page_frame::page_width(window, cx) >= SIDE_BY_SIDE
}

/// The space beside the content of a page, the same as beside its title.
pub fn margin(window: &Window, cx: &App) -> Rems {
    u(if page_frame::page_width(window, cx) < 420. {
        12.
    } else {
        16.
    })
}

/// Which of the two keeps its width. The other takes the rest.
pub enum Fixed {
    List(f32),
    Pane(f32),
}

/// A list and what it opens, beside each other when both are there.
pub fn panes(
    list: Option<AnyElement>,
    pane: Option<AnyElement>,
    fixed: Fixed,
    window: &Window,
    cx: &App,
) -> Div {
    let half = page_frame::page_width(window, cx) * 0.55;
    let side = |content: AnyElement, width: Option<f32>| {
        div()
            .h_full()
            .min_w_0()
            .map(|side| match width {
                Some(width) => side.flex_none().w(u(width.min(half))),
                None => side.flex_1(),
            })
            .child(content)
    };
    let row = div().size_full().flex();
    match (list, pane) {
        (Some(list), Some(pane)) => {
            let (of_list, of_pane) = match fixed {
                Fixed::List(width) => (Some(width), None),
                Fixed::Pane(width) => (None, Some(width)),
            };
            row.child(side(list, of_list))
                .child(div().w(px(1.)).h_full().flex_none().bg(p(cx).outline))
                .child(side(pane, of_pane))
        }
        (list, pane) => row.children(list.or(pane).map(|only| side(only, None))),
    }
}

/// A search field with a button that empties it.
pub fn search_field(state: &Entity<InputState>, label: SharedString, cx: &App) -> Div {
    let palette = p(cx);
    let clear = state.clone();
    div().key_context("VaultSearch").child(
        Input::new(state)
            .aria_label(label)
            .min_h(u(42.))
            .px(u(12.))
            .text_size(u(14.))
            .bg(palette.surface)
            .prefix(Icon::Search.draw(18.).text_color(palette.secondary))
            .when(!state.read(cx).value().is_empty(), |input| {
                input.pr(u(5.)).suffix(
                    icon_button("clear-search", Icon::Close, tr!("clear-search"), cx).on_click(
                        move |_, window, cx| {
                            clear.update(cx, |search, cx| {
                                search.set_value("", window, cx);
                                search.focus(window, cx);
                            });
                        },
                    ),
                )
            }),
    )
}

/// Reads a file that may hold passwords. The buffer has its final size from
/// the start: one that grows leaves copies behind.
pub fn read_file(path: &Path, most: u64) -> io::Result<Zeroizing<Vec<u8>>> {
    let file = fs::File::open(path)?;
    let about = file.metadata()?;
    if !about.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if about.len() > most {
        return Err(io::ErrorKind::FileTooLarge.into());
    }
    let mut content = Zeroizing::new(Vec::with_capacity(about.len() as usize + 1));
    file.take(about.len() + 1).read_to_end(&mut content)?;
    Ok(content)
}

/// The label above a control that is not a text field.
pub fn labeled(label: impl Into<SharedString>, control: impl IntoElement) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(u(6.))
        .child(
            div()
                .text_size(u(13.))
                .line_height(u(18.))
                .font_weight(FontWeight::MEDIUM)
                .child(label.into()),
        )
        .child(control)
}

/// Help below a control, or the error that replaces it.
pub fn below(help: Option<SharedString>, error: Option<SharedString>, cx: &App) -> Option<Div> {
    match (error, help) {
        (Some(error), _) => Some(error_line(error, cx)),
        (None, Some(help)) => Some(div().second_line(cx).child(help)),
        (None, None) => None,
    }
}

/// A field for several lines, `height` high.
pub fn area(
    label: impl Into<SharedString>,
    state: &Entity<TextareaState>,
    height: f32,
    mono: bool,
    failed: bool,
    cx: &App,
) -> Div {
    let (label, palette) = (label.into(), p(cx));
    labeled(
        label.clone(),
        Textarea::new(state)
            .large()
            .aria_label(label)
            .h(u(height))
            .text_size(u(14.))
            .bg(palette.surface)
            .when(failed, |area| area.border_color(palette.danger_text))
            .when(mono, |area| area.font_family(MONO).text_size(u(12.5))),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mood {
    Plain,
    Warning,
    Danger,
    Success,
}

/// A few sentences the user should read before going on. The glyph says what
/// the color says.
pub fn notice(mood: Mood, text: impl Into<SharedString>, cx: &App) -> Div {
    let palette = p(cx);
    let (icon, color) = match mood {
        Mood::Plain => (Icon::Info, palette.secondary),
        Mood::Warning => (Icon::Warning, palette.warning_text),
        Mood::Danger => (Icon::WarningCircle, palette.danger_text),
        Mood::Success => (Icon::CheckCircle, palette.success_text),
    };
    div()
        .flex()
        .items_start()
        .gap(u(10.))
        .px(u(14.))
        .py(u(12.))
        .rounded(u(8.))
        .bg(palette.surface)
        .child(icon.draw_filled(18.).mt(u(1.)).text_color(color))
        .child(div().flex_1().min_w_0().body().child(text.into()))
}

/// How far a transfer is. The number says the same as the bar.
pub fn progress(label: impl Into<SharedString>, part: f32, cx: &App) -> Stateful<Div> {
    let (label, palette) = (label.into(), p(cx));
    let part = part.clamp(0., 1.);
    let percent = tr!("percent", count = (part * 100.) as i64);
    div()
        .id("progress")
        .role(Role::ProgressIndicator)
        .aria_label(label.clone())
        .aria_min_numeric_value(0.)
        .aria_max_numeric_value(100.)
        .aria_numeric_value(f64::from(part) * 100.)
        .flex()
        .flex_col()
        .gap(u(8.))
        .child(
            div()
                .flex()
                .justify_between()
                .gap(u(12.))
                .second_line(cx)
                .child(div().min_w_0().child(label))
                .child(
                    div()
                        .flex_none()
                        .font_features(crate::kit::tabular())
                        .child(percent),
                ),
        )
        .child(
            div()
                .h(u(6.))
                .rounded(u(3.))
                .bg(palette.surface_active)
                .child(
                    div()
                        .h_full()
                        .w(relative(part))
                        .rounded(u(3.))
                        .bg(palette.text),
                ),
        )
}

type OnFile<V> = fn(&mut V, PathBuf, &mut Window, &mut Context<V>);

/// Where a file can be dropped, with a button for everyone who does not drag.
pub fn drop_zone<V: 'static>(
    text: impl Into<SharedString>,
    more: Option<Button>,
    failed: bool,
    on_file: OnFile<V>,
    cx: &Context<V>,
) -> Stateful<Div> {
    let palette = p(cx);
    div()
        .id("drop-zone")
        .flex()
        .flex_col()
        .items_center()
        .gap(u(12.))
        .px(u(16.))
        .py(u(20.))
        .rounded(u(8.))
        .border_1()
        .border_dashed()
        .border_color(if failed {
            palette.danger_text
        } else {
            palette.control
        })
        .drag_over::<ExternalPaths>(move |style, _, _, _| {
            style.bg(palette.surface_hover).border_color(palette.focus)
        })
        .on_drop(cx.listener(move |this, paths: &ExternalPaths, window, cx| {
            if let Some(path) = paths.paths().first() {
                on_file(this, path.clone(), window, cx);
            }
        }))
        .child(div().second_line(cx).text_center().child(text.into()))
        .child(
            div()
                .flex()
                .flex_wrap()
                .justify_center()
                .gap(u(8.))
                .child(
                    button("choose-file", tr!("choose-file"), Tone::Plain, cx).on_click(
                        cx.listener(move |_, _, window, cx| choose_file(on_file, window, cx)),
                    ),
                )
                .children(more),
        )
}

/// The desktop's own file dialog.
pub fn choose_file<V: 'static>(on_file: OnFile<V>, window: &mut Window, cx: &mut Context<V>) {
    let chosen = cx.prompt_for_paths(PathPromptOptions {
        files: true,
        directories: false,
        multiple: false,
        prompt: None,
    });
    cx.spawn_in(window, async move |this, cx| {
        let path = match chosen.await {
            Ok(Ok(Some(paths))) => paths.into_iter().next(),
            Ok(Err(error)) => {
                no_dialog(&error, cx);
                None
            }
            _ => None,
        };
        if let Some(path) = path {
            let _ = this.update_in(cx, |this, window, cx| on_file(this, path, window, cx));
        }
    })
    .detach();
}

/// Asks where to save. `None` when the user cancelled or no dialog came.
pub async fn choose_target(name: String, cx: &mut AsyncWindowContext) -> Option<PathBuf> {
    let folder = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    let target = cx
        .update(|_, cx| cx.prompt_for_new_path(&folder, Some(&name)))
        .ok()?;
    match target.await {
        Ok(Ok(target)) => target,
        Ok(Err(error)) => {
            no_dialog(&error, cx);
            None
        }
        Err(_) => None,
    }
}

fn no_dialog(error: &anyhow::Error, cx: &mut AsyncWindowContext) {
    tracing::warn!("no file dialog: {error:#}");
    let _ = cx.update(|window, cx| toast::failed(tr!("no-file-dialog"), window, cx));
}

/// The last part of a path, to show and to send.
pub fn name_of(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

/// Writes a file only this user can read, and puts it in place once all of it
/// is on the disk. A failure leaves nothing behind.
pub fn write_private<T, E: From<io::Error>>(
    target: &Path,
    write: impl FnOnce(&mut fs::File) -> Result<T, E>,
) -> Result<T, E> {
    let folder = target
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    let temporary = folder.join(format!(".fastwarden-{}", uuid::Uuid::new_v4().simple()));
    let written = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let result = write(&mut file)?;
        file.flush()?;
        file.sync_all()?;
        fs::rename(&temporary, target)?;
        Ok::<T, E>(result)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    } else if let Ok(folder) = fs::File::open(folder) {
        // Some file systems cannot sync a folder. The file itself is safe.
        let _ = folder.sync_all();
    }
    written
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::PermissionsExt as _, prelude::v1::test};

    use super::*;

    #[test]
    fn a_private_file_replaces_and_stays_private() {
        let folder = tempfile::tempdir().unwrap();
        let target = folder.path().join("export.json");
        fs::write(&target, "old").unwrap();
        write_private(&target, |file| file.write_all(b"new")).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        let mode = fs::metadata(&target).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);

        let failed: io::Result<()> = write_private(&target, |file| {
            file.write_all(b"half")?;
            Err(io::Error::other("full"))
        });
        assert!(failed.is_err());
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert_eq!(fs::read_dir(folder.path()).unwrap().count(), 1);
    }

    struct Taker(Option<PathBuf>);

    impl Render for Taker {
        fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
            div().size_full().child(drop_zone(
                "Drop",
                None,
                false,
                |this: &mut Self, path, _, _| this.0 = Some(path),
                cx,
            ))
        }
    }

    #[gpui::test]
    fn a_dropped_file_arrives(cx: &mut TestAppContext) {
        cx.update(|cx| {
            gpui_kit::init(cx);
            crate::theme::init(PathBuf::new(), crate::theme::SYSTEM, 1., cx);
        });
        let (taker, cx) = cx.add_window_view(|_, _| Taker(None));
        cx.run_until_parked();
        let position = point(px(30.), px(10.));
        let paths = ExternalPaths(["/tmp/plan.txt".into()].into_iter().collect());
        cx.simulate_event(FileDropEvent::Entered { position, paths });
        cx.simulate_event(FileDropEvent::Pending { position });
        assert!(taker.read_with(cx, |taker, _| taker.0.is_none()));
        cx.simulate_event(FileDropEvent::Submit { position });
        let got = taker.read_with(cx, |taker, _| taker.0.clone());
        assert_eq!(got, Some(PathBuf::from("/tmp/plan.txt")));
    }
}
