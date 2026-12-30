//! Which server: the two hosted ones, or an own one with its addresses.

use fastwarden_core::{SelfHosted, Server};
use gpui_kit::{
    component::{
        input::{InputEvent, InputState},
        menu::DropdownMenu as _,
    },
    prelude::FluentBuilder as _,
    *,
};

use super::SignIn;
use crate::{
    kit::{
        Icon, Tone, button,
        button::link,
        dialog, input,
        menu::{Rows as _, choice, sized},
        select::select,
        u,
    },
    tr,
};

pub fn name_of(server: &Server) -> SharedString {
    match server {
        Server::UnitedStates => "bitwarden.com".into(),
        Server::Europe => "bitwarden.eu".into(),
        Server::SelfHosted(own) => {
            let first = [Some(&own.base), own.api.as_ref()]
                .into_iter()
                .flatten()
                .find(|address| !address.is_empty());
            let shown = first.map_or("", |address| address.trim_end_matches('/'));
            shown
                .split_once("://")
                .map_or(shown, |(_, rest)| rest)
                .to_owned()
                .into()
        }
    }
}

/// Whether anything goes to this server without encryption, over a network. This
/// computer itself is no network.
fn is_exposed(server: &Server) -> bool {
    let Server::SelfHosted(own) = server else {
        return false;
    };
    let services = [
        &own.web_vault,
        &own.api,
        &own.identity,
        &own.icons,
        &own.notifications,
    ];
    std::iter::once(own.base.as_str())
        .chain(services.into_iter().flatten().map(String::as_str))
        .any(|address| {
            address
                .get(..7)
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
                && !fastwarden_transfer::uri::host(address)
                    .is_some_and(|host| is_this_computer(&host))
        })
}

fn is_this_computer(host: &str) -> bool {
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

/// Shown wherever the user is about to send something to the server.
pub fn exposed(server: &Server, cx: &App) -> Option<Div> {
    is_exposed(server).then(|| input::warning_line(tr!("server-exposed"), cx))
}

/// The server in use, as a button that opens the choice.
pub fn picker(signin: &Entity<SignIn>, cx: &App) -> impl IntoElement + use<> {
    let server = signin.read(cx).server.clone();
    let warning = exposed(&server, cx);
    let model = signin.clone();
    div()
        .flex()
        .flex_col()
        .gap(u(6.))
        .child(
            div()
                .text_size(u(13.))
                .line_height(u(18.))
                .font_weight(FontWeight::MEDIUM)
                .child(tr!("server")),
        )
        .child(
            select(
                "server",
                tr!("server"),
                Some(Icon::HardDrives),
                name_of(&server),
                cx,
            )
            .dropdown_menu(move |menu, _, _| {
                let set = |server: Server| {
                    let model = model.clone();
                    move |_: &mut Window, cx: &mut App| {
                        let server = server.clone();
                        model.update(cx, |signin, cx| {
                            signin.server = server;
                            signin.error = None;
                            cx.notify();
                        });
                    }
                };
                let own = match &server {
                    Server::SelfHosted(own) => own.clone(),
                    _ => SelfHosted::default(),
                };
                let is_own = matches!(server, Server::SelfHosted(_));
                let model = model.clone();
                let label = if is_own {
                    name_of(&server)
                } else {
                    tr!("self-hosted")
                };
                sized(menu)
                    .min_w(px(330.))
                    .entry(
                        choice("bitwarden.com", server == Server::UnitedStates)
                            .detail(tr!("server-us")),
                        set(Server::UnitedStates),
                    )
                    .entry(
                        choice("bitwarden.eu", server == Server::Europe).detail(tr!("server-eu")),
                        set(Server::Europe),
                    )
                    .entry(
                        choice(label, is_own).detail(tr!("server-own")),
                        move |window, cx| {
                            open(model.clone(), own.clone(), window, cx);
                        },
                    )
            }),
        )
        .children(warning)
}

struct OwnServer {
    signin: Entity<SignIn>,
    base: Entity<InputState>,
    /// Web vault, API, identity, icons, notifications.
    services: [Entity<InputState>; 5],
    expanded: bool,
    error: Option<SharedString>,
    _enter: Vec<Subscription>,
}

fn open(signin: Entity<SignIn>, own: SelfHosted, window: &mut Window, cx: &mut App) {
    let view = cx.new(|cx| {
        let mut field = |value: &str, placeholder: &'static str, cx: &mut Context<OwnServer>| {
            let state = input::text(placeholder, window, cx);
            state.update(cx, |state, cx| {
                state.set_value(value.to_owned(), window, cx)
            });
            state
        };
        let base = field(&own.base, "https://vault.example.org", cx);
        let given = [
            &own.web_vault,
            &own.api,
            &own.identity,
            &own.icons,
            &own.notifications,
        ];
        let services = given.map(|value| field(value.as_deref().unwrap_or_default(), "", cx));
        let enter = std::iter::once(&base)
            .chain(&services)
            .map(|state| {
                cx.subscribe_in(
                    state,
                    window,
                    |this: &mut OwnServer, _, event, window, cx| match event {
                        InputEvent::PressEnter { .. } => this.save(window, cx),
                        InputEvent::Change => {
                            this.error = None;
                            cx.notify();
                        }
                        _ => {}
                    },
                )
            })
            .collect();
        let expanded = given.iter().any(|value| value.is_some());
        OwnServer {
            signin,
            base,
            services,
            expanded,
            error: None,
            _enter: enter,
        }
    });
    dialog::open(view, 460., window, cx);
}

/// Adds `https://` when there is no scheme, and refuses what is not an
/// address. `http` stays possible for a server in the home network.
fn normalized(text: &str) -> Result<Option<String>, ()> {
    let text = text.trim().trim_end_matches('/');
    if text.is_empty() {
        return Ok(None);
    }
    let address = if text.contains("://") {
        text.to_owned()
    } else {
        format!("https://{text}")
    };
    let scheme_ok = address.starts_with("https://") || address.starts_with("http://");
    match fastwarden_transfer::uri::host(&address) {
        Some(_) if scheme_ok && !address.contains(char::is_whitespace) => Ok(Some(address)),
        _ => Err(()),
    }
}

impl OwnServer {
    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let read = |state: &Entity<InputState>, cx: &App| normalized(&state.read(cx).value());
        let base = read(&self.base, cx);
        let services: Result<Vec<_>, ()> =
            self.services.iter().map(|state| read(state, cx)).collect();
        let (Ok(base), Ok(mut services)) = (base, services) else {
            self.error = Some(tr!("server-not-an-address"));
            return cx.notify();
        };
        // Without a base every service needs an address; the two that carry
        // the sign-in are the least that works.
        if base.is_none() && (services[1].is_none() || services[2].is_none()) {
            self.error = Some(tr!("server-missing"));
            return cx.notify();
        }
        let mut next = || services.remove(0);
        let server = Server::SelfHosted(SelfHosted {
            base: base.unwrap_or_default(),
            web_vault: next(),
            api: next(),
            identity: next(),
            icons: next(),
            notifications: next(),
        });
        self.signin.update(cx, |signin, cx| {
            signin.server = server;
            signin.error = None;
            cx.notify();
        });
        component::WindowExt::close_dialog(window, cx);
    }
}

impl Focusable for OwnServer {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.base.focus_handle(cx)
    }
}

impl Render for OwnServer {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let labels = [
            tr!("server-web-vault"),
            tr!("server-api"),
            tr!("server-identity"),
            tr!("server-icons"),
            tr!("server-notifications"),
        ];
        let toggle = if self.expanded {
            tr!("server-fewer")
        } else {
            tr!("server-more")
        };
        let content = div()
            .flex()
            .flex_col()
            .gap(u(14.))
            .child(
                input::labeled(tr!("server-url"), &self.base)
                    .help(tr!("server-url-help"))
                    .error(self.error.clone()),
            )
            .child(
                div()
                    .flex()
                    .child(
                        link("services", toggle, cx).on_click(cx.listener(|this, _, _, cx| {
                            this.expanded = !this.expanded;
                            cx.notify();
                        })),
                    ),
            )
            .when(self.expanded, |column| {
                column.children(
                    self.services
                        .iter()
                        .zip(labels)
                        .map(|(state, label)| input::labeled(label, state)),
                )
            });
        dialog::frame(
            tr!("self-hosted"),
            content,
            [
                button("cancel", tr!("cancel"), Tone::Plain, cx)
                    .on_click(|_, window, cx| component::WindowExt::close_dialog(window, cx)),
                button("save", tr!("server-save"), Tone::Primary, cx)
                    .on_click(cx.listener(|this, _, window, cx| this.save(window, cx))),
            ],
            cx,
        )
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::*;

    #[test]
    fn addresses() {
        assert_eq!(
            normalized(" vault.example.org/ "),
            Ok(Some("https://vault.example.org".into()))
        );
        assert_eq!(
            normalized("http://10.0.0.2:8080/bw/"),
            Ok(Some("http://10.0.0.2:8080/bw".into()))
        );
        assert_eq!(normalized(""), Ok(None));
        assert_eq!(normalized("ftp://example.org"), Err(()));
        assert_eq!(normalized("two words"), Err(()));
    }

    #[test]
    fn plain_http_is_only_fine_on_this_computer() {
        let base = |base: &str| {
            Server::SelfHosted(SelfHosted {
                base: base.into(),
                ..Default::default()
            })
        };
        for exposed in [
            "http://10.0.0.2:8080/bw",
            "HTTP://vault.example.org",
            "http://localhost.example.org",
        ] {
            assert!(is_exposed(&base(exposed)), "{exposed}");
        }
        for fine in [
            "https://vault.example.org",
            "http://localhost:8080",
            "http://127.0.0.1",
            "http://[::1]:8080",
            "",
        ] {
            assert!(!is_exposed(&base(fine)), "{fine}");
        }
        assert!(!is_exposed(&Server::Europe));
        assert!(is_exposed(&Server::SelfHosted(SelfHosted {
            base: "https://vault.example.org".into(),
            identity: Some("http://10.0.0.2".into()),
            ..Default::default()
        })));
    }

    #[test]
    fn names() {
        let own = |base: &str| {
            Server::SelfHosted(SelfHosted {
                base: base.into(),
                ..Default::default()
            })
        };
        assert_eq!(
            name_of(&own("https://vault.example.org/")),
            "vault.example.org"
        );
        assert_eq!(name_of(&own("")), "");
    }
}
