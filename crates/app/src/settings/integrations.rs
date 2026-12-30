//! Integrations: the SSH agent, browsers, global shortcuts.

use fastwarden_core::SshPrompt;
use fastwarden_platform::browser::{Browser, ManifestError, ManifestState};
use gpui_kit::{component::menu::DropdownMenu as _, *};

use super::{
    SettingsPage, Test,
    rows::{Group, note, select_width, snippet, text, toggle, with},
};
use crate::{
    kit::{
        Icon, Tone, button, dialog,
        menu::{Rows as _, choice, sized},
        select::select,
        toast, u,
    },
    shell::Shell,
    system::{
        System,
        agent::{self, Agent, Status},
        local::SshSocket,
        shortcuts, typing,
    },
    tr,
};

pub fn groups(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Vec<Group> {
    vec![
        ssh(page, width, cx),
        browsers(page, width, cx),
        shortcuts(page, cx),
    ]
}

/// The path as people write it in a configuration.
fn written(
    path: &std::path::Path,
    home: Option<&std::path::Path>,
    runtime: Option<&str>,
) -> String {
    if let Some(rest) = runtime.and_then(|runtime| path.strip_prefix(runtime).ok()) {
        format!("${{XDG_RUNTIME_DIR}}/{}", rest.display())
    } else if let Some(rest) = home.and_then(|home| path.strip_prefix(home).ok()) {
        format!("~/{}", rest.display())
    } else {
        path.display().to_string()
    }
}

fn ssh(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Group {
    let settings = &page.shell.read(cx).settings;
    let system = System::get(cx);
    let agent = system.agent.read(cx);
    let forced = Agent::forced_socket().is_some();
    let on = settings.ssh_agent || forced;
    let status = match agent.status() {
        Status::Off => tr!("ssh-help"),
        Status::Starting => tr!("ssh-starting"),
        Status::Running => tr!("ssh-running", count = agent.key_count()),
        Status::Taken | Status::Failed(_) => tr!("ssh-help"),
    };
    let error = match agent.status() {
        Status::Taken => Some(tr!("ssh-taken")),
        Status::Failed(reason) => Some(tr!("ssh-failed", reason = reason.clone())),
        _ => None,
    };
    let broken = error.is_some();
    let mut rows = vec![toggle(
        "ssh-agent",
        text(tr!("ssh-agent")).help(if forced { tr!("ssh-forced") } else { status }),
        on,
        page.setting(|settings, on| settings.ssh_agent = on)
            .filter(|_| !forced),
        cx,
    )];
    if !on {
        return Group::new(tr!("ssh-agent"), rows);
    }
    if broken {
        rows.push(with(
            text(tr!("ssh-not-running")).error(error),
            width,
            button("ssh-retry", tr!("try-again"), Tone::Plain, cx).on_click(|_, _, cx| {
                let agent = System::get(cx).agent.clone();
                agent.update(cx, |agent, cx| agent.retry(cx));
            }),
            cx,
        ));
    }

    let now = settings.ssh_prompt;
    let label = |prompt| match prompt {
        SshPrompt::Always => tr!("ssh-ask-always"),
        SshPrompt::UntilLocked => tr!("ssh-ask-once"),
        SshPrompt::Never => tr!("ssh-ask-never"),
    };
    rows.push(with(
        text(tr!("ssh-ask")).help(match now {
            SshPrompt::Always => tr!("ssh-ask-always-help"),
            SshPrompt::UntilLocked => tr!("ssh-ask-once-help"),
            SshPrompt::Never => tr!("ssh-ask-never-help"),
        }),
        width,
        component::Disableable::disabled(
            select("ssh-ask", tr!("ssh-ask"), None, label(now), cx),
            page.read_only.is_some(),
        )
        .w(select_width(width))
        .dropdown_menu_with_anchor(Anchor::TopRight, move |menu, _, _| {
            [SshPrompt::Always, SshPrompt::UntilLocked, SshPrompt::Never]
                .into_iter()
                .fold(sized(menu), |menu, prompt| {
                    menu.entry(choice(label(prompt), prompt == now), move |_, cx| {
                        Shell::global(cx)
                            .read(cx)
                            .update_settings(|settings| settings.ssh_prompt = prompt);
                    })
                })
        }),
        cx,
    ));

    let path = agent.socket_path(cx);
    let home = std::env::home_dir();
    let runtime = std::env::var("XDG_RUNTIME_DIR").ok();
    let shown = path
        .as_deref()
        .map(|path| written(path, home.as_deref(), runtime.as_deref()))
        .unwrap_or_default();
    let socket = system.local.read(cx).get().ssh_socket;
    let socket_label = |socket| match socket {
        SshSocket::Own => tr!("ssh-socket-own"),
        SshSocket::Bitwarden => tr!("ssh-socket-bitwarden"),
    };
    let socket_text = text(tr!("ssh-socket"));
    rows.push(if forced {
        with(
            socket_text.help(tr!("ssh-socket-forced", path = shown.as_str())),
            width,
            Empty,
            cx,
        )
    } else {
        with(
            socket_text.help(match socket {
                SshSocket::Own => tr!("ssh-socket-own-help"),
                SshSocket::Bitwarden => tr!("ssh-socket-bitwarden-help"),
            }),
            width,
            select(
                "ssh-socket",
                tr!("ssh-socket"),
                None,
                socket_label(socket),
                cx,
            )
            .w(select_width(width))
            .dropdown_menu_with_anchor(Anchor::TopRight, move |menu, _, _| {
                [SshSocket::Own, SshSocket::Bitwarden].into_iter().fold(
                    sized(menu),
                    |menu, this| {
                        menu.entry(choice(socket_label(this), this == socket), move |_, cx| {
                            let local = System::get(cx).local.clone();
                            local.update(cx, |local, cx| {
                                local.change(|choices| choices.ssh_socket = this);
                                cx.notify();
                            });
                        })
                    },
                )
            }),
            cx,
        )
    });

    rows.push(snippet(
        "ssh-config",
        text(tr!("ssh-config")).help(tr!("ssh-config-help")),
        format!("Host *\n    IdentityAgent {shown}").into(),
        page.copied == Some("ssh-config"),
        page.copier("ssh-config", cx),
        cx,
    ));
    // A shell expands neither `~` in quotes nor braces wrongly, so it is the same.
    rows.push(snippet(
        "ssh-variable",
        text(tr!("ssh-variable")).help(tr!("ssh-variable-help")),
        format!("export SSH_AUTH_SOCK={shown}").into(),
        page.copied == Some("ssh-variable"),
        page.copier("ssh-variable", cx),
        cx,
    ));

    let (result, failure) = match &page.test {
        Test::None => (tr!("ssh-test-help"), None),
        Test::Running => (tr!("ssh-testing"), None),
        Test::Done(Err(reason)) => (
            tr!("ssh-test-help"),
            Some(tr!("ssh-test-failed", reason = reason.clone())),
        ),
        Test::Done(Ok(answer)) => (
            match answer.used_by_ssh {
                Some(true) => tr!("ssh-test-good", count = answer.keys),
                Some(false) => tr!("ssh-test-elsewhere", count = answer.keys),
                None => tr!("ssh-test-no-ssh", count = answer.keys),
            },
            None,
        ),
    };
    rows.push(with(
        text(tr!("ssh-test")).help(result).error(failure),
        width,
        button("ssh-test", tr!("ssh-test-action"), Tone::Plain, cx)
            .loading(matches!(page.test, Test::Running))
            .on_click(cx.listener(|page, _, _, cx| page.test_agent(cx))),
        cx,
    ));
    Group::new(tr!("ssh-agent"), rows)
}

impl SettingsPage {
    fn test_agent(&mut self, cx: &mut Context<Self>) {
        let Some(path) = System::get(cx).agent.read(cx).socket_path(cx) else {
            return;
        };
        self.test = Test::Running;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let answer = crate::system::on_runtime(agent::test(path)).await;
            let _ = this.update(cx, |this, cx| {
                this.test = Test::Done(answer.map_err(|error| error.to_string().into()));
                cx.notify();
            });
        })
        .detach();
    }

    fn install(
        &mut self,
        browser: Browser,
        replace: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let link = System::get(cx).browser.clone();
        let result = link.update(cx, |link, cx| link.install(browser, replace, cx));
        self.browser_error = None;
        match result {
            Ok(()) => toast::done(tr!("browser-added", browser = browser.name()), window, cx),
            Err(ManifestError::Foreign) => {
                let this = cx.entity();
                dialog::confirm(
                    tr!("browser-replace-title"),
                    tr!("browser-replace-text", browser = browser.name()),
                    tr!("browser-replace-action"),
                    false,
                    window,
                    cx,
                    move |window, cx| {
                        this.update(cx, |page, cx| page.install(browser, true, window, cx));
                    },
                );
            }
            Err(error) => {
                self.browser_error =
                    Some((browser, tr!("browser-failed", reason = error.to_string())));
            }
        }
        cx.notify();
    }

    fn uninstall(&mut self, browser: Browser, window: &mut Window, cx: &mut Context<Self>) {
        let link = System::get(cx).browser.clone();
        self.browser_error = None;
        match link.update(cx, |link, cx| link.remove(browser, cx)) {
            Ok(()) => toast::done(tr!("browser-removed", browser = browser.name()), window, cx),
            Err(error) => {
                self.browser_error =
                    Some((browser, tr!("browser-failed", reason = error.to_string())));
            }
        }
        cx.notify();
    }
}

fn browsers(page: &SettingsPage, width: f32, cx: &Context<SettingsPage>) -> Group {
    let settings = &page.shell.read(cx).settings;
    let link = System::get(cx).browser.read(cx);
    let on = settings.browser_integration;
    let mut rows = vec![toggle(
        "browser",
        text(tr!("browser-setting"))
            .help(tr!("browser-help"))
            .error(
                link.failed
                    .clone()
                    .map(|reason| tr!("browser-failed", reason = reason)),
            ),
        on,
        page.setting(|settings, on| settings.browser_integration = on),
        cx,
    )];
    if !on {
        return Group::new(tr!("group-browsers"), rows);
    }
    if !page.shell.read(cx).system_unlock {
        rows.push(note(Icon::Warning, tr!("browser-needs-system"), true, cx));
    }
    if link.manifests().is_none() {
        rows.push(note(Icon::Warning, tr!("browser-no-proxy"), true, cx));
    } else if page.browsers.is_empty() {
        rows.push(note(Icon::Info, tr!("browser-none"), false, cx));
    }
    for (at, (browser, state)) in page.browsers.iter().copied().enumerate() {
        let help = match state {
            ManifestState::NotInstalled => tr!("browser-state-off"),
            ManifestState::Installed => tr!("browser-state-on"),
            ManifestState::Broken => tr!("browser-state-broken"),
            ManifestState::Foreign => tr!("browser-state-foreign"),
        };
        let error = page
            .browser_error
            .clone()
            .filter(|(failed, _)| *failed == browser)
            .map(|(_, error)| error);
        let install = |label| {
            button(("install", at), label, Tone::Plain, cx).on_click(
                cx.listener(move |page, _, window, cx| page.install(browser, false, window, cx)),
            )
        };
        let remove = || {
            button(("remove", at), tr!("browser-remove"), Tone::Plain, cx).on_click(
                cx.listener(move |page, _, window, cx| page.uninstall(browser, window, cx)),
            )
        };
        let buttons = match state {
            ManifestState::NotInstalled => vec![install(tr!("browser-add"))],
            ManifestState::Installed => vec![remove()],
            ManifestState::Broken => vec![remove(), install(tr!("browser-repair"))],
            ManifestState::Foreign => vec![install(tr!("browser-replace"))],
        };
        rows.push(with(
            text(browser.name().into()).help(help).error(error),
            width,
            div().flex().gap(u(8.)).children(buttons),
            cx,
        ));
    }
    if !page.browsers.is_empty() {
        rows.push(note(Icon::Info, tr!("browser-allow"), false, cx));
    }
    Group::new(tr!("group-browsers"), rows)
}

fn shortcuts(page: &SettingsPage, cx: &Context<SettingsPage>) -> Group {
    use shortcuts::Status;
    let system = System::get(cx);
    let on = system.local.read(cx).get().global_shortcut;
    let status = &system.shortcuts.read(cx).status;
    let (help, error) = match status {
        Status::Off => (tr!("shortcut-help"), None),
        Status::Asking => (tr!("shortcut-asking"), None),
        Status::On(keys) if keys.is_empty() => (tr!("shortcut-on-untold"), None),
        Status::On(keys) => (tr!("shortcut-on", keys = keys.clone()), None),
        Status::Refused => (tr!("shortcut-help"), Some(tr!("shortcut-refused"))),
        Status::Unavailable => (tr!("shortcut-help"), Some(tr!("shortcut-unavailable"))),
    };
    let mut rows = vec![
        toggle(
            "shortcut",
            text(tr!("shortcut")).help(help).error(error),
            on,
            Some(Box::new(|on, _, cx| {
                let local = System::get(cx).local.clone();
                local.update(cx, |local, cx| {
                    local.change(|choices| choices.global_shortcut = on);
                    cx.notify();
                });
            })),
            cx,
        ),
        snippet(
            "commands",
            text(tr!("shortcut-own")).help(tr!("shortcut-own-help")),
            "fastwarden --quick-access\nfastwarden --fill\nfastwarden --lock-all".into(),
            page.copied == Some("commands"),
            page.copier("commands", cx),
            cx,
        ),
    ];
    rows.push(note(
        Icon::Info,
        if typing::is_offered(cx) {
            tr!("typing-offered")
        } else {
            tr!("typing-unavailable")
        },
        false,
        cx,
    ));
    Group::new(tr!("group-shortcuts"), rows)
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use std::path::Path;

    use super::written;

    #[test]
    fn paths_are_written_so_that_they_work_for_everyone() {
        let (home, runtime) = (Some(Path::new("/home/a")), Some("/run/user/7"));
        let write = |path| written(Path::new(path), home, runtime);
        assert_eq!(
            write("/run/user/7/fastwarden/ssh-agent.sock"),
            "${XDG_RUNTIME_DIR}/fastwarden/ssh-agent.sock"
        );
        assert_eq!(
            write("/home/a/.bitwarden-ssh-agent.sock"),
            "~/.bitwarden-ssh-agent.sock"
        );
        assert_eq!(write("/tmp/x"), "/tmp/x");
    }
}
