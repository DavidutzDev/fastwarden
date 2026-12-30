//! "May this program use this key?" The window comes from `system::question`.

use fastwarden_platform::ssh_agent::{Decision, Host, Purpose, SignRequest};
use gpui_kit::*;
use tokio::sync::oneshot;

use crate::{
    kit::{Icon, TextScale as _, Tile, u, unambiguous},
    system::{
        name_of, program_name,
        question::{self, Ask, Card},
    },
    theme::MONO,
    tr,
};

pub struct Question {
    pub request: SignRequest,
    pub reply: oneshot::Sender<Decision>,
    /// `false` for items that ask for the master password. The request has a say
    /// too, see [`Question::remembers`].
    pub may_remember: bool,
    /// The setting asks for a yes that lasts, so that is the main button.
    pub remember_first: bool,
}

pub fn ask(question: Question, cx: &mut App) {
    question::ask(question, cx);
}

/// The server as people know it, and whether that is proven by `known_hosts`.
fn host_name(host: &Host) -> Option<String> {
    (!host.names.is_empty()).then(|| host.names.join(", "))
}

fn lines(first: impl Into<SharedString>, second: Option<Div>) -> AnyElement {
    div()
        .flex()
        .flex_col()
        .child(
            div()
                .body()
                .font_features(unambiguous())
                .child(first.into()),
        )
        .children(second)
        .into_any_element()
}

fn mono(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .second_line(cx)
        .text_size(u(12.))
        .font_family(MONO)
        .child(text.into())
}

impl Question {
    /// Whether a yes that lasts is on offer. Not when nothing ties it to a server.
    fn remembers(&self) -> bool {
        self.may_remember && self.request.rememberable
    }

    /// What a yes that lasts covers. It has to say what the agent compares.
    fn coverage(&self) -> Option<SharedString> {
        let Purpose::Login { user } = &self.request.purpose else {
            return None;
        };
        self.remembers().then(|| match self.request.forwarded {
            true => tr!("ssh-until-locked-covers-forwarded", user = user.clone()),
            false => tr!("ssh-until-locked-covers", user = user.clone()),
        })
    }

    fn decide(&self, agreement: Option<usize>) -> Decision {
        match agreement {
            None => Decision::Deny,
            Some(at) if self.remembers() && (at == 0) == self.remember_first => {
                Decision::UntilLocked
            }
            Some(_) => Decision::Once,
        }
    }

    fn title(&self) -> SharedString {
        let program = program_name(&self.request.client);
        let host = self.request.host.as_ref().and_then(host_name);
        match (&self.request.purpose, host) {
            (Purpose::Login { .. }, Some(host)) => {
                tr!("ssh-title-login", program = program, host = host)
            }
            (Purpose::Login { .. }, None) => tr!("ssh-title-login-unknown", program = program),
            (Purpose::Signature { namespace }, _) if namespace == "git" => {
                tr!("ssh-title-git", program = program)
            }
            (Purpose::Signature { .. }, _) => tr!("ssh-title-file", program = program),
            (Purpose::Other, _) => tr!("ssh-title-other", program = program),
        }
    }

    fn server(&self, cx: &App) -> Option<AnyElement> {
        let Some(host) = &self.request.host else {
            return matches!(self.request.purpose, Purpose::Login { .. })
                .then(|| lines(tr!("ssh-server-untold"), None));
        };
        Some(lines(
            host_name(host).map_or_else(|| tr!("ssh-server-unknown"), SharedString::from),
            Some(mono(host.fingerprint.clone(), cx)),
        ))
    }

    fn warning(&self) -> Option<SharedString> {
        let request = &self.request;
        if request.forwarded {
            let through = request.forwarded_to.as_ref().and_then(host_name);
            return Some(match through {
                Some(host) => tr!("ssh-forwarded-by", host = host),
                None => tr!("ssh-forwarded"),
            });
        }
        request
            .host
            .as_ref()
            .is_some_and(|host| host.names.is_empty())
            .then(|| tr!("ssh-new-server"))
    }
}

impl Ask for Question {
    fn is_gone(&self) -> bool {
        self.reply.is_closed()
    }

    fn card(&self, cx: &App) -> Card {
        let request = &self.request;
        let client = &request.client;
        // The program that asks is mostly `ssh`. Who started it says more.
        let parents: Vec<String> = client.ancestors.iter().take(3).map(name_of).collect();
        let path = client
            .exe()
            .map_or_else(String::new, |exe| exe.display().to_string());
        let program = if parents.is_empty() {
            program_name(client).into()
        } else {
            tr!(
                "ssh-program-from",
                program = program_name(client),
                parents = parents.join(", ")
            )
        };
        let mut rows = vec![
            (
                tr!("ssh-key"),
                lines(
                    request.key_name.clone(),
                    Some(mono(request.key_fingerprint.clone(), cx)),
                ),
            ),
            (tr!("ssh-program"), lines(program, Some(mono(path, cx)))),
        ];
        if let Some(server) = self.server(cx) {
            rows.push((tr!("server"), server));
        }
        match &request.purpose {
            Purpose::Login { user } => rows.push((tr!("ssh-user"), lines(user.clone(), None))),
            Purpose::Signature { namespace } => {
                rows.push((tr!("ssh-namespace"), lines(namespace.clone(), None)));
            }
            Purpose::Other => {}
        }
        if let Some(coverage) = self.coverage() {
            rows.push((tr!("ssh-until-locked"), lines(coverage, None)));
        }
        Card {
            tile: Tile::glyph(Icon::Key, &request.key_name),
            title: self.title(),
            text: None,
            rows,
            warning: self.warning(),
        }
    }

    fn agreements(&self) -> Vec<SharedString> {
        let (once, remember) = (tr!("allow-once"), tr!("allow-until-locked"));
        match (self.remembers(), self.remember_first) {
            (false, _) => vec![once],
            (true, true) => vec![remember, once],
            (true, false) => vec![once, remember],
        }
    }

    fn answer(self: Box<Self>, agreement: Option<usize>, _: &mut App) {
        let decision = self.decide(agreement);
        let _ = self.reply.send(decision);
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use fastwarden_platform::{ClientProcess, ProcessInfo};

    use super::*;

    fn question(purpose: Purpose, rememberable: bool, forwarded: bool) -> Question {
        let (reply, _) = oneshot::channel();
        Question {
            request: SignRequest {
                key_id: String::new(),
                key_name: String::new(),
                key_fingerprint: String::new(),
                client: ClientProcess {
                    process: ProcessInfo {
                        pid: 1,
                        name: String::new(),
                        exe: None,
                    },
                    ancestors: Vec::new(),
                },
                purpose,
                host: None,
                forwarded,
                forwarded_to: None,
                rememberable,
            },
            reply,
            may_remember: true,
            remember_first: false,
        }
    }

    fn login() -> Purpose {
        Purpose::Login { user: "git".into() }
    }

    fn decide(may_remember: bool, remember_first: bool, agreement: Option<usize>) -> Decision {
        let question = Question {
            may_remember,
            remember_first,
            ..question(login(), true, false)
        };
        let count = question.agreements().len();
        assert_eq!(count, if may_remember { 2 } else { 1 });
        question.decide(agreement)
    }

    #[test]
    fn a_button_means_what_it_says() {
        assert_eq!(decide(true, false, None), Decision::Deny);
        assert_eq!(decide(true, false, Some(0)), Decision::Once);
        assert_eq!(decide(true, false, Some(1)), Decision::UntilLocked);
        assert_eq!(decide(true, true, Some(0)), Decision::UntilLocked);
        assert_eq!(decide(true, true, Some(1)), Decision::Once);
        assert_eq!(decide(false, true, Some(0)), Decision::Once);
    }

    #[test]
    fn a_lasting_yes_is_only_offered_with_what_it_covers() {
        for forwarded in [false, true] {
            let question = question(login(), true, forwarded);
            assert_eq!(question.agreements().len(), 2);
            assert!(question.coverage().unwrap().contains("git"));
        }
        for purpose in [
            login(),
            Purpose::Other,
            Purpose::Signature {
                namespace: "git".into(),
            },
        ] {
            let mut question = question(purpose, false, false);
            question.remember_first = true;
            assert_eq!(question.agreements().len(), 1);
            assert_eq!(question.coverage(), None);
            assert_eq!(question.decide(Some(0)), Decision::Once);
        }
    }
}
