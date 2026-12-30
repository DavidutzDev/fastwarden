//! The SSH agent: which socket it serves, which keys it has, and who answers.

use std::{
    path::PathBuf,
    sync::{Arc, Weak},
    time::Duration,
};

use fastwarden_core::{
    AccountId, LockState, SshPrompt,
    model::{CipherData, Vault},
};
use fastwarden_platform::{
    ClientProcess,
    ssh_agent::{
        AgentConfig, AgentEvent, AgentKey, Decision, SignRequest, SshAgent, approver_channel,
        bitwarden_socket,
    },
};
use gpui_kit::*;
use tokio::sync::oneshot;

use super::{
    local::{Local, SshSocket},
    on_runtime, program_name,
};
use crate::{
    app,
    shell::Shell,
    ssh_prompt::{self, Question},
};

/// `ssh` waits this long for the user to unlock.
const UNLOCK_TIME: Duration = Duration::from_secs(60);

/// Turns the agent on at this path, whatever the settings say. The home-manager
/// module sets it.
const SOCKET_VARIABLE: &str = "FASTWARDEN_SSH_SOCKET";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    Off,
    Starting,
    Running,
    /// Another agent serves the socket, most likely the official app.
    Taken,
    Failed(SharedString),
}

struct Key {
    account: AccountId,
    key: AgentKey,
    /// The item asks for the master password, so its use is never remembered
    /// and never silent.
    careful: bool,
}

/// A program that waits for an unlocked vault.
struct Waiting {
    number: usize,
    program: SharedString,
    release: oneshot::Sender<()>,
}

pub struct Agent {
    shell: Entity<Shell>,
    local: Entity<Local>,
    demo: bool,
    socket: Option<PathBuf>,
    status: Status,
    running: Option<SshAgent>,
    /// Grows with every start, so that a slow one does not replace a newer one.
    start: usize,
    keys: Vec<Key>,
    /// The vaults `keys` come from. Weak, or a locked vault would stay in memory.
    vaults: Vec<(AccountId, Weak<Vault>)>,
    load: usize,
    prompt: SshPrompt,
    waiting: Vec<Waiting>,
    asked: usize,
    /// The window only opened for a waiting program, and closes after.
    close_after: bool,
    _subscriptions: [Subscription; 2],
}

impl Agent {
    pub fn new(local: Entity<Local>, demo: bool, cx: &mut Context<Self>) -> Self {
        let shell = Shell::global(cx);
        let mut agent = Self {
            _subscriptions: [
                cx.observe(&shell, |this, _, cx| this.follow(cx)),
                cx.observe(&local, |this, _, cx| this.follow(cx)),
            ],
            prompt: shell.read(cx).settings.ssh_prompt,
            shell,
            local,
            demo,
            socket: None,
            status: Status::Off,
            running: None,
            start: 0,
            keys: Vec::new(),
            vaults: Vec::new(),
            load: 0,
            waiting: Vec::new(),
            asked: 0,
            close_after: false,
        };
        agent.follow(cx);
        agent
    }

    pub fn status(&self) -> &Status {
        &self.status
    }

    /// How many keys programs can use now.
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// The path in `FASTWARDEN_SSH_SOCKET`, which wins over the settings.
    pub fn forced_socket() -> Option<PathBuf> {
        std::env::var_os(SOCKET_VARIABLE)
            .filter(|path| !path.is_empty())
            .map(PathBuf::from)
    }

    /// Where the agent listens, or would.
    pub fn socket_path(&self, cx: &App) -> Option<PathBuf> {
        Self::forced_socket().or_else(|| match self.local.read(cx).get().ssh_socket {
            // The demo never takes a path that real programs use.
            _ if self.demo => Some(
                fastwarden_platform::runtime_dir()
                    .ok()?
                    .join("demo/ssh-agent.sock"),
            ),
            SshSocket::Own => fastwarden_platform::ssh_agent::default_socket().ok(),
            SshSocket::Bitwarden => bitwarden_socket(),
        })
    }

    /// The program that waits for the vault to be unlocked, for the lock screen.
    pub fn waiting_program(&self) -> Option<SharedString> {
        self.waiting.last().map(|waiting| waiting.program.clone())
    }

    /// Tries the socket again, after the other agent was closed.
    pub fn retry(&mut self, cx: &mut Context<Self>) {
        self.stop();
        self.follow(cx);
    }

    fn stop(&mut self) {
        self.start += 1;
        self.running = None;
        self.socket = None;
        self.status = Status::Off;
    }

    /// Brings the agent in line with the settings and the accounts.
    fn follow(&mut self, cx: &mut Context<Self>) {
        let settings = &self.shell.read(cx).settings;
        let (on, prompt) = (settings.ssh_agent, settings.ssh_prompt);
        let on = on || Self::forced_socket().is_some();
        let wanted = on.then(|| self.socket_path(cx)).flatten();
        if wanted != self.socket {
            self.stop();
            if let Some(socket) = wanted {
                self.serve(socket, cx);
            }
            cx.notify();
        }
        if prompt != self.prompt {
            self.prompt = prompt;
            if let Some(agent) = &self.running {
                agent.forget_approvals();
            }
        }
        self.read_keys(cx);
    }

    fn serve(&mut self, socket: PathBuf, cx: &mut Context<Self>) {
        self.socket = Some(socket.clone());
        self.status = Status::Starting;
        let start = self.start;
        cx.spawn(async move |this, cx| {
            let (approver, mut events) = approver_channel();
            let started =
                on_runtime(SshAgent::start(AgentConfig::new(socket.clone()), approver)).await;
            let current = this.update(cx, |this, cx| {
                if this.start != start {
                    return false;
                }
                cx.notify();
                match started {
                    Ok(agent) => {
                        tracing::info!("the SSH agent listens at {}", socket.display());
                        this.running = Some(agent);
                        this.status = Status::Running;
                        this.hand_over(cx);
                        true
                    }
                    Err(error) => {
                        tracing::warn!("no SSH agent at {}: {error}", socket.display());
                        this.status = if error.kind() == std::io::ErrorKind::AddrInUse {
                            Status::Taken
                        } else {
                            Status::Failed(error.to_string().into())
                        };
                        false
                    }
                }
            });
            if !current.unwrap_or(false) {
                return;
            }
            while let Some(event) = events.recv().await {
                let handled = this.update(cx, |this, cx| match event {
                    AgentEvent::Approve { request, reply } => this.approve(*request, reply, cx),
                    AgentEvent::Unlock { client, reply } => this.wait(&client, reply, cx),
                });
                if handled.is_err() {
                    return;
                }
            }
        })
        .detach();
    }

    /// Reads the keys of the unlocked accounts, when one of the vaults is new.
    fn read_keys(&mut self, cx: &mut Context<Self>) {
        let shell = self.shell.read(cx);
        let open: Vec<(AccountId, Arc<Vault>)> = if self.socket.is_some() {
            shell
                .accounts
                .iter()
                .filter(|account| account.state == LockState::Unlocked)
                .filter_map(|account| Some((account.id, shell.backend.vault_of(account.id)?)))
                .collect()
        } else {
            Vec::new()
        };
        let known = |(id, vault): &(AccountId, Arc<Vault>)| {
            self.vaults
                .iter()
                .any(|(other, weak)| other == id && weak.as_ptr() == Arc::as_ptr(vault))
        };
        if open.len() == self.vaults.len() && open.iter().all(known) {
            return;
        }
        let gone = self
            .vaults
            .iter()
            .any(|(id, _)| !open.iter().any(|(other, _)| other == id));
        self.vaults = open
            .iter()
            .map(|(id, vault)| (*id, Arc::downgrade(vault)))
            .collect();
        self.load += 1;
        if gone {
            // At once. Reading the others again takes a moment.
            self.keys
                .retain(|key| open.iter().any(|(id, _)| *id == key.account));
            self.hand_over(cx);
            if let Some(agent) = &self.running {
                agent.forget_approvals();
            }
        }
        if open.is_empty() {
            return cx.notify();
        }
        let load = self.load;
        cx.spawn(async move |this, cx| {
            let keys = cx.background_spawn(async move { keys_of(&open) }).await;
            let _ = this.update(cx, |this, cx| {
                if this.load == load {
                    this.keys = keys;
                    this.hand_over(cx);
                    this.release(cx);
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn hand_over(&self, cx: &App) {
        let Some(agent) = &self.running else { return };
        let states: Vec<_> = self
            .shell
            .read(cx)
            .accounts
            .iter()
            .map(|account| account.state)
            .collect();
        // Without a locked account there is nothing to unlock: a program that asks
        // gets an empty list instead of a sign-in screen.
        let locked = states.contains(&LockState::Locked) && !states.contains(&LockState::Unlocked);
        agent.set_keys(
            self.keys.iter().map(|key| key.key.clone()).collect(),
            locked,
        );
    }

    fn approve(
        &mut self,
        request: SignRequest,
        reply: oneshot::Sender<Decision>,
        cx: &mut Context<Self>,
    ) {
        let careful = self
            .keys
            .iter()
            .any(|key| key.careful && key.key.id() == request.key_id);
        // "Never ask" is about programs here. Another computer always asks.
        if self.prompt == SshPrompt::Never && !request.forwarded && !careful {
            let _ = reply.send(Decision::Once);
            return;
        }
        ssh_prompt::ask(
            Question {
                request,
                reply,
                may_remember: !careful,
                remember_first: self.prompt == SshPrompt::UntilLocked && !careful,
            },
            cx,
        );
    }

    /// Opens the lock screen and holds `client` until the vault is open.
    fn wait(
        &mut self,
        client: &ClientProcess,
        mut reply: oneshot::Sender<bool>,
        cx: &mut Context<Self>,
    ) {
        self.asked += 1;
        let number = self.asked;
        let (release, released) = oneshot::channel();
        if self.waiting.is_empty() {
            self.close_after = !app::has_window(cx);
        }
        self.waiting.push(Waiting {
            number,
            program: program_name(client).into(),
            release,
        });
        cx.defer(|cx| app::show_window(None, cx));
        cx.notify();
        cx.spawn(async move |this, cx| {
            on_runtime(async move {
                let unlocked = tokio::select! {
                    released = released => released.is_ok(),
                    () = tokio::time::sleep(UNLOCK_TIME) => false,
                    () = reply.closed() => false,
                };
                let _ = reply.send(unlocked);
            })
            .await;
            let _ = this.update(cx, |this, cx| {
                this.waiting.retain(|waiting| waiting.number != number);
                cx.notify();
            });
        })
        .detach();
    }

    fn release(&mut self, cx: &mut Context<Self>) {
        if self.waiting.is_empty() {
            return;
        }
        for waiting in self.waiting.drain(..) {
            let _ = waiting.release.send(());
        }
        if std::mem::take(&mut self.close_after) && self.shell.read(cx).settings.run_in_background {
            app::with_window(cx, app::close_window);
        }
    }
}

/// Items that hold no usable key are left out: one broken key must not take the
/// others away.
fn keys_of(vaults: &[(AccountId, Arc<Vault>)]) -> Vec<Key> {
    let mut keys: Vec<Key> = Vec::new();
    for (account, vault) in vaults {
        for cipher in &vault.ciphers {
            let (Some(id), CipherData::SshKey(ssh)) = (cipher.id, &cipher.data) else {
                continue;
            };
            if cipher.broken || cipher.is_deleted() || cipher.is_archived() {
                continue;
            }
            match AgentKey::new(id.to_string(), cipher.name.as_str(), &ssh.private_key) {
                // Two accounts can hold the same key.
                Ok(key)
                    if keys
                        .iter()
                        .any(|k| k.key.fingerprint() == key.fingerprint()) => {}
                Ok(key) => keys.push(Key {
                    account: *account,
                    key,
                    careful: cipher.reprompt,
                }),
                Err(error) => tracing::warn!("the SSH key of item {id} is not served: {error}"),
            }
        }
    }
    keys
}

/// What a program finds behind the socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub keys: usize,
    /// Whether ssh, as the user configured it, asks this socket. `None` without
    /// an ssh to ask.
    pub used_by_ssh: Option<bool>,
}

/// Asks the socket for its keys as ssh does, and ssh which socket it uses.
pub async fn test(path: PathBuf) -> std::io::Result<Answer> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    const REQUEST_IDENTITIES: u8 = 11;
    const IDENTITIES_ANSWER: u8 = 12;
    let ask = async {
        let mut stream = tokio::net::UnixStream::connect(&path).await?;
        stream.write_all(&[0, 0, 0, 1, REQUEST_IDENTITIES]).await?;
        // The length of the answer, its kind, and the number of keys.
        stream.read_u32().await?;
        if stream.read_u8().await? != IDENTITIES_ANSWER {
            return Err(std::io::ErrorKind::InvalidData.into());
        }
        Ok::<_, std::io::Error>(stream.read_u32().await? as usize)
    };
    let keys = tokio::time::timeout(Duration::from_secs(5), ask)
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
    // `-G` prints the configuration for a host and connects to nothing.
    let configured = tokio::process::Command::new("ssh")
        .args(["-G", "fastwarden.invalid"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output();
    let used_by_ssh = match tokio::time::timeout(Duration::from_secs(5), configured).await {
        Ok(Ok(output)) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout);
            let variable = std::env::var("SSH_AUTH_SOCK").ok();
            Some(agent_of(&text, variable, |name| std::env::var(name).ok()) == Some(path))
        }
        _ => None,
    };
    Ok(Answer { keys, used_by_ssh })
}

/// The socket in the output of `ssh -G`.
fn agent_of(
    config: &str,
    variable: Option<String>,
    lookup: impl Fn(&str) -> Option<String>,
) -> Option<PathBuf> {
    let agent = config
        .lines()
        .find_map(|line| line.strip_prefix("identityagent "))
        .unwrap_or("SSH_AUTH_SOCK")
        .trim_matches('"');
    match agent {
        "none" => None,
        "SSH_AUTH_SOCK" => variable.map(PathBuf::from),
        path => {
            if let Some(rest) = path.strip_prefix("~/") {
                return Some(PathBuf::from(lookup("HOME")?).join(rest));
            }
            if let Some(rest) = path.strip_prefix("${")
                && let Some((name, rest)) = rest.split_once('}')
            {
                return Some(PathBuf::from(lookup(name)? + rest));
            }
            if let Some(name) = path.strip_prefix('$') {
                return lookup(name).map(PathBuf::from);
            }
            Some(path.into())
        }
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use super::*;

    #[test]
    fn ssh_tells_its_agent_in_many_ways() {
        let read = |config: &str| {
            agent_of(config, Some("/env".into()), |name| {
                Some(format!("/{}", name.to_lowercase()))
            })
        };
        assert_eq!(read("user a\nport 22"), Some("/env".into()));
        assert_eq!(read("identityagent SSH_AUTH_SOCK"), Some("/env".into()));
        assert_eq!(read("identityagent none"), None);
        assert_eq!(read("identityagent ~/a.sock"), Some("/home/a.sock".into()));
        assert_eq!(
            read("identityagent ${XDG_RUNTIME_DIR}/b"),
            Some("/xdg_runtime_dir/b".into())
        );
        assert_eq!(read("identityagent /c"), Some("/c".into()));
    }
}
