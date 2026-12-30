//! One Fastwarden per session. A second start tells the first one what to do, and
//! ends. The same socket takes the commands of shortcuts bound in the desktop.

use fastwarden_platform::{
    runtime_dir,
    single_instance::{Command, ControlServer, Instance, Reply, Request},
};
use gpui_kit::*;
use tokio::{runtime::Runtime, sync::mpsc::Receiver};

use crate::{app, quick_access, shell::Shell, system::links};

/// What the first process holds until it ends.
pub struct Role {
    server: ControlServer,
    requests: Receiver<Request>,
}

/// The socket closes when this goes.
struct Kept(#[allow(dead_code)] ControlServer);
impl Global for Kept {}

pub enum Claim {
    First(Role),
    /// Another process runs, and answered.
    Told(Reply),
    /// No socket can be made, for example without `XDG_RUNTIME_DIR`. Fastwarden
    /// still works, on its own.
    Alone,
}

/// The token a launcher gives to the program it starts, so that its window may
/// come to the front.
pub fn activation_token() -> Option<String> {
    std::env::var("XDG_ACTIVATION_TOKEN").ok()
}

/// Becomes the first process, or sends `command` to it. The demo has its own
/// socket, so it never talks to the real one.
pub fn claim(command: &Command, demo: bool, runtime: &Runtime) -> Claim {
    let acquire = || -> std::io::Result<Claim> {
        let dir = runtime_dir()?;
        let dir = if demo { dir.join("demo") } else { dir };
        Ok(match runtime.block_on(Instance::acquire_in(&dir))? {
            Instance::Primary(server, requests) => Claim::First(Role { server, requests }),
            Instance::Secondary(running) => Claim::Told(
                runtime
                    .block_on(running.send(command))
                    .unwrap_or_else(|error| Reply::Failed {
                        message: error.to_string(),
                    }),
            ),
        })
    };
    acquire().unwrap_or_else(|error| {
        tracing::warn!("other processes cannot reach this one: {error}");
        Claim::Alone
    })
}

pub fn listen(role: Role, cx: &mut App) {
    let Role {
        server,
        mut requests,
    } = role;
    cx.set_global(Kept(server));
    cx.spawn(async move |cx| {
        while let Some(request) = requests.recv().await {
            let answer = cx.update(|cx| obey(request.command.clone(), cx));
            let quit = matches!(request.command, Command::Quit);
            cx.spawn(async move |cx| {
                request.reply(answer.await);
                if quit {
                    // Quitting ends the runtime that sends this answer.
                    cx.background_executor()
                        .timer(std::time::Duration::from_millis(50))
                        .await;
                    cx.update(|cx| cx.quit());
                }
            })
            .detach();
        }
    })
    .detach();
}

/// Does what a command says. The answer comes when it is done, so `--lock-all`
/// before a suspend returns with everything locked.
pub fn obey(command: Command, cx: &mut App) -> Task<Reply> {
    let shell = Shell::global(cx);
    let backend = shell.read(cx).backend.clone();
    let run = |call: BoxedCall, cx: &mut App| {
        cx.spawn(async move |_| match call.await {
            Ok(()) => Reply::Done,
            Err(error) => Reply::Failed {
                message: error.to_string(),
            },
        })
    };
    match command {
        Command::Show { activation_token } => {
            app::show_window(activation_token, cx);
            Task::ready(Reply::Done)
        }
        Command::Lock => match shell.read(cx).active().map(|account| account.id) {
            Some(account) => run(Box::pin(async move { backend.lock(account).await }), cx),
            None => Task::ready(Reply::Done),
        },
        Command::LockAll => run(Box::pin(async move { backend.lock_all().await }), cx),
        Command::Sync => run(Box::pin(async move { backend.sync().await }), cx),
        Command::Quit => Task::ready(Reply::Done),
        Command::Status => Task::ready(Reply::Status {
            locked: !shell
                .read(cx)
                .accounts
                .iter()
                .any(|account| account.state == fastwarden_core::LockState::Unlocked),
        }),
        Command::OpenUrl {
            url,
            activation_token,
        } => {
            links::open(url, activation_token, cx);
            Task::ready(Reply::Done)
        }
        Command::QuickAccess { .. } => {
            quick_access::toggle(cx);
            Task::ready(Reply::Done)
        }
        Command::Fill => {
            quick_access::toggle_fill(cx);
            Task::ready(Reply::Done)
        }
    }
}

type BoxedCall = std::pin::Pin<Box<dyn Future<Output = fastwarden_core::Result<()>>>>;
