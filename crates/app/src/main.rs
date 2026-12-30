//! Fastwarden, a password vault for Bitwarden-compatible servers.
//!
//! Where things are:
//! - `app`: the process and its window. `shell`: the state and the routes.
//! - `backend`: the engine or `demo`. `errors`, `format`, `i18n`: texts.
//! - `kit`: the pieces every screen uses. `theme`: colors.
//! - `signin`, `lock`, `vault`, `account_menu`: the screens.
//! - `send`, `transfer` (import and export), `reports`: pages beside the
//!   vault, with `share` for what they have in common.
//! - `editor`, `generator`, `send`, `transfer`, `settings`: the other screens.
//! - `quick_access`, `ssh_prompt`: small windows over other programs.
//! - `system`: the desktop around us. `tray`, `clipboard` are parts of it.
//! - `remote`: one process per session, and commands from outside.

// The derive macros of gpui name it `gpui`.
extern crate gpui_kit as gpui;

mod account_menu;
mod app;
mod backend;
mod clipboard;
#[cfg(feature = "demo")]
mod demo;
mod editor;
mod errors;
mod format;
mod generator;
mod i18n;
mod icons;
mod kit;
mod lock;
mod page_frame;
mod quick_access;
mod remote;
mod reports;
mod root;
mod send;
mod settings;
mod share;
mod shell;
mod signin;
mod ssh_prompt;
mod suggest;
mod system;
mod theme;
mod transfer;
mod tray;
mod vault;

use app::Options;
use backend::Backend;
use fastwarden_platform::single_instance::{Command, Reply};

const HELP: &str = "\
Usage: fastwarden [OPTIONS] [URL]

Starts Fastwarden, or shows the window of the one that runs. A bitwarden:// URL
goes to the sign-in that waits for it.

  --background       Start without a window
  --quick-access     Open the small search window, or close it
  --fill             The same, but Enter types the login into the current window
  --lock             Lock the active account
  --lock-all         Lock every account
  --sync             Fetch the vault from the server now
  --status           Print unlocked, locked or not running
  --quit             End the running Fastwarden
  --theme NAME       Use this theme, whatever the settings say
  --language CODE    en or fr
  --demo [SCENE]     Invented data, in builds with the `demo` feature.
                     SCENE: vault, tour, sign-in, locked, empty, offline, failed,
                     request, policy, limited, no-send
  --items N          With --demo, N more items
  --version
  --help

--lock, --lock-all, --sync and --quit never start Fastwarden. They return when the
running one is done. The exit code is 0 when it worked, 1 when it did not, 2 for
an unknown option, and 3 when --status or --sync finds no running Fastwarden.
";

fn usage(problem: &str) -> ! {
    eprint!("{problem}\n\n{HELP}");
    std::process::exit(2);
}

/// Says how a command to the running Fastwarden went.
fn report(reply: &Reply) -> i32 {
    match reply {
        Reply::Done => 0,
        Reply::Status { locked } => {
            println!("{}", if *locked { "locked" } else { "unlocked" });
            0
        }
        Reply::Failed { message } => {
            eprintln!("fastwarden: {message}");
            1
        }
    }
}

/// A command that needs a running Fastwarden found none.
fn nobody(command: &Command) -> i32 {
    match command {
        // Nothing runs, so nothing is unlocked: what they ask for is true.
        Command::Lock | Command::LockAll | Command::Quit => 0,
        Command::Status => {
            println!("not running");
            3
        }
        _ => {
            eprintln!("fastwarden: not running");
            3
        }
    }
}

fn main() {
    // Before anything secret is in memory. The log starts after it, so that its
    // result can be told.
    let protected = fastwarden_platform::hardening::protect_process();
    format::remember_offset();
    let filter = tracing_subscriber::EnvFilter::try_from_env("FASTWARDEN_LOG")
        .unwrap_or_else(|_| "warn,fastwarden=info".into());
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    match protected {
        Ok(protection) => tracing::debug!("process protection: {protection:?}"),
        Err(error) => tracing::warn!("other programs may read our memory: {error}"),
    }

    let mut options = Options::default();
    let mut command = None;
    #[cfg(feature = "demo")]
    let (mut scene, mut items) = (None, 0);
    let mut arguments = std::env::args().skip(1).peekable();
    while let Some(argument) = arguments.next() {
        let named = match argument.as_str() {
            "--background" => {
                options.background = true;
                continue;
            }
            "--theme" => {
                options.overrides.theme = arguments.next();
                continue;
            }
            "--language" => {
                options.overrides.language = arguments.next();
                continue;
            }
            #[cfg(feature = "demo")]
            "--demo" => {
                let named = arguments.peek().and_then(|name| demo::Scene::named(name));
                if named.is_some() {
                    arguments.next();
                }
                scene = Some(named.unwrap_or_default());
                continue;
            }
            #[cfg(feature = "demo")]
            "--items" => {
                items = arguments
                    .next()
                    .and_then(|count| count.parse().ok())
                    .unwrap_or(0);
                continue;
            }
            "--version" => return println!("fastwarden {}", env!("CARGO_PKG_VERSION")),
            "--help" => return print!("{HELP}"),
            "--quick-access" => Command::QuickAccess {
                activation_token: remote::activation_token(),
            },
            "--fill" => Command::Fill,
            "--lock" => Command::Lock,
            "--lock-all" => Command::LockAll,
            "--sync" => Command::Sync,
            "--status" => Command::Status,
            "--quit" => Command::Quit,
            url if url.starts_with(system::links::SCHEME) => Command::OpenUrl {
                url: argument,
                activation_token: remote::activation_token(),
            },
            // Not repeated: it may be a link with a code in it.
            other if !other.starts_with("--") => usage("fastwarden opens only bitwarden:// links"),
            other => usage(&format!("unknown option {other}")),
        };
        if command.replace(named).is_some() {
            usage("one command at a time");
        }
    }

    #[cfg(feature = "demo")]
    let demo = scene.is_some();
    #[cfg(not(feature = "demo"))]
    let demo = false;
    options.demo = demo;
    let runtime = match system::start_runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("fastwarden: no threads to work with: {error}");
            std::process::exit(1);
        }
    };
    // These two start Fastwarden when it does not run. The others do not.
    let starts = matches!(
        command,
        None | Some(Command::QuickAccess { .. } | Command::Fill | Command::OpenUrl { .. })
    );
    let told = match (&command, options.background) {
        (Some(command), _) => command.clone(),
        // Asks nothing of the running one.
        (None, true) => Command::Status,
        (None, false) => Command::Show {
            activation_token: remote::activation_token(),
        },
    };
    let role = match remote::claim(&told, demo, &runtime) {
        remote::Claim::Told(_) if command.is_none() && options.background => return,
        remote::Claim::Told(reply) => std::process::exit(report(&reply)),
        remote::Claim::First(_) | remote::Claim::Alone if !starts => {
            std::process::exit(nobody(&told))
        }
        remote::Claim::First(role) => Some(role),
        remote::Claim::Alone => None,
    };
    // Quick access comes without the vault window. A link shows it itself.
    options.background |= command.is_some();
    options.first = command;

    app::run(options, role, move || {
        #[cfg(feature = "demo")]
        if let Some(scene) = scene {
            return match scene {
                demo::Scene::Failed => Backend::Failed(fastwarden_core::Error::Storage(
                    "vault.json: permission denied".into(),
                )),
                scene => Backend::Demo(demo::Demo::new(scene, items)),
            };
        }
        fastwarden_core::Engine::open(fastwarden_core::Engine::default_paths())
            .map_or_else(Backend::Failed, Backend::Engine)
    });
    // What still runs on it, such as clearing the clipboard, has ended by now.
    runtime.shutdown_timeout(std::time::Duration::from_millis(500));
}
