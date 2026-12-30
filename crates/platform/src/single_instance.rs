//! One running Fastwarden, and a socket to tell it what to do.
//!
//! The socket takes commands. It never gives out anything from the vault.

use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::Duration,
};

use rustix::fs::{FlockOperation, flock};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

use crate::{ClientProcess, socket::PrivateListener};

/// A command is a short line. A URL is the longest part of one.
const MAX_LINE: u64 = 16 * 1024;
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

/// What the running instance can be told.
///
/// `activation_token` is the `XDG_ACTIVATION_TOKEN` of the caller. A Wayland
/// compositor only lets a window come to the front with one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "kebab-case")]
pub enum Command {
    Show {
        #[serde(default)]
        activation_token: Option<String>,
    },
    Lock,
    LockAll,
    Sync,
    Quit,
    OpenUrl {
        url: String,
        #[serde(default)]
        activation_token: Option<String>,
    },
    QuickAccess {
        #[serde(default)]
        activation_token: Option<String>,
    },
    /// Quick access that types into the window which has the focus.
    Fill,
    Status,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reply {
    Done,
    Status { locked: bool },
    Failed { message: String },
}

/// A command from another process. Dropping it without an answer reports a failure.
#[derive(Debug)]
pub struct Request {
    pub command: Command,
    pub client: ClientProcess,
    reply: oneshot::Sender<Reply>,
}

impl Request {
    pub fn reply(self, reply: Reply) {
        let _ = self.reply.send(reply);
    }
}

/// Which instance this process is.
#[derive(Debug)]
pub enum Instance {
    /// The first one. Commands of later ones arrive on the receiver.
    Primary(ControlServer, mpsc::Receiver<Request>),
    /// Another process runs already.
    Secondary(ControlClient),
}

impl Instance {
    /// Uses `$XDG_RUNTIME_DIR/fastwarden/control.sock`.
    pub async fn acquire() -> io::Result<Self> {
        Self::acquire_in(&crate::runtime_dir()?).await
    }

    /// Uses `control.sock` in `dir`.
    pub async fn acquire_in(dir: &Path) -> io::Result<Self> {
        let socket = dir.join("control.sock");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(dir.join("control.lock"))?;
        // The lock, not the socket, decides. It cannot be stale, and two processes
        // that start together cannot both get it.
        match flock(&lock, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {}
            Err(rustix::io::Errno::WOULDBLOCK) => {
                return Ok(Self::Secondary(ControlClient { socket }));
            }
            Err(e) => return Err(e.into()),
        }
        let listener = PrivateListener::bind(&socket).await?;
        let (sender, receiver) = mpsc::channel(8);
        let task = tokio::spawn(serve(listener, sender));
        Ok(Self::Primary(ControlServer { lock, task }, receiver))
    }
}

/// Keeps the role of the first instance until it is dropped.
#[derive(Debug)]
pub struct ControlServer {
    lock: File,
    task: JoinHandle<()>,
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.task.abort();
        // Closing the file is not enough while a child process that is just being
        // started still has a copy of it.
        let _ = flock(&self.lock, FlockOperation::Unlock);
    }
}

async fn serve(listener: PrivateListener, sender: mpsc::Sender<Request>) {
    loop {
        match listener.listener.accept().await {
            Ok((stream, _)) => {
                let sender = sender.clone();
                tokio::spawn(async move {
                    if let Err(error) = answer(stream, sender).await {
                        tracing::warn!(%error, "a control command failed");
                    }
                });
            }
            Err(error) => {
                tracing::warn!(%error, "the control socket could not accept a client");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn answer(mut stream: UnixStream, sender: mpsc::Sender<Request>) -> io::Result<()> {
    let client = ClientProcess::of_peer(&stream)?;
    let (input, mut output) = stream.split();
    let mut line = String::new();
    let mut input = BufReader::new(input.take(MAX_LINE));
    tokio::time::timeout(REPLY_TIMEOUT, input.read_line(&mut line))
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
    let reply = match serde_json::from_str(&line) {
        Ok(command) => {
            let (reply, answer) = oneshot::channel();
            let _ = sender
                .send(Request {
                    command,
                    client,
                    reply,
                })
                .await;
            answer.await.unwrap_or_else(|_| Reply::Failed {
                message: "Fastwarden did not answer".into(),
            })
        }
        Err(_) => Reply::Failed {
            message: "unknown command".into(),
        },
    };
    let mut text = serde_json::to_string(&reply)?;
    text.push('\n');
    output.write_all(text.as_bytes()).await
}

/// Talks to the running instance.
#[derive(Clone, Debug)]
pub struct ControlClient {
    socket: PathBuf,
}

impl ControlClient {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    pub async fn send(&self, command: &Command) -> io::Result<Reply> {
        let mut text = serde_json::to_string(command)?;
        text.push('\n');
        let exchange = async {
            let mut stream = self.connect().await?;
            stream.write_all(text.as_bytes()).await?;
            let mut line = String::new();
            BufReader::new(stream.take(MAX_LINE))
                .read_line(&mut line)
                .await?;
            Ok(serde_json::from_str(&line)?)
        };
        tokio::time::timeout(REPLY_TIMEOUT, exchange)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    /// The first instance holds the lock a moment before it listens.
    async fn connect(&self) -> io::Result<UnixStream> {
        let mut tries = 0;
        loop {
            match UnixStream::connect(&self.socket).await {
                Err(e)
                    if tries < 20
                        && matches!(
                            e.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                        ) =>
                {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                result => return result,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_second_instance_talks_to_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let Instance::Primary(server, mut requests) =
            Instance::acquire_in(dir.path()).await.unwrap()
        else {
            panic!("nobody else runs");
        };
        let Instance::Secondary(client) = Instance::acquire_in(dir.path()).await.unwrap() else {
            panic!("the first one runs");
        };
        tokio::spawn(async move {
            while let Some(request) = requests.recv().await {
                let reply = match &request.command {
                    Command::Status => Reply::Status { locked: true },
                    Command::OpenUrl { url, .. } if url == "bitwarden://x" => Reply::Done,
                    // Dropped without an answer.
                    _ => continue,
                };
                assert_eq!(request.client.process.pid, std::process::id().cast_signed());
                request.reply(reply);
            }
        });
        assert_eq!(
            client.send(&Command::Status).await.unwrap(),
            Reply::Status { locked: true }
        );
        let url = Command::OpenUrl {
            url: "bitwarden://x".into(),
            activation_token: None,
        };
        assert_eq!(client.send(&url).await.unwrap(), Reply::Done);
        assert!(matches!(
            client.send(&Command::Quit).await.unwrap(),
            Reply::Failed { .. }
        ));

        drop(server);
        tokio::task::yield_now().await;
        assert!(matches!(
            Instance::acquire_in(dir.path()).await.unwrap(),
            Instance::Primary(..)
        ));
    }

    #[tokio::test]
    async fn garbage_is_answered_with_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let _server = Instance::acquire_in(dir.path()).await.unwrap();
        let mut stream = UnixStream::connect(dir.path().join("control.sock"))
            .await
            .unwrap();
        stream
            .write_all(b"{\"command\":\"dump-keys\"}\n")
            .await
            .unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        assert!(answer.contains("unknown command"), "{answer}");
    }
}
