//! Unlocking the official Bitwarden browser extension.
//!
//! The browser starts `fastwarden-browser-proxy`, which connects its two pipes to the
//! socket served here. `docs/browser-integration.md` describes the protocol.
//!
//! The protocol encrypts, but proves nothing about who asks. What is known about
//! the browser comes from the kernel, in [`BrowserClient`]. A program that already
//! runs as this user can start the proxy itself, so the app has to ask the user
//! before each unlock.

use std::{io, path::PathBuf, sync::Arc, time::Duration};

use base64::{Engine, prelude::BASE64_STANDARD};
use futures_util::{StreamExt, future::BoxFuture, stream::FuturesUnordered};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::{mpsc, oneshot},
    task::{JoinHandle, JoinSet},
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{ClientProcess, ProcessInfo, process::Peer, socket::PrivateListener};
use session::{Incoming, Session};

mod manifest;
mod session;

pub use manifest::{
    Browser, CHROMIUM_EXTENSIONS, FIREFOX_EXTENSION, ManifestError, ManifestState, Manifests,
};

/// The limit that browsers set for messages to them.
const MAX_MESSAGE: usize = 1024 * 1024;
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONNECTIONS: usize = 32;
/// Questions that one browser may leave open.
const MAX_PENDING: usize = 16;

#[derive(Clone, Debug)]
pub struct BrowserConfig {
    pub socket: PathBuf,
    /// Further sockets, one inside each Flatpak browser: see [`Browser::sandbox_socket`].
    pub sandbox_sockets: Vec<PathBuf>,
    /// The version that the extension is told.
    pub version: String,
    /// Extensions to accept besides the official ones, such as an own build.
    pub extra_extensions: Vec<String>,
}

impl BrowserConfig {
    /// The socket is `$XDG_RUNTIME_DIR/fastwarden/browser.sock`, where the proxy looks.
    pub fn new(version: impl Into<String>) -> io::Result<Self> {
        Ok(Self {
            socket: crate::runtime_dir()?.join("browser.sock"),
            sandbox_sockets: Vec::new(),
            version: version.into(),
            extra_extensions: Vec::new(),
        })
    }
}

/// The browser at the other end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserClient {
    /// The proxy. Its first ancestor is the program that started it.
    pub proxy: ClientProcess,
    /// The id that the browser gave to the proxy.
    pub extension: String,
}

impl BrowserClient {
    /// The program that started the proxy, which is the browser.
    pub fn browser(&self) -> Option<&ProcessInfo> {
        self.proxy.ancestors.first()
    }
}

/// The answer to "can you unlock this account".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum BiometricsStatus {
    Available,
    /// The app has to be unlocked with the master password first.
    UnlockNeeded,
    /// System unlock does not work here, for example without polkit.
    HardwareUnavailable,
    /// The user turned it off, or the account is not in this app.
    NotEnabled,
}

/// A question of the extension. Dropping `reply` answers no. `reply.is_closed()`
/// tells that the browser went away.
#[derive(Debug)]
pub enum BrowserEvent {
    /// Asked often, and dropped by the extension after half a second. Must not
    /// show anything to the user.
    Status {
        client: Arc<BrowserClient>,
        user_id: Uuid,
        reply: oneshot::Sender<BiometricsStatus>,
    },
    /// Answered with the user key in its encoded form, once the user agreed. The
    /// extension waits for a minute.
    Unlock {
        client: Arc<BrowserClient>,
        user_id: Uuid,
        reply: oneshot::Sender<Zeroizing<Vec<u8>>>,
    },
    /// Answered with whether the user proved to be there.
    Authenticate {
        client: Arc<BrowserClient>,
        reply: oneshot::Sender<bool>,
    },
}

/// Serves browsers until it is dropped.
#[derive(Debug)]
pub struct BrowserServer {
    tasks: Vec<JoinHandle<()>>,
}

impl BrowserServer {
    /// Fails if the main socket cannot be served. A sandbox socket that fails is
    /// logged.
    pub async fn start(
        config: BrowserConfig,
    ) -> io::Result<(Self, mpsc::UnboundedReceiver<BrowserEvent>)> {
        let (events, receiver) = mpsc::unbounded_channel();
        let mut listeners = vec![PrivateListener::bind(&config.socket).await?];
        for socket in &config.sandbox_sockets {
            match PrivateListener::bind(socket).await {
                Ok(listener) => listeners.push(listener),
                Err(error) => {
                    tracing::warn!(%error, socket = %socket.display(), "a browser cannot be served")
                }
            }
        }
        let shared = Arc::new(Shared { config, events });
        let tasks = listeners
            .into_iter()
            .map(|listener| tokio::spawn(accept(listener, shared.clone())))
            .collect();
        Ok((Self { tasks }, receiver))
    }
}

impl Drop for BrowserServer {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

struct Shared {
    config: BrowserConfig,
    events: mpsc::UnboundedSender<BrowserEvent>,
}

async fn accept(listener: PrivateListener, shared: Arc<Shared>) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.listener.accept() => match accepted {
                Ok((stream, _)) if connections.len() < MAX_CONNECTIONS => {
                    let shared = shared.clone();
                    connections.spawn(async move {
                        if let Err(error) = serve(stream, &shared).await {
                            tracing::debug!(%error, "a browser connection ended");
                        }
                    });
                }
                Ok(_) => tracing::warn!("too many browser connections"),
                Err(error) => {
                    tracing::warn!(%error, "a browser could not connect");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = connections.join_next() => {}
        }
    }
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// The first message, from the proxy itself.
#[derive(Deserialize)]
struct Hello {
    /// The arguments that the browser started it with.
    fastwarden_proxy_args: Vec<String>,
}

impl Hello {
    /// Chromium passes the origin of the extension first. Firefox passes the path
    /// of the manifest and then the id.
    fn extension(&self) -> Option<&str> {
        let [first, rest @ ..] = self.fastwarden_proxy_args.as_slice() else {
            return None;
        };
        match first.strip_prefix("chrome-extension://") {
            Some(origin) => Some(origin.trim_end_matches('/')),
            None => rest.first().map(String::as_str),
        }
    }
}

async fn serve(stream: UnixStream, shared: &Shared) -> io::Result<()> {
    let peer = Peer::of(&stream)?;
    let proxy = peer.read()?;
    let (mut read, mut write) = stream.into_split();
    let hello = tokio::time::timeout(HELLO_TIMEOUT, read_message(&mut read)).await??;
    let hello: Hello = serde_json::from_slice(&hello.ok_or_else(|| invalid("no greeting"))?)?;
    let extension = hello
        .extension()
        .ok_or_else(|| invalid("no extension id"))?;
    let known = CHROMIUM_EXTENSIONS.contains(&extension)
        || extension == FIREFOX_EXTENSION
        || shared
            .config
            .extra_extensions
            .iter()
            .any(|extra| extra == extension);
    if !known {
        return Err(invalid("not an extension of Bitwarden"));
    }
    let client = Arc::new(BrowserClient {
        proxy,
        extension: extension.to_owned(),
    });
    tracing::debug!(browser = ?client.browser(), extension, "a browser connected");
    // The extension only talks once it has seen this.
    write_message(&mut write, br#"{"command":"connected"}"#).await?;

    // Reading is a task of its own, because a read that select! drops loses bytes.
    let (messages, mut incoming) = mpsc::channel(8);
    let mut reader = JoinSet::new();
    reader.spawn(async move {
        while let Some(message) = read_message(&mut read).await? {
            if messages.send(message).await.is_err() {
                break;
            }
        }
        io::Result::Ok(())
    });
    let mut connection = Connection {
        peer,
        client,
        shared,
        main: Session::default(),
        renderer: Session::default(),
    };
    let mut pending = FuturesUnordered::new();
    loop {
        let outgoing = tokio::select! {
            message = incoming.recv() => {
                let Some(message) = message else { break };
                match connection.receive(&message) {
                    Some(Received::Send(message)) => Some(message),
                    Some(Received::Ask(answer)) if pending.len() < MAX_PENDING => {
                        pending.push(answer);
                        None
                    }
                    Some(Received::Ask(_)) | None => None,
                }
            }
            Some((endpoint, topic, answer)) = pending.next() => connection.encrypt(endpoint, &topic, &answer),
        };
        if let Some(message) = outgoing {
            write_message(&mut write, &message).await?;
        }
    }
    match reader.join_next().await {
        Some(Ok(result)) => result,
        _ => Ok(()),
    }
}

/// One message with its length in front, or `None` at the end.
async fn read_message(stream: &mut (impl AsyncReadExt + Unpin)) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0; 4];
    match stream.read_exact(&mut length).await {
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    };
    let length = u32::from_ne_bytes(length) as usize;
    if length > MAX_MESSAGE {
        return Err(invalid("the message is too long"));
    }
    let mut message = vec![0; length];
    stream.read_exact(&mut message).await?;
    Ok(Some(message))
}

async fn write_message(
    stream: &mut (impl AsyncWriteExt + Unpin),
    message: &[u8],
) -> io::Result<()> {
    let length = u32::try_from(message.len()).map_err(|_| invalid("the message is too long"))?;
    stream.write_all(&length.to_ne_bytes()).await?;
    stream.write_all(message).await?;
    stream.flush().await
}

/// The two parts of the official app that the extension talks to. Each has its
/// own encryption.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Endpoint {
    #[serde(rename = "DesktopMain")]
    Main,
    #[serde(rename = "DesktopRenderer")]
    Renderer,
}

#[derive(Deserialize)]
struct Envelope {
    #[serde(rename = "type")]
    kind: String,
    message: EnvelopeMessage,
}

#[derive(Deserialize)]
struct EnvelopeMessage {
    destination: Endpoint,
    payload: Vec<u8>,
    #[serde(default)]
    topic: Option<String>,
}

const REQUEST_TOPIC: &str = "RpcRequestMessage";

#[derive(Deserialize)]
struct Request {
    request: serde_json::Value,
    request_id: String,
    request_type: String,
    response_topic: String,
}

#[derive(Deserialize)]
struct UserRequest {
    user_id: Uuid,
}

type Answer = (Endpoint, String, Zeroizing<Vec<u8>>);

enum Received {
    /// To write as it is.
    Send(Vec<u8>),
    /// To encrypt once it is there.
    Ask(BoxFuture<'static, Answer>),
}

struct Connection<'a> {
    peer: Peer,
    client: Arc<BrowserClient>,
    shared: &'a Shared,
    main: Session,
    renderer: Session,
}

impl Connection<'_> {
    fn session(&mut self, endpoint: Endpoint) -> &mut Session {
        match endpoint {
            Endpoint::Main => &mut self.main,
            Endpoint::Renderer => &mut self.renderer,
        }
    }

    fn receive(&mut self, message: &[u8]) -> Option<Received> {
        // The extension also has messages that are none of ours.
        let envelope: Envelope = serde_json::from_slice(message).ok()?;
        if envelope.kind != "bitwarden-ipc-message" {
            return None;
        }
        let EnvelopeMessage {
            destination,
            payload,
            topic,
        } = envelope.message;
        match self.session(destination).receive(&payload)? {
            Incoming::Reply(frame) => Some(Received::Send(wrap(destination, None, &frame))),
            Incoming::Message(plaintext) if topic.as_deref() == Some(REQUEST_TOPIC) => {
                self.request(destination, &plaintext).map(Received::Ask)
            }
            Incoming::Message(_) => {
                tracing::debug!(?topic, "a browser message is not supported");
                None
            }
        }
    }

    fn encrypt(&mut self, endpoint: Endpoint, topic: &str, message: &[u8]) -> Option<Vec<u8>> {
        let frame = self.session(endpoint).encrypt(message)?;
        Some(wrap(endpoint, Some(topic), &frame))
    }

    /// The client as it is now, for a question to the user. `None` once the proxy
    /// has exited or became another program.
    fn client_now(&self) -> Option<Arc<BrowserClient>> {
        let proxy = self.peer.read().ok()?;
        (proxy.exe() == self.client.proxy.exe()).then(|| {
            Arc::new(BrowserClient {
                proxy,
                extension: self.client.extension.clone(),
            })
        })
    }

    fn request(&self, endpoint: Endpoint, plaintext: &[u8]) -> Option<BoxFuture<'static, Answer>> {
        let Request {
            request,
            request_id,
            request_type,
            response_topic,
        } = serde_json::from_slice(plaintext).ok()?;
        tracing::debug!(request_type, "a browser asks");
        let client = self.client.clone();
        let client_now = self.client_now();
        let events = self.shared.events.clone();
        let user = || UserRequest::deserialize(&request).map(|request| request.user_id);

        let result: BoxFuture<'static, RpcResult> = match request_type.as_str() {
            "DiscoverRequest" => {
                let version = json!({ "version": self.shared.config.version });
                Box::pin(async { Ok(RpcAnswer::Plain(version)) })
            }
            "GetBiometricsStatus" => match user() {
                Ok(user_id) => Box::pin(async move {
                    let (reply, answer) = oneshot::channel();
                    let _ = events.send(BrowserEvent::Status {
                        client,
                        user_id,
                        reply,
                    });
                    Ok(RpcAnswer::Plain(json!(
                        answer.await.unwrap_or(BiometricsStatus::NotEnabled)
                    )))
                }),
                Err(error) => malformed(&error),
            },
            "UnlockBiometrics" => match user() {
                Ok(user_id) => Box::pin(async move {
                    let Some(client) = client_now else {
                        return Ok(RpcAnswer::UserKey(None));
                    };
                    let (reply, answer) = oneshot::channel();
                    let _ = events.send(BrowserEvent::Unlock {
                        client,
                        user_id,
                        reply,
                    });
                    Ok(RpcAnswer::UserKey(answer.await.ok()))
                }),
                Err(error) => malformed(&error),
            },
            "AuthenticateBiometrics" => Box::pin(async move {
                let Some(client) = client_now else {
                    return Ok(RpcAnswer::Plain(json!(false)));
                };
                let (reply, answer) = oneshot::channel();
                let _ = events.send(BrowserEvent::Authenticate { client, reply });
                Ok(RpcAnswer::Plain(json!(answer.await.unwrap_or(false))))
            }),
            _ => Box::pin(async { Err(json!("NoHandlerFound")) }),
        };
        Some(Box::pin(async move {
            (
                endpoint,
                response_topic,
                encode(&request_id, &request_type, &result.await),
            )
        }))
    }
}

enum RpcAnswer {
    Plain(serde_json::Value),
    UserKey(Option<Zeroizing<Vec<u8>>>),
}

type RpcResult = Result<RpcAnswer, serde_json::Value>;

fn malformed(error: &serde_json::Error) -> BoxFuture<'static, RpcResult> {
    let error = json!({ "RequestDeserialization": error.to_string() });
    Box::pin(async { Err(error) })
}

fn encode(request_id: &str, request_type: &str, result: &RpcResult) -> Zeroizing<Vec<u8>> {
    let tail = json!({ "request_id": request_id, "request_type": request_type }).to_string();
    let head = match result {
        Ok(RpcAnswer::Plain(value)) => Zeroizing::new(json!({ "Ok": value }).to_string()),
        Ok(RpcAnswer::UserKey(None)) => Zeroizing::new(r#"{"Ok":{"user_key":null}}"#.to_owned()),
        // Put together by hand in one buffer, so that no copy of the key is left.
        Ok(RpcAnswer::UserKey(Some(key))) => {
            let mut head = Zeroizing::new(String::with_capacity(key.len() * 2 + 32));
            head.push_str(r#"{"Ok":{"user_key":""#);
            BASE64_STANDARD.encode_string(&**key, &mut head);
            head.push_str("\"}}");
            head
        }
        Err(error) => Zeroizing::new(json!({ "Err": error }).to_string()),
    };
    let mut message = Zeroizing::new(Vec::with_capacity(head.len() + tail.len() + 16));
    message.extend_from_slice(br#"{"result":"#);
    message.extend_from_slice(head.as_bytes());
    message.push(b',');
    message.extend_from_slice(&tail.as_bytes()[1..]);
    message
}

/// Puts a frame into the JSON that the extension reads.
fn wrap(from: Endpoint, topic: Option<&str>, frame: &[u8]) -> Vec<u8> {
    let mut message =
        json!({ "destination": { "BrowserBackground": { "id": "Own" } }, "payload": frame });
    if let Some(topic) = topic {
        message["topic"] = topic.into();
    }
    // A plain message is taken to come from the main process.
    let envelope = match from {
        Endpoint::Main => json!({ "type": "bitwarden-ipc-message", "message": message }),
        Endpoint::Renderer => json!({
            "type": "forwarded-bitwarden-ipc-message", "message": message, "originalSource": "DesktopRenderer"
        }),
    };
    envelope.to_string().into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_extension_id() {
        let id = |args: &[&str]| {
            let hello = Hello {
                fastwarden_proxy_args: args.iter().map(ToString::to_string).collect(),
            };
            hello.extension().map(ToOwned::to_owned)
        };
        assert_eq!(id(&["chrome-extension://abc/"]).as_deref(), Some("abc"));
        assert_eq!(
            id(&["/x/com.8bit.bitwarden.json", FIREFOX_EXTENSION]).as_deref(),
            Some(FIREFOX_EXTENSION)
        );
        assert_eq!(id(&["/x"]), None);
        assert_eq!(id(&[]), None);
    }

    #[test]
    fn a_proxy_that_became_another_program_is_nobody() {
        use std::{
            io::Write,
            process::{Command, Stdio},
            time::Instant,
        };

        let mut child = Command::new("sh")
            .args(["-c", "read line; exec sleep 60"])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let shared = Shared {
            config: BrowserConfig {
                socket: PathBuf::new(),
                sandbox_sockets: Vec::new(),
                version: String::new(),
                extra_extensions: Vec::new(),
            },
            events: mpsc::unbounded_channel().0,
        };
        // Until the child has started `sh` it is still this test.
        let started = Instant::now();
        let ours = std::env::current_exe().ok();
        let proxy = loop {
            let proxy = Peer::of_child(&child).read().unwrap();
            if proxy.exe() != ours.as_ref() {
                break proxy;
            }
            assert!(started.elapsed() < Duration::from_secs(10));
        };
        let connection = Connection {
            peer: Peer::of_child(&child),
            client: Arc::new(BrowserClient {
                proxy,
                extension: FIREFOX_EXTENSION.to_owned(),
            }),
            shared: &shared,
            main: Session::default(),
            renderer: Session::default(),
        };
        assert_eq!(
            connection.client_now().as_deref(),
            Some(&*connection.client)
        );

        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        let started = Instant::now();
        while connection.client_now().is_some() {
            assert!(started.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(5));
        }
        // It is the other program that made the difference, not an exit.
        assert!(connection.peer.read().is_ok());

        child.kill().unwrap();
        child.wait().unwrap();
        assert!(connection.peer.read().is_err());
        assert!(connection.client_now().is_none());
    }

    #[test]
    fn answers_are_json() {
        let answer = |result| -> serde_json::Value {
            serde_json::from_slice(&encode("i\"d", "T", &result)).unwrap()
        };
        assert_eq!(
            answer(Ok(RpcAnswer::UserKey(Some(Zeroizing::new(vec![1, 2, 3]))))),
            json!({ "result": { "Ok": { "user_key": "AQID" } }, "request_id": "i\"d", "request_type": "T" })
        );
        assert_eq!(
            answer(Ok(RpcAnswer::UserKey(None)))["result"],
            json!({ "Ok": { "user_key": null } })
        );
        assert_eq!(
            answer(Err(json!("NoHandlerFound")))["result"],
            json!({ "Err": "NoHandlerFound" })
        );
    }
}
