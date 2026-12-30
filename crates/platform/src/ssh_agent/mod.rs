//! An SSH agent that asks before it signs.
//!
//! The agent serves keys the app gives it with [`SshAgent::set_keys`]. Clients
//! cannot add or remove keys: those requests are refused, and the connection
//! stays usable. Every signature goes to an [`Approver`].

use std::{
    collections::HashSet,
    fmt, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use futures_util::future::BoxFuture;
use signature::Signer;
use ssh_key::{Algorithm, HashAlg, PrivateKey, encoding::Encode, private::KeypairData};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixStream, unix::OwnedReadHalf},
    sync::{Semaphore, mpsc, oneshot, watch},
    task::JoinHandle,
};
use zeroize::Zeroizing;

mod request;
mod wire;

use request::{Binding, describe_host, parse};
pub use request::{Host, Purpose};
use wire::{Reader, Writer};

use crate::{ClientProcess, process::Peer, socket::PrivateListener};

/// Same limit as OpenSSH's agent.
const MAX_MESSAGE: usize = 256 * 1024;
const MAX_CLIENTS: usize = 64;
/// Same limit as OpenSSH's agent.
const MAX_BINDINGS: usize = 16;
/// How long the app may take to hand over keys after it agreed to unlock.
const KEYS_AFTER_UNLOCK: Duration = Duration::from_secs(10);

/// `$XDG_RUNTIME_DIR/fastwarden/ssh-agent.sock`.
pub fn default_socket() -> io::Result<PathBuf> {
    Ok(crate::runtime_dir()?.join("ssh-agent.sock"))
}

/// The path of the official Bitwarden desktop app, for setups that already
/// point `SSH_AUTH_SOCK` there. `None` without a home directory.
pub fn bitwarden_socket() -> Option<PathBuf> {
    std::env::home_dir().map(|home| home.join(".bitwarden-ssh-agent.sock"))
}

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("the private key cannot be read")]
    Unreadable,
    #[error("the private key is protected with a passphrase")]
    Encrypted,
    #[error("keys of type {0} are not supported")]
    Unsupported(String),
}

/// A private key the agent may sign with. Wiped when the last copy goes away.
#[derive(Clone)]
pub struct AgentKey {
    id: String,
    name: String,
    blob: Arc<[u8]>,
    private: Arc<PrivateKey>,
}

impl AgentKey {
    /// `id` identifies the vault item, `name` is shown to people and to
    /// `ssh-add -l`, `openssh` is the text of an OpenSSH private key.
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        openssh: &str,
    ) -> Result<Self, KeyError> {
        let private = PrivateKey::from_openssh(openssh.trim()).map_err(|_| KeyError::Unreadable)?;
        if private.is_encrypted() {
            return Err(KeyError::Encrypted);
        }
        if !matches!(
            private.key_data(),
            KeypairData::Ed25519(_) | KeypairData::Rsa(_) | KeypairData::Ecdsa(_)
        ) {
            return Err(KeyError::Unsupported(private.algorithm().to_string()));
        }
        let blob = private
            .public_key()
            .to_bytes()
            .map_err(|_| KeyError::Unreadable)?;
        Ok(Self {
            id: id.into(),
            name: name.into(),
            blob: blob.into(),
            private: Arc::new(private),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// `SHA256:...`, as `ssh-add -l` prints it.
    pub fn fingerprint(&self) -> String {
        self.private.fingerprint(HashAlg::Sha256).to_string()
    }

    /// `None` when the client insists on SHA-1 or signing fails.
    fn sign(&self, data: &[u8], flags: u32) -> Option<Vec<u8>> {
        let signature = match self.private.key_data() {
            KeypairData::Rsa(rsa) => {
                let hash = if flags & wire::FLAG_RSA_SHA2_512 != 0 {
                    HashAlg::Sha512
                } else if flags & wire::FLAG_RSA_SHA2_256 != 0 {
                    HashAlg::Sha256
                } else {
                    tracing::warn!("refused an RSA signature with SHA-1");
                    return None;
                };
                (rsa, Some(hash)).try_sign(data).ok()?
            }
            other => other.try_sign(data).ok()?,
        };
        debug_assert_ne!(signature.algorithm(), Algorithm::Rsa { hash: None });
        signature.encode_vec().ok()
    }
}

impl fmt::Debug for AgentKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AgentKey")
            .field("id", &self.id)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

/// A signature someone has to agree to.
#[derive(Clone, Debug)]
pub struct SignRequest {
    pub key_id: String,
    pub key_name: String,
    pub key_fingerprint: String,
    pub client: ClientProcess,
    pub purpose: Purpose,
    /// The server a login goes to, when the client proved it.
    pub host: Option<Host>,
    /// The request comes from another machine, over a forwarded agent.
    /// `client` is then the local `ssh`, not the program that asks.
    pub forwarded: bool,
    /// The server the agent is forwarded to, when the client proved it.
    pub forwarded_to: Option<Host>,
    /// Whether [`Decision::UntilLocked`] would be remembered. Only for a login
    /// to a server that proved its key: that is what the answer is tied to.
    pub rememberable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Deny,
    /// Sign this once.
    Once,
    /// Sign, and do not ask again until [`SshAgent::forget_approvals`] when the
    /// same program logs in to the same server as the same user with this key,
    /// over the same forwarding servers. The same as `Once` for a request that
    /// is not [`SignRequest::rememberable`].
    UntilLocked,
}

/// Decides about signatures. A returned future is dropped when the client goes
/// away, which is the time to close a prompt.
pub trait Approver: Send + Sync + 'static {
    fn approve(&self, request: SignRequest) -> BoxFuture<'_, Decision>;

    /// A client wants keys while the vault is locked. Answer true once the vault
    /// is unlocked and [`SshAgent::set_keys`] was called.
    fn unlock(&self, client: ClientProcess) -> BoxFuture<'_, bool>;
}

/// [`Approver`] as a channel. The reply channel closes when the client goes away.
#[derive(Debug)]
pub enum AgentEvent {
    Approve {
        request: Box<SignRequest>,
        reply: oneshot::Sender<Decision>,
    },
    Unlock {
        client: ClientProcess,
        reply: oneshot::Sender<bool>,
    },
}

/// An [`Approver`] that sends every question to the returned receiver. A question
/// whose reply is dropped is refused.
pub fn approver_channel() -> (impl Approver, mpsc::Receiver<AgentEvent>) {
    let (sender, receiver) = mpsc::channel(16);
    (ChannelApprover(sender), receiver)
}

struct ChannelApprover(mpsc::Sender<AgentEvent>);

impl Approver for ChannelApprover {
    fn approve(&self, request: SignRequest) -> BoxFuture<'_, Decision> {
        Box::pin(async move {
            let (reply, answer) = oneshot::channel();
            let _ = self
                .0
                .send(AgentEvent::Approve {
                    request: Box::new(request),
                    reply,
                })
                .await;
            answer.await.unwrap_or(Decision::Deny)
        })
    }

    fn unlock(&self, client: ClientProcess) -> BoxFuture<'_, bool> {
        Box::pin(async move {
            let (reply, answer) = oneshot::channel();
            let _ = self.0.send(AgentEvent::Unlock { client, reply }).await;
            answer.await.unwrap_or(false)
        })
    }
}

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub socket: PathBuf,
    /// Files that give server keys their names.
    pub known_hosts: Vec<PathBuf>,
}

impl AgentConfig {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        let mut known_hosts = vec![PathBuf::from("/etc/ssh/ssh_known_hosts")];
        known_hosts.extend(std::env::home_dir().map(|home| home.join(".ssh/known_hosts")));
        Self {
            socket: socket.into(),
            known_hosts,
        }
    }
}

/// A running agent. Dropping it closes the socket and every connection.
#[derive(Debug)]
pub struct SshAgent {
    shared: Arc<Shared>,
    socket: PathBuf,
    task: JoinHandle<()>,
}

impl SshAgent {
    /// Starts serving, locked and without keys. Fails with `AddrInUse` when
    /// another agent serves the socket.
    pub async fn start(config: AgentConfig, approver: impl Approver) -> io::Result<Self> {
        let listener = PrivateListener::bind(&config.socket).await?;
        let shared = Arc::new(Shared {
            approver: Box::new(approver),
            known_hosts: config.known_hosts,
            keys: watch::channel(Keys {
                list: Vec::new(),
                locked: true,
            })
            .0,
            approved: Mutex::default(),
            unlocking: tokio::sync::Mutex::default(),
        });
        let task = tokio::spawn(serve(listener, shared.clone()));
        Ok(Self {
            shared,
            socket: config.socket,
            task,
        })
    }

    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Replaces the keys. With `locked`, clients that ask for keys first cause an
    /// [`Approver::unlock`], and every remembered approval is dropped.
    pub fn set_keys(&self, keys: Vec<AgentKey>, locked: bool) {
        self.shared.keys.send_replace(Keys { list: keys, locked });
        // After the switch, so an answer that arrives right now is dropped too.
        if locked {
            self.forget_approvals();
        }
    }

    /// Asks again for everything that was approved [`Decision::UntilLocked`].
    pub fn forget_approvals(&self) {
        lock(&self.shared.approved).clear();
    }
}

impl Drop for SshAgent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Keys {
    list: Vec<AgentKey>,
    locked: bool,
}

/// Everything that has to be the same for a remembered answer to count.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Approval {
    key: String,
    program: PathBuf,
    purpose: Purpose,
    /// The key of the server, from the proof that it holds it.
    host_key: Vec<u8>,
    /// The keys of the servers that forward the agent, nearest first.
    forwarded_over: Vec<Vec<u8>>,
}

struct Shared {
    approver: Box<dyn Approver>,
    known_hosts: Vec<PathBuf>,
    keys: watch::Sender<Keys>,
    approved: Mutex<HashSet<Approval>>,
    /// Held while the app is asked to unlock. True once that question was
    /// refused, so a client that waited for it takes the same answer.
    unlocking: tokio::sync::Mutex<bool>,
}

impl fmt::Debug for Shared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Shared").finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

async fn serve(listener: PrivateListener, shared: Arc<Shared>) {
    let slots = Arc::new(Semaphore::new(MAX_CLIENTS));
    // Aborts every connection when the agent is dropped.
    let mut clients = tokio::task::JoinSet::new();
    loop {
        while clients.try_join_next().is_some() {}
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return;
        };
        let stream = match listener.listener.accept().await {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(%error, "the SSH agent could not accept a client");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let shared = shared.clone();
        clients.spawn(async move {
            let _slot = slot;
            let peer = Peer::of(&stream).and_then(|peer| Ok((peer.read()?, peer)));
            match peer {
                Ok((client, peer)) => {
                    let connection = Connection::new(stream, peer, client, shared);
                    if let Err(error) = connection.run().await {
                        tracing::debug!(%error, "an SSH agent client left");
                    }
                }
                Err(error) => tracing::warn!(%error, "refused an SSH agent client"),
            }
        });
    }
}

struct Connection {
    input: Input,
    output: tokio::net::unix::OwnedWriteHalf,
    session: Session,
}

/// What one client told us, and who it is.
struct Session {
    peer: Peer,
    /// The program that connected. It may run another one by now.
    connected: Option<PathBuf>,
    shared: Arc<Shared>,
    bindings: Vec<Binding>,
    /// A binding was refused, so what it said about forwarding still counts but
    /// the server's name does not.
    unproven_forwarding: bool,
}

struct Input {
    half: OwnedReadHalf,
    buffer: Zeroizing<Vec<u8>>,
}

impl Input {
    /// The next message without its length, or `None` at the end.
    async fn message(&mut self) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        loop {
            if let Some(header) = self.buffer.first_chunk::<4>() {
                let len = u32::from_be_bytes(*header) as usize;
                if len == 0 || len > MAX_MESSAGE {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "bad message length",
                    ));
                }
                if self.buffer.len() >= 4 + len {
                    let message = Zeroizing::new(self.buffer[4..4 + len].to_vec());
                    self.buffer.drain(..4 + len);
                    return Ok(Some(message));
                }
            }
            if self.half.read_buf(&mut *self.buffer).await? == 0 {
                return if self.buffer.is_empty() {
                    Ok(None)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
        }
    }

    /// Returns when the client is gone. Keeps what it sends in the meantime.
    async fn closed(&mut self) {
        while self.buffer.len() <= MAX_MESSAGE {
            if !matches!(self.half.read_buf(&mut *self.buffer).await, Ok(1..)) {
                return;
            }
        }
    }
}

impl Connection {
    fn new(stream: UnixStream, peer: Peer, client: ClientProcess, shared: Arc<Shared>) -> Self {
        let (half, output) = stream.into_split();
        Self {
            input: Input {
                half,
                buffer: Zeroizing::default(),
            },
            output,
            session: Session {
                peer,
                connected: client.process.exe,
                shared,
                bindings: Vec::new(),
                unproven_forwarding: false,
            },
        }
    }

    async fn run(mut self) -> io::Result<()> {
        while let Some(message) = self.input.message().await? {
            let answer = tokio::select! {
                answer = self.session.answer(&message) => answer,
                () = self.input.closed() => return Ok(()),
            };
            let mut framed = Vec::with_capacity(answer.len() + 4);
            framed.extend_from_slice(&u32::try_from(answer.len()).unwrap_or(0).to_be_bytes());
            framed.extend_from_slice(&answer);
            self.output.write_all(&framed).await?;
        }
        Ok(())
    }
}

impl Session {
    async fn answer(&mut self, message: &[u8]) -> Vec<u8> {
        let (kind, body) = (message[0], Reader(&message[1..]));
        let answer = match kind {
            wire::REQUEST_IDENTITIES => Some(self.identities().await),
            wire::SIGN_REQUEST => self.sign(body).await,
            wire::EXTENSION => Some(self.extension(body)),
            // Adding and removing keys is the vault's job. So is locking: a
            // passphrase of `ssh-add -x` would let any program shut the user out.
            // Unknown messages must be refused rather than end the connection.
            _ => None,
        };
        answer.unwrap_or_else(|| vec![wire::FAILURE])
    }

    async fn identities(&self) -> Vec<u8> {
        let mut keys = Vec::new();
        if self.ensure_unlocked().await {
            keys.clone_from(&self.shared.keys.borrow().list);
        }
        let answer = Writer::tagged(wire::IDENTITIES_ANSWER).number(keys.len());
        keys.iter()
            .fold(answer, |w, key| w.string(&key.blob).string(&key.name))
            .0
    }

    async fn sign(&self, mut body: Reader<'_>) -> Option<Vec<u8>> {
        let blob = body.string()?;
        let data = body.string()?;
        let flags = body.number()?;
        if !self.ensure_unlocked().await {
            return None;
        }
        let key = self
            .shared
            .keys
            .borrow()
            .list
            .iter()
            .find(|key| *key.blob == *blob)?
            .clone();

        if !self.approved(&key, data).await {
            return None;
        }
        // The vault may have been locked while someone looked at the prompt.
        if !self
            .shared
            .keys
            .borrow()
            .list
            .iter()
            .any(|now| now.blob == key.blob)
        {
            return None;
        }
        // RSA takes long enough to hold up the other clients of this thread.
        let owned = data.to_vec();
        let signature = tokio::task::spawn_blocking(move || key.sign(&owned, flags))
            .await
            .ok()??;
        Some(Writer::tagged(wire::SIGN_RESPONSE).string(signature).0)
    }

    async fn approved(&self, key: &AgentKey, data: &[u8]) -> bool {
        let parsed = parse(data, &key.blob);
        let known = &self.shared.known_hosts;
        let forward = self.bindings.iter().rfind(|b| b.forwarding);
        let forwarded = forward.is_some() || self.unproven_forwarding;
        let forwarded_to = forward.and_then(|b| describe_host(&b.host_key, known));
        // Only a proven binding for this very session names the server. The
        // client could write any key into the login itself.
        let binding = parsed.session.as_ref().and_then(|session| {
            let binding = self.bindings.iter().rfind(|b| b.session == *session)?;
            let agrees = parsed
                .host_key
                .as_ref()
                .is_none_or(|key| *key == binding.host_key);
            agrees.then_some(binding)
        });
        let host = binding.and_then(|b| describe_host(&b.host_key, known));

        let Ok(client) = self.peer.read() else {
            tracing::debug!("an SSH agent client exited before it was asked about");
            return false;
        };
        // Without a proven server a yes would count for every server, and a
        // program that took the place of another one may not use its answers.
        let approval = match (binding, client.exe()) {
            (Some(binding), Some(program))
                if host.is_some()
                    && !self.unproven_forwarding
                    && self.connected.as_ref() == Some(program) =>
            {
                Some(Approval {
                    key: key.fingerprint(),
                    program: program.clone(),
                    purpose: parsed.purpose.clone(),
                    host_key: binding.host_key.clone(),
                    forwarded_over: self
                        .bindings
                        .iter()
                        .filter(|b| b.forwarding)
                        .map(|b| b.host_key.clone())
                        .collect(),
                })
            }
            _ => None,
        };
        if approval
            .as_ref()
            .is_some_and(|a| lock(&self.shared.approved).contains(a))
        {
            return true;
        }

        let request = SignRequest {
            key_id: key.id.clone(),
            key_name: key.name.clone(),
            key_fingerprint: key.fingerprint(),
            client: client.clone(),
            purpose: parsed.purpose,
            host,
            forwarded,
            forwarded_to,
            rememberable: approval.is_some(),
        };
        let decision = self.shared.approver.approve(request).await;
        // The answer was about the program in the question.
        let same = |now: ClientProcess| now.process.exe == client.process.exe;
        if !self.peer.read().is_ok_and(same) {
            return false;
        }
        match decision {
            Decision::Deny => false,
            Decision::Once => true,
            Decision::UntilLocked => {
                if let Some(approval) = approval {
                    let mut approved = lock(&self.shared.approved);
                    if !self.shared.keys.borrow().locked {
                        approved.insert(approval);
                    }
                }
                true
            }
        }
    }

    /// Asks the app to unlock when the vault is locked. One question at a time,
    /// and clients that waited for it take the same answer.
    async fn ensure_unlocked(&self) -> bool {
        let shared = &self.shared;
        if !shared.keys.borrow().locked {
            return true;
        }
        let mut waited = false;
        let mut refused = match shared.unlocking.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                waited = true;
                shared.unlocking.lock().await
            }
        };
        if !shared.keys.borrow().locked {
            return true;
        }
        if waited && *refused {
            return false;
        }
        *refused = false;
        let Ok(client) = self.peer.read() else {
            return false;
        };
        if !shared.approver.unlock(client).await {
            *refused = true;
            return false;
        }
        let mut keys = shared.keys.subscribe();
        tokio::time::timeout(KEYS_AFTER_UNLOCK, keys.wait_for(|keys| !keys.locked))
            .await
            .is_ok_and(|r| r.is_ok())
    }

    fn extension(&mut self, mut body: Reader<'_>) -> Vec<u8> {
        match body.string() {
            Some(b"query") => {
                Writer::tagged(wire::EXTENSION_RESPONSE)
                    .string("query")
                    .string("session-bind@openssh.com")
                    .0
            }
            Some(b"session-bind@openssh.com") => {
                if self.bind(body).is_some() {
                    vec![wire::SUCCESS]
                } else {
                    vec![wire::EXTENSION_FAILURE]
                }
            }
            _ => vec![wire::FAILURE],
        }
    }

    fn bind(&mut self, body: Reader<'_>) -> Option<()> {
        let (binding, proven) = Binding::parse(body)?;
        let conflicts = self
            .bindings
            .iter()
            .any(|b| b.session == binding.session && b.host_key != binding.host_key);
        // After a login was bound, nothing can be stacked on top of it.
        let finished = self.bindings.iter().any(|b| !b.forwarding);
        if !proven || conflicts || finished || self.bindings.len() >= MAX_BINDINGS {
            self.unproven_forwarding |= binding.forwarding;
            return None;
        }
        self.bindings.push(binding);
        Some(())
    }
}
