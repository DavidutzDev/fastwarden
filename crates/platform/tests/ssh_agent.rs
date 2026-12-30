//! The agent against the real `ssh-add`, `ssh-keygen`, `ssh`, `sshd` and `git`.
//!
//! Everything runs in a temporary directory, on its own socket and a private
//! sshd. Skipped, with a message, where OpenSSH is not installed.

use std::{
    fs,
    net::{TcpListener, TcpStream},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};

use fastwarden_platform::{
    ClientProcess,
    ssh_agent::{
        AgentConfig, AgentEvent, AgentKey, Approver, Decision, Purpose, SignRequest, SshAgent,
        approver_channel,
    },
};
use futures_util::future::BoxFuture;
use tempfile::TempDir;

/// Answers every question the same way and remembers what was asked.
#[derive(Clone)]
struct Recorder {
    decision: Decision,
    seen: Arc<Mutex<Vec<SignRequest>>>,
}

impl Approver for Recorder {
    fn approve(&self, request: SignRequest) -> BoxFuture<'_, Decision> {
        self.seen.lock().unwrap().push(request);
        Box::pin(async { self.decision })
    }
    fn unlock(&self, _: ClientProcess) -> BoxFuture<'_, bool> {
        Box::pin(async { false })
    }
}

struct Bench {
    dir: TempDir,
    agent: SshAgent,
    seen: Arc<Mutex<Vec<SignRequest>>>,
}

fn have(program: &str) -> bool {
    let found = find(program).is_some();
    if !found {
        eprintln!("skipped: {program} is not installed");
    }
    found
}

fn find(program: &str) -> Option<PathBuf> {
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(program))
        .find(|p| p.exists())
}

const KEYS: [(&str, &[&str]); 5] = [
    ("ed25519", &["-t", "ed25519"]),
    ("rsa", &["-t", "rsa", "-b", "2048"]),
    ("p256", &["-t", "ecdsa", "-b", "256"]),
    ("p384", &["-t", "ecdsa", "-b", "384"]),
    ("p521", &["-t", "ecdsa", "-b", "521"]),
];

fn load_keys(dir: &Path) -> Vec<AgentKey> {
    let load = |(name, _): &(&str, _)| {
        AgentKey::new(
            format!("id-{name}"),
            format!("{name} key"),
            &fs::read_to_string(dir.join(name)).unwrap(),
        )
        .unwrap()
    };
    KEYS.iter().map(load).collect()
}

impl Bench {
    async fn new(decision: Decision) -> Self {
        let dir = tempfile::tempdir().unwrap();
        for (name, args) in KEYS {
            let made = Command::new("ssh-keygen")
                .args(args)
                .args(["-q", "-N", "", "-C", name, "-f"])
                .arg(dir.path().join(name))
                .status()
                .unwrap();
            assert!(made.success());
        }
        let seen = Arc::default();
        let approver = Recorder {
            decision,
            seen: Arc::clone(&seen),
        };
        let config = AgentConfig {
            socket: dir.path().join("agent.sock"),
            known_hosts: vec![dir.path().join("known_hosts")],
        };
        let agent = SshAgent::start(config, approver).await.unwrap();
        agent.set_keys(load_keys(dir.path()), false);
        Self { dir, agent, seen }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .env("SSH_AUTH_SOCK", self.agent.socket())
            .env("HOME", self.dir.path())
            .current_dir(self.dir.path());
        command
    }

    /// Runs off the async threads, which have to serve the agent meanwhile.
    async fn run(&self, program: &str, args: &[&str]) -> Output {
        let mut command = self.command(program);
        command.args(args).stdin(Stdio::null());
        tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap()
    }

    fn take_seen(&self) -> Vec<SignRequest> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_add_lists_and_tests_every_key_type() {
    if !have("ssh-add") {
        return;
    }
    let bench = Bench::new(Decision::Once).await;
    let listed = bench.run("ssh-add", &["-l"]).await;
    assert!(listed.status.success(), "{}", text(&listed));
    for (name, _) in KEYS {
        assert!(
            text(&listed).contains(&format!("{name} key")),
            "{}",
            text(&listed)
        );
        // -T signs and verifies with the public key.
        let tested = bench.run("ssh-add", &["-T", &format!("{name}.pub")]).await;
        assert!(tested.status.success(), "{name}: {}", text(&tested));
    }
    let seen = bench.take_seen();
    assert_eq!(seen.len(), KEYS.len());
    for request in seen {
        assert_eq!(request.purpose, Purpose::Other);
        assert_eq!(request.client.process.name, "ssh-add");
        assert_eq!(
            request.client.exe().unwrap().file_name().unwrap(),
            "ssh-add"
        );
        assert!(
            request
                .client
                .ancestors
                .iter()
                .any(|p| p.pid == std::process::id().cast_signed())
        );
        assert!(!request.forwarded);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn adding_removing_and_locking_are_refused() {
    if !have("ssh-add") {
        return;
    }
    let bench = Bench::new(Decision::Once).await;
    assert!(!bench.run("ssh-add", &["ed25519"]).await.status.success());
    assert!(
        !bench
            .run("ssh-add", &["-d", "ed25519.pub"])
            .await
            .status
            .success()
    );
    assert!(!bench.run("ssh-add", &["-D"]).await.status.success());
    let query = bench.run("ssh-add", &["-Q"]).await;
    assert!(
        text(&query).contains("session-bind@openssh.com"),
        "{}",
        text(&query)
    );

    let askpass = bench.path("askpass");
    fs::write(&askpass, "#!/bin/sh\ncat \"$HOME/passphrase\"\n").unwrap();
    fs::set_permissions(&askpass, fs::Permissions::from_mode(0o700)).unwrap();
    let lock = async |flag: &'static str, passphrase: &str| {
        fs::write(bench.path("passphrase"), passphrase).unwrap();
        let mut command = bench.command("ssh-add");
        command
            .arg(flag)
            .env("SSH_ASKPASS", &askpass)
            .env("SSH_ASKPASS_REQUIRE", "force")
            .stdin(Stdio::null());
        tokio::task::spawn_blocking(move || command.output().unwrap())
            .await
            .unwrap()
    };
    // Neither message is obeyed, and neither changes anything.
    for (flag, passphrase) in [("-x", "one"), ("-X", "one"), ("-x", "two"), ("-X", "")] {
        let refused = lock(flag, passphrase).await;
        assert!(!refused.status.success(), "{flag}: {}", text(&refused));
        assert!(text(&bench.run("ssh-add", &["-l"]).await).contains("rsa key"));
        let signed = bench.run("ssh-add", &["-T", "rsa.pub"]).await;
        assert!(signed.status.success(), "{flag}: {}", text(&signed));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_keygen_signs_files() {
    if !have("ssh-keygen") {
        return;
    }
    let bench = Bench::new(Decision::Once).await;
    for (name, _) in KEYS {
        let message = bench.path(&format!("message-{name}"));
        fs::write(&message, "hello").unwrap();
        let public = format!("{name}.pub");
        // Without the private key next to it, only the agent can sign.
        fs::rename(bench.path(name), bench.path(&format!("{name}.away"))).unwrap();
        let signed = bench
            .run(
                "ssh-keygen",
                &[
                    "-Y",
                    "sign",
                    "-f",
                    &public,
                    "-n",
                    "file",
                    message.to_str().unwrap(),
                ],
            )
            .await;
        assert!(signed.status.success(), "{name}: {}", text(&signed));

        let allowed = format!("me {}", fs::read_to_string(bench.path(&public)).unwrap());
        fs::write(bench.path("allowed"), allowed).unwrap();
        let mut verify = bench.command("ssh-keygen");
        verify
            .args([
                "-Y", "verify", "-f", "allowed", "-I", "me", "-n", "file", "-s",
            ])
            .arg(format!("{}.sig", message.display()))
            .stdin(fs::File::open(&message).unwrap());
        let verified = verify.output().unwrap();
        assert!(verified.status.success(), "{name}: {}", text(&verified));
        let seen = bench.take_seen();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0].purpose,
            Purpose::Signature {
                namespace: "file".into()
            }
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn git_signs_commits() {
    if !have("git") || !have("ssh-keygen") {
        return;
    }
    let bench = Bench::new(Decision::UntilLocked).await;
    fs::rename(bench.path("ed25519"), bench.path("away")).unwrap();
    let public = fs::read_to_string(bench.path("ed25519.pub")).unwrap();
    fs::write(bench.path("allowed"), format!("me@example.com {public}")).unwrap();
    fs::write(
        bench.path(".gitconfig"),
        format!(
            "[user]\nname=Me\nemail=me@example.com\nsigningkey={dir}/ed25519.pub\n[gpg]\nformat=ssh\n[gpg \"ssh\"]\nallowedSignersFile={dir}/allowed\n[commit]\ngpgsign=true\n",
            dir = bench.dir.path().display()
        ),
    )
    .unwrap();
    assert!(
        bench
            .run("git", &["init", "-q", "repo"])
            .await
            .status
            .success()
    );
    let commit = ["-C", "repo", "commit", "-q", "--allow-empty", "-m", "one"];
    let first = bench.run("git", &commit).await;
    assert!(first.status.success(), "{}", text(&first));
    let verified = bench
        .run("git", &["-C", "repo", "verify-commit", "HEAD"])
        .await;
    assert!(
        verified.status.success() && text(&verified).contains("Good \"git\" signature"),
        "{}",
        text(&verified)
    );

    let seen = bench.take_seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].purpose,
        Purpose::Signature {
            namespace: "git".into()
        }
    );
    assert_eq!(seen[0].client.process.name, "ssh-keygen");
    assert!(
        seen[0].client.ancestors.iter().any(|p| p.name == "git"),
        "{:?}",
        seen[0].client
    );

    // No server is behind a signature, so the yes was for one commit only.
    assert!(!seen[0].rememberable);
    assert!(bench.run("git", &commit).await.status.success());
    assert_eq!(bench.take_seen().len(), 1);
}

struct Sshd {
    child: Child,
    port: u16,
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Sshd {
    /// A server for this user only, on localhost.
    fn start(bench: &Bench) -> Self {
        let dir = bench.dir.path().display();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        for kind in ["ed25519", "rsa"] {
            // A second server on the same bench gets keys of its own.
            let _ = fs::remove_file(bench.path(&format!("host_{kind}")));
            let made = Command::new("ssh-keygen")
                .args(["-q", "-N", "", "-t", kind, "-f"])
                .arg(bench.path(&format!("host_{kind}")))
                .status()
                .unwrap();
            assert!(made.success());
        }
        let keys: String = KEYS
            .iter()
            .map(|(name, _)| fs::read_to_string(bench.path(&format!("{name}.pub"))).unwrap())
            .collect();
        fs::write(bench.path("authorized"), keys).unwrap();
        fs::write(
            bench.path("sshd_config"),
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {dir}/host_ed25519\nHostKey {dir}/host_rsa\n\
                 PidFile none\nAuthorizedKeysFile {dir}/authorized\nStrictModes no\nUsePAM no\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\nAllowAgentForwarding yes\n\
                 AcceptEnv NOTHING\n"
            ),
        )
        .unwrap();
        for kind in ["ed25519", "rsa"] {
            let public = fs::read_to_string(bench.path(&format!("host_{kind}.pub"))).unwrap();
            let line = format!("[127.0.0.1]:{port} {public}");
            let mut known = fs::read_to_string(bench.path("known_hosts")).unwrap_or_default();
            known.push_str(&line);
            fs::write(bench.path("known_hosts"), known).unwrap();
        }
        let child = Command::new(find("sshd").unwrap())
            .args(["-D", "-e", "-f"])
            .arg(bench.path("sshd_config"))
            .stderr(fs::File::create(bench.path("sshd.log")).unwrap())
            .spawn()
            .unwrap();
        let sshd = Self { child, port };
        for _ in 0..100 {
            if TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return sshd;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "sshd did not start: {}",
            fs::read_to_string(bench.path("sshd.log")).unwrap()
        );
    }
}

fn ssh_args(bench: &Bench, sshd: &Sshd, key: &str) -> Vec<String> {
    let dir = bench.dir.path().display();
    let mut args = vec![
        "-F".into(),
        "none".into(),
        "-p".into(),
        sshd.port.to_string(),
    ];
    for option in [
        format!("UserKnownHostsFile={dir}/known_hosts"),
        "GlobalKnownHostsFile=none".into(),
        "StrictHostKeyChecking=yes".into(),
        "IdentitiesOnly=yes".into(),
        format!("IdentityFile={dir}/{key}.pub"),
        "BatchMode=yes".into(),
    ] {
        args.extend(["-o".into(), option]);
    }
    args
}

#[tokio::test(flavor = "multi_thread")]
async fn ssh_logs_in_with_every_key_type_and_names_the_host() {
    if !have("ssh") || !have("sshd") {
        return;
    }
    let bench = Bench::new(Decision::Once).await;
    let sshd = Sshd::start(&bench);
    for (name, _) in KEYS {
        let mut args = ssh_args(&bench, &sshd, name);
        args.extend(["127.0.0.1".into(), "echo logged-in".into()]);
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        let output = bench.run("ssh", &args).await;
        let log = fs::read_to_string(bench.path("sshd.log")).unwrap();
        assert!(
            text(&output).contains("logged-in"),
            "{name}: {}\n{log}",
            text(&output)
        );

        let seen = bench.take_seen();
        assert_eq!(seen.len(), 1);
        assert!(
            matches!(&seen[0].purpose, Purpose::Login { user } if !user.is_empty()),
            "{:?}",
            seen[0]
        );
        let host = seen[0].host.as_ref().expect("ssh binds the session");
        assert_eq!(host.names, [format!("[127.0.0.1]:{}", sshd.port)]);
        assert!(host.fingerprint.starts_with("SHA256:"));
        assert!(!seen[0].forwarded);
        assert_eq!(seen[0].client.process.name, "ssh");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lasting_yes_covers_one_key_on_one_server() {
    if !have("ssh") || !have("sshd") {
        return;
    }
    let bench = Bench::new(Decision::UntilLocked).await;
    let first = Sshd::start(&bench);
    let second = Sshd::start(&bench);
    let login = async |sshd: &Sshd, key: &str| {
        let mut args = ssh_args(&bench, sshd, key);
        args.extend(["127.0.0.1".into(), "echo logged-in".into()]);
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        let output = bench.run("ssh", &args).await;
        assert!(text(&output).contains("logged-in"), "{}", text(&output));
        bench.take_seen().len()
    };
    assert_eq!(login(&first, "ed25519").await, 1);
    assert_eq!(login(&first, "ed25519").await, 0, "remembered");
    assert_eq!(login(&second, "ed25519").await, 1, "another server");
    assert_eq!(login(&second, "ed25519").await, 0);
    assert_eq!(login(&first, "p256").await, 1, "another key");
    assert_eq!(login(&first, "ed25519").await, 0);
    // The same key and program, for something else than a login.
    for _ in 0..2 {
        let tested = bench.run("ssh-add", &["-T", "ed25519.pub"]).await;
        assert!(tested.status.success());
        assert_eq!(bench.take_seen().len(), 1);
    }
    bench.agent.set_keys(Vec::new(), true);
    bench.agent.set_keys(load_keys(bench.dir.path()), false);
    assert_eq!(login(&first, "ed25519").await, 1, "locked in between");
}

/// Speaks to the agent byte by byte, for what no real client does.
struct Raw(std::os::unix::net::UnixStream);

fn put(message: &mut Vec<u8>, bytes: &[u8]) {
    message.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_be_bytes());
    message.extend_from_slice(bytes);
}

impl Raw {
    fn new(bench: &Bench) -> Self {
        Self(std::os::unix::net::UnixStream::connect(bench.agent.socket()).unwrap())
    }

    /// The first byte of the answer, which says what it is.
    fn send(&mut self, message: &[u8]) -> u8 {
        use std::io::{Read, Write};
        let mut framed = Vec::new();
        put(&mut framed, message);
        self.0.write_all(&framed).unwrap();
        let mut length = [0; 4];
        self.0.read_exact(&mut length).unwrap();
        let mut answer = vec![0; u32::from_be_bytes(length) as usize];
        self.0.read_exact(&mut answer).unwrap();
        answer[0]
    }

    fn bind(&mut self, host: &ssh_key::PrivateKey, session: &[u8], forwarding: bool) {
        use signature::Signer;
        use ssh_key::encoding::Encode;
        let signature: ssh_key::Signature = host.try_sign(session).unwrap();
        let mut message = vec![27];
        put(&mut message, b"session-bind@openssh.com");
        put(&mut message, &host.public_key().to_bytes().unwrap());
        put(&mut message, session);
        put(&mut message, &signature.encode_vec().unwrap());
        message.push(forwarding.into());
        assert_eq!(self.send(&message), 6);
    }

    fn login(&mut self, key: &[u8], session: &[u8], user: &str) {
        let mut data = Vec::new();
        put(&mut data, session);
        data.push(50);
        for part in [user, "ssh-connection", "publickey"] {
            put(&mut data, part.as_bytes());
        }
        data.push(1);
        put(&mut data, b"ssh-ed25519");
        put(&mut data, key);
        let mut message = vec![13];
        put(&mut message, key);
        put(&mut message, &data);
        message.extend_from_slice(&[0; 4]);
        assert_eq!(self.send(&message), 14);
    }
}

fn private_key(path: &Path) -> ssh_key::PrivateKey {
    ssh_key::PrivateKey::from_openssh(fs::read_to_string(path).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lasting_yes_needs_a_proven_server_and_the_same_user_and_route() {
    if !have("ssh-keygen") {
        return;
    }
    let bench = Bench::new(Decision::UntilLocked).await;
    let key = private_key(&bench.path("ed25519"));
    let key = key.public_key().to_bytes().unwrap();
    // Two keys of the bench play servers.
    let (host, hop) = (
        private_key(&bench.path("p256")),
        private_key(&bench.path("p384")),
    );
    let seen = |rememberable: bool| {
        let seen = bench.take_seen();
        assert!(
            seen.iter()
                .all(|request| request.rememberable == rememberable)
        );
        seen.len()
    };
    tokio::task::block_in_place(|| {
        // Without a binding, or with one for another session, nothing lasts.
        let mut unbound = Raw::new(&bench);
        unbound.login(&key, b"one", "git");
        unbound.login(&key, b"one", "git");
        assert_eq!(seen(false), 2);
        unbound.bind(&host, b"two", false);
        unbound.login(&key, b"one", "git");
        assert_eq!(seen(false), 1);

        let direct = |session: &[u8], user: &str| {
            let mut client = Raw::new(&bench);
            client.bind(&host, session, false);
            client.login(&key, session, user);
        };
        direct(b"three", "git");
        assert_eq!(seen(true), 1);
        direct(b"four", "git");
        assert_eq!(seen(true), 0, "another session with the same server");
        direct(b"five", "root");
        assert_eq!(seen(true), 1, "another user");

        for expected in [1, 0] {
            let mut forwarded = Raw::new(&bench);
            forwarded.bind(&hop, b"hop", true);
            forwarded.bind(&host, b"six", false);
            forwarded.login(&key, b"six", "git");
            assert_eq!(seen(true), expected, "over another computer");
        }
        // It still does not count without the binding.
        let mut unbound = Raw::new(&bench);
        unbound.login(&key, b"three", "git");
        assert_eq!(seen(false), 1);
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn a_question_names_the_program_of_that_moment() {
    let (Some(python), Some(sleep)) = (find("python3"), find("sleep")) else {
        eprintln!("skipped: python3 or sleep is not installed");
        return;
    };
    let bench = Bench::new(Decision::UntilLocked).await;
    let key = private_key(&bench.path("ed25519"));
    let mut message = vec![13];
    put(&mut message, &key.public_key().to_bytes().unwrap());
    put(&mut message, b"anything");
    message.extend_from_slice(&[0; 4]);
    let mut framed = Vec::new();
    put(&mut framed, &message);
    fs::write(bench.path("sign"), framed).unwrap();
    // Connects as python, which the agent sees. Then the process becomes
    // `sleep`, and a child that kept the socket asks in its name.
    let script = "\
import os, socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
s.sendall(b'\\0\\0\\0\\1\\x0b'); s.recv(65536)
if os.fork():
    os.execv(sys.argv[2], ['sleep', '30'])
time.sleep(0.5)
s.sendall(open('sign', 'rb').read()); open('answer', 'wb').write(s.recv(65536))
";
    let mut child = Command::new(python)
        .args(["-c", script])
        .arg(bench.agent.socket())
        .arg(&sleep)
        .current_dir(bench.dir.path())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if fs::metadata(bench.path("answer")).is_ok_and(|file| file.len() > 4) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(fs::read(bench.path("answer")).unwrap()[4], 14);
    let seen = bench.take_seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].client.process.name, "sleep");
    assert_eq!(
        seen[0].client.exe().unwrap(),
        &fs::canonicalize(sleep).unwrap()
    );
    assert!(!seen[0].rememberable);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forwarded_agent_is_recognized() {
    if !have("ssh") || !have("sshd") {
        return;
    }
    let bench = Bench::new(Decision::Once).await;
    let sshd = Sshd::start(&bench);
    let mut args = ssh_args(&bench, &sshd, "ed25519");
    let remote = format!(
        "{} -T {}/rsa.pub && echo signed",
        find("ssh-add").unwrap().display(),
        bench.dir.path().display()
    );
    args.extend(["-A".into(), "127.0.0.1".into(), remote]);
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    let output = bench.run("ssh", &args).await;
    assert!(text(&output).contains("signed"), "{}", text(&output));

    let seen = bench.take_seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(!seen[0].forwarded, "the login itself is local");
    assert!(seen[1].forwarded);
    assert_eq!(seen[1].key_name, "rsa key");
    let to = seen[1].forwarded_to.as_ref().unwrap();
    assert_eq!(to.names, [format!("[127.0.0.1]:{}", sshd.port)]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_signature_fails() {
    if !have("ssh-add") {
        return;
    }
    let bench = Bench::new(Decision::Deny).await;
    assert!(
        !bench
            .run("ssh-add", &["-T", "ed25519.pub"])
            .await
            .status
            .success()
    );
    // The agent still works.
    assert!(bench.run("ssh-add", &["-l"]).await.status.success());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_locked_agent_asks_to_unlock_before_it_lists() {
    if !have("ssh-add") {
        return;
    }
    let bench = Bench::new(Decision::Once).await;
    let keys = load_keys(bench.dir.path());
    let (approver, mut events) = approver_channel();
    let socket = bench.path("locked.sock");
    let agent = Arc::new(
        SshAgent::start(
            AgentConfig {
                socket: socket.clone(),
                known_hosts: vec![],
            },
            approver,
        )
        .await
        .unwrap(),
    );
    let list = || {
        let mut command = Command::new("ssh-add");
        command.arg("-l").env("SSH_AUTH_SOCK", &socket);
        tokio::task::spawn_blocking(move || command.output().unwrap())
    };

    // Refused: no keys, and no error.
    let refused = list();
    let Some(AgentEvent::Unlock { client, reply }) = events.recv().await else {
        panic!()
    };
    assert_eq!(client.process.name, "ssh-add");
    reply.send(false).unwrap();
    assert!(text(&refused.await.unwrap()).contains("no identities"));

    // Two clients cause one question, and both get the keys.
    let (one, two) = (list(), list());
    let Some(AgentEvent::Unlock { reply, .. }) = events.recv().await else {
        panic!()
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    agent.set_keys(keys, false);
    reply.send(true).unwrap();
    for output in [one.await.unwrap(), two.await.unwrap()] {
        assert!(text(&output).contains("ed25519 key"), "{}", text(&output));
    }
    assert!(events.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_withdraws_its_question() {
    if !have("ssh-add") {
        return;
    }
    let bench = Bench::new(Decision::Once).await;
    let (approver, mut events) = approver_channel();
    let socket = bench.path("other.sock");
    let agent = SshAgent::start(
        AgentConfig {
            socket: socket.clone(),
            known_hosts: vec![],
        },
        approver,
    )
    .await
    .unwrap();
    agent.set_keys(load_keys(bench.dir.path()), false);
    let mut child = Command::new("ssh-add")
        .args(["-T", "ed25519.pub"])
        .env("SSH_AUTH_SOCK", &socket)
        .current_dir(bench.dir.path())
        .spawn()
        .unwrap();
    let Some(AgentEvent::Approve { mut reply, .. }) = events.recv().await else {
        panic!()
    };
    child.kill().unwrap();
    child.wait().unwrap();
    tokio::time::timeout(Duration::from_secs(5), reply.closed())
        .await
        .expect("the question is withdrawn");
}
