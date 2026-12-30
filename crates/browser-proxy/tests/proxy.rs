//! The proxy as a browser starts it, against the server of the app.

use std::{
    io::{Read, Write},
    path::Path,
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

use fastwarden_platform::browser::{BrowserConfig, BrowserServer};

const CHROME: &str = "chrome-extension://nngceckbapebfimnlniiiahkandclblb/";
const SOON: Duration = Duration::from_secs(5);

fn start(runtime: &Path, args: &[&str]) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_fastwarden-browser-proxy"));
    command.args(args).env("XDG_RUNTIME_DIR", runtime);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Reads one message without closing any pipe, as a browser does.
fn message(proxy: &mut Child) -> Option<Vec<u8>> {
    let mut output = proxy.stdout.take().unwrap();
    let (sender, receiver) = mpsc::channel();
    thread::spawn(move || {
        let mut length = [0; 4];
        let read = output.read_exact(&mut length).and_then(|()| {
            let mut message = vec![0; u32::from_ne_bytes(length) as usize];
            output.read_exact(&mut message).map(|()| message)
        });
        let _ = sender.send(read.ok());
        thread::park();
    });
    receiver
        .recv_timeout(SOON)
        .expect("the proxy keeps the message to itself")
}

async fn serve(runtime: &Path) -> BrowserServer {
    let config = BrowserConfig {
        socket: runtime.join("fastwarden/browser.sock"),
        sandbox_sockets: Vec::new(),
        version: "1".into(),
        extra_extensions: Vec::new(),
    };
    BrowserServer::start(config).await.unwrap().0
}

#[tokio::test(flavor = "multi_thread")]
async fn connects_the_browser_and_ends_with_the_app() {
    let runtime = tempfile::tempdir().unwrap();
    let server = serve(runtime.path()).await;
    let mut proxy = start(runtime.path(), &[CHROME]);
    assert_eq!(message(&mut proxy).unwrap(), br#"{"command":"connected"}"#);
    // Nonsense is ignored.
    let mut input = proxy.stdin.take().unwrap();
    input
        .write_all(&[&3u32.to_ne_bytes()[..], b"{}x"].concat())
        .unwrap();
    thread::sleep(Duration::from_millis(100));
    assert!(proxy.try_wait().unwrap().is_none());
    drop(server);
    assert!(proxy.wait().unwrap().success());
}

#[tokio::test(flavor = "multi_thread")]
async fn ends_with_the_browser() {
    let runtime = tempfile::tempdir().unwrap();
    let _server = serve(runtime.path()).await;
    let mut proxy = start(
        runtime.path(),
        &[
            "/x/com.8bit.bitwarden.json",
            "{446900e4-71c2-419f-a6a7-df9c091e268b}",
        ],
    );
    assert!(message(&mut proxy).is_some());
    drop(proxy.stdin.take());
    assert!(proxy.wait().unwrap().success());
}

#[tokio::test(flavor = "multi_thread")]
async fn other_extensions_get_nothing() {
    let runtime = tempfile::tempdir().unwrap();
    let _server = serve(runtime.path()).await;
    let mut proxy = start(
        runtime.path(),
        &["chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/"],
    );
    assert_eq!(message(&mut proxy), None);
}

#[test]
fn fails_without_the_app() {
    let runtime = tempfile::tempdir().unwrap();
    let output = start(runtime.path(), &[CHROME]).wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Fastwarden is not running"));
}
