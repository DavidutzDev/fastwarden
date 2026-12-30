//! A stand-in for the browser extension, to try the app without a browser:
//! `extension <proxy> <user id> [status|unlock|confirm]...`
//!
//! It starts the proxy like a browser does, makes a handshake, sends the requests
//! and prints the answers. It never prints a key, only its length.

use std::{
    io::{Read, Write},
    process::{Command, Stdio},
};

use base64::{Engine as _, prelude::BASE64_STANDARD};
use ciborium::{Value, cbor};
use serde_json::json;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

const SUITE: &str = "Noise_NN_P256_AESGCM_SHA256";
const TAG: usize = 16;

struct Browser<W, R> {
    to_app: W,
    from_app: R,
}

impl<W: Write, R: Read> Browser<W, R> {
    fn send(&mut self, topic: &str, frame: &Value) -> Result<()> {
        let mut payload = Vec::new();
        ciborium::into_writer(frame, &mut payload)?;
        let message = serde_json::to_vec(&json!({
            "type": "bitwarden-ipc-message",
            "message": {"destination": "DesktopMain", "payload": payload, "topic": topic},
        }))?;
        self.to_app
            .write_all(&u32::try_from(message.len())?.to_ne_bytes())?;
        self.to_app.write_all(&message)?;
        Ok(self.to_app.flush()?)
    }

    fn receive(&mut self) -> Result<serde_json::Value> {
        let mut length = [0; 4];
        self.from_app.read_exact(&mut length)?;
        let mut message = vec![0; usize::try_from(u32::from_ne_bytes(length))?];
        self.from_app.read_exact(&mut message)?;
        Ok(serde_json::from_slice(&message)?)
    }

    /// The content of the next frame with this name.
    fn frame(&mut self, name: &str) -> Result<Value> {
        loop {
            let message = self.receive()?;
            let payload: Vec<u8> = serde_json::from_value(message["message"]["payload"].clone())?;
            let Value::Map(fields) = ciborium::from_reader(&*payload)? else {
                return Err("the app forgot the keys".into());
            };
            for (key, value) in fields {
                if key.as_text() == Some(name) {
                    return Ok(value);
                }
            }
        }
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [proxy, user, requests @ ..] = args.as_slice() else {
        return Err("wrong arguments".into());
    };
    let mut proxy = Command::new(proxy)
        .arg("chrome-extension://nngceckbapebfimnlniiiahkandclblb/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut browser = Browser {
        to_app: proxy.stdin.take().ok_or("no input")?,
        from_app: proxy.stdout.take().ok_or("no output")?,
    };
    println!("app: {}", browser.receive()?);

    let mut handshake = snow::Builder::new(SUITE.parse()?).build_initiator()?;
    let mut buffer = vec![0; 65535];
    let length = handshake.write_message(&[], &mut buffer)?;
    let start: Vec<Value> = buffer[..length].iter().map(|b| (*b).into()).collect();
    let start = cbor!({"HandshakeStart" => {"ciphersuite" => SUITE, "noise_frame" => start}})?;
    browser.send("", &start)?;
    let finish: Vec<u8> = browser.frame("HandshakeFinish")?.deserialized()?;
    handshake.read_message(&finish, &mut buffer)?;
    let keys = handshake.into_stateless_transport_mode()?;

    for (nonce, name) in (1..).zip(requests) {
        let (kind, content) = match name.as_str() {
            "status" => ("GetBiometricsStatus", json!({"user_id": user})),
            "unlock" => ("UnlockBiometrics", json!({"user_id": user})),
            "confirm" => ("AuthenticateBiometrics", json!(null)),
            _ => return Err("status, unlock or confirm".into()),
        };
        let request = serde_json::to_vec(&json!({
            "request": content, "request_id": nonce.to_string(), "request_type": kind,
            "response_topic": "RpcResponseMessage:1",
        }))?;
        let mut payload = vec![0; request.len() + TAG];
        keys.write_message(nonce, &request, &mut payload)?;
        let frame =
            cbor!({"TransportFrame" => {"payload" => Value::Bytes(payload), "nonce" => nonce}})?;
        browser.send("RpcRequestMessage", &frame)?;

        let answer = browser.frame("TransportFrame")?;
        let field = |name: &str| {
            let fields = answer.as_map().into_iter().flatten();
            let mut found = fields.filter(|(key, _)| key.as_text() == Some(name));
            found.next().map(|(_, value)| value.clone())
        };
        let payload = field("payload").ok_or("no payload")?;
        let payload = payload.as_bytes().ok_or("no bytes")?;
        let nonce: u64 = field("nonce").ok_or("no nonce")?.deserialized()?;
        let length = keys.read_message(nonce, payload, &mut buffer)?;
        let mut answer: serde_json::Value = serde_json::from_slice(&buffer[..length])?;
        if let Some(key) = answer["result"]["Ok"]["user_key"].as_str() {
            let length = BASE64_STANDARD.decode(key)?.len();
            answer["result"]["Ok"]["user_key"] = json!(format!("{length} bytes"));
        }
        println!("{name}: {}", answer["result"]);
    }
    drop(browser);
    proxy.wait()?;
    Ok(())
}
