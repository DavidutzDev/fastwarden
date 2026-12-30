//! What the editor and the generator ask of the [`Backend`].

use std::{path::PathBuf, pin::Pin, task::Poll};

use fastwarden_core::{
    PolicyLimits, Result,
    model::{Cipher, Secret, Uuid},
};
use fastwarden_transfer::{
    generator::{HttpMethod, HttpRequest},
    health::{TWO_STEP_DIRECTORY_URL, TwoStepDirectory},
};
use gpui_kit::Context;

use crate::backend::{Backend, forward};

forward! {
    pub async fn save_cipher(&self, cipher: Cipher) -> Result<Cipher>;
    pub async fn delete_attachment(&self, cipher: Uuid, attachment: String) -> Result<()>;
}

impl Backend {
    /// `progress` gets 0.0 to 1.0, from any thread.
    pub async fn add_attachment(
        &self,
        cipher: Uuid,
        file: PathBuf,
        progress: impl Fn(f32) + Send + 'static,
    ) -> Result<()> {
        match self {
            Self::Engine(engine) => engine.add_attachment(cipher, file, progress).await,
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.add_attachment(cipher, file, progress).await,
            Self::Failed(error) => Err(error.clone()),
        }
    }

    pub fn policies(&self) -> PolicyLimits {
        match self {
            Self::Engine(engine) => engine.policies(),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.policies(),
            Self::Failed(_) => PolicyLimits::default(),
        }
    }

    pub fn private_value(&self, name: &str) -> Option<Secret> {
        match self {
            Self::Engine(engine) => engine.private_value(name),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.private_value(name),
            Self::Failed(_) => None,
        }
    }

    pub fn set_private_value(&self, name: &str, value: Option<Secret>) {
        match self {
            Self::Engine(engine) => engine.set_private_value(name, value),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.set_private_value(name, value),
            Self::Failed(_) => {}
        }
    }

    /// Asks a forwarding service for a new address. `None` when it cannot be
    /// reached. This does not go to the vault's server.
    pub async fn ask_forwarder(&self, request: HttpRequest) -> Option<(u16, Vec<u8>)> {
        match self {
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.ask_forwarder(request).await,
            _ => send(request).await,
        }
    }

    /// Fetches the list of websites with two-step sign-in. It is the same for
    /// everyone and says nothing about this vault.
    pub async fn two_step_directory(&self) -> Option<TwoStepDirectory> {
        let request = HttpRequest {
            method: HttpMethod::Get,
            url: TWO_STEP_DIRECTORY_URL.into(),
            headers: Vec::new(),
            body: None,
        };
        let (status, body) = match self {
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.two_step_directory().await,
            _ => send(request).await,
        }?;
        (status == 200)
            .then(|| TwoStepDirectory::parse(&body))
            .flatten()
    }
}

/// What a transfer calls with its progress, from any thread. `show` gets the
/// latest on the main thread.
pub fn progress<V: 'static, F: Fn(&mut V, f32, &mut Context<V>) + 'static>(
    cx: &mut Context<V>,
    show: F,
) -> impl Fn(f32) + Send + 'static + use<V, F> {
    let (report, mut latest) = tokio::sync::watch::channel(0.);
    cx.spawn(async move |this, cx| {
        while latest.changed().await.is_ok() {
            let part = *latest.borrow_and_update();
            if this.update(cx, |this, cx| show(this, part, cx)).is_err() {
                return;
            }
        }
    })
    .detach();
    move |part| {
        let _ = report.send(part);
    }
}

/// Stops a transfer. Dropping it lets the transfer go on, so leaving the page
/// loses nothing.
pub type Stop = tokio::sync::oneshot::Sender<()>;

/// `None` once stopped. The engine then removes what was half done.
pub async fn unless_stopped<T>(
    work: impl Future<Output = T>,
    mut stopped: tokio::sync::oneshot::Receiver<()>,
) -> Option<T> {
    let mut work = std::pin::pin!(work);
    let mut listening = true;
    std::future::poll_fn(move |cx| {
        if listening && let Poll::Ready(asked) = Pin::new(&mut stopped).poll(cx) {
            if asked.is_ok() {
                return Poll::Ready(None);
            }
            listening = false;
        }
        work.as_mut().poll(cx).map(Some)
    })
    .await
}

/// Longer answers are not an address.
const MAX_ANSWER: usize = 1024 * 1024;

/// On a thread of its own, because reqwest needs a tokio runtime and gpui has
/// none. It happens once per click.
async fn send(request: HttpRequest) -> Option<(u16, Vec<u8>)> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let answer = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())
            .and_then(|runtime| {
                runtime
                    .block_on(exchange(request))
                    .map_err(|error| error.without_url().to_string())
            });
        if let Err(error) = &answer {
            tracing::warn!("outside service: {error}");
        }
        let _ = sender.send(answer.ok());
    });
    receiver.await.ok().flatten()
}

async fn exchange(request: HttpRequest) -> reqwest::Result<(u16, Vec<u8>)> {
    let client = reqwest::Client::builder()
        .user_agent("Fastwarden")
        .timeout(std::time::Duration::from_secs(20))
        // A redirect would carry the token to another address.
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let mut call = match request.method {
        HttpMethod::Get => client.get(&request.url),
        HttpMethod::Post => client.post(&request.url),
    };
    for (name, value) in &request.headers {
        if let Ok(mut value) = reqwest::header::HeaderValue::from_str(value) {
            value.set_sensitive(true);
            call = call.header(*name, value);
        }
    }
    if let Some(body) = request.body {
        call = call.body(body);
    }
    let mut response = call.send().await?;
    let status = response.status().as_u16();
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > MAX_ANSWER {
            break;
        }
        body.extend_from_slice(&chunk);
    }
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};

    use super::*;

    /// A server that answers once and returns what it was sent.
    fn answer_once(answer: &'static str) -> (String, std::thread::JoinHandle<String>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut got = Vec::new();
            let mut buffer = [0; 1024];
            while !got.ends_with(b"{}") {
                let read = stream.read(&mut buffer).unwrap();
                got.extend_from_slice(&buffer[..read]);
            }
            stream.write_all(answer.as_bytes()).unwrap();
            String::from_utf8(got).unwrap()
        });
        (address, server)
    }

    fn ask(url: String) -> Option<(u16, Vec<u8>)> {
        let request = HttpRequest {
            method: HttpMethod::Post,
            url,
            headers: vec![("Authorization", "Bearer token".into())],
            body: Some("{}".into()),
        };
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(send(request))
    }

    #[test]
    fn a_request_is_sent_and_a_redirect_is_not_followed() {
        let (url, server) = answer_once(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 2\r\n\r\nno",
        );
        assert_eq!(ask(url), Some((302, b"no".to_vec())));
        let sent = server.join().unwrap().to_lowercase();
        assert!(sent.starts_with("post / ") && sent.contains("authorization: bearer token"));
    }

    #[test]
    fn nobody_there() {
        assert_eq!(ask("http://127.0.0.1:1/".into()), None);
    }
}
