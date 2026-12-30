//! Live notifications: SignalR over a WebSocket, with MessagePack inside.

use std::{sync::Arc, time::Duration};

use fastwarden_model::Uuid;
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;

use crate::{
    http::Session,
    json::Json,
    state::{Account, Inner},
    *,
};

/// Ends each JSON message of the handshake.
const END: char = '\u{1e}';
const PING: [u8; 3] = [2, 0x91, 6];
/// Servers ping every 15 seconds. This long without a word means the
/// connection is dead, which TCP alone may not notice for hours.
const SILENCE: Duration = Duration::from_secs(60);

impl Inner {
    /// Starts listening, unless it already does.
    pub fn listen(self: &Arc<Self>, account: &Arc<Account>) {
        let mut live = account.live();
        let Some(session) = live.session.clone() else {
            return;
        };
        if let Some(listener) = live.listener.take() {
            if !listener.is_finished() {
                live.listener = Some(listener);
                return;
            }
            listener.abort();
        }
        let (engine, weak) = (Arc::downgrade(self), Arc::downgrade(account));
        let task = self.handle().spawn(async move {
            let mut wait = 1;
            loop {
                match connect(&session).await {
                    Ok(mut socket) => {
                        wait = 1;
                        // Whatever happened while nobody listened.
                        let both = engine.upgrade().zip(weak.upgrade());
                        let Some((inner, account)) = both else { return };
                        inner.handle().clone().spawn(async move {
                            let _ = inner.sync_account(&account, false).await;
                        });
                        while let Some(notices) = next(&mut socket).await {
                            let both = engine.upgrade().zip(weak.upgrade());
                            let Some((inner, account)) = both else { return };
                            for notice in notices {
                                let (inner, account) = (inner.clone(), account.clone());
                                inner.handle().clone().spawn(async move {
                                    if let Err(error) = inner.take_notice(&account, notice).await {
                                        tracing::info!("a notification: {error}");
                                    }
                                });
                            }
                        }
                    }
                    Err(Error::SignedOut) => return,
                    Err(error) => tracing::debug!("notifications: {error}"),
                }
                // Spread out, so that a restarted server is not hit by every
                // client in the same second.
                let spread = u64::from(fastwarden_crypto::random::<1>()[0]) * 4 * wait;
                tokio::time::sleep(Duration::from_millis(wait * 1000 + spread)).await;
                wait = (wait * 2).min(300);
                if engine.strong_count() == 0 {
                    return;
                }
            }
        });
        live.listener = Some(task.abort_handle());
    }

    async fn take_notice(self: &Arc<Self>, account: &Arc<Account>, notice: Notice) -> Result<()> {
        if notice.context == Some(self.device) {
            return Ok(());
        }
        match (notice.kind, notice.id) {
            (0 | 1 | 30, Some(id)) => self.fetch(account, "ciphers", id).await,
            (2 | 9, Some(id)) => {
                let _changes = account.changes.lock().await;
                self.change_vault(account, |vault| {
                    vault.ciphers.remove(&id);
                })
                .await
            }
            (3, Some(id)) => {
                let _changes = account.changes.lock().await;
                self.change_vault(account, |vault| forget_folder(vault, id))
                    .await
            }
            (7 | 8, Some(id)) => self.fetch(account, "folders", id).await,
            (12 | 13, Some(id)) => self.fetch(account, "sends", id).await,
            (14, Some(id)) => {
                let _changes = account.changes.lock().await;
                self.change_vault(account, |vault| {
                    vault.sends.remove(&id);
                })
                .await
            }
            (4 | 5 | 6 | 10 | 25, _) => self.sync_account(account, false).await,
            // The server decides whether the session is over. Asking for a new
            // token shows it, and signs out here when it is.
            (11, _) => {
                let session = account.session()?;
                let token = session.token(None).await?;
                session.token(Some(&token)).await.map(|_| ())
            }
            (15, Some(id)) => {
                for request in self.login_requests(account).await? {
                    if request.id == id {
                        self.emit(Event::LoginRequest(Box::new(request)));
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// Gets one changed object. One that is gone is removed here too.
    async fn fetch(self: &Arc<Self>, account: &Arc<Account>, kind: &str, id: Uuid) -> Result<()> {
        let _changes = account.changes.lock().await;
        let answer = match account.session()?.get(&format!("/{kind}/{id}")).await {
            Ok(answer) if answer.id("id") == Some(id) => Some(Arc::new(answer)),
            Ok(_) => {
                return Err(Error::Invalid(
                    "the server answered with another object".into(),
                ));
            }
            Err(Error::Server {
                status: 400 | 404, ..
            }) => None,
            Err(error) => return Err(error),
        };
        self.change_vault(account, |vault| {
            let list = match kind {
                "ciphers" => &mut vault.ciphers,
                "folders" => &mut vault.folders,
                _ => &mut vault.sends,
            };
            match answer {
                Some(answer) => list.insert(id, answer),
                None => list.remove(&id),
            };
        })
        .await
    }
}

/// The items of a deleted folder are in none.
pub fn forget_folder(vault: &mut store::VaultFile, id: Uuid) {
    vault.folders.remove(&id);
    for raw in vault.ciphers.values_mut() {
        if raw.id("folderId") == Some(id) {
            Arc::make_mut(raw)["folderId"] = serde_json::Value::Null;
        }
    }
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(session: &Session) -> Result<Socket> {
    let token = session.token(None).await?;
    let url = format!("{}/hub?access_token={}", session.urls.hub(), token.expose());
    // The error's text could contain the address, and with it the token.
    let failed = |what: &str| Error::Network(format!("no live notifications: {what}"));
    let work = async {
        let (mut socket, _) = tokio_tungstenite::connect_async(url)
            .await
            .map_err(|_| failed("no connection"))?;
        let hello = format!("{{\"protocol\":\"messagepack\",\"version\":1}}{END}");
        socket
            .send(Message::text(hello))
            .await
            .map_err(|_| failed("no handshake"))?;
        // `{}` or `{"error": ..}`
        match socket.next().await {
            Some(Ok(answer)) if !answer.clone().into_data().starts_with(b"{\"error") => Ok(socket),
            _ => Err(failed("the server refused the handshake")),
        }
    };
    tokio::time::timeout(Duration::from_secs(30), work)
        .await
        .unwrap_or_else(|_| Err(failed("no answer")))
}

/// Waits for messages. `None` when the connection is over.
async fn next(socket: &mut Socket) -> Option<Vec<Notice>> {
    let mut quiet = Duration::ZERO;
    loop {
        let step = Duration::from_secs(15);
        match tokio::time::timeout(step, socket.next()).await {
            Err(_) => {
                quiet += step;
                if quiet >= SILENCE {
                    return None;
                }
                socket.send(Message::binary(PING.to_vec())).await.ok()?;
            }
            Ok(Some(Ok(Message::Binary(bytes)))) => {
                quiet = Duration::ZERO;
                let notices = notices(&bytes);
                if !notices.is_empty() {
                    return Some(notices);
                }
            }
            Ok(Some(Ok(Message::Close(_)) | Err(_)) | None) => return None,
            Ok(Some(Ok(_))) => quiet = Duration::ZERO,
        }
    }
}

#[derive(Debug, PartialEq)]
struct Notice {
    kind: i64,
    /// The device that caused it.
    context: Option<Uuid>,
    id: Option<Uuid>,
}

/// A frame holds messages, each after its length in groups of seven bits.
fn notices(mut frame: &[u8]) -> Vec<Notice> {
    let mut found = Vec::new();
    while !frame.is_empty() {
        let mut length = 0usize;
        for shift in [0, 7, 14, 21, 28] {
            let Some((byte, rest)) = frame.split_first() else {
                return found;
            };
            frame = rest;
            length |= usize::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                break;
            }
        }
        let Some((mut message, rest)) = frame.split_at_checked(length) else {
            return found;
        };
        frame = rest;
        // The depth limit guards against a message made to exhaust the stack.
        if let Ok(value) = rmpv::decode::read_value_with_max_depth(&mut message, 16) {
            found.extend(notice(&value));
        }
    }
    found
}

/// `[1, headers, invocation id, "ReceiveMessage", [{ContextId, Type, Payload}]]`
fn notice(message: &rmpv::Value) -> Option<Notice> {
    let parts = message.as_array()?;
    if parts.first()?.as_i64()? != 1 || parts.get(3)?.as_str()? != "ReceiveMessage" {
        return None;
    }
    let get = |from: &rmpv::Value, name: &str| {
        from.as_map()?
            .iter()
            .find(|(key, _)| {
                key.as_str()
                    .is_some_and(|key| key.eq_ignore_ascii_case(name))
            })
            .map(|(_, value)| value.clone())
    };
    let id = |value: Option<rmpv::Value>| value?.as_str()?.parse().ok();
    let data = parts.get(4)?.as_array()?.first()?;
    Some(Notice {
        kind: get(data, "Type")?.as_i64()?,
        context: id(get(data, "ContextId")),
        id: id(get(data, "Payload").and_then(|payload| get(&payload, "Id"))),
    })
}

#[cfg(test)]
mod tests {
    use rmpv::Value;

    use super::*;

    #[test]
    fn frames_are_split_and_read() {
        let id = Uuid::from_u128(5);
        let text = |text: &str| Value::from(text);
        let message = Value::Array(vec![
            1.into(),
            Value::Map(vec![]),
            Value::Nil,
            text("ReceiveMessage"),
            Value::Array(vec![Value::Map(vec![
                (text("ContextId"), Value::Nil),
                (text("Type"), 1.into()),
                (
                    text("Payload"),
                    Value::Map(vec![(text("Id"), text(&id.to_string()))]),
                ),
                (text("Padding"), text(&"x".repeat(200))),
            ])]),
        ]);
        let mut body = Vec::new();
        rmpv::encode::write_value(&mut body, &message).unwrap();
        assert!(body.len() > 127);
        let mut frame = PING.to_vec();
        frame.extend([(body.len() & 0x7f) as u8 | 0x80, (body.len() >> 7) as u8]);
        frame.extend(&body);
        assert_eq!(
            notices(&frame),
            [Notice {
                kind: 1,
                context: None,
                id: Some(id)
            }]
        );
        for cut in 0..frame.len() {
            notices(&frame[..cut]);
        }
        assert!(notices(&[0xff; 40]).is_empty());
    }
}
