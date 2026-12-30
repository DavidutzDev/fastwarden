//! Attachments and the files of Sends: encrypting, sending and fetching them.
//!
//! Encrypted copies live in a folder of their own while they are on their
//! way. Whatever ends a transfer, a dropped future included, removes them.

use std::{
    io::{Read, Seek},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use fastwarden_crypto::{EncString, FileDecryptor, FileEncryptor, SymmetricKey, encrypted_len};
use fastwarden_model::Uuid;
use futures_util::{StreamExt, future::BoxFuture};
use reqwest::{Body, StatusCode, multipart};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

use crate::{
    http::{Session, network, read, refusal},
    json::Json,
    state::{Inner, Open, blocking, lock},
    store::{Temporary, create_private, private_folder, storage, temporary_beside},
    *,
};

/// What the official clients and servers accept.
const MAX_FILE: u64 = 500 * 1024 * 1024;
/// Azure takes this much in one request.
const AZURE_SINGLE: u64 = 256 * 1024 * 1024;
const AZURE_BLOCK: u64 = 32 * 1024 * 1024;

/// The caller's function, shared by the steps of one transfer. Each step has
/// a part of the way from 0 to 1.
#[derive(Clone)]
pub struct Progress(Arc<Mutex<Tell>>);

type Tell = Box<dyn Fn(f32) + std::marker::Send>;

impl Progress {
    pub fn new(tell: impl Fn(f32) + std::marker::Send + 'static) -> Self {
        Self(Arc::new(Mutex::new(Box::new(tell))))
    }

    pub fn tell(&self, part: f32) {
        lock(&self.0)(part.clamp(0., 1.));
    }

    fn part(&self, from: f32, to: f32, total: u64) -> impl Fn(u64) + std::marker::Send + 'static {
        let progress = self.clone();
        move |done| {
            progress.tell(from + (to - from) * (done as f32 / total.max(1) as f32).min(1.));
        }
    }
}

/// Tells blocking work that nobody waits for it any more.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct Stoppable<R>(R, Arc<AtomicBool>);

impl<R: Read> Read for Stoppable<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.1.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("cancelled"));
        }
        self.0.read(buffer)
    }
}

impl<R: Seek> Seek for Stoppable<R> {
    fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
        self.0.seek(position)
    }
}

/// Deletes a half-made object on the server, unless told that it is complete.
pub struct Undo {
    handle: tokio::runtime::Handle,
    session: Arc<Session>,
    path: Option<String>,
}

impl Undo {
    pub fn new(inner: &Inner, session: &Arc<Session>, path: String) -> Self {
        Self {
            handle: inner.handle().clone(),
            session: session.clone(),
            path: Some(path),
        }
    }

    pub fn keep(mut self) {
        self.path = None;
    }
}

impl Drop for Undo {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let session = self.session.clone();
            self.handle.spawn(async move {
                if let Err(error) = session.delete(&path, None).await {
                    tracing::warn!("a half-sent file stays on the server: {error}");
                }
            });
        }
    }
}

/// Asks the server for a new upload address.
type Renew<'a> = &'a (dyn Fn() -> BoxFuture<'a, Result<String>> + Sync);

pub async fn new_address(session: &Session, path: &str) -> Result<String> {
    session
        .get(path)
        .await?
        .text("url")
        .map(str::to_owned)
        .ok_or(Error::NotFound)
}

/// An encrypted copy on its way to the server.
pub struct Sealed {
    file: Temporary,
    pub len: u64,
}

impl Inner {
    /// Encrypts `source` into the transfer folder.
    pub async fn seal_file(
        &self,
        source: PathBuf,
        key: SymmetricKey,
        progress: Progress,
    ) -> Result<Sealed> {
        let folder = self.transfer_folder();
        let stop = Arc::new(AtomicBool::new(false));
        let _stop = StopOnDrop(stop.clone());
        blocking(move || {
            let plain = std::fs::File::open(&source).map_err(|error| storage(&source, error))?;
            let about = plain.metadata().map_err(|error| storage(&source, error))?;
            if !about.is_file() {
                return Err(Error::Invalid("only a file can be sent".into()));
            }
            if about.len() == 0 {
                return Err(Error::Invalid("the file is empty".into()));
            }
            if about.len() > MAX_FILE {
                return Err(Error::Invalid("the file is larger than 500 MB".into()));
            }
            private_folder(&folder).map_err(|error| storage(&folder, error))?;
            let file = Temporary::new(temporary_beside(&folder.join("upload")));
            let mut target =
                create_private(file.path()).map_err(|error| storage(file.path(), error))?;
            let tell = progress.part(0., 0.2, about.len());
            FileEncryptor::new(&key)?
                .run(&mut Stoppable(plain, stop.clone()), &mut target, tell)
                .map_err(|error| match stop.load(Ordering::Relaxed) {
                    true => Error::Cancelled,
                    false => error.into(),
                })?;
            let len = target
                .metadata()
                .map_err(|error| storage(file.path(), error))?
                .len();
            // The file may have grown while it was read.
            if len != encrypted_len(about.len()) {
                return Err(Error::Invalid("the file changed while it was read".into()));
            }
            Ok(Sealed { file, len })
        })
        .await
    }

    /// Sends the encrypted copy where the server asked for it.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload(
        &self,
        session: &Session,
        sealed: &Sealed,
        file_name: &str,
        kind: i64,
        url: &str,
        direct_path: &str,
        renew: Renew<'_>,
        progress: &Progress,
    ) -> Result<()> {
        match kind {
            0 => {
                let form = async move || {
                    let part = self.file_part(sealed, file_name, progress).await?;
                    Ok(multipart::Form::new().part("data", part))
                };
                self.send_form(session, direct_path, &|| Box::pin(form()))
                    .await
                    .map(|_| ())
            }
            1 => {
                self.upload_to_azure(sealed, url.to_owned(), renew, progress)
                    .await
            }
            _ => Err(Error::Invalid(
                "the server wants an unknown kind of upload".into(),
            )),
        }
    }

    /// The oldest way: one request with the key, the name and the content.
    async fn upload_at_once(
        &self,
        session: &Session,
        sealed: &Sealed,
        file_name: &str,
        key: &str,
        path: &str,
        progress: &Progress,
    ) -> Result<Value> {
        let form = async move || {
            let part = self.file_part(sealed, file_name, progress).await?;
            Ok(multipart::Form::new()
                .text("key", key.to_owned())
                .part("data", part))
        };
        self.send_form(session, path, &|| Box::pin(form())).await
    }

    async fn file_part(
        &self,
        sealed: &Sealed,
        file_name: &str,
        progress: &Progress,
    ) -> Result<multipart::Part> {
        let body = self
            .body(sealed.file.path(), 0, sealed.len, sealed.len, progress)
            .await?;
        // The server compares this name with the one it was told before.
        multipart::Part::stream_with_length(body, sealed.len)
            .file_name(file_name.to_owned())
            .mime_str("application/octet-stream")
            .map_err(network)
    }

    /// Part of a file as a request body that reports how far it is.
    async fn body(
        &self,
        path: &Path,
        from: u64,
        len: u64,
        total: u64,
        progress: &Progress,
    ) -> Result<Body> {
        let mut file = tokio::fs::File::open(path)
            .await
            .map_err(|error| storage(path, error))?;
        file.seek(std::io::SeekFrom::Start(from))
            .await
            .map_err(|error| storage(path, error))?;
        let tell = Mutex::new(progress.part(0.2, 1., total));
        let mut done = from;
        let stream = tokio_util::io::ReaderStream::with_capacity(file.take(len), 64 * 1024)
            .inspect(move |chunk| {
                if let Ok(chunk) = chunk {
                    done += chunk.len() as u64;
                    lock(&tell)(done);
                }
            });
        Ok(Body::wrap_stream(stream))
    }

    /// A body can be read once, so a second attempt makes a new one.
    async fn send_form<'a>(
        &self,
        session: &Session,
        path: &str,
        make: &(dyn Fn() -> BoxFuture<'a, Result<multipart::Form>> + Sync),
    ) -> Result<Value> {
        let url = format!("{}{path}", session.urls.api);
        let mut token = session.token(None).await?;
        for last in [false, true] {
            let request = self
                .uploads
                .post(&url)
                .bearer_auth(token.expose())
                .multipart(make().await?);
            let response = request.send().await.map_err(network)?;
            if response.status() == StatusCode::UNAUTHORIZED && !last {
                token = session.token(Some(&token)).await?;
                continue;
            }
            return read(response).await;
        }
        Err(Error::SignedOut)
    }

    async fn upload_to_azure(
        &self,
        sealed: &Sealed,
        mut url: String,
        renew: Renew<'_>,
        progress: &Progress,
    ) -> Result<()> {
        if sealed.len <= AZURE_SINGLE {
            let body = self
                .body(sealed.file.path(), 0, sealed.len, sealed.len, progress)
                .await?;
            let request = azure(&self.uploads, &url, "")?
                .header("x-ms-blob-type", "BlockBlob")
                .header("content-length", sealed.len);
            return azure_answer(request.body(body)).await.map(|_| ());
        }
        let mut blocks = String::new();
        let (mut at, mut number) = (0, 0u32);
        while at < sealed.len {
            url = still_valid(url, renew).await?;
            let len = AZURE_BLOCK.min(sealed.len - at);
            // All ids of a file must have the same length.
            let id = fastwarden_crypto::encode_base64(format!("{number:048}"));
            let body = self
                .body(sealed.file.path(), at, len, sealed.len, progress)
                .await?;
            let query: String = url::form_urlencoded::byte_serialize(id.as_bytes()).collect();
            let request = azure(&self.uploads, &url, &format!("&comp=block&blockid={query}"))?
                .header("content-length", len);
            azure_answer(request.body(body)).await?;
            blocks.push_str(&format!("<Latest>{id}</Latest>"));
            at += len;
            number += 1;
        }
        url = still_valid(url, renew).await?;
        let list =
            format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><BlockList>{blocks}</BlockList>");
        let request = azure(&self.uploads, &url, "&comp=blocklist")?;
        azure_answer(request.body(list)).await.map(|_| ())
    }

    // ------------------------------------------------------ attachments

    pub async fn add_attachment(
        self: &Arc<Self>,
        cipher: Uuid,
        path: PathBuf,
        progress: Progress,
    ) -> Result<()> {
        let open = self.active_open()?;
        // The changes lock is only taken at the end: an upload can take
        // minutes, and the vault must stay usable.
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or_else(|| Error::Invalid("the file has no usable name".into()))?
            .to_owned();
        self.attach(&open, cipher, path, &name, progress).await?;
        let _changes = open.account.changes.lock().await;
        self.refetch(&open, &[cipher]).await
    }

    async fn attach(
        &self,
        open: &Open,
        cipher: Uuid,
        path: PathBuf,
        name: &str,
        progress: Progress,
    ) -> Result<()> {
        let raw = open.raw(cipher)?;
        let item_key = open.keys.item(&raw)?;
        let key = SymmetricKey::generate();
        let sealed = self.seal_file(path, key.clone(), progress.clone()).await?;
        let name = item_key.encrypt_text(name)?.to_string();
        let wrapped = item_key.wrap(&key)?.to_string();
        // Read again: the item may have changed while the file was encrypted.
        let revised = open.raw(cipher)?["revisionDate"].clone();
        let request = json!({
            "key": wrapped,
            "fileName": name,
            "fileSize": sealed.len,
            "adminRequest": false,
            "lastKnownRevisionDate": revised,
        });
        let base = format!("/ciphers/{cipher}/attachment");
        let answer = match open.session.post(&format!("{base}/v2"), &request).await {
            Err(Error::Server {
                status: 404 | 405, ..
            }) => {
                return self
                    .upload_at_once(&open.session, &sealed, &name, &wrapped, &base, &progress)
                    .await
                    .map(|_| ());
            }
            other => other?,
        };
        let id = answer
            .text("attachmentId")
            .ok_or_else(|| Error::Invalid("the server prepared no upload".into()))?;
        let path = format!("{base}/{}", segment(id)?);
        let undo = Undo::new(self, &open.session, path.clone());
        let renew_path = format!("{path}/renew");
        self.upload(
            &open.session,
            &sealed,
            &name,
            answer.number("fileUploadType").unwrap_or(0),
            answer.text("url").unwrap_or_default(),
            &path,
            &|| Box::pin(new_address(&open.session, &renew_path)),
            &progress,
        )
        .await?;
        undo.keep();
        progress.tell(1.);
        Ok(())
    }

    pub async fn save_attachment(
        self: &Arc<Self>,
        cipher: Uuid,
        attachment: String,
        target: PathBuf,
        progress: Progress,
    ) -> Result<()> {
        let open = self.active_open()?;
        self.fetch_attachment(&open, cipher, &attachment, target, progress)
            .await
    }

    async fn fetch_attachment(
        &self,
        open: &Open,
        cipher: Uuid,
        attachment: &str,
        target: PathBuf,
        progress: Progress,
    ) -> Result<()> {
        if target.exists() {
            return Err(Error::Invalid(
                "there is a file with this name already".into(),
            ));
        }
        let raw = open.raw(cipher)?;
        let item_key = open.keys.item(&raw)?;
        let known = raw
            .list("attachments")
            .iter()
            .find(|entry| entry.text("id") == Some(attachment))
            .cloned()
            .ok_or(Error::NotFound)?;
        let path = format!("/ciphers/{cipher}/attachment/{}", segment(attachment)?);
        // The stored address may have run out.
        let fresh = open.session.get(&path).await?;
        let url = fresh
            .text("url")
            .or_else(|| known.text("url"))
            .ok_or_else(|| Error::Invalid("the server sent no address for the file".into()))?;
        let sealed = self.download(url, &progress).await?;
        let key = match known.text("key") {
            Some(wrapped) => item_key.unwrap_key(&wrapped.parse()?)?,
            None => item_key,
        };
        let stop = Arc::new(AtomicBool::new(false));
        let _stop = StopOnDrop(stop.clone());
        blocking(move || {
            let sealed_file = std::fs::File::open(sealed.file.path())
                .map_err(|error| storage(sealed.file.path(), error))?;
            // Beside its final place, and only renamed once it is complete.
            let plain = Temporary::new(temporary_beside(&target));
            let mut file = create_private(plain.path()).map_err(|error| storage(&target, error))?;
            let tell = progress.part(0.8, 1., sealed.len);
            FileDecryptor::new(&key)
                .run(&mut Stoppable(sealed_file, stop.clone()), &mut file, tell)
                .map_err(|error| match stop.load(Ordering::Relaxed) {
                    true => Error::Cancelled,
                    false => error.into(),
                })?;
            file.sync_all().map_err(|error| storage(&target, error))?;
            plain
                .keep_as(&target)
                .map_err(|error| storage(&target, error))?;
            progress.tell(1.);
            Ok(())
        })
        .await
    }

    async fn download(&self, url: &str, progress: &Progress) -> Result<Sealed> {
        let folder = self.transfer_folder();
        private_folder(&folder).map_err(|error| storage(&folder, error))?;
        // The address itself carries the permission. The access token must
        // not go to a storage service.
        let response = self.web.get(url).send().await.map_err(network)?;
        if !response.status().is_success() {
            return Err(refusal(response.status(), &Value::Null));
        }
        let total = response.content_length().unwrap_or(0);
        let file = Temporary::new(temporary_beside(&folder.join("download")));
        let failed = |error| storage(&folder.join("download"), error);
        let mut target = tokio::fs::File::from_std(create_private(file.path()).map_err(failed)?);
        let tell = progress.part(0., 0.8, total);
        let mut len = 0;
        let mut stream = Box::pin(response.bytes_stream());
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(network)?;
            len += chunk.len() as u64;
            if len > encrypted_len(MAX_FILE) {
                return Err(Error::Invalid("the file is larger than 500 MB".into()));
            }
            target.write_all(&chunk).await.map_err(failed)?;
            tell(len);
        }
        target.flush().await.map_err(failed)?;
        Ok(Sealed { file, len })
    }

    pub async fn delete_attachment(
        self: &Arc<Self>,
        cipher: Uuid,
        attachment: String,
    ) -> Result<()> {
        let open = self.active_open()?;
        let _changes = open.account.changes.lock().await;
        open.raw(cipher)?;
        let path = format!("/ciphers/{cipher}/attachment/{}", segment(&attachment)?);
        open.session.delete(&path, None).await?;
        self.refetch(&open, &[cipher]).await
    }

    /// Replaces attachments that have no key of their own with new ones that
    /// do. The caller holds the changes lock.
    pub async fn give_attachments_keys(self: &Arc<Self>, open: &Open, cipher: Uuid) -> Result<()> {
        let raw = open.raw(cipher)?;
        let item_key = open.keys.item(&raw)?;
        let old: Vec<_> = raw
            .list("attachments")
            .iter()
            .filter(|entry| entry.text("key").is_none())
            .collect();
        if old.is_empty() {
            return Ok(());
        }
        let folder = self.transfer_folder();
        private_folder(&folder).map_err(|error| storage(&folder, error))?;
        for entry in old {
            let id = entry.text("id").ok_or(Error::NotFound)?;
            let sealed: EncString = entry.text("fileName").ok_or(Error::NotFound)?.parse()?;
            let name = item_key.decrypt_text(&sealed)?;
            // In memory-backed storage when there is some, since this is the
            // plain content.
            let place = std::env::var_os("XDG_RUNTIME_DIR").map_or(folder.clone(), PathBuf::from);
            let plain = Temporary::new(temporary_beside(&place.join("fastwarden-attachment")));
            let quiet = Progress::new(|_| {});
            self.fetch_attachment(open, cipher, id, plain.path().to_owned(), quiet.clone())
                .await?;
            self.attach(open, cipher, plain.path().to_owned(), &name, quiet)
                .await?;
            open.session
                .delete(
                    &format!("/ciphers/{cipher}/attachment/{}", segment(id)?),
                    None,
                )
                .await?;
        }
        self.refetch(open, &[cipher]).await
    }
}

/// Ids come from the server and go into paths.
fn segment(id: &str) -> Result<&str> {
    match !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_".contains(c))
    {
        true => Ok(id),
        false => Err(Error::Invalid("the server sent an unusable id".into())),
    }
}

fn azure(client: &reqwest::Client, url: &str, extra: &str) -> Result<reqwest::RequestBuilder> {
    let unusable = || Error::Invalid("the server sent an unusable upload address".into());
    let parsed = url::Url::parse(url).map_err(|_| unusable())?;
    let version = parsed
        .query_pairs()
        .find(|(name, _)| name == "sv")
        .map(|(_, version)| version.into_owned())
        .ok_or_else(unusable)?;
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc2822)
        .map_err(|_| unusable())?
        .replace("+0000", "GMT");
    Ok(client
        .put(format!("{url}{extra}"))
        .header("x-ms-date", now)
        .header("x-ms-version", version))
}

async fn azure_answer(request: reqwest::RequestBuilder) -> Result<()> {
    let response = request.send().await.map_err(network)?;
    match response.status() {
        StatusCode::CREATED => Ok(()),
        status => Err(refusal(status, &Value::Null)),
    }
}

/// A large file can take longer than its address is valid.
async fn still_valid(url: String, renew: Renew<'_>) -> Result<String> {
    let ends = url::Url::parse(&url).ok().and_then(|url| {
        let (_, end) = url.query_pairs().find(|(name, _)| name == "se")?;
        json::parse_date(&end)
    });
    let soon = time::OffsetDateTime::now_utc() + Duration::from_secs(60);
    match ends {
        Some(end) if end < soon => renew().await,
        _ => Ok(url),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn ids_cannot_leave_their_path() {
        assert!(segment("abc-1_2").is_ok());
        for bad in ["", "../x", "a/b", "a?b", "a%2f"] {
            assert!(segment(bad).is_err(), "{bad}");
        }
    }

    /// Plays Azure for one upload in blocks: the first address has run out,
    /// so the client must ask for a new one.
    #[test]
    fn azure_gets_its_blocks_in_order() {
        let folder = std::env::temp_dir().join(format!("fastwarden-azure-{}", Uuid::new_v4()));
        let paths = Paths {
            config: folder.join("config"),
            data: folder.join("data"),
            cache: folder.join("cache"),
        };
        let inner = Inner::open(paths, false).unwrap();
        let handle = inner.handle().clone();
        let len = AZURE_SINGLE + 5;
        let path = folder.join("sealed");
        let file = create_private(&path).unwrap();
        file.set_len(len).unwrap();
        let sealed = Sealed {
            file: Temporary::new(path),
            len,
        };

        let seen = handle.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base = format!(
                "http://{}/blob?sv=2024-01-01&sig=x",
                listener.local_addr().unwrap()
            );
            let server = tokio::spawn(async move {
                let mut seen = Vec::new();
                while seen
                    .last()
                    .is_none_or(|(head, _): &(String, u64)| !head.contains("blocklist"))
                {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut buffer = vec![0; 1 << 20];
                    let mut head = Vec::new();
                    let start = loop {
                        let got = socket.read(&mut buffer).await.unwrap();
                        head.extend_from_slice(&buffer[..got]);
                        if let Some(at) = head.windows(4).position(|four| four == b"\r\n\r\n") {
                            break at + 4;
                        }
                    };
                    let text = String::from_utf8_lossy(&head[..start]).to_lowercase();
                    let wanted: u64 = text
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: ")?.parse().ok())
                        .unwrap();
                    let mut body = (head.len() - start) as u64;
                    while body < wanted {
                        body += socket.read(&mut buffer).await.unwrap() as u64;
                    }
                    let answer =
                        b"HTTP/1.1 201 Created\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";
                    socket.write_all(answer).await.unwrap();
                    seen.push((String::from_utf8_lossy(&head[..start]).into_owned(), body));
                }
                seen
            });
            let old = format!("{base}&se=2020-01-01T00:00:00Z");
            let new = format!("{base}&se=2999-01-01T00:00:00Z&new=1");
            let renew = || -> BoxFuture<'_, Result<String>> { Box::pin(async { Ok(new.clone()) }) };
            inner
                .upload_to_azure(&sealed, old, &renew, &Progress::new(|_| {}))
                .await
                .unwrap();
            server.await.unwrap()
        });
        assert_eq!(seen.len(), 10);
        assert_eq!(seen[..9].iter().map(|(_, len)| len).sum::<u64>(), len);
        for (head, _) in &seen {
            assert!(
                head.contains("&new=1") && head.contains("x-ms-version: 2024-01-01"),
                "{head}"
            );
        }
        let _ = std::io::stdout().flush();
        drop(sealed);
        drop(inner);
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
