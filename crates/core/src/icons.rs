//! Website icons, from the server's icon service, kept on disk.

use std::{path::PathBuf, sync::Arc, time::Duration};

use url::{Host, Url};

use crate::{
    http::body,
    state::{Inner, lock},
    store::write_bytes,
    urls::Urls,
    *,
};

const WEEK: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_ICON: usize = 1024 * 1024;

/// The public host of a login's address. An internal name or an address in
/// the local network says something about the user and has no public icon.
fn host(uri: &str) -> Option<String> {
    let uri = uri.trim();
    let url = match uri.contains("://") {
        true => Url::parse(uri),
        false => Url::parse(&format!("https://{uri}")),
    }
    .ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let Host::Domain(host) = url.host()? else {
        return None;
    };
    let host = host.trim_end_matches('.').to_lowercase();
    let last = host.rsplit_once('.')?.1;
    let private = [
        "local",
        "localhost",
        "internal",
        "lan",
        "home",
        "corp",
        "onion",
        "arpa",
        "test",
    ];
    let safe = host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-._".contains(c));
    (safe && !host.starts_with('.') && host.len() < 250 && !private.contains(&last)).then_some(host)
}

/// Only pictures a decoder for pixels reads. An SVG can hold much more.
fn is_picture(bytes: &[u8]) -> bool {
    let magic: [&[u8]; 6] = [
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF8",
        b"\0\0\x01\0",
        b"BM",
        b"RIFF",
    ];
    magic.iter().any(|magic| bytes.starts_with(magic))
}

impl Inner {
    pub async fn icon(self: &Arc<Self>, uri: String) -> WebsiteIcon {
        if !lock(&self.state).settings.show_website_icons {
            return WebsiteIcon::None;
        }
        let Some(host) = host(&uri) else {
            return WebsiteIcon::None;
        };
        // A list shows the same site many times at once. One request serves all.
        let turn = self
            .icons
            .lock()
            .await
            .entry(host.clone())
            .or_default()
            .clone();
        let found = {
            let _turn = turn.lock().await;
            self.find_icon(&host).await
        };
        self.icons.lock().await.remove(&host);
        found.map_or(WebsiteIcon::None, WebsiteIcon::Image)
    }

    async fn find_icon(&self, host: &str) -> Option<PathBuf> {
        let folder = self.paths.cache.join("icons");
        // An empty file remembers that the site has none.
        let path = folder.join(format!("{host}.png"));
        let known = std::fs::metadata(&path).ok();
        let picture = known.as_ref().is_some_and(|known| known.len() > 0);
        let fresh = known
            .and_then(|known| known.modified().ok()?.elapsed().ok())
            .is_some_and(|age| age < WEEK * if picture { 4 } else { 1 });
        let old = picture.then(|| path.clone());
        if fresh {
            return old;
        }
        let server = match self.active() {
            Ok(account) => account.live().file.server.clone(),
            Err(_) => lock(&self.state).settings.last_server.clone(),
        };
        let urls = Urls::new(&server).ok()?;
        let request = self.web.get(format!("{}/{host}/icon.png", urls.icons));
        let Ok(response) = request.timeout(Duration::from_secs(20)).send().await else {
            return old;
        };
        let missing = matches!(response.status().as_u16(), 404 | 410);
        if !response.status().is_success() && !missing {
            return old;
        }
        let Ok(bytes) = body(response, MAX_ICON).await else {
            return old;
        };
        let good = !missing && is_picture(&bytes);
        let saved = write_bytes(&path, if good { &bytes } else { &[] });
        (good && saved.is_ok()).then_some(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_sites_are_asked_for() {
        assert_eq!(
            host("https://GitHub.com/login").as_deref(),
            Some("github.com")
        );
        assert_eq!(host("example.org").as_deref(), Some("example.org"));
        for private in [
            "http://192.168.1.1/",
            "http://[::1]/",
            "grafana.internal:3000",
            "http://localhost:8080",
            "http://printer/",
            "androidapp://com.example",
            "",
            "https://",
        ] {
            assert_eq!(host(private), None, "{private}");
        }
    }
}
