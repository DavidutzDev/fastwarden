//! Which logins fit the window that quick access was opened over.
//!
//! Wayland tells the title of a window and not the address of a page. So this
//! only decides what comes first in the list. The user still picks.

use fastwarden_core::model::{Cipher, CipherData};
use fastwarden_platform::autotype::ActiveWindow;
use fastwarden_transfer::{search::fold, uri};

const BROWSERS: [&str; 10] = [
    "firefox",
    "zen",
    "librewolf",
    "waterfox",
    "chromium",
    "chrome",
    "brave",
    "vivaldi",
    "edge",
    "opera",
];

/// Shorter names are part of too many titles.
const SHORTEST: usize = 3;

pub struct Target {
    /// What the list says it is for.
    pub label: String,
    words: Vec<String>,
    hosts: Vec<String>,
}

fn words(text: &str) -> Vec<String> {
    fold(text)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(str::to_owned)
        .collect()
}

fn names_a_browser(text: &str) -> bool {
    words(text)
        .iter()
        .any(|word| BROWSERS.contains(&word.as_str()))
}

/// The title without the name of the browser at its end.
fn page(title: &str) -> &str {
    [" \u{2014} ", " \u{2013} ", " - "]
        .into_iter()
        .filter_map(|line| title.rsplit_once(line))
        .filter(|(_, end)| names_a_browser(end))
        .map(|(page, _)| page)
        // The last dash of them all: the page's own title can have some too.
        .max_by_key(|page| page.len())
        .unwrap_or(title)
}

impl Target {
    pub fn new(window: &ActiveWindow) -> Option<Self> {
        let browser = names_a_browser(&window.app_id);
        let title = if browser {
            page(&window.title)
        } else {
            &window.title
        };
        let mut words = words(title);
        // The program itself is what a login is for, unless it is a browser.
        if !browser {
            words.extend(self::words(&window.app_id));
        }
        let hosts = title
            .split(|c: char| c.is_whitespace() || "()[]<>|,".contains(c))
            .filter_map(uri::host)
            .collect();
        let label = match title.trim() {
            "" => window.app_id.clone(),
            title => title.to_owned(),
        };
        (!words.is_empty()).then_some(Self {
            label,
            words,
            hosts,
        })
    }

    /// Whether `name` is in the title as whole words. Spaces do not count:
    /// `bankofamerica` is in "Bank of America".
    fn says(&self, name: &str) -> bool {
        let name = words(name).concat();
        name.chars().count() >= SHORTEST
            && (0..self.words.len()).any(|start| {
                let mut rest = name.as_str();
                for word in &self.words[start..] {
                    match rest.strip_prefix(word.as_str()) {
                        Some("") => return true,
                        Some(more) => rest = more,
                        None => return false,
                    }
                }
                false
            })
    }

    /// How well an item fits. Zero is not at all.
    pub fn fits(&self, cipher: &Cipher) -> u8 {
        let CipherData::Login(login) = &cipher.data else {
            return 0;
        };
        let by_address = login
            .uris
            .iter()
            .filter_map(|address| {
                let host = uri::host(&address.uri)?;
                let domain = uri::domain(&address.uri)?;
                if self.hosts.contains(&host) {
                    return Some(4);
                }
                if self
                    .hosts
                    .iter()
                    .any(|shown| uri::domain(shown).as_ref() == Some(&domain))
                {
                    return Some(3);
                }
                let is_number = host.parse::<std::net::IpAddr>().is_ok();
                let owner = domain.split('.').next()?;
                (!is_number && !domain.contains("://") && self.says(owner)).then_some(2)
            })
            .max()
            .unwrap_or(0);
        by_address.max(u8::from(self.says(&cipher.name)))
    }
}

#[cfg(test)]
mod tests {
    use fastwarden_core::model::{Login, LoginUri};

    use super::*;

    fn login(name: &str, address: &str) -> Cipher {
        let mut cipher = Cipher::new(CipherData::Login(Login {
            uris: vec![LoginUri {
                uri: address.into(),
                match_rule: None,
            }],
            ..Default::default()
        }));
        cipher.name = name.into();
        cipher
    }

    fn fits(app_id: &str, title: &str, name: &str, address: &str) -> u8 {
        let window = ActiveWindow {
            app_id: app_id.into(),
            title: title.into(),
        };
        Target::new(&window).map_or(0, |target| target.fits(&login(name, address)))
    }

    #[test]
    fn a_page_brings_its_logins() {
        let zen = "zen-beta";
        let title = "Sign in to GitHub \u{b7} GitHub \u{2014} Zen Browser";
        assert_eq!(fits(zen, title, "Work", "https://github.com/login"), 2);
        assert_eq!(fits(zen, title, "GitHub", ""), 1);
        assert_eq!(fits(zen, title, "GitLab", "https://gitlab.com"), 0);
        let bank = "Bank of America - Online \u{2014} Mozilla Firefox";
        assert_eq!(
            fits("firefox", bank, "", "https://www.bankofamerica.com"),
            2
        );
        assert_eq!(fits("firefox", bank, "Ameri", "https://ameri.example"), 0);
        let google = "Inloggen - Google Accounts \u{2014} Zen Browser";
        assert_eq!(fits(zen, google, "", "https://accounts.google.com"), 2);
        // The address is in the title: the exact host comes first.
        let shown = "cloud.example.co.uk - Chromium";
        assert_eq!(fits("chromium", shown, "", "cloud.example.co.uk"), 4);
        assert_eq!(fits("chromium", shown, "", "https://example.co.uk"), 3);
    }

    #[test]
    fn the_browser_itself_is_not_the_page() {
        let title = "News \u{2014} Zen Browser";
        assert_eq!(fits("zen-beta", title, "Zen", "https://zen-browser.app"), 0);
        assert_eq!(fits("zen-beta", "News - Zen life", "Life", ""), 0);
        assert_eq!(
            fits("firefox", "Firefox", "GitHub", "https://github.com"),
            0
        );
    }

    #[test]
    fn a_program_brings_its_logins() {
        assert_eq!(
            fits("discord", "#general", "Chat", "https://discord.com"),
            2
        );
        assert_eq!(fits("com.spotify.Client", "A song", "Spotify", ""), 1);
        assert_eq!(fits("", "", "Spotify", ""), 0);
    }

    #[test]
    fn short_names_and_numbers_do_not_count() {
        assert_eq!(fits("zen", "Home / X", "X", "https://x.com"), 0);
        assert_eq!(fits("zen", "192 things", "Router", "http://192.168.1.1"), 0);
    }
}
