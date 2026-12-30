//! Which login belongs to which address, and which addresses are safe to open.

use fastwarden_model::{LoginUri, UriMatch};
use url::{Host, Url};

/// Schemes the desktop may open. Anything else could run a program or read a
/// file on behalf of whoever shared the item.
const LAUNCHABLE: [&str; 10] = [
    "https", "http", "ftp", "ftps", "sftp", "ssh", "irc", "ircs", "vnc", "rdp",
];

/// Hosts that must not match a login for their parent domain, because
/// strangers can publish there.
const FOREIGN_HOSTS: [(&str, &str); 1] = [("google.com", "script.google.com")];

/// Reads an address the way people type it: `example.com/login` is a website.
fn parse(uri: &str) -> Option<Url> {
    let uri = uri.trim();
    if uri.contains("://") {
        return Url::parse(uri).ok().filter(Url::has_host);
    }
    let host = uri.split(['/', '?', '#']).next().unwrap_or_default();
    let name = host.rsplit_once(':').map_or(host, |(name, _)| name);
    let looks_like_host = host.starts_with('[')
        || name.eq_ignore_ascii_case("localhost")
        || (name.contains('.') && !name.starts_with('.') && !name.ends_with('.'));
    if !looks_like_host || uri.contains(char::is_whitespace) || host.contains('@') {
        return None;
    }
    Url::parse(&format!("http://{uri}")).ok()
}

/// The host without the port, in lower case.
pub fn host(uri: &str) -> Option<String> {
    let url = parse(uri)?;
    let host = url.host_str()?.trim_end_matches('.').to_lowercase();
    (!host.is_empty()).then_some(host)
}

/// The host, and the port when it is not the scheme's own.
fn host_and_port(uri: &str) -> Option<String> {
    let port = parse(uri)?.port();
    let host = host(uri)?;
    Some(port.map_or(host.clone(), |port| format!("{host}:{port}")))
}

/// The part of the host that its owner registered, by the public suffix list:
/// `example.co.uk` for `www.example.co.uk`. Names and addresses inside a local
/// network stand for themselves. An app is `androidapp://com.example`.
pub fn domain(uri: &str) -> Option<String> {
    let url = parse(uri)?;
    let host = host(uri)?;
    if matches!(url.scheme(), "androidapp" | "iosapp") {
        return Some(format!("{}://{host}", url.scheme()));
    }
    if matches!(url.host(), Some(Host::Ipv4(_) | Host::Ipv6(_)))
        || host.parse::<std::net::IpAddr>().is_ok()
    {
        return Some(host);
    }
    Some(psl::domain_str(&host).map(str::to_owned).unwrap_or(host))
}

/// What a list shows for an address: the host when there is one, otherwise the
/// text itself. Never the user name or password inside an address.
pub fn display(uri: &LoginUri) -> String {
    if uri.match_rule == Some(UriMatch::RegularExpression) {
        return uri.uri.clone();
    }
    host_and_port(&uri.uri).unwrap_or_else(|| uri.uri.clone())
}

/// The address to hand to the desktop, or `None` when opening it is not safe
/// or makes no sense.
pub fn launch_target(uri: &LoginUri) -> Option<String> {
    if uri.match_rule == Some(UriMatch::RegularExpression) || uri.uri.contains(char::is_control) {
        return None;
    }
    let url = parse(&uri.uri)?;
    // `ssh://-oProxyCommand=...` would reach ssh as an option.
    let option = |text: &str| text.starts_with('-') || text.to_lowercase().starts_with("%2d");
    if !LAUNCHABLE.contains(&url.scheme()) || option(url.host_str()?) || option(url.username()) {
        return None;
    }
    Some(url.into())
}

/// Whether a login's address fits the page or app at `target`.
///
/// `default` applies when the address has no rule of its own. Each group in
/// `equivalent` lists domains that count as one, such as `google.com` and
/// `youtube.com`.
pub fn matches(
    uri: &LoginUri,
    target: &str,
    default: UriMatch,
    equivalent: &[Vec<String>],
) -> bool {
    if uri.uri.trim().is_empty() || target.is_empty() {
        return false;
    }
    match uri.match_rule.unwrap_or(default) {
        UriMatch::Domain => matches_domain(&uri.uri, target, equivalent),
        UriMatch::Host => {
            let wanted = host_and_port(&uri.uri);
            wanted.is_some() && wanted == host_and_port(target)
        }
        UriMatch::StartsWith => target.starts_with(uri.uri.as_str()),
        UriMatch::Exact => target == uri.uri,
        UriMatch::RegularExpression => fancy_regex::RegexBuilder::new(&uri.uri)
            .case_insensitive(true)
            // Shared items bring their own patterns; a slow one is no match.
            .backtrack_limit(50_000)
            .build()
            .is_ok_and(|regex| regex.is_match(target).unwrap_or(false)),
        UriMatch::Never => false,
    }
}

fn matches_domain(uri: &str, target: &str, equivalent: &[Vec<String>]) -> bool {
    let (Some(wanted), Some(actual)) = (domain(uri), domain(target)) else {
        return false;
    };
    let same = |a: &str, b: &str| {
        a.eq_ignore_ascii_case(b) || domain(a).is_some_and(|domain| domain.eq_ignore_ascii_case(b))
    };
    let linked = || {
        equivalent.iter().any(|group| {
            group.iter().any(|name| same(name, &wanted))
                && group.iter().any(|name| same(name, &actual))
        })
    };
    if wanted != actual && !linked() {
        return false;
    }
    let target_host = host(target);
    !FOREIGN_HOSTS
        .iter()
        .any(|(parent, foreign)| *parent == wanted && target_host.as_deref() == Some(foreign))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(uri: &str, rule: UriMatch) -> LoginUri {
        LoginUri {
            uri: uri.into(),
            match_rule: Some(rule),
        }
    }

    fn fits(uri: &str, kind: UriMatch, target: &str) -> bool {
        matches(&rule(uri, kind), target, UriMatch::Never, &[])
    }

    #[test]
    fn domains_follow_the_public_suffix_list() {
        let cases = [
            ("https://www.example.co.uk/a", "example.co.uk"),
            ("example.com/login?x=1", "example.com"),
            ("https://alice.github.io", "alice.github.io"),
            ("http://localhost:8080", "localhost"),
            ("http://192.168.1.4:80/", "192.168.1.4"),
            ("http://[::1]:8080/", "[::1]"),
            ("http://nas.lan", "nas.lan"),
            ("https://测试.com", "xn--0zwm56d.com"),
            (
                "androidapp://com.Example.app",
                "androidapp://com.example.app",
            ),
            ("https://EXAMPLE.com.", "example.com"),
        ];
        for (uri, expected) in cases {
            assert_eq!(domain(uri).as_deref(), Some(expected), "{uri}");
        }
        for uri in [
            "",
            "just words",
            "javascript:alert(1)",
            "data:text/html,x",
            "mailto:a@b.c",
        ] {
            assert_eq!(domain(uri), None, "{uri}");
        }
    }

    #[test]
    fn domain_rule() {
        use UriMatch::Domain;
        assert!(fits(
            "https://example.com",
            Domain,
            "https://login.example.com/x"
        ));
        assert!(!fits(
            "https://example.com",
            Domain,
            "https://example.com.evil.net"
        ));
        assert!(!fits(
            "https://alice.github.io",
            Domain,
            "https://mallory.github.io"
        ));
        assert!(!fits("https://a.co.uk", Domain, "https://b.co.uk"));
        assert!(!fits("http://10.0.0.1", Domain, "http://10.0.0.2"));
        assert!(fits(
            "https://google.com",
            Domain,
            "https://mail.google.com"
        ));
        assert!(!fits(
            "https://google.com",
            Domain,
            "https://script.google.com/x"
        ));
        assert!(fits("https://测试.com", Domain, "https://xn--0zwm56d.com"));
    }

    #[test]
    fn equivalent_domains() {
        let groups = vec![vec!["google.com".into(), "youtube.com".into()]];
        let google = rule("https://google.com", UriMatch::Domain);
        assert!(matches(
            &google,
            "https://www.youtube.com",
            UriMatch::Never,
            &groups
        ));
        assert!(!matches(
            &google,
            "https://example.com",
            UriMatch::Never,
            &groups
        ));
    }

    #[test]
    fn other_rules() {
        use UriMatch::*;
        assert!(fits(
            "https://example.com:8443",
            Host,
            "https://example.com:8443/x"
        ));
        assert!(!fits(
            "https://example.com:8443",
            Host,
            "https://example.com/x"
        ));
        assert!(!fits(
            "https://example.com",
            Host,
            "https://www.example.com"
        ));
        assert!(fits(
            "https://example.com/a",
            StartsWith,
            "https://example.com/a/b"
        ));
        assert!(!fits(
            "https://example.com/a",
            Exact,
            "https://example.com/a/b"
        ));
        assert!(fits(
            r"^https://(?!evil)\w+\.example\.com/",
            RegularExpression,
            "https://A.example.com/"
        ));
        assert!(!fits(r"(", RegularExpression, "("));
        assert!(!fits("https://example.com", Never, "https://example.com"));
        let unset = LoginUri {
            uri: "https://example.com".into(),
            match_rule: None,
        };
        assert!(matches(&unset, "https://example.com", Exact, &[]));
    }

    #[test]
    fn a_hostile_pattern_gives_up() {
        let start = std::time::Instant::now();
        let target = format!("https://{}!", "a".repeat(5_000));
        assert!(!fits(
            r"(?=(a+)+$)\1b",
            UriMatch::RegularExpression,
            &target
        ));
        assert!(start.elapsed().as_secs() < 5);
    }

    #[test]
    fn launches_only_known_schemes() {
        let launch = |uri: &str| {
            launch_target(&LoginUri {
                uri: uri.into(),
                match_rule: None,
            })
        };
        assert_eq!(
            launch("example.com").as_deref(),
            Some("http://example.com/")
        );
        assert_eq!(
            launch("HTTPS://example.com/a").as_deref(),
            Some("https://example.com/a")
        );
        assert!(launch("ssh://root@host.example").is_some());
        for uri in [
            "file:///etc/passwd",
            "javascript://example.com/%0aalert(1)",
            "data:text/html,x",
            "smb://host/x",
            "androidapp://com.example",
            "ssh://-oProxyCommand=x/",
            "ssh://-oProxyCommand=x@host/",
            "https://example.com/\nX",
            "words",
        ] {
            assert_eq!(launch(uri), None, "{uri}");
        }
        assert_eq!(
            launch_target(&rule("https://example.com", UriMatch::RegularExpression)),
            None
        );
    }

    #[test]
    fn shows_the_host() {
        let show = |uri: &str| {
            display(&LoginUri {
                uri: uri.into(),
                match_rule: None,
            })
        };
        assert_eq!(
            show("https://user:pw@www.example.com:8443/x"),
            "www.example.com:8443"
        );
        assert_eq!(show("my router"), "my router");
    }
}
