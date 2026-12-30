//! What a client wants signed, read from the bytes themselves.

use std::path::PathBuf;

use signature::Verifier;
use ssh_key::{
    HashAlg, KnownHosts, PublicKey, Signature, known_hosts::HostPatterns, public::KeyData,
};

use super::wire::Reader;

const USERAUTH_REQUEST: u8 = 50;

/// What the signature is for.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// Logging in to an SSH server as `user`.
    Login { user: String },
    /// A signature in OpenSSH's file format: `git` for commits and tags, `file`
    /// for `ssh-keygen -Y sign`, or any other name.
    Signature { namespace: String },
    /// Bytes in no format we know.
    Other,
}

/// The server a login goes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    /// `SHA256:...` of the server's key.
    pub fingerprint: String,
    /// Names that `known_hosts` lists for that key. Empty when it is not listed
    /// or the file holds only hashed names.
    pub names: Vec<String>,
}

/// A parsed signing request, before anyone approved it.
pub struct Parsed {
    pub purpose: Purpose,
    /// The session a login belongs to.
    pub session: Option<Vec<u8>>,
    /// The server key inside a host-bound login.
    pub host_key: Option<Vec<u8>>,
}

/// Classifies `data`, which `key` is asked to sign.
pub fn parse(data: &[u8], key: &[u8]) -> Parsed {
    if let Some(login) = parse_login(data, key) {
        return login;
    }
    let purpose =
        parse_signature(data).map_or(Purpose::Other, |namespace| Purpose::Signature { namespace });
    Parsed {
        purpose,
        session: None,
        host_key: None,
    }
}

/// RFC 4252 section 7, and OpenSSH's host-bound variant.
fn parse_login(data: &[u8], key: &[u8]) -> Option<Parsed> {
    let mut r = Reader(data);
    let session = r.string()?;
    if r.byte()? != USERAUTH_REQUEST {
        return None;
    }
    let user = r.text()?.to_owned();
    if r.string()? != b"ssh-connection" {
        return None;
    }
    let bound = match r.string()? {
        b"publickey" => false,
        b"publickey-hostbound-v00@openssh.com" => true,
        _ => return None,
    };
    if !r.boolean()? {
        return None;
    }
    let _algorithm = r.string()?;
    if r.string()? != key {
        return None;
    }
    let host_key = if bound {
        Some(r.string()?.to_vec())
    } else {
        None
    };
    r.is_empty().then(|| Parsed {
        purpose: Purpose::Login { user },
        session: Some(session.to_vec()),
        host_key,
    })
}

/// OpenSSH's PROTOCOL.sshsig.
fn parse_signature(data: &[u8]) -> Option<String> {
    let mut r = Reader(data.strip_prefix(b"SSHSIG")?);
    let namespace = r.text()?.to_owned();
    let _reserved = r.string()?;
    let _hash_name = r.string()?;
    let _hash = r.string()?;
    (r.is_empty() && !namespace.is_empty()).then_some(namespace)
}

/// One `session-bind@openssh.com` message: which server a session belongs to,
/// signed by that server.
#[derive(Clone)]
pub struct Binding {
    pub session: Vec<u8>,
    pub host_key: Vec<u8>,
    /// The connection forwards the agent to that server, rather than logging in.
    pub forwarding: bool,
}

impl Binding {
    /// The binding, and whether the server's signature proves it.
    pub fn parse(mut r: Reader<'_>) -> Option<(Self, bool)> {
        let host_key = r.string()?;
        let session = r.string()?;
        let signature = r.string()?;
        let forwarding = r.boolean()?;
        if !r.is_empty() {
            return None;
        }
        let proven = verify(host_key, session, signature).is_some();
        Some((
            Self {
                session: session.to_vec(),
                host_key: host_key.to_vec(),
                forwarding,
            },
            proven,
        ))
    }
}

fn verify(host_key: &[u8], session: &[u8], signature: &[u8]) -> Option<()> {
    let key = plain_key(host_key)?;
    let signature = Signature::try_from(signature).ok()?;
    key.verify(session, &signature).ok()
}

/// The key itself, also when the server presents a certificate for it.
fn plain_key(blob: &[u8]) -> Option<KeyData> {
    let key = PublicKey::from_bytes(blob).ok()?;
    match key.key_data().certificate() {
        Some(certificate) => Some(certificate.public_key().clone()),
        None => Some(key.key_data().clone()),
    }
}

/// Describes the server that owns `host_key`.
pub fn describe_host(host_key: &[u8], known_hosts: &[PathBuf]) -> Option<Host> {
    let key = plain_key(host_key)?;
    let mut names = Vec::new();
    for file in known_hosts {
        let Ok(text) = std::fs::read_to_string(file) else {
            continue;
        };
        for entry in KnownHosts::new(&text).flatten() {
            if entry.marker().is_some() || *entry.public_key().key_data() != key {
                continue;
            }
            if let HostPatterns::Patterns(patterns) = entry.host_patterns() {
                for name in patterns {
                    if !names.contains(name) {
                        names.push(name.clone());
                    }
                }
            }
        }
    }
    Some(Host {
        fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
        names,
    })
}

#[cfg(test)]
mod tests {
    use super::{super::wire::Writer, *};

    fn login(method: &str, key: &[u8], extra: Option<&[u8]>) -> Vec<u8> {
        let mut w = Writer::default().string(b"session");
        w.0.push(USERAUTH_REQUEST);
        let mut w = w.string("git").string("ssh-connection").string(method);
        w.0.push(1);
        let w = w.string("ssh-ed25519").string(key);
        match extra {
            Some(extra) => w.string(extra).0,
            None => w.0,
        }
    }

    #[test]
    fn recognizes_logins() {
        let plain = parse(&login("publickey", b"key", None), b"key");
        assert_eq!(plain.purpose, Purpose::Login { user: "git".into() });
        assert_eq!(plain.host_key, None);

        let bound = parse(
            &login("publickey-hostbound-v00@openssh.com", b"key", Some(b"host")),
            b"key",
        );
        assert_eq!(bound.purpose, Purpose::Login { user: "git".into() });
        assert_eq!(bound.host_key.as_deref(), Some(&b"host"[..]));
    }

    #[test]
    fn a_login_for_another_key_or_with_extra_bytes_is_not_a_login() {
        assert_eq!(
            parse(&login("publickey", b"key", None), b"other").purpose,
            Purpose::Other
        );
        assert_eq!(
            parse(&login("publickey", b"key", Some(b"x")), b"key").purpose,
            Purpose::Other
        );
    }

    #[test]
    fn never_panics_on_short_input() {
        let full = login("publickey", b"key", None);
        for end in 0..full.len() {
            assert_eq!(parse(&full[..end], b"key").purpose, Purpose::Other);
        }
        assert_eq!(
            parse(b"SSHSIG\xff\xff\xff\xff", b"key").purpose,
            Purpose::Other
        );
    }
}
