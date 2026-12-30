//! Engine errors as sentences. Each says what happened and what to do.

use fastwarden_core::{Error, Tampering};
use gpui_kit::SharedString;

use crate::tr;

pub fn text(error: &Error) -> SharedString {
    match error {
        Error::Network(reason) => {
            // The reason helps whoever runs the server. The user gets a
            // sentence without it.
            tracing::warn!("network: {reason}");
            tr!("error-network")
        }
        Error::Server { status: 429, .. } => tr!("error-too-many"),
        Error::Server { message, status } if message.trim().is_empty() => {
            tr!("error-server", status = i64::from(*status))
        }
        Error::Server { message, .. } => known(message)
            // The server's own words, in its own language. Nothing else explains
            // a rare refusal better.
            .unwrap_or_else(|| message.trim().to_owned().into()),
        Error::WrongPassword => tr!("error-wrong-password"),
        Error::WrongPin { attempts_left: 0 } => tr!("error-pin-off"),
        Error::WrongPin { attempts_left } => {
            tr!("error-wrong-pin", count = i64::from(*attempts_left))
        }
        Error::Locked => tr!("error-locked"),
        Error::SignedOut => tr!("error-signed-out"),
        Error::NotFound => tr!("error-not-found"),
        Error::PremiumRequired => tr!("error-premium"),
        Error::Policy(policy) => tr!("error-policy", policy = policy.as_str()),
        Error::Conflict => tr!("error-conflict"),
        Error::Crypto(reason) => {
            tracing::warn!("crypto: {reason}");
            tr!("error-crypto")
        }
        Error::Tampered(what) => {
            tracing::warn!("{what}");
            match what {
                Tampering::DeviceKey => tr!("error-device-key"),
                Tampering::WeakerPassword => tr!("error-weaker-password"),
                Tampering::OlderKeys => tr!("error-older-keys"),
                Tampering::Unconfirmed => tr!("error-unconfirmed"),
            }
        }
        Error::Redirected(target) => tr!("error-redirected", target = target.as_str()),
        Error::Invalid(reason) => {
            ours(reason).unwrap_or_else(|| tr!("error-invalid", reason = reason.as_str()))
        }
        Error::Storage(reason) => tr!("error-storage", reason = reason.as_str()),
        Error::Cancelled => tr!("error-cancelled"),
    }
}

/// The refusals everybody meets, in the user's language. The servers only speak
/// English, and Vaultwarden adds its clock and the caller's address.
fn known(message: &str) -> Option<SharedString> {
    let message = message.to_lowercase();
    let says = |part: &str| message.contains(part);
    if says("username or password is incorrect") {
        Some(tr!("error-wrong-login"))
    } else if says("invalid totp code") || says("two-step token is invalid") {
        Some(tr!("error-wrong-code"))
    } else if says("authrequest doesn't exist") {
        // Vaultwarden, when this device never signed in to the account.
        Some(tr!("error-new-device"))
    } else {
        None
    }
}

/// The refusals of the engine a user can cause, in the user's language. The rest
/// is for whoever runs the server, and stays in English.
fn ours(reason: &str) -> Option<SharedString> {
    Some(match reason {
        "the file is larger than 500 MB" => tr!("refusal-file-too-large"),
        "the file is empty" => tr!("refusal-file-empty"),
        "only a file can be sent" => tr!("refusal-file-only"),
        "the file changed while it was read" => tr!("refusal-file-changed"),
        "the file has no usable name" => tr!("refusal-file-name"),
        "there is a file with this name already" => tr!("refusal-file-exists"),
        "the PIN needs at least 4 characters" => tr!("refusal-pin-short"),
        "PIN unlock is off" => tr!("refusal-pin-unset"),
        "the system keyring no longer has the key" => tr!("refusal-keyring-empty"),
        "this account has no master password" => tr!("refusal-no-password"),
        "you may read this item but not change it" => tr!("refusal-read-only"),
        "the item could not be decrypted, so it cannot be saved" => tr!("refusal-broken-item"),
        "an item cannot be decrypted and would be lost. Delete it first." => {
            tr!("refusal-broken-lost")
        }
        "an account from another server address has the same id. Remove it from Fastwarden first." =>
        {
            tr!("refusal-same-id")
        }
        "The other device refused the request." => tr!("refusal-device-refused"),
        "The other device approved without sending the key." => tr!("refusal-device-no-key"),
        _ => return None,
    })
}

/// Whether the failure means "no connection" and not "refused".
pub fn is_offline(error: &Error) -> bool {
    matches!(error, Error::Network(_))
}

#[cfg(test)]
mod tests {
    /// A text that changes in the engine would fall back to English unseen.
    #[test]
    fn the_engine_still_says_this() {
        let own = include_str!("errors.rs");
        let start = own.find("fn ours(").unwrap();
        let ours = &own[start..start + own[start..].find("_ => return None").unwrap()];
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../core/src");
        let engine: String = std::fs::read_dir(folder)
            .unwrap()
            .map(|file| std::fs::read_to_string(file.unwrap().path()).unwrap())
            .collect();
        let texts: Vec<&str> = ours
            .lines()
            .filter_map(|line| line.trim().strip_prefix('"')?.split_once('"'))
            .map(|(text, _)| text)
            .collect();
        assert!(texts.len() > 10);
        for text in texts {
            assert!(engine.contains(&format!("\"{text}\"")), "{text}");
        }
    }
}
