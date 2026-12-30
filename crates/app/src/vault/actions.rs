//! What the user can do with items. Buttons, menus and shortcuts all come
//! here, so they agree on names, reprompt and messages.

use fastwarden_core::model::{Cipher, CipherData, CipherKind, Secret, Uuid};
use fastwarden_transfer::{totp::Totp, uri};
use gpui_kit::*;

use super::{model::VaultModel, reprompt};
use crate::{
    clipboard,
    kit::{Icon, dialog, toast},
    shell::{Shell, act},
    tr,
};

/// A value of an item that people copy without opening it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Part {
    Username,
    Password,
    Code,
    Number,
    SecurityCode,
    Email,
    Phone,
    Notes,
    PublicKey,
    Fingerprint,
    AccountNumber,
    Iban,
    LicenseNumber,
    PassportNumber,
}

impl Part {
    /// In the order the row shows them.
    pub fn of(kind: CipherKind) -> &'static [Self] {
        match kind {
            CipherKind::Login => &[Self::Username, Self::Password, Self::Code],
            CipherKind::Card => &[Self::Number, Self::SecurityCode],
            CipherKind::Identity => &[Self::Email, Self::Phone],
            CipherKind::SecureNote => &[Self::Notes],
            CipherKind::SshKey => &[Self::PublicKey, Self::Fingerprint],
            CipherKind::BankAccount => &[Self::AccountNumber, Self::Iban],
            CipherKind::DriversLicense => &[Self::LicenseNumber],
            CipherKind::Passport => &[Self::PassportNumber],
        }
    }

    /// What Enter copies.
    pub fn main(cipher: &Cipher) -> Option<Self> {
        let order: &[Self] = match cipher.kind() {
            CipherKind::Login => &[Self::Password, Self::Username, Self::Code],
            kind => Self::of(kind),
        };
        order.iter().copied().find(|part| part.is_in(cipher))
    }

    pub fn icon(self) -> Icon {
        match self {
            Self::Username => Icon::User,
            Self::Password => Icon::Password,
            Self::Code => Icon::Clock,
            Self::Number => Icon::Card,
            Self::SecurityCode => Icon::ShieldCheck,
            Self::Email => Icon::Envelope,
            Self::Phone => Icon::Devices,
            Self::Notes => Icon::Note,
            Self::PublicKey => Icon::Key,
            Self::Fingerprint => Icon::Fingerprint,
            Self::AccountNumber => Icon::Bank,
            Self::Iban => Icon::Globe,
            Self::LicenseNumber | Self::PassportNumber => Icon::Identity,
        }
    }

    /// For the parts of a login that quick access types alone.
    pub fn name(self) -> SharedString {
        match self {
            Self::Username => tr!("fill-username"),
            Self::Password => tr!("fill-password"),
            Self::Code => tr!("fill-code"),
            _ => tr!("fill-value"),
        }
    }

    pub fn copy_label(self) -> SharedString {
        match self {
            Self::Username => tr!("copy-username"),
            Self::Password => tr!("copy-password"),
            Self::Code => tr!("copy-code"),
            Self::Number => tr!("copy-card-number"),
            Self::SecurityCode => tr!("copy-security-code"),
            Self::Email => tr!("copy-email"),
            Self::Phone => tr!("copy-phone"),
            Self::Notes => tr!("copy-notes"),
            Self::PublicKey => tr!("copy-public-key"),
            Self::Fingerprint => tr!("copy-fingerprint"),
            Self::AccountNumber => tr!("copy-account-number"),
            Self::Iban => tr!("copy-iban"),
            Self::LicenseNumber => tr!("copy-license-number"),
            Self::PassportNumber => tr!("copy-passport-number"),
        }
    }

    fn copied(self) -> SharedString {
        match self {
            Self::Username => tr!("copied-username"),
            Self::Password => tr!("copied-password"),
            Self::Code => tr!("copied-code"),
            Self::Number => tr!("copied-card-number"),
            Self::SecurityCode => tr!("copied-security-code"),
            Self::Email => tr!("copied-email"),
            Self::Phone => tr!("copied-phone"),
            Self::Notes => tr!("copied-notes"),
            Self::PublicKey => tr!("copied-public-key"),
            Self::Fingerprint => tr!("copied-fingerprint"),
            Self::AccountNumber => tr!("copied-account-number"),
            Self::Iban => tr!("copied-iban"),
            Self::LicenseNumber => tr!("copied-license-number"),
            Self::PassportNumber => tr!("copied-passport-number"),
        }
    }

    /// Whether the master password is asked for first, when the item wants it.
    pub fn is_secret(self) -> bool {
        !matches!(
            self,
            Self::Username | Self::Email | Self::Phone | Self::PublicKey | Self::Fingerprint
        )
    }

    fn stored(self, cipher: &Cipher) -> &str {
        match (self, &cipher.data) {
            (Self::Username, CipherData::Login(login)) => &login.username,
            (Self::Password, CipherData::Login(login)) if cipher.access.view_password => {
                &login.password
            }
            (Self::Code, CipherData::Login(login)) => &login.totp,
            (Self::Number, CipherData::Card(card)) => &card.number,
            (Self::SecurityCode, CipherData::Card(card)) => &card.code,
            (Self::Email, CipherData::Identity(identity)) => &identity.email,
            (Self::Phone, CipherData::Identity(identity)) => &identity.phone,
            (Self::Notes, _) => &cipher.notes,
            (Self::PublicKey, CipherData::SshKey(key)) => &key.public_key,
            (Self::Fingerprint, CipherData::SshKey(key)) => &key.fingerprint,
            (Self::AccountNumber, CipherData::BankAccount(account)) => &account.account_number,
            (Self::Iban, CipherData::BankAccount(account)) => &account.iban,
            (Self::LicenseNumber, CipherData::DriversLicense(license)) => &license.license_number,
            (Self::PassportNumber, CipherData::Passport(passport)) => &passport.passport_number,
            _ => "",
        }
    }

    pub fn is_in(self, cipher: &Cipher) -> bool {
        !cipher.broken && !self.stored(cipher).is_empty()
    }

    /// The code of this moment for a one-time password, the stored text for
    /// everything else.
    pub fn value(self, cipher: &Cipher) -> Option<Secret> {
        let stored = self.stored(cipher);
        match self {
            Self::Code => Totp::parse(stored)
                .ok()
                .map(|totp| totp.code_at(unix_now()).into()),
            _ => (!stored.is_empty()).then(|| stored.into()),
        }
    }
}

pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn model(cx: &App) -> Entity<VaultModel> {
    Shell::global(cx).read(cx).vault.clone()
}

/// Runs `then` at once, or after the master password when the item asks for it.
pub fn guarded(
    cipher: &Cipher,
    window: &mut Window,
    cx: &mut App,
    then: impl FnOnce(&mut Window, &mut App) + 'static,
) {
    match cipher.id {
        Some(id) if !model(cx).read(cx).may_use(cipher) => reprompt::ask(id, window, cx, then),
        // Later, because the caller is often an entity in the middle of an
        // update that `then` updates again.
        _ => window.defer(cx, then),
    }
}

pub fn copy_part(cipher: &Cipher, part: Part, window: &mut Window, cx: &mut App) {
    let item = cipher.clone();
    let copy = move |window: &mut Window, cx: &mut App| match part.value(&item) {
        Some(value) => {
            clipboard::copy(&value, window, cx);
            toast::done(part.copied(), window, cx);
        }
        None => toast::failed(tr!("code-unreadable"), window, cx),
    };
    if part.is_secret() {
        guarded(cipher, window, cx, copy)
    } else {
        copy(window, cx)
    }
}

/// The first address of a login that is safe to open.
pub fn website(cipher: &Cipher) -> Option<String> {
    cipher.login()?.uris.iter().find_map(uri::launch_target)
}

pub fn set_favorite(cipher: &Cipher, window: &mut Window, cx: &mut App) {
    let Some(id) = cipher.id else { return };
    let (backend, favorite) = (Shell::global(cx).read(cx).backend.clone(), !cipher.favorite);
    act(
        async move { backend.set_favorite(id, favorite).await },
        None,
        window,
        cx,
    );
}

pub fn move_to_folder(ids: Vec<Uuid>, folder: Option<Uuid>, window: &mut Window, cx: &mut App) {
    let backend = Shell::global(cx).read(cx).backend.clone();
    let name = folder.and_then(|id| model(cx).read(cx).owner_name(id));
    let done = match name {
        Some(name) => tr!("moved-to", folder = name.as_ref()),
        None => tr!("moved-out"),
    };
    act(
        async move { backend.move_to_folder(ids, folder).await },
        Some(done),
        window,
        cx,
    );
}

pub fn archive(ids: Vec<Uuid>, archived: bool, window: &mut Window, cx: &mut App) {
    let backend = Shell::global(cx).read(cx).backend.clone();
    let count = ids.len();
    let done = if archived {
        tr!("archived", count = count)
    } else {
        tr!("unarchived", count = count)
    };
    act(
        async move { backend.archive(ids, archived).await },
        Some(done),
        window,
        cx,
    );
}

/// No question first: the trash keeps items for 30 days.
pub fn trash(ids: Vec<Uuid>, window: &mut Window, cx: &mut App) {
    let backend = Shell::global(cx).read(cx).backend.clone();
    let done = tr!("trashed", count = ids.len());
    act(
        async move { backend.trash(ids).await },
        Some(done),
        window,
        cx,
    );
}

pub fn restore(ids: Vec<Uuid>, window: &mut Window, cx: &mut App) {
    let backend = Shell::global(cx).read(cx).backend.clone();
    let done = tr!("restored", count = ids.len());
    act(
        async move { backend.restore(ids).await },
        Some(done),
        window,
        cx,
    );
}

pub fn delete_forever(ids: Vec<Uuid>, window: &mut Window, cx: &mut App) {
    let count = ids.len();
    let vault = &model(cx).read(cx).vault;
    let title = match &ids[..] {
        [id] if let Some(cipher) = vault.cipher(*id) => {
            tr!("delete-one-title", name = cipher.name.as_str())
        }
        _ => tr!("delete-title", count = count),
    };
    dialog::confirm(
        title,
        tr!("delete-text"),
        tr!("delete-forever"),
        true,
        window,
        cx,
        move |window, cx| {
            let backend = Shell::global(cx).read(cx).backend.clone();
            let done = tr!("deleted", count = count);
            act(
                async move { backend.delete_forever(ids).await },
                Some(done),
                window,
                cx,
            );
        },
    );
}

/// Trash, or delete for good what is in the trash already.
pub fn remove(ids: Vec<Uuid>, window: &mut Window, cx: &mut App) {
    let vault = model(cx).read(cx).vault.clone();
    let (deleted, live): (Vec<_>, Vec<_>) = ids
        .into_iter()
        .filter(|id| vault.cipher(*id).is_some_and(|cipher| cipher.access.delete))
        .partition(|id| vault.cipher(*id).is_some_and(Cipher::is_deleted));
    if !live.is_empty() {
        trash(live, window, cx);
    } else if !deleted.is_empty() {
        delete_forever(deleted, window, cx);
    }
}

#[cfg(test)]
mod tests {
    // gpui has a `test` of its own, which `super::*` would bring in.
    use std::prelude::v1::test;

    use fastwarden_core::model::Login;

    use super::*;

    #[test]
    fn enter_copies_what_there_is() {
        let mut login = Login {
            username: "alice".into(),
            ..Login::default()
        };
        assert_eq!(
            Part::main(&Cipher::new(CipherData::Login(login.clone()))),
            Some(Part::Username)
        );
        login.password = "x".into();
        let mut cipher = Cipher::new(CipherData::Login(login));
        assert_eq!(Part::main(&cipher), Some(Part::Password));
        // An organization can hide the password from this user.
        cipher.access.view_password = false;
        assert_eq!(Part::main(&cipher), Some(Part::Username));
        assert_eq!(Part::main(&Cipher::new(CipherData::SecureNote)), None);
    }

    #[test]
    fn a_code_is_computed() {
        let login = Login {
            totp: "JBSWY3DPEHPK3PXP".into(),
            ..Login::default()
        };
        let cipher = Cipher::new(CipherData::Login(login));
        assert_eq!(Part::Code.value(&cipher).unwrap().len(), 6);
    }
}
