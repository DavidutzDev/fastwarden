use time::OffsetDateTime;
use uuid::Uuid;

use crate::Secret;

/// Text or a file, shared by link for a limited time.
#[derive(Clone, Debug, PartialEq)]
pub struct Send {
    pub id: Option<Uuid>,
    pub access_id: Option<String>,
    pub name: String,
    pub notes: String,
    pub content: SendContent,
    pub max_access_count: Option<u32>,
    pub access_count: u32,
    pub auth: SendAuth,
    pub disabled: bool,
    pub hide_email: bool,
    pub revised_at: Option<OffsetDateTime>,
    pub expires_at: Option<OffsetDateTime>,
    pub deletes_at: OffsetDateTime,
    /// The full link, key included. `None` until the server has stored it.
    pub link: Option<Secret>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum SendContent {
    Text {
        text: Secret,
        hidden: bool,
    },
    File {
        id: Option<String>,
        file_name: String,
        size: u64,
    },
}

/// Who can open the link.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum SendAuth {
    #[default]
    Anyone,
    /// A password is set on the server, which never returns it.
    PasswordSet,
    /// Set or replace the password.
    NewPassword(Secret),
    /// These addresses, each verified with a code.
    Emails(Vec<String>),
}
