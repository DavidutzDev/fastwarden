//! Unlocking with the system password or fingerprint, through polkit.
//!
//! polkit only answers yes or no. It proves that the user is there, and says
//! nothing about where the app keeps the key it then releases.

use std::collections::HashMap;

use zbus::{Connection, Type, Variant, proxy};

/// The action that `packaging/polkit/org.fastwarden.Fastwarden.policy` defines.
pub const UNLOCK_ACTION: &str = "org.fastwarden.Fastwarden.unlock";

const ALLOW_USER_INTERACTION: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    Available,
    /// polkit runs, but does not know [`UNLOCK_ACTION`]. The policy file has to be
    /// in a `polkit-1/actions` directory that polkit reads.
    PolicyNotInstalled,
    /// There is no system bus, or no polkit on it.
    NoPolkit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Authorized,
    /// The user closed the dialog.
    Dismissed,
    /// Wrong password, or the rules of this system forbid it.
    Denied,
    /// No authentication agent shows dialogs in this session.
    NoAgent,
}

#[derive(Debug, thiserror::Error)]
pub enum PolkitError {
    #[error("the polkit policy of Fastwarden is not installed")]
    PolicyNotInstalled,
    #[error("polkit is not available: {0}")]
    Bus(#[from] zbus::Error),
}

/// Fields as in polkit's `PolkitActionDescription`.
#[derive(Debug, serde::Serialize, serde::Deserialize, Type)]
struct ActionDescription {
    action_id: String,
    description: String,
    message: String,
    vendor_name: String,
    vendor_url: String,
    icon_name: String,
    implicit_any: u32,
    implicit_inactive: u32,
    implicit_active: u32,
    annotations: HashMap<String, String>,
}

#[derive(Debug, serde::Serialize, serde::Deserialize, Type)]
struct AuthorizationResult {
    is_authorized: bool,
    is_challenge: bool,
    details: HashMap<String, String>,
}

#[proxy(
    interface = "org.freedesktop.PolicyKit1.Authority",
    default_service = "org.freedesktop.PolicyKit1",
    default_path = "/org/freedesktop/PolicyKit1/Authority"
)]
trait Authority {
    fn enumerate_actions(&self, locale: &str) -> zbus::Result<Vec<ActionDescription>>;

    fn check_authorization(
        &self,
        subject: &(&str, HashMap<&str, Variant<'_>>),
        action_id: &str,
        details: HashMap<&str, &str>,
        flags: u32,
        cancellation_id: &str,
    ) -> zbus::Result<AuthorizationResult>;

    fn cancel_check_authorization(&self, cancellation_id: &str) -> zbus::Result<()>;
}

/// Asks polkit on one bus connection.
#[derive(Clone, Debug)]
pub struct Polkit {
    connection: Connection,
}

impl Polkit {
    /// Connects to the system bus.
    pub async fn new() -> Result<Self, PolkitError> {
        Ok(Self::with_connection(Connection::system().await?))
    }

    pub fn with_connection(connection: Connection) -> Self {
        Self { connection }
    }

    /// Whether [`Self::authorize`] can work. Shows nothing to the user.
    pub async fn availability(&self) -> Availability {
        let actions = async {
            AuthorityProxy::new(&self.connection)
                .await?
                .enumerate_actions("")
                .await
        };
        match actions.await {
            Ok(actions) if actions.iter().any(|a| a.action_id == UNLOCK_ACTION) => {
                Availability::Available
            }
            Ok(_) => Availability::PolicyNotInstalled,
            Err(error) => {
                tracing::debug!(%error, "polkit does not answer");
                Availability::NoPolkit
            }
        }
    }

    /// Shows the system's authentication dialog. It closes when the returned
    /// future is dropped.
    pub async fn authorize(&self) -> Result<Outcome, PolkitError> {
        let authority = AuthorityProxy::new(&self.connection).await?;
        // The bus tells polkit which process owns the name, so there is no pid
        // that could be reused.
        let name = self
            .connection
            .unique_name()
            .map(ToString::to_string)
            .unwrap_or_default();
        let subject = (
            "system-bus-name",
            HashMap::from([("name", Variant::from(name))]),
        );
        let mut cancel = CancelOnDrop {
            id: Some(uuid::Uuid::new_v4().to_string()),
            authority: authority.clone(),
        };
        let id = cancel.id.clone().unwrap_or_default();
        let result = authority
            .check_authorization(
                &subject,
                UNLOCK_ACTION,
                HashMap::new(),
                ALLOW_USER_INTERACTION,
                &id,
            )
            .await;
        cancel.id = None;

        match result {
            Ok(result) if result.is_authorized => Ok(Outcome::Authorized),
            Ok(result) if result.details.contains_key("polkit.dismissed") => Ok(Outcome::Dismissed),
            // With interaction allowed, a challenge that is left over means that
            // nobody could show the dialog.
            Ok(result) if result.is_challenge => Ok(Outcome::NoAgent),
            Ok(_) => Ok(Outcome::Denied),
            Err(error) => match self.availability().await {
                Availability::PolicyNotInstalled => Err(PolkitError::PolicyNotInstalled),
                _ => Err(error.into()),
            },
        }
    }
}

struct CancelOnDrop {
    id: Option<String>,
    authority: AuthorityProxy<'static>,
}

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            let authority = self.authority.clone();
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                runtime.spawn(async move { authority.cancel_check_authorization(&id).await });
            }
        }
    }
}
