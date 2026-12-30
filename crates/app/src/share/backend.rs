//! What Send, import and export ask of the engine.

use std::path::PathBuf;

use fastwarden_core::{
    ImportBatch, Result,
    model::{Secret, Send, Uuid},
};
use fastwarden_platform::browser_profiles::BrowserProfile;
use fastwarden_transfer::import::Imported;

use crate::{
    backend::{Backend, forward},
    transfer::{BrowserError, real_passwords, real_profiles},
};

/// Encrypts one text of an export that only this account can read.
pub type Encrypt = Box<dyn FnMut(&str) -> String + std::marker::Send>;
/// The other way. The second text is the item's own key, when it has one.
pub type Decrypt = Box<dyn FnMut(&str, Option<&str>) -> Option<Secret> + std::marker::Send>;

forward! {
    pub async fn delete_send(&self, id: Uuid) -> Result<()>;
    pub async fn remove_send_password(&self, id: Uuid) -> Result<()>;
}

impl Backend {
    /// `file` is the content of a new file Send.
    pub async fn save_send(
        &self,
        send: Send,
        file: Option<PathBuf>,
        progress: impl Fn(f32) + std::marker::Send + 'static,
    ) -> Result<Send> {
        match self {
            Self::Engine(engine) => engine.save_send(send, file, progress).await,
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.save_send(send, file, progress).await,
            Self::Failed(error) => Err(error.clone()),
        }
    }

    pub fn export_encryptor(&self, organization: Option<Uuid>) -> Result<Encrypt> {
        match self {
            Self::Engine(engine) => engine.export_encryptor(organization),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => Ok(demo.export_encryptor(organization)),
            Self::Failed(error) => Err(error.clone()),
        }
    }

    /// For files made with [`Self::export_encryptor`], here or elsewhere.
    pub fn export_decryptor(&self) -> Result<Decrypt> {
        match self {
            Self::Engine(engine) => engine.export_decryptor(),
            #[cfg(feature = "demo")]
            Self::Demo(demo) => Ok(demo.export_decryptor()),
            Self::Failed(error) => Err(error.clone()),
        }
    }

    /// `progress` gets how many items are sent, and how many there are.
    pub async fn import(
        &self,
        batch: ImportBatch,
        progress: impl Fn(usize, usize) + std::marker::Send + 'static,
    ) -> Result<usize> {
        match self {
            Self::Engine(engine) => engine.import_with_progress(batch, progress).await,
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.import(batch, progress).await,
            Self::Failed(error) => Err(error.clone()),
        }
    }

    /// Looks at files, so call it off the main thread.
    pub fn browser_profiles(&self) -> Vec<BrowserProfile> {
        match self {
            Self::Engine(_) => real_profiles(),
            // Never a real browser: a demo must not read anyone's passwords.
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.browser_profiles(),
            Self::Failed(_) => Vec::new(),
        }
    }

    pub async fn browser_passwords(
        &self,
        profile: BrowserProfile,
        password: Option<Secret>,
    ) -> Result<Imported, BrowserError> {
        match self {
            Self::Engine(_) => real_passwords(profile, password).await,
            #[cfg(feature = "demo")]
            Self::Demo(demo) => demo.browser_passwords(profile, password).await,
            Self::Failed(_) => Err(BrowserError::Files),
        }
    }
}
