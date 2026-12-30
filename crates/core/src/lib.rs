//! The engine behind the interface: accounts, sign-in, the encrypted store,
//! sync, and every change to the vault.
//!
//! [`Engine`] is cheap to clone. It owns its own Tokio runtime, so its async
//! methods can be awaited from any executor, gpui's included. Synchronous
//! methods read state already in memory. The ones that change a setting also
//! write one small file.

mod api_types;
mod changes;
mod codec;
mod decode;
mod engine;
mod files;
mod http;
mod icons;
mod items;
mod json;
mod keyring;
mod keys;
mod listen;
mod policy;
mod sends;
mod sends_codec;
mod signin;
mod state;
mod store;
mod unlock;
mod urls;

pub use api_types::*;
pub use engine::*;
pub use fastwarden_model as model;
