//! Everything around the vault that needs neither the server nor the keys:
//! generators, one-time codes, search, reports, import and export.
//!
//! No networking. Where a service is involved, the caller gets a description
//! of the request and hands the response back.

pub mod export;
pub mod generator;
pub mod health;
pub mod import;
pub mod search;
pub mod ssh_keys;
pub mod strength;
pub mod totp;
pub mod uri;

mod bitwarden_json;
mod crypto;
mod dates;
mod random;
