//! Core encryption library for TimENC.
//!
//! Supports the current encrypted-metadata format and older streaming files.

pub mod archive;
pub mod crypto;
pub mod format;
pub mod error;
pub mod hardening;
pub mod operations;
pub mod session;

pub use crypto::{KdfParams, KdfProfile};
pub use error::{Error, Result};
pub use archive::{list, read_file, Credentials, Entry, EntryKind, Listing};
pub use session::{Change, Session};
pub use operations::{decrypt, encrypt, extract, generate_keyfile, DecryptOptions, EncryptOptions};
