pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Says what failed and never what the data was.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("the encrypted data is malformed")]
    Malformed,
    #[error("the encryption type is not supported")]
    Unsupported,
    /// Wrong key or changed data. The two cannot be told apart.
    #[error("the key does not match the data")]
    Mac,
    #[error("the data was encrypted for another key")]
    WrongKey,
    #[error("the key is malformed")]
    InvalidKey,
    #[error("the key derivation settings are too weak or out of range")]
    KdfOutOfRange,
    #[error("the signature is not valid")]
    Signature,
    #[error("the decrypted text is not valid UTF-8")]
    NotText,
    #[error("the file could not be read or written")]
    Io,
}
