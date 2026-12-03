use std::path::PathBuf;

use crate::params::{MAX_CONTEXT_LEN, PUBLIC_KEY_SIZE, SECRET_KEY_SIZE};

/// Errors from key handling, signing and counter stores.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A serialized secret key had the wrong length.
    #[error("secret key must be {SECRET_KEY_SIZE} bytes, got {0}")]
    SecretKeyLength(usize),

    /// A serialized public key had the wrong length.
    #[error("public key must be {PUBLIC_KEY_SIZE} bytes, got {0}")]
    PublicKeyLength(usize),

    /// The FXMSS shape byte was neither 0 (unbalanced) nor 1 (balanced).
    #[error("unknown FXMSS tree shape byte {0}")]
    UnknownTreeShape(u8),

    /// A balanced tree deeper than [`crate::MAX_BALANCED_DEPTH`] was requested.
    #[error("balanced tree depth {depth} exceeds the supported maximum of {max}")]
    BalancedDepthTooLarge {
        /// The requested depth.
        depth: u8,
        /// The largest supported depth.
        max: u8,
    },

    /// A byte string is not a structurally valid SHRINCS signature.
    #[error("malformed signature: {0}")]
    MalformedSignature(&'static str),

    /// The context string is longer than 255 bytes.
    #[error("context is {0} bytes, but at most {MAX_CONTEXT_LEN} are allowed")]
    ContextTooLong(usize),

    /// The stateful counter does not name a leaf of the key's tree.
    #[error(
        "stateful counter {counter} is out of range: the tree has {capacity} stateful signatures"
    )]
    CounterExhausted {
        /// The counter that was requested.
        counter: u64,
        /// The number of stateful signatures the tree supports.
        capacity: u64,
    },

    /// A [`crate::StatefulSigner`] set to [`crate::ExhaustionPolicy::Error`]
    /// was asked for more signatures than it has stateful counters left.
    #[error("{needed} stateful signatures are needed, but only {remaining} counters remain")]
    NotEnoughCounters {
        /// The number of signatures requested.
        needed: u64,
        /// The number of stateful counters left.
        remaining: u64,
    },

    /// No WOTS+C grinding counter in `0..2**16` worked (practically impossible).
    #[error("no WOTS+C grinding counter produced a constant-sum digest")]
    GrindingFailed,

    /// The counter store cannot hand out another counter.
    #[error("the counter store has reached the largest representable counter")]
    CounterOverflow,

    /// A file-backed counter store already exists where a new one was requested.
    #[error("a counter store already exists at {0}")]
    StoreExists(PathBuf),

    /// Another signer holds the lock on a file-backed counter store.
    #[error("the counter store at {0} is locked by another signer")]
    StoreLocked(PathBuf),

    /// A file-backed counter store path has no file name, or names something
    /// other than a regular file.
    #[error("{0} is not a usable counter store path")]
    InvalidStorePath(PathBuf),

    /// A file-backed counter store is a symlink. Open the store by its real
    /// path; see [`crate::FileCounterStore`].
    #[error("the counter store at {0} is a symlink; open it by its real path")]
    StoreSymlink(PathBuf),

    /// A file-backed counter store has more than one hard link, so it could be
    /// opened under two names with two locks.
    #[error("the counter store at {0} has more than one hard link")]
    StoreHardLinked(PathBuf),

    /// A file-backed counter store's file or directory was replaced, moved or
    /// swapped for a symlink after the store was opened.
    #[error("the counter store at {0} was replaced or moved after it was opened")]
    StoreReplaced(PathBuf),

    /// A counter store file could not be parsed.
    #[error("the counter store is corrupt: {0}")]
    CorruptStore(String),

    /// A counter store belongs to a different public key.
    #[error("the counter store belongs to a different public key")]
    StoreKeyMismatch,

    /// The operating system's random number generator failed while drawing
    /// the randomness for a hedged stateless signature.
    #[error("could not get randomness for a hedged signature: {0}")]
    Randomness(Box<dyn std::error::Error + Send + Sync>),

    /// An I/O error from a counter store.
    #[error("counter store I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// An error from a custom [`crate::CounterStore`] implementation.
    #[error("counter store error: {0}")]
    Store(Box<dyn std::error::Error + Send + Sync>),
}

/// `Result` with this crate's [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;
