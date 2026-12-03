//! Durable stateful-counter management.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::keys::{PublicKey, SecretKey};
use crate::signature::Signature;
use crate::{sign_stateful, sign_stateless};

/// A source of stateful counters that never hands out the same value twice.
///
/// # Hazards
///
/// A SHRINCS stateful counter that signs two different `(message, ctx)` pairs
/// can let an attacker forge signatures. The stores here prevent reuse within
/// what they can see, but they cannot detect rollback:
///
/// - Never restore a counter file (or a disk image, VM snapshot or backup that
///   contains one) and keep signing statefully from it. The restored counter
///   may already have been handed out. After restoring a key from backup, sign
///   only statelessly ([`crate::sign_stateless`], or [`StatefulSigner`] with a
///   store whose counter is at the tree's capacity), never reset the counter.
/// - Never copy a key and its counter file to two machines, and never point two
///   stores (or a store and manual [`crate::sign_stateful`] calls) at one key.
/// - Never create a new store for a key that has already signed statefully;
///   [`FileCounterStore::create`] refuses to replace an existing file, but it
///   cannot know about a file that was deleted.
///
/// A reservation is persisted before the signature is produced, so a crash or
/// failure after reserving burns that counter (it is never handed out again)
/// rather than risking reuse.
pub trait CounterStore {
    /// The public key whose counters this store hands out.
    ///
    /// [`StatefulSigner::new`] refuses a store whose key is not the signer's,
    /// so one key's counters are never used to sign with another key.
    fn public_key(&self) -> PublicKey;

    /// Reserves and returns the next counter.
    ///
    /// Implementations must durably record that the counter is used (advance
    /// the persisted next counter) *before* returning it, so that no crash,
    /// restart or concurrent caller can obtain it again. If the reservation
    /// cannot be made durable, return an error and do not return the counter
    /// later either. Counters are returned in increasing order.
    fn reserve(&mut self) -> Result<u64>;

    /// The counter the next [`reserve`](Self::reserve) would return, without
    /// reserving it.
    fn next_counter(&self) -> Result<u64>;
}

/// An in-memory counter store, for tests only.
///
/// Its state does not survive the process, so a key that signs with it and is
/// later used again (with any store) can reuse a stateful leaf. Never use it
/// for a key that holds or will hold value; use a [`FileCounterStore`] or your
/// own durable [`CounterStore`]. It is deliberately not `Clone`: a clone would
/// hand out the same counters again.
#[derive(Debug)]
pub struct MemoryCounterStore {
    public_key: PublicKey,
    next: u64,
}

impl MemoryCounterStore {
    /// A store for `public_key` whose first reservation returns `next`.
    pub fn new(public_key: &PublicKey, next: u64) -> Self {
        Self {
            public_key: *public_key,
            next,
        }
    }
}

impl CounterStore for MemoryCounterStore {
    fn public_key(&self) -> PublicKey {
        self.public_key
    }

    fn reserve(&mut self) -> Result<u64> {
        let counter = self.next;
        self.next = counter.checked_add(1).ok_or(Error::CounterOverflow)?;
        Ok(counter)
    }

    fn next_counter(&self) -> Result<u64> {
        Ok(self.next)
    }
}

const MAGIC: &str = "shrincs-counter-v1";

/// A counter store in a small file bound to one public key.
///
/// The file holds the next unreserved counter. [`reserve`](CounterStore::reserve)
/// writes the advanced value to a temporary file, fsyncs it, atomically renames
/// it over the store, and (on Unix) fsyncs the directory before returning the counter.
/// The store holds an exclusive lock on a sibling `<file>.lock` for its
/// lifetime, so two signers (in this process or another) cannot share it.
///
/// See [`CounterStore`] for the backup and rollback hazards.
#[derive(Debug)]
pub struct FileCounterStore {
    path: PathBuf,
    public_key: PublicKey,
    next: u64,
    _lock: File,
}

impl FileCounterStore {
    /// Creates a new store for `public_key` starting at counter 0. Fails if a
    /// file already exists at `path`.
    ///
    /// Only create a store for a key that has never signed statefully.
    pub fn create(path: impl AsRef<Path>, public_key: &PublicKey) -> Result<Self> {
        Self::create_starting_at(path, public_key, 0)
    }

    /// Like [`create`](Self::create), but the first reservation returns
    /// `next`. Use this to move a key whose counters below `next` are known to
    /// be used (or should be skipped); never use it to go back.
    pub fn create_starting_at(
        path: impl AsRef<Path>,
        public_key: &PublicKey,
        next: u64,
    ) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let lock = acquire_lock(&path)?;
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(Error::StoreExists(path));
            }
            Err(err) => return Err(err.into()),
        };
        file.write_all(encode(public_key, next).as_bytes())?;
        file.sync_all()?;
        sync_parent(&path)?;
        Ok(Self {
            path,
            public_key: *public_key,
            next,
            _lock: lock,
        })
    }

    /// Opens an existing store, checking that it belongs to `public_key`.
    pub fn open(path: impl AsRef<Path>, public_key: &PublicKey) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let lock = acquire_lock(&path)?;
        let mut contents = String::new();
        File::open(&path)?.read_to_string(&mut contents)?;
        let (stored_key, next) = decode(&contents)?;
        if stored_key != *public_key {
            return Err(Error::StoreKeyMismatch);
        }
        Ok(Self {
            path,
            public_key: *public_key,
            next,
            _lock: lock,
        })
    }

    /// The store's file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn persist(&self, next: u64) -> Result<()> {
        let mut temp_name = self.path.file_name().unwrap_or_default().to_os_string();
        temp_name.push(".tmp");
        let temp = self.path.with_file_name(temp_name);
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&temp)?;
        file.write_all(encode(&self.public_key, next).as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, &self.path)?;
        sync_parent(&self.path)
    }
}

impl CounterStore for FileCounterStore {
    fn public_key(&self) -> PublicKey {
        self.public_key
    }

    fn reserve(&mut self) -> Result<u64> {
        let counter = self.next;
        let next = counter.checked_add(1).ok_or(Error::CounterOverflow)?;
        // Burn the counter in memory even if persisting fails: whether or not
        // the new value reached the disk, this counter is never handed out.
        self.next = next;
        self.persist(next)?;
        Ok(counter)
    }

    fn next_counter(&self) -> Result<u64> {
        Ok(self.next)
    }
}

fn acquire_lock(path: &Path) -> Result<File> {
    let mut lock_name = path.file_name().unwrap_or_default().to_os_string();
    lock_name.push(".lock");
    let lock_path = path.with_file_name(lock_name);
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(Error::StoreLocked(path.to_path_buf())),
        Err(TryLockError::Error(err)) => Err(err.into()),
    }
}

/// Makes a rename or file creation in `path`'s directory durable.
fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn encode(public_key: &PublicKey, next: u64) -> String {
    format!("{MAGIC}\n{}\n{next}\n", hex::encode(public_key.to_bytes()))
}

fn decode(contents: &str) -> Result<(PublicKey, u64)> {
    let corrupt = |what: &str| Error::CorruptStore(what.to_string());
    let mut lines = contents.lines();
    if lines.next() != Some(MAGIC) {
        return Err(corrupt("missing header"));
    }
    let key = lines.next().ok_or_else(|| corrupt("missing public key"))?;
    let key = hex::decode(key).map_err(|_| corrupt("public key is not hex"))?;
    let key =
        PublicKey::from_bytes(&key).map_err(|_| corrupt("public key has the wrong length"))?;
    let next = lines.next().ok_or_else(|| corrupt("missing counter"))?;
    let next = next
        .parse()
        .map_err(|_| corrupt("counter is not a number"))?;
    if lines.next().is_some() || !contents.ends_with('\n') {
        return Err(corrupt("unexpected trailing data"));
    }
    Ok((key, next))
}

/// What [`StatefulSigner`] does once the key's stateful counters are used up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExhaustionPolicy {
    /// Sign statelessly (the reference's behavior).
    #[default]
    FallBackToStateless,
    /// Return [`Error::CounterExhausted`].
    Error,
}

/// Signs with a secret key and a [`CounterStore`]: each stateful signature
/// first durably reserves its counter, then signs with it.
#[derive(Debug)]
pub struct StatefulSigner<S> {
    secret_key: SecretKey,
    store: S,
    policy: ExhaustionPolicy,
}

impl<S: CounterStore> StatefulSigner<S> {
    /// A signer that falls back to stateless signing when exhausted.
    ///
    /// Fails with [`Error::StoreKeyMismatch`] if `store` belongs to another
    /// public key: two keys sharing one store's counters would leave each
    /// key's own counters untracked.
    pub fn new(secret_key: SecretKey, store: S) -> Result<Self> {
        if store.public_key() != secret_key.public_key() {
            return Err(Error::StoreKeyMismatch);
        }
        Ok(Self {
            secret_key,
            store,
            policy: ExhaustionPolicy::default(),
        })
    }

    /// Sets the exhaustion policy.
    pub fn with_policy(mut self, policy: ExhaustionPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// The signer's public key.
    pub fn public_key(&self) -> PublicKey {
        self.secret_key.public_key()
    }

    /// The counter store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// The number of stateful signatures left.
    pub fn remaining_stateful(&self) -> Result<u64> {
        let capacity = self.secret_key.tree_config().capacity();
        Ok(capacity.saturating_sub(self.store.next_counter()?))
    }

    /// Signs `message` under `ctx`. Reserves the next counter and signs
    /// statefully while counters remain; afterwards follows the
    /// [`ExhaustionPolicy`]. `opt_rand` is used only by a stateless signature
    /// (`None` is deterministic; 16 fresh random bytes give the hedged variant).
    pub fn sign(
        &mut self,
        message: &[u8],
        ctx: &[u8],
        opt_rand: Option<[u8; 16]>,
    ) -> Result<Signature> {
        // Reject a bad context before burning a counter on it.
        if ctx.len() > crate::MAX_CONTEXT_LEN {
            return Err(Error::ContextTooLong(ctx.len()));
        }
        let capacity = self.secret_key.tree_config().capacity();
        let next = self.store.next_counter()?;
        let counter = if next < capacity {
            // Another holder of the store could have advanced it since
            // `next_counter`, so check the reserved value again.
            Some(self.store.reserve()?).filter(|&counter| counter < capacity)
        } else {
            None
        };
        match (counter, self.policy) {
            (Some(counter), _) => sign_stateful(&self.secret_key, message, ctx, counter),
            (None, ExhaustionPolicy::FallBackToStateless) => {
                sign_stateless(&self.secret_key, message, ctx, opt_rand)
            }
            (None, ExhaustionPolicy::Error) => Err(Error::CounterExhausted {
                counter: next,
                capacity,
            }),
        }
    }

    /// Consumes the signer, returning the key and store.
    pub fn into_parts(self) -> (SecretKey, S) {
        (self.secret_key, self.store)
    }
}
