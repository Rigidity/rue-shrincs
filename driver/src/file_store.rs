//! A durable, file-backed counter store (Unix only).

use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::counter::{CounterStore, StatefulSigner};
use crate::error::{Error, Result};
use crate::keys::{PublicKey, SecretKey};

const MAGIC: &str = "shrincs-counter-v1";

/// A file's identity: its device and inode numbers.
type FileId = (u64, u64);

fn file_id(metadata: &Metadata) -> FileId {
    (metadata.dev(), metadata.ino())
}

/// A counter store in a small file bound to one public key.
///
/// The file holds the next unreserved counter.
/// [`reserve`](CounterStore::reserve) writes the advanced value to a new
/// temporary file, fsyncs it, atomically renames it over the store, and fsyncs
/// the directory before it returns the counter.
///
/// # One store, one path
///
/// The lock and every write go through a single absolute path, so a store can
/// only be reached one way:
///
/// - The store's directory is canonicalized when the store is opened (symlinks
///   in it resolved, relative paths made absolute), so changing the working
///   directory later does not move the store, and opening it through a
///   symlinked directory finds the same lock.
/// - A store file that is a symlink is refused ([`Error::StoreSymlink`]),
///   since its lock would be named after the link, and the atomic rename would
///   replace the link and leave the real file at an old counter.
/// - A store file with more than one hard link is refused
///   ([`Error::StoreHardLinked`]), since each name would get its own lock, and
///   after a rename the other names keep the old counter.
/// - Before each write the store checks that its directory and file are still
///   the ones it opened (same device and inode, still a single link), and
///   fails with [`Error::StoreReplaced`] or [`Error::StoreHardLinked`] if not.
///
/// The store holds an exclusive lock on a sibling `<file>.lock` for its
/// lifetime, so two signers (in this process or another) cannot share it.
///
/// These checks catch mistakes, not an attacker who can write to the store's
/// directory: anyone who can do that can roll the counter back.
///
/// # Platforms
///
/// Only available on Unix, where `fsync` on the directory makes the rename
/// durable. Other platforms need a write-through rename (or another durable
/// store) that this crate does not implement; implement [`CounterStore`]
/// yourself there.
///
/// See [`CounterStore`] for the backup and rollback hazards.
#[derive(Debug)]
pub struct FileCounterStore {
    /// The canonical directory the store lives in.
    dir: PathBuf,
    /// The directory, held open: it is fsynced after each rename, and its
    /// identity is checked before each write.
    dir_handle: File,
    dir_id: FileId,
    /// `dir` joined with the store's file name.
    path: PathBuf,
    /// The identity of the store file the last write left at `path`.
    store_id: FileId,
    public_key: PublicKey,
    next: u64,
    _lock: File,
}

/// The canonical directory and file name of a store path.
fn resolve(path: &Path) -> Result<(PathBuf, OsString)> {
    let name = path
        .file_name()
        .ok_or_else(|| Error::InvalidStorePath(path.to_path_buf()))?;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    Ok((fs::canonicalize(parent)?, name.to_os_string()))
}

/// Opens `dir` and records its identity.
fn open_dir(dir: &Path) -> Result<(File, FileId)> {
    let handle = File::open(dir)?;
    let id = file_id(&handle.metadata()?);
    Ok((handle, id))
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

impl FileCounterStore {
    /// Creates a new store for `public_key` starting at counter 0. Fails if a
    /// file (or a symlink, even a dangling one) already exists at `path`.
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
        let (dir, name) = resolve(path.as_ref())?;
        let (dir_handle, dir_id) = open_dir(&dir)?;
        let path = dir.join(name);
        let lock = acquire_lock(&path)?;
        // `create_new` (O_EXCL) never follows a symlink at `path`.
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                return Err(Error::StoreExists(path));
            }
            Err(err) => return Err(err.into()),
        };
        file.write_all(encode(public_key, next).as_bytes())?;
        file.sync_all()?;
        let store_id = file_id(&file.metadata()?);
        dir_handle.sync_all()?;
        Ok(Self {
            dir,
            dir_handle,
            dir_id,
            path,
            store_id,
            public_key: *public_key,
            next,
            _lock: lock,
        })
    }

    /// Opens an existing store, checking that it belongs to `public_key`.
    ///
    /// Fails if the store file is a symlink or has other hard links; see
    /// [One store, one path](Self#one-store-one-path).
    pub fn open(path: impl AsRef<Path>, public_key: &PublicKey) -> Result<Self> {
        let (dir, name) = resolve(path.as_ref())?;
        let (dir_handle, dir_id) = open_dir(&dir)?;
        let path = dir.join(name);
        let lock = acquire_lock(&path)?;
        // Refuse a symlink or special file before opening it (opening a FIFO
        // would block), then check the opened file is still what `path` names.
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(Error::StoreSymlink(path));
        }
        if !metadata.is_file() {
            return Err(Error::InvalidStorePath(path));
        }
        let mut file = File::open(&path)?;
        let store_id = file_id(&file.metadata()?);
        check_store_file(&path, store_id)?;
        let mut contents = String::new();
        file.read_to_string(&mut contents)?;
        let (stored_key, next) = decode(&contents)?;
        if stored_key != *public_key {
            return Err(Error::StoreKeyMismatch);
        }
        Ok(Self {
            dir,
            dir_handle,
            dir_id,
            path,
            store_id,
            public_key: *public_key,
            next,
            _lock: lock,
        })
    }

    /// The store's file path: absolute, in the directory canonicalized when
    /// the store was opened.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Checks that the directory and store file are still the ones this store
    /// opened (or last wrote).
    fn check_unchanged(&self) -> Result<()> {
        let dir_now = fs::metadata(&self.dir).map(|m| file_id(&m));
        if dir_now.ok() != Some(self.dir_id) {
            return Err(Error::StoreReplaced(self.path.clone()));
        }
        check_store_file(&self.path, self.store_id)
    }

    fn persist(&mut self, next: u64) -> Result<()> {
        self.check_unchanged()?;
        let temp = with_suffix(&self.path, ".tmp");
        // A temporary file left by a crash is ours to replace (the lock is
        // held); remove it rather than write through whatever it is.
        match fs::remove_file(&temp) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?;
        file.write_all(encode(&self.public_key, next).as_bytes())?;
        file.sync_all()?;
        let new_id = file_id(&file.metadata()?);
        drop(file);
        fs::rename(&temp, &self.path)?;
        self.store_id = new_id;
        self.dir_handle.sync_all()?;
        Ok(())
    }
}

/// Checks that `path` itself (not a symlink target) is a regular file with
/// identity `expected` and a single link.
fn check_store_file(path: &Path, expected: FileId) -> Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(Error::StoreSymlink(path.to_path_buf()));
    }
    if !metadata.is_file() || file_id(&metadata) != expected {
        return Err(Error::StoreReplaced(path.to_path_buf()));
    }
    if metadata.nlink() != 1 {
        return Err(Error::StoreHardLinked(path.to_path_buf()));
    }
    Ok(())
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

/// Locks `<path>.lock`, where `path` is the store's canonical path.
fn acquire_lock(path: &Path) -> Result<File> {
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(with_suffix(path, ".lock"))?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(Error::StoreLocked(path.to_path_buf())),
        Err(TryLockError::Error(err)) => Err(err.into()),
    }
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

impl StatefulSigner<FileCounterStore> {
    /// Opens the existing [`FileCounterStore`] at `path` for `secret_key`'s
    /// public key and returns a signer using it.
    ///
    /// This never creates a store: a missing store file is an error, since
    /// starting a key that has signed before at counter 0 would reuse leaves.
    /// Use [`create`](Self::create) for a key that has never signed
    /// statefully.
    pub fn open(secret_key: SecretKey, path: impl AsRef<Path>) -> Result<Self> {
        let store = FileCounterStore::open(path, &secret_key.public_key())?;
        Self::new(secret_key, store)
    }

    /// Creates a new [`FileCounterStore`] at `path` for `secret_key`'s public
    /// key, starting at counter 0, and returns a signer using it. Fails if a
    /// file already exists at `path`.
    ///
    /// Only use this for a key that has never signed statefully.
    pub fn create(secret_key: SecretKey, path: impl AsRef<Path>) -> Result<Self> {
        let store = FileCounterStore::create(path, &secret_key.public_key())?;
        Self::new(secret_key, store)
    }
}
