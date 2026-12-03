//! Counter stores and the stateful signer.

use std::fs;

use shrincs_driver::{
    CounterStore, Error, ExhaustionPolicy, FileCounterStore, MemoryCounterStore, SignatureKind,
    StatefulSigner, StatelessRandomness, TreeShape, keygen, sign_stateless, verify,
};

fn key(depth: u8) -> (shrincs_driver::SecretKey, shrincs_driver::PublicKey) {
    keygen(&[9u8; 48], TreeShape::Unbalanced, depth).unwrap()
}

#[test]
fn memory_store_is_monotonic() {
    let (_, pk) = key(1);
    let mut store = MemoryCounterStore::new(&pk, 0);
    for expected in 0..10 {
        assert_eq!(store.next_counter().unwrap(), expected);
        assert_eq!(store.reserve().unwrap(), expected);
    }
    let mut store = MemoryCounterStore::new(&pk, u64::MAX);
    assert!(matches!(store.reserve(), Err(Error::CounterOverflow)));
}

#[test]
fn file_store_persists_across_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key.counter");
    let (_, pk) = key(1);

    let mut store = FileCounterStore::create(&path, &pk).unwrap();
    assert_eq!(store.reserve().unwrap(), 0);
    assert_eq!(store.reserve().unwrap(), 1);
    assert_eq!(store.reserve().unwrap(), 2);
    drop(store);

    let mut store = FileCounterStore::open(&path, &pk).unwrap();
    assert_eq!(store.next_counter().unwrap(), 3);
    assert_eq!(store.reserve().unwrap(), 3);
    drop(store);

    let contents = fs::read_to_string(&path).unwrap();
    assert!(contents.ends_with("\n4\n"), "{contents}");
    assert!(!dir.path().join("key.counter.tmp").exists());
}

#[test]
fn file_store_refuses_to_clobber_or_share() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("key.counter");
    let (_, pk) = key(1);
    let (_, other_pk) = keygen(&[10u8; 48], TreeShape::Unbalanced, 1).unwrap();

    let store = FileCounterStore::create(&path, &pk).unwrap();
    // Locked while open, in this process or any other.
    assert!(matches!(
        FileCounterStore::open(&path, &pk),
        Err(Error::StoreLocked(_))
    ));
    drop(store);

    assert!(matches!(
        FileCounterStore::create(&path, &pk),
        Err(Error::StoreExists(_))
    ));
    assert!(matches!(
        FileCounterStore::open(&path, &other_pk),
        Err(Error::StoreKeyMismatch)
    ));
    assert!(matches!(
        FileCounterStore::open(dir.path().join("missing"), &pk),
        Err(Error::Io(_))
    ));

    fs::write(&path, "garbage\n").unwrap();
    assert!(matches!(
        FileCounterStore::open(&path, &pk),
        Err(Error::CorruptStore(_))
    ));
}

#[test]
fn file_store_starting_offset() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("moved.counter");
    let (_, pk) = key(1);
    let mut store = FileCounterStore::create_starting_at(&path, &pk, 40).unwrap();
    assert_eq!(store.reserve().unwrap(), 40);
}

#[test]
fn signer_uses_each_counter_then_falls_back() {
    let (sk, pk) = key(3); // counters 0..=3
    let mut signer = StatefulSigner::new(sk, MemoryCounterStore::new(&pk, 0)).unwrap();
    assert_eq!(signer.remaining_stateful().unwrap(), 4);
    let mut leaves = Vec::new();
    for i in 0..4u8 {
        let sig = signer.sign(&[i], b"").unwrap();
        assert!(verify(&pk, &[i], b"", &sig));
        let SignatureKind::Stateful {
            leaf_height,
            leaf_index,
        } = sig.kind()
        else {
            panic!("signature {i} should be stateful");
        };
        leaves.push((leaf_index, leaf_height));
    }
    assert_eq!(leaves, [(1, 254), (1, 253), (1, 252), (0, 252)]);
    assert_eq!(signer.remaining_stateful().unwrap(), 0);

    let sig = signer.sign(b"later", b"").unwrap();
    assert_eq!(sig.kind(), SignatureKind::Stateless);
    assert!(verify(&pk, b"later", b"", &sig));
    // Falling back does not keep advancing the store.
    assert_eq!(signer.store().next_counter().unwrap(), 4);
}

#[test]
fn signer_can_refuse_when_exhausted() {
    let (sk, pk) = key(1);
    let mut signer = StatefulSigner::new(sk, MemoryCounterStore::new(&pk, 2))
        .unwrap()
        .with_policy(ExhaustionPolicy::Error);
    assert!(matches!(
        signer.sign(b"m", b""),
        Err(Error::CounterExhausted {
            counter: 2,
            capacity: 2
        })
    ));
}

#[test]
fn signer_does_not_burn_counters_on_bad_context() {
    let (sk, pk) = key(1);
    let mut signer = StatefulSigner::new(sk, MemoryCounterStore::new(&pk, 0)).unwrap();
    assert!(matches!(
        signer.sign(b"m", &[0; 256]),
        Err(Error::ContextTooLong(256))
    ));
    assert_eq!(signer.store().next_counter().unwrap(), 0);
}

#[test]
fn signer_with_file_store_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("signer.counter");
    let (sk, pk) = key(2);

    let store = FileCounterStore::create(&path, &pk).unwrap();
    let mut signer = StatefulSigner::new(sk.clone(), store).unwrap();
    let first = signer.sign(b"a", b"").unwrap();
    drop(signer);

    let store = FileCounterStore::open(&path, &pk).unwrap();
    let mut signer = StatefulSigner::new(sk, store).unwrap();
    let second = signer.sign(b"b", b"").unwrap();
    assert!(verify(&pk, b"a", b"", &first));
    assert!(verify(&pk, b"b", b"", &second));
    assert_ne!(
        first.kind(),
        second.kind(),
        "the restarted signer used a new leaf"
    );
    assert_eq!(signer.store().next_counter().unwrap(), 2);
}

#[test]
fn signer_refuses_a_store_for_another_key() {
    let dir = tempfile::tempdir().unwrap();
    let (sk_a, pk_a) = key(1);
    let (_, pk_b) = keygen(&[10u8; 48], TreeShape::Unbalanced, 1).unwrap();

    // A file store created for key B can't drive key A's signer, so the two
    // keys' counters can't be mixed up and a leaf of A signed twice.
    let path = dir.path().join("b.counter");
    let store = FileCounterStore::create(&path, &pk_b).unwrap();
    assert_eq!(store.public_key(), pk_b);
    assert!(matches!(
        StatefulSigner::new(sk_a.clone(), store),
        Err(Error::StoreKeyMismatch)
    ));

    // The same for an in-memory store.
    assert!(matches!(
        StatefulSigner::new(sk_a.clone(), MemoryCounterStore::new(&pk_b, 0)),
        Err(Error::StoreKeyMismatch)
    ));
    let signer = StatefulSigner::new(sk_a, MemoryCounterStore::new(&pk_a, 0)).unwrap();
    assert_eq!(signer.store().public_key(), pk_a);
}

/// A store file reached through a symlink is refused, so a second path to the
/// same store can't take a second lock or have its rename replace the symlink
/// while the real file stays behind.
#[cfg(unix)]
#[test]
fn file_store_refuses_a_symlinked_store() {
    let dir = tempfile::tempdir().unwrap();
    let (_, pk) = key(1);
    let real = dir.path().join("real.counter");
    let alias = dir.path().join("alias.counter");
    FileCounterStore::create(&real, &pk).unwrap();
    std::os::unix::fs::symlink(&real, &alias).unwrap();

    let held = FileCounterStore::open(&real, &pk).unwrap();
    assert!(matches!(
        FileCounterStore::open(&alias, &pk),
        Err(Error::StoreSymlink(_))
    ));
    drop(held);
    // Refused even when nobody else holds the store.
    assert!(matches!(
        FileCounterStore::open(&alias, &pk),
        Err(Error::StoreSymlink(_))
    ));
    // A dangling symlink is not followed by create either.
    let dangling = dir.path().join("dangling.counter");
    std::os::unix::fs::symlink(dir.path().join("nowhere"), &dangling).unwrap();
    assert!(matches!(
        FileCounterStore::create(&dangling, &pk),
        Err(Error::StoreExists(_))
    ));
    assert!(!dir.path().join("nowhere").exists());

    // A store swapped for a symlink after it was opened is refused on the
    // next reservation.
    let mut store = FileCounterStore::open(&real, &pk).unwrap();
    let moved = dir.path().join("moved.counter");
    fs::rename(&real, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &real).unwrap();
    assert!(matches!(store.reserve(), Err(Error::StoreSymlink(_))));
    drop(store);

    // So is a store replaced by another file.
    fs::remove_file(&real).unwrap();
    fs::rename(&moved, &real).unwrap();
    let mut store = FileCounterStore::open(&real, &pk).unwrap();
    fs::copy(&real, &moved).unwrap();
    fs::rename(&moved, &real).unwrap();
    assert!(matches!(store.reserve(), Err(Error::StoreReplaced(_))));
}

/// A store file with another hard link is refused, wherever the other link
/// lives: each name would get its own lock.
#[cfg(unix)]
#[test]
fn file_store_refuses_a_hard_linked_store() {
    let dir = tempfile::tempdir().unwrap();
    let (_, pk) = key(1);
    let real = dir.path().join("real.counter");
    FileCounterStore::create(&real, &pk).unwrap();
    let elsewhere = dir.path().join("sub");
    fs::create_dir(&elsewhere).unwrap();
    let link = elsewhere.join("real.counter");
    fs::hard_link(&real, &link).unwrap();

    for path in [&real, &link] {
        assert!(matches!(
            FileCounterStore::open(path, &pk),
            Err(Error::StoreHardLinked(_))
        ));
    }
    fs::remove_file(&link).unwrap();

    // A hard link made after the store was opened is caught before the
    // rename leaves it pointing at the old counter.
    let mut store = FileCounterStore::open(&real, &pk).unwrap();
    assert_eq!(store.reserve().unwrap(), 0);
    fs::hard_link(&real, &link).unwrap();
    assert!(matches!(store.reserve(), Err(Error::StoreHardLinked(_))));
}

/// Opening the same store through a symlinked directory finds the same lock.
#[cfg(unix)]
#[test]
fn file_store_lock_follows_the_real_directory() {
    let dir = tempfile::tempdir().unwrap();
    let (_, pk) = key(1);
    let real = dir.path().join("real.counter");
    FileCounterStore::create(&real, &pk).unwrap();
    let dir_link = dir.path().join("dir-link");
    std::os::unix::fs::symlink(dir.path(), &dir_link).unwrap();

    let held = FileCounterStore::open(&real, &pk).unwrap();
    assert!(matches!(
        FileCounterStore::open(dir_link.join("real.counter"), &pk),
        Err(Error::StoreLocked(_))
    ));
    assert!(held.path().is_absolute());
    drop(held);
    let via_link = FileCounterStore::open(dir_link.join("real.counter"), &pk).unwrap();
    assert_eq!(via_link.path(), fs::canonicalize(&real).unwrap());
}

#[test]
fn signer_opens_and_creates_its_own_file_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("own.counter");
    let (sk, pk) = key(2);

    // Opening never creates a missing store.
    assert!(matches!(
        StatefulSigner::open(sk.clone(), &path),
        Err(Error::Io(_))
    ));
    let mut signer = StatefulSigner::create(sk.clone(), &path).unwrap();
    assert_eq!(signer.store().public_key(), pk);
    signer.sign(b"a", b"").unwrap();
    drop(signer);
    assert!(matches!(
        StatefulSigner::create(sk.clone(), &path),
        Err(Error::StoreExists(_))
    ));

    let signer = StatefulSigner::open(sk, &path).unwrap();
    assert_eq!(signer.store().next_counter().unwrap(), 1);
    // Another key's signer can't open this key's store.
    let (other_sk, _) = keygen(&[10u8; 48], TreeShape::Unbalanced, 1).unwrap();
    drop(signer);
    assert!(matches!(
        StatefulSigner::open(other_sk, &path),
        Err(Error::StoreKeyMismatch)
    ));
}

#[test]
fn signer_hedges_its_stateless_fallback_by_default() {
    let (sk, pk) = key(1);
    // Exhausted from the start, so every signature is stateless.
    let mut signer = StatefulSigner::new(sk.clone(), MemoryCounterStore::new(&pk, 2)).unwrap();
    let first = signer.sign(b"m", b"").unwrap();
    let second = signer.sign(b"m", b"").unwrap();
    assert_eq!(first.kind(), SignatureKind::Stateless);
    assert!(verify(&pk, b"m", b"", &first) && verify(&pk, b"m", b"", &second));
    assert_ne!(first, second, "fresh randomness for each signature");
    let deterministic = sign_stateless(&sk, b"m", b"", None).unwrap();
    assert_ne!(first, deterministic);

    // Deterministic signing is still available on request.
    let mut signer = StatefulSigner::new(sk, MemoryCounterStore::new(&pk, 2))
        .unwrap()
        .with_stateless_randomness(StatelessRandomness::Deterministic);
    assert_eq!(signer.sign(b"m", b"").unwrap(), deterministic);
    assert_eq!(signer.sign(b"m", b"").unwrap(), deterministic);
}
