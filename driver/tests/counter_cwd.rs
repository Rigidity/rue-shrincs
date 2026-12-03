//! A file store opened by a relative path keeps using the same file after the
//! process changes directory. This is the only test in this binary, since it
//! changes the working directory of the whole process.

#![cfg(unix)]

use shrincs_driver::{CounterStore, FileCounterStore, StatefulSigner, TreeShape, keygen};

#[test]
fn relative_store_path_survives_chdir() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let (sk, pk) = keygen(&[6; 48], TreeShape::Unbalanced, 4).unwrap();

    std::env::set_current_dir(a.path()).unwrap();
    FileCounterStore::create("store", &pk).unwrap();
    let store = FileCounterStore::open("store", &pk).unwrap();
    let mut signer = StatefulSigner::new(sk, store).unwrap();

    std::env::set_current_dir(b.path()).unwrap();
    signer.sign(b"one", b"", None).unwrap();
    signer.sign(b"two", b"", None).unwrap();
    drop(signer);

    let store = FileCounterStore::open(a.path().join("store"), &pk).unwrap();
    assert_eq!(store.next_counter().unwrap(), 2);
    assert!(!b.path().join("store").exists());
    assert!(!b.path().join("store.lock").exists());
}
