//! The pinned reference's vectors: verification, and byte-identical
//! regeneration of every keygen-based vector.

mod common;

use common::{rejected_vectors, seed, vector, vectors};
use shrincs_driver::{
    PublicKey, SecretKey, TreeShape, keygen, sign, sign_stateful, sign_stateless, verify,
    verify_bytes,
};

const CHIA: &[u8] = b"Chia";

#[test]
fn every_valid_vector_verifies() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 18);
    for v in &vectors {
        assert!(
            verify_bytes(&v.public_key, &v.message, b"", &v.signature),
            "{} should verify",
            v.name
        );
    }
}

#[test]
fn rejected_vectors_need_their_context() {
    let rejected = rejected_vectors();
    assert_eq!(rejected.len(), 2);
    for v in &rejected {
        let pk = PublicKey::from_bytes(&v.public_key).unwrap();
        assert!(
            !verify(&pk, &v.message, b"", &v.signature),
            "{} with empty ctx",
            v.name
        );
        assert!(
            verify(&pk, &v.message, CHIA, &v.signature),
            "{} with ctx Chia",
            v.name
        );
        assert!(
            !verify(&pk, &v.message, b"Chib", &v.signature),
            "{} with wrong ctx",
            v.name
        );
    }
}

fn check(sk: &SecretKey, name: &str, counter: Option<u64>) {
    let v = vector(name);
    let sig = sign(sk, &v.message, b"", counter, None).unwrap();
    assert_eq!(
        hex::encode(&*sig),
        hex::encode(&v.signature),
        "{name} signature"
    );
    // The explicit functions give the same bytes as the fallback wrapper.
    let explicit = match counter {
        Some(c) if sk.tree_config().leaf_for_counter(c).is_some() => {
            sign_stateful(sk, &v.message, b"", c).unwrap()
        }
        _ => sign_stateless(sk, &v.message, b"", None).unwrap(),
    };
    assert_eq!(explicit, sig, "{name} explicit path");
}

#[test]
fn unbalanced_255_regenerates() {
    let (sk, pk) = keygen(&seed(), TreeShape::Unbalanced, 255).unwrap();
    assert_eq!(pk.to_bytes().as_slice(), vector("0-255-0").public_key);
    assert_eq!(sk.public_key(), pk);
    for counter in [0, 7, 8, 63, 64, 254, 255] {
        check(&sk, &format!("0-255-{counter}"), Some(counter));
    }
    check(&sk, "0-255-None", None);
}

#[test]
fn balanced_3_regenerates() {
    let (sk, pk) = keygen(&seed(), TreeShape::Balanced, 3).unwrap();
    assert_eq!(pk.to_bytes().as_slice(), vector("1-3-0").public_key);
    for counter in [0, 7] {
        check(&sk, &format!("1-3-{counter}"), Some(counter));
    }
}

#[test]
fn hedged_stateless_vectors_regenerate() {
    let (sk, _) = keygen(&seed(), TreeShape::Balanced, 3).unwrap();
    for (name, byte) in [("stateless-0", 0u8), ("stateless-255", 255u8)] {
        let v = vector(name);
        assert_eq!(v.message, [byte; 32]);
        let sig = sign_stateless(&sk, &v.message, b"", Some([byte; 16])).unwrap();
        assert_eq!(hex::encode(&*sig), hex::encode(&v.signature), "{name}");
    }
}

#[test]
fn rejected_vectors_regenerate() {
    let (sk, pk) = keygen(&seed(), TreeShape::Balanced, 3).unwrap();
    let rejected = rejected_vectors();
    assert_eq!(rejected[0].public_key, pk.to_bytes());
    let stateful = sign(&sk, &rejected[0].message, CHIA, Some(1), None).unwrap();
    assert_eq!(*stateful, rejected[0].signature[..]);
    let stateless = sign(&sk, &rejected[1].message, CHIA, None, None).unwrap();
    assert_eq!(*stateless, rejected[1].signature[..]);
}

#[test]
fn reference_fallback_on_out_of_range_counter() {
    // The reference's `shrincs_sign` signs statelessly when the counter is out
    // of range; `sign` matches that, while `sign_stateful` refuses.
    let (sk, _) = keygen(&seed(), TreeShape::Balanced, 3).unwrap();
    let v = vector("0-255-None");
    assert!(matches!(
        sign_stateful(&sk, &v.message, b"", 8),
        Err(shrincs_driver::Error::CounterExhausted {
            counter: 8,
            capacity: 8
        })
    ));
    let fallback = sign(&sk, &v.message, b"", Some(8), None).unwrap();
    assert_eq!(
        fallback,
        sign_stateless(&sk, &v.message, b"", None).unwrap()
    );
}
