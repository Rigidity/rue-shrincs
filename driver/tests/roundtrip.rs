//! Sign/verify round trips on both paths, and key (de)serialization.

use sha2::{Digest, Sha256};
use shrincs_driver::{
    Error, MAX_BALANCED_DEPTH, PublicKey, STATELESS_SIGNATURE_SIZE, SecretKey, SignatureKind,
    TreeConfig, TreeShape, keygen, sign_stateful, sign_stateless, verify,
};

/// Deterministic pseudo-random bytes (the tests need variety, not secrecy).
fn bytes(label: &str, i: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut block = 0u32;
    while out.len() < len {
        let digest = Sha256::new()
            .chain_update(label)
            .chain_update(i.to_be_bytes())
            .chain_update(block.to_be_bytes())
            .finalize();
        out.extend_from_slice(&digest);
        block += 1;
    }
    out.truncate(len);
    out
}

fn seed(i: u64) -> [u8; 48] {
    bytes("seed", i, 48).try_into().unwrap()
}

#[test]
fn stateful_round_trips_every_counter() {
    for (shape, depth) in [
        (TreeShape::Unbalanced, 1),
        (TreeShape::Unbalanced, 5),
        (TreeShape::Balanced, 1),
        (TreeShape::Balanced, 3),
    ] {
        let (sk, pk) = keygen(&seed(u64::from(depth)), shape, depth).unwrap();
        let config = sk.tree_config();
        for counter in 0..config.capacity() {
            let message = bytes("msg", counter, (counter as usize * 7) % 100);
            let ctx = bytes("ctx", counter, counter as usize % 4);
            let sig = sign_stateful(&sk, &message, &ctx, counter).unwrap();
            assert_eq!(Some(sig.len()), config.stateful_signature_len(counter));
            let (index, height) = config.leaf_for_counter(counter).unwrap();
            assert_eq!(
                sig.kind(),
                SignatureKind::Stateful {
                    leaf_height: height,
                    leaf_index: index
                }
            );
            assert!(
                verify(&pk, &message, &ctx, &sig),
                "{shape:?}/{depth} counter {counter}"
            );
            assert!(!verify(&pk, b"other", &ctx, &sig));
        }
        let capacity = config.capacity();
        assert!(matches!(
            sign_stateful(&sk, b"m", b"", capacity),
            Err(Error::CounterExhausted { counter, capacity: c }) if counter == capacity && c == capacity
        ));
    }
}

#[test]
fn stateless_round_trips() {
    let (sk, pk) = keygen(&seed(100), TreeShape::Unbalanced, 4).unwrap();
    for i in 0..3 {
        let message = bytes("stateless", i, 32 + i as usize);
        let rand: [u8; 16] = bytes("rand", i, 16).try_into().unwrap();
        let hedged = sign_stateless(&sk, &message, b"ctx", Some(rand)).unwrap();
        assert_eq!(hedged.len(), STATELESS_SIGNATURE_SIZE);
        assert_eq!(hedged.kind(), SignatureKind::Stateless);
        assert!(verify(&pk, &message, b"ctx", &hedged));
        assert!(!verify(&pk, &message, b"", &hedged));

        let deterministic = sign_stateless(&sk, &message, b"ctx", None).unwrap();
        assert!(verify(&pk, &message, b"ctx", &deterministic));
        assert_eq!(
            deterministic,
            sign_stateless(&sk, &message, b"ctx", None).unwrap()
        );
        assert_ne!(deterministic, hedged);
    }
}

#[test]
fn signatures_do_not_cross_keys() {
    let (sk_a, pk_a) = keygen(&seed(1), TreeShape::Unbalanced, 2).unwrap();
    let (_, pk_b) = keygen(&seed(2), TreeShape::Unbalanced, 2).unwrap();
    // Same seed, different tree: a different sf_root binds both paths.
    let (_, pk_c) = keygen(&seed(1), TreeShape::Balanced, 2).unwrap();
    assert_eq!(pk_a.sl_root(), pk_c.sl_root());
    assert_ne!(pk_a.sf_root(), pk_c.sf_root());
    for sig in [
        sign_stateful(&sk_a, b"m", b"", 0).unwrap(),
        sign_stateless(&sk_a, b"m", b"", None).unwrap(),
    ] {
        assert!(verify(&pk_a, b"m", b"", &sig));
        assert!(!verify(&pk_b, b"m", b"", &sig));
        assert!(!verify(&pk_c, b"m", b"", &sig));
    }
}

#[test]
fn depth_zero_signs_only_statelessly() {
    for shape in [TreeShape::Unbalanced, TreeShape::Balanced] {
        let (sk, pk) = keygen(&seed(3), shape, 0).unwrap();
        assert_eq!(sk.tree_config().capacity(), 0);
        assert!(matches!(
            sign_stateful(&sk, b"m", b"", 0),
            Err(Error::CounterExhausted {
                counter: 0,
                capacity: 0
            })
        ));
        let sig = shrincs_driver::sign(&sk, b"m", b"", Some(0), None).unwrap();
        assert_eq!(sig.kind(), SignatureKind::Stateless);
        assert!(verify(&pk, b"m", b"", &sig));
    }
}

#[test]
fn key_serialization() {
    let (sk, pk) = keygen(&seed(4), TreeShape::Balanced, 2).unwrap();
    let bytes = sk.to_bytes();
    assert_eq!(&bytes[64..66], &[1, 2]);
    assert_eq!(&bytes[32..64], &pk.to_bytes()[..32]);
    assert_eq!(&bytes[66..], &pk.to_bytes()[32..]);
    let parsed = SecretKey::from_bytes(&*bytes).unwrap();
    assert_eq!(parsed.public_key(), pk);
    assert_eq!(parsed.to_bytes(), bytes);
    assert_eq!(PublicKey::from_bytes(&pk.to_bytes()).unwrap(), pk);

    assert!(matches!(
        SecretKey::from_bytes(&bytes[..81]),
        Err(Error::SecretKeyLength(81))
    ));
    let mut bad_shape = *bytes;
    bad_shape[64] = 2;
    assert!(matches!(
        SecretKey::from_bytes(&bad_shape),
        Err(Error::UnknownTreeShape(2))
    ));
    let mut too_deep = *bytes;
    too_deep[65] = MAX_BALANCED_DEPTH + 1;
    assert!(matches!(
        SecretKey::from_bytes(&too_deep),
        Err(Error::BalancedDepthTooLarge { .. })
    ));

    // Debug output never contains the secret seeds.
    let debug = format!("{sk:?}");
    assert!(!debug.contains(&hex::encode(&bytes[..16])));
    assert!(!debug.contains(&hex::encode(&bytes[16..32])));
}

#[test]
fn tree_config_limits() {
    assert!(keygen(&seed(5), TreeShape::Balanced, MAX_BALANCED_DEPTH + 1).is_err());
    assert!(TreeConfig::new(TreeShape::Unbalanced, 255).is_ok());
    assert!(matches!(
        TreeConfig::from_bytes([7, 1]),
        Err(Error::UnknownTreeShape(7))
    ));
    let unbalanced = TreeConfig::new(TreeShape::Unbalanced, 255).unwrap();
    assert_eq!(unbalanced.capacity(), 256);
    assert_eq!(unbalanced.leaf_for_counter(0), Some((1, 254)));
    assert_eq!(unbalanced.leaf_for_counter(254), Some((1, 0)));
    assert_eq!(unbalanced.leaf_for_counter(255), Some((0, 0)));
    assert_eq!(unbalanced.leaf_for_counter(256), None);
    assert_eq!(unbalanced.stateful_signature_len(0), Some(548));
    assert_eq!(unbalanced.stateful_signature_len(255), Some(4619));
    let balanced = TreeConfig::new(TreeShape::Balanced, 3).unwrap();
    assert_eq!(balanced.capacity(), 8);
    assert_eq!(balanced.leaf_for_counter(7), Some((7, 252)));
    assert_eq!(balanced.leaf_for_counter(8), None);
}

#[test]
fn oversized_context_is_an_error() {
    let (sk, _) = keygen(&seed(6), TreeShape::Unbalanced, 1).unwrap();
    assert!(matches!(
        sign_stateful(&sk, b"m", &[0; 256], 0),
        Err(Error::ContextTooLong(256))
    ));
    assert!(matches!(
        sign_stateless(&sk, b"m", &[0; 256], None),
        Err(Error::ContextTooLong(256))
    ));
}
