//! The compiled CLVM verifier (`build/verify.rue.hex`) against the reference
//! vectors, the native verifier's mutation cases, and a randomized
//! differential test. The CLVM verdict must always equal the native one.

#![cfg(feature = "chia")]

mod common;

use std::collections::BTreeMap;

use clvm_utils::tree_hash_from_bytes;
use common::{rejected_vectors, vector, vectors};
use sha2::{Digest, Sha256};
use shrincs_driver::puzzle::{
    P2_SHRINCS_PUZZLE, P2_SHRINCS_PUZZLE_HASH, VERIFY_PUZZLE, VERIFY_PUZZLE_HASH, run_verifier,
};
use shrincs_driver::{TreeShape, keygen, sign_stateful, sign_stateless, verify_bytes};

/// Checks that the CLVM and native verdicts agree, returning the verdict and
/// the CLVM cost when it accepted.
#[track_caller]
fn agree(label: &str, pk: &[u8], msg: &[u8], sig: &[u8]) -> (bool, Option<u64>) {
    let native = verify_bytes(pk, msg, b"", sig);
    let clvm = run_verifier(pk, msg, sig);
    assert_eq!(
        clvm.is_ok(),
        native,
        "{label}: CLVM {clvm:?}, native {native} (sig len {})",
        sig.len()
    );
    (native, clvm.ok())
}

fn flip(bytes: &[u8], i: usize, mask: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[i] ^= mask;
    out
}

#[test]
fn embedded_programs_match_their_hash_files() {
    assert_eq!(
        tree_hash_from_bytes(&P2_SHRINCS_PUZZLE).unwrap(),
        P2_SHRINCS_PUZZLE_HASH
    );
    assert_eq!(
        tree_hash_from_bytes(&VERIFY_PUZZLE).unwrap(),
        VERIFY_PUZZLE_HASH
    );
    // And the files on disk agree with what was compiled in.
    let read = |name: &str| {
        std::fs::read_to_string(format!("{}/../build/{name}", env!("CARGO_MANIFEST_DIR")))
            .unwrap()
            .trim()
            .to_string()
    };
    assert_eq!(
        read("p2_shrincs.rue.hash"),
        P2_SHRINCS_PUZZLE_HASH.to_string()
    );
    assert_eq!(read("verify.rue.hash"), VERIFY_PUZZLE_HASH.to_string());
    assert_eq!(read("p2_shrincs.rue.hex"), hex::encode(P2_SHRINCS_PUZZLE));
    assert_eq!(read("verify.rue.hex"), hex::encode(VERIFY_PUZZLE));
}

#[test]
fn reference_vectors() {
    let mut costs = Vec::new();
    for v in vectors() {
        let cost = run_verifier(&v.public_key, &v.message, &v.signature)
            .unwrap_or_else(|e| panic!("{} rejected: {e}", v.name));
        costs.push((v.name.clone(), v.signature.len(), cost));
    }
    // Signed with ctx = b"Chia", but the verifier uses an empty ctx.
    for v in rejected_vectors() {
        assert!(
            run_verifier(&v.public_key, &v.message, &v.signature).is_err(),
            "{} accepted",
            v.name
        );
    }
    println!("vector                 sig bytes   CLVM cost");
    for (name, len, cost) in costs {
        println!("{name:<22} {len:>9} {cost:>11}");
    }
}

/// The cases of `mutations.rs`'s `modified_inputs_are_rejected`.
#[test]
fn modified_inputs() {
    for v in vectors() {
        let (pk, msg, sig) = (&v.public_key, &v.message, &v.signature);
        let n = &v.name;
        assert!(agree(n, pk, msg, sig).0);
        for i in [0, 15, 16, 31, 32, 47] {
            assert!(!agree(&format!("{n} pk[{i}]"), &flip(pk, i, 1), msg, sig).0);
        }
        for i in [0, msg.len() - 1] {
            assert!(!agree(&format!("{n} msg[{i}]"), pk, &flip(msg, i, 1), sig).0);
        }
        assert!(!agree(&format!("{n} short msg"), pk, &msg[1..], sig).0);
        let mut long = msg.clone();
        long.push(0);
        assert!(!agree(&format!("{n} long msg"), pk, &long, sig).0);

        let len = sig.len();
        for i in [
            0,
            1,
            16,
            17,
            18,
            19,
            20,
            21,
            40,
            len / 3,
            len / 2,
            len - 17,
            len - 1,
        ] {
            for mask in [0x01, 0x80] {
                let label = format!("{n} sig[{i}] ^ {mask:#x}");
                assert!(!agree(&label, pk, msg, &flip(sig, i, mask)).0);
            }
        }
        for cut in [1, 16, 17] {
            let label = format!("{n} truncated by {cut}");
            assert!(!agree(&label, pk, msg, &sig[..len - cut]).0);
        }
        for extra in [&[0u8][..], &[0u8; 16], &[0xFF]] {
            let mut extended = sig.clone();
            extended.extend_from_slice(extra);
            let label = format!("{n} extended by {}", extra.len());
            assert!(!agree(&label, pk, msg, &extended).0);
        }
    }
}

/// `every_signature_byte_matters_for_a_small_stateful_vector`.
#[test]
fn every_signature_byte_matters() {
    let v = vector("0-255-0");
    for i in 0..v.signature.len() {
        let sig = flip(&v.signature, i, 0x10);
        assert!(!agree(&format!("byte {i}"), &v.public_key, &v.message, &sig).0);
    }
}

/// `malformed_inputs_are_rejected`.
#[test]
fn malformed_inputs() {
    let v = vector("0-255-0");
    let (pk, msg, sig) = (&v.public_key, &v.message, &v.signature);
    for size in [0, 1, 47, 49] {
        assert!(!agree(&format!("pk size {size}"), &vec![0; size], msg, sig).0);
    }
    for size in [0, 1, 31, 33] {
        assert!(!agree(&format!("msg size {size}"), pk, &vec![0; size], sig).0);
    }
    for size in [0, 1, 17, 547, 548, 4619, 5776, 5777, 5778, 65536] {
        for indicator in [0u8, 254, 255] {
            let mut candidate = vec![0u8; size];
            if let Some(first) = candidate.first_mut() {
                *first = indicator;
            }
            let label = format!("size {size} indicator {indicator}");
            assert!(!agree(&label, pk, msg, &candidate).0);
        }
    }
}

/// `unused_index_bits_are_rejected`.
#[test]
fn unused_index_bits() {
    for (name, depth, size) in [
        ("0-255-0", 1u32, 1usize),
        ("0-255-7", 8, 1),
        ("0-255-8", 9, 2),
        ("0-255-63", 64, 8),
        ("1-3-0", 3, 1),
        ("1-3-7", 3, 1),
        ("sparse-8-max-index", 8, 1),
        ("sparse-9-max-index", 9, 2),
        ("sparse-63-max-index", 63, 8),
    ] {
        let v = vector(name);
        for bit in depth..(8 * size as u32).min(64) {
            let byte = 17 + size - 1 - (bit / 8) as usize;
            let sig = flip(&v.signature, byte, 1 << (bit % 8));
            let label = format!("{name} bit {bit}");
            assert!(!agree(&label, &v.public_key, &v.message, &sig).0);
        }
    }
    let v = vector("0-255-0");
    let mut sig = v.signature.clone();
    sig[17] = 0x02;
    assert!(!agree("index 0x02", &v.public_key, &v.message, &sig).0);
}

/// `indicator_and_length_must_agree`.
#[test]
fn indicator_and_length() {
    let v = vector("0-255-7");
    for indicator in [0u8, 1, 246, 248, 254, 255] {
        let mut sig = v.signature.clone();
        sig[0] = indicator;
        let label = format!("indicator {indicator}");
        assert!(!agree(&label, &v.public_key, &v.message, &sig).0);
    }
}

/// The native verifier accepts messages of any length, but the CLVM verifier
/// only takes a 32-byte message hash, so a valid signature over a message of
/// another length is rejected on chain. (`p2_shrincs` always passes a hash.)
#[test]
fn non_32_byte_messages_are_rejected_on_chain() {
    let (sk, pk) = keygen(&[3; 48], TreeShape::Unbalanced, 2).unwrap();
    let pk = pk.to_bytes();
    for len in [0, 1, 31, 33, 64] {
        let msg = vec![0x5a; len];
        let stateful = sign_stateful(&sk, &msg, b"", 0).unwrap();
        let stateless = sign_stateless(&sk, &msg, b"", None).unwrap();
        for sig in [stateful, stateless] {
            assert!(verify_bytes(&pk, &msg, b"", &sig));
            assert!(run_verifier(&pk, &msg, &sig).is_err(), "{len}-byte message");
        }
    }
}

/// A small deterministic PRNG (the test needs variety, not secrecy).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        std::array::from_fn(|_| self.next() as u8)
    }
}

#[test]
fn randomized_differential() {
    let keys: u64 = std::env::var("SHRINCS_DIFF_KEYS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(40);
    let mut rng = Rng(0x5348_5249_4e43_5321);
    // Max CLVM cost of an accepted signature, per signature length.
    let mut max_cost: BTreeMap<usize, u64> = BTreeMap::new();
    let mut accepted = 0;
    let mut rejected = 0;

    for k in 0..keys {
        let (shape, depth) = if rng.below(2) == 0 {
            (TreeShape::Unbalanced, 1 + rng.below(40) as u8)
        } else {
            (TreeShape::Balanced, 1 + rng.below(6) as u8)
        };
        let (sk, pk) = keygen(&rng.bytes::<48>(), shape, depth).unwrap();
        let pk = pk.to_bytes();
        let capacity = sk.tree_config().capacity();

        let mut sigs = Vec::new();
        // A few stateful counters, including the last (deepest) leaf.
        let mut counters = vec![0, capacity - 1];
        counters.push(rng.below(capacity));
        for counter in counters {
            let msg: [u8; 32] = rng.bytes();
            sigs.push((msg, sign_stateful(&sk, &msg, b"", counter).unwrap()));
        }
        let msg: [u8; 32] = rng.bytes();
        let opt_rand = (rng.below(2) == 0).then(|| rng.bytes());
        sigs.push((msg, sign_stateless(&sk, &msg, b"", opt_rand).unwrap()));

        for (msg, sig) in sigs {
            let label = format!("key {k} ({shape:?}/{depth}) sig len {}", sig.len());
            let (ok, cost) = agree(&label, &pk, &msg, &sig);
            assert!(ok, "{label}");
            accepted += 1;
            let entry = max_cost.entry(sig.len()).or_default();
            *entry = (*entry).max(cost.unwrap());

            // Random single-byte mutations of the signature, message and key.
            for _ in 0..12 {
                let mask = 1 + rng.below(255) as u8;
                let (pk2, msg2, sig2) = match rng.below(4) {
                    0 => (
                        flip(&pk, rng.below(48) as usize, mask),
                        msg.to_vec(),
                        sig.to_vec(),
                    ),
                    1 => (
                        pk.to_vec(),
                        flip(&msg, rng.below(32) as usize, mask),
                        sig.to_vec(),
                    ),
                    _ => {
                        let i = rng.below(sig.len() as u64) as usize;
                        (pk.to_vec(), msg.to_vec(), flip(&sig, i, mask))
                    }
                };
                let (ok, _) = agree(&format!("{label} mutated"), &pk2, &msg2, &sig2);
                assert!(!ok, "{label}: a mutation was accepted");
                rejected += 1;
            }
        }
    }

    println!("{accepted} accepted and {rejected} mutated signatures agreed");
    println!("sig bytes   max CLVM cost");
    for (len, cost) in max_cost {
        println!("{len:>9} {cost:>15}");
    }
}

/// The message the puzzle signs is the documented hash.
#[test]
fn spend_message_layout() {
    let dp = [0x11; 32];
    let coin = [0x22; 32];
    let expected: [u8; 32] = Sha256::new()
        .chain_update(b"chia-shrincs-p2-v1")
        .chain_update(dp)
        .chain_update(coin)
        .finalize()
        .into();
    assert_eq!(
        shrincs_driver::puzzle::spend_message(dp.into(), coin.into()),
        expected
    );
}
