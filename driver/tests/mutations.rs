//! Rejection tests mirroring the Chialisp verifier's `test_modified_inputs` and
//! `test_malformed_inputs`, run against every vector.

mod common;

use common::{vector, vectors};
use shrincs_driver::{Error, PublicKey, Signature, SignatureKind, verify, verify_bytes};

fn flip(bytes: &[u8], i: usize, mask: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[i] ^= mask;
    out
}

#[test]
fn modified_inputs_are_rejected() {
    for v in vectors() {
        let pk = &v.public_key;
        let msg = &v.message;
        let sig = &v.signature;
        assert!(verify_bytes(pk, msg, b"", sig), "{}", v.name);

        // Every public key component, at its first and last byte.
        for i in [0, 15, 16, 31, 32, 47] {
            assert!(
                !verify_bytes(&flip(pk, i, 1), msg, b"", sig),
                "{} pk[{i}]",
                v.name
            );
        }
        // The message, at both ends, and different lengths.
        for i in [0, msg.len() - 1] {
            assert!(
                !verify_bytes(pk, &flip(msg, i, 1), b"", sig),
                "{} msg[{i}]",
                v.name
            );
        }
        assert!(
            !verify_bytes(pk, &msg[1..], b"", sig),
            "{} short msg",
            v.name
        );
        let mut long = msg.clone();
        long.push(0);
        assert!(!verify_bytes(pk, &long, b"", sig), "{} long msg", v.name);
        assert!(!verify_bytes(pk, msg, b"x", sig), "{} nonempty ctx", v.name);

        // The indicator, R, the leaf index, the WOTS+C counter and chains, the
        // auth path / FORS / hypertree, and the last byte, with several bits.
        let len = sig.len();
        let offsets = [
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
        ];
        for i in offsets {
            for mask in [0x01, 0x80] {
                assert!(
                    !verify_bytes(pk, msg, b"", &flip(sig, i, mask)),
                    "{} sig[{i}] ^ {mask:#x}",
                    v.name
                );
            }
        }
        // Truncation and extension.
        for cut in [1, 16, 17] {
            assert!(
                !verify_bytes(pk, msg, b"", &sig[..len - cut]),
                "{} truncated by {cut}",
                v.name
            );
        }
        for extra in [&[0u8][..], &[0u8; 16], &[0xFF]] {
            let mut extended = sig.clone();
            extended.extend_from_slice(extra);
            assert!(
                !verify_bytes(pk, msg, b"", &extended),
                "{} extended by {}",
                v.name,
                extra.len()
            );
        }
    }
}

#[test]
fn every_signature_byte_matters_for_a_small_stateful_vector() {
    // Exhaustive single-bit flips over the smallest signature.
    let v = vector("0-255-0");
    let pk = PublicKey::from_bytes(&v.public_key).unwrap();
    for i in 0..v.signature.len() {
        assert!(
            !verify(&pk, &v.message, b"", &flip(&v.signature, i, 0x10)),
            "byte {i}"
        );
    }
}

#[test]
fn malformed_inputs_are_rejected() {
    let v = vector("0-255-0");
    let (pk, msg, sig) = (&v.public_key, &v.message, &v.signature);
    for size in [0, 1, 47, 49] {
        assert!(!verify_bytes(&vec![0; size], msg, b"", sig));
        assert!(matches!(
            PublicKey::from_bytes(&vec![0; size]),
            Err(Error::PublicKeyLength(n)) if n == size
        ));
    }
    for size in [0, 1, 31, 33] {
        assert!(!verify_bytes(pk, &vec![0; size], b"", sig));
    }
    for size in [0, 1, 17, 547, 548, 4619, 5776, 5777, 5778, 65536] {
        for indicator in [0u8, 254, 255] {
            let mut candidate = vec![0u8; size];
            if let Some(first) = candidate.first_mut() {
                *first = indicator;
            }
            assert!(
                !verify_bytes(pk, msg, b"", &candidate),
                "size {size} indicator {indicator}"
            );
        }
    }
}

/// A stateful signature for a leaf at depth `d < 64` must leave the index's
/// high bits (at and above bit `d`) zero.
#[test]
fn unused_index_bits_are_rejected() {
    // (vector, leaf depth, index bytes)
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
        let sig = Signature::from_bytes(&v.signature).unwrap();
        let SignatureKind::Stateful {
            leaf_height,
            leaf_index,
        } = sig.kind()
        else {
            panic!("{name} should be stateful");
        };
        assert_eq!(u32::from(255 - leaf_height), depth, "{name}");
        let index_bytes = &v.signature[17..17 + size];
        let mut padded = [0u8; 8];
        padded[8 - size..].copy_from_slice(index_bytes);
        assert_eq!(u64::from_be_bytes(padded), leaf_index);

        for bit in depth..(8 * size as u32).min(64) {
            let mut mutated = v.signature.clone();
            let byte = 17 + size - 1 - (bit / 8) as usize;
            mutated[byte] ^= 1 << (bit % 8);
            assert!(
                !verify_bytes(&v.public_key, &v.message, b"", &mutated),
                "{name} bit {bit}"
            );
            assert!(
                matches!(
                    Signature::from_bytes(&mutated),
                    Err(Error::MalformedSignature(_))
                ),
                "{name} bit {bit}"
            );
        }
    }
    // The Chialisp test's exact case: depth one, index byte 0x02.
    let v = vector("0-255-0");
    let mut sig = v.signature.clone();
    sig[17] = 0x02;
    assert!(!verify_bytes(&v.public_key, &v.message, b"", &sig));
}

#[test]
fn indicator_and_length_must_agree() {
    let v = vector("0-255-7"); // leaf height 247, depth 8
    for indicator in [0u8, 1, 246, 248, 254, 255] {
        let mut sig = v.signature.clone();
        sig[0] = indicator;
        assert!(
            !verify_bytes(&v.public_key, &v.message, b"", &sig),
            "indicator {indicator}"
        );
        assert!(
            Signature::from_bytes(&sig).is_err(),
            "indicator {indicator}"
        );
    }
}

#[test]
fn structural_parsing() {
    for v in vectors() {
        let sig = Signature::from_bytes(&v.signature).unwrap();
        assert_eq!(sig.as_bytes(), v.signature);
        assert_eq!(sig.is_stateful(), v.signature[0] != 255, "{}", v.name);
    }
    assert!(Signature::from_bytes(&[]).is_err());
    assert!(Signature::try_from(vec![255u8; 5776]).is_err());
    assert!(Signature::try_from(vec![255u8; 5777]).is_ok());
}

#[test]
fn oversized_context_is_rejected() {
    let v = vector("0-255-0");
    let pk = PublicKey::from_bytes(&v.public_key).unwrap();
    assert!(!verify(&pk, &v.message, &[0u8; 256], &v.signature));
}
