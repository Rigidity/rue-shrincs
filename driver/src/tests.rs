//! Reproduces the hand-built "sparse" vectors from `generate_vectors.py`
//! byte for byte, using the crate's internal WOTS+C and FXMSS helpers, and
//! sweeps every leaf height with sparse signatures built the same way.

use serde_json::Value;

use crate::hash::{Ctx, Node, h_msg_sf, prf_msg_sf, sha256};
use crate::stateful::{climb_fxmss, wots_c_pubkey_gen, wots_c_sign};
use crate::{FXMSS_HEIGHT, PublicKey, verify};

const VECTORS: &str = include_str!("../../vectors/vectors.json");

/// The keys and message `generate_vectors.py` builds its sparse vectors from.
struct Sparse {
    ctx: Ctx,
    sk_seed: Node,
    sk_prf: Node,
    pk_seed: Node,
    sl_root: Node,
    message: [u8; 32],
}

impl Sparse {
    fn new() -> Self {
        let seed: Vec<u8> = (0u8..48).collect();
        let pk_seed: Node = seed[32..].try_into().unwrap();
        Self {
            ctx: Ctx::new(&pk_seed),
            sk_seed: seed[..16].try_into().unwrap(),
            sk_prf: seed[16..32].try_into().unwrap(),
            pk_seed,
            sl_root: sha256(&[b"sparse-tree stateless root"])[..16]
                .try_into()
                .unwrap(),
            message: sha256(&[b"Chialisp SHRINCS interoperability test"]),
        }
    }

    /// A stateful signature from a real WOTS+C leaf at `(index, 255 - depth)`
    /// whose authentication path is `auth` (fixed sibling hashes), and the
    /// public key whose `sf_root` that path climbs to.
    fn sign(&self, depth: u8, index: u64, auth: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let height = FXMSS_HEIGHT - depth;
        let leaf = wots_c_pubkey_gen(&self.ctx, &self.sk_seed, height, index, true, depth);
        let root = climb_fxmss(&self.ctx, leaf, index, height, auth);

        let mut public_key = Vec::new();
        public_key.extend_from_slice(&self.pk_seed);
        public_key.extend_from_slice(&self.sl_root);
        public_key.extend_from_slice(&root);

        let bound: [&[u8]; 3] = [&[0, 0], &self.sl_root, &self.message];
        let r = prf_msg_sf(&self.sk_prf, &self.pk_seed, height, index, &bound);
        let digest = h_msg_sf(&r, &self.pk_seed, &root, height, index, &bound);
        let wots = wots_c_sign(
            &self.ctx,
            &digest,
            &self.sk_seed,
            height,
            index,
            true,
            depth,
        )
        .unwrap();
        let index_size = usize::from(depth.min(64)).div_ceil(8);
        let mut signature = vec![height];
        signature.extend_from_slice(&r);
        signature.extend_from_slice(&index.to_be_bytes()[8 - index_size..]);
        signature.extend_from_slice(&wots);
        signature.extend_from_slice(auth);
        (public_key, signature)
    }
}

#[test]
fn sparse_vectors_regenerate_exactly() {
    let data: Value = serde_json::from_str(VECTORS).unwrap();
    let sparse = Sparse::new();

    for depth in [8u8, 9, 63, 64, 65, 255] {
        let index = if depth >= 64 {
            u64::MAX
        } else {
            (1u64 << depth) - 1
        };
        let auth: Vec<u8> = (0..depth)
            .flat_map(|i| sha256(&[&[i]])[..16].to_vec())
            .collect();
        let (public_key, signature) = sparse.sign(depth, index, &auth);

        let name = format!("sparse-{depth}-max-index");
        let vector = data["vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == name.as_str())
            .unwrap();
        assert_eq!(
            hex::encode(&public_key),
            vector["public_key"],
            "{name} public key"
        );
        assert_eq!(
            hex::encode(&signature),
            vector["signature"],
            "{name} signature"
        );

        let pk = PublicKey::from_bytes(&public_key).unwrap();
        assert!(
            verify(&pk, &sparse.message, b"", &signature),
            "{name} verifies"
        );
    }
}

/// For every stateful leaf depth (1..=255, so every height 254..=0), a sparse
/// signature at index 0, the largest index and a pseudorandom one is accepted
/// by both the compiled CLVM verifier and the native one. Both reject it with
/// any unused high bit of the index field set, and with the indicator byte
/// off by one either way.
#[cfg(feature = "chia")]
#[test]
fn every_leaf_height_verifies_on_clvm_and_natively() {
    use crate::puzzle::run_verifier;

    let sparse = Sparse::new();
    let message = sparse.message;
    // xorshift64, so the "random" indexes are the same on every run.
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    for depth in 1..=FXMSS_HEIGHT {
        let height = FXMSS_HEIGHT - depth;
        let index_bits = u32::from(depth.min(64));
        let max = u64::MAX >> (64 - index_bits);
        let auth: Vec<u8> = (0..depth)
            .flat_map(|i| sha256(&[b"sweep", &[depth, i]])[..16].to_vec())
            .collect();
        for index in [0, max, next() & max] {
            let label = format!("depth {depth} (height {height}), index {index:#x}");
            let (public_key, signature) = sparse.sign(depth, index, &auth);
            let pk = PublicKey::from_bytes(&public_key).unwrap();
            assert!(verify(&pk, &message, b"", &signature), "{label}: native");
            if let Err(err) = run_verifier(&public_key, &message, &signature) {
                panic!("{label}: CLVM rejected it: {err}");
            }

            let rejected = |tampered: &[u8], what: String| {
                assert!(
                    !verify(&pk, &message, b"", tampered),
                    "{label}, {what}: native accepted it"
                );
                assert!(
                    run_verifier(&public_key, &message, tampered).is_err(),
                    "{label}, {what}: CLVM accepted it"
                );
            };

            // The index field is the whole bytes after `height || R`; only its
            // low `min(depth, 64)` bits may be set.
            let index_size = index_bits.div_ceil(8) as usize;
            for bit in index_bits..8 * index_size as u32 {
                let mut tampered = signature.clone();
                let byte = 17 + index_size - 1 - (bit / 8) as usize;
                tampered[byte] ^= 1 << (bit % 8);
                rejected(&tampered, format!("index bit {bit} set"));
            }
            for indicator in [height.wrapping_sub(1), height.wrapping_add(1)] {
                let mut tampered = signature.clone();
                tampered[0] = indicator;
                rejected(&tampered, format!("indicator {indicator}"));
            }
        }
    }
}
