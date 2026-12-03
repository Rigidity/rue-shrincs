//! Reproduces the hand-built "sparse" vectors from `generate_vectors.py`
//! byte for byte, using the crate's internal WOTS+C and FXMSS helpers.

use serde_json::Value;

use crate::hash::{Ctx, Node, h_msg_sf, prf_msg_sf, sha256};
use crate::stateful::{climb_fxmss, wots_c_pubkey_gen, wots_c_sign};
use crate::{FXMSS_HEIGHT, PublicKey, verify};

const VECTORS: &str = include_str!("../../vectors/vectors.json");

#[test]
fn sparse_vectors_regenerate_exactly() {
    let data: Value = serde_json::from_str(VECTORS).unwrap();
    let seed: Vec<u8> = (0u8..48).collect();
    let sk_seed: Node = seed[..16].try_into().unwrap();
    let sk_prf: Node = seed[16..32].try_into().unwrap();
    let pk_seed: Node = seed[32..].try_into().unwrap();
    let ctx = Ctx::new(&pk_seed);
    let message = sha256(&[b"Chialisp SHRINCS interoperability test"]);
    let sl_root: Node = sha256(&[b"sparse-tree stateless root"])[..16]
        .try_into()
        .unwrap();

    for depth in [8u8, 9, 63, 64, 65, 255] {
        let height = FXMSS_HEIGHT - depth;
        let index = if depth >= 64 {
            u64::MAX
        } else {
            (1u64 << depth) - 1
        };
        let auth: Vec<u8> = (0..depth)
            .flat_map(|i| sha256(&[&[i]])[..16].to_vec())
            .collect();
        let leaf = wots_c_pubkey_gen(&ctx, &sk_seed, height, index, true, depth);
        let root = climb_fxmss(&ctx, leaf, index, height, &auth);

        let mut public_key = Vec::new();
        public_key.extend_from_slice(&pk_seed);
        public_key.extend_from_slice(&sl_root);
        public_key.extend_from_slice(&root);

        let bound: [&[u8]; 3] = [&[0, 0], &sl_root, &message];
        let r = prf_msg_sf(&sk_prf, &pk_seed, height, index, &bound);
        let digest = h_msg_sf(&r, &pk_seed, &root, height, index, &bound);
        let wots = wots_c_sign(&ctx, &digest, &sk_seed, height, index, true, depth).unwrap();
        let index_size = usize::from(depth.min(64)).div_ceil(8);
        let mut signature = vec![height];
        signature.extend_from_slice(&r);
        signature.extend_from_slice(&index.to_be_bytes()[8 - index_size..]);
        signature.extend_from_slice(&wots);
        signature.extend_from_slice(&auth);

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
        assert!(verify(&pk, &message, b"", &signature), "{name} verifies");
    }
}
