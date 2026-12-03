//! The stateless path: WOTS-TW, XMSS, the hypertree, FORS and SLH-DSA.
//!
//! Signing builds each XMSS and FORS tree it touches once, bottom-up, and reads
//! the authentication path and root off the levels. The reference recomputes
//! each sibling recursively instead; both produce the same nodes, since the
//! siblings of a path cover the rest of the tree exactly once.

use zeroize::Zeroizing;

use crate::hash::{
    Adrs, Ctx, Node, SL_FORS_PRF, SL_FORS_ROOTS, SL_FORS_TREE, SL_WOTS_TW_HASH, SL_WOTS_TW_PK,
    SL_WOTS_TW_PRF, SL_XMSS_TREE, adrs, base_2b, h_msg_sl, prf_msg_sl,
};
use crate::params::{
    CHAIN_MAX, FORS_DIGEST_SIZE, FORS_SIGNATURE_SIZE, HYPERTREE_SIGNATURE_SIZE, SPHX_FORS_COUNT,
    SPHX_FORS_HEIGHT, SPHX_LAYER_COUNT, SPHX_SIGNATURE_SIZE, SPHX_TREE_INDEX_BITS,
    SPHX_XMSS_HEIGHT, SPHX_XMSS_SIGNATURE_SIZE, WOTS_TW_CHAIN_BITS, WOTS_TW_CHAIN_COUNT,
    WOTS_TW_CHAIN_COUNT1, WOTS_TW_CHAIN_COUNT2, WOTS_TW_CHAINS_SIZE, WOTS_TW_CHECKSUM_MAX,
};

/// Builds every level of a perfect Merkle tree: `levels[0]` is `leaves` and
/// `levels[h][j]` is `parent(h, j, levels[h-1][2j], levels[h-1][2j+1])`.
pub(crate) fn build_levels(
    leaves: Vec<Node>,
    mut parent: impl FnMut(u32, usize, &Node, &Node) -> Node,
) -> Vec<Vec<Node>> {
    debug_assert!(leaves.len().is_power_of_two());
    let mut levels = vec![leaves];
    let mut height = 0;
    while levels[height].len() > 1 {
        let below = &levels[height];
        let next = below
            .chunks_exact(2)
            .enumerate()
            .map(|(j, pair)| parent(height as u32 + 1, j, &pair[0], &pair[1]))
            .collect();
        levels.push(next);
        height += 1;
    }
    levels
}

/// Walks an authentication path from `node` at position `index`, hashing with
/// `parent(height_above_node, index_of_parent, left, right)`.
///
/// FXMSS paths can be up to 255 levels long, so shifts past bit 63 give 0, as
/// the reference's arbitrary-precision `index >> k` does.
pub(crate) fn climb(
    mut node: Node,
    index: u64,
    auth: &[u8],
    mut parent: impl FnMut(u32, u64, &Node, &Node) -> Node,
) -> Node {
    for (k, sibling) in auth.chunks_exact(16).enumerate() {
        let sibling: &Node = sibling.try_into().unwrap();
        let up = shr(index, k + 1);
        node = if shr(index, k) & 1 == 1 {
            parent(k as u32 + 1, up, sibling, &node)
        } else {
            parent(k as u32 + 1, up, &node, sibling)
        };
    }
    node
}

fn shr(index: u64, bits: usize) -> u64 {
    u32::try_from(bits)
        .ok()
        .and_then(|bits| index.checked_shr(bits))
        .unwrap_or(0)
}

// WOTS-TW

fn wots_tw_indexes(message: &Node) -> [u32; WOTS_TW_CHAIN_COUNT] {
    let digits: [u32; WOTS_TW_CHAIN_COUNT1] = base_2b(message, WOTS_TW_CHAIN_BITS);
    let mut checksum = WOTS_TW_CHECKSUM_MAX - digits.iter().sum::<u32>();
    let mut out = [0u32; WOTS_TW_CHAIN_COUNT];
    out[..WOTS_TW_CHAIN_COUNT1].copy_from_slice(&digits);
    for i in 0..WOTS_TW_CHAIN_COUNT2 {
        out[WOTS_TW_CHAIN_COUNT - 1 - i] = checksum % (1 << WOTS_TW_CHAIN_BITS);
        checksum >>= WOTS_TW_CHAIN_BITS;
    }
    out
}

/// Hashes `node` `steps` times along a chain. The values below the end of a
/// chain are secret when signing, so the working copy is wiped.
#[allow(clippy::too_many_arguments)]
fn wots_tw_chain(
    ctx: &Ctx,
    node: &Node,
    start: u32,
    steps: u32,
    layer: u8,
    tree: u64,
    keypair: u32,
    chain: u32,
) -> Node {
    let mut node = Zeroizing::new(*node);
    for j in start..start + steps {
        *node = ctx.f(
            &adrs(layer, tree, SL_WOTS_TW_HASH, keypair, chain, j),
            &node,
        );
    }
    *node
}

fn wots_tw_sk(
    ctx: &Ctx,
    sk_seed: &Node,
    layer: u8,
    tree: u64,
    keypair: u32,
    chain: u32,
) -> Zeroizing<Node> {
    ctx.prf(
        sk_seed,
        &adrs(layer, tree, SL_WOTS_TW_PRF, keypair, chain, 0),
    )
}

fn wots_tw_compress(ctx: &Ctx, layer: u8, tree: u64, keypair: u32, tips: &[Node]) -> Node {
    ctx.thash(
        &adrs(layer, tree, SL_WOTS_TW_PK, keypair, 0, 0),
        &[tips.as_flattened()],
    )
}

fn wots_tw_pubkey_gen(ctx: &Ctx, sk_seed: &Node, layer: u8, tree: u64, keypair: u32) -> Node {
    let mut tips = [[0u8; 16]; WOTS_TW_CHAIN_COUNT];
    for (i, tip) in tips.iter_mut().enumerate() {
        let sk = wots_tw_sk(ctx, sk_seed, layer, tree, keypair, i as u32);
        *tip = wots_tw_chain(ctx, &sk, 0, CHAIN_MAX, layer, tree, keypair, i as u32);
    }
    wots_tw_compress(ctx, layer, tree, keypair, &tips)
}

fn wots_tw_sign(
    ctx: &Ctx,
    sk_seed: &Node,
    message: &Node,
    layer: u8,
    tree: u64,
    keypair: u32,
    out: &mut Vec<u8>,
) {
    for (i, &digit) in wots_tw_indexes(message).iter().enumerate() {
        let sk = wots_tw_sk(ctx, sk_seed, layer, tree, keypair, i as u32);
        out.extend_from_slice(&wots_tw_chain(
            ctx, &sk, 0, digit, layer, tree, keypair, i as u32,
        ));
    }
}

fn wots_tw_pubkey_from_sig(
    ctx: &Ctx,
    signature: &[u8],
    message: &Node,
    layer: u8,
    tree: u64,
    keypair: u32,
) -> Node {
    let mut tips = [[0u8; 16]; WOTS_TW_CHAIN_COUNT];
    for (i, &digit) in wots_tw_indexes(message).iter().enumerate() {
        let start: Node = signature[i * 16..(i + 1) * 16].try_into().unwrap();
        tips[i] = wots_tw_chain(
            ctx,
            &start,
            digit,
            CHAIN_MAX - digit,
            layer,
            tree,
            keypair,
            i as u32,
        );
    }
    wots_tw_compress(ctx, layer, tree, keypair, &tips)
}

// XMSS

fn xmss_parent(layer: u8, tree: u64) -> impl Fn(u32, u64) -> Adrs {
    move |height, index| adrs(layer, tree, SL_XMSS_TREE, 0, height, index as u32)
}

fn xmss_levels(ctx: &Ctx, sk_seed: &Node, layer: u8, tree: u64) -> Vec<Vec<Node>> {
    let leaves = (0..1u32 << SPHX_XMSS_HEIGHT)
        .map(|kp| wots_tw_pubkey_gen(ctx, sk_seed, layer, tree, kp))
        .collect();
    let address = xmss_parent(layer, tree);
    build_levels(leaves, |h, j, l, r| ctx.h(&address(h, j as u64), l, r))
}

/// The root of the top-layer XMSS tree, the stateless public root `sl_root`.
pub(crate) fn sl_root(ctx: &Ctx, sk_seed: &Node) -> Node {
    let levels = xmss_levels(ctx, sk_seed, (SPHX_LAYER_COUNT - 1) as u8, 0);
    levels[SPHX_XMSS_HEIGHT][0]
}

fn xmss_pubkey_from_sig(
    ctx: &Ctx,
    keypair: u32,
    signature: &[u8],
    message: &Node,
    layer: u8,
    tree: u64,
) -> Node {
    let (wots, auth) = signature.split_at(WOTS_TW_CHAINS_SIZE);
    let leaf = wots_tw_pubkey_from_sig(ctx, wots, message, layer, tree, keypair);
    let address = xmss_parent(layer, tree);
    climb(leaf, u64::from(keypair), auth, |h, j, l, r| {
        ctx.h(&address(h, j), l, r)
    })
}

// Hypertree

fn hypertree_sign(
    ctx: &Ctx,
    sk_seed: &Node,
    mut message: Node,
    mut tree: u64,
    mut leaf: u32,
    out: &mut Vec<u8>,
) {
    for layer in 0..SPHX_LAYER_COUNT as u8 {
        let levels = xmss_levels(ctx, sk_seed, layer, tree);
        wots_tw_sign(ctx, sk_seed, &message, layer, tree, leaf, out);
        for (j, level) in levels.iter().take(SPHX_XMSS_HEIGHT).enumerate() {
            out.extend_from_slice(&level[((leaf >> j) ^ 1) as usize]);
        }
        // The next layer signs this tree's root, which is what
        // `xmss_pubkey_from_sig` recovers from the signature just written.
        message = levels[SPHX_XMSS_HEIGHT][0];
        leaf = (tree % (1 << SPHX_XMSS_HEIGHT)) as u32;
        tree >>= SPHX_XMSS_HEIGHT;
    }
}

fn hypertree_verify(
    ctx: &Ctx,
    mut message: Node,
    signature: &[u8],
    mut tree: u64,
    mut leaf: u32,
    sl_root: &Node,
) -> bool {
    for (layer, layer_sig) in signature.chunks_exact(SPHX_XMSS_SIGNATURE_SIZE).enumerate() {
        message = xmss_pubkey_from_sig(ctx, leaf, layer_sig, &message, layer as u8, tree);
        leaf = (tree % (1 << SPHX_XMSS_HEIGHT)) as u32;
        tree >>= SPHX_XMSS_HEIGHT;
    }
    message == *sl_root
}

// FORS

fn fors_indexes(digest: &[u8]) -> [u32; SPHX_FORS_COUNT] {
    base_2b(digest, SPHX_FORS_HEIGHT as u32)
}

fn fors_tree_adrs(tree: u64, keypair: u32, height: u32, index: u32) -> Adrs {
    adrs(0, tree, SL_FORS_TREE, keypair, height, index)
}

fn fors_roots_pk(ctx: &Ctx, tree: u64, keypair: u32, roots: &[Node; SPHX_FORS_COUNT]) -> Node {
    ctx.thash(
        &adrs(0, tree, SL_FORS_ROOTS, keypair, 0, 0),
        &[roots.as_flattened()],
    )
}

/// Signs `digest` with the FORS keypair at `keypair` in bottom-layer tree
/// `tree`, appending the signature to `out` and returning the FORS public key.
fn fors_sign(
    ctx: &Ctx,
    sk_seed: &Node,
    digest: &[u8],
    tree: u64,
    keypair: u32,
    out: &mut Vec<u8>,
) -> Node {
    let mut roots = [[0u8; 16]; SPHX_FORS_COUNT];
    for (i, &index) in fors_indexes(digest).iter().enumerate() {
        let base = (i as u32) << SPHX_FORS_HEIGHT;
        let preimage =
            |global: u32| ctx.prf(sk_seed, &adrs(0, tree, SL_FORS_PRF, keypair, 0, global));
        let leaves = (0..1u32 << SPHX_FORS_HEIGHT)
            .map(|l| {
                let global = base + l;
                ctx.f(&fors_tree_adrs(tree, keypair, 0, global), &preimage(global))
            })
            .collect();
        // Node `j` at height `h` of tree `i` has forest-wide index
        // `i * 2**(13 - h) + j`.
        let levels = build_levels(leaves, |h, j, l, r| {
            let global = ((i as u32) << (SPHX_FORS_HEIGHT as u32 - h)) + j as u32;
            ctx.h(&fors_tree_adrs(tree, keypair, h, global), l, r)
        });
        out.extend_from_slice(&*preimage(base + index));
        for (j, level) in levels.iter().take(SPHX_FORS_HEIGHT).enumerate() {
            out.extend_from_slice(&level[((index >> j) ^ 1) as usize]);
        }
        roots[i] = levels[SPHX_FORS_HEIGHT][0];
    }
    fors_roots_pk(ctx, tree, keypair, &roots)
}

fn fors_pubkey_from_sig(
    ctx: &Ctx,
    signature: &[u8],
    digest: &[u8],
    tree: u64,
    keypair: u32,
) -> Node {
    let mut roots = [[0u8; 16]; SPHX_FORS_COUNT];
    let per_tree = 16 * (SPHX_FORS_HEIGHT + 1);
    for (i, &index) in fors_indexes(digest).iter().enumerate() {
        let part = &signature[i * per_tree..(i + 1) * per_tree];
        let (preimage, auth) = part.split_at(16);
        let global = ((i as u32) << SPHX_FORS_HEIGHT) + index;
        let leaf = ctx.f(
            &fors_tree_adrs(tree, keypair, 0, global),
            preimage.try_into().unwrap(),
        );
        roots[i] = climb(leaf, u64::from(global), auth, |h, j, l, r| {
            ctx.h(&fors_tree_adrs(tree, keypair, h, j as u32), l, r)
        });
    }
    fors_roots_pk(ctx, tree, keypair, &roots)
}

// SLH-DSA

fn digest_message(r: &Node, ctx: &Ctx, sl_root: &Node, message: &[&[u8]]) -> ([u8; 17], u64, u32) {
    let digest = h_msg_sl(r, ctx.pk_seed(), sl_root, message);
    let mut fors_digest = [0u8; FORS_DIGEST_SIZE];
    fors_digest.copy_from_slice(&digest[..FORS_DIGEST_SIZE]);
    let tree_bytes = SPHX_TREE_INDEX_BITS.div_ceil(8);
    let mut tree = [0u8; 8];
    tree[8 - tree_bytes..]
        .copy_from_slice(&digest[FORS_DIGEST_SIZE..FORS_DIGEST_SIZE + tree_bytes]);
    let tree = u64::from_be_bytes(tree) % (1 << SPHX_TREE_INDEX_BITS);
    let leaf_start = FORS_DIGEST_SIZE + tree_bytes;
    let leaf = u16::from_be_bytes([digest[leaf_start], digest[leaf_start + 1]]);
    let leaf = u32::from(leaf) % (1 << SPHX_XMSS_HEIGHT);
    (fors_digest, tree, leaf)
}

/// `slh_dsa_sign` given the already contextualized message (as parts).
pub(crate) fn slh_dsa_sign(
    ctx: &Ctx,
    sk_seed: &Node,
    sk_prf: &Node,
    sl_root: &Node,
    message: &[&[u8]],
    opt_rand: Option<&Node>,
) -> Vec<u8> {
    let opt_rand = opt_rand.unwrap_or(ctx.pk_seed());
    let r = prf_msg_sl(sk_prf, opt_rand, message);
    let (fors_digest, tree, leaf) = digest_message(&r, ctx, sl_root, message);
    let mut out = Vec::with_capacity(SPHX_SIGNATURE_SIZE);
    out.extend_from_slice(&r);
    let fors_pk = fors_sign(ctx, sk_seed, &fors_digest, tree, leaf, &mut out);
    hypertree_sign(ctx, sk_seed, fors_pk, tree, leaf, &mut out);
    debug_assert_eq!(out.len(), SPHX_SIGNATURE_SIZE);
    out
}

/// `slh_dsa_verify` given the already contextualized message (as parts).
pub(crate) fn slh_dsa_verify(
    ctx: &Ctx,
    sl_root: &Node,
    message: &[&[u8]],
    signature: &[u8],
) -> bool {
    if signature.len() != SPHX_SIGNATURE_SIZE {
        return false;
    }
    let r: Node = signature[..16].try_into().unwrap();
    let fors_sig = &signature[16..16 + FORS_SIGNATURE_SIZE];
    let ht_sig = &signature[16 + FORS_SIGNATURE_SIZE..];
    debug_assert_eq!(ht_sig.len(), HYPERTREE_SIGNATURE_SIZE);
    let (fors_digest, tree, leaf) = digest_message(&r, ctx, sl_root, message);
    let fors_pk = fors_pubkey_from_sig(ctx, fors_sig, &fors_digest, tree, leaf);
    hypertree_verify(ctx, fors_pk, ht_sig, tree, leaf, sl_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The secret chain starts are wrapped so they are wiped when dropped.
    #[test]
    fn secret_chain_starts_are_zeroizing() {
        let ctx = Ctx::new(&[0; 16]);
        let sk: Zeroizing<Node> = wots_tw_sk(&ctx, &[1; 16], 0, 0, 0, 0);
        assert_ne!(*sk, [0; 16]);
    }

    /// The reference's `wots_tw_message_to_indexes_alt` (FIPS 205 style) must
    /// agree with the simple checksum split.
    #[test]
    fn checksum_matches_fips205_variant() {
        for seed in 0u8..=255 {
            let message = crate::hash::sha256(&[&[seed]])[..16].try_into().unwrap();
            let simple = wots_tw_indexes(&message);
            let digits: [u32; 32] = base_2b(&message, 4);
            let checksum = (480 - digits.iter().sum::<u32>()) << 4;
            let alt: [u32; 3] = base_2b(&(checksum as u16).to_be_bytes(), 4);
            assert_eq!(simple[32..], alt);
        }
    }
}
