//! The stateful path: WOTS+C leaves in an FXMSS tree (balanced or unbalanced).

use zeroize::Zeroizing;

use crate::hash::{
    Ctx, Node, SF_FXMSS_TREE, SF_WOTS_C_HASH, SF_WOTS_C_PK, SF_WOTS_C_PRF, adrs, base_2b,
};
use crate::params::{
    CHAIN_MAX, FXMSS_HEIGHT, WOTS_C_CHAIN_BITS, WOTS_C_CHAIN_COUNT, WOTS_C_CHAINS_SIZE,
    WOTS_C_CONSTANT_SUM,
};
use crate::stateless::climb;

/// Hashes `node` `steps` times along a chain. The values below the end of a
/// chain are secret when signing, so the working copy is wiped.
fn wots_c_chain(
    ctx: &Ctx,
    node: &Node,
    start: u32,
    steps: u32,
    height: u8,
    index: u64,
    chain: u32,
) -> Node {
    let mut node = Zeroizing::new(*node);
    for j in start..start + steps {
        *node = ctx.f(&adrs(height, index, SF_WOTS_C_HASH, 0, chain, j), &node);
    }
    *node
}

/// The `WotsCPrf` address binds the secret chain values to the tree shape and depth.
fn wots_c_sk(
    ctx: &Ctx,
    sk_seed: &Node,
    height: u8,
    index: u64,
    balanced: bool,
    depth: u8,
    chain: u32,
) -> Zeroizing<Node> {
    let word1 = (u32::from(balanced) << 24) | (u32::from(depth) << 16);
    ctx.prf(
        sk_seed,
        &adrs(height, index, SF_WOTS_C_PRF, word1, chain, 0),
    )
}

fn wots_c_compress(ctx: &Ctx, height: u8, index: u64, tips: &[Node]) -> Node {
    ctx.thash(
        &adrs(height, index, SF_WOTS_C_PK, 0, 0, 0),
        &[tips.as_flattened()],
    )
}

/// `wots_c_map_digest`: the chain digits for `counter`, if they sum to 240.
pub(crate) fn wots_c_map_digest(
    ctx: &Ctx,
    digest: &[u8; 32],
    height: u8,
    index: u64,
    counter: u16,
) -> Option<[u32; WOTS_C_CHAIN_COUNT]> {
    let hashed = ctx.h_grind(height, index, digest, counter);
    let digits: [u32; WOTS_C_CHAIN_COUNT] = base_2b(&hashed, WOTS_C_CHAIN_BITS);
    (digits.iter().sum::<u32>() == WOTS_C_CONSTANT_SUM).then_some(digits)
}

pub(crate) fn wots_c_pubkey_gen(
    ctx: &Ctx,
    sk_seed: &Node,
    height: u8,
    index: u64,
    balanced: bool,
    depth: u8,
) -> Node {
    let mut tips = [[0u8; 16]; WOTS_C_CHAIN_COUNT];
    for (i, tip) in tips.iter_mut().enumerate() {
        let sk = wots_c_sk(ctx, sk_seed, height, index, balanced, depth, i as u32);
        *tip = wots_c_chain(ctx, &sk, 0, CHAIN_MAX, height, index, i as u32);
    }
    wots_c_compress(ctx, height, index, &tips)
}

/// `wots_c_sign`: grinds the lowest counter in `0..2**16` giving a constant-sum
/// digit set, then returns `counter(2) || chains(512)`. `None` if no counter
/// works, which the reference calls practically impossible.
pub(crate) fn wots_c_sign(
    ctx: &Ctx,
    digest: &[u8; 32],
    sk_seed: &Node,
    height: u8,
    index: u64,
    balanced: bool,
    depth: u8,
) -> Option<Vec<u8>> {
    let (counter, digits) = (0..=u16::MAX)
        .find_map(|c| wots_c_map_digest(ctx, digest, height, index, c).map(|d| (c, d)))?;
    let mut out = Vec::with_capacity(2 + WOTS_C_CHAINS_SIZE);
    out.extend_from_slice(&counter.to_be_bytes());
    for (i, &digit) in digits.iter().enumerate() {
        let sk = wots_c_sk(ctx, sk_seed, height, index, balanced, depth, i as u32);
        out.extend_from_slice(&wots_c_chain(ctx, &sk, 0, digit, height, index, i as u32));
    }
    Some(out)
}

/// `wots_c_pubkey_from_sig`: `None` if the grinding counter is invalid.
fn wots_c_pubkey_from_sig(
    ctx: &Ctx,
    signature: &[u8],
    digest: &[u8; 32],
    height: u8,
    index: u64,
) -> Option<Node> {
    let counter = u16::from_be_bytes([signature[0], signature[1]]);
    let digits = wots_c_map_digest(ctx, digest, height, index, counter)?;
    let mut tips = [[0u8; 16]; WOTS_C_CHAIN_COUNT];
    for (i, &digit) in digits.iter().enumerate() {
        let start: Node = signature[2 + i * 16..2 + (i + 1) * 16].try_into().unwrap();
        tips[i] = wots_c_chain(
            ctx,
            &start,
            digit,
            CHAIN_MAX - digit,
            height,
            index,
            i as u32,
        );
    }
    Some(wots_c_compress(ctx, height, index, &tips))
}

/// `H` with an `FxmssTree` address.
pub(crate) fn fxmss_parent(ctx: &Ctx, height: u8, index: u64, left: &Node, right: &Node) -> Node {
    ctx.h(&adrs(height, index, SF_FXMSS_TREE, 0, 0, 0), left, right)
}

/// `fxmss_node`: the node at `(index, height)` of a tree of the given shape.
///
/// Callers keep the arguments inside the tree: balanced depths are capped at
/// [`crate::MAX_BALANCED_DEPTH`] (so indexes fit easily in a `u64`), and in an
/// unbalanced tree only the left spine (index 0) has children.
pub(crate) fn fxmss_node(
    ctx: &Ctx,
    sk_seed: &Node,
    index: u64,
    height: u8,
    balanced: bool,
    depth: u8,
) -> Node {
    let node_depth = FXMSS_HEIGHT - height;
    let is_leaf = if balanced {
        node_depth == depth
    } else {
        index == 1 || node_depth == depth
    };
    if is_leaf {
        return wots_c_pubkey_gen(ctx, sk_seed, height, index, balanced, depth);
    }
    if balanced {
        assert!(
            node_depth < depth,
            "FXMSS node below a balanced tree's leaves"
        );
    } else {
        assert!(index == 0, "FXMSS node off an unbalanced tree's spine");
    }
    let left = fxmss_node(ctx, sk_seed, 2 * index, height - 1, balanced, depth);
    let right = fxmss_node(ctx, sk_seed, 2 * index + 1, height - 1, balanced, depth);
    fxmss_parent(ctx, height, index, &left, &right)
}

/// `fxmss_sign`: the WOTS+C signature followed by the authentication path.
#[allow(clippy::too_many_arguments)]
pub(crate) fn fxmss_sign(
    ctx: &Ctx,
    digest: &[u8; 32],
    sk_seed: &Node,
    index: u64,
    height: u8,
    balanced: bool,
    depth: u8,
) -> Option<Vec<u8>> {
    let leaf_depth = FXMSS_HEIGHT - height;
    if balanced {
        assert_eq!(leaf_depth, depth);
    } else {
        assert!(index == 1 || leaf_depth == depth);
    }
    let mut sig = wots_c_sign(ctx, digest, sk_seed, height, index, balanced, depth)?;
    sig.reserve(16 * leaf_depth as usize);
    for j in 0..leaf_depth {
        // `index >> j` cannot overflow: j < leaf_depth and, for balanced trees,
        // index < 2**depth; for unbalanced trees index is 0 or 1.
        let sibling = index.checked_shr(u32::from(j)).unwrap_or(0) ^ 1;
        sig.extend_from_slice(&fxmss_node(
            ctx,
            sk_seed,
            sibling,
            height + j,
            balanced,
            depth,
        ));
    }
    Some(sig)
}

/// `fxmss_pubkey_from_sig`. The caller has already checked the signature length
/// against `height` and that `index < 2**min(64, depth)`.
pub(crate) fn fxmss_pubkey_from_sig(
    ctx: &Ctx,
    index: u64,
    height: u8,
    signature: &[u8],
    digest: &[u8; 32],
) -> Option<Node> {
    let (wots, auth) = signature.split_at(2 + WOTS_C_CHAINS_SIZE);
    debug_assert_eq!(auth.len(), 16 * usize::from(FXMSS_HEIGHT - height));
    let leaf = wots_c_pubkey_from_sig(ctx, wots, digest, height, index)?;
    Some(climb_fxmss(ctx, leaf, index, height, auth))
}

/// Climbs an FXMSS authentication path from a leaf at `(index, height)`.
pub(crate) fn climb_fxmss(ctx: &Ctx, leaf: Node, index: u64, height: u8, auth: &[u8]) -> Node {
    climb(leaf, index, auth, |k, up, l, r| {
        fxmss_parent(ctx, height + k as u8, up, l, r)
    })
}
