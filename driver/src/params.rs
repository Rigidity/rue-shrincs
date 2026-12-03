//! Parameters and derived sizes of the pinned SHRINCS revision (a5891ec5).
//!
//! Every value matches the constant of the same name in the reference
//! `shrincs.py`; the derivations are spelled out in the comments.

/// Bits per WOTS+C chain digit.
pub const WOTS_C_CHAIN_BITS: u32 = 4;
/// Bits per WOTS-TW chain digit.
pub const WOTS_TW_CHAIN_BITS: u32 = 4;
/// Number of XMSS layers in the stateless hypertree.
pub const SPHX_LAYER_COUNT: usize = 5;
/// Height of each XMSS tree in the stateless hypertree.
pub const SPHX_XMSS_HEIGHT: usize = 9;
/// Height of each FORS tree.
pub const SPHX_FORS_HEIGHT: usize = 13;
/// Number of FORS trees.
pub const SPHX_FORS_COUNT: usize = 10;
/// Height of the (virtual) FXMSS tree the stateful leaves live in.
pub const FXMSS_HEIGHT: u8 = 255;

/// Chain length (number of hash steps from secret to public) is `2**4 - 1`.
pub(crate) const CHAIN_MAX: u32 = (1 << WOTS_TW_CHAIN_BITS) - 1;

/// `ceil(128 / 4)` message chains.
pub(crate) const WOTS_TW_CHAIN_COUNT1: usize = 32;
/// `32 * 15`.
pub(crate) const WOTS_TW_CHECKSUM_MAX: u32 = 480;
/// `ceil(bit_length(480) / 4) = ceil(9 / 4)`.
pub(crate) const WOTS_TW_CHAIN_COUNT2: usize = 3;
pub(crate) const WOTS_TW_CHAIN_COUNT: usize = WOTS_TW_CHAIN_COUNT1 + WOTS_TW_CHAIN_COUNT2;
pub(crate) const WOTS_TW_CHAINS_SIZE: usize = WOTS_TW_CHAIN_COUNT * 16;
/// `ceil(128 / 4)`.
pub(crate) const WOTS_C_CHAIN_COUNT: usize = 32;
pub(crate) const WOTS_C_CHAINS_SIZE: usize = WOTS_C_CHAIN_COUNT * 16;
/// `ceil(32 * 15 / 2)`.
pub(crate) const WOTS_C_CONSTANT_SUM: u32 = 240;

pub(crate) const SPHX_XMSS_SIGNATURE_SIZE: usize = WOTS_TW_CHAINS_SIZE + 16 * SPHX_XMSS_HEIGHT;
pub(crate) const HYPERTREE_SIGNATURE_SIZE: usize = SPHX_LAYER_COUNT * SPHX_XMSS_SIGNATURE_SIZE;
/// `ceil(10 * 13 / 8)`.
pub(crate) const FORS_DIGEST_SIZE: usize = 17;
pub(crate) const FORS_SIGNATURE_SIZE: usize = 16 * SPHX_FORS_COUNT * (SPHX_FORS_HEIGHT + 1);
pub(crate) const SPHX_TREE_INDEX_BITS: usize = SPHX_XMSS_HEIGHT * (SPHX_LAYER_COUNT - 1);
pub(crate) const SPHX_SIGNATURE_SIZE: usize = 16 + FORS_SIGNATURE_SIZE + HYPERTREE_SIGNATURE_SIZE;

/// The exact size of a stateless SHRINCS signature (5,777 bytes).
pub const STATELESS_SIGNATURE_SIZE: usize = 1 + SPHX_SIGNATURE_SIZE;
/// The smallest stateful SHRINCS signature (548 bytes, leaf depth 1).
pub const STATEFUL_SIGNATURE_SIZE_MIN: usize = 1 + 16 + 1 + 2 + WOTS_C_CHAINS_SIZE + 16;
/// The largest stateful SHRINCS signature (4,619 bytes, leaf depth 255).
pub const STATEFUL_SIGNATURE_SIZE_MAX: usize =
    1 + 16 + 8 + 2 + WOTS_C_CHAINS_SIZE + 16 * FXMSS_HEIGHT as usize;

/// Serialized secret key size.
pub const SECRET_KEY_SIZE: usize = 82;
/// Serialized public key size.
pub const PUBLIC_KEY_SIZE: usize = 48;
/// Key generation seed size.
pub const SEED_SIZE: usize = 48;
/// Longest context string the scheme accepts.
pub const MAX_CONTEXT_LEN: usize = 255;

/// Largest balanced FXMSS depth this crate builds.
///
/// Key generation, and every stateful signature, for a balanced tree of depth
/// `d` computes all `2**d` WOTS+C public keys (about 512 hashes each). Depth 20
/// is about 5 * 10^8 hashes, roughly 20 seconds on one modern core (depth 14
/// measured about 0.33 s); going higher makes every signature impractically
/// slow, and depths controlled by an
/// attacker could hang the signer (see the reference's warnings on
/// `shrincs_keygen` and `shrincs_sign`). Unbalanced trees are linear in the
/// depth and accept every depth up to 255.
pub const MAX_BALANCED_DEPTH: u8 = 20;

/// The number of bytes the leaf index takes on the wire for a leaf at `depth`:
/// `ceil(min(depth, 64) / 8)`.
pub(crate) const fn leaf_index_size(depth: u8) -> usize {
    let bits = if depth > 64 { 64 } else { depth as usize };
    bits.div_ceil(8)
}

// Compile-time checks against the sizes the reference and vectors use.
const _: () = assert!(STATELESS_SIGNATURE_SIZE == 5777);
const _: () = assert!(STATEFUL_SIGNATURE_SIZE_MIN == 548);
const _: () = assert!(STATEFUL_SIGNATURE_SIZE_MAX == 4619);
const _: () = assert!(STATEFUL_SIGNATURE_SIZE_MAX < STATELESS_SIGNATURE_SIZE);
const _: () = assert!(SPHX_TREE_INDEX_BITS == 36);
