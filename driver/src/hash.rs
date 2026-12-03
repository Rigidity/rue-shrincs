//! Addresses, tweakable hashes and PRFs (the reference's "Addresses",
//! "Primitive cryptographic functions" and "Tweaked hash functions").

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

// ADRS type flags.
pub(crate) const SL_WOTS_TW_HASH: u8 = 0;
pub(crate) const SL_WOTS_TW_PK: u8 = 1;
pub(crate) const SL_XMSS_TREE: u8 = 2;
pub(crate) const SL_FORS_TREE: u8 = 3;
pub(crate) const SL_FORS_ROOTS: u8 = 4;
pub(crate) const SL_WOTS_TW_PRF: u8 = 5;
pub(crate) const SL_FORS_PRF: u8 = 6;
pub(crate) const SF_WOTS_C_HASH: u8 = 16;
pub(crate) const SF_WOTS_C_PK: u8 = 17;
pub(crate) const SF_FXMSS_TREE: u8 = 18;
pub(crate) const SF_WOTS_C_PRF: u8 = 21;
pub(crate) const SF_WOTS_C_GRIND: u8 = 22;

pub(crate) type Node = [u8; 16];
pub(crate) type Adrs = [u8; 22];

/// `Address.pack`: `height(1) || index(8) || type(1) || word1(4) || word2(4) || word3(4)`,
/// all big-endian.
pub(crate) fn adrs(height: u8, index: u64, ty: u8, word1: u32, word2: u32, word3: u32) -> Adrs {
    let mut out = [0u8; 22];
    out[0] = height;
    out[1..9].copy_from_slice(&index.to_be_bytes());
    out[9] = ty;
    out[10..14].copy_from_slice(&word1.to_be_bytes());
    out[14..18].copy_from_slice(&word2.to_be_bytes());
    out[18..22].copy_from_slice(&word3.to_be_bytes());
    out
}

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in parts {
        h.update(part);
    }
    h.finalize().into()
}

fn truncate(digest: [u8; 32]) -> Node {
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// `hmac_sha256` for keys of at most 64 bytes (zero-padded, never hashed).
pub(crate) fn hmac_sha256(key: &[u8], message: &[&[u8]]) -> [u8; 32] {
    assert!(key.len() <= 64, "HMAC keys are at most 64 bytes here");
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5Cu8; 64]);
    for (i, byte) in key.iter().enumerate() {
        ipad[i] ^= byte;
        opad[i] ^= byte;
    }
    let mut inner = Sha256::new();
    inner.update(ipad.as_slice());
    for part in message {
        inner.update(part);
    }
    let inner: [u8; 32] = inner.finalize().into();
    sha256(&[opad.as_slice(), &inner])
}

/// The keyed hashing context shared by every tweakable hash and `PRF`: all of
/// them hash `pk_seed || zeros(48) || ...`. That prefix is exactly one SHA-256
/// block, so it is compressed once here and the midstate is cloned per call.
#[derive(Clone)]
pub(crate) struct Ctx {
    pk_seed: Node,
    base: Sha256,
}

impl Ctx {
    pub(crate) fn new(pk_seed: &Node) -> Self {
        let mut base = Sha256::new();
        base.update(pk_seed);
        base.update([0u8; 48]);
        Self {
            pk_seed: *pk_seed,
            base,
        }
    }

    pub(crate) fn pk_seed(&self) -> &Node {
        &self.pk_seed
    }

    /// `sha256(pk_seed || zeros(48) || ADRS || data...)[:16]`: `F`, `H`, `T_sl`,
    /// `T_sf`, `T_k` and (with `sk_seed` as the data) `PRF` are all this.
    pub(crate) fn thash(&self, adrs: &Adrs, data: &[&[u8]]) -> Node {
        let mut h = self.base.clone();
        h.update(adrs);
        for part in data {
            h.update(part);
        }
        truncate(h.finalize().into())
    }

    pub(crate) fn f(&self, adrs: &Adrs, node: &Node) -> Node {
        self.thash(adrs, &[node])
    }

    pub(crate) fn h(&self, adrs: &Adrs, left: &Node, right: &Node) -> Node {
        self.thash(adrs, &[left, right])
    }

    pub(crate) fn prf(&self, sk_seed: &Node, adrs: &Adrs) -> Zeroizing<Node> {
        Zeroizing::new(self.thash(adrs, &[sk_seed]))
    }

    /// `H_grind`: only the leading 10 bytes of the `WotsCGrind` address are
    /// hashed, followed by the digest, four zero bytes and the 16-bit counter.
    pub(crate) fn h_grind(&self, height: u8, index: u64, digest: &[u8; 32], counter: u16) -> Node {
        let adrs = adrs(height, index, SF_WOTS_C_GRIND, 0, 0, 0);
        let mut h = self.base.clone();
        h.update(&adrs[..10]);
        h.update(digest);
        h.update([0u8; 4]);
        h.update(counter.to_be_bytes());
        truncate(h.finalize().into())
    }
}

/// `H_msg_sl(R, pk_seed, sl_root, M)`.
pub(crate) fn h_msg_sl(r: &Node, pk_seed: &Node, sl_root: &Node, message: &[&[u8]]) -> [u8; 32] {
    let mut inner = Sha256::new();
    inner.update(r);
    inner.update(pk_seed);
    inner.update(sl_root);
    for part in message {
        inner.update(part);
    }
    let inner: [u8; 32] = inner.finalize().into();
    sha256(&[r, pk_seed, &inner, &[0u8; 4]])
}

/// The 9-byte `leaf_height || leaf_index` encoding used by the stateful hashes.
fn leaf_bytes(height: u8, index: u64) -> [u8; 9] {
    let mut leaf = [0u8; 9];
    leaf[0] = height;
    leaf[1..].copy_from_slice(&index.to_be_bytes());
    leaf
}

/// `H_msg_sf(R, pk_seed, sf_root, leaf_height, leaf_index, M)`.
pub(crate) fn h_msg_sf(
    r: &Node,
    pk_seed: &Node,
    sf_root: &Node,
    height: u8,
    index: u64,
    message: &[&[u8]],
) -> [u8; 32] {
    let leaf = leaf_bytes(height, index);
    let mut inner = Sha256::new();
    inner.update(r);
    inner.update(pk_seed);
    inner.update(sf_root);
    inner.update(leaf);
    for part in message {
        inner.update(part);
    }
    let inner: [u8; 32] = inner.finalize().into();
    sha256(&[r, pk_seed, &inner, &leaf])
}

/// `PRF_msg_sl(sk_prf, opt_rand, M) = hmac_sha256(sk_prf, opt_rand || M)[:16]`.
pub(crate) fn prf_msg_sl(sk_prf: &Node, opt_rand: &Node, message: &[&[u8]]) -> Node {
    let mut parts: Vec<&[u8]> = Vec::with_capacity(message.len() + 1);
    parts.push(opt_rand);
    parts.extend_from_slice(message);
    truncate(hmac_sha256(sk_prf, &parts))
}

/// `PRF_msg_sf`: HMAC keyed by `sk_prf || 0xFF * 48` over
/// `pk_seed || leaf_height || leaf_index || M`.
pub(crate) fn prf_msg_sf(
    sk_prf: &Node,
    pk_seed: &Node,
    height: u8,
    index: u64,
    message: &[&[u8]],
) -> Node {
    let mut key = Zeroizing::new([0xFFu8; 64]);
    key[..16].copy_from_slice(sk_prf);
    let leaf = leaf_bytes(height, index);
    let mut parts: Vec<&[u8]> = Vec::with_capacity(message.len() + 2);
    parts.push(pk_seed);
    parts.push(&leaf);
    parts.extend_from_slice(message);
    truncate(hmac_sha256(key.as_slice(), &parts))
}

/// `base_2b(x, b, outlen)`: the leading `outlen * b` bits of `x` as `b`-bit
/// big-endian integers.
pub(crate) fn base_2b<const N: usize>(x: &[u8], b: u32) -> [u32; N] {
    assert!(x.len() >= (N * b as usize).div_ceil(8));
    let mut out = [0u32; N];
    let mut j = 0;
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for slot in out.iter_mut() {
        while bits < b {
            acc = (acc << 8) | u64::from(x[j]);
            j += 1;
            bits += 8;
        }
        bits -= b;
        *slot = (acc >> bits) as u32;
        acc &= (1u64 << bits) - 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hashers that absorb secrets (PRF inputs, HMAC keys) wipe their state
    /// and buffered input when dropped.
    #[test]
    fn hashers_zeroize_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<Sha256>();
    }

    #[test]
    fn hmac_matches_rfc4231_case_2() {
        let mac = hmac_sha256(b"Jefe", &[b"what do ya want ", b"for nothing?"]);
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn midstate_matches_plain_hash() {
        let seed = [7u8; 16];
        let ctx = Ctx::new(&seed);
        let a = adrs(3, 0x0102_0304_0506_0708, 2, 9, 10, 11);
        let node = [5u8; 16];
        let expected = sha256(&[&seed, &[0u8; 48], &a, &node]);
        assert_eq!(ctx.f(&a, &node), expected[..16]);
    }

    #[test]
    fn base_2b_nibbles_and_13_bit() {
        assert_eq!(base_2b::<4>(&[0xAB, 0xCD], 4), [0xA, 0xB, 0xC, 0xD]);
        let x = [0xFF; 17];
        assert_eq!(base_2b::<10>(&x, 13), [0x1FFF; 10]);
        assert_eq!(
            base_2b::<2>(&[0x80, 0x00, 0x08, 0x00], 13),
            [0x1000, 0x0020]
        );
    }
}
