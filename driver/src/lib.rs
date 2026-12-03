//! SHRINCS key generation, signing and verification.
//!
//! SHRINCS combines a stateful hash-based scheme (WOTS+C leaves in an FXMSS
//! tree, small signatures, a limited number of them) with a stateless fallback
//! (an SLH-DSA variant, 5,777-byte signatures) under one 48-byte public key.
//!
//! This crate is bit-for-bit compatible with the Python reference `shrincs.py`
//! at SHRINCS BIP revision `a5891ec5b360a732c097e1d6af1ae59515a2560a`. It has
//! not had a cryptographic security review.
//!
//! # Stateful signing
//!
//! A stateful counter must never sign two different `(message, ctx)` pairs.
//! [`sign_stateful`] takes the counter explicitly and does no bookkeeping. Use
//! a [`StatefulSigner`], which durably reserves each counter in a
//! [`CounterStore`] before it signs, unless you manage counters yourself with
//! the same guarantees. The durable store this crate provides,
//! `FileCounterStore` (opened with `StatefulSigner::open`), is Unix-only; on
//! other platforms implement [`CounterStore`] with a durable write yourself.
//!
//! Never restore a counter store, or a secret key with its counter, from a
//! backup or snapshot and keep signing statefully from it: the backup's counter
//! may already have been used. After restoring a key without trustworthy
//! counter state, sign only statelessly ([`sign_stateless`]); do not reset the
//! counter to zero. A backup of the 48-byte seed must also record the 2-byte
//! tree configuration, since it changes `sf_root` and so the public key.
//!
//! # Example
//!
//! ```
//! use shrincs_driver::{TreeShape, keygen, sign_stateful, sign_stateless, verify};
//!
//! let seed = [7u8; 48]; // use 48 bytes from a CSPRNG
//! let (sk, pk) = keygen(&seed, TreeShape::Unbalanced, 8)?;
//! let sig = sign_stateful(&sk, b"message", b"", 0)?;
//! assert!(verify(&pk, b"message", b"", &sig));
//! let sig = sign_stateless(&sk, b"message", b"", None)?;
//! assert!(verify(&pk, b"message", b"", &sig));
//! # Ok::<(), shrincs_driver::Error>(())
//! ```

#![deny(missing_docs)]

mod counter;
mod error;
#[cfg(unix)]
mod file_store;
mod hash;
mod keys;
mod params;
#[cfg(feature = "chia")]
pub mod puzzle;
mod signature;
mod stateful;
mod stateless;

#[cfg(test)]
mod tests;

pub use counter::{
    CounterStore, ExhaustionPolicy, MemoryCounterStore, StatefulSigner, StatelessRandomness,
};
pub use error::{Error, Result};
#[cfg(unix)]
pub use file_store::FileCounterStore;
pub use keys::{PublicKey, SecretKey, TreeConfig, TreeShape};
pub use params::{
    FXMSS_HEIGHT, MAX_BALANCED_DEPTH, MAX_CONTEXT_LEN, PUBLIC_KEY_SIZE, SECRET_KEY_SIZE, SEED_SIZE,
    STATEFUL_SIGNATURE_SIZE_MAX, STATEFUL_SIGNATURE_SIZE_MIN, STATELESS_SIGNATURE_SIZE,
};
pub use signature::{Signature, SignatureKind};

use hash::{Ctx, Node, h_msg_sf, prf_msg_sf};
use signature::{Parsed, parse};

/// The `0x00 || len(ctx)` prefix both paths put before the context.
fn context_prefix(ctx: &[u8]) -> Result<[u8; 2]> {
    let len = u8::try_from(ctx.len()).map_err(|_| Error::ContextTooLong(ctx.len()))?;
    Ok([0, len])
}

/// `shrincs_keygen`: derives the key pair from a 48-byte seed
/// (`sk_seed || sk_prf || pk_seed`) and the stateful tree's shape and depth.
///
/// The seed must come from a CSPRNG. Balanced depths above
/// [`MAX_BALANCED_DEPTH`] are rejected; unbalanced depths up to 255 are fine.
/// Depth 0 gives a key with no stateful signatures.
pub fn keygen(
    seed: &[u8; SEED_SIZE],
    shape: TreeShape,
    depth: u8,
) -> Result<(SecretKey, PublicKey)> {
    let config = TreeConfig::new(shape, depth)?;
    let part = |i: usize| -> Node { seed[i * 16..(i + 1) * 16].try_into().unwrap() };
    // Build the key in place, so the secret seeds live only in the key (which
    // is wiped on drop) rather than in locals as well; then fill in the roots.
    let mut sk = SecretKey {
        sk_seed: part(0),
        sk_prf: part(1),
        pk_seed: part(2),
        sl_root: [0; 16],
        config,
        sf_root: [0; 16],
    };
    let ctx = Ctx::new(&sk.pk_seed);
    sk.sl_root = stateless::sl_root(&ctx, &sk.sk_seed);
    sk.sf_root = stateful::fxmss_node(&ctx, &sk.sk_seed, 0, FXMSS_HEIGHT, config.balanced(), depth);
    let pk = sk.public_key();
    Ok((sk, pk))
}

/// Signs on the stateful path with `counter`, the number of stateful
/// signatures this key has already issued.
///
/// Fails with [`Error::CounterExhausted`] if the counter is out of range for
/// the key's tree; unlike the reference's `shrincs_sign`, it never falls back
/// to stateless signing. The caller must guarantee the counter is never reused
/// for a different message or context; prefer [`StatefulSigner`].
pub fn sign_stateful(
    sk: &SecretKey,
    message: &[u8],
    ctx: &[u8],
    counter: u64,
) -> Result<Signature> {
    let prefix = context_prefix(ctx)?;
    let config = sk.config;
    let (index, height) = config
        .leaf_for_counter(counter)
        .ok_or(Error::CounterExhausted {
            counter,
            capacity: config.capacity(),
        })?;
    let hasher = Ctx::new(&sk.pk_seed);

    // Bind the stateful signature to the stateless root and the context.
    let bound: [&[u8]; 4] = [&prefix, ctx, &sk.sl_root, message];
    let r = prf_msg_sf(&sk.sk_prf, &sk.pk_seed, height, index, &bound);
    let digest = h_msg_sf(&r, &sk.pk_seed, &sk.sf_root, height, index, &bound);
    let fxmss = stateful::fxmss_sign(
        &hasher,
        &digest,
        &sk.sk_seed,
        index,
        height,
        config.balanced(),
        config.depth(),
    )
    .ok_or(Error::GrindingFailed)?;

    let depth = FXMSS_HEIGHT - height;
    let index_size = params::leaf_index_size(depth);
    let mut out = Vec::with_capacity(1 + 16 + index_size + fxmss.len());
    out.push(height);
    out.extend_from_slice(&r);
    out.extend_from_slice(&index.to_be_bytes()[8 - index_size..]);
    out.extend_from_slice(&fxmss);
    Ok(Signature(out))
}

/// Signs on the stateless (SLH-DSA) path.
///
/// `opt_rand` of `None` is the deterministic variant (it uses `pk_seed`, as the
/// reference does); `Some` with 16 fresh random bytes is the hedged variant,
/// recommended when side channels are a concern. Each stateless signature uses
/// part of the key's budget of about `2**40` stateless signatures.
pub fn sign_stateless(
    sk: &SecretKey,
    message: &[u8],
    ctx: &[u8],
    opt_rand: Option<[u8; 16]>,
) -> Result<Signature> {
    let prefix = context_prefix(ctx)?;
    let hasher = Ctx::new(&sk.pk_seed);
    // Bind the stateless signature to the stateful root: SLH-DSA signs
    // `sf_root || message` under the context.
    let contextualized: [&[u8]; 4] = [&prefix, ctx, &sk.sf_root, message];
    let sphx = stateless::slh_dsa_sign(
        &hasher,
        &sk.sk_seed,
        &sk.sk_prf,
        &sk.sl_root,
        &contextualized,
        opt_rand.as_ref(),
    );
    let mut out = Vec::with_capacity(STATELESS_SIGNATURE_SIZE);
    out.push(FXMSS_HEIGHT);
    out.extend_from_slice(&sphx);
    Ok(Signature(out))
}

/// `shrincs_sign`: signs statefully when `counter` is `Some` and in range for
/// the key's tree, and otherwise falls back to stateless signing, exactly as
/// the reference does.
///
/// Prefer [`sign_stateful`] and [`sign_stateless`] (or [`StatefulSigner`]) so
/// an exhausted counter is noticed rather than silently producing a large
/// stateless signature.
pub fn sign(
    sk: &SecretKey,
    message: &[u8],
    ctx: &[u8],
    counter: Option<u64>,
    opt_rand: Option<[u8; 16]>,
) -> Result<Signature> {
    match counter {
        Some(counter) if sk.config.leaf_for_counter(counter).is_some() => {
            sign_stateful(sk, message, ctx, counter)
        }
        _ => sign_stateless(sk, message, ctx, opt_rand),
    }
}

/// `shrincs_verify`: whether `signature` is a valid stateful or stateless
/// SHRINCS signature on `message` with context `ctx` under `pk`.
///
/// Rejects, like the reference: an empty signature; a stateless signature
/// that is not exactly 5,777 bytes; a stateful signature outside 548..=4,619
/// bytes or whose length doesn't match its indicator's leaf depth; a leaf
/// index with any bit set at or above the leaf depth; a WOTS+C grinding counter
/// whose digits don't sum to 240; and any root mismatch. A context longer than
/// 255 bytes (an assertion failure in the reference) is rejected too.
pub fn verify(pk: &PublicKey, message: &[u8], ctx: &[u8], signature: &[u8]) -> bool {
    let Ok(prefix) = context_prefix(ctx) else {
        return false;
    };
    let Ok(parsed) = parse(signature) else {
        return false;
    };
    let hasher = Ctx::new(&pk.pk_seed);
    match parsed {
        Parsed::Stateless(sphx) => {
            let contextualized: [&[u8]; 4] = [&prefix, ctx, &pk.sf_root, message];
            stateless::slh_dsa_verify(&hasher, &pk.sl_root, &contextualized, sphx)
        }
        Parsed::Stateful {
            height,
            r,
            index,
            fxmss,
        } => {
            let bound: [&[u8]; 4] = [&prefix, ctx, &pk.sl_root, message];
            let digest = h_msg_sf(&r, &pk.pk_seed, &pk.sf_root, height, index, &bound);
            stateful::fxmss_pubkey_from_sig(&hasher, index, height, fxmss, &digest)
                .is_some_and(|root| root == pk.sf_root)
        }
    }
}

/// [`verify`] for a raw public key of any length; a key that is not 48 bytes
/// is rejected, as in the reference.
pub fn verify_bytes(public_key: &[u8], message: &[u8], ctx: &[u8], signature: &[u8]) -> bool {
    PublicKey::from_bytes(public_key).is_ok_and(|pk| verify(&pk, message, ctx, signature))
}
