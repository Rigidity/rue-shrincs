use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Error, Result};
use crate::hash::Node;
use crate::params::{FXMSS_HEIGHT, MAX_BALANCED_DEPTH, PUBLIC_KEY_SIZE, SECRET_KEY_SIZE};

/// The shape of the stateful FXMSS tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TreeShape {
    /// UXMSS (shape byte 0): a left spine with a leaf hanging off every level.
    /// Depth `d > 0` gives `d + 1` stateful signatures whose size grows with
    /// the counter (counter `c < d` signs at leaf depth `c + 1`, the last one
    /// at depth `d`). Key generation and signing are linear in `d`.
    Unbalanced,
    /// BXMSS (shape byte 1): a perfect tree. Depth `d > 0` gives `2**d`
    /// constant-size stateful signatures, but key generation and every
    /// signature compute all `2**d` leaves, so depths are capped at
    /// [`MAX_BALANCED_DEPTH`].
    Balanced,
}

impl TreeShape {
    /// The shape byte (`FXMSS_SHAPE_UNBALANCED = 0`, `FXMSS_SHAPE_BALANCED = 1`).
    pub fn to_byte(self) -> u8 {
        match self {
            Self::Unbalanced => 0,
            Self::Balanced => 1,
        }
    }

    /// Parses a shape byte.
    pub fn from_byte(byte: u8) -> Result<Self> {
        match byte {
            0 => Ok(Self::Unbalanced),
            1 => Ok(Self::Balanced),
            other => Err(Error::UnknownTreeShape(other)),
        }
    }
}

/// The 2-byte `sf_structure`: a [`TreeShape`] and a depth.
///
/// Construction rejects unknown shapes and balanced depths above
/// [`MAX_BALANCED_DEPTH`], so every `TreeConfig` is one this crate can sign with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TreeConfig {
    shape: TreeShape,
    depth: u8,
}

impl TreeConfig {
    /// Validates a shape and depth.
    pub fn new(shape: TreeShape, depth: u8) -> Result<Self> {
        if shape == TreeShape::Balanced && depth > MAX_BALANCED_DEPTH {
            return Err(Error::BalancedDepthTooLarge {
                depth,
                max: MAX_BALANCED_DEPTH,
            });
        }
        Ok(Self { shape, depth })
    }

    /// Parses the 2-byte `sf_structure` (shape byte, then depth byte).
    pub fn from_bytes(bytes: [u8; 2]) -> Result<Self> {
        Self::new(TreeShape::from_byte(bytes[0])?, bytes[1])
    }

    /// Serializes to the 2-byte `sf_structure`.
    pub fn to_bytes(self) -> [u8; 2] {
        [self.shape.to_byte(), self.depth]
    }

    /// The tree shape.
    pub fn shape(self) -> TreeShape {
        self.shape
    }

    /// The tree depth.
    pub fn depth(self) -> u8 {
        self.depth
    }

    pub(crate) fn balanced(self) -> bool {
        self.shape == TreeShape::Balanced
    }

    /// The number of stateful signatures: valid counters are `0..capacity()`.
    /// A depth-zero tree has none and signs only statelessly.
    pub fn capacity(self) -> u64 {
        match (self.depth, self.shape) {
            (0, _) => 0,
            (d, TreeShape::Unbalanced) => u64::from(d) + 1,
            (d, TreeShape::Balanced) => 1 << d,
        }
    }

    /// `shrincs_sf_leaf_select`: the `(leaf_index, leaf_height)` the counter
    /// signs with, or `None` when the counter is out of range.
    pub fn leaf_for_counter(self, counter: u64) -> Option<(u64, u8)> {
        let depth = self.depth;
        if depth == 0 {
            return None;
        }
        match self.shape {
            TreeShape::Unbalanced if counter == u64::from(depth) => Some((0, FXMSS_HEIGHT - depth)),
            TreeShape::Unbalanced if counter < u64::from(depth) => {
                // counter < depth <= 255, so this fits and does not underflow.
                Some((1, FXMSS_HEIGHT - 1 - counter as u8))
            }
            TreeShape::Balanced if counter < 1u64 << depth => Some((counter, FXMSS_HEIGHT - depth)),
            _ => None,
        }
    }

    /// The exact length of the stateful signature for `counter`, if in range.
    pub fn stateful_signature_len(self, counter: u64) -> Option<usize> {
        let (_, height) = self.leaf_for_counter(counter)?;
        let depth = FXMSS_HEIGHT - height;
        Some(1 + 16 + crate::params::leaf_index_size(depth) + 2 + 512 + 16 * usize::from(depth))
    }
}

/// A SHRINCS public key: `pk_seed || sl_root || sf_root` (48 bytes).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey {
    pub(crate) pk_seed: Node,
    pub(crate) sl_root: Node,
    pub(crate) sf_root: Node,
}

impl PublicKey {
    /// Parses a 48-byte public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; PUBLIC_KEY_SIZE] = bytes
            .try_into()
            .map_err(|_| Error::PublicKeyLength(bytes.len()))?;
        Ok(Self::from_array(bytes))
    }

    /// Splits a 48-byte array into its components.
    pub fn from_array(bytes: &[u8; PUBLIC_KEY_SIZE]) -> Self {
        let part = |i: usize| -> Node { bytes[i * 16..(i + 1) * 16].try_into().unwrap() };
        Self {
            pk_seed: part(0),
            sl_root: part(1),
            sf_root: part(2),
        }
    }

    /// Serializes to `pk_seed || sl_root || sf_root`.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_SIZE] {
        let mut out = [0u8; PUBLIC_KEY_SIZE];
        out[..16].copy_from_slice(&self.pk_seed);
        out[16..32].copy_from_slice(&self.sl_root);
        out[32..].copy_from_slice(&self.sf_root);
        out
    }

    /// The public seed.
    pub fn pk_seed(&self) -> &[u8; 16] {
        &self.pk_seed
    }

    /// The stateless (hypertree) root.
    pub fn sl_root(&self) -> &[u8; 16] {
        &self.sl_root
    }

    /// The stateful (FXMSS) root.
    pub fn sf_root(&self) -> &[u8; 16] {
        &self.sf_root
    }

    /// Verifies `signature` on `message` under context `ctx`; see [`crate::verify`].
    pub fn verify(&self, message: &[u8], ctx: &[u8], signature: &[u8]) -> bool {
        crate::verify(self, message, ctx, signature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", hex::encode(self.to_bytes()))
    }
}

/// An expanded SHRINCS secret key (82 bytes):
/// `sk_seed || sk_prf || pk_seed || sl_root || sf_structure || sf_root`.
///
/// The secret parts are zeroized on drop and never printed by `Debug`. The
/// stateful counter is not part of the key; see [`crate::CounterStore`].
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey {
    pub(crate) sk_seed: Node,
    pub(crate) sk_prf: Node,
    pub(crate) pk_seed: Node,
    pub(crate) sl_root: Node,
    #[zeroize(skip)]
    pub(crate) config: TreeConfig,
    pub(crate) sf_root: Node,
}

impl SecretKey {
    /// Parses an 82-byte expanded secret key, validating the tree shape and
    /// depth. The roots are taken as given, not recomputed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != SECRET_KEY_SIZE {
            return Err(Error::SecretKeyLength(bytes.len()));
        }
        let part = |start: usize| -> Node { bytes[start..start + 16].try_into().unwrap() };
        Ok(Self {
            sk_seed: part(0),
            sk_prf: part(16),
            pk_seed: part(32),
            sl_root: part(48),
            config: TreeConfig::from_bytes([bytes[64], bytes[65]])?,
            sf_root: part(66),
        })
    }

    /// Serializes the key. The buffer is zeroized when dropped.
    pub fn to_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_SIZE]> {
        let mut out = Zeroizing::new([0u8; SECRET_KEY_SIZE]);
        out[..16].copy_from_slice(&self.sk_seed);
        out[16..32].copy_from_slice(&self.sk_prf);
        out[32..48].copy_from_slice(&self.pk_seed);
        out[48..64].copy_from_slice(&self.sl_root);
        out[64..66].copy_from_slice(&self.config.to_bytes());
        out[66..].copy_from_slice(&self.sf_root);
        out
    }

    /// The matching public key (`pk_seed || sl_root || sf_root`).
    pub fn public_key(&self) -> PublicKey {
        PublicKey {
            pk_seed: self.pk_seed,
            sl_root: self.sl_root,
            sf_root: self.sf_root,
        }
    }

    /// The stateful tree configuration.
    pub fn tree_config(&self) -> TreeConfig {
        self.config
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretKey")
            .field("public_key", &self.public_key())
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}
