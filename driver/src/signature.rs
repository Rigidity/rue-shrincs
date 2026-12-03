use std::fmt;
use std::ops::Deref;

use crate::error::{Error, Result};
use crate::hash::Node;
use crate::params::{
    FXMSS_HEIGHT, STATEFUL_SIGNATURE_SIZE_MAX, STATEFUL_SIGNATURE_SIZE_MIN,
    STATELESS_SIGNATURE_SIZE, WOTS_C_CHAINS_SIZE, leaf_index_size,
};

/// Which path a signature uses, from its indicator byte and header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureKind {
    /// Indicator byte 255: an SLH-DSA signature.
    Stateless,
    /// Indicator byte `leaf_height < 255`: a WOTS+C leaf of the FXMSS tree at
    /// depth `255 - leaf_height`.
    Stateful {
        /// The height of the signing leaf.
        leaf_height: u8,
        /// The left-to-right index of the signing leaf.
        leaf_index: u64,
    },
}

/// A SHRINCS signature in its wire format: either
/// `0xFF || R(16) || FORS || hypertree` (stateless, 5,777 bytes) or
/// `leaf_height || R(16) || leaf_index || counter(2) || chains(512) || auth path`
/// (stateful, 548 to 4,619 bytes).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signature(pub(crate) Vec<u8>);

/// A signature split into its parts, after every length and range check the
/// reference's `shrincs_verify` makes before hashing.
pub(crate) enum Parsed<'a> {
    Stateless(&'a [u8]),
    Stateful {
        height: u8,
        r: Node,
        index: u64,
        fxmss: &'a [u8],
    },
}

pub(crate) fn parse(signature: &[u8]) -> Result<Parsed<'_>, &'static str> {
    let Some((&indicator, rest)) = signature.split_first() else {
        return Err("empty signature");
    };
    if indicator == FXMSS_HEIGHT {
        if signature.len() != STATELESS_SIGNATURE_SIZE {
            return Err("stateless signature has the wrong length");
        }
        return Ok(Parsed::Stateless(rest));
    }
    if !(STATEFUL_SIGNATURE_SIZE_MIN..=STATEFUL_SIGNATURE_SIZE_MAX).contains(&signature.len()) {
        return Err("stateful signature length is out of range");
    }
    let height = indicator;
    let depth = FXMSS_HEIGHT - height;
    let r: Node = signature[1..17].try_into().unwrap();
    let index_size = leaf_index_size(depth);
    let mut index_bytes = [0u8; 8];
    index_bytes[8 - index_size..].copy_from_slice(&signature[17..17 + index_size]);
    let index = u64::from_be_bytes(index_bytes);
    // `index < 2**min(64, depth)`: a u64 is always in range from depth 64 on.
    if depth < 64 && index >> depth != 0 {
        return Err("leaf index does not fit the leaf depth");
    }
    let fxmss = &signature[17 + index_size..];
    if fxmss.len() != 2 + WOTS_C_CHAINS_SIZE + 16 * usize::from(depth) {
        return Err("stateful signature length does not match its leaf depth");
    }
    Ok(Parsed::Stateful {
        height,
        r,
        index,
        fxmss,
    })
}

impl Signature {
    /// Parses a signature, checking its structure: the indicator byte, the
    /// exact length that indicator implies, and that the leaf index fits the
    /// leaf depth (unused high bits must be zero). It does not check the
    /// cryptography; use [`crate::verify`] for that.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        parse(bytes).map_err(Error::MalformedSignature)?;
        Ok(Self(bytes.to_vec()))
    }

    /// The wire bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the signature, returning its wire bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Whether this is a stateful or stateless signature.
    pub fn kind(&self) -> SignatureKind {
        match parse(&self.0).expect("a Signature is always well formed") {
            Parsed::Stateless(_) => SignatureKind::Stateless,
            Parsed::Stateful { height, index, .. } => SignatureKind::Stateful {
                leaf_height: height,
                leaf_index: index,
            },
        }
    }

    /// Whether this is a stateful (FXMSS) signature.
    pub fn is_stateful(&self) -> bool {
        matches!(self.kind(), SignatureKind::Stateful { .. })
    }
}

impl Deref for Signature {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl TryFrom<Vec<u8>> for Signature {
    type Error = Error;

    fn try_from(bytes: Vec<u8>) -> Result<Self> {
        parse(&bytes).map_err(Error::MalformedSignature)?;
        Ok(Self(bytes))
    }
}

impl From<Signature> for Vec<u8> {
    fn from(signature: Signature) -> Self {
        signature.0
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signature")
            .field("kind", &self.kind())
            .field("len", &self.0.len())
            .finish()
    }
}
