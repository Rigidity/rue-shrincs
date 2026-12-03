//! The `p2_shrincs` coin puzzle: a coin that can only be spent with a SHRINCS
//! signature, and a driver for building its spends.
//!
//! The puzzle (`puzzles/p2_shrincs.rue`) curries in a 48-byte SHRINCS public
//! key. Its solution is `(my_coin_id delegated_puzzle delegated_solution
//! signature)`, it checks `signature` over [`spend_message`] with an empty
//! context, and it outputs `(ASSERT_MY_COIN_ID my_coin_id)` followed by the
//! conditions of `delegated_puzzle` run on `delegated_solution`.
//!
//! The delegated solution is not signed, so a delegated puzzle must not trust
//! it. [`spend_p2_shrincs`] uses a quoted list of conditions, which ignores it.
//!
//! The compiled programs are embedded from `build/` at compile time, so run
//! `rue build --all --hash` before building this crate after changing a puzzle.
//!
//! # Example
//!
//! ```
//! use chia_protocol::{Bytes32, Coin};
//! use chia_sdk_driver::SpendContext;
//! use chia_sdk_types::Conditions;
//! use shrincs_driver::{StatefulSigner, TreeShape, keygen};
//! use shrincs_driver::puzzle::{p2_shrincs_puzzle_hash, spend_p2_shrincs};
//!
//! let (sk, pk) = keygen(&[7u8; 48], TreeShape::Unbalanced, 4)?; // seed from a CSPRNG
//!
//! // Keep the counter store with the key for as long as the key is used: it
//! // records which stateful leaves have signed. Create it once, when the key
//! // is generated, and `StatefulSigner::open` it afterwards.
//! let dir = tempfile::tempdir()?;
//! let mut signer = StatefulSigner::create(sk, dir.path().join("key.counter"))?;
//!
//! let coin = Coin::new(Bytes32::new([1; 32]), p2_shrincs_puzzle_hash(&pk), 1_000);
//! let mut ctx = SpendContext::new();
//! let recipient = Bytes32::new([2; 32]);
//! // Every mojo of the coin goes to an output, so nothing is left unclaimed.
//! let conditions = Conditions::new().create_coin(recipient, 1_000, ctx.hint(recipient)?);
//! let coin_spend = spend_p2_shrincs(&mut ctx, coin, &pk, conditions, &mut signer)?;
//! assert_eq!(coin_spend.coin, coin);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [`MemoryCounterStore`](crate::MemoryCounterStore) is for tests only: its
//! counters are lost when the process exits, so a key signed with it can reuse
//! a stateful leaf later.

use std::borrow::Cow;

use chia_protocol::{Bytes, Bytes32, Bytes48, Coin, CoinSpend};
use chia_sdk_driver::{DriverError, Layer, Puzzle, Spend, SpendContext};
use chia_sdk_types::{Conditions, Mod};
use clvm_traits::{FromClvm, ToClvm};
use clvm_utils::{ToTreeHash, TreeHash};
use clvmr::cost::Cost;
use clvmr::error::EvalErr;
use clvmr::serde::node_from_bytes;
use clvmr::{Allocator, ChiaDialect, ClvmFlags, MEMPOOL_MODE, NodePtr, run_program};
use sha2::{Digest, Sha256};

use crate::counter::{CounterStore, StatefulSigner, StatelessRandomness};
use crate::keys::{PublicKey, SecretKey};
use crate::sign_stateless;
use crate::signature::Signature;

/// Decodes a hex string at compile time, ignoring trailing whitespace (the
/// files `rue build` writes end with a newline).
const fn decode_hex<const N: usize>(hex: &str) -> [u8; N] {
    const fn nibble(c: u8) -> u8 {
        match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            _ => panic!("invalid hex digit"),
        }
    }
    let bytes = hex.as_bytes();
    assert!(hex_len(hex) == N, "hex length mismatch");
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = (nibble(bytes[2 * i]) << 4) | nibble(bytes[2 * i + 1]);
        i += 1;
    }
    out
}

/// The number of bytes `hex` decodes to, ignoring trailing whitespace.
const fn hex_len(hex: &str) -> usize {
    let bytes = hex.as_bytes();
    let mut len = bytes.len();
    while len > 0 && bytes[len - 1].is_ascii_whitespace() {
        len -= 1;
    }
    assert!(len.is_multiple_of(2), "odd hex length");
    len / 2
}

const P2_SHRINCS_HEX: &str = include_str!("../../build/p2_shrincs.rue.hex");
const P2_SHRINCS_HASH_HEX: &str = include_str!("../../build/p2_shrincs.rue.hash");
const VERIFY_HEX: &str = include_str!("../../build/verify.rue.hex");
const VERIFY_HASH_HEX: &str = include_str!("../../build/verify.rue.hash");

/// The serialized `p2_shrincs` puzzle, before currying the public key.
pub const P2_SHRINCS_PUZZLE: [u8; hex_len(P2_SHRINCS_HEX)] = decode_hex(P2_SHRINCS_HEX);

/// The tree hash of [`P2_SHRINCS_PUZZLE`], as written by `rue build --hash`.
pub const P2_SHRINCS_PUZZLE_HASH: TreeHash = TreeHash::new(decode_hex(P2_SHRINCS_HASH_HEX));

/// The serialized standalone verifier (`puzzles/verify.rue`), whose solution is
/// `(public_key message_hash signature)`. It returns nil or raises.
pub const VERIFY_PUZZLE: [u8; hex_len(VERIFY_HEX)] = decode_hex(VERIFY_HEX);

/// The tree hash of [`VERIFY_PUZZLE`], as written by `rue build --hash`.
pub const VERIFY_PUZZLE_HASH: TreeHash = TreeHash::new(decode_hex(VERIFY_HASH_HEX));

/// The domain separator the puzzle prefixes to every signed message.
pub const SPEND_MESSAGE_DOMAIN: &[u8] = b"chia-shrincs-p2-v1";

/// The cost limit [`run_verifier`] uses: the maximum cost of a block.
pub const MAX_BLOCK_COST: Cost = 11_000_000_000;

/// The CLVM flags [`run_verifier`] uses: mempool mode plus the operand size
/// limits blocks enforce today.
pub const VERIFIER_FLAGS: ClvmFlags = MEMPOOL_MODE.union(ClvmFlags::LIMITS);

/// The curried arguments of the `p2_shrincs` puzzle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ToClvm, FromClvm)]
#[clvm(curry)]
pub struct P2ShrincsArgs {
    /// The 48-byte SHRINCS public key.
    pub public_key: Bytes48,
}

impl P2ShrincsArgs {
    /// The arguments for a public key.
    pub fn new(public_key: &PublicKey) -> Self {
        Self {
            public_key: Bytes48::new(public_key.to_bytes()),
        }
    }
}

impl Mod for P2ShrincsArgs {
    fn mod_reveal() -> Cow<'static, [u8]> {
        Cow::Borrowed(&P2_SHRINCS_PUZZLE)
    }

    fn mod_hash() -> TreeHash {
        P2_SHRINCS_PUZZLE_HASH
    }
}

/// The solution of the `p2_shrincs` puzzle.
#[derive(Debug, Clone, PartialEq, Eq, ToClvm, FromClvm)]
#[clvm(list)]
pub struct P2ShrincsSolution<P, S> {
    /// The ID of the coin being spent; the puzzle asserts it.
    pub my_coin_id: Bytes32,
    /// The delegated puzzle, whose tree hash is signed.
    pub delegated_puzzle: P,
    /// The delegated puzzle's solution, which is not signed.
    pub delegated_solution: S,
    /// The SHRINCS signature over [`spend_message`].
    pub signature: Bytes,
}

/// The puzzle hash of a `p2_shrincs` coin locked to `public_key`, computed from
/// tree hashes without allocating the curried puzzle.
pub fn p2_shrincs_puzzle_hash(public_key: &PublicKey) -> Bytes32 {
    P2ShrincsArgs::new(public_key).curry_tree_hash().into()
}

/// The 32-byte message the puzzle verifies, with an empty SHRINCS context:
/// `sha256("chia-shrincs-p2-v1" + delegated_puzzle_hash + coin_id)`.
pub fn spend_message(delegated_puzzle_hash: Bytes32, coin_id: Bytes32) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(SPEND_MESSAGE_DOMAIN);
    hasher.update(delegated_puzzle_hash);
    hasher.update(coin_id);
    hasher.finalize().into()
}

/// Errors from building a `p2_shrincs` spend.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum P2ShrincsError {
    /// Allocating or serializing CLVM failed.
    #[error(transparent)]
    Driver(#[from] DriverError),
    /// Signing failed, for example because a counter store failed.
    #[error(transparent)]
    Shrincs(#[from] crate::Error),
    /// The signer's key is not the key the coin is locked to.
    #[error("the signer's public key does not match the coin's public key")]
    KeyMismatch,
    /// The coin is not a `p2_shrincs` coin locked to the given public key.
    #[error("coin puzzle hash {actual} is not the p2_shrincs puzzle hash {expected} of the key")]
    PuzzleHashMismatch {
        /// The `p2_shrincs` puzzle hash of the public key.
        expected: Bytes32,
        /// The coin's puzzle hash.
        actual: Bytes32,
    },
}

/// Checks that `coin` is locked to `public_key`, before anything is signed.
fn check_puzzle_hash(coin: &Coin, public_key: &PublicKey) -> Result<(), P2ShrincsError> {
    let expected = p2_shrincs_puzzle_hash(public_key);
    if coin.puzzle_hash != expected {
        return Err(P2ShrincsError::PuzzleHashMismatch {
            expected,
            actual: coin.puzzle_hash,
        });
    }
    Ok(())
}

/// Something that signs `p2_shrincs` spend messages (always with an empty
/// SHRINCS context).
pub trait SpendSigner {
    /// The public key the signatures verify under.
    fn public_key(&self) -> PublicKey;

    /// Signs a [`spend_message`].
    fn sign_spend_message(&mut self, message: &[u8; 32]) -> crate::Result<Signature>;
}

/// Signs statefully while counters remain, then follows the signer's
/// exhaustion policy (a stateless fallback, hedged unless the signer was set
/// to [`StatelessRandomness::Deterministic`], or an error).
impl<S: CounterStore> SpendSigner for StatefulSigner<S> {
    fn public_key(&self) -> PublicKey {
        StatefulSigner::public_key(self)
    }

    fn sign_spend_message(&mut self, message: &[u8; 32]) -> crate::Result<Signature> {
        self.sign(message, b"")
    }
}

/// Signs on the stateless path only.
#[derive(Debug, Clone, Copy)]
pub struct StatelessSigner<'a> {
    /// The secret key.
    pub secret_key: &'a SecretKey,
    /// Where each signature's `opt_rand` comes from.
    pub randomness: StatelessRandomness,
}

impl<'a> StatelessSigner<'a> {
    /// A stateless signer that hedges each signature with fresh randomness.
    pub fn new(secret_key: &'a SecretKey) -> Self {
        Self {
            secret_key,
            randomness: StatelessRandomness::Hedged,
        }
    }

    /// A deterministic stateless signer (`opt_rand = None`).
    pub fn deterministic(secret_key: &'a SecretKey) -> Self {
        Self {
            secret_key,
            randomness: StatelessRandomness::Deterministic,
        }
    }
}

impl SpendSigner for StatelessSigner<'_> {
    fn public_key(&self) -> PublicKey {
        self.secret_key.public_key()
    }

    fn sign_spend_message(&mut self, message: &[u8; 32]) -> crate::Result<Signature> {
        sign_stateless(self.secret_key, message, b"", self.randomness.opt_rand()?)
    }
}

/// The `p2_shrincs` puzzle as a chia-wallet-sdk [`Layer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2ShrincsLayer {
    /// The public key the coin is locked to.
    pub public_key: PublicKey,
}

impl P2ShrincsLayer {
    /// The layer for a public key.
    pub fn new(public_key: PublicKey) -> Self {
        Self { public_key }
    }

    /// Spends a coin with an arbitrary delegated spend: signs the delegated
    /// puzzle's tree hash and `coin_id` with `signer` and returns the
    /// `p2_shrincs` puzzle and solution.
    pub fn delegated_spend<S: SpendSigner + ?Sized>(
        &self,
        ctx: &mut SpendContext,
        coin_id: Bytes32,
        delegated_spend: Spend,
        signer: &mut S,
    ) -> Result<Spend, P2ShrincsError> {
        if signer.public_key() != self.public_key {
            return Err(P2ShrincsError::KeyMismatch);
        }
        let message = spend_message(ctx.tree_hash(delegated_spend.puzzle).into(), coin_id);
        let signature = signer.sign_spend_message(&message)?;
        let puzzle = self.construct_puzzle(ctx)?;
        let solution = self.construct_solution(
            ctx,
            P2ShrincsSolution {
                my_coin_id: coin_id,
                delegated_puzzle: delegated_spend.puzzle,
                delegated_solution: delegated_spend.solution,
                signature: signature.into_bytes().into(),
            },
        )?;
        Ok(Spend::new(puzzle, solution))
    }
}

impl Layer for P2ShrincsLayer {
    type Solution = P2ShrincsSolution<NodePtr, NodePtr>;

    fn parse_puzzle(allocator: &Allocator, puzzle: Puzzle) -> Result<Option<Self>, DriverError> {
        let Some(puzzle) = puzzle.as_curried() else {
            return Ok(None);
        };
        if puzzle.mod_hash != P2_SHRINCS_PUZZLE_HASH {
            return Ok(None);
        }
        let args = P2ShrincsArgs::from_clvm(allocator, puzzle.args)?;
        Ok(Some(Self {
            public_key: PublicKey::from_array(&args.public_key.to_bytes()),
        }))
    }

    fn parse_solution(
        allocator: &Allocator,
        solution: NodePtr,
    ) -> Result<Self::Solution, DriverError> {
        Ok(P2ShrincsSolution::from_clvm(allocator, solution)?)
    }

    fn construct_puzzle(&self, ctx: &mut SpendContext) -> Result<NodePtr, DriverError> {
        ctx.curry(P2ShrincsArgs::new(&self.public_key))
    }

    fn construct_solution(
        &self,
        ctx: &mut SpendContext,
        solution: Self::Solution,
    ) -> Result<NodePtr, DriverError> {
        ctx.alloc(&solution)
    }
}

impl ToTreeHash for P2ShrincsLayer {
    fn tree_hash(&self) -> TreeHash {
        P2ShrincsArgs::new(&self.public_key).curry_tree_hash()
    }
}

/// Builds a [`CoinSpend`] for a `p2_shrincs` coin whose delegated puzzle is
/// `(q . conditions)`, signed by `signer` (which must hold `public_key`).
///
/// The coin spend is returned, not added to `ctx`; insert it with
/// [`SpendContext::insert`] or put it in a spend bundle yourself. Each call
/// with a [`StatefulSigner`] uses up a stateful counter, even if the spend is
/// never broadcast.
///
/// Fails with [`P2ShrincsError::PuzzleHashMismatch`] if `coin` is not locked
/// to `public_key`, and with [`P2ShrincsError::KeyMismatch`] if the signer
/// holds another key, in both cases before a counter is used.
pub fn spend_p2_shrincs<S: SpendSigner + ?Sized>(
    ctx: &mut SpendContext,
    coin: Coin,
    public_key: &PublicKey,
    conditions: Conditions,
    signer: &mut S,
) -> Result<CoinSpend, P2ShrincsError> {
    check_puzzle_hash(&coin, public_key)?;
    let delegated = ctx.delegated_spend(conditions)?;
    let spend =
        P2ShrincsLayer::new(*public_key).delegated_spend(ctx, coin.coin_id(), delegated, signer)?;
    let puzzle_reveal = ctx.serialize(&spend.puzzle)?;
    let solution = ctx.serialize(&spend.solution)?;
    Ok(CoinSpend::new(coin, puzzle_reveal, solution))
}

/// Why [`run_verifier`] rejected its inputs.
#[derive(Debug, thiserror::Error)]
pub enum VerifierError {
    /// The verifier raised, or CLVM failed (for example by exceeding the cost
    /// limit).
    #[error("verifier failed: {0}")]
    Eval(#[from] EvalErr),
    /// The verifier returned something other than nil.
    #[error("verifier returned a non-nil value")]
    NonNilResult,
}

/// Runs the compiled standalone verifier on CLVM with [`VERIFIER_FLAGS`] and
/// returns its cost. Arguments of any length are passed through as atoms, so
/// malformed inputs can be checked too.
///
/// The cost is that of the verifier program alone; a `p2_shrincs` spend adds
/// the puzzle's own overhead, the delegated puzzle, and the conditions' costs.
pub fn run_verifier(
    public_key: &[u8],
    message_hash: &[u8],
    signature: &[u8],
) -> Result<Cost, VerifierError> {
    let mut a = Allocator::new();
    let program = node_from_bytes(&mut a, &VERIFY_PUZZLE)?;
    let mut solution = NodePtr::NIL;
    for item in [signature, message_hash, public_key] {
        let atom = a.new_atom(item)?;
        solution = a.new_pair(atom, solution)?;
    }
    let reduction = run_program(
        &mut a,
        &ChiaDialect::new(VERIFIER_FLAGS),
        program,
        solution,
        MAX_BLOCK_COST,
    )?;
    if reduction.1 != NodePtr::NIL {
        return Err(VerifierError::NonNilResult);
    }
    Ok(reduction.0)
}
