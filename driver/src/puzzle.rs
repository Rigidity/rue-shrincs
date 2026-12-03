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
//! Anyone who sees a spend can still replace its delegated solution with any
//! value: no value moves and the conditions are unchanged, but the spend's
//! bytes (so its cost) and the spend bundle's ID change. Don't track a pending
//! bundle by its ID; watch for its coins being spent instead.
//!
//! # Unclaimed value
//!
//! **Every `p2_shrincs` spend must account for all of its coin's value in its
//! own signed conditions.** A signature covers only `DOMAIN ||
//! tree_hash(delegated_puzzle) || my_coin_id`, never the rest of the spend
//! bundle, so unlike a bundle of standard coins under one aggregated BLS
//! signature, each `p2_shrincs` spend is valid on its own. Anyone who sees a
//! spend in the mempool can copy it into a bundle of their own:
//!
//! - A coin whose spend creates less than its value (for example one that only
//!   melts its value while another coin in the bundle creates the outputs) can
//!   be lifted out of the bundle on its own, and the attacker's coin added
//!   beside it creates the surplus for the attacker.
//! - A fee left as implicit surplus (inputs minus outputs, with no
//!   `RESERVE_FEE`) can be claimed the same way: the attacker takes the whole
//!   bundle and adds a coin that creates more than it spends.
//!
//! Use [`spend_p2_shrincs_coins`] to spend one or more coins: it checks that
//! the outputs and fee add up to exactly the coins' value, reserves the fee
//! with `RESERVE_FEE` in the signed conditions, and links the coins so that no
//! subset of the spends is valid without the rest. Use [`spend_p2_shrincs`] or
//! [`P2ShrincsLayer::delegated_spend`] directly only when the signed conditions
//! account for the whole coin themselves (they create its full value, reserve
//! any fee, and assert whatever other spends they depend on).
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
//! use shrincs_driver::puzzle::{p2_shrincs_puzzle_hash, spend_p2_shrincs_coins};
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
//! // Outputs plus the fee must add up to the coins' value exactly.
//! let conditions = Conditions::new().create_coin(recipient, 1_000, ctx.hint(recipient)?);
//! let coin_spends = spend_p2_shrincs_coins(&mut ctx, &[coin], &pk, conditions, 0, &mut signer)?;
//! assert_eq!(coin_spends[0].coin, coin);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [`MemoryCounterStore`](crate::MemoryCounterStore) is for tests only: its
//! counters are lost when the process exits, so a key signed with it can reuse
//! a stateful leaf later.

use std::borrow::Cow;

use chia_protocol::{Bytes, Bytes32, Bytes48, Coin, CoinSpend};
use chia_sdk_driver::{DriverError, Layer, Puzzle, Spend, SpendContext};
use chia_sdk_types::{Condition, Conditions, Mod, announcement_id};
use clvm_traits::{FromClvm, ToClvm};
use clvm_utils::{ToTreeHash, TreeHash};
use clvmr::cost::Cost;
use clvmr::error::EvalErr;
use clvmr::serde::node_from_bytes;
use clvmr::{Allocator, ChiaDialect, ClvmFlags, MEMPOOL_MODE, NodePtr, SExp, run_program};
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

/// The domain separator [`spend_p2_shrincs_coins`] prefixes to the nonce that
/// links a bundle's spends.
///
/// Neither this nor [`SPEND_MESSAGE_DOMAIN`] is a prefix of the other, so no
/// nonce preimage can be read as a spend message preimage or the other way
/// round.
pub const BUNDLE_NONCE_DOMAIN: &[u8] = b"chia-shrincs-bundle-v1";

/// The domain separator the puzzle prefixes to every signed message.
pub const SPEND_MESSAGE_DOMAIN: &[u8] = b"chia-shrincs-p2-v1";

/// The cost limit [`run_verifier`] uses: the maximum cost of a block.
pub const MAX_BLOCK_COST: Cost = 11_000_000_000;

/// The largest cost the mempool accepts for one spend bundle: half a block,
/// as in chia-blockchain's `MempoolManager` (`max_tx_clvm_cost =
/// MAX_BLOCK_COST_CLVM // 2`) and chia-wallet-sdk's simulator.
pub const MAX_BUNDLE_COST: Cost = MAX_BLOCK_COST / 2;

/// The most coins [`spend_p2_shrincs_coins`] spends in one bundle.
///
/// A stateless spend in a linked bundle costs about 110M in mempool mode
/// (5.2M to run, plus 12,000 per byte for a 5,777-byte signature, the puzzle
/// reveal and the ring's announcement conditions), and a stateful spend less,
/// so [`MAX_BUNDLE_COST`] fits about 50 of them. 40 coins cost about 4.4B,
/// leaving about 1.1B for the outputs' own conditions (a `CREATE_COIN` costs
/// 1.8M plus 12,000 per byte), but enough of them can still push a bundle
/// over the limit.
pub const MAX_BUNDLE_COINS: usize = 40;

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
    /// [`spend_p2_shrincs_coins`] was given no coins.
    #[error("no coins to spend")]
    NoCoins,
    /// [`spend_p2_shrincs_coins`] was given more than [`MAX_BUNDLE_COINS`]
    /// coins, so the bundle could exceed the mempool's cost limit.
    #[error("{count} coins is more than the {max} one bundle can spend")]
    TooManyCoins {
        /// The number of coins given.
        count: usize,
        /// [`MAX_BUNDLE_COINS`].
        max: usize,
    },
    /// [`spend_p2_shrincs_coins`] was given the same coin twice.
    #[error("coin {0} is listed more than once")]
    DuplicateCoin(Bytes32),
    /// A `CREATE_COIN` or `RESERVE_FEE` condition in the conditions passed to
    /// [`spend_p2_shrincs_coins`] has no amount the driver can count, such as
    /// [`Condition::MeltSingleton`] or [`Condition::RunCatTail`] (a
    /// `CREATE_COIN` of -113, which only a singleton or CAT layer handles) or
    /// a malformed condition built as [`Condition::Other`]. Such a bundle
    /// would fail on chain after using up counters, so it is refused before
    /// signing.
    #[error(
        "condition {index} has opcode {opcode} (CREATE_COIN or RESERVE_FEE), but its amount can't be counted"
    )]
    UncheckedValueCondition {
        /// The condition's position in the conditions.
        index: usize,
        /// Its opcode, 51 or 52.
        opcode: u8,
    },
    /// The outputs and fee don't add up to the value of the coins being spent,
    /// so value would be left for anyone to claim (or the bundle would try to
    /// spend value it doesn't have).
    #[error(
        "the coins hold {input} mojos, but the outputs, reserved fees and fee add up to {output}"
    )]
    UnbalancedValue {
        /// The total value of the coins.
        input: u128,
        /// The `CREATE_COIN` and `RESERVE_FEE` amounts in the conditions plus
        /// the fee.
        output: u128,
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

    /// Checks, without signing, that `signatures` more signatures can be
    /// made, so that [`spend_p2_shrincs_coins`] can fail before a bundle is
    /// partly signed. The default accepts any number; override it for a
    /// signer that can run out.
    fn check_capacity(&self, signatures: usize) -> crate::Result<()> {
        let _ = signatures;
        Ok(())
    }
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

    fn check_capacity(&self, signatures: usize) -> crate::Result<()> {
        StatefulSigner::check_capacity(self, signatures as u64)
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
    ///
    /// The spend is valid on its own, in any bundle, so the delegated puzzle's
    /// conditions must account for the coin's whole value; see
    /// [Unclaimed value](crate::puzzle#unclaimed-value).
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
/// **This is the low-level builder: prefer [`spend_p2_shrincs_coins`].** The
/// spend is valid on its own, in any bundle, so `conditions` must account for
/// the coin's whole value: any value they don't create, and any fee they don't
/// reserve with `RESERVE_FEE`, can be claimed by whoever sees the spend. See
/// [Unclaimed value](crate::puzzle#unclaimed-value).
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

/// The nonce [`spend_p2_shrincs_coins`] links a bundle's spends with:
/// `sha256(BUNDLE_NONCE_DOMAIN || len(coins) as u32 || coin_id... ||
/// conditions_hash || fee as u64)`, with big-endian integers.
pub fn bundle_nonce(coin_ids: &[Bytes32], conditions_hash: Bytes32, fee: u64) -> Bytes32 {
    let mut hasher = Sha256::new();
    hasher.update(BUNDLE_NONCE_DOMAIN);
    hasher.update((coin_ids.len() as u32).to_be_bytes());
    for coin_id in coin_ids {
        hasher.update(coin_id);
    }
    hasher.update(conditions_hash);
    hasher.update(fee.to_be_bytes());
    Bytes32::new(hasher.finalize().into())
}

/// The total `CREATE_COIN` and `RESERVE_FEE` amounts of an allocated list of
/// conditions, reading each condition as consensus does: by its exact opcode
/// atom. A condition with opcode 51 or 52 whose amount can't be read as a
/// `u64` (such as [`Condition::MeltSingleton`] or [`Condition::RunCatTail`],
/// a `CREATE_COIN` of -113, or a malformed condition built as
/// [`Condition::Other`]) is refused, since the value it moves can't be
/// checked.
fn conditions_value(allocator: &Allocator, list: NodePtr) -> Result<u128, P2ShrincsError> {
    let items = Vec::<NodePtr>::from_clvm(allocator, list).map_err(DriverError::from)?;
    let mut total = 0;
    for (index, item) in items.into_iter().enumerate() {
        let SExp::Pair(opcode, _) = allocator.sexp(item) else {
            continue;
        };
        let opcode = match allocator.sexp(opcode) {
            SExp::Atom => match allocator.atom(opcode).as_ref() {
                &[opcode @ (CREATE_COIN | RESERVE_FEE)] => opcode,
                _ => continue,
            },
            SExp::Pair(..) => continue,
        };
        total += match Condition::<NodePtr>::from_clvm(allocator, item) {
            Ok(Condition::CreateCoin(create)) if opcode == CREATE_COIN => u128::from(create.amount),
            Ok(Condition::ReserveFee(reserve)) if opcode == RESERVE_FEE => {
                u128::from(reserve.amount)
            }
            _ => return Err(P2ShrincsError::UncheckedValueCondition { index, opcode }),
        };
    }
    Ok(total)
}

/// The `CREATE_COIN` opcode.
const CREATE_COIN: u8 = 51;

/// The `RESERVE_FEE` opcode.
const RESERVE_FEE: u8 = 52;

/// Spends one or more `p2_shrincs` coins locked to `public_key` as one bundle
/// that pays out `conditions` and `fee`, with no value left for anyone else to
/// claim. Returns one [`CoinSpend`] per coin, in the order of `coins`; submit
/// them together in one spend bundle.
///
/// `conditions` (the outputs, plus any other conditions) and a `RESERVE_FEE`
/// of `fee` (when it is not 0) go in the first coin's signed conditions. Read
/// [Unclaimed value](crate::puzzle#unclaimed-value) for why the rest is needed:
///
/// - **Value.** The `CREATE_COIN` and `RESERVE_FEE` amounts in `conditions`,
///   plus `fee`, must add up to exactly the coins' total value, or the call
///   fails with [`P2ShrincsError::UnbalancedValue`]. A `CREATE_COIN` or
///   `RESERVE_FEE` whose amount can't be counted (a melt or TAIL condition
///   with amount -113, or a malformed one) fails with
///   [`P2ShrincsError::UncheckedValueCondition`]. With the fee reserved,
///   no coin an attacker adds to the bundle can take any of it: the bundle's
///   fee would drop below the reserve.
/// - **Linking.** With more than one coin, every coin's signed conditions
///   create a coin announcement of a nonce ([`bundle_nonce`], which commits to
///   every coin ID, `conditions` and `fee`) and assert the next coin's
///   announcement of it, the last coin asserting the first's. These rings
///   leave no subset of the spends valid on its own: in any nonempty, proper
///   subset, some coin's successor in the ring is missing, so that coin's
///   assertion fails. They must be coin announcements: every coin of the key
///   shares a puzzle hash, so with puzzle announcements each coin would
///   satisfy its own assertion. The nonce also stops spends of the same coin from two
///   different bundles (say, one signed again with a higher fee) being mixed:
///   with a ring of `ASSERT_CONCURRENT_SPEND`, which only asserts that the
///   next coin is spent somehow, an attacker can combine a coin that melts in
///   one bundle with the next coin's spend from another and claim the value.
///
/// Everything is checked before anything is signed: there must be at most
/// [`MAX_BUNDLE_COINS`] coins, distinct and locked to `public_key`; the signer
/// must hold that key and, by [`SpendSigner::check_capacity`], be able to make
/// one signature per coin (so a [`StatefulSigner`] set to
/// [`ExhaustionPolicy::Error`](crate::ExhaustionPolicy::Error) with too few
/// counters left fails with [`crate::Error::NotEnoughCounters`] and burns
/// none). Each coin then takes one signature, so a [`StatefulSigner`] uses one stateful counter
/// per coin, whether or not the bundle is broadcast. Don't sign two different
/// bundles over the same coins unless you're sure the first can never be
/// confirmed: either may then be confirmed (though never a mix of the two).
pub fn spend_p2_shrincs_coins<S: SpendSigner + ?Sized>(
    ctx: &mut SpendContext,
    coins: &[Coin],
    public_key: &PublicKey,
    conditions: Conditions,
    fee: u64,
    signer: &mut S,
) -> Result<Vec<CoinSpend>, P2ShrincsError> {
    if coins.is_empty() {
        return Err(P2ShrincsError::NoCoins);
    }
    if coins.len() > MAX_BUNDLE_COINS {
        return Err(P2ShrincsError::TooManyCoins {
            count: coins.len(),
            max: MAX_BUNDLE_COINS,
        });
    }
    let coin_ids: Vec<Bytes32> = coins.iter().map(Coin::coin_id).collect();
    for (i, coin_id) in coin_ids.iter().enumerate() {
        if coin_ids[..i].contains(coin_id) {
            return Err(P2ShrincsError::DuplicateCoin(*coin_id));
        }
    }
    for coin in coins {
        check_puzzle_hash(coin, public_key)?;
    }
    if signer.public_key() != *public_key {
        return Err(P2ShrincsError::KeyMismatch);
    }
    signer.check_capacity(coins.len())?;

    let conditions_ptr = ctx.alloc(&conditions)?;
    let input: u128 = coins.iter().map(|coin| u128::from(coin.amount)).sum();
    let output = conditions_value(ctx, conditions_ptr)? + u128::from(fee);
    if input != output {
        return Err(P2ShrincsError::UnbalancedValue { input, output });
    }

    let nonce = bundle_nonce(&coin_ids, ctx.tree_hash(conditions_ptr).into(), fee);
    let mut first = Some(conditions);
    let mut coin_spends = Vec::with_capacity(coins.len());
    for (i, coin) in coins.iter().enumerate() {
        let mut signed = first.take().unwrap_or_default();
        if i == 0 && fee > 0 {
            signed = signed.reserve_fee(fee);
        }
        if coins.len() > 1 {
            // SECURITY: these must be COIN announcements, never puzzle
            // announcements. Every coin locked to one key has the same puzzle
            // hash, so a puzzle announcement made by a coin satisfies its own
            // assertion of "the next coin's" announcement: each spend would be
            // valid alone, and a melting spend could be lifted into an
            // attacker's bundle (see `puzzle_announcement_ring_would_be_liftable`
            // in tests/bundle.rs). A coin announcement's ID commits to the
            // announcing coin's ID, which only that coin can produce.
            let next = coin_ids[(i + 1) % coins.len()];
            signed = signed
                .create_coin_announcement(nonce.to_vec().into())
                .assert_coin_announcement(announcement_id(next, nonce));
        }
        coin_spends.push(spend_p2_shrincs(ctx, *coin, public_key, signed, signer)?);
    }
    Ok(coin_spends)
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
