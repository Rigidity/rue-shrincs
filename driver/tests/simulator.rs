//! End-to-end spends of `p2_shrincs` coins in the chia-wallet-sdk simulator.

#![cfg(feature = "chia")]

use chia_bls::Signature as BlsSignature;
use chia_consensus::flags::{ConsensusFlags, MEMPOOL_MODE};
use chia_consensus::spendbundle_conditions::run_spendbundle;
use chia_protocol::{Bytes32, Coin, CoinSpend, SpendBundle};
use chia_puzzle_types::Memos;
use chia_sdk_driver::{Layer, Puzzle, Spend, SpendContext};
use chia_sdk_test::{Simulator, SimulatorError};
use chia_sdk_types::{Conditions, TESTNET11_CONSTANTS};
use clvm_traits::{clvm_curried_args, clvm_list};
use clvm_utils::{CurriedProgram, ToTreeHash};
use clvmr::{Allocator, NodePtr};
use shrincs_driver::puzzle::{
    P2_SHRINCS_PUZZLE, P2_SHRINCS_PUZZLE_HASH, P2ShrincsError, P2ShrincsLayer,
    SPEND_MESSAGE_DOMAIN, SpendSigner, StatelessSigner, p2_shrincs_puzzle_hash, spend_message,
    spend_p2_shrincs,
};
use shrincs_driver::{
    CounterStore, MemoryCounterStore, PublicKey, SecretKey, StatefulSigner, TreeShape, keygen,
    sign_stateful, sign_stateless,
};

/// Every spend here must cost less than this (the whole spend bundle,
/// including the per-byte cost of the puzzle reveal and signature).
const MAX_SPEND_COST: u64 = 250_000_000;

fn key(seed: u8, depth: u8) -> (SecretKey, PublicKey) {
    keygen(&[seed; 48], TreeShape::Unbalanced, depth).unwrap()
}

fn outputs(amount: u64) -> (Conditions, Bytes32, Bytes32) {
    let a = Bytes32::new([0xAA; 32]);
    let b = Bytes32::new([0xBB; 32]);
    let conditions = Conditions::new()
        .create_coin(a, amount - 300, Memos::None)
        .create_coin(b, 200, Memos::None)
        .reserve_fee(100);
    (conditions, a, b)
}

/// The cost the mempool would charge for a bundle: (total, execution).
fn bundle_cost(coin_spends: &[CoinSpend]) -> (u64, u64) {
    let bundle = SpendBundle::new(coin_spends.to_vec(), BlsSignature::default());
    let mut a = Allocator::new();
    let flags = MEMPOOL_MODE | ConsensusFlags::LIMITS;
    let (conds, _) = run_spendbundle(
        &mut a,
        &bundle,
        11_000_000_000,
        flags,
        &TESTNET11_CONSTANTS,
        None,
    )
    .expect("the bundle should pass mempool-mode validation");
    (conds.cost, conds.execution_cost)
}

fn submit(sim: &mut Simulator, coin_spends: Vec<CoinSpend>) -> Result<(), SimulatorError> {
    // No BLS signatures are needed, so validate the bundle directly (rather
    // than through `spend_coins`, which runs the puzzles to find signatures).
    sim.new_transaction(SpendBundle::new(coin_spends, BlsSignature::default()))
        .map(|_| ())
}

#[track_caller]
fn assert_rejected(sim: &mut Simulator, coin_spend: CoinSpend, what: &str) {
    match submit(sim, vec![coin_spend]) {
        Ok(()) => panic!("{what}: the spend was accepted"),
        Err(err) => println!("{what}: rejected with {err}"),
    }
}

/// Spends `coin` and checks the outputs were created.
fn spend_and_check(sim: &mut Simulator, coin_spend: CoinSpend, label: &str) {
    let coin = coin_spend.coin;
    let (total, execution) = bundle_cost(std::slice::from_ref(&coin_spend));
    submit(sim, vec![coin_spend]).unwrap();

    assert!(
        sim.coin_state(coin.coin_id())
            .unwrap()
            .spent_height
            .is_some()
    );
    let children = sim.children(coin.coin_id());
    assert_eq!(children.len(), 2, "{label}");
    let amounts: Vec<u64> = children.iter().map(|c| c.coin.amount).collect();
    assert!(amounts.contains(&(coin.amount - 300)) && amounts.contains(&200));
    assert!(
        children
            .iter()
            .all(|c| c.coin.parent_coin_info == coin.coin_id())
    );

    println!("{label}: total cost {total}, CLVM execution cost {execution}");
    assert!(total < MAX_SPEND_COST, "{label} costs {total}");
}

#[test]
fn puzzle_hash_matches_the_curried_puzzle() {
    let (_, pk) = key(1, 2);
    let mut ctx = SpendContext::new();
    let layer = P2ShrincsLayer::new(pk);
    let ptr = layer.construct_puzzle(&mut ctx).unwrap();
    let hash: Bytes32 = ctx.tree_hash(ptr).into();
    assert_eq!(hash, p2_shrincs_puzzle_hash(&pk));
    assert_eq!(Bytes32::from(layer.tree_hash()), hash);

    // The layer parses back, and other puzzles don't match it.
    let puzzle = Puzzle::parse(&ctx, ptr);
    assert_eq!(
        P2ShrincsLayer::parse_puzzle(&ctx, puzzle).unwrap(),
        Some(layer)
    );
    let other = ctx.alloc(&clvm_list!(1, 2)).unwrap();
    let puzzle = Puzzle::parse(&ctx, other);
    assert_eq!(P2ShrincsLayer::parse_puzzle(&ctx, puzzle).unwrap(), None);

    // The mod hash is the hash of the embedded program.
    let mod_ptr = ctx
        .puzzle(P2_SHRINCS_PUZZLE_HASH, &P2_SHRINCS_PUZZLE)
        .unwrap();
    assert_eq!(ctx.tree_hash(mod_ptr), P2_SHRINCS_PUZZLE_HASH);
}

#[test]
fn stateful_and_stateless_spends() {
    let mut sim = Simulator::new();
    let (sk, pk) = key(2, 4);
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);

    // Stateful, through a StatefulSigner.
    let mut signer = StatefulSigner::new(sk.clone(), MemoryCounterStore::new(&pk, 0)).unwrap();
    let coin = sim.new_coin(puzzle_hash, 1_000);
    let mut ctx = SpendContext::new();
    let (conditions, a, b) = outputs(coin.amount);
    let coin_spend = spend_p2_shrincs(&mut ctx, coin, &pk, conditions, &mut signer).unwrap();
    assert_eq!(signer.remaining_stateful().unwrap(), 4);

    // The solution parses back.
    let solution = ctx.alloc(&coin_spend.solution).unwrap();
    let parsed = P2ShrincsLayer::parse_solution(&ctx, solution).unwrap();
    assert_eq!(parsed.my_coin_id, coin.coin_id());
    assert!(parsed.signature.len() < 1000, "stateful signature expected");

    spend_and_check(&mut sim, coin_spend, "stateful (counter 0, 548-byte sig)");
    assert_eq!(sim.unspent_coins(a, false).len(), 1);
    assert_eq!(sim.unspent_coins(b, false).len(), 1);

    // The deepest leaf of the tree, for the largest stateful signature.
    let mut signer = StatefulSigner::new(sk.clone(), MemoryCounterStore::new(&pk, 4)).unwrap();
    let coin = sim.new_coin(puzzle_hash, 2_000);
    let (conditions, _, _) = outputs(coin.amount);
    let coin_spend = spend_p2_shrincs(&mut ctx, coin, &pk, conditions, &mut signer).unwrap();
    spend_and_check(&mut sim, coin_spend, "stateful (last counter)");

    // Exhausted: the signer falls back to a stateless signature.
    let coin = sim.new_coin(puzzle_hash, 3_000);
    let (conditions, _, _) = outputs(coin.amount);
    let coin_spend = spend_p2_shrincs(&mut ctx, coin, &pk, conditions, &mut signer).unwrap();
    let solution = ctx.alloc(&coin_spend.solution).unwrap();
    let parsed = P2ShrincsLayer::parse_solution(&ctx, solution).unwrap();
    assert_eq!(parsed.signature.len(), 5777);
    spend_and_check(&mut sim, coin_spend, "stateless (exhausted signer)");

    // Stateless, hedged and deterministic.
    for mut signer in [
        StatelessSigner::new(&sk),
        StatelessSigner::deterministic(&sk),
    ] {
        let coin = sim.new_coin(puzzle_hash, 4_000);
        let (conditions, _, _) = outputs(coin.amount);
        let coin_spend = spend_p2_shrincs(&mut ctx, coin, &pk, conditions, &mut signer).unwrap();
        let label = format!("stateless ({:?})", signer.randomness);
        spend_and_check(&mut sim, coin_spend, &label);
    }
}

#[test]
fn spend_signers_hedge_stateless_signatures_by_default() {
    let (sk, pk) = key(9, 1);
    let message = [3; 32];
    let deterministic = sign_stateless(&sk, &message, b"", None).unwrap();

    // An exhausted stateful signer's fallback, and the stateless signer.
    let mut exhausted = StatefulSigner::new(sk.clone(), MemoryCounterStore::new(&pk, 2)).unwrap();
    let mut stateless = StatelessSigner::new(&sk);
    let signers: [&mut dyn SpendSigner; 2] = [&mut exhausted, &mut stateless];
    for signer in signers {
        let first = signer.sign_spend_message(&message).unwrap();
        let second = signer.sign_spend_message(&message).unwrap();
        assert_eq!(first.len(), 5777);
        assert!(pk.verify(&message, b"", &first) && pk.verify(&message, b"", &second));
        assert_ne!(first, second);
        assert_ne!(first, deterministic);
    }

    let mut signer = StatelessSigner::deterministic(&sk);
    assert_eq!(signer.sign_spend_message(&message).unwrap(), deterministic);
}

#[test]
fn several_coins_in_one_bundle() {
    let mut sim = Simulator::new();
    let (sk, pk) = key(3, 8);
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);
    let mut signer = StatefulSigner::new(sk, MemoryCounterStore::new(&pk, 0)).unwrap();
    let mut ctx = SpendContext::new();
    let mut spends = Vec::new();
    for amount in [1_000, 1_000, 5_000] {
        let coin = sim.new_coin(puzzle_hash, amount);
        let conditions =
            Conditions::new().create_coin(Bytes32::new([0xCC; 32]), amount, Memos::None);
        spends.push(spend_p2_shrincs(&mut ctx, coin, &pk, conditions, &mut signer).unwrap());
    }
    let (total, execution) = bundle_cost(&spends);
    println!("3 stateful spends in one bundle: total cost {total}, execution {execution}");
    submit(&mut sim, spends).unwrap();
    assert_eq!(sim.unspent_coins(Bytes32::new([0xCC; 32]), false).len(), 3);
}

#[test]
fn wrong_signer_is_refused_by_the_driver() {
    let (_, pk) = key(4, 2);
    let (other_sk, _) = key(5, 2);
    let mut ctx = SpendContext::new();
    let coin = Coin::new(Bytes32::default(), p2_shrincs_puzzle_hash(&pk), 1);
    let mut signer = StatelessSigner::new(&other_sk);
    assert!(matches!(
        spend_p2_shrincs(&mut ctx, coin, &pk, Conditions::new(), &mut signer),
        Err(P2ShrincsError::KeyMismatch)
    ));
}

#[test]
fn wrong_coin_is_refused_before_a_counter_is_used() {
    let (sk, pk) = key(4, 2);
    let (_, other_pk) = key(5, 2);
    let mut ctx = SpendContext::new();
    let mut signer = StatefulSigner::new(sk, MemoryCounterStore::new(&pk, 0)).unwrap();
    // A coin locked to another key, and one that isn't a p2_shrincs coin.
    for puzzle_hash in [p2_shrincs_puzzle_hash(&other_pk), Bytes32::new([7; 32])] {
        let coin = Coin::new(Bytes32::default(), puzzle_hash, 1);
        let result = spend_p2_shrincs(&mut ctx, coin, &pk, Conditions::new(), &mut signer);
        assert!(matches!(
            result,
            Err(P2ShrincsError::PuzzleHashMismatch { expected, actual })
                if expected == p2_shrincs_puzzle_hash(&pk) && actual == puzzle_hash
        ));
    }
    assert_eq!(signer.store().next_counter().unwrap(), 0);
}

/// The pieces of a spend that the negative tests tamper with.
struct Parts {
    puzzle: NodePtr,
    my_coin_id: NodePtr,
    delegated_puzzle: NodePtr,
    signature: NodePtr,
}

impl Parts {
    fn coin_spend(&self, ctx: &mut SpendContext, coin: Coin) -> CoinSpend {
        let solution = ctx
            .alloc(&clvm_list!(
                self.my_coin_id,
                self.delegated_puzzle,
                NodePtr::NIL,
                self.signature
            ))
            .unwrap();
        ctx.spend(coin, Spend::new(self.puzzle, solution)).unwrap();
        ctx.take().pop().unwrap()
    }
}

/// A correctly signed spend's parts, signed for `signed_coin_id` over a
/// quoted `conditions` with a stateful signature from `sk` (counter
/// `counter`), on a puzzle curried with `pk`.
fn parts(
    ctx: &mut SpendContext,
    sk: &SecretKey,
    counter: u64,
    pk: &PublicKey,
    signed_coin_id: &[u8],
    conditions: Conditions,
) -> Parts {
    let delegated = ctx.delegated_spend(conditions).unwrap();
    let dph = ctx.tree_hash(delegated.puzzle);
    let mut message = Vec::new();
    message.extend_from_slice(SPEND_MESSAGE_DOMAIN);
    message.extend_from_slice(&dph.to_bytes());
    message.extend_from_slice(signed_coin_id);
    let message: [u8; 32] = sha2_256(&message);
    let signature = sign_stateful(sk, &message, b"", counter).unwrap();
    Parts {
        puzzle: P2ShrincsLayer::new(*pk).construct_puzzle(ctx).unwrap(),
        my_coin_id: ctx.new_atom(signed_coin_id).unwrap(),
        delegated_puzzle: delegated.puzzle,
        signature: ctx.new_atom(&signature).unwrap(),
    }
}

fn sha2_256(data: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(data).into()
}

#[test]
fn rejected_spends() {
    let mut sim = Simulator::new();
    let mut ctx = SpendContext::new();
    let (sk, pk) = key(6, 40);
    let (other_sk, _) = key(7, 40);
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);
    let coin = sim.new_coin(puzzle_hash, 1_000);
    let twin = sim.new_coin(puzzle_hash, 1_000); // same puzzle hash, another parent
    assert_ne!(coin.coin_id(), twin.coin_id());
    let id = coin.coin_id();
    let pay = |amount| Conditions::new().create_coin(Bytes32::new([0xAB; 32]), amount, Memos::None);
    let mut counter = 0..;
    let mut next = || counter.next().unwrap();

    // Sanity check: the untampered parts work (on a separate coin).
    let control = sim.new_coin(puzzle_hash, 1_000);
    let p = parts(&mut ctx, &sk, next(), &pk, &control.coin_id(), pay(1_000));
    let cs = p.coin_spend(&mut ctx, control);
    submit(&mut sim, vec![cs]).unwrap();

    // Signed by another key.
    let p = parts(&mut ctx, &other_sk, 0, &pk, &id, pay(1_000));
    let cs = p.coin_spend(&mut ctx, coin);
    assert_rejected(&mut sim, cs, "wrong key");

    // Replay onto a coin with the same puzzle hash: keeping my_coin_id fails
    // ASSERT_MY_COIN_ID, and changing it invalidates the signature.
    let p = parts(&mut ctx, &sk, next(), &pk, &id, pay(1_000));
    let cs = p.coin_spend(&mut ctx, twin);
    assert_rejected(&mut sim, cs, "replay with the original my_coin_id");
    let mut p = parts(&mut ctx, &sk, next(), &pk, &id, pay(1_000));
    p.my_coin_id = ctx.new_atom(&twin.coin_id()).unwrap();
    let cs = p.coin_spend(&mut ctx, twin);
    assert_rejected(&mut sim, cs, "replay with the twin's my_coin_id");

    // A correct signature with another my_coin_id in the solution.
    let mut p = parts(&mut ctx, &sk, next(), &pk, &id, pay(1_000));
    p.my_coin_id = ctx.new_atom(&[0x42; 32]).unwrap();
    let cs = p.coin_spend(&mut ctx, coin);
    assert_rejected(&mut sim, cs, "different my_coin_id");

    // A valid signature for some other coin ID, which is also put in the
    // solution: the signature checks out, but ASSERT_MY_COIN_ID fails.
    let p = parts(&mut ctx, &sk, next(), &pk, &[0x42; 32], pay(1_000));
    let cs = p.coin_spend(&mut ctx, coin);
    assert_rejected(&mut sim, cs, "signature and my_coin_id for another coin");

    // Signed over one delegated puzzle, spent with another.
    let mut p = parts(&mut ctx, &sk, next(), &pk, &id, pay(1_000));
    p.delegated_puzzle = ctx.delegated_spend(pay(999)).unwrap().puzzle;
    let cs = p.coin_spend(&mut ctx, coin);
    assert_rejected(&mut sim, cs, "different delegated puzzle");

    // Tampered signatures.
    for i in [0usize, 1, 17, 100, 547] {
        let mut p = parts(&mut ctx, &sk, next(), &pk, &id, pay(1_000));
        let mut sig = ctx.atom(p.signature).to_vec();
        let i = i.min(sig.len() - 1);
        sig[i] ^= 0x01;
        p.signature = ctx.new_atom(&sig).unwrap();
        let cs = p.coin_spend(&mut ctx, coin);
        assert_rejected(&mut sim, cs, &format!("signature byte {i} flipped"));
    }
    let mut p = parts(&mut ctx, &sk, next(), &pk, &id, pay(1_000));
    let sig = ctx.atom(p.signature).to_vec();
    p.signature = ctx.new_atom(&sig[..sig.len() - 1]).unwrap();
    let cs = p.coin_spend(&mut ctx, coin);
    assert_rejected(&mut sim, cs, "truncated signature");

    // A my_coin_id that isn't 32 bytes, signed as such (so only the length
    // check, or ASSERT_MY_COIN_ID, can catch it).
    for len in [0, 31, 33] {
        let mut wrong = id.to_vec();
        wrong.resize(len, 0);
        let p = parts(&mut ctx, &sk, next(), &pk, &wrong, pay(1_000));
        let cs = p.coin_spend(&mut ctx, coin);
        assert_rejected(&mut sim, cs, &format!("{len}-byte my_coin_id"));
    }
    // A 33-byte my_coin_id that is the real one with a leading zero (which
    // equals it as an integer).
    let mut wrong = vec![0];
    wrong.extend_from_slice(&id);
    let p = parts(&mut ctx, &sk, next(), &pk, &wrong, pay(1_000));
    let cs = p.coin_spend(&mut ctx, coin);
    assert_rejected(&mut sim, cs, "zero-padded my_coin_id");

    // Pairs where atoms are expected.
    let mut p = parts(&mut ctx, &sk, next(), &pk, &id, pay(1_000));
    let sig = p.signature;
    p.signature = ctx.new_pair(sig, NodePtr::NIL).unwrap();
    let cs = p.coin_spend(&mut ctx, coin);
    assert_rejected(&mut sim, cs, "signature as a pair");

    let mut p = parts(&mut ctx, &sk, next(), &pk, &id, pay(1_000));
    let my_id = p.my_coin_id;
    p.my_coin_id = ctx.new_pair(my_id, NodePtr::NIL).unwrap();
    let cs = p.coin_spend(&mut ctx, coin);
    assert_rejected(&mut sim, cs, "my_coin_id as a pair");

    // A puzzle whose curried public key is a pair, on a coin with that
    // puzzle's hash, with a signature from the key it wraps.
    let mod_ptr = ctx
        .puzzle(P2_SHRINCS_PUZZLE_HASH, &P2_SHRINCS_PUZZLE)
        .unwrap();
    let pk_atom = ctx.new_atom(&pk.to_bytes()).unwrap();
    let pk_pair = ctx.new_pair(pk_atom, NodePtr::NIL).unwrap();
    let pair_puzzle = ctx
        .alloc(&CurriedProgram {
            program: mod_ptr,
            args: clvm_curried_args!(pk_pair),
        })
        .unwrap();
    let pair_coin = sim.new_coin(ctx.tree_hash(pair_puzzle).into(), 1_000);
    let mut p = parts(&mut ctx, &sk, next(), &pk, &pair_coin.coin_id(), pay(1_000));
    p.puzzle = pair_puzzle;
    let cs = p.coin_spend(&mut ctx, pair_coin);
    assert_rejected(&mut sim, cs, "public key as a pair");

    // A missing signature, and a nil one.
    let mut p = parts(&mut ctx, &sk, next(), &pk, &id, pay(1_000));
    p.signature = NodePtr::NIL;
    let cs = p.coin_spend(&mut ctx, coin);
    assert_rejected(&mut sim, cs, "nil signature");

    // None of this spent the coins, and a correct spend still works.
    let mut signer = StatefulSigner::new(sk, MemoryCounterStore::new(&pk, next())).unwrap();
    let (conditions, _, _) = outputs(coin.amount);
    let cs = spend_p2_shrincs(&mut ctx, coin, &pk, conditions, &mut signer).unwrap();
    spend_and_check(&mut sim, cs, "after the rejected spends");
}

#[test]
fn spend_message_matches_the_signed_message() {
    // The driver's message is what `parts` signs by hand.
    let mut ctx = SpendContext::new();
    let dp = ctx.delegated_spend(Conditions::new()).unwrap().puzzle;
    let dph: Bytes32 = ctx.tree_hash(dp).into();
    let coin_id = Bytes32::new([5; 32]);
    let mut manual = SPEND_MESSAGE_DOMAIN.to_vec();
    manual.extend_from_slice(&dph);
    manual.extend_from_slice(&coin_id);
    assert_eq!(spend_message(dph, coin_id), sha2_256(&manual));

    // SpendSigner is object safe, for integrators that pick a signer at runtime.
    let (sk, _) = key(8, 1);
    let mut stateless = StatelessSigner::new(&sk);
    let signer: &mut dyn SpendSigner = &mut stateless;
    assert!(signer.sign_spend_message(&[0; 32]).is_ok());
}
