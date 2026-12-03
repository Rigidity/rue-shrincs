//! Bundles of `p2_shrincs` spends: each spend's signature covers only its own
//! coin, so a spend that leaves value unclaimed can be lifted into an
//! attacker's bundle. `spend_p2_shrincs_coins` links the spends and reserves
//! the fee so that can't happen.

#![cfg(feature = "chia")]

use chia_bls::Signature as BlsSignature;
use chia_consensus::flags::{ConsensusFlags, MEMPOOL_MODE};
use chia_consensus::spendbundle_conditions::run_spendbundle;
use chia_protocol::{Bytes32, Coin, CoinSpend, Program, SpendBundle};
use chia_puzzle_types::Memos;
use chia_sdk_driver::SpendContext;
use chia_sdk_test::Simulator;
use chia_sdk_types::conditions::{MeltSingleton, RunCatTail};
use chia_sdk_types::{Condition, Conditions, TESTNET11_CONSTANTS, announcement_id};
use clvm_traits::{FromClvm, ToClvm};
use clvm_utils::tree_hash_atom;
use clvmr::{Allocator, NodePtr};
use shrincs_driver::puzzle::{
    BUNDLE_NONCE_DOMAIN, MAX_BLOCK_COST, MAX_BUNDLE_COINS, MAX_BUNDLE_COST, P2ShrincsError,
    P2ShrincsSolution, SPEND_MESSAGE_DOMAIN, StatelessSigner, bundle_nonce, p2_shrincs_puzzle_hash,
    spend_p2_shrincs, spend_p2_shrincs_coins,
};
use shrincs_driver::{
    CounterStore, Error, ExhaustionPolicy, MemoryCounterStore as Store, PublicKey, SecretKey,
    StatefulSigner, TreeShape, keygen,
};

const DEST: Bytes32 = Bytes32::new([0xDD; 32]);
const ATTACKER: Bytes32 = Bytes32::new([0xEE; 32]);

fn key(seed: u8) -> (SecretKey, PublicKey) {
    keygen(&[seed; 48], TreeShape::Unbalanced, 16).unwrap()
}

fn new_signer(sk: &SecretKey, pk: &PublicKey) -> StatefulSigner<Store> {
    StatefulSigner::new(sk.clone(), Store::new(pk, 0)).unwrap()
}

fn submit(sim: &mut Simulator, coin_spends: &[CoinSpend]) -> bool {
    let bundle = SpendBundle::new(coin_spends.to_vec(), BlsSignature::default());
    sim.new_transaction(bundle).is_ok()
}

fn pay(amount: u64) -> Conditions {
    Conditions::new().create_coin(DEST, amount, Memos::None)
}

/// A spend of a fresh attacker coin (puzzle `1`, so the solution is its
/// conditions) worth `amount` that creates `amount + steal` for the attacker.
fn attacker_spend(sim: &mut Simulator, amount: u64, steal: u64) -> CoinSpend {
    let mut ctx = SpendContext::new();
    let coin = sim.new_coin(tree_hash_atom(&[1]).into(), amount);
    let puzzle = ctx.new_atom(&[1]).unwrap();
    let conditions = Conditions::new().create_coin(ATTACKER, amount + steal, Memos::None);
    let solution = ctx.alloc(&conditions).unwrap();
    CoinSpend::new(
        coin,
        ctx.serialize(&puzzle).unwrap(),
        ctx.serialize(&solution).unwrap(),
    )
}

fn attacker_balance(sim: &Simulator) -> u64 {
    sim.unspent_coins(ATTACKER, false)
        .iter()
        .map(|coin| coin.amount)
        .sum()
}

/// The attack on hand-built spends: one coin creates the outputs and another
/// only melts. The melting spend is lifted into the attacker's bundle.
#[test]
fn unlinked_melting_spend_can_be_lifted() {
    let mut sim = Simulator::new();
    let (sk, pk) = key(1);
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);
    let mut signer = new_signer(&sk, &pk);
    let mut ctx = SpendContext::new();
    let payer = sim.new_coin(puzzle_hash, 1_000);
    let melter = sim.new_coin(puzzle_hash, 1_000);
    let _pays = spend_p2_shrincs(&mut ctx, payer, &pk, pay(2_000), &mut signer).unwrap();
    let melts = spend_p2_shrincs(&mut ctx, melter, &pk, Conditions::new(), &mut signer).unwrap();

    let theft = attacker_spend(&mut sim, 1, 1_000);
    assert!(submit(&mut sim, &[melts, theft]), "the lifted spend works");
    assert_eq!(attacker_balance(&sim), 1_001);
}

/// The attack on an implicit fee: the attacker adds a coin to the whole
/// bundle that creates the surplus for themselves.
#[test]
fn implicit_fee_can_be_claimed() {
    let mut sim = Simulator::new();
    let (sk, pk) = key(2);
    let mut signer = new_signer(&sk, &pk);
    let mut ctx = SpendContext::new();
    let coin = sim.new_coin(p2_shrincs_puzzle_hash(&pk), 1_000);
    let spend = spend_p2_shrincs(&mut ctx, coin, &pk, pay(900), &mut signer).unwrap();

    let theft = attacker_spend(&mut sim, 1, 100);
    assert!(submit(&mut sim, &[spend, theft]));
    assert_eq!(attacker_balance(&sim), 101);
}

/// Every nonempty, proper subset of a linked bundle's spends fails, alone or
/// with an attacker coin claiming the subset's surplus; the whole bundle works.
#[test]
fn linked_spends_cannot_be_lifted() {
    let mut sim = Simulator::new();
    let (sk, pk) = key(3);
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);
    let mut signer = new_signer(&sk, &pk);
    let mut ctx = SpendContext::new();
    let amounts = [1_000, 2_000, 3_000];
    let coins: Vec<Coin> = amounts
        .iter()
        .map(|&amount| sim.new_coin(puzzle_hash, amount))
        .collect();
    let spends =
        spend_p2_shrincs_coins(&mut ctx, &coins, &pk, pay(5_900), 100, &mut signer).unwrap();
    assert_eq!(spends.len(), 3);
    assert_eq!(signer.store().next_counter().unwrap(), 3);

    for mask in 1..7u32 {
        let subset: Vec<CoinSpend> = (0..3)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| spends[i].clone())
            .collect();
        assert!(!submit(&mut sim, &subset), "subset {mask:03b} alone");
        // The first coin pays 6,000 (outputs and fee), the others nothing.
        let input: u64 = (0..3)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| amounts[i])
            .sum();
        let paid = if mask & 1 != 0 { 6_000 } else { 0 };
        if let Some(surplus) = input.checked_sub(paid).filter(|&s| s > 0) {
            let mut bundle = subset;
            bundle.push(attacker_spend(&mut sim, 1, surplus));
            assert!(!submit(&mut sim, &bundle), "subset {mask:03b} with a thief");
        }
    }
    assert_eq!(attacker_balance(&sim), 0);

    assert!(submit(&mut sim, &spends));
    let paid: u64 = sim
        .unspent_coins(DEST, false)
        .iter()
        .map(|coin| coin.amount)
        .sum();
    assert_eq!(paid, 5_900);
}

/// With the fee reserved in the signed conditions, an attacker coin added to
/// the bundle can't take any of it, with one coin or several.
#[test]
fn reserved_fee_cannot_be_claimed() {
    let mut sim = Simulator::new();
    let (sk, pk) = key(4);
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);
    let mut signer = new_signer(&sk, &pk);
    let mut ctx = SpendContext::new();
    for amounts in [&[1_000][..], &[600, 400]] {
        let coins: Vec<Coin> = amounts
            .iter()
            .map(|&amount| sim.new_coin(puzzle_hash, amount))
            .collect();
        let spends =
            spend_p2_shrincs_coins(&mut ctx, &coins, &pk, pay(900), 100, &mut signer).unwrap();
        for steal in [1, 100] {
            let mut bundle = spends.clone();
            bundle.push(attacker_spend(&mut sim, 1, steal));
            assert!(!submit(&mut sim, &bundle), "stealing {steal} of the fee");
        }
        // An unrelated coin that takes nothing may still join the bundle.
        let mut bundle = spends.clone();
        bundle.push(attacker_spend(&mut sim, 1, 0));
        assert!(submit(&mut sim, &bundle));
    }
}

/// Two bundles over overlapping coins (say, the first signed again with other
/// outputs). Mixing their spends would release a melting coin's value; a ring
/// of `ASSERT_CONCURRENT_SPEND` allows the mix, the nonce-bound ring doesn't.
#[test]
fn spends_from_two_bundles_cannot_be_mixed() {
    let (sk, pk) = key(5);
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);

    // The concurrent-spend ring, built by hand: bundle A spends [c1, c2] and
    // bundle B spends [c2, c3], the first coin of each paying out both.
    let mut sim = Simulator::new();
    let mut signer = new_signer(&sk, &pk);
    let mut ctx = SpendContext::new();
    let [c1, c2, c3] = [0; 3].map(|_| sim.new_coin(puzzle_hash, 1_000));
    let mut ring = |coin: Coin, next: Coin, conditions: Conditions| {
        let conditions = conditions.assert_concurrent_spend(next.coin_id());
        spend_p2_shrincs(&mut ctx, coin, &pk, conditions, &mut signer).unwrap()
    };
    let a1 = ring(c1, c2, pay(2_000));
    let a2 = ring(c2, c1, Conditions::new());
    let _b2 = ring(c2, c3, pay(2_000));
    let b3 = ring(c3, c2, Conditions::new());
    // c1 pays 2,000 and asserts c2; c2 (from A) melts and asserts c1; c3
    // (from B) melts and asserts c2. All assertions hold, and c3's 1,000 is
    // left for the attacker.
    let theft = attacker_spend(&mut sim, 1, 1_000);
    assert!(submit(&mut sim, &[a1, a2, b3, theft]));
    assert_eq!(attacker_balance(&sim), 1_001);

    // The same two bundles from spend_p2_shrincs_coins.
    let mut sim = Simulator::new();
    let mut signer = new_signer(&sk, &pk);
    let mut ctx = SpendContext::new();
    let [c1, c2, c3] = [0; 3].map(|_| sim.new_coin(puzzle_hash, 1_000));
    let a = spend_p2_shrincs_coins(&mut ctx, &[c1, c2], &pk, pay(2_000), 0, &mut signer).unwrap();
    let b = spend_p2_shrincs_coins(&mut ctx, &[c2, c3], &pk, pay(2_000), 0, &mut signer).unwrap();
    let theft = attacker_spend(&mut sim, 1, 1_000);
    let mixed = [a[0].clone(), a[1].clone(), b[1].clone(), theft];
    assert!(!submit(&mut sim, &mixed));
    assert_eq!(attacker_balance(&sim), 0);
    // Either bundle on its own still works.
    assert!(submit(&mut sim, &b));
}

#[test]
fn bad_bundles_are_refused_before_signing() {
    let (sk, pk) = key(6);
    let (other_sk, other_pk) = key(7);
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);
    let mut ctx = SpendContext::new();
    let mut signer = new_signer(&sk, &pk);
    let a = Coin::new(Bytes32::new([1; 32]), puzzle_hash, 1_000);
    let b = Coin::new(Bytes32::new([2; 32]), puzzle_hash, 500);
    let foreign = Coin::new(
        Bytes32::new([3; 32]),
        p2_shrincs_puzzle_hash(&other_pk),
        500,
    );

    let mut spend = |coins: &[Coin], conditions: Conditions, fee: u64| {
        spend_p2_shrincs_coins(&mut ctx, coins, &pk, conditions, fee, &mut signer)
    };
    assert!(matches!(
        spend(&[], Conditions::new(), 0),
        Err(P2ShrincsError::NoCoins)
    ));
    assert!(matches!(
        spend(&[a, b, a], pay(2_500), 0),
        Err(P2ShrincsError::DuplicateCoin(id)) if id == a.coin_id()
    ));
    assert!(matches!(
        spend(&[a, foreign], pay(1_500), 0),
        Err(P2ShrincsError::PuzzleHashMismatch { .. })
    ));
    // Value left over, too little, and a fee that covers the gap.
    for (conditions, fee, output) in [
        (pay(1_400), 0, 1_400),
        (pay(1_400), 99, 1_499),
        (pay(1_500), 1, 1_501),
        (pay(1_000).reserve_fee(400), 0, 1_400),
    ] {
        assert!(matches!(
            spend(&[a, b], conditions, fee),
            Err(P2ShrincsError::UnbalancedValue { input: 1_500, output: o }) if o == output
        ));
    }
    assert!(matches!(
        spend(&[a, b], pay(1_000).reserve_fee(400), 100),
        Ok(spends) if spends.len() == 2
    ));
    assert_eq!(signer.store().next_counter().unwrap(), 2);

    // The signer must hold the coins' key.
    let mut wrong = StatefulSigner::new(other_sk, Store::new(&other_pk, 0)).unwrap();
    assert!(matches!(
        spend_p2_shrincs_coins(&mut ctx, &[a], &pk, pay(1_000), 0, &mut wrong),
        Err(P2ShrincsError::KeyMismatch)
    ));
    assert_eq!(wrong.store().next_counter().unwrap(), 0);
}

/// The nonce and spend message domains are distinct, and neither extends the
/// other, so a nonce preimage never parses as a spend message preimage.
#[test]
fn nonce_domain_is_not_a_prefix_of_the_message_domain() {
    assert!(!BUNDLE_NONCE_DOMAIN.starts_with(SPEND_MESSAGE_DOMAIN));
    assert!(!SPEND_MESSAGE_DOMAIN.starts_with(BUNDLE_NONCE_DOMAIN));
}

/// Why the ring uses coin announcements: every coin of a key shares a puzzle
/// hash, so in a ring of puzzle announcements a lone coin's own announcement
/// satisfies its assertion of "the next coin's", and a melting spend can be
/// lifted into an attacker's bundle. Guards the comment in
/// `spend_p2_shrincs_coins` against a switch to puzzle announcements.
#[test]
fn puzzle_announcement_ring_would_be_liftable() {
    let mut sim = Simulator::new();
    let (sk, pk) = key(8);
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);
    let mut signer = new_signer(&sk, &pk);
    let mut ctx = SpendContext::new();
    let c1 = sim.new_coin(puzzle_hash, 1_000);
    let c2 = sim.new_coin(puzzle_hash, 1_000);
    let nonce = bundle_nonce(&[c1.coin_id(), c2.coin_id()], Bytes32::default(), 0);
    let ring = |conditions: Conditions| {
        conditions
            .create_puzzle_announcement(nonce.to_vec().into())
            .assert_puzzle_announcement(announcement_id(puzzle_hash, nonce))
    };
    let _pays = spend_p2_shrincs(&mut ctx, c1, &pk, ring(pay(2_000)), &mut signer).unwrap();
    let melts = spend_p2_shrincs(&mut ctx, c2, &pk, ring(Conditions::new()), &mut signer).unwrap();

    let theft = attacker_spend(&mut sim, 1, 1_000);
    assert!(submit(&mut sim, &[melts, theft]), "the lifted spend works");
    assert_eq!(attacker_balance(&sim), 1_001);

    // The coin-announcement ring from spend_p2_shrincs_coins doesn't allow it.
    let c3 = sim.new_coin(puzzle_hash, 1_000);
    let c4 = sim.new_coin(puzzle_hash, 1_000);
    let spends =
        spend_p2_shrincs_coins(&mut ctx, &[c3, c4], &pk, pay(2_000), 0, &mut signer).unwrap();
    let theft = attacker_spend(&mut sim, 1, 1_000);
    assert!(!submit(&mut sim, &[spends[1].clone(), theft]));
    assert_eq!(attacker_balance(&sim), 1_001);
}

/// The delegated solution isn't signed, so anyone can replace it (here with a
/// 4 KB junk atom) and the spend stays valid. The quoted conditions ignore
/// it, so no value moves, but the spend's bytes and cost, and the spend
/// bundle's ID, change.
#[test]
fn delegated_solution_is_malleable() {
    let mut sim = Simulator::new();
    let (sk, pk) = key(9);
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);
    let mut signer = new_signer(&sk, &pk);
    let mut ctx = SpendContext::new();
    let c1 = sim.new_coin(puzzle_hash, 1_000);
    let c2 = sim.new_coin(puzzle_hash, 1_000);
    let mut spends =
        spend_p2_shrincs_coins(&mut ctx, &[c1, c2], &pk, pay(2_000), 0, &mut signer).unwrap();
    let original = SpendBundle::new(spends.clone(), BlsSignature::default()).name();

    let mut a = Allocator::new();
    let solution = spends[1].solution.to_clvm(&mut a).unwrap();
    let mut parsed = P2ShrincsSolution::<NodePtr, NodePtr>::from_clvm(&a, solution).unwrap();
    parsed.delegated_solution = a.new_atom(&[0xAB; 4096]).unwrap();
    let solution = parsed.to_clvm(&mut a).unwrap();
    spends[1].solution = Program::from_clvm(&a, solution).unwrap();
    let modified = SpendBundle::new(spends.clone(), BlsSignature::default()).name();
    assert_ne!(original, modified);

    assert!(submit(&mut sim, &spends));
    let paid: u64 = sim
        .unspent_coins(DEST, false)
        .iter()
        .map(|coin| coin.amount)
        .sum();
    assert_eq!(paid, 2_000);
    assert_eq!(attacker_balance(&sim), 0);
}

/// With `ExhaustionPolicy::Error`, a bundle with more coins than counters
/// left fails before signing anything, so no counter is burned; one that
/// fits still signs.
#[test]
fn too_few_counters_fail_before_signing() {
    let (sk, pk) = keygen(&[10; 48], TreeShape::Unbalanced, 2).unwrap();
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);
    let mut signer = new_signer(&sk, &pk).with_policy(ExhaustionPolicy::Error);
    let capacity = signer.remaining_stateful().unwrap();
    assert!(capacity >= 2);
    let mut ctx = SpendContext::new();
    let coins: Vec<Coin> = (0..=capacity)
        .map(|i| Coin::new(Bytes32::new([i as u8 + 1; 32]), puzzle_hash, 1))
        .collect();

    let result = spend_p2_shrincs_coins(&mut ctx, &coins, &pk, pay(capacity + 1), 0, &mut signer);
    assert!(matches!(
        result,
        Err(P2ShrincsError::Shrincs(Error::NotEnoughCounters { needed, remaining }))
            if needed == capacity + 1 && remaining == capacity
    ));
    assert_eq!(signer.store().next_counter().unwrap(), 0);

    let coins = &coins[..capacity as usize];
    let spends =
        spend_p2_shrincs_coins(&mut ctx, coins, &pk, pay(capacity), 0, &mut signer).unwrap();
    assert_eq!(spends.len() as u64, capacity);
    assert_eq!(signer.remaining_stateful().unwrap(), 0);

    // Falling back to stateless signatures, an exhausted signer can sign any
    // number.
    let mut signer = signer.with_policy(ExhaustionPolicy::FallBackToStateless);
    let spends =
        spend_p2_shrincs_coins(&mut ctx, &coins[..2], &pk, pay(2), 0, &mut signer).unwrap();
    assert_eq!(spends.len(), 2);
}

/// More than `MAX_BUNDLE_COINS` coins are refused before signing, and a
/// bundle of `MAX_BUNDLE_COINS` stateless spends (the costliest kind) with a
/// few outputs fits the mempool's per-bundle cost limit.
#[test]
fn bundle_size_is_limited_to_what_the_mempool_accepts() {
    let (sk, pk) = key(11);
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);
    let mut ctx = SpendContext::new();
    let coins: Vec<Coin> = (0..=MAX_BUNDLE_COINS)
        .map(|i| Coin::new(Bytes32::new([i as u8 + 1; 32]), puzzle_hash, 1_000))
        .collect();
    let total = 1_000 * MAX_BUNDLE_COINS as u64;
    let outputs = || {
        (0..4u8).fold(Conditions::new(), |c, i| {
            c.create_coin(Bytes32::new([i; 32]), total / 4 - 25, Memos::None)
        })
    };

    let mut signer = new_signer(&sk, &pk);
    assert!(matches!(
        spend_p2_shrincs_coins(&mut ctx, &coins, &pk, outputs(), 100, &mut signer),
        Err(P2ShrincsError::TooManyCoins { count, max: MAX_BUNDLE_COINS })
            if count == MAX_BUNDLE_COINS + 1
    ));
    assert_eq!(signer.store().next_counter().unwrap(), 0);

    let mut signer = StatelessSigner::new(&sk);
    let coins = &coins[..MAX_BUNDLE_COINS];
    let spends = spend_p2_shrincs_coins(&mut ctx, coins, &pk, outputs(), 100, &mut signer).unwrap();
    let bundle = SpendBundle::new(spends, BlsSignature::default());
    let mut a = Allocator::new();
    let (conditions, _) = run_spendbundle(
        &mut a,
        &bundle,
        MAX_BLOCK_COST,
        MEMPOOL_MODE | ConsensusFlags::LIMITS,
        &TESTNET11_CONSTANTS,
        None,
    )
    .unwrap();
    println!(
        "{MAX_BUNDLE_COINS} stateless spends: cost {} of {MAX_BUNDLE_COST}",
        conditions.cost
    );
    assert!(conditions.cost <= MAX_BUNDLE_COST);
}

/// A `CREATE_COIN` or `RESERVE_FEE` whose amount the balance check can't
/// count (a melt or TAIL condition with amount -113, or a malformed
/// condition built as `Condition::Other`) is refused before signing. A
/// well-formed `CREATE_COIN` built as `Condition::Other` counts as usual.
#[test]
fn uncountable_value_conditions_are_refused() {
    let (sk, pk) = key(12);
    let puzzle_hash = p2_shrincs_puzzle_hash(&pk);
    let mut ctx = SpendContext::new();
    let mut signer = new_signer(&sk, &pk);
    let coin = Coin::new(Bytes32::new([1; 32]), puzzle_hash, 1_000);

    let raw = |ctx: &mut SpendContext, opcode: &[u8], args: &[&[u8]]| {
        let mut list = NodePtr::NIL;
        for arg in args.iter().rev() {
            let atom = ctx.new_atom(arg).unwrap();
            list = ctx.new_pair(atom, list).unwrap();
        }
        let opcode = ctx.new_atom(opcode).unwrap();
        Condition::Other(ctx.new_pair(opcode, list).unwrap())
    };
    let tail = ctx.new_atom(&[1]).unwrap();
    let cases = [
        (pay(1_000).with(MeltSingleton::default()), 1, 51),
        (pay(1_000).with(RunCatTail::new(tail, NodePtr::NIL)), 1, 51),
        // A negative amount, an amount too large for a u64, and a missing one.
        (
            pay(1_000).with(raw(&mut ctx, &[51], &[&DEST.to_bytes(), &[0xFB]])),
            1,
            51,
        ),
        (
            pay(1_000).with(raw(&mut ctx, &[51], &[&DEST.to_bytes(), &[1; 9]])),
            1,
            51,
        ),
        (
            Conditions::new()
                .with(raw(&mut ctx, &[52], &[]))
                .create_coin(DEST, 1_000, Memos::None),
            0,
            52,
        ),
    ];
    for (conditions, index, opcode) in cases {
        assert!(matches!(
            spend_p2_shrincs_coins(&mut ctx, &[coin], &pk, conditions, 0, &mut signer),
            Err(P2ShrincsError::UncheckedValueCondition { index: i, opcode: o })
                if i == index && o == opcode
        ));
    }
    assert_eq!(signer.store().next_counter().unwrap(), 0);

    // A well-formed CREATE_COIN built by hand counts toward the balance.
    let create = raw(&mut ctx, &[51], &[&DEST.to_bytes(), &[0x01, 0xF4]]);
    let conditions = pay(500).with(create);
    let spends =
        spend_p2_shrincs_coins(&mut ctx, &[coin], &pk, conditions, 0, &mut signer).unwrap();
    assert_eq!(spends.len(), 1);
}
