//! Durable stateful-counter management.

use crate::error::{Error, Result};
use crate::keys::{PublicKey, SecretKey};
use crate::signature::Signature;
use crate::{sign_stateful, sign_stateless};

/// A source of stateful counters that never hands out the same value twice.
///
/// # Hazards
///
/// A SHRINCS stateful counter that signs two different `(message, ctx)` pairs
/// can let an attacker forge signatures. The stores here prevent reuse within
/// what they can see, but they cannot detect rollback:
///
/// - Never restore a counter file (or a disk image, VM snapshot or backup that
///   contains one) and keep signing statefully from it. The restored counter
///   may already have been handed out. After restoring a key from backup, sign
///   only statelessly ([`crate::sign_stateless`], or [`StatefulSigner`] with a
///   store whose counter is at the tree's capacity), never reset the counter.
/// - Never copy a key and its counter file to two machines, and never point two
///   stores (or a store and manual [`crate::sign_stateful`] calls) at one key.
/// - Never create a new store for a key that has already signed statefully;
///   [`FileCounterStore::create`](crate::FileCounterStore::create) refuses to replace an existing file, but it
///   cannot know about a file that was deleted.
///
/// A reservation is persisted before the signature is produced, so a crash or
/// failure after reserving burns that counter (it is never handed out again)
/// rather than risking reuse.
pub trait CounterStore {
    /// The public key whose counters this store hands out.
    ///
    /// [`StatefulSigner::new`] refuses a store whose key is not the signer's,
    /// so one key's counters are never used to sign with another key.
    fn public_key(&self) -> PublicKey;

    /// Reserves and returns the next counter.
    ///
    /// Implementations must durably record that the counter is used (advance
    /// the persisted next counter) *before* returning it, so that no crash,
    /// restart or concurrent caller can obtain it again. If the reservation
    /// cannot be made durable, return an error and do not return the counter
    /// later either. Counters are returned in increasing order.
    fn reserve(&mut self) -> Result<u64>;

    /// The counter the next [`reserve`](Self::reserve) would return, without
    /// reserving it.
    fn next_counter(&self) -> Result<u64>;
}

/// An in-memory counter store, for tests only.
///
/// Its state does not survive the process, so a key that signs with it and is
/// later used again (with any store) can reuse a stateful leaf. Never use it
/// for a key that holds or will hold value; use a [`FileCounterStore`](crate::FileCounterStore) or your
/// own durable [`CounterStore`]. It is deliberately not `Clone`: a clone would
/// hand out the same counters again.
#[derive(Debug)]
pub struct MemoryCounterStore {
    public_key: PublicKey,
    next: u64,
}

impl MemoryCounterStore {
    /// A store for `public_key` whose first reservation returns `next`.
    pub fn new(public_key: &PublicKey, next: u64) -> Self {
        Self {
            public_key: *public_key,
            next,
        }
    }
}

impl CounterStore for MemoryCounterStore {
    fn public_key(&self) -> PublicKey {
        self.public_key
    }

    fn reserve(&mut self) -> Result<u64> {
        let counter = self.next;
        self.next = counter.checked_add(1).ok_or(Error::CounterOverflow)?;
        Ok(counter)
    }

    fn next_counter(&self) -> Result<u64> {
        Ok(self.next)
    }
}

/// What [`StatefulSigner`] does once the key's stateful counters are used up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExhaustionPolicy {
    /// Sign statelessly (the reference's behavior).
    #[default]
    FallBackToStateless,
    /// Return [`Error::CounterExhausted`].
    Error,
}

/// Where a signer's stateless signatures get their `opt_rand`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatelessRandomness {
    /// Draw 16 fresh bytes from the operating system for each signature (the
    /// hedged variant). The signature stays secure if the randomness is bad,
    /// and resists fault and side-channel attacks better than deterministic
    /// signing.
    #[default]
    Hedged,
    /// Use no randomness (`opt_rand = None`), so signing the same message
    /// twice gives the same signature.
    Deterministic,
}

impl StatelessRandomness {
    /// The `opt_rand` to pass to [`sign_stateless`] for one signature.
    pub fn opt_rand(self) -> Result<Option<[u8; 16]>> {
        match self {
            Self::Hedged => {
                let mut bytes = [0u8; 16];
                getrandom::fill(&mut bytes).map_err(|err| Error::Randomness(Box::new(err)))?;
                Ok(Some(bytes))
            }
            Self::Deterministic => Ok(None),
        }
    }
}

/// Signs with a secret key and a [`CounterStore`]: each stateful signature
/// first durably reserves its counter, then signs with it.
///
/// Stateless signatures (once the counters run out) are hedged by default;
/// see [`with_stateless_randomness`](Self::with_stateless_randomness).
#[derive(Debug)]
pub struct StatefulSigner<S> {
    secret_key: SecretKey,
    store: S,
    policy: ExhaustionPolicy,
    randomness: StatelessRandomness,
}

impl<S: CounterStore> StatefulSigner<S> {
    /// A signer that falls back to stateless signing when exhausted.
    ///
    /// Fails with [`Error::StoreKeyMismatch`] if `store` belongs to another
    /// public key: two keys sharing one store's counters would leave each
    /// key's own counters untracked.
    pub fn new(secret_key: SecretKey, store: S) -> Result<Self> {
        if store.public_key() != secret_key.public_key() {
            return Err(Error::StoreKeyMismatch);
        }
        Ok(Self {
            secret_key,
            store,
            policy: ExhaustionPolicy::default(),
            randomness: StatelessRandomness::default(),
        })
    }

    /// Sets the exhaustion policy.
    pub fn with_policy(mut self, policy: ExhaustionPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// Sets where stateless signatures get their randomness (hedged by
    /// default).
    pub fn with_stateless_randomness(mut self, randomness: StatelessRandomness) -> Self {
        self.randomness = randomness;
        self
    }

    /// The signer's public key.
    pub fn public_key(&self) -> PublicKey {
        self.secret_key.public_key()
    }

    /// The counter store.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// The number of stateful signatures left.
    pub fn remaining_stateful(&self) -> Result<u64> {
        let capacity = self.secret_key.tree_config().capacity();
        Ok(capacity.saturating_sub(self.store.next_counter()?))
    }

    /// Checks that `signatures` more signatures can be made under the
    /// signer's [`ExhaustionPolicy`], without reserving anything: with
    /// [`ExhaustionPolicy::Error`], fails with [`Error::NotEnoughCounters`]
    /// if fewer stateful counters remain; with
    /// [`ExhaustionPolicy::FallBackToStateless`], always succeeds.
    ///
    /// Call it before a batch of signatures that must all succeed, so that a
    /// shortfall burns no counters. It reads the store once, so another
    /// holder of the store reserving counters in between can still make a
    /// later [`sign`](Self::sign) fail.
    pub fn check_capacity(&self, signatures: u64) -> Result<()> {
        if self.policy == ExhaustionPolicy::FallBackToStateless {
            return Ok(());
        }
        let remaining = self.remaining_stateful()?;
        if signatures > remaining {
            return Err(Error::NotEnoughCounters {
                needed: signatures,
                remaining,
            });
        }
        Ok(())
    }

    /// Signs `message` under `ctx`. Reserves the next counter and signs
    /// statefully while counters remain; afterwards follows the
    /// [`ExhaustionPolicy`], signing statelessly with the signer's
    /// [`StatelessRandomness`].
    pub fn sign(&mut self, message: &[u8], ctx: &[u8]) -> Result<Signature> {
        // Reject a bad context before burning a counter on it.
        if ctx.len() > crate::MAX_CONTEXT_LEN {
            return Err(Error::ContextTooLong(ctx.len()));
        }
        let capacity = self.secret_key.tree_config().capacity();
        let next = self.store.next_counter()?;
        let counter = if next < capacity {
            // Another holder of the store could have advanced it since
            // `next_counter`, so check the reserved value again.
            Some(self.store.reserve()?).filter(|&counter| counter < capacity)
        } else {
            None
        };
        match (counter, self.policy) {
            (Some(counter), _) => sign_stateful(&self.secret_key, message, ctx, counter),
            (None, ExhaustionPolicy::FallBackToStateless) => {
                let opt_rand = self.randomness.opt_rand()?;
                sign_stateless(&self.secret_key, message, ctx, opt_rand)
            }
            (None, ExhaustionPolicy::Error) => Err(Error::CounterExhausted {
                counter: next,
                capacity,
            }),
        }
    }

    /// Consumes the signer, returning the key and store.
    pub fn into_parts(self) -> (SecretKey, S) {
        (self.secret_key, self.store)
    }
}
