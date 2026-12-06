//! Seeded property tests for the registry's grant lifecycle.
//!
//! Each entry point is a small state transition, but what the registry
//! *guarantees* is a property of their combination: which triples answer
//! `true`, which ids stay in `live_ids`, and what re-issuing or expiring a
//! grant does to both. The tests below drive a pseudo-random sequence of
//! issues, revocations, checks and clock jumps from a fixed seed against a
//! model of the documented rules, so any interleaving is covered rather than
//! the handful a hand-written test would list.
//!
//! The generator is SplitMix64, as in `keygate-policy`'s property tests: no
//! dependency, and a failure replays from the seed and step printed in the
//! assertion message.
//!
//! Resources deliberately share prefixes (`vault`, `vault:main`, `reports`), so
//! a lookup that matched loosely would fail here even though it passed a set of
//! unrelated names.

extern crate std;

use super::*;

const RESOURCES: [&str; 3] = ["vault", "vault:main", "reports"];
const ACTIONS: [&str; 2] = ["withdraw", "read"];
const HOLDERS: usize = 3;

/// Fixed seeds. Every failure message carries the seed and step so it replays.
const SEEDS: [u64; 3] = [0x5EED_0001, 0x5EED_0002, 0x0BAD_C0FFE];
const CASES_PER_SEED: usize = 4;
const STEPS_PER_CASE: usize = 40;

/// `(resource index, action index, holder index)`.
type Triple = (usize, usize, usize);

/// A deterministic SplitMix64 generator, so the tests stay dependency-free.
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }
}

fn random_triple(rng: &mut Rng) -> Triple {
    (
        rng.below(RESOURCES.len()),
        rng.below(ACTIONS.len()),
        rng.below(HOLDERS),
    )
}

/// One grant as the tests expect the store to hold it. An entry outlives its
/// expiry until a `check` prunes it, which is what makes `revoke` on a stale
/// record succeed and `grant` on it return `None`.
struct LiveGrant {
    resource: usize,
    action: usize,
    holder: usize,
    id: u64,
    expires_at: u64,
}

/// A deployed registry plus the model it is checked against.
struct World {
    f: Fixture,
    holders: [Address; HOLDERS],
    live: std::vec::Vec<LiveGrant>,
    next_id: u64,
    seed: u64,
    step: usize,
    renewals: u32,
    revoked: u32,
}

impl World {
    fn new() -> World {
        let f = Fixture::new(1_000);
        let third = Address::generate(&f.env);
        let holders = [f.holder.clone(), f.other.clone(), third];
        World {
            f,
            holders,
            live: std::vec::Vec::new(),
            next_id: 1,
            seed: 0,
            step: 0,
            renewals: 0,
            revoked: 0,
        }
    }

    fn now(&self) -> u64 {
        self.f.env.ledger().timestamp()
    }

    fn resource(&self, index: usize) -> String {
        String::from_str(&self.f.env, RESOURCES[index])
    }

    fn action(&self, index: usize) -> String {
        String::from_str(&self.f.env, ACTIONS[index])
    }

    fn holder(&self, index: usize) -> Address {
        self.holders[index].clone()
    }

    fn position(&self, (resource, action, holder): Triple) -> Option<usize> {
        self.live.iter().position(|entry| {
            entry.resource == resource && entry.action == action && entry.holder == holder
        })
    }

    fn advance(&self, seconds: u64) {
        self.f.env.ledger().set_timestamp(self.now() + seconds);
        self.assert_state();
    }

    /// Issues through the contract and checks the answer and the store against
    /// the model: a new triple takes the next id, a re-issued one keeps its id
    /// and only moves its expiry.
    fn issue(&mut self, triple: Triple, ttl: u64) {
        let (resource, action, holder) = triple;
        let now = self.now();
        let got = self.f.client().issue(
            &self.resource(resource),
            &self.action(action),
            &self.holder(holder),
            &ttl,
        );

        let existing = self.position(triple);
        let expected_id = match existing {
            Some(index) => self.live[index].id,
            None => self.next_id,
        };
        assert_eq!(
            got.id, expected_id,
            "seed {:#x} step {}: issue took the wrong id",
            self.seed, self.step
        );
        assert_eq!(
            got.resource,
            self.resource(resource),
            "seed {:#x} step {}: issue returned another resource",
            self.seed,
            self.step
        );
        assert_eq!(got.action, self.action(action));
        assert_eq!(got.holder, self.holder(holder));
        assert_eq!(
            got.issuer, self.f.admin,
            "seed {:#x} step {}: the grant was not issued by the admin",
            self.seed, self.step
        );
        assert_eq!(
            got.expires_at,
            now + ttl,
            "seed {:#x} step {}: the expiry is not now + ttl",
            self.seed,
            self.step
        );

        match existing {
            Some(index) => {
                self.live[index].expires_at = now + ttl;
                self.renewals += 1;
            }
            None => {
                self.live.push(LiveGrant {
                    resource,
                    action,
                    holder,
                    id: got.id,
                    expires_at: now + ttl,
                });
                self.next_id += 1;
            }
        }
        self.assert_state();
    }

    /// Revokes through the contract. A triple with a record — even one past its
    /// expiry that `check` has not pruned — must hand back that record's id;
    /// an absent triple must be refused.
    fn revoke(&mut self, triple: Triple) {
        let (resource, action, holder) = triple;
        match self.position(triple) {
            Some(index) => {
                let expected = self.live[index].id;
                let got = self.f.client().revoke(
                    &self.resource(resource),
                    &self.action(action),
                    &self.holder(holder),
                );
                assert_eq!(
                    got, expected,
                    "seed {:#x} step {}: revoke returned the wrong id",
                    self.seed, self.step
                );
                self.live.remove(index);
                self.revoked += 1;
            }
            None => {
                let got = self.f.client().try_revoke(
                    &self.resource(resource),
                    &self.action(action),
                    &self.holder(holder),
                );
                assert_eq!(
                    got,
                    Err(Ok(Error::GrantNotFound)),
                    "seed {:#x} step {}: revoking an absent grant was accepted",
                    self.seed,
                    self.step
                );
            }
        }
        self.assert_state();
    }

    /// Checks through the contract, applying the documented pruning to the
    /// model first, and requires the answer to agree.
    fn check(&mut self, triple: Triple) -> bool {
        let (resource, action, holder) = triple;
        let expected = match self.position(triple) {
            Some(index) => {
                if self.live[index].expires_at <= self.now() {
                    self.live.remove(index);
                    false
                } else {
                    true
                }
            }
            None => false,
        };
        let got = self.f.client().check(
            &self.resource(resource),
            &self.action(action),
            &self.holder(holder),
        );
        assert_eq!(
            got, expected,
            "seed {:#x} step {}: check disagreed with the model",
            self.seed, self.step
        );
        self.assert_state();
        got
    }

    /// Every read the registry offers has to agree with the model: the live set
    /// holds exactly the recorded ids in issue order, each id resolves to its
    /// grant while unexpired, a phantom triple resolves to nothing, and each
    /// holder's listing is their own unexpired grants.
    fn assert_state(&self) {
        let now = self.now();
        let ids = self.f.client().live_ids();
        assert_eq!(
            ids.len() as usize,
            self.live.len(),
            "seed {:#x} step {}: live_ids disagrees with the model",
            self.seed,
            self.step
        );
        for (index, entry) in self.live.iter().enumerate() {
            assert_eq!(
                ids.get(index as u32).unwrap(),
                entry.id,
                "seed {:#x} step {}: live_ids is out of issue order",
                self.seed,
                self.step
            );
            if index > 0 {
                assert!(
                    self.live[index - 1].id < entry.id,
                    "seed {:#x} step {}: live ids are not ascending",
                    self.seed,
                    self.step
                );
            }
        }

        for resource in 0..RESOURCES.len() {
            for action in 0..ACTIONS.len() {
                for holder in 0..HOLDERS {
                    let triple = (resource, action, holder);
                    let got = self.f.client().grant(
                        &self.resource(resource),
                        &self.action(action),
                        &self.holder(holder),
                    );
                    match self.position(triple) {
                        Some(index) => {
                            let entry = &self.live[index];
                            if entry.expires_at > now {
                                let grant = got.unwrap_or_else(|| {
                                    panic!(
                                        "seed {:#x} step {}: a live grant does not resolve",
                                        self.seed, self.step
                                    )
                                });
                                assert_eq!(
                                    grant.id, entry.id,
                                    "seed {:#x} step {}: grant returned another record",
                                    self.seed, self.step
                                );
                                assert_eq!(grant.expires_at, entry.expires_at);
                            } else {
                                assert!(
                                    got.is_none(),
                                    "seed {:#x} step {}: an expired grant still resolves",
                                    self.seed,
                                    self.step
                                );
                            }
                        }
                        None => assert!(
                            got.is_none(),
                            "seed {:#x} step {}: a phantom triple resolves",
                            self.seed,
                            self.step
                        ),
                    }
                }
            }
        }

        for holder in 0..HOLDERS {
            let listed = self.f.client().grants_of(&self.holder(holder));
            let expected: std::vec::Vec<u64> = self
                .live
                .iter()
                .filter(|entry| entry.holder == holder && entry.expires_at > now)
                .map(|entry| entry.id)
                .collect();
            assert_eq!(
                listed.len() as usize,
                expected.len(),
                "seed {:#x} step {}: grants_of disagrees with the model",
                self.seed,
                self.step
            );
            for (index, id) in expected.iter().enumerate() {
                assert_eq!(
                    listed.get(index as u32).unwrap().id,
                    *id,
                    "seed {:#x} step {}: grants_of is out of issue order",
                    self.seed,
                    self.step
                );
            }
        }
    }
}

/// Invariant: `live_ids`, `grant`, `grants_of` and `check` all describe one
/// store, and that store is what issue/revoke/expiry say it should be, under
/// any interleaving of writes, reads and clock movement.
#[test]
fn random_grant_churn_matches_the_documented_state() {
    let mut renewals = 0;
    let mut revocations = 0;
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        let mut step = 0;
        for _ in 0..CASES_PER_SEED {
            let mut world = World::new();
            world.seed = seed;
            for _ in 0..STEPS_PER_CASE {
                world.step = step;
                step += 1;
                match rng.below(10) {
                    0..=3 => {
                        let ttl = 1 + rng.below(900) as u64;
                        world.issue(random_triple(&mut rng), ttl);
                    }
                    4..=5 => world.revoke(random_triple(&mut rng)),
                    6..=7 => {
                        world.check(random_triple(&mut rng));
                    }
                    _ => world.advance(1 + rng.below(400) as u64),
                }
            }
            renewals += world.renewals;
            revocations += world.revoked;
        }
    }
    // A sequence that never re-issues or revokes a live grant would test
    // nothing but fresh inserts, so the generator has to reach both.
    assert!(
        renewals > 0,
        "the generator never re-issued a live grant, so renewal went untested"
    );
    assert!(
        revocations > 0,
        "the generator never revoked a live grant, so revocation went untested"
    );
}

/// Invariant: a grant is valid strictly before `expires_at`. Checked on the
/// boundary itself, where an off-by-one either grants one second too many or
/// denies one too few, and the entry is pruned rather than left behind.
#[test]
fn expiry_is_exclusive_at_the_boundary_and_prunes_the_entry() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        let mut step = 0;
        for _ in 0..CASES_PER_SEED {
            let mut world = World::new();
            world.seed = seed;

            let triple = random_triple(&mut rng);
            let ttl = 1 + rng.below(900) as u64;
            world.issue(triple, ttl);

            world.step = step;
            step += 1;
            world.advance(ttl - 1);
            assert!(
                world.check(triple),
                "seed {seed:#x}: a grant expired one second early"
            );

            world.step = step;
            step += 1;
            world.advance(1);
            // `check` prunes the entry and then asserts the state, so the
            // pruned grant is already required to be gone here.
            assert!(
                !world.check(triple),
                "seed {seed:#x}: a grant outlived its expiry"
            );
        }
    }
}

/// Invariant: `require_access` is `check` plus a signature. Whenever one
/// accepts a caller the other must too — a divergence would let a contract
/// gate on a weaker question than the one the docs promise.
#[test]
fn require_access_answers_exactly_like_check() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        let mut step = 0;
        for _ in 0..CASES_PER_SEED {
            let mut world = World::new();
            world.seed = seed;

            for _ in 0..(2 + rng.below(4)) {
                let triple = random_triple(&mut rng);
                let ttl = 1 + rng.below(600) as u64;
                world.issue(triple, ttl);
            }

            for _ in 0..STEPS_PER_CASE {
                world.step = step;
                step += 1;
                if rng.below(3) == 0 {
                    world.advance(1 + rng.below(300) as u64);
                }

                let (resource, action, holder) = random_triple(&mut rng);
                let checked = world.check((resource, action, holder));
                let authorized = world
                    .f
                    .client()
                    .try_require_access(
                        &world.holder(holder),
                        &world.resource(resource),
                        &world.action(action),
                    )
                    .is_ok();
                assert_eq!(
                    authorized, checked,
                    "seed {:#x} step {}: require_access and check disagreed",
                    world.seed, world.step
                );
            }
        }
    }
}

/// Invariant: pausing freezes issuance and revocation and nothing else. While
/// the flag is set every write is refused with `Paused` and changes no state,
/// and checks keep answering from the frozen registry.
#[test]
fn a_paused_registry_refuses_writes_and_keeps_answering() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        let mut step = 0;
        for _ in 0..CASES_PER_SEED {
            let mut world = World::new();
            world.seed = seed;

            for _ in 0..(1 + rng.below(4)) {
                let triple = random_triple(&mut rng);
                let ttl = 1 + rng.below(600) as u64;
                world.issue(triple, ttl);
            }

            world.f.client().pause();
            assert!(world.f.client().paused());

            for _ in 0..STEPS_PER_CASE {
                world.step = step;
                step += 1;
                let (resource, action, holder) = random_triple(&mut rng);
                match rng.below(4) {
                    0 => {
                        let ttl = 1 + rng.below(600) as u64;
                        let refused = world.f.client().try_issue(
                            &world.resource(resource),
                            &world.action(action),
                            &world.holder(holder),
                            &ttl,
                        );
                        assert!(
                            matches!(refused, Err(Ok(Error::Paused))),
                            "seed {:#x} step {}: issue was accepted while paused",
                            world.seed,
                            world.step
                        );
                    }
                    1 => {
                        let refused = world.f.client().try_revoke(
                            &world.resource(resource),
                            &world.action(action),
                            &world.holder(holder),
                        );
                        assert_eq!(
                            refused,
                            Err(Ok(Error::Paused)),
                            "seed {:#x} step {}: revoke was accepted while paused",
                            world.seed,
                            world.step
                        );
                    }
                    _ => {
                        world.check((resource, action, holder));
                    }
                }
                world.assert_state();
            }

            world.f.client().unpause();
            assert!(!world.f.client().paused());
            let triple = random_triple(&mut rng);
            let ttl = 1 + rng.below(600) as u64;
            world.issue(triple, ttl);
        }
    }
}
