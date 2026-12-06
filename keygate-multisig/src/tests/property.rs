//! Seeded property tests for the multisig's quorum discipline.
//!
//! The contract's promise is narrow but load-bearing: nothing it relays happens
//! until `threshold` distinct owners have approved it, an executed proposal
//! never runs twice, and a rotation clears work that the previous owner set
//! approved. Those are properties of a sequence of calls, not of any single
//! call, so the tests below replay random sequences of submissions, approvals,
//! withdrawals, executions, cancellations and outsider attempts against a model
//! of the documented rules.
//!
//! The generator is SplitMix64, as in `keygate-policy`'s property tests: no
//! dependency, and a failure replays from the seed and step printed in the
//! assertion message.

extern crate std;

use super::*;

const OWNERS: usize = 3;

/// Fixed seeds. Every failure message carries the seed and step so it replays.
const SEEDS: [u64; 3] = [0x5EED_0001, 0x5EED_0002, 0x0BAD_C0FFE];
const CASES_PER_SEED: usize = 4;
const STEPS_PER_CASE: usize = 24;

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

    fn chance(&mut self) -> bool {
        self.next_u64() & 1 == 1
    }
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Open,
    Executed,
    Cancelled,
}

/// A proposal as the tests expect the contract to hold it.
struct Spec {
    id: u64,
    value: i128,
    approvals: std::vec::Vec<usize>,
    state: State,
}

/// A deployed n-of-3 multisig plus the model it is checked against.
struct World {
    f: Fixture,
    threshold: u32,
    specs: std::vec::Vec<Spec>,
    next_id: u64,
    seed: u64,
    step: usize,
    quorum_refusals: u32,
}

impl World {
    fn new(threshold: u32) -> World {
        World {
            f: Fixture::new(threshold),
            threshold,
            specs: std::vec::Vec::new(),
            next_id: 1,
            seed: 0,
            step: 0,
            quorum_refusals: 0,
        }
    }

    fn owner(&self, index: usize) -> Address {
        self.f.owners.get(index as u32).unwrap()
    }

    fn spec(&self, id: u64) -> usize {
        self.specs
            .iter()
            .position(|spec| spec.id == id)
            .unwrap_or_else(|| {
                panic!(
                    "seed {:#x} step {}: proposal {id} is not in the model",
                    self.seed, self.step
                )
            })
    }

    fn random_spec(&self, rng: &mut Rng) -> Option<u64> {
        if self.specs.is_empty() {
            None
        } else {
            Some(self.specs[rng.below(self.specs.len())].id)
        }
    }

    /// Submits a `Recorder::record(value)` proposal from `owner`, which the
    /// contract records as the proposer's own approval.
    fn submit(&mut self, owner: usize, value: i128) {
        let func = Symbol::new(&self.f.env, "record");
        let args = self.f.record_args(value);
        let id = self
            .f
            .client()
            .submit(&self.owner(owner), &self.f.recorder, &func, &args);
        assert_eq!(
            id, self.next_id,
            "seed {:#x} step {}: a proposal skipped or reused an id",
            self.seed, self.step
        );
        assert_eq!(
            self.f.client().proposal(&id).unwrap().approvals.len(),
            1,
            "seed {:#x} step {}: the proposer was not recorded as an approval",
            self.seed,
            self.step
        );
        self.specs.push(Spec {
            id,
            value,
            approvals: std::vec![owner],
            state: State::Open,
        });
        self.next_id += 1;
        self.assert_state();
    }

    fn approve(&mut self, owner: usize, id: u64) {
        let index = self.spec(id);
        let state = self.specs[index].state;
        let approvals = self.specs[index].approvals.clone();
        let result = self.f.client().try_approve(&self.owner(owner), &id);
        match state {
            State::Executed => assert!(
                matches!(result, Err(Ok(Error::AlreadyExecuted))),
                "seed {:#x} step {}: an executed proposal accepted an approval",
                self.seed,
                self.step
            ),
            State::Cancelled => assert!(
                matches!(result, Err(Ok(Error::ProposalNotFound))),
                "seed {:#x} step {}: a cancelled proposal accepted an approval",
                self.seed,
                self.step
            ),
            State::Open => {
                if approvals.contains(&owner) {
                    assert!(
                        matches!(result, Err(Ok(Error::DuplicateApproval))),
                        "seed {:#x} step {}: a second approval from the same owner was counted",
                        self.seed,
                        self.step
                    );
                } else {
                    let count = result
                        .unwrap_or_else(|_| {
                            panic!("seed {:#x} step {}: approve failed", self.seed, self.step)
                        })
                        .unwrap_or_else(|_| {
                            panic!("seed {:#x} step {}: approve failed", self.seed, self.step)
                        });
                    assert_eq!(
                        count as usize,
                        approvals.len() + 1,
                        "seed {:#x} step {}: approve reported the wrong approval count",
                        self.seed,
                        self.step
                    );
                    self.specs[index].approvals.push(owner);
                }
            }
        }
        self.assert_state();
    }

    fn unapprove(&mut self, owner: usize, id: u64) {
        let index = self.spec(id);
        let state = self.specs[index].state;
        let approvals = self.specs[index].approvals.clone();
        let result = self.f.client().try_unapprove(&self.owner(owner), &id);
        match state {
            State::Executed => assert!(
                matches!(result, Err(Ok(Error::AlreadyExecuted))),
                "seed {:#x} step {}: an executed proposal accepted an unapproval",
                self.seed,
                self.step
            ),
            State::Cancelled => assert!(
                matches!(result, Err(Ok(Error::ProposalNotFound))),
                "seed {:#x} step {}: a cancelled proposal accepted an unapproval",
                self.seed,
                self.step
            ),
            State::Open => match approvals.iter().position(|approved| *approved == owner) {
                Some(position) => {
                    let count = result
                        .unwrap_or_else(|_| {
                            panic!("seed {:#x} step {}: unapprove failed", self.seed, self.step)
                        })
                        .unwrap_or_else(|_| {
                            panic!("seed {:#x} step {}: unapprove failed", self.seed, self.step)
                        });
                    assert_eq!(count as usize, approvals.len() - 1);
                    self.specs[index].approvals.remove(position);
                }
                None => assert!(
                    matches!(result, Err(Ok(Error::DuplicateApproval))),
                    "seed {:#x} step {}: an owner who never approved withdrew support",
                    self.seed,
                    self.step
                ),
            },
        }
        self.assert_state();
    }

    /// Invariant under test: `execute` relays the call exactly when the open
    /// proposal has reached the threshold, and never otherwise.
    fn execute(&mut self, owner: usize, id: u64) {
        let index = self.spec(id);
        let state = self.specs[index].state;
        let approved = self.specs[index].approvals.len();
        let value = self.specs[index].value;
        let runs = self.f.recorder().count();
        let result = self.f.client().try_execute(&self.owner(owner), &id);

        match state {
            State::Executed => assert!(
                matches!(result, Err(Ok(Error::AlreadyExecuted))),
                "seed {:#x} step {}: an executed proposal ran again",
                self.seed,
                self.step
            ),
            State::Cancelled => assert!(
                matches!(result, Err(Ok(Error::ProposalNotFound))),
                "seed {:#x} step {}: a cancelled proposal executed",
                self.seed,
                self.step
            ),
            State::Open if (approved as u32) < self.threshold => {
                assert!(
                    matches!(result, Err(Ok(Error::QuorumNotMet))),
                    "seed {:#x} step {}: a proposal below quorum ran",
                    self.seed,
                    self.step
                );
                assert_eq!(
                    self.f.recorder().count(),
                    runs,
                    "seed {:#x} step {}: a proposal below quorum had its effect",
                    self.seed,
                    self.step
                );
                self.quorum_refusals += 1;
            }
            State::Open => {
                assert!(
                    result.is_ok(),
                    "seed {:#x} step {}: a proposal with quorum did not run",
                    self.seed,
                    self.step
                );
                assert_eq!(
                    self.f.recorder().count(),
                    runs + 1,
                    "seed {:#x} step {}: execute ran the target the wrong number of times",
                    self.seed,
                    self.step
                );
                assert_eq!(
                    self.f.recorder().last(),
                    Some(value),
                    "seed {:#x} step {}: execute relayed the wrong arguments",
                    self.seed,
                    self.step
                );
                self.specs[index].state = State::Executed;
            }
        }
        self.assert_state();
    }

    fn cancel(&mut self, owner: usize, id: u64) {
        let index = self.spec(id);
        let state = self.specs[index].state;
        let result = self.f.client().try_cancel(&self.owner(owner), &id);
        match state {
            State::Executed => assert!(
                matches!(result, Err(Ok(Error::AlreadyExecuted))),
                "seed {:#x} step {}: an executed proposal was cancelled",
                self.seed,
                self.step
            ),
            State::Cancelled => assert!(
                matches!(result, Err(Ok(Error::ProposalNotFound))),
                "seed {:#x} step {}: a cancelled proposal was cancelled again",
                self.seed,
                self.step
            ),
            State::Open => {
                assert!(
                    result.is_ok(),
                    "seed {:#x} step {}: an open proposal could not be cancelled",
                    self.seed,
                    self.step
                );
                self.specs[index].state = State::Cancelled;
            }
        }
        self.assert_state();
    }

    /// A non-owner is refused by every entry point and changes nothing.
    fn outsider_attempt(&mut self, rng: &mut Rng) {
        let target = self.random_spec(rng);
        let outsider = self.f.outsider.clone();
        match target {
            None => {
                let func = Symbol::new(&self.f.env, "record");
                let args = self.f.record_args(1);
                let refused = self
                    .f
                    .client()
                    .try_submit(&outsider, &self.f.recorder, &func, &args);
                assert!(
                    matches!(refused, Err(Ok(Error::NotAnOwner))),
                    "seed {:#x} step {}: an outsider submitted a proposal",
                    self.seed,
                    self.step
                );
            }
            Some(id) => match rng.below(3) {
                0 => assert!(
                    matches!(
                        self.f.client().try_approve(&outsider, &id),
                        Err(Ok(Error::NotAnOwner))
                    ),
                    "seed {:#x} step {}: an outsider approved a proposal",
                    self.seed,
                    self.step
                ),
                1 => assert!(
                    matches!(
                        self.f.client().try_unapprove(&outsider, &id),
                        Err(Ok(Error::NotAnOwner))
                    ),
                    "seed {:#x} step {}: an outsider withdrew an approval",
                    self.seed,
                    self.step
                ),
                _ => assert!(
                    matches!(
                        self.f.client().try_execute(&outsider, &id),
                        Err(Ok(Error::NotAnOwner))
                    ),
                    "seed {:#x} step {}: an outsider executed a proposal",
                    self.seed,
                    self.step
                ),
            },
        }
        self.assert_state();
    }

    /// The pending set, the stored proposals, the approvals and the target's
    /// side effects all have to agree with the model.
    fn assert_state(&self) {
        let live = self.f.client().live_ids();
        let open: std::vec::Vec<u64> = self
            .specs
            .iter()
            .filter(|spec| spec.state == State::Open)
            .map(|spec| spec.id)
            .collect();
        assert_eq!(
            live.len() as usize,
            open.len(),
            "seed {:#x} step {}: live_ids disagrees with the model",
            self.seed,
            self.step
        );
        for (index, id) in open.iter().enumerate() {
            assert_eq!(
                live.get(index as u32).unwrap(),
                *id,
                "seed {:#x} step {}: live_ids is out of submission order",
                self.seed,
                self.step
            );
        }

        for spec in self.specs.iter() {
            match spec.state {
                State::Cancelled => assert!(
                    self.f.client().proposal(&spec.id).is_none(),
                    "seed {:#x} step {}: a cancelled proposal is still readable",
                    self.seed,
                    self.step
                ),
                State::Open | State::Executed => {
                    let proposal = self.f.client().proposal(&spec.id).unwrap_or_else(|| {
                        panic!(
                            "seed {:#x} step {}: proposal {} vanished",
                            self.seed, self.step, spec.id
                        )
                    });
                    assert_eq!(
                        proposal.executed,
                        spec.state == State::Executed,
                        "seed {:#x} step {}: the executed flag disagrees with the model",
                        self.seed,
                        self.step
                    );
                    let approvals = self.f.client().approvals(&spec.id);
                    assert_eq!(
                        approvals.len() as usize,
                        spec.approvals.len(),
                        "seed {:#x} step {}: the approval set drifted from the model",
                        self.seed,
                        self.step
                    );
                    for (index, owner) in spec.approvals.iter().enumerate() {
                        assert_eq!(
                            approvals.get(index as u32).unwrap(),
                            self.owner(*owner),
                            "seed {:#x} step {}: approvals are out of order",
                            self.seed,
                            self.step
                        );
                    }
                }
            }
        }

        let executed = self
            .specs
            .iter()
            .filter(|spec| spec.state == State::Executed)
            .count();
        assert_eq!(
            self.f.recorder().count() as usize,
            executed,
            "seed {:#x} step {}: the target ran a different number of times than proposals executed",
            self.seed,
            self.step
        );
        assert_eq!(
            self.f.client().threshold(),
            self.threshold,
            "seed {:#x} step {}: the threshold moved",
            self.seed,
            self.step
        );
        assert_eq!(self.f.client().owners().len() as usize, OWNERS);
    }
}

/// Invariant: a relayed call happens exactly once, only at quorum, and the
/// approval set is a set of owners — no duplicate count, no outsider vote, and
/// no second run of an executed proposal.
#[test]
fn random_proposal_churn_respects_the_threshold() {
    let mut executions = 0;
    let mut refusals = 0;
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        let mut step = 0;
        for _ in 0..CASES_PER_SEED {
            let threshold = 1 + rng.below(OWNERS) as u32;
            let mut world = World::new(threshold);
            world.seed = seed;
            for _ in 0..STEPS_PER_CASE {
                world.step = step;
                step += 1;
                let owner = rng.below(OWNERS);
                match rng.below(12) {
                    0..=3 => {
                        let value = rng.below(90) as i128;
                        world.submit(owner, value);
                    }
                    4..=6 => {
                        if let Some(id) = world.random_spec(&mut rng) {
                            world.approve(owner, id);
                        }
                    }
                    7 => {
                        if let Some(id) = world.random_spec(&mut rng) {
                            world.unapprove(owner, id);
                        }
                    }
                    8..=9 => {
                        if let Some(id) = world.random_spec(&mut rng) {
                            world.execute(owner, id);
                        }
                    }
                    10 => {
                        if let Some(id) = world.random_spec(&mut rng) {
                            world.cancel(owner, id);
                        }
                    }
                    _ => world.outsider_attempt(&mut rng),
                }
            }
            executions += world
                .specs
                .iter()
                .filter(|spec| spec.state == State::Executed)
                .count();
            refusals += world.quorum_refusals as usize;
        }
    }
    // A churn that never reaches quorum, or never falls short of it, would
    // leave the gate itself untested.
    assert!(
        executions > 0,
        "the generator never executed a proposal, so the relay went untested"
    );
    assert!(
        refusals > 0,
        "the generator never fell short of quorum, so the gate went untested"
    );
}

/// Invariant: the owner set is always legal — non-empty, no duplicates, and a
/// threshold between 1 and the owner count — and a rotation clears every
/// proposal the previous owner set left open, because those approvals no longer
/// mean anything.
#[test]
fn random_legal_rotations_keep_the_owner_set_valid() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        for step in 0..CASES_PER_SEED {
            let f = Fixture::new(2);
            let extra_a = Address::generate(&f.env);
            let extra_b = Address::generate(&f.env);
            let candidates = [f.a.clone(), f.b.clone(), f.c.clone(), extra_a, extra_b];

            // A random non-empty subset, and a threshold the subset can meet.
            let mut chosen: std::vec::Vec<usize> = std::vec::Vec::new();
            for (index, _) in candidates.iter().enumerate() {
                if rng.chance() {
                    chosen.push(index);
                }
            }
            if chosen.is_empty() {
                chosen.push(rng.below(candidates.len()));
            }
            let threshold = 1 + rng.below(chosen.len()) as u32;

            // Work the old owner set left open: the rotation must clear it.
            let pending = f.submit_record(&f.a, 7);
            f.client().approve(&f.b, &pending);

            let mut next = Vec::new(&f.env);
            for &index in chosen.iter() {
                next.push_back(candidates[index].clone());
            }
            let mut args = Vec::new(&f.env);
            args.push_back(next.clone().into_val(&f.env));
            args.push_back(threshold.into_val(&f.env));
            let id =
                f.client()
                    .submit(&f.a, &f.multisig, &Symbol::new(&f.env, "set_owners"), &args);
            f.client().approve(&f.b, &id);
            f.client().execute(&f.a, &id);

            let owners = f.client().owners();
            assert_eq!(
                owners.len() as usize,
                chosen.len(),
                "seed {:#x} step {}: the rotation changed the owner count",
                seed,
                step
            );
            for (index, &candidate) in chosen.iter().enumerate() {
                assert_eq!(
                    owners.get(index as u32).unwrap(),
                    candidates[candidate],
                    "seed {:#x} step {}: the owner set is out of order",
                    seed,
                    step
                );
            }
            assert_eq!(
                f.client().threshold(),
                threshold,
                "seed {:#x} step {}: the rotation stored another threshold",
                seed,
                step
            );
            for (index, candidate) in candidates.iter().enumerate() {
                assert_eq!(
                    f.client().is_owner(candidate),
                    chosen.contains(&index),
                    "seed {:#x} step {}: membership disagrees with the rotation",
                    seed,
                    step
                );
            }

            // Approvals from the old set cannot carry into the new one.
            assert_eq!(
                f.client().live_ids().len(),
                0,
                "seed {:#x} step {}: a rotation left open work behind",
                seed,
                step
            );
            assert!(
                f.client().proposal(&pending).is_none(),
                "seed {:#x} step {}: a pre-rotation proposal survived",
                seed,
                step
            );
            assert!(
                f.client().proposal(&id).unwrap().executed,
                "seed {:#x} step {}: the rotation proposal was not marked executed",
                seed,
                step
            );

            // Authority moved with the owner set: removed owners are refused,
            // the new ones can act.
            let func = Symbol::new(&f.env, "record");
            for (index, candidate) in candidates.iter().enumerate() {
                let args = f.record_args(1);
                let submitted = f.client().try_submit(candidate, &f.recorder, &func, &args);
                if chosen.contains(&index) {
                    let id = submitted
                        .unwrap_or_else(|_| {
                            panic!(
                                "seed {:#x} step {}: a new owner could not submit",
                                seed, step
                            )
                        })
                        .unwrap_or_else(|_| {
                            panic!(
                                "seed {:#x} step {}: a new owner could not submit",
                                seed, step
                            )
                        });
                    f.client().cancel(candidate, &id);
                } else {
                    assert!(
                        matches!(submitted, Err(Ok(Error::NotAnOwner))),
                        "seed {:#x} step {}: a removed owner still holds authority",
                        seed,
                        step
                    );
                }
            }
            assert_eq!(f.client().live_ids().len(), 0);
        }
    }
}

/// Invariant: an illegal owner set is refused with the same error whichever
/// path submits it, and a refused rotation changes nothing — not the owner set,
/// not the threshold, not the proposal that was rejected, and not unrelated
/// open work.
#[test]
fn illegal_owner_sets_are_refused_and_change_nothing() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        for step in 0..CASES_PER_SEED {
            let f = Fixture::new(2);
            let pending = f.submit_record(&f.a, 7);
            f.client().approve(&f.b, &pending);

            let (owners, threshold, expected): (Vec<Address>, u32, Error) = match rng.below(4) {
                0 => (Vec::new(&f.env), 1, Error::EmptyOwners),
                1 => {
                    let mut list = Vec::new(&f.env);
                    list.push_back(f.b.clone());
                    list.push_back(f.b.clone());
                    (list, 2, Error::DuplicateOwner)
                }
                2 => {
                    let mut list = Vec::new(&f.env);
                    list.push_back(f.b.clone());
                    list.push_back(f.c.clone());
                    (list, 0, Error::InvalidThreshold)
                }
                _ => {
                    let mut list = Vec::new(&f.env);
                    list.push_back(f.b.clone());
                    list.push_back(f.c.clone());
                    (list, 3, Error::InvalidThreshold)
                }
            };

            let id = f.submit_rotation(&owners, threshold);
            assert_eq!(
                f.client().try_execute(&f.a, &id),
                Err(Ok(expected)),
                "seed {:#x} step {}: an illegal owner set was reported with the wrong error",
                seed,
                step
            );
            assert_eq!(
                f.client().owners(),
                f.owners,
                "seed {:#x} step {}: a refused rotation changed the owners",
                seed,
                step
            );
            assert_eq!(
                f.client().threshold(),
                2,
                "seed {:#x} step {}: a refused rotation changed the threshold",
                seed,
                step
            );
            assert!(
                !f.client().proposal(&id).unwrap().executed,
                "seed {:#x} step {}: a refused rotation was marked executed",
                seed,
                step
            );
            assert!(f.client().live_ids().contains(id));
            assert_eq!(
                f.client().proposal(&pending).unwrap().approvals.len(),
                2,
                "seed {:#x} step {}: a refused rotation touched unrelated work",
                seed,
                step
            );
        }
    }
}
