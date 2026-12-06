//! Seeded property tests for `evaluate` and the rule storage behind it.
//!
//! `evaluate` is the decision point for the whole system, and a rule set is
//! combinatorial: overlapping resources, an overwritten effect and a
//! configurable default all interact. Enumerating those combinations by hand is
//! exactly the kind of coverage that misses the odd one, so the cases below
//! build a pseudo-random policy from a fixed seed and assert invariants that
//! have to hold for every combination.
//!
//! The generator is a dozen lines of SplitMix64 rather than a fuzzing crate.
//! This repository has no dependencies outside `soroban-sdk`, the invariants
//! are cheap to state, and a seeded generator replays any failure from the seed
//! and case index printed in the assertion message, under plain `cargo test`.
//! Nothing here reads the clock or an address, so a seed always builds the same
//! policy.
//!
//! Resources deliberately share prefixes (`vault`, `vault:main`, `vault:ops`):
//! a lookup that matched loosely would pass a set of unrelated names but fail
//! here.

// The crate is `no_std`; the test harness is not, and these tests collect
// snapshots into `std` vectors.
extern crate std;

use super::*;
use soroban_sdk::testutils::Events as _;

const RESOURCES: [&str; 4] = ["vault", "vault:main", "vault:ops", "reports"];
const ACTIONS: [&str; 3] = ["withdraw", "deposit", "read"];
const HOLDERS: usize = 3;

/// Fixed seeds. Every failure message carries the seed and case so it replays.
const SEEDS: [u64; 3] = [0x5EED_0001, 0x5EED_0002, 0x0BAD_C0FFE];
const CASES_PER_SEED: usize = 6;
const REQUESTS_PER_CASE: usize = 12;

/// `(resource index, action index, holder index)`.
type Request = (usize, usize, usize);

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

fn resource(env: &Env, index: usize) -> String {
    String::from_str(env, RESOURCES[index])
}

fn action(env: &Env, index: usize) -> String {
    String::from_str(env, ACTIONS[index])
}

fn random_triple(rng: &mut Rng) -> (usize, usize) {
    (rng.below(RESOURCES.len()), rng.below(ACTIONS.len()))
}

fn random_request(rng: &mut Rng) -> Request {
    let (r, a) = random_triple(rng);
    (r, a, rng.below(HOLDERS))
}

fn random_effect(rng: &mut Rng) -> Effect {
    if rng.chance() {
        Effect::Allow
    } else {
        Effect::Deny
    }
}

/// A fixture plus random grants and random rules, and the holders requests can
/// be made for.
struct RandomPolicy {
    f: Fixture,
    holders: [Address; HOLDERS],
}

impl RandomPolicy {
    /// Builds a policy from `rng`: roughly half of the `(resource, action,
    /// holder)` triples get a live grant, then up to ten rule writes land on
    /// random triples (so later writes sometimes overwrite earlier ones), and
    /// the default effect is set as asked.
    fn generate(rng: &mut Rng, default: Effect) -> RandomPolicy {
        let f = Fixture::new(1_000);
        let holders = [f.holder.clone(), f.other.clone(), Address::generate(&f.env)];

        for holder in holders.iter() {
            for resource_name in RESOURCES.iter() {
                for action_name in ACTIONS.iter() {
                    if rng.chance() {
                        f.registry_client().issue(
                            &String::from_str(&f.env, resource_name),
                            &String::from_str(&f.env, action_name),
                            holder,
                            &3_600,
                        );
                    }
                }
            }
        }

        for _ in 0..rng.below(11) {
            let (r, a) = random_triple(rng);
            let effect = random_effect(rng);
            f.policy_client()
                .set_rule(&resource(&f.env, r), &action(&f.env, a), &effect);
        }
        f.policy_client().set_default_effect(&default);

        RandomPolicy { f, holders }
    }

    fn resource_of(&self, r: usize) -> String {
        resource(&self.f.env, r)
    }

    fn action_of(&self, a: usize) -> String {
        action(&self.f.env, a)
    }

    fn has_rule(&self, (r, a, _): Request) -> bool {
        self.f
            .policy_client()
            .rule(&self.resource_of(r), &self.action_of(a))
            .is_some()
    }

    /// The effect that decides this request: its own rule if it has one, the
    /// configured default otherwise.
    fn effective_effect(&self, (r, a, _): Request) -> Effect {
        match self
            .f
            .policy_client()
            .rule(&self.resource_of(r), &self.action_of(a))
        {
            Some(rule) => rule.effect,
            None => self.f.policy_client().default_effect(),
        }
    }

    /// Whether the registry would grant the holder the exact capability.
    fn capability(&self, (r, a, h): Request) -> bool {
        self.f
            .registry_client()
            .check(&self.resource_of(r), &self.action_of(a), &self.holders[h])
    }

    /// The answer the documented rules require: `Allow` from the matching rule
    /// (or the default) is still conditional on a live capability.
    fn expected(&self, request: Request) -> bool {
        self.effective_effect(request) == Effect::Allow && self.capability(request)
    }

    fn evaluate(&self, (r, a, h): Request) -> bool {
        self.f
            .policy_client()
            .evaluate(&self.resource_of(r), &self.action_of(a), &self.holders[h])
    }
}

/// A rule as the listing exposes it, in a form that can be compared without
/// requiring `Rule` itself to implement `PartialEq`.
type ListedRule = (u64, String, String, Effect);

fn listed(f: &Fixture) -> std::vec::Vec<ListedRule> {
    let mut out = std::vec::Vec::new();
    for rule in f.policy_client().rules().iter() {
        out.push((rule.id, rule.resource, rule.action, rule.effect));
    }
    out
}

/// Invariant 1: with no matching rule, the configured default decides. A
/// `Deny` default denies even when the registry would allow, and evaluating
/// publishes nothing.
#[test]
fn no_matching_rule_yields_the_configured_default() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        for case in 0..CASES_PER_SEED {
            // Alternate the configured default so the no-rule answer is tested
            // against both closed and open policies.
            let default = if case % 2 == 0 {
                Effect::Deny
            } else {
                Effect::Allow
            };
            let world = RandomPolicy::generate(&mut rng, default);

            for _ in 0..REQUESTS_PER_CASE {
                let request = random_request(&mut rng);
                if world.has_rule(request) {
                    continue;
                }
                let got = world.evaluate(request);
                // The test host keeps only the events of the most recent
                // top-level call, so it must be read before any other
                // contract call; an empty list right after `evaluate` means
                // the read path published nothing.
                let events = world.f.env.events().all().len();

                assert_eq!(
                    got,
                    default == Effect::Allow && world.capability(request),
                    "seed {seed:#x} case {case}: no-rule request {request:?} ignored the default"
                );
                assert_eq!(
                    events, 0,
                    "seed {seed:#x} case {case}: evaluate published an event"
                );
            }
        }
    }
}

/// Invariant 2: an `Allow` is only ever returned for the exact `(resource,
/// action)` with an allow rule (or an allow default) *and* a live capability
/// for that holder.
#[test]
fn an_allow_requires_the_exact_rule_and_capability() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        for case in 0..CASES_PER_SEED {
            let default = random_effect(&mut rng);
            let world = RandomPolicy::generate(&mut rng, default);

            for _ in 0..REQUESTS_PER_CASE {
                let request = random_request(&mut rng);
                let got = world.evaluate(request);

                assert_eq!(
                    got,
                    world.expected(request),
                    "seed {seed:#x} case {case}: {request:?} disagreed with the documented answer"
                );
                if !got {
                    continue;
                }

                // An Allow is attributable: it needs a reason to be allow at
                // all, and a capability the policy cannot invent.
                assert_eq!(
                    world.effective_effect(request),
                    Effect::Allow,
                    "seed {seed:#x} case {case}: {request:?} was allowed without an allow effect"
                );
                assert!(
                    world.capability(request),
                    "seed {seed:#x} case {case}: {request:?} was allowed without a capability"
                );

                // ... and the allow does not bleed into a neighbouring triple.
                let (r, a, h) = request;
                let neighbour = (r, (a + 1) % ACTIONS.len(), h);
                if world.effective_effect(neighbour) == Effect::Deny {
                    assert!(
                        !world.evaluate(neighbour),
                        "seed {seed:#x} case {case}: allow for {request:?} leaked to {neighbour:?}"
                    );
                }
            }
        }
    }
}

/// Invariant 3a: writing or removing one rule never changes the answer for a
/// request on another `(resource, action)`.
#[test]
fn changing_one_rule_does_not_change_other_requests() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        for case in 0..CASES_PER_SEED {
            let default = random_effect(&mut rng);
            let world = RandomPolicy::generate(&mut rng, default);
            let (target_resource, target_action) = random_triple(&mut rng);

            // Every other `(resource, action)` pair, one request each.
            let mut others = std::vec::Vec::new();
            for r in 0..RESOURCES.len() {
                for a in 0..ACTIONS.len() {
                    if (r, a) != (target_resource, target_action) {
                        others.push((r, a, rng.below(HOLDERS)));
                    }
                }
            }

            let before: std::vec::Vec<bool> = others
                .iter()
                .map(|&request| world.evaluate(request))
                .collect();

            // Either overwrite the rule with the opposite effect, or remove it;
            // both are guaranteed to change the state of that one triple.
            let resource_name = world.resource_of(target_resource);
            let action_name = world.action_of(target_action);
            let existing = world
                .f
                .policy_client()
                .rule(&resource_name, &action_name)
                .map(|rule| rule.effect);
            if rng.chance() || existing.is_none() {
                let effect = match existing {
                    Some(Effect::Allow) => Effect::Deny,
                    _ => Effect::Allow,
                };
                world
                    .f
                    .policy_client()
                    .set_rule(&resource_name, &action_name, &effect);
            } else {
                world
                    .f
                    .policy_client()
                    .remove_rule(&resource_name, &action_name);
            }

            let after: std::vec::Vec<bool> = others
                .iter()
                .map(|&request| world.evaluate(request))
                .collect();
            assert!(
                before == after,
                "seed {seed:#x} case {case}: changing ({target_resource}, {target_action}) moved another request"
            );

            // The mutation really landed: the triple flipped to the opposite
            // effect, or lost its rule.
            let now = world
                .f
                .policy_client()
                .rule(&resource_name, &action_name)
                .map(|rule| rule.effect);
            assert!(
                now != existing,
                "seed {seed:#x} case {case}: the mutation on ({target_resource}, {target_action}) was a no-op"
            );
        }
    }
}

/// Invariant 3b: flipping the default effect leaves every request that has a
/// matching rule alone. Requests without one are the default's business.
#[test]
fn changing_the_default_does_not_change_requests_with_a_matching_rule() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        for case in 0..CASES_PER_SEED {
            let default = random_effect(&mut rng);
            let world = RandomPolicy::generate(&mut rng, default);
            if world.f.policy_client().rules().is_empty() {
                let (r, a) = random_triple(&mut rng);
                world.f.policy_client().set_rule(
                    &world.resource_of(r),
                    &world.action_of(a),
                    &Effect::Allow,
                );
            }

            // Every rule-covered request: each configured triple, every holder.
            let mut covered = std::vec::Vec::new();
            for r in 0..RESOURCES.len() {
                for a in 0..ACTIONS.len() {
                    if world.has_rule((r, a, 0)) {
                        for h in 0..HOLDERS {
                            covered.push((r, a, h));
                        }
                    }
                }
            }
            assert!(
                !covered.is_empty(),
                "seed {seed:#x} case {case}: no rule-covered request generated"
            );

            let before: std::vec::Vec<bool> = covered
                .iter()
                .map(|&request| world.evaluate(request))
                .collect();
            let flipped = match world.f.policy_client().default_effect() {
                Effect::Allow => Effect::Deny,
                Effect::Deny => Effect::Allow,
            };
            world.f.policy_client().set_default_effect(&flipped);

            let after: std::vec::Vec<bool> = covered
                .iter()
                .map(|&request| world.evaluate(request))
                .collect();
            assert!(
                before == after,
                "seed {seed:#x} case {case}: flipping the default moved a rule-covered request"
            );
        }
    }
}

/// Invariant 4: the read path carries no hidden state. Evaluating one request
/// repeatedly gives the same answer and leaves the rules, the default and the
/// event stream as they were.
#[test]
fn evaluate_is_deterministic_and_leaves_no_trace() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        for case in 0..CASES_PER_SEED {
            let default = random_effect(&mut rng);
            let world = RandomPolicy::generate(&mut rng, default);

            for _ in 0..REQUESTS_PER_CASE {
                let request = random_request(&mut rng);
                let rules_before = listed(&world.f);
                let default_before = world.f.policy_client().default_effect();

                let first = world.evaluate(request);
                let second = world.evaluate(request);
                let third = world.evaluate(request);
                // Read the event stream before any other contract call resets
                // it on the test host.
                let events = world.f.env.events().all().len();

                assert_eq!(
                    first, second,
                    "seed {seed:#x} case {case}: {request:?} answered differently on repeat"
                );
                assert_eq!(
                    second, third,
                    "seed {seed:#x} case {case}: {request:?} answered differently on repeat"
                );
                assert_eq!(
                    first,
                    world.expected(request),
                    "seed {seed:#x} case {case}: {request:?} disagreed with the documented answer"
                );
                assert!(
                    rules_before == listed(&world.f),
                    "seed {seed:#x} case {case}: evaluate changed the rule list"
                );
                assert_eq!(
                    default_before,
                    world.f.policy_client().default_effect(),
                    "seed {seed:#x} case {case}: evaluate changed the default effect"
                );
                assert_eq!(
                    events, 0,
                    "seed {seed:#x} case {case}: evaluate published an event"
                );
            }
        }
    }
}

/// Invariant 1, sharpened: a deny answer never consults the registry. Pointing
/// the policy at a registry whose `check` always fails makes any consultation
/// observable as a failure, so a deny that still returns `false` proves the
/// short circuit.
#[test]
fn a_deny_never_consults_the_registry() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        for case in 0..CASES_PER_SEED {
            let default = random_effect(&mut rng);
            let world = RandomPolicy::generate(&mut rng, default);
            world.f.use_failing_registry();

            for _ in 0..REQUESTS_PER_CASE {
                let request = random_request(&mut rng);
                let (r, a, h) = request;
                match world.effective_effect(request) {
                    Effect::Deny => assert!(
                        !world.evaluate(request),
                        "seed {seed:#x} case {case}: {request:?} was denied by effect but not by answer"
                    ),
                    Effect::Allow => {
                        let result = world.f.policy_client().try_evaluate(
                            &world.resource_of(r),
                            &world.action_of(a),
                            &world.holders[h],
                        );
                        assert!(
                            result.is_err(),
                            "seed {seed:#x} case {case}: an allow did not consult the registry"
                        );
                    }
                }
            }
        }
    }
}

/// A rule in the churn test's model of the store.
#[derive(Clone, Copy)]
struct RuleSpec {
    resource: usize,
    action: usize,
    effect: Effect,
    id: u64,
}

/// The rule storage around `evaluate`: random churn of `set_rule` and
/// `remove_rule` keeps ids unique and ascending, keeps insertion order, never
/// appends a second entry for a triple that already has one, and never reuses a
/// retired id.
#[test]
fn random_rule_churn_keeps_the_rule_list_consistent() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        let f = Fixture::new(1_000);
        let mut model: std::vec::Vec<RuleSpec> = std::vec::Vec::new();
        let mut retired: std::vec::Vec<u64> = std::vec::Vec::new();
        // The contract's `NextId` starts at 1 and only ever moves forward:
        // removing a rule does not hand its id back out.
        let mut next_id = 1u64;

        for step in 0..40 {
            let (r, a) = random_triple(&mut rng);
            let resource_name = resource(&f.env, r);
            let action_name = action(&f.env, a);
            let position = model
                .iter()
                .position(|spec| spec.resource == r && spec.action == a);

            if rng.below(3) == 0 {
                match position {
                    Some(index) => {
                        let id = f.policy_client().remove_rule(&resource_name, &action_name);
                        assert_eq!(
                            id, model[index].id,
                            "seed {seed:#x} step {step}: remove returned another rule's id"
                        );
                        retired.push(id);
                        model.remove(index);
                        assert!(
                            f.policy_client()
                                .rule(&resource_name, &action_name)
                                .is_none(),
                            "seed {seed:#x} step {step}: a removed rule is still readable"
                        );
                    }
                    None => assert!(
                        f.policy_client()
                            .try_remove_rule(&resource_name, &action_name)
                            .is_err(),
                        "seed {seed:#x} step {step}: removing an absent rule succeeded"
                    ),
                }
            } else {
                let effect = random_effect(&mut rng);
                let written = f
                    .policy_client()
                    .set_rule(&resource_name, &action_name, &effect);
                assert_eq!(
                    written.resource, resource_name,
                    "seed {seed:#x} step {step}: set_rule returned another resource"
                );
                assert_eq!(written.action, action_name);
                assert_eq!(written.effect, effect);

                match position {
                    Some(index) => {
                        assert_eq!(
                            written.id, model[index].id,
                            "seed {seed:#x} step {step}: overwrite minted a new id"
                        );
                        model[index].effect = effect;
                    }
                    None => {
                        assert_eq!(
                            written.id, next_id,
                            "seed {seed:#x} step {step}: a new rule skipped or reused an id"
                        );
                        assert!(
                            !retired.contains(&next_id),
                            "seed {seed:#x} step {step}: a retired id came back"
                        );
                        next_id += 1;
                        model.push(RuleSpec {
                            resource: r,
                            action: a,
                            effect,
                            id: written.id,
                        });
                    }
                }
            }

            // The listing agrees with the model after every operation.
            let live = f.policy_client().rules();
            assert_eq!(
                live.len() as usize,
                model.len(),
                "seed {seed:#x} step {step}: listed {} rules, model has {}",
                live.len(),
                model.len()
            );
            for (index, spec) in model.iter().enumerate() {
                let got = live.get(index as u32).unwrap();
                assert_eq!(
                    got.id, spec.id,
                    "seed {seed:#x} step {step}: rule {index} is out of insertion order"
                );
                assert_eq!(got.resource, resource(&f.env, spec.resource));
                assert_eq!(got.action, action(&f.env, spec.action));
                assert_eq!(got.effect, spec.effect);
                if index > 0 {
                    assert!(
                        model[index - 1].id < spec.id,
                        "seed {seed:#x} step {step}: ids are not ascending"
                    );
                }
            }
        }
    }
}
