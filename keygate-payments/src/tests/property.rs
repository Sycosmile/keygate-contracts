//! Seeded property tests for spending limits, replay protection and bridges.
//!
//! The payments contract is where a bug costs money, and its guards interact:
//! a payment is only allowed if the recipient is allowed, the approval quorum is
//! met, the reference is unused, and the day and month buckets still have room.
//! Each guard is a documented rule, so the tests below replay random amounts and
//! clock jumps against a model of those rules and require the contract's answer,
//! its stored usage, the balances and the receipts to match.
//!
//! The generator is SplitMix64, as in `keygate-policy`'s property tests: no
//! dependency, and a failure replays from the seed and step printed in the
//! assertion message.

extern crate std;

use super::*;

/// Fixed seeds. Every failure message carries the seed and step so it replays.
const SEEDS: [u64; 3] = [0x5EED_0001, 0x5EED_0002, 0x0BAD_C0FFE];
const CASES_PER_SEED: usize = 3;
const PAYMENTS_PER_CASE: usize = 20;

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

fn buckets(now: u64) -> (u64, u64) {
    (now / DAY_SECONDS, now / MONTH_SECONDS)
}

/// A deployed payments contract plus the model of its spending buckets.
struct World {
    f: Fixture,
    daily: i128,
    monthly: i128,
    day_bucket: u64,
    day_used: i128,
    month_bucket: u64,
    month_used: i128,
    next_reference: u32,
    minted: i128,
    seed: u64,
    step: usize,
    accepted: u32,
    daily_refusals: u32,
    monthly_refusals: u32,
    invalid_amounts: u32,
}

impl World {
    fn new(daily: i128, monthly: i128) -> World {
        let f = Fixture::new(1_000);
        let minted = daily * 200;
        f.install(
            &f.policy_without_approvals(daily, monthly),
            &f.no_approvals(),
        );
        f.mint(minted);
        let (day_bucket, month_bucket) = buckets(f.env.ledger().timestamp());
        World {
            f,
            daily,
            monthly,
            day_bucket,
            day_used: 0,
            month_bucket,
            month_used: 0,
            next_reference: 1,
            minted,
            seed: 0,
            step: 0,
            accepted: 0,
            daily_refusals: 0,
            monthly_refusals: 0,
            invalid_amounts: 0,
        }
    }

    fn now(&self) -> u64 {
        self.f.env.ledger().timestamp()
    }

    /// Applies the documented bucket reset to the model, exactly as
    /// `usage_at` does on every read.
    fn roll(&mut self) {
        let (day, month) = buckets(self.now());
        if self.day_bucket != day {
            self.day_bucket = day;
            self.day_used = 0;
        }
        if self.month_bucket != month {
            self.month_bucket = month;
            self.month_used = 0;
        }
    }

    fn advance(&mut self, seconds: u64) {
        self.f.env.ledger().set_timestamp(self.now() + seconds);
        self.assert_state();
    }

    /// Remaining capacity in each bucket, after applying the clock's resets.
    fn room(&mut self) -> (i128, i128) {
        self.roll();
        (
            (self.daily - self.day_used).max(0),
            (self.monthly - self.month_used).max(0),
        )
    }

    fn next_reference(&mut self) -> BytesN<32> {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&self.next_reference.to_le_bytes());
        self.next_reference = self.next_reference.wrapping_add(1);
        BytesN::from_array(&self.f.env, &bytes)
    }

    /// Invariant under test: a payment succeeds exactly when the amount fits
    /// both buckets, and then moves exactly that amount.
    fn pay(&mut self, amount: i128) -> BytesN<32> {
        self.roll();
        let deadline = self.now() + 600;
        let reference = self.next_reference();
        let payer = self.f.payer.clone();
        let recipient = self.f.recipient.clone();
        let approvals = self.f.no_approvals();

        let expected: Result<(), Error> = if amount <= 0 {
            Err(Error::InvalidAmount)
        } else if self.day_used + amount > self.daily {
            Err(Error::DailyLimitExceeded)
        } else if self.month_used + amount > self.monthly {
            Err(Error::MonthlyLimitExceeded)
        } else {
            Ok(())
        };
        match expected {
            Ok(()) => self.accepted += 1,
            Err(Error::DailyLimitExceeded) => self.daily_refusals += 1,
            Err(Error::MonthlyLimitExceeded) => self.monthly_refusals += 1,
            Err(_) => self.invalid_amounts += 1,
        }

        let result = self.f.client().try_pay(
            &payer, &recipient, &amount, &reference, &deadline, &approvals,
        );
        match expected {
            Ok(()) => match &result {
                Ok(Ok(receipt)) => {
                    assert_eq!(
                        receipt.amount, amount,
                        "seed {:#x} step {}: the receipt records another amount",
                        self.seed, self.step
                    );
                    assert_eq!(receipt.from, payer);
                    assert_eq!(receipt.to, recipient);
                    assert_eq!(receipt.reference, reference);
                    self.day_used += amount;
                    self.month_used += amount;
                }
                _ => panic!(
                    "seed {:#x} step {}: a payment that fits the limits was refused",
                    self.seed, self.step
                ),
            },
            Err(want) => assert_eq!(
                result,
                Err(Ok(want)),
                "seed {:#x} step {}: the wrong refusal for {amount}",
                self.seed,
                self.step
            ),
        }
        self.assert_state();
        reference
    }

    /// The stored usage, the remaining headroom and the token balances all have
    /// to agree with the model.
    fn assert_state(&mut self) {
        self.roll();
        let usage = self.f.client().usage(&self.f.payer);
        assert_eq!(
            usage.day_bucket, self.day_bucket,
            "seed {:#x} step {}: the day bucket is wrong",
            self.seed, self.step
        );
        assert_eq!(
            usage.day_used, self.day_used,
            "seed {:#x} step {}: day_used disagrees with the model",
            self.seed, self.step
        );
        assert_eq!(
            usage.month_bucket, self.month_bucket,
            "seed {:#x} step {}: the month bucket is wrong",
            self.seed, self.step
        );
        assert_eq!(
            usage.month_used, self.month_used,
            "seed {:#x} step {}: month_used disagrees with the model",
            self.seed, self.step
        );
        assert_eq!(
            self.f.client().remaining(&self.f.payer),
            (
                (self.daily - self.day_used).max(0),
                (self.monthly - self.month_used).max(0)
            ),
            "seed {:#x} step {}: remaining disagrees with the usage",
            self.seed,
            self.step
        );
        assert_eq!(
            self.f.token().balance(&self.f.payer) + self.f.token().balance(&self.f.recipient),
            self.minted,
            "seed {:#x} step {}: the payment moved a different amount than recorded",
            self.seed,
            self.step
        );
    }
}

/// Invariant: no sequence of amounts and clock jumps ever pushes a bucket past
/// its limit, and every accepted payment is recorded once in both buckets.
#[test]
fn random_spend_sequences_never_exceed_the_limits() {
    let mut accepted = 0;
    let mut daily_refusals = 0;
    let mut monthly_refusals = 0;
    let mut invalid_amounts = 0;
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        let mut step = 0;
        for _ in 0..CASES_PER_SEED {
            let mut world = World::new(1_000, 2_500);
            world.seed = seed;
            for _ in 0..PAYMENTS_PER_CASE {
                world.step = step;
                step += 1;
                if rng.below(4) == 0 {
                    // Mostly cross a day boundary, sometimes a month one, so
                    // both resets are exercised.
                    let jump = if rng.below(5) == 0 {
                        MONTH_SECONDS + rng.below(3 * MONTH_SECONDS as usize) as u64
                    } else {
                        1 + rng.below(3 * DAY_SECONDS as usize) as u64
                    };
                    world.advance(jump);
                }
                // Half the amounts land exactly on a limit or one stroop past
                // it, so the boundary itself is exercised rather than only the
                // comfortable middle, where an off-by-one would go unnoticed.
                let (day_room, month_room) = world.room();
                let amount = match rng.below(10) {
                    0 => 0,
                    1 => -(rng.below(100) as i128),
                    2 => day_room,
                    3 => day_room + 1,
                    4 => month_room,
                    5 => month_room + 1,
                    _ => rng.below(1_400) as i128,
                };
                world.pay(amount);
            }
            accepted += world.accepted;
            daily_refusals += world.daily_refusals;
            monthly_refusals += world.monthly_refusals;
            invalid_amounts += world.invalid_amounts;
        }
    }
    // Both limits have to be the reason a payment was refused at least once,
    // or the test would only be proving that successful payments succeed.
    assert!(accepted > 0, "the generator never made a payment");
    assert!(
        daily_refusals > 0,
        "the generator never hit the daily limit, so it went untested"
    );
    assert!(
        monthly_refusals > 0,
        "the generator never hit the monthly limit, so it went untested"
    );
    assert!(
        invalid_amounts > 0,
        "the generator never submitted a non-positive amount, so it went untested"
    );
}

/// Invariant: a reference is spent at most once per payer. A replayed reference
/// is refused and changes neither the usage nor the balance, so a retry can
/// never double-spend.
#[test]
fn a_reference_is_single_use_per_payer() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        for step in 0..CASES_PER_SEED {
            let mut world = World::new(1_000, 5_000);
            world.seed = seed;
            world.step = step;

            let amount = 1 + rng.below(90) as i128;
            let reference = world.pay(amount);
            let payer = world.f.payer.clone();
            let recipient = world.f.recipient.clone();
            let balance = world.f.token().balance(&payer);
            let usage = world.f.client().usage(&payer);
            let receipt = world.f.client().payment_receipt(&payer, &reference);

            for _ in 0..(1 + rng.below(3)) {
                let deadline = world.now() + 600;
                let approvals = world.f.no_approvals();
                let replayed = world.f.client().try_pay(
                    &payer, &recipient, &amount, &reference, &deadline, &approvals,
                );
                assert_eq!(
                    replayed,
                    Err(Ok(Error::DuplicateReference)),
                    "seed {:#x} step {}: a replayed reference was accepted",
                    seed,
                    world.step
                );
                assert_eq!(
                    world.f.client().usage(&payer),
                    usage,
                    "seed {:#x} step {}: a replay changed the usage",
                    seed,
                    world.step
                );
                assert_eq!(
                    world.f.token().balance(&payer),
                    balance,
                    "seed {:#x} step {}: a replay moved funds",
                    seed,
                    world.step
                );
                assert_eq!(
                    world.f.client().payment_receipt(&payer, &reference),
                    receipt,
                    "seed {:#x} step {}: a replay rewrote the receipt",
                    seed,
                    world.step
                );
            }
            world.assert_state();
        }
    }
}

/// Invariant: capacity is released only at the documented boundaries. A day
/// boundary resets the day bucket but keeps the month's spend, and a month
/// boundary resets both.
#[test]
fn usage_rolls_forward_only_at_the_documented_boundaries() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        for step in 0..CASES_PER_SEED {
            let mut world = World::new(1_000, 10_000);
            world.seed = seed;

            let amount = 1 + rng.below(800) as i128;
            world.pay(amount);

            // Later the same day: nothing is released.
            world.step = step;
            world.f.env.ledger().set_timestamp(DAY_SECONDS - 1);
            let usage = world.f.client().usage(&world.f.payer);
            assert_eq!(
                usage.day_used, amount,
                "seed {:#x}: a payment was forgotten inside its day",
                seed
            );
            assert_eq!(
                usage.month_used, amount,
                "seed {:#x}: the month forgot it",
                seed
            );

            // The next day: the day bucket is free, the month keeps the spend.
            world
                .f
                .env
                .ledger()
                .set_timestamp(DAY_SECONDS + 1 + rng.below(DAY_SECONDS as usize - 2) as u64);
            let usage = world.f.client().usage(&world.f.payer);
            assert_eq!(
                usage.day_used, 0,
                "seed {:#x}: a new day did not release the day bucket",
                seed
            );
            assert_eq!(
                usage.month_used, amount,
                "seed {:#x}: a new day released the month bucket early",
                seed
            );
            assert_eq!(
                world.f.client().remaining(&world.f.payer),
                (world.daily, world.monthly - amount)
            );

            // The next month: both are free.
            world
                .f
                .env
                .ledger()
                .set_timestamp(MONTH_SECONDS + 1 + rng.below(MONTH_SECONDS as usize - 2) as u64);
            let usage = world.f.client().usage(&world.f.payer);
            assert_eq!(
                usage.day_used + usage.month_used,
                0,
                "seed {:#x}: a new month did not release both buckets",
                seed
            );
            assert_eq!(
                world.f.client().remaining(&world.f.payer),
                (world.daily, world.monthly),
                "seed {:#x}: a new month did not restore the headroom",
                seed
            );
            world.assert_state();
        }
    }
}

/// Invariant: a bridge is refused for an unsupported destination, for a route
/// the payer has not enabled, and is otherwise recorded and burned exactly as
/// asked. The route switch and the burn call have to agree with each other.
#[test]
fn a_bridge_needs_an_enabled_route_to_a_supported_domain() {
    for seed in SEEDS {
        let mut rng = Rng::new(seed);
        let mut step = 0;
        for _ in 0..CASES_PER_SEED {
            let f = Fixture::new(1_000);
            f.install(
                &f.policy_without_approvals(10_000_000, 50_000_000),
                &f.no_approvals(),
            );
            let domains = [0u32, 5, 6, 1, 27];

            for (index, &domain) in domains.iter().enumerate() {
                let supported = matches!(domain, 0 | 5 | 6);
                let enabled = rng.chance();

                if supported {
                    f.client()
                        .set_bridge_route(&f.payer, &domain, &enabled, &f.no_approvals());
                    assert_eq!(
                        f.client().bridge_route_allowed(&f.payer, &domain),
                        enabled,
                        "seed {:#x} step {}: the route switch disagrees with the request",
                        seed,
                        step
                    );
                } else {
                    assert_eq!(
                        f.client().try_set_bridge_route(
                            &f.payer,
                            &domain,
                            &true,
                            &f.no_approvals()
                        ),
                        Err(Ok(Error::UnsupportedBridgeDomain)),
                        "seed {:#x} step {}: an unsupported domain was enabled",
                        seed,
                        step
                    );
                    assert!(
                        !f.client().bridge_route_allowed(&f.payer, &domain),
                        "seed {:#x} step {}: an unsupported domain reads as enabled",
                        seed,
                        step
                    );
                }

                let intent = f.bridge_intent(domain, 1_000_000, 2_000, index as u8 + 1);
                let result = f.client().try_bridge(&f.payer, &intent, &f.no_approvals());
                if !supported {
                    assert_eq!(
                        result,
                        Err(Ok(Error::UnsupportedBridgeDomain)),
                        "seed {:#x} step {}: a bridge to an unsupported domain was accepted",
                        seed,
                        step
                    );
                } else if !enabled {
                    assert_eq!(
                        result,
                        Err(Ok(Error::BridgeRouteNotAllowed)),
                        "seed {:#x} step {}: a bridge used a route that was never enabled",
                        seed,
                        step
                    );
                } else {
                    let receipt = result
                        .unwrap_or_else(|_| {
                            panic!(
                                "seed {:#x} step {}: an enabled bridge was refused",
                                seed, step
                            )
                        })
                        .unwrap_or_else(|_| {
                            panic!(
                                "seed {:#x} step {}: an enabled bridge was refused",
                                seed, step
                            )
                        });
                    assert_eq!(receipt.destination_domain, domain);
                    assert_eq!(receipt.amount, 1_000_000);
                    let burn = f.cctp().last().unwrap();
                    assert_eq!(burn.caller, f.payer);
                    assert_eq!(burn.destination_domain, domain);
                    assert_eq!(burn.amount, 1_000_000);
                    assert_eq!(burn.burn_token, f.token);
                }
                step += 1;
            }
        }
    }
}
