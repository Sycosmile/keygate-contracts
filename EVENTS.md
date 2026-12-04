# Contract events

Every state change worth mirroring is published as a Soroban contract event. This
document is the wire reference for an indexer or a `keygate-server` component: it
lists every event each contract emits, in the order the payload arrives, and
explains the choices an indexer has to get right.

The [worked example](#worked-example-subscribing-with-getevents) at the end
subscribes to all five contracts over Soroban RPC `getEvents` and decodes one
event of each kind.

## Emitter, topics and payload

An event has three parts:

- **Emitter** — the contract that published it, reported as `contractId`. It is
  not the caller and not the transaction submitter. A multisig relay emits the
  target contract's events, attributed to the target.
- **Topics** — one to four `ScVal`s, always in a fixed order. `topic[0]` is
  always the event's `Symbol`; later topics are the addresses an indexer is
  expected to filter on. `paid` is the only event here with three topics.
- **Payload** — a single `ScVal`. When the contract publishes a tuple it is
  encoded as a vector, so its fields arrive **positionally**, in the order
  listed below.

`getEvents` returns topics and value as XDR, but `@stellar/stellar-sdk`'s
`parseRawEvents` decodes them into `xdr.ScVal` for you. `scValToNative` then
maps them like this:

| Soroban type | JSON / JavaScript after `scValToNative` |
| --- | --- |
| `Symbol` | `string` |
| `Address` | StrKey `string` (`G...` account, `C...` contract) |
| `String` | `string` |
| `bool` | `boolean` |
| `u32` | `number` |
| `u64`, `i128` | `bigint` |
| `BytesN<32>` | `Uint8Array` |
| `()` | `null` |
| tuple `(a, b)` | `[a, b]` |
| `Vec<T>` | array |
| `#[contracttype]` struct | object keyed by the field names |
| unit-only enum | `number` (0-based variant index) |

Two consequences worth stating once:

- Tuples have no field names on the wire. Decode them by position.
- Structs are maps keyed by their field names. Decode them by key; the struct's
  source order is not part of the schema.

## keygate-core

| Event (`topic[0]`) | Emitted by | Further topics | Payload, in order |
| --- | --- | --- | --- |
| `init` | `initialize(admin)` | — | `admin: Address` |
| `issued` | `issue(...)` when the triple is new | `holder: Address` | `grant: Grant` |
| `renewed` | `issue(...)` when the triple already exists | `holder: Address` | `grant: Grant` |
| `revoked` | `revoke(...)` | `holder: Address` | `grant: Grant` |
| `expired` | `check(...)`, and therefore `require_access(...)`, on an expired grant | `holder: Address` | `grant: Grant` |
| `prop_adm` | `propose_admin(next)` | `admin: Address` | `next: Address` |
| `admin` | `accept_admin()` | — | `admin: Address` |
| `paused` | `pause()` | — | none (`()`) |
| `unpause` | `unpause()` | — | none (`()`) |

`Grant` is the whole record:

```
Grant {
  id: u64,
  resource: String,
  action: String,
  holder: Address,
  issuer: Address,
  expires_at: u64,   // ledger timestamp, seconds
}
```

Notes:

- `issue` publishes exactly one of `issued` / `renewed`. An indexer that only
  listens for `issued` will miss renewals; both carry the full `Grant`, so
  `expires_at` is authoritative on either.
- `revoked` and `expired` carry the full grant rather than just its id, so
  removing a capability needs no remembered state.
- `cancel_admin()` publishes nothing.
- Expiry is lazy. `expired` is published only when `check` (or
  `require_access`) observes the expiry and drops the record. A grant nobody
  checks expires silently and never emits `expired`, so `expires_at` is the
  authoritative expiry and the event is a notice, not a timer.
- A rejected call (`Error::GrantNotFound`, `Error::ZeroTtl`, `Error::Paused`, a
  failed authorisation) publishes nothing at all; see
  [rejected calls](#a-rejected-call-publishes-nothing).

## keygate-policy

| Event (`topic[0]`) | Emitted by | Further topics | Payload, in order |
| --- | --- | --- | --- |
| `pol_init` | `initialize(admin, registry)` | — | `registry: Address` |
| `rule_set` | `set_rule(resource, action, effect)` | `admin: Address` | `resource: String`, `action: String`, `allow: bool` |
| `rule_del` | `remove_rule(resource, action)` | `admin: Address` | `resource: String`, `action: String` |
| `default` | `set_default_effect(effect)` | `admin: Address` | `allow: bool` |
| `pol_reg` | `set_registry(registry)` | `admin: Address` | `registry: Address` |
| `pol_adm` | `transfer_admin(next)` | `admin: Address` | `next: Address` |

Notes:

- `rule_set` and `default` carry a plain `bool` — `true` is `Allow`, `false` is
  `Deny`. This is deliberate: the `Effect` enum is *not* on the wire, so an
  indexer never has to guess a `u32` discriminant and invert allow/deny after a
  refactor. `StellarNetwork` in keygate-payments is the one enum that does
  appear, as a number; it is called out below.
- The rule **id is not in the payload**. `set_rule` on an existing
  `(resource, action)` keeps the id and re-emits `rule_set`, so key rules by
  `(resource, action)` and read `rule(resource, action)` if you need the id.
- Removing a rule publishes only the two names, and the rule then applies the
  current default. Nothing is restored for an overwritten allow rule.

## keygate-circuit-breaker

| Event (`topic[0]`) | Emitted by | Further topics | Payload, in order |
| --- | --- | --- | --- |
| `init` | `initialize(admin)` | — | `admin: Address` |
| `cb_cfg` | `configure(resource, limit, window)` | `admin: Address` | `resource: String`, `limit: i128`, `window: u64` |
| `cb_use` | `enforce(...)` when the charge is admitted | — | `resource: String`, `window_start: u64`, `used: i128` |
| `cb_trip` | `enforce(...)` when the charge crosses the limit | — | `resource: String`, `limit: i128`, `projected: i128` |
| `cb_force` | `trip(resource)` | `admin: Address` | `resource: String` |
| `cb_reset` | `reset(resource)` | `admin: Address` | `resource: String` |

Notes:

- Every successful `enforce` publishes exactly one event: `cb_use` when the
  charge fits, `cb_trip` when it does not. `used` is the running total for the
  window (not the amount just charged), and `window_start` says which window
  that total belongs to.
- `projected` is `used + amount`, the total that crossed `limit`. It is greater
  than `limit` by construction, so a reviewer can see how far past the limit
  usage ran.
- The limits and windows are per resource. `cb_cfg` replacing a limit does not
  clear a latch; only `cb_reset` does.
- `reset` starts a fresh window at the current ledger time, so `cb_reset` is
  also the only event that moves a window boundary outside `enforce`.

### Automatic `cb_trip` and operator `cb_force` are different shapes

These two events must not share a decoder:

| | `cb_trip` | `cb_force` |
| --- | --- | --- |
| Cause | `enforce` crossed the limit | an admin called `trip` |
| Topics | `[cb_trip]` | `[cb_force, admin]` |
| Payload | `(resource, limit, projected)` | `resource` |

`cb_trip` has no address topic and carries no admin, because no operator caused
it; `cb_force` names the admin as a topic and carries no numbers, because no
usage caused it. `cb_reset` has the same shape as `cb_force`. An indexer that
infers "who tripped this" from a latch must read the topic, not the payload.

## keygate-multisig

| Event (`topic[0]`) | Emitted by | Further topics | Payload, in order |
| --- | --- | --- | --- |
| `ms_init` | `initialize(owners, threshold)` | — | `owners: Vec<Address>`, `threshold: u32` |
| `submitted` | `submit(caller, target, func, args)` | `caller: Address` | `proposal: Proposal` |
| `approved` | `approve(caller, id)` | `caller: Address` | `id: u64` |
| `unapprove` | `unapprove(caller, id)` | `caller: Address` | `id: u64` |
| `cancelled` | `cancel(caller, id)` | `caller: Address` | `id: u64` |
| `executed` | `execute(caller, id)` | `caller: Address` | `id: u64` |
| `ms_clear` | owner rotation, during `execute` | — | `dropped: u32` (open proposals removed) |
| `ms_owners` | owner rotation, during `execute` | — | `owners: Vec<Address>`, `threshold: u32` |

`Proposal` is the whole record:

```
Proposal {
  id: u64,
  target: Address,
  func: Symbol,
  args: Vec<Val>,          // already-encoded call arguments
  approvals: Vec<Address>, // the proposer is included at submission
  executed: bool,
  proposed_at: u64,
}
```

Notes:

- The topic spellings are pinned: `unapprove` (no trailing `d`) and `cancelled`
  (two `l`s). Match them literally.
- `approved` and `unapprove` payloads are just the proposal id; the approval
  list and its new length are not included. Read `approvals(id)` for the current
  list.
- `submitted` carries the full proposal, so an indexer can mirror a proposal
  without a follow-up read.
- A rotation emits three events in this order: `ms_clear`, `ms_owners`, then
  `executed` for the rotation proposal itself. All open proposals are dropped by
  the rotation, so approvals gathered under the old owner set never carry over.
- `execute` on an external target also emits that target's events, attributed
  to the target's contract ID. A single multisig transaction can therefore
  contain several keygate events with different emitters.
- `__constructor` emits nothing; `ms_init` is the first event.

## keygate-payments

| Event (`topic[0]`) | Emitted by | Further topics | Payload, in order |
| --- | --- | --- | --- |
| `pay_init` | the constructor, at deployment | `admin: Address` | `network: StellarNetwork`, `token: Address`, `cctp: Address` |
| `policy` | `set_policy(account, policy, approvals)` | `account: Address` | `policy: SpendingPolicy` |
| `allow` | `allow_recipient(account, recipient, approvals)` | `account: Address` | `recipient: Address` |
| `disallow` | `disallow_recipient(account, recipient)` | `account: Address` | `recipient: Address` |
| `br_route` | `set_bridge_route(account, domain, enabled, approvals)` | `account: Address` | `destination_domain: u32`, `enabled: bool` |
| `paid` | `pay(from, to, amount, reference, deadline, approvals)` | `from: Address`, `to: Address` | `reference: BytesN<32>`, `amount: i128` |
| `bridged` | `bridge(from, intent, approvals)` | `from: Address` | `reference: BytesN<32>`, `destination_domain: u32`, `mint_recipient: BytesN<32>`, `amount: i128`, `max_fee: i128` |
| `paused` | `pause()` | `admin: Address` | none (`()`) |
| `unpause` | `unpause()` | `admin: Address` | none (`()`) |
| `prop_adm` | `propose_admin(next)` | `admin: Address` | `next: Address` |
| `admin` | `accept_admin()` | — | `admin: Address` |

`SpendingPolicy` and `StellarNetwork`:

```
SpendingPolicy {
  daily_limit: i128,        // stroops, UTC ledger-day bucket
  monthly_limit: i128,      // stroops, fixed 30-day bucket
  approval_above: i128,
  approvers: Vec<Address>,
  approval_threshold: u32,
  allowlist_only: bool,
}

StellarNetwork { Testnet = 0, Mainnet = 1 }   // encoded as u32
```

Notes:

- `paid` is the only event with three topics. The payer is `topic[1]` and the
  recipient is `topic[2]`; `to` is **not** in the payload.
- No payment event carries a timestamp. Use `ledgerClosedAt` from the RPC
  response, or the `timestamp` in `payment_receipt` / `bridge_receipt`, which is
  the ledger timestamp the contract recorded.
- Amounts are stroops (7 decimals). `10_000_000` is 1 USDC. Bridge amounts are
  multiples of 10 stroops (6 decimals); the contract rejects anything finer.
- `pay_init` is emitted by the constructor in the deployment transaction, so a
  fresh indexer will not see it and older events may have aged out of RPC
  retention. Read `network()`, `token()`, `cctp()` from the contract instead of
  replaying `pay_init`.
- `StellarNetwork` is the only unit enum on the wire here, so it arrives as
  `0` or `1`. Do not read it as a string.
- A payment through the USDC Stellar Asset Contract also emits the SAC's own
  `transfer` event in the same transaction. Filter by `contractId` if you only
  want keygate events.

## Deliberate schema choices

### A rejected call publishes nothing

A contract call that returns an error has its whole frame rolled back, events
included. So none of these produce an event:

- any `Err(...)` return — `GrantNotFound`, `RecipientNotAllowed`,
  `DailyLimitExceeded`, `QuorumNotMet`, `Tripped`, and the rest;
- a call whose `require_auth` fails;
- a bridge rejected for an unsupported domain or a non-standard finality
  threshold.

This holds for the events documented above. It matters for the breaker, where
the two outcomes are deliberately different:

- `enforce` answers `Ok(Outcome::Breached)` and **publishes `cb_trip`**. The
  latch and the event are writes, so both survive as long as the transaction
  succeeds.
- If the caller treats `Breached` as a reason to panic or return an error, that
  reverts the enclosing transaction, and the latch and `cb_trip` are rolled back
  with it. A missing `cb_trip` next to a failed guarded transaction is therefore
  expected behaviour, not a lost event. keygate's documented composition is to
  skip the guarded transfer, not to fail.
- Every attempt after the latch is a real `Err(Error::Tripped)` and publishes
  nothing.

So: one event per successful state-changing call, and none for a failed one. An
indexer never has to filter out events from failed calls.

### Other choices, briefly

- **Addresses in topics.** Events that concern one account put it in a topic so
  it can be filtered without decoding payloads. Several payloads repeat the same
  address (`grant.holder`, `proposal`'s proposer in `approvals[0]`); the
  duplicate is intentional, not a second fact.
- **Names over numbers.** Where a `bool` can carry the meaning, it does
  (`rule_set`, `default`, `br_route`). Enums appear only where a number is
  unavoidable (`StellarNetwork`), and are documented with their discriminants.
- **Full records over ids.** `issued`, `renewed`, `revoked`, `expired` and
  `submitted` carry the whole record, so a mirror does not race a follow-up read
  against a later write. Multisig approval events are the exception: they carry
  only the id.
- **Separate topics per cause.** `cb_trip` and `cb_force` are distinct symbols
  with distinct shapes (see above), so "automatic" and "operator" are never
  inferred.

## Worked example: subscribing with `getEvents`

The script below uses `@stellar/stellar-sdk@17.4.0`, the version pinned in
`package.json`. It filters one `getEvents` request by all five contract IDs (the
per-request maximum is five), decodes every event's topics and payload, and
dispatches on `contractId` plus `topic[0]`. `handle` decodes at least one event
per contract, including both breaker trip shapes.

Requires Node 22.12+ (the SDK's engine floor). Save it as `indexer.ts` and run it
with `node --experimental-strip-types indexer.ts` or `tsx indexer.ts`.

```ts
// A keygate event indexer. Dependency: @stellar/stellar-sdk@17.4.0, the version
// pinned in package.json. Run it with a TypeScript runner of your choice.
import { rpc, scValToNative } from "@stellar/stellar-sdk";

const RPC_URL = "https://soroban-testnet.stellar.org";

// From README.md#testnet-deployments. Re-read that table after a redeploy:
// contract IDs change, event schemas do not.
const CONTRACTS = {
  core: "CBZRZMZQASGW552RBNDG4YUEM7EHMWFSNOZTM3XYDF2DVFLC3IYJLXP5",
  policy: "CDQ6LJRVWGGFJLBN4VYIWTT56W267O5C4RVIRIUWRRB6SD6HD2IOIHAH",
  breaker: "CCTZ5EUWWROUQIYHVRHGQKU4SA5LTZZFDI46NWH3R7CRP6XGQJKULQYE",
  multisig: "CBH2X55EWCPXSALTSF54TKN2FPMDM46J7ITIHKYXME5GRXNVS6HYURXL",
  payments: "CDYM4UQCPM64PVXBK7AWQWZEQPTCK6VHHYZBHCS5ELRTVVNP23QBQDNG",
} as const;

type ContractName = keyof typeof CONTRACTS;

const BY_ID = new Map<string, ContractName>(
  (Object.keys(CONTRACTS) as ContractName[]).map(
    (name): [string, ContractName] => [CONTRACTS[name], name],
  ),
);

const server = new rpc.Server(RPC_URL);

// One filter, five contract IDs (the per-request maximum). Every event below is
// emitted by a call that succeeded: a call that returns an error publishes
// nothing, so there is nothing to filter out here.
const filters: rpc.Api.EventFilter[] = [
  { type: "contract", contractIds: Object.values(CONTRACTS) },
];

interface EventMeta {
  id: string;
  ledger: number;
  ledgerClosedAt: string;
  txHash: string;
}

// topic[0] is the event symbol; the rest are address topics. value is the
// payload. Both arrive as xdr.ScVal[], which scValToNative turns into plain
// JavaScript: i128/u64 become bigint, Address becomes a G.../C... string,
// BytesN<32> becomes Uint8Array, a struct becomes an object, a tuple becomes
// an array, and a unit payload becomes null.
function handle(
  contract: ContractName,
  symbol: string,
  topics: unknown[],
  value: unknown,
  meta: EventMeta,
): void {
  switch (`${contract}:${symbol}`) {
    // keygate-core. issued, renewed, revoked and expired all carry the whole
    // Grant, so the payload names the capability without a second lookup.
    case "core:issued":
    case "core:renewed":
    case "core:revoked":
    case "core:expired": {
      const grant = value as {
        id: bigint;
        resource: string;
        action: string;
        holder: string;
        issuer: string;
        expires_at: bigint;
      };
      // topics[1] is the holder too, so a holder can be followed without
      // decoding the payload.
      emit({ ...meta, contract, symbol, holder: String(topics[1]), grant });
      break;
    }
    // core:paused and core:unpause publish no payload at all (ScVal unit).
    case "core:paused":
    case "core:unpause": {
      emit({ ...meta, contract, symbol, payload: value });
      break;
    }

    // keygate-policy. The rule payload ends in a plain bool: true is Allow,
    // false is Deny. The Effect enum is never on the wire.
    case "policy:rule_set": {
      const [resource, action, allow] = value as [string, string, boolean];
      emit({ ...meta, contract, symbol, resource, action, allow });
      break;
    }
    case "policy:rule_del": {
      const [resource, action] = value as [string, string];
      emit({ ...meta, contract, symbol, resource, action });
      break;
    }

    // keygate-circuit-breaker. A successful charge: (resource, window_start,
    // used), where used is the running total for that window, not the amount
    // just charged.
    case "breaker:cb_use": {
      const [resource, windowStart, used] = value as [
        string,
        bigint,
        bigint,
      ];
      emit({ ...meta, contract, symbol, resource, windowStart, used });
      break;
    }
    // An automatic breach: (resource, limit, projected). No admin topic,
    // because no operator caused it.
    case "breaker:cb_trip": {
      const [resource, limit, projected] = value as [
        string,
        bigint,
        bigint,
      ];
      emit({ ...meta, contract, symbol, resource, limit, projected });
      break;
    }
    // An operator trip and a reset share one shape: the admin is topics[1] and
    // the payload is just the resource.
    case "breaker:cb_force":
    case "breaker:cb_reset": {
      emit({
        ...meta,
        contract,
        symbol,
        admin: String(topics[1]),
        resource: value as string,
      });
      break;
    }

    // keygate-multisig. The proposal is the payload, so a submitted event
    // carries the whole call and its approvals.
    case "multisig:submitted": {
      const proposal = value as {
        id: bigint;
        target: string;
        func: string;
        args: unknown[];
        approvals: string[];
        executed: boolean;
        proposed_at: bigint;
      };
      emit({ ...meta, contract, symbol, proposal });
      break;
    }
    // A rotation: ms_clear (count of proposals dropped) and ms_owners
    // (owners, threshold) come first, then executed for the rotation itself.
    case "multisig:ms_owners": {
      const [owners, threshold] = value as [string[], number];
      emit({ ...meta, contract, symbol, owners, threshold });
      break;
    }

    // keygate-payments. paid has three topics: symbol, payer, recipient. The
    // payload is (reference, amount); the time of the payment is the ledger's.
    case "payments:paid": {
      const [reference, amount] = value as [Uint8Array, bigint];
      emit({
        ...meta,
        contract,
        symbol,
        from: String(topics[1]),
        to: String(topics[2]),
        reference: hex(reference),
        amount,
      });
      break;
    }
    // StellarNetwork is a unit enum, encoded as a u32: 0 Testnet, 1 Mainnet.
    case "payments:pay_init": {
      const [network, token, cctp] = value as [number, string, string];
      emit({
        ...meta,
        contract,
        symbol,
        network: network === 0 ? "Testnet" : "Mainnet",
        token,
        cctp,
      });
      break;
    }

    // Anything this file has not learned yet: keep the event rather than drop
    // it, so a new contract event is visible on the first ledger it appears.
    default:
      emit({ ...meta, contract, symbol, topics, value });
  }
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function emit(row: Record<string, unknown>): void {
  console.log(JSON.stringify(row, (_key, value) =>
    typeof value === "bigint" ? value.toString() : value,
  ));
}

// getEvents takes either startLedger or cursor, never both. Start a few
// ledgers back; the node rejects a startLedger outside its retention window.
async function fetchPage(
  cursor: string | null,
): Promise<rpc.Api.GetEventsResponse> {
  if (cursor) {
    return server.getEvents({ filters, cursor, limit: 100 });
  }
  const { latestLedger, oldestLedger } = await server.getHealth();
  const startLedger = Math.max(oldestLedger + 1, latestLedger - 10);
  return server.getEvents({ filters, startLedger, limit: 100 });
}

async function main(): Promise<void> {
  let cursor: string | null = null; // load the stored cursor on restart
  for (;;) {
    const page = await fetchPage(cursor);
    for (const event of page.events) {
      const contract = event.contractId
        ? BY_ID.get(event.contractId.contractId())
        : undefined;
      if (!contract) continue;
      const topics = event.topic.map((topic) => scValToNative(topic));
      handle(contract, String(topics[0]), topics, scValToNative(event.value), {
        id: event.id,
        ledger: event.ledger,
        ledgerClosedAt: event.ledgerClosedAt,
        txHash: event.txHash,
      });
    }
    cursor = page.cursor; // store it with the ids you processed
    if (page.events.length === 0) {
      await new Promise((resolve) => setTimeout(resolve, 2_000));
    }
  }
}

void main();
```

Narrowing to one event is a topic filter. The topic is base64-encoded XDR, so it
is built rather than typed:

```ts
import { nativeToScVal } from "@stellar/stellar-sdk";

// AAAADwAAAAdjYl90cmlwAA==
const automaticBreach = nativeToScVal("cb_trip", { type: "symbol" }).toXDR(
  "base64",
);

const breakerFilter = {
  type: "contract" as const,
  contractIds: ["CCTZ5EUWWROUQIYHVRHGQKU4SA5LTZZFDI46NWH3R7CRP6XGQJKULQYE"],
  topics: [[automaticBreach]], // one pattern; use "*" for one wildcard segment
};
```

`topics` is a list of patterns and a match on any pattern is enough; each
pattern has one to four segments, where `"*"` matches exactly one segment and a
trailing `"**"` matches zero or more. `getEvents` takes `startLedger` or
`cursor`, never both, and a `startLedger` outside the node's retention window is
an error — which is why the example starts from `getHealth()`.

## Retention and reconciliation

Letting an entry lapse is not the same as deleting it, and it is not the same as
never having existed.

Every live entry is renewed on write and on its hot read path — 30 days before
expiry it is extended out to a full year (see
[SECURITY.md](./SECURITY.md) item 9). That covers core grants and admin,
policy rules and the default, breaker config/state and admin, multisig
proposals/owners/threshold, and payments policies, allowlists, bridge routes,
usage and admin. Payments replay markers are the exception: thirty days, because
a marker's job is to die.

For an indexer this means:

- **Absence is ambiguous.** A `grant`, `rule`, `policy` or `proposal` that
  returns `None` may have been archived, not revoked or never created. Do not
  derive "this capability never existed" from a missing record.
- **Reconcile against the views, not the gaps.** `live_ids` / `grants_of` /
  `grant` (core), `rules` / `rule` / `default_effect` (policy), `resources` /
  `config` / `state` / `is_tripped` / `remaining` (breaker), `live_ids` /
  `proposal` / `owners` / `threshold` (multisig), and `policy` / `usage` /
  `remaining` / `payment_receipt` / `bridge_receipt` (payments) are the
  authoritative live set. An entry missing from `live_ids` is simply not open
  any more; executed proposals and cancelled grants leave that list by design.
- **An archived entry must be restored before a contract can read it.** Off
  chain, an archived ledger entry and a never-written one look the same through
  `getLedgerEntries` (both absent). Restorative transactions are the only way to
  tell them apart.
- **Events age out too.** A Soroban RPC node only serves `getEvents` back to its
  retention window (`getHealth().oldestLedger`, `ledgerRetentionWindow`).
  Persist the cursor alongside the events you have applied, and treat a gap
  wider than the window as a reconciliation job against the views above, not as
  a backfill from events.
- **Deduplicate by `id`.** The RPC docs ask for it explicitly; a retried request
  can return events already seen. Ids embed the ledger and the event's tally, so
  they are stable.

## How these schemas were verified

`keygate-circuit-breaker`'s tests pin its event schemas directly, and this
document follows them:

- `events_pin_the_init_and_configure_schemas`
- `cb_use_carries_window_start_and_cumulative_usage`
- `automatic_breach_and_forced_trip_have_different_schemas`
- `rejected_operations_publish_no_business_events`

The other four crates have no event-schema tests yet; their tables here were
read from the `publish` call sites in each `src/lib.rs` (`grep 'publish('
keygate-*/src/lib.rs`). If a test and this document ever disagree, the test wins
and this document must be fixed in the same change.
