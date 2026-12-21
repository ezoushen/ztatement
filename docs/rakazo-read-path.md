# Rakazo read path

[Architecture](architecture.md) · [Example source adapter](space-origin.md) · [Card authorization](card-authorization.md)

Status: decided on 2026-12-20. The owner chose [option C](#decision): keep the current services. Since 2026-12-20 they have run on the Rakazo host under Docker Compose, in follow mode ([Rakazo-host services under Docker Compose](supervisor.md)). Options 2a and 2b were not built.

## Why this exists

The Rakazo adapter puts four ztatement services on the Rakazo host:

| Unit | Role |
| --- | --- |
| `ztatement-origin` | Space origin. Reads Rakazo inside its api image and serves a local feed. |
| `ztatement-space` | Space source. Signs receipts with the observation key and pushes snapshots to the receiver. |
| `ztatement-card-origin` | Card provider. Reads the card bot's direct thread inside Rakazo's api image. |
| `ztatement-card-source` | Card source. Signs source proofs with the card source key and serves them through an mTLS relay. |

Both origins check Rakazo's api image by digest. When Rakazo rebuilds the image, each origin fails at its next 23-hour restart until someone re-pins it. One installation runs all four units. Its card units run although [card authorization](card-authorization.md) is still documented as a proposal, and no card has been approved there yet. It built four api images in four days. It needed two manual re-pins, and one of them followed a four-hour outage of every check.

This record started from a request to run only Rakazo on the Rakazo host. On the Rakazo side, setup was to be at most one MCP connection and the [ztatement skill](../plugin/skills/ztatement/SKILL.md). These properties had to hold:

- `observed: true` still means an independent read of Rakazo's own records, never a bot's report.
- Every failure denies.
- Verification does not get weaker. Today a verifiable card statement needs one key on each host.
- Clients keep `verify_observation`, the roles and `/mcp`.

## Decision

The owner chose option C on 2026-12-20: keep the current services.

- **Rakazo side.** Rakazo keeps only the ztatement MCP entry and one ztatement skill. Rakazo's code does not change: no feed (2a) and no native signing (2b).
- **ztatement side.** The services stay on the owner's own hosts: the four units above on the Rakazo host, and the receiver, authorizer and signer on the receiver host.
- **The owner's constraints for the ztatement services.** Minimal configuration, a minimal resource footprint, and Go binaries deployed with one Docker Compose command. The Go and Compose design is in [Rakazo-host services under Docker Compose](supervisor.md).

Reasons:

- 2a and 2b each need a Rakazo code change, at least one more credential or setting, and a pinned Rakazo key. Neither meets "one MCP connection and one skill" (see [Options compared](#options-compared)).
- C changes no trust. The `observed: true` claim and the two-host card statements stay as they are.

### What C means for zloop approvals end to end

- **The card path does not change.**
  - zloop calls the receiver's `/mcp` front.
  - The authorizer opens a card through the bot's webhook.
  - The card source on the Rakazo host proves the owner's first direct reply over the mTLS relay.
  - A verifiable statement still needs the card source key and the signer key, on different hosts.
- **The card round still needs its unfinished Rakazo setup** from [card authorization](card-authorization.md): the webhook key, the bot's tool rules and the card routine.
- **Known cost: re-pinning.** Each Rakazo api rebuild stops both origins at their next restart, at most 23 hours later. Until someone re-pins them:
  - `verify_observation` denies every check once the last snapshot is 120 seconds old;
  - card lookups fail, so a pending approval cannot finish;
  - re-checks fail, so `decision` returns `unavailable` instead of `approved`.

  Nothing is approved by mistake. The cost is availability.

### Can the Compose deployment absorb the re-pin?

Yes, but only with the owner's approval, because it changes an origin check.

Both providers must run inside a Rakazo image. They load Rakazo's own database client, row security and content encryption (`nativeDb` in `adapters/rakazo/group_origin.mjs`). A Go rewrite can replace the supervisors around them, but not that code. The manual pin can still go:

- The supervisor reads the image of the running, healthy api container in the `rakazo` Compose project, and starts each provider in that same image. Nothing is pulled, because the image is already on the host.
- Before a provider serves, a canary runs the existing reference match (`adapters/rakazo/reference_check.mjs`) against one nominated message whose digest is pinned. A mismatch keeps the provider stopped and reports why.
- The other runtime checks still fail closed: grant, approval, row security, read-only transaction and record shape.

What changes in trust: "Rakazo runs the reviewed image" becomes "the provider runs the image Rakazo runs, and that image passes the canary".

- **No new capability:** anyone who can replace Rakazo's image already controls Rakazo and its records.
- **Lost:** a review step before each Rakazo upgrade. A semantic change that the canary and the shape checks miss would be read without review.
- **Gained:** the provider's database client stays in step with the running schema.

The owner approved this on 2026-12-20, and [Rakazo-host services under Docker Compose](supervisor.md) implements it. The Rakazo host has run it in follow mode since 2026-12-20, so a Rakazo rebuild no longer needs a manual re-pin.

## Definition of done

1. Each option states the Rakazo-side setup, what runs where, how it survives a Rakazo rebuild and what trust changes. Each statement cites code or a live check.
2. The record names the decision that cannot cheaply be undone and who makes it.
3. No accepted shape lets a bot's own account of a message produce `observed: true`. None lets one host forge a verifiable card statement.

## What Rakazo exposes

Checked against Rakazo main at `523fe40d` (2026-12-19) and against a live installation's public metadata. Paths are in the Rakazo repository.

| Interface | Reads messages | Credential | Can post as the account |
| --- | --- | --- | --- |
| MCP server `/api/mcp` | No. Its tools are `list_bots`, `create_task`, `get_task` and `send_task_message` (`apps/api/src/bot-access/bot-access.tool-definition.ts`). | An API key, or an OAuth grant with scope `mcp:use`. Each request also needs the browser session the grant came from (`packages/auth/src/mcp-oauth.ts`). | Yes. `create_task` posts a message. |
| Public API `/api/v1` | No. It serves models, chat completions and tasks (`apps/api/src/bot-access/public-api-routes.ts`). | An API key. Keys have no scopes (`packages/auth/src/api-keys.ts`). | Yes. |
| App RPC `threads.messages`, `threads.subscribe` | Yes. | A sign-in session only. Keys never open it: `enableSessionForAPIKeys: false` (`packages/auth/src/api-keys.ts`). | Yes. It is the full account. |
| Outbound calls | No. Task callbacks are HMAC-signed and carry only a task's bot output (`packages/adapters/src/tasks/task-callbacks.ts`). Audit forwarding is unsigned and carries no message content (`packages/adapters/src/webhooks/audit-forwarding.ts`). | | |

Further limits:

- The RPC message view hides the client nonce and the run trigger and has no deleted state (`apps/api/src/threads/thread-message-pages.ts`). The live `thread.message.created` event omits the parent ID (`packages/db/src/threads/events.ts`).
- Postgres is internal to the Compose network by design, so bot containers cannot reach it (`infra/compose/docker-compose.postgres-host.yml`).
- Skills are text. A plugin holds skills and remote MCP servers. Hooks, automations and skill scripts are not supported (`docs/build-a-plugin.md`).
- A bot's tool call carries only the arguments the model wrote. Rakazo adds no identity or message data (`packages/adapters/src/mcp/`).
- A routine starts on a schedule (at least one minute apart), a watch (at least five minutes), a webhook, Git, email or an external chat app. Each run is a model turn. Nothing starts on a new Space message (`packages/contracts/src/routines/`, `packages/adapters/src/tools/schedule-timing.ts`).

Live check: the installation's protected-resource metadata lists only `mcp:use`. Its authorization server lists `mcp:use` and `offline_access`. An unauthenticated `tools/list` returns 401.

## What the card path needs

The card contract at this revision carries plaintext and reads live:

- A statement body needs non-empty `text` (`validate` in `ztatement/statements.py`). The reply proof and the card body both carry the message text, and the reply's `parentDigest` is the digest of the card body (`ztatement/adapters/rakazo/source_adapter.py`).
- The authorizer approves when the first direct reply's text is exactly `核准`. Any other verified first reply becomes a signed statement and rejects the request for good (`ztatement/authorizer/service.py`).
- Every lookup and every `current` re-check reads Rakazo when it is asked (`handle_cards` in `ztatement/source/source_reader.py`). The provider accepts a reply only inside one gap-free event range that starts at the card (`adapters/rakazo/rakazo_provider.mjs`).
- The signer accepts a proof only under the card source key (`ztatement/approval/ct_signer.py`). The authorizer checks the source's `current` answer under that key and the signer's `status` under the signer key. The authorizer holds no signing key, and `decision` returns unsigned JSON.

So today a verifiable card statement needs the card source key on the Rakazo host and the signer key on the receiver host.

## Candidate shapes

### 1. The receiver host reads Rakazo and signs

**1a. Existing interfaces.** Only the app RPC reads messages, so the receiver host would hold the owner's sign-in session. That session can post as the owner. A compromised receiver host could then create real owner messages, and the reader would observe them as genuine. The view also hides the nonce and run trigger, and the session expires. Rejected.

**1b. Database over the network.** Rakazo would have to publish Postgres, which its Compose files keep internal on purpose. The receiver host would hold a database login and the Space key. Its SQL would track Rakazo's schema, which changed 69 times in 30 days. This needs configuration on the Rakazo host and trades the image pin for a schema pin. Rejected.

### 2. Rakazo provides it

**2a. Read-only account feed.** Rakazo adds one read-only interface. The Space path reads digests through it. The card path reads its threads in plaintext, live, and needs a decision on who signs. See [option 2a in detail](#option-2a-in-detail-not-chosen).

**2b. Rakazo signs and pushes.** Rakazo gets an instance Ed25519 key and implements both ztatement paths:

- for the Space path, a worker job that reads committed message events, signs v1 snapshots and posts them to the receiver;
- for the card path, the card lookup (the first direct reply in a gap-free range), source proofs in the `personal-statement/1` source domain and live `current` answers to a fresh challenge.

A cursor table needs a migration in `schema.prisma`, the file that changes most often. A rough estimate for the Space path alone is 600 lines with tests. The card path adds more, not estimated here. Signing stays off the receiver host. In exchange, Rakazo holds a signing key and two ztatement protocols, and upstream must accept them.

### 3. A bot with the skill calls an MCP tool

The record reaches ztatement only as arguments the model wrote, and Rakazo adds no identity or data. `observed: true` would then mean that a bot said so. Freshness fails as well. A snapshot younger than 120 seconds needs a model turn at least every minute, about 1,440 runs a day. A watch starts at most every five minutes. Rejected.

## Option 2a in detail (not chosen)

### The Rakazo interface

Rakazo adds a read-only credential that cannot post. It can be an API key with a dedicated read scope, or an MCP tool under a read-only OAuth scope. A key is preferable because it does not expire with a browser session. Every field comes from Rakazo's own database.

- **Threads and events.** A list of eligible threads, then each thread's events after a per-thread sequence, as the current [provider](../adapters/rakazo/group_port.mjs) does. This reuses Rakazo's event sequence, so it needs no migration.
- **Messages.** Each message the account sent, and each message in the account's direct threads with bots. For each message:
  - message ID, thread ID and Space ID;
  - thread kind (group, shared bot DM or private bot DM, with the bot ID);
  - sequence, creation time, role and author account;
  - origin class (typed in the app, API post, call or other);
  - parent ID, reply-preview kind (none, automatic preview of the parent, partial or multiple) and block shape.
- **Invalidations.** Deleted, cleared and updated messages.
- **Text.** SHA-256 over the exact stored UTF-8 text. Outside card threads the feed returns only digests, so that plaintext never leaves Rakazo.
- **Card threads.** For the account's direct thread with the configured card bot, Rakazo returns:
  - the exact text of the card and its replies, because the card contract needs it;
  - the events from the card to the reply as one gap-free range;
  - each answer signed with a Rakazo Ed25519 key, over the records and a caller-supplied nonce.

The authentication files the change touches changed once or twice in 30 days. The signing key is the larger part of the change.

### On the receiver host

- **Space path.** A feed reader runs under its own system user and polls every 15 seconds. It holds the read-only key, applies the current eligibility rules and rejects any record with a missing field, an unknown kind or a cursor that moves backwards. The Space source moves here unchanged: it signs receipts with the observation key and delivers to the local receiver.
- **Card path.** The card source moves here without a key. Each lookup and each `current` re-check queries Rakazo live with a fresh nonce, never the Space poll. The card source turns Rakazo's signed answer into the statement body.
- **Card contract change.** Rakazo's signature replaces the card source key's signature as the source evidence:
  - the signer and verifier pin Rakazo's public key and check that the body matches the signed records (`ztatement/statements.py`, `ztatement/approval/ct_signer.py`, `ztatement/mcp/t3_verify.py`);
  - the source builds bodies from Rakazo's records (`ztatement/adapters/rakazo/source_adapter.py`, `ztatement/source/source_reader.py`);
  - the authorizer checks Rakazo's signed `current` answer (`ztatement/authorizer/service.py`).

  Bodies keep their plaintext. The rule that `核准` approves and any other verified first reply rejects with a signed statement does not change.
- **Network.** The card relay and its port go away. The reader and card source need outbound HTTPS to Rakazo through their own guard rules. The authorizer loses its relay rules.

### What changes in trust

- **Today.** Root on the receiver host can already spoof the unsigned `verify_observation` and `decision` answers over HTTPS. It cannot forge a verifiable card statement, because that also needs the card source key on the Rakazo host.
- **Space path.** Root on the receiver host could also sign receipts. Stored receipts then no longer show that the Rakazo host saw the message. The client claim does not change, because the answers were already unsigned. Answers still rest on Rakazo's records, read through an interface no model fills in, with a credential that cannot post.
- **Card path.** No change. A verifiable statement needs Rakazo's key and the signer key, which stay on different hosts.
- **Gained.** No ztatement code or credential on the Rakazo host, and no image pin.

### Why not the other card variants

- **Card source key on the receiver host.** This needs no signing in Rakazo. But both keys of a card statement would sit on one host, and root there could forge verifiable card statements. That weakens verification. It stays out unless the owner accepts it explicitly.
- **Card units stay on the Rakazo host.** The goal fails for the card path, and its image re-pins continue.

## Options compared

| Option | Rakazo-side setup | On the Rakazo host | After a Rakazo rebuild | Trust |
| --- | --- | --- | --- | --- |
| 2a with Rakazo-signed card records | A Rakazo build with the feed and card-record signing (upstream, or a branch on the owner's build); one read-only feed key; pin Rakazo's public key; MCP and skill | Rakazo only | Keeps working through a versioned interface | Receipts lose host separation, the client claim is unchanged, card statements keep two hosts. Card contract changes in six files. |
| 2b | A Rakazo build that implements both ztatement paths; Rakazo settings for the push URL and its key; pin Rakazo's public key; MCP and skill | Rakazo only | Keeps working once upstream; until then the branch carries a `schema.prisma` migration | No change; Rakazo holds the key and two ztatement protocols. The largest Rakazo change. |
| C: keep the current services (chosen) | MCP and skill only | Four ztatement services | Every api rebuild stops both origins until someone re-pins them | No change |

No option meets "at most one MCP connection and one skill" with nothing else to manage. Keeping the services meets the Rakazo-side setup but leaves four services and the re-pin loop on the Rakazo host. 2a and 2b remove those services. Each needs a Rakazo code change, at least one more credential or setting, and pinning Rakazo's key. The closest fit to the owner's request is 2a with the card source key on the receiver host. It still needs the feed in Rakazo, but only one feed key and no signing there. It weakens card statements as described above.

### Cost per Rakazo upgrade

For 2a, none once the feed is upstream, because it is a versioned interface. Until then it is one branch on the owner's build, with no database schema change. For 2b, the same once upstream. Until then its branch carries a migration in the most frequently changed file. For C, each api rebuild needed a manual re-pin until 2026-12-20. On that day the approved automatic follow described under [Decision](#decision) was deployed. Since then the origins follow the running api image, and an upgrade needs no re-pin while the canary pin still matches.

## Audit trail

| Check | Result |
| --- | --- |
| Source review of Rakazo's read interfaces | Only the session RPC reads messages. MCP and the public API cannot. |
| Spot check of the tool list, key scopes, OAuth session rule, routine limits, skill limits, event payload and outbound calls | Confirmed in the files cited above |
| Live metadata and unauthenticated `tools/list` | `mcp:use` only; 401 |
| Card contract at this revision | Plaintext bodies, live lookups and re-checks, gap-free reply range, and two keys on two hosts. Files cited under [What the card path needs](#what-the-card-path-needs). |
| Receiver host to Rakazo over HTTPS | Reachable through a per-user guard rule. The authorizer's webhook check returned 404 over verified TLS. |
| Rakazo rebuild frequency | Four api images in four days; two manual re-pins, one after a four-hour outage |
| Commits in 30 days to the files each shape touches | Authentication and bot-access files: one or two. `schema.prisma`: 69 |
