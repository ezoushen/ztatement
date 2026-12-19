# Rakazo read path

[Architecture](architecture.md) · [Example source adapter](space-origin.md) · [Card authorization](card-authorization.md)

Status: proposed on 2026-12-20. Nothing here is deployed. The existing origins stay until the owner approves a migration.

## Why this exists

The Rakazo adapter runs three services on the Rakazo host: the Space origin, the card origin and the card relay. Both origins run code inside Rakazo's api image and check that image by digest. When Rakazo rebuilds the image, each origin fails at its next 23-hour restart until someone re-pins it. One installation built four api images in four days. It needed two manual re-pins, and one of them followed a four-hour outage of every check.

The owner wants the Rakazo host to run only Rakazo. On the Rakazo side, setup should be at most one MCP connection and the [ztatement skill](../plugin/skills/ztatement/SKILL.md). Three properties must hold:

- `observed: true` still means an independent read of Rakazo's own records, never a bot's report.
- Every failure denies.
- Clients keep `verify_observation`, the roles and `/mcp`.

## Definition of done

1. Each candidate shape states the Rakazo-side setup, what runs where, how it survives a Rakazo rebuild and what trust changes. Each statement cites code or a live check.
2. The recommendation names the decision that cannot cheaply be undone and who makes it.
3. No accepted shape lets a bot's own account of a message produce `observed: true`.

## What Rakazo exposes

Checked against Rakazo main at `523fe40d` (2026-12-19) and against a live installation's public metadata. Paths are in the Rakazo repository.

| Interface | Reads messages | Credential | Can post as the account |
| --- | --- | --- | --- |
| MCP server `/api/mcp` | No. Its tools are `list_bots`, `create_task`, `get_task` and `send_task_message` (`apps/api/src/bot-access/bot-access.tool-definition.ts`). | An API key, or an OAuth grant with scope `mcp:use`. Each request also needs the browser session the grant came from (`packages/auth/src/mcp-oauth.ts`). | Yes. `create_task` posts a message. |
| Public API `/api/v1` | No. It serves models, chat completions and tasks (`apps/api/src/bot-access/public-api-routes.ts`). | An API key. Keys have no scopes (`packages/auth/src/api-keys.ts`). | Yes. |
| App RPC `threads.messages`, `threads.subscribe` | Yes. | A sign-in session only. Keys never open it (`enableSessionForAPIKeys: false`). | Yes. It is the full account. |
| Outbound calls | No. Task callbacks carry bot output. Audit forwarding is unsigned and carries no message content. | | |

Further limits:

- The RPC message view hides the client nonce and the run trigger and has no deleted state (`apps/api/src/threads/thread-message-pages.ts`). The live `thread.message.created` event omits the parent ID (`packages/db/src/threads/events.ts`).
- Postgres is internal to the Compose network by design, so bot containers cannot reach it (`infra/compose/docker-compose.postgres-host.yml`).
- Skills are text. A plugin holds skills and remote MCP servers. Hooks, automations and skill scripts are not supported (`docs/build-a-plugin.md`).
- A bot's tool call carries only the arguments the model wrote. Rakazo adds no identity or message data (`packages/adapters/src/mcp/`).
- A routine starts on a schedule (at least one minute apart), a watch (at least five minutes), a webhook, Git, email or an external chat app. Each run is a model turn. Nothing starts on a new Space message (`packages/contracts/src/routines/`, `packages/adapters/src/tools/schedule-timing.ts`).

Live check: the installation's protected-resource metadata lists only `mcp:use`. Its authorization server lists `mcp:use` and `offline_access`. An unauthenticated `tools/list` returns 401.

## Candidate shapes

### 1. The receiver host reads Rakazo and signs

**1a. Existing interfaces.** Only the app RPC reads messages, so the receiver host would hold the owner's sign-in session. That session can post as the owner. A compromised receiver host could then create real owner messages, and the reader would observe them as genuine. That breaks the Space claim. It also breaks the card design, which depends on the authorizer host being unable to forge the owner's reply. The view also hides the nonce and run trigger, and the session expires. Rejected.

**1b. Database over the network.** Rakazo would have to publish Postgres, which its Compose files keep internal on purpose. The receiver host would hold a database login and the Space key. Its SQL would track Rakazo's schema, which changed 69 times in 30 days. This needs configuration on the Rakazo host and trades the image pin for a schema pin. Rejected.

### 2. Rakazo provides it

**2a. Read-only account feed (recommended).** Rakazo adds one read-only interface. The feed reader and the signers run on the receiver host. See [the recommendation](#recommendation-2a).

**2b. Rakazo signs and pushes.** Rakazo gets an instance Ed25519 key and a worker job. The job reads committed message events, signs v1 snapshots and posts them to the receiver. A cursor table needs a migration. A rough estimate is 600 lines with tests. The change touches `schema.prisma`, the file that changes most often. It keeps signing off the receiver host. In exchange, Rakazo holds a signing key and ztatement's wire protocol.

### 3. A bot with the skill calls an MCP tool

The record reaches ztatement only as arguments the model wrote, and Rakazo adds no identity or data. `observed: true` would then mean that a bot said so. Freshness fails as well. A snapshot younger than 120 seconds needs a model turn at least every minute, about 1,440 runs a day. A watch starts at most every five minutes. Rejected.

## Comparison

| Shape | Rakazo-side setup | Runs where | After a Rakazo rebuild | Trust change |
| --- | --- | --- | --- | --- |
| 1a | MCP, skill and the owner's sign-in session | Receiver host | Works until the session expires | The receiver host can post as the owner |
| 1b | MCP, skill, published Postgres, a login and the Space key | Receiver host | Breaks on schema changes | The receiver host holds a database login and the Space key |
| 2a | MCP, skill and one read-only feed key, on a Rakazo release with the feed | Receiver host | Keeps working through a versioned interface | Observation and card keys move to the receiver host, each under its own user |
| 2b | MCP, skill, and Rakazo settings for the push URL and instance key | Rakazo and receiver | Keeps working once upstream | Signing stays off the receiver host; Rakazo holds a key and the protocol |
| 3 | MCP and skill | Receiver host | Keeps working | The claim becomes a bot's report. Rejected |

No shape keeps the claim with only an MCP connection and a skill. Nothing Rakazo exposes to that setup carries message data supplied by Rakazo itself.

## Recommendation: 2a

### The Rakazo interface

Rakazo adds a read-only credential that cannot post. It can be an API key with a dedicated read scope, or an MCP tool under a read-only OAuth scope. A key is preferable because it does not expire with a browser session. The interface returns the authenticated account's records, with every field supplied by Rakazo from its own database:

- A list of eligible threads, then each thread's events after a per-thread sequence, as the current [provider](../adapters/rakazo/group_port.mjs) does. This reuses Rakazo's event sequence, so it needs no migration.
- Each message the account sent, and each message in the account's direct threads with bots. For each message:
  - message ID, thread ID and Space ID;
  - thread kind (group, shared bot DM or private bot DM, with the bot ID);
  - sequence, creation time, role and author account;
  - origin class (typed in the app, API post, call or other);
  - parent ID, reply-preview kind (none, automatic preview of the parent, partial or multiple) and block shape.
- Invalidations: deleted, cleared and updated messages.
- SHA-256 over the exact stored UTF-8 text. The interface returns digests, not text, so plaintext never leaves Rakazo.

The change adds one route or tool and one scope. The authentication files it touches changed once or twice in 30 days.

### On the receiver host

- A feed reader runs under its own system user and polls every 15 seconds. It holds the read-only key and applies the current eligibility rules. It rejects any record with a missing field, an unknown kind or a cursor that moves backwards.
- The existing source runtime signs with the observation key and delivers to the local receiver.
- The card source reads the same feed and signs source proofs with the card source key. The card relay and its port go away.
- The reader needs outbound HTTPS to Rakazo through its own guard rule. The authorizer loses its relay rules.

### What changes in trust

- **Lost:** separation across hosts. Today a forged receipt or card source proof needs a key on the Rakazo host. With 2a, root on the receiver host is enough. Separate users still stop a compromised receiver or authorizer process from signing.
- **Unchanged:** the client claim. `verify_observation` returns no signature, so clients already rely on the receiver host's answer. Root there can already answer anything and sign authorizer decisions. The answer still rests on Rakazo's own records. It is read through an interface no model fills in, with a credential that cannot post.
- **Gained:** no ztatement code or credential on the Rakazo host, and no image pin.

### Cost per Rakazo upgrade

None once the feed is upstream, because it is a versioned interface. Until then it is one small branch on the owner's build, and it touches no database schema.

### What stays until the owner decides

The existing origins, relay and units stay, and re-pinning after each Rakazo rebuild remains the stopgap. Removing them needs the owner's approval after the feed is live and the new path passes end-to-end checks.

## The decision only the owner can make

Rakazo needs one change: either a read-only account feed (2a) or native signing (2b). It can arrive as an upstream proposal or as a branch on the owner's build. Without it, the choice is between the current origins and a weaker claim.

## Audit trail

| Check | Result |
| --- | --- |
| Source review of Rakazo's read interfaces | Only the session RPC reads messages. MCP and the public API cannot. |
| Spot check of the tool list, key scopes, OAuth session rule, routine limits, skill limits and event payload | Confirmed in the files cited above |
| Live metadata and unauthenticated `tools/list` | `mcp:use` only; 401 |
| Receiver host to Rakazo over HTTPS | Reachable through a per-user guard rule. The authorizer's webhook check returned 404 over verified TLS. |
| Rakazo rebuild frequency | Four api images in four days; two manual re-pins, one after a four-hour outage |
| Commits in 30 days to the files each shape touches | Authentication and bot-access files: one or two. `schema.prisma`: 69 |
