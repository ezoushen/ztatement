# Card authorization (proposal, not deployed)

Purpose: when a workflow pauses for the owner, approve the paused action with the owner's own Rakazo reply. The reply goes to a card that a designated bot posted. A separate authorizer service binds that reply to one exact request and lets the workflow consume the approval once. The authorizer reads nothing from T3 and needs no T3 credential.

Nothing here is installed. Real pins, keys, tokens, certificates and the Rakazo setup still require the owner's separate approval. The wire contract for the workflow is [authorizer-interface.md](authorizer-interface.md).

## Flow

1. The workflow gate calls `open` with `zloop_run`, `action`, `card`, `revision`, `target` and a TTL of at most 3600 s. The service stores the request and calls the bot's Rakazo inbound webhook with `{"event": "zloop-card", "request": "<id>"}`.
2. The webhook starts the bot's card routine in the owner's direct thread with the bot. The routine calls `card(request)` and posts the text unchanged with Rakazo's `message_user` tool.
   - It must not post the card as its final reply. That event carries no `seq`, may add step blocks, and is refused.
   - `message_user` trims the text, redacts configured secret values, and cuts it past 500 UTF-16 units (`RAKAZO_MESSAGE_USER_MAX_CHARS`). So `open` refuses a request whose card would exceed 500 units.
   - The card's first line is `zloop 授權請求 <id>`.
3. The owner replies directly to that card in the Rakazo UI. Only the first direct reply to the card counts. `核准` approves; any other text rejects the request for good. Rakazo stores the card's first line as the reply's automatic `replyQuote`. That quote is accepted; a passage the owner picks is not.
4. The reply starts a new bot run. That run sees only the quoted first line in `<reply_target>`, so it reads the id from it. It calls `card(request)` for the exact text and sends `submit(request, card)`. The authorizer then runs the whole chain itself:
   - It checks that the text equals its own card text for the request.
   - It asks the source, over the mTLS relay, to find the bot's only root card with that text inside the request window and the first direct reply to it. The source returns the reply's proof and the card's body.
   - It has the account-only signer sign the proof.
   - It checks the statement with the pinned verifier (`project_verify.py`, `account-only` profile).
   - It relays a fresh signer status for the verifier's challenge.
5. The gate calls `decision` with the same five fields. An approved request is re-checked against the source and the signer, then returned as `approved` once.

The bot only relays. It sends a request id and a card text. Ids, authors and times come from the source, so a wrong card, a changed card or an answer to another card denies. The bot cannot produce an approval.

## Components

| Piece | Change |
|---|---|
| [cards.py](../ztatement/adapters/rakazo/cards.py) | Checks the UTF-16 budget and delivers the webhook with a stable idempotency key. An ignored response leaves delivery pending. |
| [source_adapter.py](../ztatement/adapters/rakazo/source_adapter.py) | `card_body`, `RakazoSource(card_bot=…)` and `RakazoSource.card`. The parent may be a root card from the designated bot, with no API mark and no edits. The reply must still be the account's own message; bot replies are refused. |
| [committed_source.py](../ztatement/adapters/rakazo/committed_source.py) | When `cards=True`, projects bot card rows (no author, no API delegation). It accepts a reply's `replyQuote` only as the server's automatic preview: non-empty, equal to the committed `replyPreview.text`, and only on a reply. This is the rule the space-origin adapter uses. A root message must not carry a preview. |
| [source_reader.py](../ztatement/source/source_reader.py) | Card mode (`"cards": true`, scope `space, group, thread, subject, bot`, `index`). `{"op": "card", "digest", "after", "before"}` finds the card by the SHA-256 of its text with `after <= createdAt < before` (at most 3600 s). It returns `{"source": proof, "card": body}` for the first direct reply and records ref → card and reply in the SQLite index. `{sid, ref, challenge}` re-reads that pair; an unknown ref is reported inactive. `group: null` means the account's direct thread with the bot. |
| [rakazo_provider.mjs](../adapters/rakazo/rakazo_provider.mjs) | `resolveCardScope` and `createCardProvider`. A lookup reads at most 200 bot root messages in the window and refuses more. It needs exactly one with a single text block whose digest matches. It then takes the first direct reply by `seq`, from any author, and checks both records for a single creation event and applies the API-grant checks. Rakazo prunes transient progress and thinking events. Card lookup and revalidation tolerate sequence gaps, require a card less than 24 hours old and reject any clear or message deletion from card creation to the thread head. This relies on Rakazo retaining durable message events throughout that window. If that first reply is not the account's own, the read fails. For a DM, binding reads the bot's `conversationMode` and picks the shared thread or the owner's member thread. A mode switch keeps both threads, so it needs a new binding and new `conversation` pins. |
| [ct_signer.py](../ztatement/approval/ct_signer.py) | `account-only` profile. The proof is `{"source"}` with no owner UV. The ledger holds one statement per reply and must not carry the `single_statement` index. The acceptance profile is unchanged. |
| [t3_verify.py](../ztatement/mcp/t3_verify.py) / [acceptance.py](../ztatement/approval/acceptance.py) | `account-only` profile. It accepts only an `account-only` reply with `replyTo` and `parentDigest`, so API posts are refused. |
| [authorizer/](../ztatement/authorizer/) | An independent MCP backend behind the receiver's front. `zloop` role: `open`, `decision`. `zozo` role: `card`, `submit`. It has no network listener and no client token: it serves the Unix socket systemd passes it, and the front names the backend role in the `ztatement-role` header. The service keeps its state in SQLite and holds no source, signer or owner key. It holds the bot's webhook key. |
| [central.py](../ztatement/mcp/central.py) | The receiver's HTTPS MCP edge, and the one MCP front. Each bearer token resolves to one role in the receiver's role table, and the role's `toolAccess` decides which tools that connection lists and calls. `verify_observation` runs in the receiver. A card pair is forwarded to the authorizer's socket. See [One MCP front](#one-mcp-front). |

## One MCP front

Clients see one MCP endpoint: the receiver's `https://<receiver name>/mcp`. The bearer token decides what a connection gets:

| Role's `toolAccess` | Lists and calls | Where it runs |
|---|---|---|
| `[]` | nothing | |
| `["verify_observation"]` | `verify_observation` | the receiver |
| `["open", "decision"]` | `open`, `decision` | the authorizer, role `zloop` |
| `["card", "submit"]` | `card`, `submit` | the authorizer, role `zozo` |
| `verify_observation` and one pair | both | both |

- **Role table.** The receiver's `mcp.auth`, `mcp.peers`, `mcp.toolAccess` (and `sourceAccess`, `expiresAt`) are the one role table. An unknown or wrong token, a wrong `Host`, an `Origin` header or another peer IP gets `401`, as before. A list may hold one card pair at most, and only whole. `mcp.cardBackend` names the authorizer's socket, `/run/ztatement-card-mcp/authorizer.sock`. It must be set exactly when a role holds a pair.
- **Dispatch.** For a role with a pair, `tools/list` returns the receiver's own tools, then the authorizer's tools for that pair. A call to `verify_observation` stays in the receiver, with its own checks, when the role's list holds it. A call to the role's pair goes to the backend role, which checks its own arguments. The receiver refuses any other name itself, as the backend role would and whether or not the authorizer is up: `invalid_arguments` for zloop, `DENIED` for the card bot. The front sets the backend role from the token's role; a client's own `Ztatement-Role` header is not passed on. So the zloop contract in [authorizer-interface.md](authorizer-interface.md) holds unchanged behind the front. A role with the zloop pair takes POST only.
- **Authorizer down.** Its tools leave the list, and calls to them fail as the authorizer's own failures read: `unavailable` for zloop, `DENIED` for the card bot. `verify_observation` keeps working.
- **Privilege split.** The receiver holds the public TLS key, the role table and the observation store. The authorizer holds the webhook key, the relay identity and the signer socket. Neither process gets the other's. The authorizer's socket is `ztatement-card-authorizer.socket`, mode 0660, group `ztatement-card-front`. The receiver joins that group through the drop-in `ztatement-space.service.d/ztatement-card-front.conf`, which card staging places. A receiver that is taken over can call the two pairs as any role, but it cannot sign, post as the bot or forge the owner's reply: `submit` still needs the source's proof of that reply.

## Authorizer rules

- **Card text:** `submit` must carry exactly the service's own card text for the request. The source must find exactly one root card from the bot with that text inside `[issued_at, expires_at)`.
- **First direct reply:** only the first direct reply to that card counts, whoever wrote it. If it is not the owner's plain UI reply (another account, the bot, an API post, a picked quote, edited or deleted), the request can no longer be approved. Later replies, other quotes and other messages never count.
- **Reply text:** `核准` approves. Any other verified first reply makes the request `rejected`, and that is final.
- **Statement:** both verifier calls pass, the statement is `account-only` with `active` status, and it is for that reply.
- **Card binding:** `replyTo` is the card id the source returned. `parentDigest` equals the digest of the card rebuilt from the service's own text, scope and bot, with the source's card id and time.
- **Request window:** `issued_at <= card createdAt <= reply issued < expires_at`.
- **300 s window:** the statement must still be inside its own window when the service records it. The request must not have expired.
- **Card length:** `open` refuses a card longer than 500 UTF-16 units. The length is 136 plus the five shown values ([interface](authorizer-interface.md#d-fields)).
- **Fields:** a `target` integer must lie within ±(2^53 − 1), the range RFC 8785 carries exactly. Outside it, `open` and `decision` answer `invalid_arguments` instead of failing at the digest.
- **Endpoint:** POST only. `GET` would hold an idle event stream open, so it and `DELETE` return `405`. A zloop error is exactly one code; a bot error is exactly `DENIED`.
- **Decision:** zloop must send the same five fields, or the answer is `mismatch`. An approved request is re-checked before it is returned:
  - source inactive (card or reply edited or deleted): `invalidated`
  - signer inactive while the source is active (owner revocation): `revoked`
  - re-check cannot finish: the `unavailable` error, and nothing changes
  - deadline passed: `expired`
  - otherwise `approved`, once; then `consumed`, which names the statement after the same re-check
- **Reuse:** `open` with the same fields returns the request that is still open or approved and not expired, and retries a failed webhook.
- **Single use:** one statement approves one request, and a request is consumed once. State survives restarts.
- **Failures:** any failure or timeout in the source relay, signer, status relay or verifier denies `submit`. The request stays open, so the bot may retry inside the 300 s window.

## Configuration

`ztatement/authorizer/server.py config.json` with exactly these keys. It serves the socket systemd passes as descriptor 3, and has no listener, TLS pair or token of its own:

| Key | Content |
|---|---|
| `state` | Absolute SQLite path |
| `verifier` | Path to account-only verifier pins (the `project_verify.py` format). Its `source` and `signer` keys also check the re-check at `decision`. |
| `bot` | Card bot id |
| `signer` | Signer Unix socket |
| `relay` | `host`, `port`, `ca`, `cert`, `key` and `peer` for the mTLS source relay |
| `webhook` | `url` (`https://<rakazo>/api/v1/bots/<bot>/webhook`), `secret` (absolute path to a 0600 file with the bot's webhook key) and optional `ca` |

The webhook call sends `Authorization: Bearer <key>` and `Idempotency-Key: zloop-card-<id>`, with a 5 s timeout. A reply other than `200`, or `{"ignored": true}` (no routine started), counts as not notified.

## Read-only checks of real Rakazo data

Status: not performed. The agent has no read-only path to the real Rakazo instance. Reaching it needs access to the Rakazo host or the owner's Rakazo session, and both are outside the agent's bounds. Nothing was read, sent or changed. The facts below come from Rakazo's source (commit `3dc49200c`); the values still have to be read by the owner.

| Item | Owner reads it with | What the source says | Effect |
|---|---|---|---|
| Bot conversation mode and DM thread | the bot panel's Conversations row, or `bots.get` → `conversationMode` | Default `shared`. `shared` uses the bot's shared thread; `private` uses the owner's member thread. A switch keeps both threads. The thread id is resolved on the host by `resolveCardScope` when the binding is made. | It becomes the `conversation` pin. A wrong pin finds no card, so nothing can be approved (fails closed). Do not switch the mode after binding. |
| Bot creator | `bots.get` → `ownerId` | A webhook delivery runs only the creator's routines, in the creator's chat with the bot (`webhook-inbound.ts`). | It must be the owner. Otherwise the card lands in someone else's chat and cannot be approved. |
| `CHAT_HISTORY_RETENTION_DAYS` | the Rakazo API process environment, on the host | Unset means messages are kept forever (the default). A whole number of days deletes older messages and events. | Unset or any whole number of days ≥ 1 is fine: a request lives at most 1 hour. Nothing to change. |
| `RAKAZO_MESSAGE_USER_MAX_CHARS` | the same environment | Unset or invalid means 500. | It must be unset or ≥ 500. A smaller value cuts the card, its digest never matches, and nothing can be approved (fails closed). |
| Other routines that match `zloop-card` | `routines.list` for the bot, or its routine list | A webhook trigger with no condition starts on every delivery. All matching routines of the creator run together in one run, with their prompts joined. | Every other active routine with its webhook trigger on needs a condition that does not match `zloop-card`. Otherwise its prompt runs alongside the card routine. |
| The bot's MCP assignments | `mcp.assignments.list({botId})`, or Integrations | `mcp.assignments.replace` deletes the assignments it is not given. Allowed tools use the server's own names (`card`, `submit`). | List them before restricting (setup step 3). |
| `message_user` approval in a webhook run | settled from source; no live check | `message_user` is one of the built-ins a webhook run may call without approval (`OUTSIDE_RUN_SAFE_BUILTIN_TOOLS` in `action-approval.ts`). MCP tools are gated: `submit` matches Rakazo's mutating-name pattern, and `card` is not a read-only name. An Allow rule passes an MCP call in a webhook run. Allow rules are ignored only for screenshots, bot-fleet writes and routine writes made after outside content. | No rule is needed for `message_user`. Both MCP tools need Allow rules (setup step 4). Without one, the routine's `card` call waits on an approval that expires after 30 minutes. The owner-started `submit` run would wait for the owner and could miss the 300 s window. |

## Deployment inventory (not deployed)

Two hosts. The Rakazo host runs Rakazo's database, the card provider and the card source. The authorizer host runs the receiver, the authorizer, the signer and the status relay. Rakazo and zloop reach the authorizer only through the receiver's existing HTTPS MCP entry, with its publicly trusted certificate. Nothing below exists on any host yet. Every key and token is generated on the host that uses it and stays there. None goes into a chat, a repository or a ticket.

### Packaging

`ops/package.py` builds two bundles from a committed revision. Each holds its files, the unit templates with the revision filled in, `REVISION`, `ROLE`, `vendor/` and a `MANIFEST` of SHA-256 sums. Every unit except the card origin's runs `/usr/bin/python3 -IB /opt/ztatement/card-v1/<revision>/ops/card_launch.py <program> <config>`. The launcher puts the release and its `vendor/` first on the path, so nothing outside the release is imported.

`card-source` also carries the card provider: `ops/card_origin.mjs`, `adapters/rakazo/card_origin.mjs` with its imports, `ops/card_supervisor.py` and `ops/site.json`. Like the Space `source` bundle, it binds the operator-reviewed site profile passed as `site` (same keys, non-empty strings) and otherwise ships the repository's placeholder. `card-authorizer` refuses a `site` profile.

| Bundle | Host | Python, dependencies | Unit | User, group | Command | Config |
|---|---|---|---|---|---|---|
| `card-source` | Rakazo host | 3.12, `ops/source312.txt` | `ztatement-card-origin.service` | root | `card_supervisor.py start` | `/var/lib/ztatement-site/card/approved`, `/etc/ztatement-card/source.json` |
| | | | `ztatement-card-source.service` | `ztatement-card-source` | `relay source` | `/etc/ztatement-card/source.json` |
| `card-authorizer` | authorizer host | 3.13, `uv.lock` | `ztatement-card-authorizer.socket` + `ztatement-card-authorizer.service` | `ztatement-authorizer`; socket group `ztatement-card-front` | `authorizer` | `/etc/ztatement-card/authorizer.json` |
| | | | `ztatement-card-signer.socket` + `ztatement-card-signer@.service` | `ztatement-signer`; socket group `ztatement-authorizer` | `signer`, one process per connection | `/etc/ztatement-card/signer.json` |
| | | | `ztatement-card-current.service` | `ztatement-relay`, group `ztatement-signer` | `relay current` | `/etc/ztatement-card/current.json` |

The units check `MANIFEST` before they start, except the per-connection signer: its release is the one the authorizer already checked. All units have an empty capability set, a read-only system, private `/tmp` and devices, and no core dumps. The signer may open only Unix sockets. The authorizer reaches the verifier through the same launcher.

The card provider (row 1) runs in a container under `ztatement-card-origin.service`. See [Card provider launcher](#card-provider-launcher).

### Deployment decisions

- **Address.** There is no authorizer port. Clients use the receiver's MCP endpoint, which keeps its port and certificate; the receiver forwards the card pairs over `/run/ztatement-card-mcp/authorizer.sock`.
- **Rakazo.** `MCP_ALLOW_PRIVATE_ENDPOINT=true` must be set on Rakazo's API and worker, or Rakazo refuses the tailnet URL. The setting lifts the private-address refusal for every MCP server of that Rakazo instance.
- **Host guard.** The authorizer host keeps a guard table whose incoming and outgoing chains drop by default. The authorizer needs no inbound exception, so the incoming chain, whose baseline the receiver's ingress checks, stays as it is. `ops/card_guard.py` adds only these outbound exceptions, and every other tailnet or private address stays blocked:
  - TCP to the source relay's host and port, only from `ztatement-authorizer` and `ztatement-relay`;
  - TCP 443 to the webhook host's address, only from `ztatement-authorizer`.

  `guard.json` holds `table`, `interface` and `webhook`, the one address the webhook URL's name must resolve to. Where the host's resolver cannot resolve that name, the operator adds it to `/etc/hosts`. Every rule carries the tag `ztatement_card_v1`. The unit opens them as root before the start and closes them after the stop; opening first removes any tagged rule left from an earlier run or release, inbound ones included. A wider exception needs a new review.
- **Receiver guard.** The receiver's ingress is unchanged and the card units no longer depend on it. Its config's `"card": true` option, which opened a separate authorizer port, must stay off.
- **TLS.** Only the receiver terminates TLS, with its own pair. The authorizer has no TLS pair. A renewal still restarts the authorizer after the receiver, which is harmless.
- **mTLS.** There is one client identity on the authorizer host, with a 0600 copy each for `ztatement-authorizer` and `ztatement-relay`. Giving each its own identity would need a source that accepts two peers.
- **Python.** The authorizer host has 3.13 and the Rakazo host 3.12, as the bundles expect. `card_facts.sh` checked both.

### Card provider launcher

The provider runs in Rakazo's trust domain, as the Space origin does (`ops/origin.mjs`):
- Rakazo's database client from its image;
- a dedicated reader login with row security through `runAsTenant`;
- message content decrypted with a delegated Space key under a grant whose purpose is `card-authorization`.

Written:
- `adapters/rakazo/card_origin.mjs` and the entrypoint `ops/card_origin.mjs`.
- The origin binds the bot's direct thread once, then serves the provider on a private socket.
- Its `authorize` accepts only that bot and thread. It runs the same read-only, row-secured check as the Space origin (`permittedRead`) and returns no API delegations, so a reply sent through the API never counts.
- `authority()` reads a grant only under the purpose it is given. A card grant never has a direct-message start.

The card provider uses its own reader login, `ztatement_card_reader`, because the Space origin's supervisor drops and recreates `ztatement_reader` on every cycle.

The grant comes from the site issuer's card mode; see [Issuing the card grant](#issuing-the-card-grant).

Supervisor, `ops/card_supervisor.py` with `ztatement-card-origin.service`, modelled on `ops/standing_origin.py`. It shares nothing with the Space origin: its own login, container, marker, directories and approval, and no Space file in the bundle.
- **Approval.** `/var/lib/ztatement-site/card/approved` (root, mode 0600) holds `{"request", "readerKey", "grant"}`, the format `standing_origin.py` reads. The grant must have purpose `card-authorization` and reader `ztatement_card_reader`, the site's Space and audience, and the subject of the source's scope. It must be standing (`expiresAt` is the revocation date) and have no `directFrom`. The supervisor checks the approval again every two seconds and stops if it changes.
- **Scope.** The bot comes from `reader.scope` in `/etc/ztatement-card/source.json`, so the origin and the source serve the same bot. The supervisor passes it to the container as `binding.json`.
- **Login.** Each start drops any earlier `ztatement_card_reader` and creates it again with a random password, a 24 h expiry and `SELECT` on the same nine tables as the Space reader. Its comment holds the marker `ztatement-card-<request>`. Cleanup drops a login only when its comment equals the marker in `/run/rakazo-ztatement-card/approval`. The unit restarts every 23 h.
- **Container.** `ztatement-card-origin` runs Rakazo's image as 59010:59011, read-only, without capabilities, with the release and `/run/rakazo-ztatement-card` (grant and binding, read-only) and `/run/ztatement-card` mounted. It runs `ops/card_origin.mjs`. The login and the delegated key reach it only on stdin.
- **Socket.** The provider creates `/run/ztatement-card/provider.sock` in a directory that only the container's user owns, as `startProvider` requires. Once it is ready, the supervisor gives the directory (0750) and the socket (0660) to root and group `ztatement-card-source`, which is the owner and the permission that `source_reader.fetch` accepts. The Space feed instead keeps its provider uid, which the Space watcher checks on the connection, and gets only the watcher's group.
- **Order.** The source unit starts after the origin. It reads the socket for each request, so an origin restart needs no source restart.

Not written yet:
- the reviewed digests of Rakazo's API image and database in `ops/card_supervisor.py` (`IMAGE`, `PG`), which hold placeholders as in the Space supervisor.

### Staging

`stage_card(role, revision, sha256, archive, configs)` in `ops/stage.py` runs as root on the role's host, by an operator who is authorized to deploy. `configs` maps each config file name to reviewed JSON bytes kept outside Git:
- `card-source`: `source.json`, whose `reader.provider` must be `/run/ztatement-card/provider.sock`
- `card-authorizer`: `authorizer.json`, `verifier.json` (the pins), `signer.json`, `current.json` and `guard.json`

It runs these steps in order and stops at the first failure:
1. Check the machine type and the Python version: 3.12 for `card-source`, 3.13 for `card-authorizer`.
2. Check the config files against the paths the units fix:
   - the authorizer's keys (no listener, TLS pair or token), its signer socket and its pins path;
   - the host guard's exceptions, through `card_guard.plan`;
   - the state, ledger and status-socket directories, and the source index;
   - the same pins in `signer.json` and `verifier.json`, with the card audience (inventory row 10);
   - the same relay host, port and peer for the authorizer and the status relay.
3. Unpack the release into `/opt/ztatement/card-v1/<revision>`, with the same checks as the other roles.
4. Refuse if an installed config or unit already has other content. Replacing one is a deliberate step.
5. Import the role's programs from the release as `nobody`.
6. Create the missing system users, each with its own group and no login shell, and for `card-authorizer` the group `ztatement-card-front`.
7. Run `systemd-analyze verify` on the release's units.
8. Place the files:
   - the configs: owner root, the unit's group, mode 0640;
   - the signer's empty ledger: mode 0600; an existing ledger keeps its content;
   - the units, in `/etc/systemd/system`: mode 0644;
   - for `card-authorizer`, the receiver's drop-in `ztatement-space.service.d/ztatement-card-front.conf`: mode 0644. It takes effect when the receiver restarts.

It does not reload systemd and does not enable or start a unit. It creates no key, certificate, token or pin. Those files must be in place before the units are enabled.

### Items

| # | Item | Where | Made by | Form |
|---|---|---|---|---|
| 1 | Card provider: the Node host process with Rakazo's database client | Rakazo host | operator, after the owner approves reading Rakazo rows | a read-only database role for the scoped thread; the process reads the owner's replies to the bot by design |
| 2 | Source key (Ed25519) | Rakazo host | generated on the host | 32-byte file, 0600, `ztatement-card-source`; public hex → pins `source` |
| 3 | Source index | Rakazo host | created by the reader | SQLite in `/var/lib/ztatement-card-source` |
| 4 | Relay mTLS identities: one for the source, and one client identity on the authorizer host | both hosts | generated on each host (as `ops/provision.py` does for the Space relay) | EC P-256 certificate and key, 0600; each side pins the other's SHA-256 fingerprint. The source pins a single peer, so the authorizer and the status relay share the client identity: one copy for each user. |
| 5 | Status relay socket (`current`) | authorizer host | the relay, in `/run/ztatement-card-current` (0750) | Unix socket, 0660, owner `ztatement-relay`, group `ztatement-signer` |
| 6 | Signer key (Ed25519) | authorizer host | generated on the host | 32-byte file, 0600, `ztatement-signer`; public hex → pins `signer` |
| 7 | Owner revocation key (public) | signer config `owner` | **the owner** | the owner's own Ed25519 key. Its private half never leaves the owner. This is first trust and cannot be generated for the owner. |
| 8 | Signer ledger | authorizer host | created empty at install; the signer refuses a missing ledger | `/var/lib/ztatement-card-signer/ledger.db`, 0600, without the `single_statement` index |
| 9 | Signer socket | authorizer host | `ztatement-card-signer.socket` | `/run/ztatement-card-signer/sign.sock`, 0660, owner root, group `ztatement-authorizer` |
| 10 | Verifier pins | authorizer host | operator, from the read-only checks | `profile: account-only`; `issuer` = Space id, `subject` = owner account id, `conversation` = resolved DM thread id, `audience` = `urn:t3:project:mcp:00000000-0000-4000-8000-000000000001`, `signer` (6), `source` (2). The audience is fixed: the card source signs with it (`source_reader.AUDIENCE`) and the authorizer's verifier accepts no other. It is not the site profile's audience, which only the card grant carries. Staging refuses any other value. |
| 11 | Authorizer socket | authorizer host | `ztatement-card-authorizer.socket` | `/run/ztatement-card-mcp/authorizer.sock`, 0660, owner root, group `ztatement-card-front`; the receiver's binding names it as `mcp.cardBackend` |
| 12 | Client tokens and their roles | the receiver's binding (`mcp.auth`, `mcp.peers`, `mcp.sourceAccess`, `mcp.toolAccess`) | the existing receiver tokens; a zloop token generated on a host: 32 random bytes, as 64 hex | Only `sha256(token)` goes into `auth`. The zloop role gets `["open", "decision"]`, the zloop host's address as its peer and a nonempty `sourceAccess` list of configured source IDs: the receiver refuses a binding in which any role in `auth` lacks one, even a role without `verify_observation`, which never reads a source. Its token goes to the zloop host's `token_file` (0600). The Rakazo role adds `card` and `submit` to its list, so Rakazo keeps its one server entry and token. No token goes to the authorizer. |
| 13 | Authorizer state | authorizer host | created by the service | SQLite in `/var/lib/ztatement-card-authorizer`, 0700 |
| 14 | Webhook key file | authorizer host | **the owner** reveals it in Rakazo; written on the host | `/etc/ztatement-card/rakazo-webhook.key`, regular file, 0600, `ztatement-authorizer` |

## Rakazo setup (not done)

Split by who can do it. Every step needs the components above to be running first.

**The owner in the Rakazo UI** (needs the bot creator's own account):

1. **Confirm the bot.** Read `ownerId` and `conversationMode` (read-only checks above). Stop if `ownerId` is not the owner.
2. **Keep the one ztatement server entry.** Do not add a second MCP server: the card pair comes through the existing entry for the receiver, with its URL (`https://<receiver name>/mcp`) and its token unchanged. Note the entry's slug; the tool names become `mcp__<slug>__card` and `mcp__<slug>__submit`. Rakazo shares that token across its bots, so do step 3 before the receiver's Rakazo role gains the pair.
3. **Give the pair to the card bot only.** For each bot assigned to that server, call `mcp.assignments.list({botId})`, then `mcp.assignments.replace({botId, assignments})` with every listed assignment unchanged except that server's entry:
   - the card bot: `{"serverId": "<server id>", "allowAllTools": false, "allowedTools": [<the tools it has now>, "card", "submit"]}`;
   - every other bot: `"allowAllTools": false` and an explicit list without `card` and `submit`.
4. **Allow rules.** In Settings → Approvals, or in the server's Tool permissions, add one Allow rule (match kind `tool`, effect `always_allow`) for `mcp__<slug>__card` and one for `mcp__<slug>__submit`. Change nothing else.
5. **Webhook key.** After the card routine exists (ZoZo step 1, or the owner creates it from the same parameters), open it in the routine editor and choose Show key. Write the key into the host file in inventory row 14 through the operator's secure channel. Record the URL shown (`https://<rakazo host>/api/v1/bots/<bot id>/webhook`) as `webhook.url`. Only the creator can reveal the key, and the bot must never see it.
6. **Other routines.** In the bot's routine list, give every other active routine whose webhook trigger is on a condition that does not match `zloop-card`, or turn that trigger off.
7. **Approve ZoZo's two changes** when Rakazo asks (ZoZo steps 1 and 2), after checking the text below.

**ZoZo in a chat the owner starts with it** (its own tools; each change goes through the owner's approval):

1. **Create the card routine** with `schedule_create`:
   - events only, no timing: `on: {"webhook": {"contains": ["zloop-card"]}}`
   - `inChat: false`
   - prompt: "Read `request` from the inbound webhook payload. Call `card` with it and post the returned `text` with `message_user`, unchanged and with nothing added. Then stop. Do not call `submit`."

   The routine must belong to the bot's creator, so the owner starts this chat. Through the API, the same routine is `webhookEnabled: true`, `active: true`, `eventFilters: {"webhook": {"where": {"event": ["zloop-card"]}}}`.
2. **Add the standing instruction** with `update_bot`. Read the current instructions first; the result must stay within 20 000 characters. Append: "When the owner replies to a message whose first line is `zloop 授權請求 <id>`, take the id from that quoted line, call `card` with it, and call `submit` with the same id and the returned `text`, unchanged. Do not paraphrase it, do not post it again, and do not call `submit` for anything else."

ZoZo cannot add MCP servers, restrict assignments, add Allow rules or reveal the webhook key. It must not handle any token or key.

**Leave as is:** the conversation mode after binding; `RAKAZO_MESSAGE_USER_MAX_CHARS` unset or ≥ 500; `CHAT_HISTORY_RETENTION_DAYS`. The first end-to-end round posts a real card and needs its own approval.

## Issuing the card grant

The source reads Rakazo rows with its own standing grant: purpose `card-authorization`, reader role `ztatement_card_reader`. It uses the Space grant's issuance and review, in an explicit card mode. It never changes the Space grant.

- **Owner:** on the owner's own device, runs `node ops/owner_review.mjs <bridge> <interpreter> <dir> --card`. The owner completes the Rakazo consent, then matches the 12 digits in the system prompt (`operator.swift --card`) and the local page. The page lists the card scope and the button reads 「核准常駐卡片授權讀取」. The owner cancels on any discrepancy.
- **Operator (source host):** the bridge forwards `card: true` and supplies the text of `ops/site_card_job.mjs`. `ops/site_console.py` then checks `CARD_PROGRAM` (the digest of that file) instead of `PROGRAM`. The three SQL digests are the same.
- **Refused:** a card grant is standing only (`expiresAt` 253402300799) and has no direct supplement. A timed card, a card with `direct`, the card purpose with `ztatement_reader`, and the group purpose with `ztatement_card_reader` all fail at the console, the job or the consumer.
- **Result:** `/var/lib/ztatement-site/card/approved`, a root-only 0600 file in a 0700 directory, written once and never replaced. It holds `{"grant", "readerKey", "request"}` like the Space grant's `standing/approved`. `grant` has exactly `audience`, `envelope`, `expiresAt`, `purpose`, `reader`, `space`, `subject`, `validFrom` and `wrappedKey`. The card supervisor reads this file. The Space supervisor does not.
- **Release:** a change to `site_issue.mjs` or `site_decision.mjs` changes the site release manifest. Regenerate it and its pin in `ops/site_console.py` before issuing.

## Tests

- `tests/approval/authorizer_test.py` is part of `tests/check.sh`. Its matrix covers:
  - the positive path and the webhook call
  - reuse, webhook retry and expiry at `open`
  - null and object targets, and every argument error
  - changed fields (`mismatch`), replay and restart
  - a changed, duplicated, early, late or unanswered card
  - a first reply from another account or from the bot, a refusal as the first reply, and a later `核准`
  - bot, API, foreign-account, quoted, edited and deleted replies
  - revocation, an unpinned signer and late statements
  - `invalidated`, `revoked`, `expired` and `unavailable` at `decision`
  - each relay failing
- It then runs the production chain: webhook over HTTPS, mTLS relay, socket-activated signer and verifier subprocess. Every client goes through a real receiver front, with the authorizer on a Unix socket behind it. It checks each token's tools, the zloop wire sequence and error codes through the front, the front's refusals of malformed `toolAccess` and `cardBackend`, the authorizer's refusal of a missing or unknown role, and the lists and failures while the authorizer is down.
- `tests/rakazo/provider_card_test.mjs` drives the Node provider through the Python reader. It covers the lookup by digest and window, the first-reply rule, duplicate cards and the 200-row limit.
- `tests/ops/card_package_test.py` builds both bundles from a disposable repository. It checks the manifest and the unit commands, imports every program from the bundle alone, and starts the verifier with the base interpreter and only the bundle's `vendor/`. It also binds a site profile into `card-source`, refuses an invalid one, and imports the card origin and the supervisor from the extracted bundle with Node and Python.
- `tests/ops/card_supervisor_test.py` mocks the subprocesses. It checks the grant rules, that cleanup touches only a login and tag with its marker, the socket hand-over, and that a start names nothing of the Space origin and passes the login and key only on stdin.
- `tests/ops/card_stage_test.py` stages both bundles into a disposable root, using a host that records commands and creates users in memory. It covers:
  - the files placed, with their modes, including the receiver's drop-in;
  - the users and the front group created, once;
  - a kept ledger;
  - refused configs, refused changed files, and a failed import check or verify, after which nothing has been placed.
- `tests/ops/card_guard_test.py` covers the host guard's rules, what they refuse, opening and closing against a guard table, removing an earlier release's inbound rules, the unit's order, and the socket's owner, group and mode.
- `tests/ops/direct_ingress_test.py` covers the receiver guard's card option. `tests/ops/renew_restart_test.py` covers the authorizer's restart after a renewal.
- `.venv/bin/python -IB tests/approval/card_mutations.py` disables each rule in a temporary copy. Every mutant must fail the test listed with it.

## Limits

- The bot must submit within 300 s of the owner's reply. Otherwise the statement is out of its window, and the request can only expire, because a later reply never counts.
- If the card is never posted, or the owner never answers, `decision` stays `pending` until the deadline.
- **Clocks.** The Rakazo host, the signer and the authorizer must keep NTP time. A reply's time comes from the Rakazo host, and the signer refuses a reply stamped in its future. If the Rakazo clock runs `d` seconds ahead, a reply cannot be signed for its first `d` seconds, and the 300 s window shrinks by `d`. The workflow host's skew only moves its own local expiry check; the service's clock decides `decision`.
- **Lost approval (decided: recoverable by zloop).** If zloop loses the answer after `decision` consumed the approval, its retry reads `consumed` with the statement, re-checked as still active. zloop takes it only if its own record shows no approval taken, the statement is unused locally, and its clock is before the deadline. Otherwise it refuses the replay and opens a new request ([interface](authorizer-interface.md#f-consumption)). Single use now rests on zloop's local record as well as the service's state.

## Residual risk

An `account-only` reply proves the owner's account wrote it in the Rakazo UI. It does not prove a person was present. Anyone or anything that drives the owner's signed-in Rakazo session can approve. API posts are refused only when Rakazo marks them (`api:` nonce).
