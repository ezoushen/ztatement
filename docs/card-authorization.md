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
| [source_adapter.py](../ztatement/source/source_adapter.py) | `card_body`, `RakazoSource(card_bot=…)` and `RakazoSource.card`. The parent may be a root card from the designated bot, with no API mark and no edits. The reply must still be the account's own message; bot replies are refused. |
| [committed_source.py](../ztatement/source/committed_source.py) | When `cards=True`, projects bot card rows (no author, no API delegation). It accepts a reply's `replyQuote` only as the server's automatic preview: non-empty, equal to the committed `replyPreview.text`, and only on a reply. This is the rule the space-origin adapter uses. A root message must not carry a preview. |
| [source_reader.py](../ztatement/source/source_reader.py) | Card mode (`"cards": true`, scope `space, group, thread, subject, bot`, `index`). `{"op": "card", "digest", "after", "before"}` finds the card by the SHA-256 of its text with `after <= createdAt < before` (at most 3600 s). It returns `{"source": proof, "card": body}` for the first direct reply and records ref → card and reply in the SQLite index. `{sid, ref, challenge}` re-reads that pair; an unknown ref is reported inactive. `group: null` means the account's direct thread with the bot. |
| [rakazo_provider.mjs](../adapters/rakazo/rakazo_provider.mjs) | `resolveCardScope` and `createCardProvider`. A lookup reads at most 200 bot root messages in the window and refuses more. It needs exactly one with a single text block whose digest matches. It then takes the first direct reply by `seq`, from any author, and reads both records with the same history, event-gap and API-grant checks as the message provider. If that first reply is not the account's own, the read fails. For a DM, binding reads the bot's `conversationMode` and picks the shared thread or the owner's member thread. A mode switch keeps both threads, so it needs a new binding and new `conversation` pins. |
| [ct_signer.py](../ztatement/approval/ct_signer.py) | `account-only` profile. The proof is `{"source"}` with no owner UV. The ledger holds one statement per reply and must not carry the `single_statement` index. The acceptance profile is unchanged. |
| [t3_verify.py](../ztatement/mcp/t3_verify.py) / [acceptance.py](../ztatement/approval/acceptance.py) | `account-only` profile. It accepts only an `account-only` reply with `replyTo` and `parentDigest`, so API posts are refused. |
| [authorizer/](../ztatement/authorizer/) | An independent HTTPS MCP service. `zloop` role: `open`, `decision`. `zozo` role: `card`, `submit`. Each bearer token maps to one role. The service keeps its state in SQLite and holds no source, signer or owner key. It holds the bot's webhook key. |

## Authorizer rules

- **Card text:** `submit` must carry exactly the service's own card text for the request. The source must find exactly one root card from the bot with that text inside `[issued_at, expires_at)`.
- **First direct reply:** only the first direct reply to that card counts, whoever wrote it. If it is not the owner's plain UI reply (another account, the bot, an API post, a picked quote, edited or deleted), the request can no longer be approved. Later replies, other quotes and other messages never count.
- **Reply text:** `核准` approves. Any other verified first reply makes the request `rejected`, and that is final.
- **Statement:** both verifier calls pass, the statement is `account-only` with `active` status, and it is for that reply.
- **Card binding:** `replyTo` is the card id the source returned. `parentDigest` equals the digest of the card rebuilt from the service's own text, scope and bot, with the source's card id and time.
- **Request window:** `issued_at <= card createdAt <= reply issued < expires_at`.
- **300 s window:** the statement must still be inside its own window when the service records it. The request must not have expired.
- **Card length:** `open` refuses a card longer than 500 UTF-16 units.
- **Decision:** zloop must send the same five fields, or the answer is `mismatch`. An approved request is re-checked before it is returned:
  - source inactive (card or reply edited or deleted): `invalidated`
  - signer inactive while the source is active (owner revocation): `revoked`
  - re-check cannot finish: the `unavailable` error, and nothing changes
  - deadline passed: `expired`
  - otherwise `approved`, once; then `consumed`
- **Reuse:** `open` with the same fields returns the request that is still open or approved and not expired, and retries a failed webhook.
- **Single use:** one statement approves one request, and a request is consumed once. State survives restarts.
- **Failures:** any failure or timeout in the source relay, signer, status relay or verifier denies `submit`. The request stays open, so the bot may retry inside the 300 s window.

## Configuration

`ztatement/authorizer/server.py config.json` with:

| Key | Content |
|---|---|
| `host` | Exact Host header |
| `bind`, `port` | Listener |
| `cert`, `key` | TLS certificate and key paths |
| `auth` | `{"zloop": sha256(token), "zozo": sha256(token)}` |
| `peers` | Optional `{role: client IP}` |
| `state` | Absolute SQLite path |
| `verifier` | Path to account-only verifier pins (the `project_verify.py` format). Its `source` and `signer` keys also check the re-check at `decision`. |
| `bot` | Card bot id |
| `signer` | Signer Unix socket |
| `relay` | `host`, `port`, `ca`, `cert`, `key` and `peer` for the mTLS source relay |
| `webhook` | `url` (`https://<rakazo>/api/v1/bots/<bot>/webhook`), `secret` (absolute path to a 0600 file with the bot's webhook key) and optional `ca` |

The webhook call sends `Authorization: Bearer <key>` and `Idempotency-Key: zloop-card-<id>`, with a 5 s timeout. A reply other than `200`, or `{"ignored": true}` (no routine started), counts as not notified.

## Owner setup in Rakazo (not done)

Only the bot's creator can do these steps. Nothing here has been changed.

1. **Webhook key.** Open the bot's routine editor, add a Webhook trigger and save. Rakazo creates the key; Show key reveals it. Store it in a 0600 file on the authorizer host. That file is the `webhook.secret` path.
2. **Card routine.** Create one routine on the bot:
   - active, webhook trigger on
   - only for the event `zloop-card`: in the editor, "Only when it contains" `zloop-card`; through the API, `eventFilters: {"webhook": {"where": {"event": ["zloop-card"]}}}` (`active` defaults to false through the API)
   - prompt: "Read `request` from the inbound webhook payload. Call `card` with it and post the returned `text` with `message_user`, unchanged and with nothing added. Then stop. Do not call `submit`."
3. **MCP server for the bot only.** Under Integrations → Manage MCP servers → Add server, choose HTTP:
   - URL: `https://<authorizer host>:<port>/mcp`
   - header: `Authorization: Bearer <zozo token>`
   - untick All bots and tick only the card bot
   - to allow only `card` and `submit`, list the bot's assignments first (`mcp.assignments.list`), because `mcp.assignments.replace` removes the ones it is not given
4. **Approvals.** Webhook runs pause on tools that need approval, and an unanswered approval expires after 30 minutes. Add an Allow rule (`always_allow`, match kind `tool`) for each of the two tools, `mcp__<server slug>__card` and `mcp__<server slug>__submit`. Leave everything else as it is.
5. **Standing instructions.** Add to the bot's Instructions: "When the owner replies to a message whose first line is `zloop 授權請求 <id>`, take the id from that quoted line, call `card` with it, and call `submit` with the same id and the returned `text`, unchanged. Do not paraphrase it, do not post it again, and do not call `submit` for anything else."

## Read-only checks (waiting for the owner)

These read real Rakazo data and need the owner's approval first:

- The bot's `conversationMode`, and which direct thread it resolves to for the owner. This becomes the `conversation` pin.
- The bot's creator: it must be the owner's account, since the webhook starts only the creator's routines.
- `CHAT_HISTORY_RETENTION_DAYS`: the card and its reply must stay inside the event history until `decision`.
- `RAKAZO_MESSAGE_USER_MAX_CHARS`: unset or at least 500.
- That no other active webhook routine of the bot also matches `zloop-card`.
- The bot's current MCP assignments, before the restriction in step 3.
- That `message_user` runs in a webhook run without an approval prompt. Its tool definition carries no approval flag, but this was not traced through Rakazo's approval code.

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
- It then runs the production chain: webhook over HTTPS, mTLS relay, socket-activated signer, verifier subprocess and HTTPS roles with their error codes.
- `tests/rakazo/provider_card_test.mjs` drives the Node provider through the Python reader. It covers the lookup by digest and window, the first-reply rule, duplicate cards and the 200-row limit.
- `.venv/bin/python -IB tests/approval/card_mutations.py` disables each rule in a temporary copy. Every mutant must fail the matrix or the provider test.

## Limits

- The bot must submit within 300 s of the owner's reply. Otherwise the statement is out of its window, and the request can only expire, because a later reply never counts.
- If the card is never posted, or the owner never answers, `decision` stays `pending` until the deadline.

## Residual risk

An `account-only` reply proves the owner's account wrote it in the Rakazo UI. It does not prove a person was present. Anyone or anything that drives the owner's signed-in Rakazo session can approve. API posts are refused only when Rakazo marks them (`api:` nonce).
