# Card authorization (proposal, not deployed)

Purpose: when a workflow pauses for the owner, approve the paused action with the owner's own Rakazo reply. The reply goes to a card that a designated bot posted. A separate authorizer service binds that reply to one exact request and lets the workflow consume the approval once. The authorizer reads nothing from T3 and needs no T3 credential.

Nothing here is installed. Real pins, keys, tokens, certificates and the Rakazo binding still require the owner's separate approval.

## Flow

1. The workflow gate calls `open` on the authorizer with `zloop_run`, `action`, `card`, `revision`, `target` and a TTL of at most 3600 s. The service returns a request id and the expiry.
2. The bot calls `card` and posts the text unchanged with Rakazo's `message_user` tool. It must not post the card as its final reply: that event carries no `seq`, may add step blocks, and is refused. It then reports the Rakazo message id and `createdAt` with `posted`.
   - `message_user` trims the text, redacts configured secret values, and cuts it past 500 UTF-16 units (`RAKAZO_MESSAGE_USER_MAX_CHARS`). So `open` refuses a request whose card would exceed 500 units.
3. The owner replies `核准` directly to that card in the Rakazo UI. Rakazo stores the parent's automatic preview as the reply's `replyQuote`. That preview is accepted; a passage the owner picks is not.
4. The bot names the reply with `submit`. The authorizer then runs the whole chain itself:
   - It fetches the source proof over the mTLS relay.
   - It has the account-only signer sign it.
   - It checks the statement with the pinned verifier (`project_verify.py`, `account-only` profile).
   - It relays a fresh signer status for the verifier's challenge.
5. The gate calls `decision` with the same five fields. `approved` is returned once. A pending request returns `pending`. Every other outcome is an error.

The bot only relays. If it sends the wrong card, reports the wrong id or time, or names another reply, the request is denied. It cannot produce an approval.

## Components

| Piece | Change |
|---|---|
| [source_adapter.py](../ztatement/source/source_adapter.py) | `card_body` and `RakazoSource(card_bot=…)`. The parent may be a root card from the designated bot, with no API mark and no edits. The reply must still be the account's own message; bot replies are refused. |
| [committed_source.py](../ztatement/source/committed_source.py) | When `cards=True`, projects bot card rows (no author, no API delegation). It accepts a reply's `replyQuote` only as the server's automatic preview: non-empty, equal to the committed `replyPreview.text`, and only on a reply. This is the rule the space-origin adapter uses. A root message must not carry a preview. |
| [source_reader.py](../ztatement/source/source_reader.py) | Card mode (`"cards": true`, scope `space, group, thread, subject, bot`, `index`). `{"op":"proofs","parent","reply"}` returns `{"source": proof}` and records ref → message pair in the SQLite index. `{sid, ref, challenge}` re-reads that pair. An unknown ref is reported inactive. `group: null` means the account's direct thread with the bot. |
| [rakazo_provider.mjs](../adapters/rakazo/rakazo_provider.mjs) | `resolveCardScope` and `createCardProvider`. Each query names one root bot card and the account's direct reply. It runs the same history, event-gap and API-grant checks as the message provider. API grants are scoped to the card and reply. For a DM, binding reads the bot's `conversationMode` from Rakazo and picks the shared thread or the owner's member thread, so no outside setting is needed. A mode switch keeps both threads, so it needs a new binding and new `conversation` pins. |
| [ct_signer.py](../ztatement/approval/ct_signer.py) | `account-only` profile. The proof is `{"source"}` with no owner UV. The ledger holds one statement per reply and must not carry the `single_statement` index. The acceptance profile is unchanged. |
| [t3_verify.py](../ztatement/mcp/t3_verify.py) / [acceptance.py](../ztatement/approval/acceptance.py) | `account-only` profile. It accepts only an `account-only` reply with `replyTo` and `parentDigest`, so API posts are refused. |
| [authorizer/](../ztatement/authorizer/) | An independent HTTPS MCP service. `zloop` role: `open`, `decision`. `zozo` role: `card`, `posted`, `submit`. Each bearer token maps to one role. The service keeps its state in SQLite and holds no source, signer or owner key. |

## Authorizer rules

- **Statement:** both verifier calls pass, the statement is `account-only` with `active` status, and it is for the named reply.
- **Card length:** `open` refuses a card longer than 500 UTF-16 units.
- **Reply text:** exactly `核准`.
- **Card binding:** `replyTo` is the reported card id, and `parentDigest` equals the digest of the card rebuilt from the request, the reported id and the reported time. A different card text, id or time denies.
- **Request window:** `issued_at <= card createdAt <= reply issued < expires_at`.
- **300 s window:** the statement must still be inside its own window when the service decides. The request must not have expired.
- **Single use:** one statement approves one request, and a request is consumed once. State survives restarts.
- **Failures:** any failure or timeout in the source relay, signer, status relay or verifier denies. A denied submit leaves the request posted, so the bot may retry inside the window.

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
| `verifier` | Path to account-only verifier pins (the `project_verify.py` format) |
| `bot` | Card bot id |
| `signer` | Signer Unix socket |
| `relay` | `host`, `port`, `ca`, `cert`, `key` and `peer` for the mTLS source relay |

## Tests

- `tests/approval/authorizer_test.py` is part of `tests/check.sh`. Its matrix covers:
  - the positive path
  - changed action, run, card, revision or target
  - replay and restart
  - wrong card, text, id or time
  - bot, API, foreign-account, quoted, edited and deleted replies
  - revocation, an unpinned signer and late statements
  - each relay failing
- It then runs the production chain: mTLS relay, socket-activated signer, verifier subprocess and HTTPS roles.
- `tests/rakazo/provider_card_test.mjs` drives the Node provider through the Python reader.
- `.venv/bin/python -IB tests/approval/card_mutations.py` disables each rule in a temporary copy. Every mutant must fail the matrix.

## Open: how the bot is started

A webhook-started routine can post the card in the owner's DM today. Two parts of Rakazo do not fit the current `posted` and `submit` steps:

- `message_user` does not return the posted message's id or `createdAt`.
- A run does not see the id of the owner's reply that started it. It does see the card's id and text in `<reply_target>`.

The planned change is `submit(request, card)`. The source then finds the owner's direct reply to that card and returns the card body, which is bound by the signed `parentDigest`. With that, `posted` is no longer needed.

## Residual risk

An `account-only` reply proves the owner's account wrote it in the Rakazo UI. It does not prove a person was present. Anyone or anything that drives the owner's signed-in Rakazo session can approve. API posts are refused only when Rakazo marks them (`api:` nonce).
