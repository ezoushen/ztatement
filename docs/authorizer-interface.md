# Authorizer interface for zloop

This is the wire contract between the zloop gate and the card authorizer ([authorizer/](../ztatement/authorizer/)). zloop uses two tools, `open` and `decision`, and nothing else. How the approval itself comes about is in [card-authorization.md](card-authorization.md).

Status: proposal, not deployed. Real hosts, tokens and certificates still need the owner's separate approval.

## a. Transport and endpoint

- MCP over streamable HTTP, stateless, JSON responses (no SSE stream): `POST https://<host>:<port>/mcp`.
- TLS is required. The certificate is checked against the system trust store or the CA file in the client configuration (section c).
- The `Host` header must equal the configured `host` exactly (for example `authorizer.example:8443`). Any `Origin` header is refused.
- Any MCP client works. The reference client is the MCP Python SDK: `streamable_http_client(url, http_client=httpx.AsyncClient(verify=…, trust_env=False, headers={"Authorization": …}))` with `ClientSession.initialize()` and then `call_tool`. The server does not keep sessions, so a client may open one session per call.
- Tools for the zloop role: `open`, `decision`. `tools/list` lists only these two.

## b. Credential

- One bearer token per role: `Authorization: Bearer <token>`, where the token is 64 lowercase hex characters (32 random bytes).
- The server stores only `sha256(token)` in its configuration under `auth.zloop`. The zloop token reaches the zloop tools only; the ZoZo token reaches only `card` and `submit`. The two tokens must differ.
- Optional: `peers.zloop` pins the client IP for the zloop token.
- The owner issues and rotates tokens. Rotating means replacing `auth.zloop` and restarting the service. The token is never logged or returned.

## c. Client configuration (outside the repository)

zloop reads `$XDG_CONFIG_HOME/zloop/authorizer.json` (default `~/.config/zloop/authorizer.json`), mode 0600:

```json
{
  "url": "https://authorizer.example:8443/mcp",
  "token_file": "/home/me/.config/zloop/authorizer.token",
  "ca": "/home/me/.config/zloop/authorizer-ca.pem"
}
```

| Key | Content |
|---|---|
| `url` | The endpoint from section a. It must start with `https://`. |
| `token_file` | Absolute path to a 0600 file holding the 64-hex token and an optional trailing newline. |
| `ca` | Optional absolute path to a PEM CA file for a private certificate. Leave it out to use the system store. |

No credential, host or path goes into either repository.

## d. Fields

`open` and `decision` both take the same five scope fields. All five are required. `target` may be `null`.

| Field | Type | Meaning |
|---|---|---|
| `zloop_run` | string | The run id: the card's parent directory name, or `state["run_id"]`. |
| `action` | string | `confirm`, `phase-advance` or `take-over`. |
| `card` | string | The absolute card path, as zloop resolves it (`str(card.resolve())`). It is a path, not a hash. |
| `revision` | string | Opaque. `rev-NNNN` for a managed card, or the 64-hex view digest for an unmanaged one. It is not the card file's SHA-256. The service only compares it exactly. |
| `target` | null, string or object | `null`; a phase name; or a flat object such as `{"dispatch_effort": "high", "review_effort": "low"}`. |

Rules:

- Every string field is 1–256 characters with no control characters.
- An object `target` has 1–8 keys matching `[A-Za-z0-9_-]{1,64}`. Each value is a string (same rule), an integer or a boolean.
- Objects are compared as RFC 8785 canonical JSON, so key order does not matter.
- `ttl` (in `open` only) is an integer number of seconds from 1 to 3600. The service sets `expires_at = issued_at + ttl`. zloop sends 3600.
- Times are integer Unix seconds (UTC).
- The whole card the owner sees must fit in 500 UTF-16 units. Rakazo cuts longer bot posts, so `open` refuses them with `card_too_long`.

The card the owner sees in Rakazo:

```
zloop 授權請求 5f0c2a9e8b7d4c13a6e1f0b2c3d4e5f6
動作: phase-advance
目標: {"dispatch_effort":"high","review_effort":"low"}
zloop run: run-20261218-01
卡片: /work/zloop/runs/run-20261218-01/card.md
版本: rev-0007
期限: 2026-12-18 05:00:00Z
只認對本卡片的第一則直接回覆：「核准」授權這一個動作，其他內容即拒絕。
```

A `null` target is shown as `-`. The request id is on the first line because a Rakazo UI reply quotes only the card's first line to the bot's next run.

## e. Tools and results

Each tool result is one text content holding JSON.

### `open`

Arguments: the five fields and `ttl`.

```json
{"zloop_run": "run-20261218-01", "action": "phase-advance",
 "card": "/work/zloop/runs/run-20261218-01/card.md", "revision": "rev-0007",
 "target": {"dispatch_effort": "high", "review_effort": "low"}, "ttl": 3600}
```

Result:

```json
{"id": "5f0c2a9e8b7d4c13a6e1f0b2c3d4e5f6", "issued_at": 1797566400, "expires_at": 1797570000,
 "reused": false, "notified": true}
```

| Key | Meaning |
|---|---|
| `id` | 32 lowercase hex characters. zloop stores it with the fields. |
| `issued_at`, `expires_at` | Unix seconds. |
| `reused` | `true` when a pending request with the same fields was returned (section h). |
| `notified` | `true` when Rakazo accepted the webhook that starts the card routine. If it is `false`, the request still exists; calling `open` again with the same fields retries the webhook. |

### `decision`

Arguments: `request` (the id) and the same five fields.

Result for an approval:

```json
{"request": "5f0c2a9e8b7d4c13a6e1f0b2c3d4e5f6", "decision": "approved",
 "statement": "54d5e9c45a48aa9ed83eea639cef09fe34c8dd4724e68b55d973fe7ed218c42a",
 "origin": "account-only", "human_presence_proved": false}
```

Any other result has only `request` and `decision`, for example `{"request": "5f0c…", "decision": "pending"}`.

| `decision` | Final | Meaning | zloop should |
|---|---|---|---|
| `pending` | no | No accepted answer yet. | keep waiting |
| `approved` | yes | The owner's first direct reply was `核准`. The source and signer still report it active. Returned once. | proceed |
| `consumed` | yes | `approved` was already returned. | treat as replay: do not proceed |
| `rejected` | yes | The owner's first direct reply was something else. | stop |
| `expired` | yes | The deadline passed before an approval was taken. | stop; open a new request if needed |
| `revoked` | yes | The owner revoked the statement after it approved. | stop |
| `invalidated` | yes | The card or the reply was edited or deleted after it approved. | stop |
| `mismatch` | — | The fields differ from the request's. The request is not changed. | stop; open a new request for the new fields |

`statement` is the statement id (64 hex). `origin` is always `account-only`. `human_presence_proved` is always `false`: an account-only reply proves the owner's Rakazo account wrote it in the UI, not that a person was present.

The current zloop client (PR #37) treats every value except `approved`, `pending` and `rejected` as unavailable and keeps waiting. It needs to map the other final states as shown above.

## f. Consumption

- At `decision`, an approved request is re-checked: the source must still report the card and reply unchanged, and the signer must report the statement active and not revoked. Only then does `decision` mark the request consumed and return `approved`. The mark is one conditional SQLite update, so only one caller can get `approved`.
- Every later call returns `consumed`, also after a restart.
- A call that fails (section g) consumes nothing.
- zloop's local replay checks stay as they are.

## g. Errors and timeouts

| Where | Signal | Meaning |
|---|---|---|
| HTTP | `401` | Missing or wrong bearer token, wrong `Host`, an `Origin` header, or a peer IP that does not match the pin. |
| Tool result | `isError: true`, text `invalid_arguments` | Missing, extra or badly typed argument, or a tool outside the role. |
| Tool result | text `unknown_request` | The id is malformed or unknown. |
| Tool result | text `card_too_long` | `open` only: the card would exceed 500 UTF-16 units. |
| Tool result | text `unavailable` | The re-check at `decision` could not finish (source relay, signer or a timeout), or the server failed. Retry. It never approves. |
| Tool result | text `denied` | Another refusal, such as two calls racing for the same request. Retry `decision`. |

Server budgets:

- the webhook inside `open`: 5 s
- the re-check inside `decision`: 15 s

Recommended client timeouts: `open` 15 s, `decision` 20 s. Treat a timeout, a connection error, a `5xx` or `unavailable` as unavailable. Then retry `decision` with the same id, or `open` with the same fields; `open` returns the same pending request.

## h. Re-running the gate

- `open` with the same five fields while a request for them is still `open` or `approved`, and not expired, returns that request with `reused: true`. If its webhook had failed, `open` retries it.
- An expired request is never reused; it is marked `expired` and a new one is created.
- Different fields always make a new request.
- zloop's own reuse of its pending request by exact fields matches this. Either side may reuse.

## ZoZo role (for reference)

The card bot holds the ZoZo token and has two tools:

- `card(request)` returns `{"request", "text"}` while the request is open.
- `submit(request, card)` returns `{"state": "approved" | "rejected", "request"}`, or the error text `DENIED`.

A routine started by the webhook fetches the card and posts it with `message_user`. When the owner replies, the bot's next run reads the id from the quoted first line, calls `card` again and submits that text. The bot sends only the request id and the card text. The service checks that the text equals its own card text. Then it has the source find that card and the first direct reply to it; ids, authors and times come only from the source. The bot cannot approve anything by itself.
