# Authorizer interface for zloop

This is the wire contract between the zloop gate and the card authorizer ([authorizer/](../ztatement/authorizer/)). zloop uses two tools, `open` and `decision`, and nothing else. It reaches them through the receiver's one MCP front ([central.py](../ztatement/mcp/central.py)), which forwards them to the authorizer over a local socket; the contract below is what the front serves. How the approval itself comes about is in [card-authorization.md](card-authorization.md).

Status: proposal, not deployed. Real hosts, tokens and certificates still need the owner's separate approval. Section j maps the gaps listed by the zloop client (PR #38) to the rules below.

## a. Transport and endpoint

- MCP over streamable HTTP, stateless, JSON responses (no SSE stream): `POST https://<receiver name>/mcp`, the receiver's MCP endpoint. POST is the only method for the zloop role; `GET` and `DELETE` return `405`.
- TLS is required. The certificate is checked against the system trust store or the CA file in the client configuration (section c). No proxy, no redirect.
- **Host.** The front compares the `Host` header with its `hostname`, byte for byte, with `:<port>` added unless the port is 443. The client sends the authority exactly as written in its `url`. So for the receiver on 443, the `url` is `https://<receiver name>/mcp` with no port, and the `Host` carries none.
- Any `Origin` header is refused.
- **Protocol version.** The client sends `protocolVersion: "2025-06-18"` in `initialize`, and the header `MCP-Protocol-Version: 2025-06-18` on every later request. The service (MCP SDK 1.30.0) accepts 2024-11-05, 2025-03-26, 2025-06-18 and 2025-11-25, and keeps accepting 2025-06-18 until this document says otherwise. An unknown version in `initialize` is answered with the service's own latest version. So the client checks that the result's `protocolVersion` is `2025-06-18`, and treats anything else as unavailable. An unsupported `MCP-Protocol-Version` header gets `400`.
- **Headers.** `Content-Type: application/json`. `Accept` must include `application/json`; `application/json, text/event-stream` is also accepted. Then `Authorization` (section b) and `Host`.
- **Sessions.** The service keeps no state between requests and never sends `Mcp-Session-Id`. The client must not require one. If one ever arrives, echoing it is harmless.
- **Sequence.** One stateless session per call: `initialize`, then `notifications/initialized` (answered `202` with an empty body), then `tools/call`. Each is its own POST.
- A request body may be at most 16 384 bytes (`413` above).
- Any MCP client works. The reference client is the MCP Python SDK: `streamable_http_client(url, http_client=httpx.AsyncClient(verify=…, trust_env=False, headers={"Authorization": …}))` with `ClientSession.initialize()` and then `call_tool`.
- Tools for the zloop role: `open`, `decision`. `tools/list` lists only these two.

## b. Credential

- One bearer token per role: `Authorization: Bearer <token>`, where the token is 64 lowercase hex characters (32 random bytes).
- The receiver's binding stores only `sha256(token)`, under `mcp.auth.<role>` for the zloop role, with `mcp.toolAccess.<role>` = `["open", "decision"]` and a nonempty `mcp.sourceAccess.<role>` list of configured source IDs, which the receiver requires for every role although zloop reads no source. That token reaches the zloop tools only. Every token in the binding must differ.
- `mcp.peers.<role>` pins the client IP for the zloop token. The front requires a peer for every role.
- The owner issues and rotates tokens. Rotating means replacing the digest and restarting the receiver. The token is never logged or returned. The authorizer itself holds no token.

## c. Client configuration (outside the repository)

zloop reads `$XDG_CONFIG_HOME/zloop/authorizer.json`, mode 0600. As the XDG Base Directory specification requires, an unset, empty or relative `XDG_CONFIG_HOME` is ignored, and the default `~/.config` applies.

```json
{
  "url": "https://receiver.example/mcp",
  "token_file": "/home/me/.config/zloop/authorizer.token",
  "ca": "/home/me/.config/zloop/authorizer-ca.pem"
}
```

| Key | Content |
|---|---|
| `url` | The endpoint from section a. It must start with `https://`. |
| `token_file` | Absolute path to a regular 0600 file holding the 64-hex token and an optional trailing newline. |
| `ca` | Optional absolute path to a PEM CA file for a private certificate. Leave it out to use the system store. The CA file is not secret, but it is a trust anchor: a regular file (not a link), owned by the user or root, and not writable by group or others (`mode & 0o022 == 0`). |

Any broken rule counts as unavailable, and nothing is sent. No credential, host or path goes into either repository.

## d. Fields

`open` and `decision` both take the same five scope fields. All five are required. `target` may be `null`. `open` also takes `ttl` and the optional `ask`.

| Field | Type | Meaning |
|---|---|---|
| `zloop_run` | string | A managed run sends `state["run_id"]`; an unmanaged card sends its parent directory's name. The service only compares it exactly, so a gate must send the same value to `open` and `decision`. |
| `action` | string | `confirm`, `take-over`, `allowance` or `recover-evidence`. |
| `card` | string | The absolute card path, as zloop resolves it (`str(card.resolve())`). It is a path, not a hash. |
| `revision` | string | `rev-NNNN` for a managed card. For an unmanaged card, zloop's view digest: the SHA-256, as 64 lowercase hex, of the card file's bytes exactly as zloop read them. The service only compares it exactly. |
| `target` | null, string or object | `null`, a string, or a flat object such as `{"dispatch_effort": "high", "review_effort": "low"}`. |

Rules:

- Every string field is 1–256 characters with no control characters.
- An object `target` has 1–8 keys matching `[A-Za-z0-9_-]{1,64}`. Each value is one of:
  - a string, under the same rule
  - a boolean
  - an integer from −(2^53 − 1) to 2^53 − 1. That is the range RFC 8785 carries exactly; anything outside it is `invalid_arguments`.
- Objects are compared as RFC 8785 canonical JSON, so key order does not matter.
- `ttl` (in `open` only) is an integer number of seconds from 1 to 3600. The service sets `expires_at = issued_at + ttl`. zloop sends 3600.
- `ask` (in `open` only, optional) is the question the owner reads, in plain language: 1–256 characters in one line, with no control, format or line-separator characters. With `ask`, the scope's strings follow the same character rule, so no value can start a card line of its own. It is shown on the card and is not part of the scope. So `decision` does not take it, and `open` for the same five fields returns the pending request with the question it was opened with.
- Times are integer Unix seconds (UTC), on the service's clock (section i).
- **Card length.** The card the owner sees must fit in 500 UTF-16 code units; Rakazo cuts longer bot posts. With `ask`, the service shortens a question that does not fit, down to 40 characters, and ends it with `…`. It never cuts a scope value: if those alone are too long, `open` answers `card_too_long`. Without `ask`, the length is exactly `136 + u(action) + u(shown target) + u(zloop_run) + u(card) + u(revision)`.
  - `u` counts UTF-16 code units. The shown target is `-` for `null`, the string itself, or the object's RFC 8785 JSON text.
  - The 136 covers the fixed text, the 32-hex id and the 20-character expiry, for any expiry before the year 10000.
  - A client may check this in advance. The service's `card_too_long` decides. The 136 changes only with a new version of this document.

The card the owner sees in Rakazo when `open` carries `ask`:

```
zloop 授權請求 5f0c2a9e8b7d4c13a6e1f0b2c3d4e5f6
zloop 問你: 要讓 zloop 接手並繼續這個任務，完成後自動合併嗎？目標：讓授權卡片看得懂
動作: 接手並合併（take-over）
任務: clear-cards（專案 demo，版本 rev-0007）
範圍: 把 owner/demo 的 PR #7 合併到 main
核准後: GitHub 檢查通過後自動合併；PR 列出的未驗證項目不會擋下合併。
拒絕後: 不執行，任務停在原地，直到你另外同意。
期限: 2026-12-18 13:00（台北時間）
只認第一則直接回覆或選項：「核准」授權這一次，其他內容即拒絕。
```

- Only the `zloop 問你` line is the client's wording. The service words every other line from the scope fields, so a question cannot change what the card says is approved.
- The task and project come from a `card` path of the form `<project>/.scratch/<task>/<file>`. For any other path the card shows `zloop_run` and the whole path.
- Hex values of 32 to 64 characters show their first 12. `decision` still compares the full values.
- An action the service does not know shows as `其他動作` with its name. A `target` shape it does not know lists every key.

Without `ask`, as an older client sends it, the card keeps its earlier form:

```
zloop 授權請求 5f0c2a9e8b7d4c13a6e1f0b2c3d4e5f6
動作: take-over
目標: {"dispatch_effort":"high","review_effort":"low"}
zloop run: run-20261218-01
卡片: /work/zloop/runs/run-20261218-01/card.md
版本: rev-0007
期限: 2026-12-18 05:00:00Z
只認對本卡片的第一則直接回覆：「核准」授權這一個動作，其他內容即拒絕。
```

The request id is on the first line because a Rakazo UI reply quotes only the card's first line to the bot's next run.

## e. Tools and results

A successful tool result is one text content holding JSON. A failed one has `isError: true` and one text content whose text is exactly one code from section g. There are no other words, spaces or punctuation. Any other error text is a server fault: treat it as unavailable.

### `open`

Arguments: the five fields, `ttl` and optionally `ask`. A service from before `ask` answers `invalid_arguments` to it, so upgrade the service before the client.

```json
{"zloop_run": "run-20261218-01", "action": "take-over",
 "card": "/work/zloop/runs/run-20261218-01/card.md", "revision": "rev-0007",
 "target": {"dispatch_effort": "high", "review_effort": "low"}, "ttl": 3600,
 "ask": "要讓 zloop 接手並繼續這個任務嗎？"}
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
| `notified` | Whether Rakazo accepted the webhook that starts the card routine. |

**After `notified: false`:**

- The request is valid, but no card has been posted, so the owner cannot answer yet. `decision` returns `pending` meanwhile.
- On its next gate run the client calls `open` again with the same fields. That retries the webhook and returns the same id while the request is unexpired.
- If `open` returns a different id, the old request has expired, and the new one replaces it.

### `decision`

Arguments: `request` (the id) and the same five fields.

Result for an approval:

```json
{"request": "5f0c2a9e8b7d4c13a6e1f0b2c3d4e5f6", "decision": "approved",
 "statement": "54d5e9c45a48aa9ed83eea639cef09fe34c8dd4724e68b55d973fe7ed218c42a",
 "origin": "account-only", "human_presence_proved": false}
```

A `consumed` result has the same five keys, with `"decision": "consumed"` and the statement that consumed the request. Any other result has only `request` and `decision`, for example `{"request": "5f0c…", "decision": "pending"}`.

| `decision` | Final | Meaning | zloop should |
|---|---|---|---|
| `pending` | no | No accepted answer yet. | keep waiting |
| `approved` | yes | The owner's first direct reply was `核准`. The source and signer still report it active. Returned once. | proceed |
| `consumed` | yes | `approved` was already returned. The statement is still active (re-checked) and is named. | proceed only if section f shows this is the client's own lost approval; otherwise refuse as a replay |
| `rejected` | yes | The owner's first direct reply was something else. | stop |
| `expired` | yes | The deadline passed before an approval was taken. | stop; open a new request if needed |
| `revoked` | yes | The owner revoked the statement after it approved. | stop |
| `invalidated` | yes | The card or the reply was edited or deleted after it approved. | stop |
| `mismatch` | — | The fields differ from the request's. The request is not changed. | stop; open a new request for the new fields |

`statement` is the statement id (64 hex). `origin` is always `account-only`. `human_presence_proved` is always `false`: an account-only reply proves the owner's Rakazo account wrote it in the UI, not that a person was present.

## f. Consumption

- At `decision`, an approved request is re-checked: the source must still report the card and reply unchanged, and the signer must report the statement active and not revoked. Only then does `decision` mark the request consumed and return `approved`. The mark is one conditional SQLite update, so only one caller can get `approved`; a caller that loses the race gets `denied` and then `consumed`.
- Every later call returns `consumed` with the statement, also after a restart and after the deadline. Each one re-checks the source and the signer first:
  - the card or the reply was edited or deleted since: `invalidated`
  - the statement was revoked since: `revoked`
  - the re-check cannot finish: `unavailable`
  So a dead statement is never named again.
- A call the service fails (section g) consumes nothing.
- **A lost answer can be recovered by the client (decided).** Suppose the service consumed the approval, but the answer never reached the client (a client timeout or a dropped connection). The retry then gets `consumed` with the statement. The service still never says `approved` twice; the client decides. It may take a `consumed` answer as its own approval only when all of these hold:
  1. Its local record for this request id is still pending: it has taken no approval for it and has not advanced the gate on it.
  2. The statement is not recorded locally for any request or any advance.
  3. Its own clock is before the request's `expires_at`.
  4. `origin` is `account-only` and `human_presence_proved` is `false`.

  Then it advances once and records the statement, exactly as for `approved`. In every other case `consumed` is a replay and is refused. If the gate still needs to move, the client opens a new request with the same fields, and the owner approves again. The consumed request is never reused.
- zloop's local replay checks stay as they are.

## g. Errors, client actions and timeouts

| Signal | Meaning | Client action |
|---|---|---|
| HTTP `401` | Missing or wrong bearer token, wrong `Host`, an `Origin` header, or a peer IP that does not match the pin. | Block without changing the request record. Retry only after the configuration is fixed. |
| Tool error `invalid_arguments` | Missing, extra or badly typed argument, a field outside section d, or a tool outside the role. | Block; it is a client fault. Never resend the same arguments. |
| Tool error `unknown_request` | The id is malformed, or this service has no such request (for example after its state was lost). | Mark the local record void and `open` a new request with the same fields on the next gate run. The old id can never be answered. |
| Tool error `card_too_long` | `open` only: the card would exceed 500 UTF-16 units (section d), or its first line 240. | Block for these fields; the same fields always fail. Shorten a scope field and open again. |
| Tool error `unavailable` | The re-check at `decision` could not finish (source relay, signer or a timeout), the authorizer behind the front could not be reached, or the server failed. It never approves. | Wait; retry later with the same id (`decision`) or the same fields (`open`). |
| Tool error `denied` | Another refusal, such as two calls racing for the same request. | Same as `unavailable`. |
| HTTP `400`, `404`, `405`, `406`, `413`, `415` | A client or protocol fault: bad JSON, unsupported protocol version, wrong path or method, wrong `Accept` or `Content-Type`, body too large. | Treat as unavailable and report it; retrying unchanged will not help. |
| HTTP `5xx`, any other status, a JSON-RPC `error` object, a malformed result, a timeout, a connection or TLS failure | The service could not answer. | Treat as unavailable; retry on a later gate run. |

Server budgets:

- the webhook inside `open`: 5 s
- the re-check inside `decision`: 15 s

Recommended client timeouts: `open` 15 s, `decision` 20 s.

## h. Re-running the gate

- `open` with the same five fields while a request for them is still `open` or `approved`, and not expired, returns that request with `reused: true`. If its webhook had failed, `open` retries it.
- An expired request is never reused; it is marked `expired` and a new one is created.
- Different fields always make a new request.
- zloop's own reuse of its pending request by exact fields matches this. Either side may reuse.

## i. Clocks

- `issued_at` and `expires_at` are on the service's clock, and the service alone decides expiry for `decision`. Neither side adds a grace period.
- The client may also refuse once its own clock passes `expires_at`. That is conservative: skew can only end the wait early, never approve an expired request.
- All hosts keep NTP time. The approval chain is stricter than zloop's local check: the signer refuses a reply stamped in its future. See [card-authorization.md](card-authorization.md#limits).

## j. Gaps from the zloop client (PR #38)

| # | Gap | Pinned in | Status |
|---|---|---|---|
| 1 | An approval lost after the service consumed it | e, f | Decided: `consumed` names the re-checked statement. The client recovers its own lost approval under the four conditions in f; anything else is a replay. |
| 2 | Client action for `401`, `invalid_arguments`, `unknown_request`, `card_too_long` | g | Pinned. `unknown_request` now means: void the record and open again. |
| 3 | Other HTTP statuses and JSON-RPC errors | g | Pinned: unavailable. |
| 4 | Protocol version, `Accept`, session header | a | Pinned: `2025-06-18`; `Accept` with `application/json`; no session id. |
| 5 | Whether an error text is exactly the code | e | Pinned: exactly the code. |
| 6 | `zloop_run`: run id or directory name | d | Pinned to zloop's rule. |
| 7 | Behaviour after `notified: false` | e | Pinned: open again with the same fields. |
| 8 | Checking the 500-unit limit in advance | d | Pinned: the 136 + values formula; `card_too_long` decides. |
| 9 | `Host` for a URL without a port | a | Pinned: the authority as written, on both sides. |
| 10 | Integer range in `target` | d | Pinned: ±(2^53 − 1); outside is `invalid_arguments`. |
| 11 | Clock skew | i | Pinned: the service clock decides; NTP on all hosts. |
| 12 | `ca` file permissions; relative `XDG_CONFIG_HOME` | c | Pinned: not group- or world-writable; relative is ignored. |
| 13 | Unmanaged revision digest | d | Pinned: SHA-256 of the card's bytes as read. The earlier "not the file's SHA-256" was wrong. |

## ZoZo role (for reference)

The card bot reaches these through the same front, with the token of Rakazo's existing server entry, whose role's `toolAccess` adds `card` and `submit`. Rakazo's per-bot `allowedTools` gives them to the card bot only. The two tools:

- `card(request)` returns `{"request", "text"}` while the request is open.
- `submit(request, card)` returns `{"state": "approved" | "rejected", "request"}`, or an error text.

The error text is `no_card`, `no_reply`, `expired`, `not_open` or `card_changed` when that is why the bot's own request failed, and `DENIED` for every other failure.

A routine started by the webhook fetches the card and posts it with `message_user`, or asks it with `ask_user` so that the owner can [pick an option](card-choice-answer.md). When the owner replies, the bot's next run reads the id from the quoted first line, calls `card` again and submits that text. The bot sends only the request id and the card text. The service checks that the text equals its own card text. Then it has the source find that card and the first direct reply to it, or the picked option; ids, authors and times come only from the source. The bot cannot approve anything by itself.
