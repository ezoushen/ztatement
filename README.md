# ztatement

Sign a statement once. Verify its exact contents at the recipient.

The sibling project zloop coordinates work. ztatement has no dependency on zloop, a particular bot, Git host or deployment platform. This is a local candidate. The project-scoped T3 server uses synthetic public keys only.

## Commands

- `uv sync --locked` builds the standalone Python 3.13 environment.
- `.venv/bin/python -IB integration.py --project-fixture` tests the T3 MCP entry point over stdio. The flag replaces only the ignored synthetic public pins in .local/fixture.json. Test private keys disappear on exit. Omit it to test with a temporary file.
- `.venv/bin/python -IB lab.py` exercises the isolated receiver with disposable Git repositories and loopback HTTP.
- `shasum -a 256 -c SHA256SUMS` verifies the local source and evidence manifest.

## Trust boundaries

Rakazo decides which bots can call MCP. A trusted event adapter independently supplies an immutable message. The signer exposes sign, verify, status and revoke. The T3 verifier exposes only verify_statement and verify_status. Match the canonical digest locally to the expected statement before interpreting text. Relay the challenge to signer status and return the reply to the same verifier within 30 seconds. The result never authorizes execution by itself. A local recipient checks scope, state and platform policy. No agent is granted native permission by a tool reply.

The local verifier is registered only for this project. Its fixture file must never be used in production. A live installation needs independently confirmed public pins outside the writable project and a trusted source and status channel. Do not treat these synthetic results as user instructions.

See [evidence and limitations](REPORT.md).

## Isolated Rakazo rehearsal

Run `.venv/bin/python -IB source_test.py` and `.venv/bin/python -IB rehearsal.py` in addition to the baseline checks. The latter starts a signer over stdio, restarts it, exercises a fresh verifier and runs Git and HTTP in temporary directories. It replays the same request from another process and checks revocation after restarting the signer. No live Rakazo connection is needed.

For the actual T3 project tools, start the current verifier once with the synthetic fixture. A process started before this version needs a fresh session. Run only one fixture writer at a time.

1. Run `.venv/bin/python -IB rehearsal.py --project-fixture` in a terminal. It replaces the ignored project test public keys. The synthetic verifier reloads only key changes and discards pending challenges on rotation. Never use this writable fixture as a trust root.
2. For each of the two cases, read the first JSON line as the statement and the second as its parent. Compare the parent to the expected local plan. Check that its RFC 8785 SHA-256 digest matches the signed context and its ID matches replyTo.
3. Call `verify_statement` with the statement. Check the returned SID against the canonical source body digest. Paste the challenge into the terminal. Submit the printed status to `verify_status` on the same MCP connection within 30 seconds. Require active, matching SID, synthetic profile, account-only origin and both permission and presence flags false. A repeated status and a modified signature should each return DENIED.
4. Return the verified SID at the terminal prompt. This is a manual test checkpoint. The local receiver separately enforces its policy, single-use record and fresh status for each action.
5. After revocation and restart, call `verify_statement` again and relay its new challenge. The signed status must be inactive and `verify_status` must deny it. Repeat for the rollback case. Allow the process to exit to remove its temporary synthetic keys.

The host provides RakazoSource with a lookup already scoped to an authenticated Space and consistent committed snapshot. The fixture uses Unix seconds, one plain text block, and host-supplied original and deleted flags. Only one level of unquoted reply to the same account in the same thread is supported. Bot-authored plans, selected passages, attachments and nested replies are excluded. The host must establish history and reject ambiguous records before projection.
