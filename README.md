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
