# ADR · Source ports and adapters

Accepted 2026-12-21, Option A. The [read path decision](rakazo-read-path.md) still governs deployment.

## Context

The collector interpreted one provider’s events, the authorizer built synthetic provider rows and the MCP front inferred privileges from account names. A change to the provider could therefore affect receipt verification or approval policy. Existing sites must be able to verify receipts issued before the split.

## Decision

Keep the [four contracts](../ztatement/source/ports.py) in the core. The [composition root](../ztatement/source/config.py) binds them to the [bundled adapter](../ztatement/adapters/rakazo/). Each process loads the implementation it needs.

| Port | Adapter responsibility | Core responsibility |
| --- | --- | --- |
| ObservationSource | Check group and direct grants, interpret event sequence and produce create, invalidate, clear or skip changes | Commit cursor and receipt changes together, invalidate descendants and enforce expiry |
| SourceProtocol | Supply signature tags, v1 route fields, committed message projections and expected card bodies | Verify signatures, scope, destination, freshness and the parent digest |
| CardNotifier | Check 500 UTF-16 units before storage, deliver with a five-second deadline and HTTP timeout, send the stable Idempotency-Key and reject ignored deliveries | Retain a pending request for retry and consume an approved decision once |
| RoleCatalog | Map configured labels to statement capabilities and whole card tool pairs | Authenticate clients, apply source and tool grants and isolate the two card roles |

## Configuration and compatibility

Choose the implementation in the [adapter package](../ztatement/adapters/__init__.py) at build time. The default catalog is [Roles](../ztatement/adapters/rakazo/defaults.py). A custom build can bind, for example, `adapters.Roles(publisher="origin", requester="workflow")` in the composition root. Use distinct labels and update matching token, peer, socket and role bindings on both ends. The shipped edge and clients expect the defaults. No request selects a driver or changes a label.

| Default label | Capability |
| --- | --- |
| rakazo | Verify observations, statements and status. May also request a statement or revocation in the statement service. |
| t3, grok | Verify observations, statements and status |
| zloop | Open a request and take its decision |
| zozo | Fetch a card and submit a reply |

These are separate service surfaces. On shared HTTPS, [receiver settings](receiver.md) still map each authenticated client label to its allowed sources and tools. A client can receive a whole card pair through `toolAccess` without sharing the backend label. A label alone grants no access.

The v1 envelopes, scope derivation, signature bytes and tags `rakazo-account-observation-v1` and `rakazo-snapshot-v1` are frozen. A new adapter must honor those semantics to exchange v1 data. A different meaning requires a new protocol version. The [compatibility test](../tests/runtime/source_ports_test.py) verifies a synthetic snapshot signed on c92f92a at a fixed time. The [mutation suite](../tests/approval/card_mutations.py) changes each tag separately.

## Consequences

Python consumers of the old source and committed row modules must update their imports. Deploy complete bundles because the module paths changed. Existing bindings, keys, databases and clients need no migration. The Rakazo providers still run inside its api image with nativeDb, row security, decryption, a 24-hour read-only account, 23-hour restarts, image tracking and the canary. Account observations still cannot authorize actions.
