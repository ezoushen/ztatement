# Develop and test locally

[Project overview](../README.md) · [Acceptance record](verification-record.md) · [Earlier experiments](examples.md)

## Find the code

| Directory | Responsibility |
| --- | --- |
| [Runtime](../ztatement/runtime/) | Collect and sign receipts, deliver snapshots and maintain the receiver index. The [watcher](../ztatement/runtime/watcher_runtime.py) starts either role. |
| [MCP](../ztatement/mcp/) | Expose the [HTTPS endpoint](../ztatement/mcp/central.py) and implement the statement protocol's MCP tools. |
| [Source](../ztatement/source/) | Configure the [bundled source and role labels](source.md#role-labels) and run the authenticated relay. |
| [Approval](../ztatement/approval/) | Run the separate one-time statement and owner review flow. Both protocols use [shared signing primitives](../ztatement/statements.py). |
| [Rakazo adapter](../adapters/rakazo/) | Run the host provider for the digest feed. The [Python adapter](../ztatement/adapters/rakazo/) validates records and delivers cards. The [plugin](../plugin/) contains client instructions. |
| [Operations](../ops/) | Package, stage and launch releases. [Client tools](../ops/clients/), [host checks](../ops/checks/), the [Go edge](../ops/edge/) and the [Rakazo-host supervisor](../ops/supervisor/) ([design](supervisor.md)) have separate directories. |
| [Tests](../tests/) | Exercise each module with [shared fixtures](../tests/support/), [end-to-end scenarios](../tests/e2e/) and [Rakazo probes](../tests/rakazo/). |

Keep the package paths intact when staging a release. The [bundle allowlists](../ops/package.py) select different files for the source and receiver, and for the two [card bundles](card-authorization.md#packaging). The [staging manifest](../tests/fixtures/central-files.json) applies only to the statement staging test.

## Start with a synthetic receipt

Use Python 3.13 and uv at the repository root. The default tests use temporary data. They need neither a Rakazo login nor production credentials.

```sh
uv sync --locked --group attestor
.venv/bin/python -IB tests/runtime/source_ports_test.py
.venv/bin/python -IB tests/runtime/multi_source_test.py
.venv/bin/python -IB tests/runtime/observation_test.py
.venv/bin/python -IB tests/runtime/runtime_test.py
.venv/bin/python -IB tests/runtime/bot_endpoint_test.py
```

Expect an exact match, rejections for changed inputs, expiry and restart coverage, and client separation. These tests start local processes. They cannot establish production connectivity.

## Choose a deeper check

| Change | Exercise |
| --- | --- |
| Scope or source adapter | `node tests/rakazo/group_source_test.mjs` with Node 24, then the pinned check below |
| Snapshot delivery | `tests/runtime/delivery_test.py`, `tests/rakazo/probe_retention.py`, `tests/runtime/runtime_test.py` |
| Direct HTTPS MCP | [Two-source loopback test](../tests/runtime/direct_https_test.py) with test-only DNS, temporary certificates, scoped clients, revocation and restart |
| Client configuration | `tests/ops/t3_transport_test.py`, `tests/ops/t3_acceptance_test.py`, `tests/ops/check_pair_test.py` |
| Standing access | `tests/ops/standing_test.py`, `tests/ops/provision_test.py` |
| Earlier statement flow | `tests/approval/source_test.py`, `tests/e2e/integration.py`, `tests/e2e/lab.py`, `tests/e2e/rehearsal.py` |

Run the [local regression suite](../tests/check.sh) from the root with Node 24, Go 1.27, Git and the Python environment above. It also checks that `docs/` contains only Markdown. Keep interactive assets in [visuals](../visuals/).

```sh
bash tests/check.sh
```

The rehearsal creates temporary Git repositories and an HTTP target. It tests single use, restart, revocation, local merge, deployment and rollback on failure. PR approval is simulated.

## Optional adapter example · Rakazo integration

Use a clean checkout with Git history. Example prerequisites include Python 3.13.14, uv 0.11.21, Node 24.24.0, pnpm 12.18.0, a local Docker Unix socket, cached `postgres:16.13` and the pnpm package and policy caches. Set `R` to a read-only Rakazo checkout containing commit `b26b8a8695f3c0a72e3343d895efa334447a9929`.

```sh
bash ops/pinned_check.sh "$R"
```

The [script](../ops/pinned_check.sh) exports pinned Git objects, checks the lockfile and installs offline in a temporary directory. It exercises encrypted writes, root and reply checks, bot DM scope, plugin parsing and isolated MCP clients. The [offline rebuild](../ops/rebuild_check.sh) additionally requires cached Linux wheels. It checks the current bundles and manifests. It does not deploy.

## Optional client example · synthetic T3 session

Use only the fixture connection on an isolated project. The flag below replaces ignored test public keys. Allow just one writer. Restart an older verifier before using it.

1. Run `.venv/bin/python -IB tests/e2e/rehearsal.py --project-fixture` or the pinned script with `--project-fixture` for the Rakazo-backed fixture.
2. Read the statement and parent JSON lines. Compare the parent with the expected plan, its RFC 8785 digest with the signed context and its ID with the reply target.
3. Send the statement to `verify_statement`. Check the SID against the canonical source body digest. Relay its fresh challenge to the terminal. Pass the printed status to `verify_status` on the same connection within 30 seconds.
4. Require an active matching SID, synthetic profile, account-only origin and false execution and presence flags. Reuse and signature changes must fail. Return the checked SID to the terminal.
5. After revocation and restart, repeat the challenge. Expect inactive status and denial. Repeat for rollback. Let the process exit to discard test private keys.

The receiver enforces its own single-use and policy checks. Never promote this writable fixture to production trust.
