# Develop and test locally

[Project overview](../README.md) · [Acceptance record](../REPORT.md) · [Earlier experiments](../candidate/README.md)

## Start with a synthetic receipt

Use Python 3.13 and uv at the repository root. The default tests use temporary data. They need neither a Rakazo login nor production credentials.

```sh
uv sync --locked --group attestor
.venv/bin/python -IB multi_source_test.py
.venv/bin/python -IB observation_test.py
.venv/bin/python -IB runtime_test.py
.venv/bin/python -IB bot_endpoint_test.py
```

Expect an exact match, rejections for changed inputs, expiry and restart coverage, and client separation. These tests start local processes. They cannot establish production connectivity.

## Choose a deeper check

| Change | Exercise |
| --- | --- |
| Scope or source adapter | `node group_source_test.mjs` with Node 24, then the pinned check below |
| Snapshot delivery | `delivery_test.py`, `probe_retention.py`, `runtime_test.py` |
| Direct HTTPS MCP | [Two-source loopback test](../direct_https_test.py) with test-only DNS, temporary certificates, scoped clients, revocation and restart |
| Client configuration | `ops/t3_transport_test.py`, `ops/t3_acceptance_test.py`, `ops/check_pair_test.py` |
| Standing access | `ops/standing_test.py`, `ops/provision_test.py` |
| Earlier statement flow | `source_test.py`, `integration.py`, `lab.py`, `rehearsal.py` |

Run the local regression set from the root. The rehearsal creates temporary Git repositories and an HTTP target. It tests single use, restart, revocation, local merge, deployment and rollback on failure. PR approval is simulated.

```sh
.venv/bin/python -IB candidate_test.py --attestor
for t in direct_https_test multi_source_test bot_endpoint_test ops/standing_test ops/t3_acceptance_test ops/check_pair_test ops/provision_test stage_test probe_retention runtime_test delivery_test observation_test central_test candidate_test bridge_test source_test reader_test integration lab rehearsal ops/t3_transport_test
do
  .venv/bin/python -IB "$t.py" || exit 1
done
node group_source_test.mjs
shasum -a 256 -c SHA256SUMS
```

The checksum inventory covers tracked inputs except itself and `.gitignore`. Stage intended changes before updating entries. Inspect the inventory diff before trusting a new baseline.

## Optional adapter example · Rakazo integration

Use a clean checkout with Git history. Example prerequisites include Python 3.13.14, uv 0.11.21, Node 24.24.0, pnpm 12.18.0, a local Docker Unix socket, cached `postgres:16.13` and the pnpm package and policy caches. Set `R` to a read-only Rakazo checkout containing commit `b26b8a8695f3c0a72e3343d895efa334447a9929`.

```sh
bash ops/pinned_check.sh "$R"
```

The [script](../ops/pinned_check.sh) exports pinned Git objects, checks the lockfile and installs offline in a temporary directory. It exercises encrypted writes, root and reply checks, bot DM scope, plugin parsing and isolated MCP clients. The [offline rebuild](../ops/rebuild_check.sh) additionally requires cached Linux wheels. It checks the current bundles and manifests. It does not deploy.

## Optional client example · synthetic T3 session

Use only the fixture connection on an isolated project. The flag below replaces ignored test public keys. Allow just one writer. Restart an older verifier before using it.

1. Run `.venv/bin/python -IB rehearsal.py --project-fixture` or the pinned script with `--project-fixture` for the Rakazo-backed fixture.
2. Read the statement and parent JSON lines. Compare the parent with the expected plan, its RFC 8785 digest with the signed context and its ID with the reply target.
3. Send the statement to `verify_statement`. Check the SID against the canonical source body digest. Relay its fresh challenge to the terminal. Pass the printed status to `verify_status` on the same connection within 30 seconds.
4. Require an active matching SID, synthetic profile, account-only origin and false execution and presence flags. Reuse and signature changes must fail. Return the checked SID to the terminal.
5. After revocation and restart, repeat the challenge. Expect inactive status and denial. Repeat for rollback. Let the process exit to discard test private keys.

The receiver enforces its own single-use and policy checks. Never promote this writable fixture to production trust.
