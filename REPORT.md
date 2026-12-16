# Verification evidence

Follow the [test guide](docs/development.md) to reproduce the isolated checks. Keep site reports, certificate fingerprints, message metadata, rollout manifests and rollback revisions in private operator storage outside Git.

| Claim | Local evidence |
| --- | --- |
| Source isolation, identical IDs and scoped access | [Multi-source integration](multi_source_test.py) |
| Scope binding, expiry and replay protection | [Delivery](delivery_test.py) |
| Replies and message invalidation | [Runtime](runtime_test.py) |
| Client transport | [Transport](ops/t3_transport_test.py) and [bot endpoint](bot_endpoint_test.py) |

[Live acceptance](candidate/SPACE-DEPLOYMENT.md) requires a deployed revision and a real client call. Local tests alone cannot establish deployment status.
