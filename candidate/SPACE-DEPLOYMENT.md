# Example deployment · Rakazo and T3

Use the [receiver configuration](../docs/receiver.md) as the protocol reference.

1. Keep the deployment profile outside Git. The [sample](../ops/site.json) contains synthetic values. Provide reviewed public JSON bytes as the optional `site` argument to [bundle](../ops/package.py). Use the same profile for staging. Verify the manifest before installation.
2. Check [service identities](OWNER-CHECK.md), account scope and audience separately. Keep credentials outside the release. Review each adapter's site-specific pins before use.
3. The Linux example uses systemd read-only descriptors for TLS material. Supply the endpoint hostname and certificate paths independently. Restrict traffic to approved peers.

## Acceptance and rollback

Wait for a fresh delivery. Verify a known root and reply through each authorized client. Change the digest and reply target independently and require both to be denied. Check actual application tool records separately from connection probes.

Before a change, record the release, manifest, units, binding and health privately. Restore matching files as a set on failure. Retain databases and replay protection. Recheck service health and fresh delivery. For immediate revocation, disable the affected endpoint and withdraw credentials. Stopping the source alone leaves a short interval when fresh snapshots can still answer.
