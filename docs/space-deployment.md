# Example deployment · Rakazo and T3

Use the [receiver configuration](receiver.md) as the protocol reference.

1. Keep the deployment profile outside Git. The [sample](../ops/site.json) contains synthetic values. Provide reviewed public JSON bytes as the optional `site` argument to [bundle](../ops/package.py). Use the same profile for staging. Verify the manifest before installation.
2. Check [service identities](owner-check.md), account scope and audience separately. Keep credentials outside the release. Review each adapter's site-specific pins before use.
3. The Linux example uses systemd read-only descriptors for TLS material. Supply the endpoint hostname and certificate paths independently. Restrict traffic to approved peers.

## Keep site details private

The example uses port 8443 for verification and 8445 for signed deliveries. The Linux adapter assumes a dedicated receiver guard and a separate service identity for the source. By default the guard is the `receiver-guard` unit loading table `inet receiver_guard`. A host whose guard uses other names states them in `/etc/ztatement-space/receiver-guard.json`, for example `{"unit": "host-guard", "table": "inet host_guard"}`. Staging, the ingress, the unit switch, provisioning, the edge stage and the standing units then use that unit and that table, and the edge and standing units are rendered with that unit; [the reader](../ops/receiver_guard.py) refuses any other shape. Provisioning keeps the file when `/etc/ztatement-space` holds nothing else. Edit the file only while the ingress is stopped, because its stop step reads the file again to find the rules it opened. Review the example units, listener checks and client settings together before building. An existing installation may use different values.

Keep the real host inventory, addresses, account IDs, service bindings and generated keys outside the checkout. Only synthetic values belong in the tracked profile and test fixtures. Before publishing, check the staged changes and the full history that will be pushed. Ignoring a file only affects untracked copies.

## Acceptance and rollback

Wait for a fresh delivery. Verify a known root and reply through each authorized client. Change the digest and reply target independently and require both to be denied. Check actual application tool records separately from connection probes.

Before a change, record the release, manifest, units, binding and health privately. Restore matching files as a set on failure. Retain databases and replay protection. Recheck service health and fresh delivery. For immediate revocation, disable the affected endpoint and withdraw credentials. Stopping the source alone leaves a short interval when fresh snapshots can still answer.
