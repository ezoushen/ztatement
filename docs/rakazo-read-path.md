# Rakazo read path

[Architecture](architecture.md) · [Source configuration](source.md) · [Card authorization](card-authorization.md)

<a id="decision"></a>
## Where the services run

Run the [four Compose services](supervisor.md) on the Rakazo host. The two providers run inside the Rakazo api image and use its database client, row security and decryption. The receiver, authorizer and signer run on the receiver host.

| Service | What it does |
| --- | --- |
| `ztatement-origin` | Reads eligible account events and serves the local digest feed. |
| `ztatement-space` | Signs observations and sends snapshots to the receiver. |
| `ztatement-card-origin` | Reads the designated bot’s direct thread. |
| `ztatement-card-source` | Signs reply proofs and answers live checks over the authenticated relay. |

Follow the [account and scope checks](space-origin.md) before granting access. The restricted read-only database login lasts 24 hours. The origin restarts every 23 hours. Keep the observation key and card source key separate.

## What a client can verify

Use the receiver’s `/mcp` endpoint to [verify an observation](verification.md). A match proves that the account submitted the message. It cannot establish who used the account or approve an action. A bot’s report alone cannot produce a match.

For [card authorization](card-authorization.md), configure the webhook, routine and tool permissions separately. The source reads the card and first direct reply from Rakazo. Unlike the observation feed, the card proof includes the reply text and binds it to the card digest. Only an exact `核准` reply can approve the request. The authorizer checks both the source proof and the separate signer’s status before allowing a single use.

<a id="can-the-compose-deployment-absorb-the-re-pin"></a>
## After an api image update

In [follow mode](supervisor.md#follow-in-operation), the supervisor uses the image of the healthy Rakazo api container. Before a provider serves requests, the canary checks a nominated message against its pinned digest. A mismatch stops the provider. A passing canary checks that message only. Verify a fresh observation after each update.

If delivery stops, the receiver rejects observations once the last snapshot is more than 120 seconds old. If the card provider is unavailable, a pending approval cannot finish and a live recheck cannot return approval. Check the provider logs, grant, reader lifetime and canary before [restoring service](space-deployment.md).
