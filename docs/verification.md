# Verify a message

[Quick example](../README.md) · [Coverage](architecture.md) · [Operator checks](receiver.md)

## Check the advertised schema

Use `verify_observation` on a trusted connection. If the input schema requires `source`, include the operator-assigned collector ID for the target message. Check the returned source against that ID. A source name identifies the signer, independent of the application you are using to ask.

For the original three-field schema, use the connection bound to the intended source and omit the extra field. Never retry a denied query against another source. A missing tool or unsupported schema is an integration issue.

The [optional skill](../plugin/skills/ztatement/SKILL.md) supplies instructions only. The older statement lab exposes different tools.

## Check a reply

Suppose message B replies to message A. Use the actual IDs in place of A and B.

| Input | Check B | Check A if it is a root |
| --- | --- | --- |
| `messageId` | B | A |
| `replyTo` | A | `""` |
| `textSha256` | Digest of B's text | Digest of A's text |

Use lowercase SHA-256 over the original UTF-8 text. Preserve whitespace, line endings and Unicode composition. Exclude the UI's reply preview. For a private local file containing exactly the message bytes, use `shasum -a 256 < message.txt`. Keep real text out of shell history and Git. Never infer the digest from a notification, rendered excerpt or someone else's claim.

If the parent came from a different account it may have no eligible receipt. Report only the link to its ID in that case. A request sent in a DM can target a group message. The target ID determines what was verified.

## Interpret the response

A single-source response has eight fields. A multi-source response adds `source`. Check all fields before reporting a match.

- `observed` is true and `origin` is `account-only`.
- `messageId` and `replyTo` equal the requested values.
- `created` and `expires` are Unix seconds. Require `created <= now < expires` and a difference of 1,209,600 seconds.
- `executionGranted` and `humanPresenceProved` are both false.

Report “The approved account sent matching text with this parent ID.” The response cannot identify who operated the account, prove current intent or establish that the message is still visible. A new check needs a fresh snapshot.

## When a check fails

1. **No tool or transport error.** Check the connection, role assignment, hostname and TLS. Never paste a token into chat.
2. **Tool error or `DENIED`.** Verify the ID, parent and exact input bytes. A changed newline is enough to fail. Do not retry with guessed text.
3. **Correct inputs.** Check the source’s collection policy, approval window and [receiver permissions](receiver.md). Edits, deletions and expiry can remove a receipt.
4. **Several known messages fail.** Have the operator check the latest signed snapshot. A receiver restart requires a new delivery. Failure alone does not tell you whether the message exists.
