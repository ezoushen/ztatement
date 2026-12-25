# Approve a card by picking an option

[Card authorization](card-authorization.md) · [Authorizer interface](authorizer-interface.md) · [Read path](rakazo-read-path.md)

Status: design for review. Nothing here is built or deployed.

## Decisions

| Question | State on 2026-12-26 |
|---|---|
| Does a picked option count as the owner's approval? | Yes |
| May it authorize a merge? | Yes, with no typed reply |
| May the card reader read the Rakazo `runs` table? | Open. This design does not use that table. |

The first two were relayed answers, themselves given by picking an option, so no receipt proves them. The owner confirms them with one typed message before a release turns this on.

## Goal

The owner approves a card by picking an option instead of typing `核准`. Today only the owner's own message counts as proof. A picked option creates no message, so the card source cannot see it.

## What Rakazo records

Read from the code of the running Rakazo release and from the stored metadata of one real answer. No message content was read for that answer.

1. The bot calls `ask_user`. Rakazo stores a bot message with an `ask` block, `status: "pending"`, and the run becomes `waiting_input`.
2. The person picks an option (`threads.answer`). Rakazo updates that same block: `status: "answered"` and `answer: "<option id>"`. It adds a `thread.message.updated` event and resumes the run.

In the observed answer, `thread.message.created` came first, then `run.waiting_input`. `thread.message.updated` followed 20 seconds later, then `run.started`. No user message was added.

| Question | Answer | Where |
|---|---|---|
| Is the person who answered stored? | No. The message has no author, and the updated event carries only the message id, role and blocks. An ordinary question writes no security event; only approval cards do. | `commitAnswerRunInput`, `answerRunInput` in `packages/db/src/threads/thread-ask.ts` |
| Who may answer? | Only the run's own user: `run.userId !== input.answeredByUserId` refuses. | the same function |
| When was it answered? | Only the `createdAt` of the updated event says so. | `events` |
| What is an option's id? | Its position: `choice-1`, `choice-2`. The bot writes the labels. | `ask_user` in `pi-runtime-tools.ts` |
| Can typing answer the card? | Yes. The typed text goes into `answer`, and `answerMessageId` names the message. | `retireWaitingQuestionInTransaction` |

So `runs.userId` identifies the owner only together with Rakazo's check in the second row. It is an inference from code, not a record of who acted.

## Evidence strength

| | Typed reply (today) | Picked option |
|---|---|---|
| Who | `authorUserId` on the message and the author in its event | `runs.userId`, plus trust in Rakazo's answer check |
| What | The owner's exact text | An option id, whose meaning comes from labels the bot wrote |
| Sent through the API | Marked `api:` and refused | No mark, so it cannot be told apart |
| History | One created event, never changed | One created event and one update |
| Proves a person was present | No | No |

The right column describes Rakazo as it is today. A picked option gets its own origin, `account-choice`, and is never reported as `account-only`, so every record shows which kind of approval it was.

## Record who picked

Rakazo knows the person when it accepts the answer and then drops the name. It should keep it. In the transaction that marks the block answered (`commitAnswerRunInput`), it adds two fields to that block:

| Field | Value |
|---|---|
| `answeredByUserId` | The signed-in account that sent the answer. It comes from the session, never from the request body. |
| `answeredAt` | The server's time, in UTC |

- The fields are optional in Rakazo's message contract, so older cards stay valid.
- The bot cannot set them. Rakazo builds a new question from fixed fields, and rule 3 refuses a pending block that already has them.
- An answer spoken in a voice call leaves them out, so it never approves a card.
- The updated event carries the same block, so the row and its history must agree.

The card reader can already read messages and events, so this needs no new database access.

ztatement signs the account, option id, option label, answer time and card digest into the statement. The authorizer stores the origin, option and answer time with the request and returns them from `decision`. The client's own record can then show who approved, what was picked and when.

An answered card without the two fields is refused. There is no fallback to the run's user. If the owner later allows the `runs` columns, that table can serve as a second check.

## Rules

The source accepts a picked option only when all of these hold:

1. The card is a root message of the designated bot, in the bound thread and inside the request window. It has exactly one block, an `ask` block.
2. The block's question is the authorizer's exact card text, by digest. Its options are exactly the authorizer's labels in the authorizer's order. `multiple`, `detail` and `approvalEffectId` are absent.
3. The message has exactly one created event and one updated event, in that order. The created block is pending. The updated block equals it except for `status`, `answer`, `answeredByUserId` and `answeredAt`, and equals the stored row.
4. `answer` is one of the offered ids. `answerMessageId`, `otherAnswer`, `selectedIds`, `expired` and `dismissed` are absent. A typed answer keeps using the reply path.
5. `answeredByUserId` is present and is the bound account.
6. `answeredAt` is present and within five seconds of the updated event's time. It lies inside the request window, and the 300-second statement window starts there.
7. The re-check at `decision` applies rules 1 to 5 again. A later change makes the request `invalidated`.

Rule 2 stops a bot from swapping the labels. Ids are positions, so a swap would turn a refusal into an approval.

### Merges

The option itself says what it grants. When the target has `merge: true`, the labels are `核准並合併` and `拒絕`; otherwise they are `核准` and `拒絕`. The card text shows the repository, pull request and base, as today. One pick approves one request, once.

## Changes

Rakazo comes first. Until it writes the two fields, every picked option is refused.

| Piece | Change |
|---|---|
| Rakazo `thread-ask.ts`, `message-blocks.ts` | Write and declare `answeredByUserId` and `answeredAt`. |
| [`rakazo_provider.mjs`](../adapters/rakazo/rakazo_provider.mjs) | `cardDigest` reads an `ask` block. `readRecord` allows the one update for that card only. Lookup returns the card alone when it was answered by a pick. |
| [Rakazo source adapter](../ztatement/adapters/rakazo/) | `project_snapshot` and `CommittedSource` check rules 1 to 5. A new body holds the card id, card digest, option id, option label, account and answer time. |
| [`source_reader.py`](../ztatement/source/source_reader.py) | The index maps a reference to a card with no reply. |
| [`ct_signer.py`](../ztatement/approval/ct_signer.py), [`acceptance.py`](../ztatement/approval/acceptance.py), [`t3_verify.py`](../ztatement/mcp/t3_verify.py) | A profile for `account-choice`. The `account-only` profile stays as it is. |
| [`service.py`](../ztatement/authorizer/service.py) | `card` also returns the options. The last line of the card text names them. `submit` maps `choice-1` to approved and `choice-2` to rejected, and checks rule 6. New columns hold the origin, option and answer time, and `decision` returns them. |
| [`server.py`](../ztatement/authorizer/server.py) | The `card` and `submit` descriptions tell the bot to ask with the exact text and options. |
| [Authorizer interface](authorizer-interface.md) | `origin` gains `account-choice`. An approval also names the option and its time. |
| The bot's card routine | It calls `ask_user` with the exact text and options instead of `message_user`. |
| zloop | Accept and record `account-choice` for every gate, merges included. Until then it refuses the new origin. |

`verify_observation` does not change. A picked option is not a message, so it has no receipt there.

## Tell the bot why a card was refused

This is separate work and does not wait for picked options. Today every refusal reads `DENIED`, and the reason is lost in four places:

| Layer | Today | Change |
|---|---|---|
| [`rakazo_provider.mjs`](../adapters/rakazo/rakazo_provider.mjs), `serve` | Closes the socket without an answer | Answer a lookup with `no_card` or `no_reply`. Any other failure still closes it. |
| [`source_reader.py`](../ztatement/source/source_reader.py), [`source_relay.py`](../ztatement/source/source_relay.py) | Replace every failure with one fixed error or a closed connection | Pass on those two codes only. |
| [`service.py`](../ztatement/authorizer/service.py), `_stage` | Turns it into `source refused` | Keep the code on `Denied`. |
| [`server.py`](../ztatement/authorizer/server.py), `role_server` | Sends `DENIED` to the card bot | Send one of `no_card`, `no_reply`, `expired`, `not_open` and `card_changed`, or `DENIED` for the rest. |

[`central.py`](../ztatement/mcp/central.py) already passes the authorizer's text on. The codes name only the state of the bot's own request: no ids, text or times. The two documents that promise exactly `DENIED` change with it. The authorizer also logs the code with the request id.

## Benefits

- One tap approves or refuses.
- Only the question block has options, so there is one place to answer. With `message_user` the bot's final reply can repeat the card text, and a reply to that copy never counts.
- The answer resumes the run that posted the card. That run still knows the request id and can submit at once.

## Risks

| Risk | Handling |
|---|---|
| A Rakazo release stops writing the two fields. | Every pick is refused; typed replies keep working. |
| A Rakazo release writes the wrong account. | The message canary does not cover this. Add a canary on one answered question before follow mode carries this path to a new image. |
| Another client signed in as the owner, or an automation that uses the owner's session, picks the option. This now reaches merges. | Not detectable. Rakazo's API sign-in must not be able to answer questions, which still has to be checked. zloop still merges only the run's own reviewed head into the granted base. |
| The bot words the options misleadingly. | Rule 2 |
| Rakazo shortens or redacts the question. | The digest does not match, and the request stays open. |

## Alternatives

| Alternative | Why not |
|---|---|
| Take the account from `runs.userId` | It needs access the owner has not granted. It is also an inference: it names who started the run, not who picked. |
| Accept a pick without a recorded account | The proof would rest only on code that a release can change. |

## Open for the owner

1. May Rakazo be changed to write the two fields? Without that, or access to `runs`, picked options cannot be built.
2. Access to `runs` stays off unless the owner grants it.

## Tests before release

- A picked approval and a picked refusal each give one decision, once.
- Each rule refuses when broken: swapped labels, an extra option, changed question, second update, typed or spoken answer, a missing or different account, another bot, an answer after the deadline.
- A merge card shows the merge label, and its approval passes one merge gate once.
- Each refusal code reaches the bot, and an unexpected failure still reads `DENIED`.
- The verifier for `account-only` refuses an `account-choice` statement.
- A real card on the deployed release, before any gate relies on it.
