# Approve a card by picking an option

[Card authorization](card-authorization.md) · [Authorizer interface](authorizer-interface.md) · [Read path](rakazo-read-path.md)

Status: design for review. Nothing here is built or deployed.

## Goal

The owner approves a card by picking an option instead of typing `核准`. Today only the owner's own message counts as proof. A picked option creates no message, so the card source cannot see it.

## What Rakazo records

Read from the code of the running Rakazo release and from the stored metadata of one real answer. No message content was read for that answer.

1. The bot calls `ask_user`. Rakazo stores a bot message with an `ask` block, `status: "pending"`, and the run becomes `waiting_input`.
2. The person picks an option (`threads.answer`). Rakazo updates that same block: `status: "answered"` and `answer: "<option id>"`. It adds a `thread.message.updated` event and resumes the run.

In the observed answer, `thread.message.created` came first, then `run.waiting_input`. `thread.message.updated` followed 20 seconds later, then `run.started`. No user message was added.

| Question | Answer | Where |
|---|---|---|
| Is the person who answered stored? | No. The message has no author, and the updated event names only the message. An ordinary question writes no security event; only approval cards do. | `commitAnswerRunInput`, `answerRunInput` in `packages/db/src/threads/thread-ask.ts` |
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

A picked option is weaker. It must have its own origin, such as `account-choice`, and never be reported as `account-only`. Each client then decides whether to accept it.

## Rules

The source accepts a picked option only when all of these hold:

1. The card is a root message of the designated bot, in the bound thread and inside the request window. It has exactly one block, an `ask` block.
2. The block's question is the authorizer's exact card text, by digest. Its options are exactly the authorizer's labels in the authorizer's order. `multiple`, `detail` and `approvalEffectId` are absent.
3. The message has exactly one created event and one updated event, in that order. The created block is pending. The updated block equals it except for `status` and `answer`, and equals the stored row.
4. `answer` is one of the offered ids. `answerMessageId`, `otherAnswer`, `selectedIds`, `expired` and `dismissed` are absent. A typed answer keeps using the reply path.
5. The run that posted the card belongs to the bot and thread, and its `userId` is the bound account.
6. The answer's time is the updated event's time. It lies inside the request window, and the 300-second statement window starts there.
7. The re-check at `decision` applies rules 1 to 5 again. A later change makes the request `invalidated`.

Rule 2 is the important one. Ids are positions, so a bot that swaps the labels would turn a refusal into an approval.

## Changes

| Piece | Change |
|---|---|
| [`service.py`](../ztatement/authorizer/service.py) | `card` also returns the options, such as `核准` and `拒絕`. The last line of the card text names them. `submit` accepts the new origin, maps `choice-1` to approved and `choice-2` to rejected, and checks rule 6. `decision` returns the origin it stored instead of a constant. |
| [`rakazo_provider.mjs`](../adapters/rakazo/rakazo_provider.mjs) | `cardDigest` reads an `ask` block. `readRecord` allows the one update for that card only. Lookup returns the card and its run. |
| [`pg.go`](../ops/supervisor/pg.go), [`card_supervisor.py`](../ops/card_supervisor.py) | The card reader's login cannot read `runs` today. It needs `SELECT` on `id`, `threadId`, `botId` and `userId` of that table and no other column. Row security on `runs` must be checked first. |
| [Rakazo source adapter](../ztatement/adapters/rakazo/) | A new body for a picked option: card id, card digest, option id, option label, account and answer time. |
| [`source_reader.py`](../ztatement/source/source_reader.py) | The index maps a reference to a card with no reply. |
| [`ct_signer.py`](../ztatement/approval/ct_signer.py), [`acceptance.py`](../ztatement/approval/acceptance.py), [`t3_verify.py`](../ztatement/mcp/t3_verify.py) | A profile for `account-choice`. The `account-only` profile stays as it is. |
| [Authorizer interface](authorizer-interface.md) | `origin` gains a value. The zloop client accepts only `account-only`, so it refuses the new origin until it is changed too. |
| The bot's card routine | It calls `ask_user` with the exact text and options instead of `message_user`. |

`verify_observation` does not change. A picked option is not a message, so it has no receipt there.

## Benefits

- One tap approves or refuses.
- Only the question block has options, so there is one place to answer. With `message_user` the bot's final reply can repeat the card text, and a reply to that copy never counts.
- The answer resumes the run that posted the card. That run still knows the request id and can submit at once.

## Risks

| Risk | Handling |
|---|---|
| A Rakazo release drops or changes the answer check. The proof would then name the wrong person, with nothing in the records to show it. | Follow mode must not carry this path to a new image on the message canary alone. Add a canary for the answer check, or pin the image. |
| Another client signed in as the owner, or an automation that uses the owner's session, picks the option. | Not detectable. The origin says so, and the owner decides which actions may use it. |
| The bot words the options misleadingly. | Rule 2 |
| Rakazo shortens or redacts the question. | The digest does not match, and the request stays open. |
| The provider reads another table. | Four columns, one run, inside the same read-only transaction |

## Options

| | Option | Result |
|---|---|---|
| A | Build the rules above | One tap, weaker proof under its own origin |
| B | Rakazo first stores who answered and when, then A reads that instead of `runs` | One tap, proof close to a typed reply. It needs a Rakazo change; the services [run today](rakazo-read-path.md#decision) without one. |
| C | Keep typed replies only | No change |

Recommendation: A, with the new origin. zloop accepts it for ordinary gates first. A merge grant keeps needing a typed message until B exists or the owner accepts the weaker proof for merges.

## Decisions for the owner

1. A, B or C?
2. May a picked option authorize a merge?
3. May the card reader read the four `runs` columns?

## Tests before release

- A picked approval and a picked refusal each give one decision, once.
- Each rule refuses when broken: swapped labels, an extra option, changed question, second update, typed answer, another run's user, another bot, an answer after the deadline.
- The verifier for `account-only` refuses an `account-choice` statement.
- A real card on the deployed release, before any gate relies on it.
