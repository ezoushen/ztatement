# Approve a card by picking an option

[Card authorization](card-authorization.md) · [Authorizer interface](authorizer-interface.md) · [Read path](rakazo-read-path.md)

Status: built and covered by tests. Not yet tried on a real question card.

The owner can approve or refuse a card by picking an option instead of typing `核准`. A pick counts like a typed reply, merges included. Typed replies to a `message_user` card work as before.

## How it works

The Rakazo adapter turns a picked option into the same signed statement as a typed reply. The authorizer, signer, verifier and zloop need no new rule.

| Statement field | Value for a picked option |
|---|---|
| `id` | `choice_` and the id of the event that recorded the pick |
| `subject` | `runs.userId` of the run that asked. It must be the bound account. |
| `text` | The picked label: `核准` or `拒絕` |
| `issued` | The time of that event. The 300-second window starts there. |
| `context` | `origin: "account-only"`, with the card's id and digest |

The origin stays `account-only` because the authorizer accepts no other. **Only the `choice_` id shows that an option was picked.** It is in the signed statement. zloop's own record does not show the difference.

## What the bot must do

Call `ask_user` with exactly:

- `question`: the first line of the text from `card`
- `detail`: the whole text, unchanged
- `options`: `核准` and `拒絕`, in that order
- no `multiple` and no `detail_markdown`

The card text goes into `detail` because Rakazo refuses a question over 240 characters, and every card is longer. `open` enforces the same limit: a request whose first line is over 240 UTF-16 units gets `card_too_long`, and nothing is stored or sent. Nothing is ever cut to fit.

The pick resumes the same run, which then calls `submit` as today. Any other wording or option is refused.

## Who picked

Rakazo writes the pick into the card's `ask` block and adds one `thread.message.updated` event. Neither names a person. Rakazo lets only the run's own user answer (`answerRunInput` in `packages/db/src/threads/thread-ask.ts`), so the adapter reads that user from `runs`.

This is an inference from Rakazo's check, not a record of who acted. For it, the card reader may read five columns of `runs`: `id`, `spaceId`, `threadId`, `botId` and `userId`. The provider refuses a login that can read more or fewer of them, and requires row security on the table. A login with none of them still works for typed replies.

## Rules

A pick is accepted only when all of these hold. They are checked again at `decision`.

1. The card is a root message of the designated bot in the bound thread and request window. Its only block is an `ask` block with the authorizer's exact text as detail and that text's first line as question.
2. It was asked with exactly the two options above. Rakazo numbers options by position, so this stops a bot from swapping the labels.
3. The card has one created event and one updated event. The update changes only `status` and `answer`, and equals the stored card. Rakazo gives a question's created event no message `seq`; one that is there must match the card.
4. `answer` is one of the two option ids. Typed, spoken, expired, dismissed and multiple answers are refused.
5. The run belongs to the bound account.

## Why a card was refused

The card bot now gets a reason instead of `DENIED` for the state of its own request:

| Code | Meaning |
|---|---|
| `no_card` | No card of the bot has this exact text in the request window. |
| `no_reply` | The card has no direct reply or picked option yet. |
| `expired` | The request's time is over. |
| `not_open` | The request was already decided. |
| `card_changed` | The submitted text is not the request's card text. |

Every other failure still reads `DENIED`. For those, the authorizer logs the step that refused, and the card source logs the place in its code. Neither logs message content.

## Risks

| Risk | Handling |
|---|---|
| Another client or automation signed in as the owner picks the option. This now reaches merges. | Not detectable. A typed reply sent through the API is marked and refused; a pick has no such mark. |
| A Rakazo release lets someone other than the run's user answer. | Not detected. The message canary does not cover questions, so check `answerRunInput` before moving to a new Rakazo release. |
| Rakazo changes the block's shape, or shortens the detail. | The pick is refused. Typed replies keep working. |

## Before use

1. Release the provider and the card supervisor together. An older provider refuses a login that can read the `runs` columns, which would also stop typed replies.
2. Change the bot's card routine to `ask_user`, as above.
3. Approve and refuse one real test card each before a gate relies on it.
