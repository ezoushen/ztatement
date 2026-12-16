// Operator-only match of the nominated root. No history import or signing.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { project, tenantSource } from "./group_source.mjs";

export async function matchReference(host, pin) {
  const source = tenantSource(host);
  const { space, subject } = source;
  const { group, bot, messageId, textSha256 } = pin;
  assert(
    [group, bot, messageId, subject, space].every(
      (v) => typeof v === "string" && /^[a-zA-Z0-9_-]{1,192}$/.test(v),
    ),
  );
  assert(/^[a-f0-9]{64}$/.test(textSha256));
  return source.read(async (tx) => {
    const m = await tx.message.findFirst({
      where: {
        id: messageId,
        authorUserId: subject,
        role: "user",
        botId: null,
        replyToMessageId: null,
        thread: {
          spaceId: space,
          groupId: group,
          memberUserId: null,
          memberBotId: null,
          helperBotId: null,
          botId: null,
          externalConversationId: null,
          group: {
            spaceId: space,
            archivedAt: null,
            members: {
              some: { botId: bot, bot: { spaceId: space, archivedAt: null } },
            },
          },
        },
      },
      select: { id: true, threadId: true, authorUserId: true },
    });
    assert(m?.id === messageId && m.authorUserId === subject);
    const history = await tx.event.findMany({
      where: {
        spaceId: space,
        threadId: m.threadId,
        type: { startsWith: "thread.message." },
        payload: { path: ["messageId"], equals: messageId },
      },
      select: { seq: true, type: true },
      take: 2,
    });
    assert(
      history.length === 1 && history[0].type === "thread.message.created",
    );
    const seq = history[0].seq;
    const result = await project(
      { ...source, read: (use) => use(tx) },
      { op: "batch", thread: m.threadId, group, after: seq - 1, through: seq },
    );
    const [event] = result.events;
    assert(
      result.events.length === 1 && event.type === "thread.message.created",
    );
    assert(
      event.payload.messageId === messageId &&
        event.payload.replyToMessageId === null,
    );
    const hash = createHash("sha256")
      .update(event.payload.blocks[0].text, "utf8")
      .digest("hex");
    assert(hash === textSha256);
    return {
      messageId,
      matched: true,
      origin: "account-only",
      humanPresenceProved: false,
      executionGranted: false,
      historyComplete: false,
    };
  });
}
