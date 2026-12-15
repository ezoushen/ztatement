// The host supplies read(fn) inside an authorized, read-only tenant transaction.
// A caller can select a group and cursor, never a Space or account.
import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";

const id = /^[A-Za-z0-9_-]{1,192}$/;
const created = "thread.message.created";
const clear = "thread.cleared";
const updated = "thread.message.updated";
const types = [created, updated, "thread.message.deleted", clear];
const limit = 32;

function group(t, space) {
  assert(
    t.spaceId === space &&
      id.test(t.id) &&
      typeof t.groupId === "string" &&
      id.test(t.groupId),
  );
  assert(
    t.botId === null &&
      t.helperBotId === null &&
      t.memberBotId === null &&
      t.memberUserId === null,
  );
  assert(Number.isSafeInteger(t.nextEventSeq) && t.nextEventSeq >= 0);
  return {
    spaceId: space,
    threadId: t.id,
    groupId: t.groupId,
    threadCreatedAt: Math.floor(t.createdAt.getTime() / 1000),
    cursor: t.nextEventSeq - 1,
    memberUserId: null,
    botId: null,
  };
}

export async function project({ space, subject, read }, q) {
  assert(
    typeof space === "string" &&
      id.test(space) &&
      typeof subject === "string" &&
      id.test(subject),
  );
  const list = q.op === "groups";
  if (!list) {
    assert(
      q.op === "batch" &&
        typeof q.group === "string" &&
        id.test(q.group) &&
        typeof q.thread === "string" &&
        id.test(q.thread),
    );
    assert(
      Number.isSafeInteger(q.after) &&
        q.after >= -1 &&
        Number.isSafeInteger(q.through) &&
        q.through >= q.after,
    );
  }
  return read(async (tx) => {
    const threads = await tx.thread.findMany({
      where: {
        spaceId: space,
        memberUserId: null,
        botId: null,
        memberBotId: null,
        helperBotId: null,
        ...(list
          ? { groupId: { not: null } }
          : { groupId: q.group, id: q.thread }),
      },
      select: {
        id: true,
        spaceId: true,
        groupId: true,
        memberUserId: true,
        memberBotId: true,
        helperBotId: true,
        botId: true,
        createdAt: true,
        nextEventSeq: true,
      },
      orderBy: { id: "asc" },
    });
    const groups = threads.map((t) => group(t, space));
    if (list) return groups;
    assert(
      groups.length === 1 &&
        groups[0].groupId === q.group &&
        groups[0].threadId === q.thread &&
        q.through <= groups[0].cursor,
    );
    const rows = await tx.event.findMany({
      where: {
        spaceId: space,
        threadId: q.thread,
        type: { in: types },
        seq: { gt: q.after, lte: q.through },
      },
      orderBy: { seq: "asc" },
      take: limit,
      select: {
        threadId: true,
        spaceId: true,
        seq: true,
        type: true,
        createdAt: true,
        payload: true,
      },
    });
    const ids = rows
      .filter((e) => e.type === created)
      .map((e) => e.payload.messageId);
    assert(ids.every((v) => typeof v === "string" && id.test(v)));
    const own = ids.length
      ? await tx.message.findMany({
          where: {
            threadId: q.thread,
            authorUserId: subject,
            role: "user",
            botId: null,
            id: { in: ids },
          },
          select: {
            threadId: true,
            id: true,
            authorUserId: true,
            role: true,
            botId: true,
            seq: true,
            blocks: true,
            replyToMessageId: true,
          },
        })
      : [];
    const messages = new Map(
      own.map((m) => {
        assert(
          m.authorUserId === subject &&
            m.threadId === q.thread &&
            m.role === "user" &&
            m.botId === null &&
            ids.includes(m.id),
        );
        return [m.id, m];
      }),
    );
    const events = [];
    let cursor = q.after;
    for (const e of rows) {
      assert(
        e.threadId === q.thread &&
          e.spaceId === space &&
          types.includes(e.type) &&
          Number.isSafeInteger(e.seq) &&
          e.seq > cursor &&
          e.seq <= q.through,
      );
      cursor = e.seq;
      const p = e.payload;
      const item = {
        threadId: q.thread,
        spaceId: space,
        seq: cursor,
        createdAt: e.createdAt.toISOString(),
        type: e.type,
      };
      if (e.type === clear) {
        events.push(item);
        continue;
      }
      const messageId = p.messageId;
      assert(typeof messageId === "string" && id.test(messageId));
      if (e.type !== created) {
        events.push({ ...item, payload: { messageId } });
        continue;
      }
      if (p.author?.id !== subject || p.role !== "user" || p.botId != null)
        continue;
      const m = messages.get(messageId);
      if (
        !m ||
        m.seq !== p.seq ||
        !isDeepStrictEqual(m.blocks, p.blocks) ||
        (p.replyToMessageId ?? null) !== m.replyToMessageId
      ) {
        events.push({ ...item, type: updated, payload: { messageId } });
        continue;
      }
      if (
        p.replyQuote ||
        p.replyQuotes ||
        p.blocks.length !== 1 ||
        p.blocks[0].kind !== "text" ||
        typeof p.blocks[0].text !== "string" ||
        Object.keys(p.blocks[0]).length !== 2
      )
        continue;
      events.push({
        ...item,
        payload: {
          messageId,
          role: "user",
          author: { id: subject },
          blocks: p.blocks,
          replyToMessageId: m.replyToMessageId,
        },
      });
    }
    return { events, cursor: rows.length === limit ? cursor : q.through };
  });
}
