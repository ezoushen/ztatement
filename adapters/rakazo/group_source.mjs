// The host supplies read(fn) inside an authorized, read-only tenant transaction.
// A caller can select a group and cursor, never a Space or account.
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";

const id = /^[A-Za-z0-9_-]{1,192}$/;
const created = "thread.message.created";
const clear = "thread.cleared";
const updated = "thread.message.updated";
const types = [created, updated, "thread.message.deleted", clear];
const limit = 32;

// Run first in a REPEATABLE READ transaction: make it read-only, then check the dedicated
// login's effective grants, row security, tenant settings and the member before any decryption.
// With runs, the login may also read five columns of that table, or none of it.
export async function permittedRead(tx, { space, subject, reader, runs = false }) {
  await tx.$executeRaw`SET TRANSACTION READ ONLY`;
  // READ ONLY applies to this transaction. Also check the dedicated
  // login's effective grants on the Rakazo schema before any decryption.
  const [state] = await tx.$queryRaw`
    SELECT current_setting('transaction_read_only') = 'on'
      AND current_setting('transaction_isolation') = 'repeatable read'
      AND current_setting('default_transaction_read_only') = 'on'
      AND current_user = session_user AND current_schema() = 'public'
      AND NOT has_schema_privilege('public', 'CREATE')
      AND EXISTS (
        SELECT FROM pg_roles r WHERE r.rolname = current_user AND r.rolcanlogin
          AND (r.rolvaliduntil IS NULL OR r.rolvaliduntil > now())
          AND NOT (r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
            OR r.rolcreatedb OR r.rolreplication)
          AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member = r.oid)
      )
      AND (
        SELECT array_agg(relname::text ORDER BY relname::text COLLATE "C")
            FILTER (WHERE has_table_privilege(oid, 'SELECT'))
          = ARRAY['bots','chat_group_members','chat_groups','events','messages',
                  'space_keys','space_members','spaces','threads']
          AND NOT bool_or(has_table_privilege(oid, 'DELETE,TRUNCATE,TRIGGER')
            OR has_any_column_privilege(oid, 'INSERT,UPDATE,REFERENCES')
            OR (NOT has_table_privilege(oid, 'SELECT')
              AND NOT (${runs}::boolean AND relname = 'runs')
              AND has_any_column_privilege(oid, 'SELECT')))
        FROM pg_class WHERE relnamespace = 'public'::regnamespace
          AND relkind IN ('r','p','v','m','f')
      )
      AND (NOT ${runs}::boolean OR (
        SELECT row_security_active('runs')
          AND coalesce(array_agg(attname::text ORDER BY attname::text COLLATE "C")
            FILTER (WHERE has_column_privilege(attrelid, attnum, 'SELECT')), '{}')
          IN ('{}', ARRAY['botId','id','spaceId','threadId','userId'])
        FROM pg_attribute
        WHERE attrelid = to_regclass('public.runs') AND attnum > 0 AND NOT attisdropped
      ))
      AND current_setting('app.rls_bypass', true) = 'off'
      AND current_setting('app.space_id', true) = ${space}
      AND current_setting('app.user_id', true) = ${subject}
      AND row_security_active('threads')
      AND row_security_active('messages')
      AND row_security_active('events') AS permitted, current_user AS login`;
  assert(state?.permitted === true);
  if (reader !== undefined) assert.equal(state.login, reader);
  const member = await tx.spaceMember.findFirst({
    where: {
      spaceId: space,
      userId: subject,
      space: { pausedAt: null, deletingAt: null },
    },
    select: { userId: true, spaceId: true },
  });
  assert(member?.spaceId === space && member.userId === subject);
}

// The host owns the account binding, the Prisma client and its encryption
// provider. Never select the tenant or set a database identity from a request.
export function tenantSource({
  db,
  space,
  subject,
  validFrom = 0,
  directFrom,
  reader,
  check,
}) {
  return {
    space,
    subject,
    validFrom,
    directFrom,
    read: async (use) => {
      check?.();
      const result = await db.$transaction(
        async (tx) => {
          await permittedRead(tx, { space, subject, reader });
          check?.();
          return use(tx);
        },
        { isolationLevel: "RepeatableRead" },
      );
      check?.();
      return result;
    },
  };
}

// Keep the wire format stable. Bind the private route to the actual recipient
// without sending bot or member identifiers to the receiver.
function directRoute(t, subject) {
  assert(
    t.groupId === null &&
      t.externalConversationId === null &&
      t.helperBotId === null,
  );
  const member = t.memberUserId === subject;
  const bot = member ? t.memberBotId : t.botId;
  assert(typeof bot === "string" && id.test(bot));
  assert(
    member
      ? t.botId === null
      : t.memberBotId === null && t.memberUserId === null,
  );
  return (
    "dm_" +
    createHash("sha256")
      .update(JSON.stringify([t.spaceId, subject, t.id, member, bot]))
      .digest("hex")
  );
}

function group(t, space, subject, directFrom) {
  const direct = t.groupId === null;
  if (direct) {
    assert(Number.isSafeInteger(directFrom) && directFrom > 0);
    const groupId = directRoute(t, subject);
    t = { ...t, groupId, botId: null, memberBotId: null, memberUserId: null };
  } else {
    assert(!/^dm_[a-f0-9]{64}$/.test(t.groupId));
  }
  assert(
    t.spaceId === space &&
      id.test(t.id) &&
      typeof t.groupId === "string" &&
      id.test(t.groupId),
  );
  assert(
    t.botId === null &&
      t.externalConversationId === null &&
      t.helperBotId === null &&
      t.memberBotId === null &&
      t.memberUserId === null,
  );
  assert(Number.isSafeInteger(t.nextEventSeq) && t.nextEventSeq >= 0);
  return {
    spaceId: space,
    threadId: t.id,
    groupId: t.groupId,
    ...(direct ? { directFrom } : {}),
    threadCreatedAt: Math.floor(t.createdAt.getTime() / 1000),
    cursor: t.nextEventSeq - 1,
    memberUserId: null,
    botId: null,
  };
}

export async function project(
  { space, subject, read, validFrom = 0, directFrom },
  q,
) {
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
  if (directFrom !== undefined)
    assert(Number.isSafeInteger(directFrom) && directFrom > validFrom);
  return read(async (tx) => {
    const active = { spaceId: space, archivedAt: null };
    const groupsOnly = {
      group: { spaceId: space, archivedAt: null },
      memberUserId: null,
      botId: null,
      memberBotId: null,
      helperBotId: null,
      externalConversationId: null,
      groupId: list ? { not: null } : q.group,
    };
    const threads = await tx.thread.findMany({
      where: {
        spaceId: space,
        ...(list ? {} : { id: q.thread }),
        ...(directFrom === undefined
          ? groupsOnly
          : {
              externalConversationId: null,
              helperBotId: null,
              OR: [
                groupsOnly,
                {
                  groupId: null,
                  bot: active,
                  memberUserId: null,
                  memberBotId: null,
                },
                {
                  groupId: null,
                  botId: null,
                  memberBot: active,
                  memberUserId: subject,
                },
              ],
            }),
      },
      select: {
        id: true,
        spaceId: true,
        groupId: true,
        memberUserId: true,
        memberBotId: true,
        helperBotId: true,
        externalConversationId: true,
        botId: true,
        createdAt: true,
        nextEventSeq: true,
      },
      orderBy: { id: "asc" },
    });
    const groups = threads.map((t) => group(t, space, subject, directFrom));
    if (list) return groups;
    assert(
      groups.length === 1 &&
        groups[0].groupId === q.group &&
        groups[0].threadId === q.thread &&
        q.through <= groups[0].cursor,
    );
    // Honor clears and invalidations across an authorization gap without
    // decrypting any creation from that gap. Filter by the linked
    // account row first, leaving deleted rows eligible only for invalidation.
    const since = groups[0].directFrom ?? validFrom;
    const page = await tx.$queryRaw`
      SELECT e.id, e.seq, e.type, e."createdAt", e.payload->>'messageId' AS "messageId"
      FROM events e
      WHERE e."spaceId" = ${space} AND e."threadId" = ${q.thread}
        AND e.seq > ${q.after} AND e.seq <= ${q.through}
        AND e."createdAt" >= ${new Date((groups[0].directFrom ?? 0) * 1000)}
        AND (e.type IN ('thread.cleared','thread.message.deleted','thread.message.updated')
          OR (e.type = 'thread.message.created'
          AND e."createdAt" >= ${new Date(since * 1000)} AND EXISTS (
            SELECT 1 FROM messages m
            WHERE m."threadId" = e."threadId" AND m.id = e.payload->>'messageId'
              AND m."authorUserId" = ${subject} AND m.role = 'user' AND m."botId" IS NULL
          )))
      ORDER BY e.seq LIMIT ${limit}`;
    if (!page.length) return { events: [], cursor: q.through };
    const creations = page.filter((e) => e.type === created);
    const opened = creations.length
      ? await tx.event.findMany({
          where: {
            id: { in: creations.map((r) => r.id) },
            spaceId: space,
            threadId: q.thread,
            type: created,
            seq: { gt: q.after, lte: q.through },
          },
          orderBy: { seq: "asc" },
          take: limit,
          select: {
            id: true,
            threadId: true,
            spaceId: true,
            seq: true,
            type: true,
            createdAt: true,
            payload: true,
          },
        })
      : [];
    assert(opened.length === creations.length);
    let index = 0;
    const rows = page.map((e) => {
      if (e.type !== created) {
        return {
          ...e,
          threadId: q.thread,
          spaceId: space,
          payload: { messageId: e.messageId },
        };
      }
      const row = opened[index++];
      assert(
        row.createdAt.getTime() >= since * 1000 &&
          row.id === e.id &&
          row.seq === e.seq &&
          row.type === created &&
          row.payload.messageId === e.messageId,
      );
      return row;
    });
    const ids = opened.map((e) => e.payload.messageId);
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
            replyQuote: true,
            replyQuotes: true,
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
        (p.replyToMessageId ?? null) !== m.replyToMessageId ||
        (p.replyQuote ?? null) !== (m.replyQuote ?? null)
      ) {
        events.push({ ...item, type: updated, payload: { messageId } });
        continue;
      }
      if (
        p.replyQuotes != null ||
        m.replyQuotes != null ||
        (!m.replyToMessageId && p.replyPreview !== undefined) ||
        (p.replyQuote != null &&
          (!m.replyToMessageId ||
            typeof p.replyQuote !== "string" ||
            !p.replyQuote ||
            p.replyQuote !== p.replyPreview?.text)) ||
        p.blocks.length !== 1 ||
        p.blocks[0].kind !== "text" ||
        typeof p.blocks[0].text !== "string" ||
        !p.blocks[0].text.isWellFormed() ||
        !p.blocks[0].text.trim() ||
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
