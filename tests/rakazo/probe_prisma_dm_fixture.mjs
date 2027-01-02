// Local fixture driver for the DM sealed-at-rest probe seam in probe_prisma.mjs.
// Used when pinned Docker postgres:16.13 or the pinned Rakazo checkout is unavailable.
// Exercises the real probe_prisma.mjs DM assertion + cardAuthorize + createCardProvider
// over a real Unix socket against an in-memory encrypted row store.
import assert from "node:assert/strict";
import { AsyncLocalStorage } from "node:async_hooks";
import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const EXPECTED_SQL =
  'SELECT m.id, m.blocks, e.payload FROM messages m INNER JOIN events e ON e."threadId" = m."threadId" AND e.seq = m.seq WHERE m."threadId" = $1 AND m.seq IN ($2, $3)';

function makeCipher(key) {
  return {
    seal(value) {
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", key, iv);
      const body = Buffer.concat([
        cipher.update(JSON.stringify(value), "utf8"),
        cipher.final(),
      ]);
      return Buffer.concat([iv, cipher.getAuthTag(), body]).toString("base64");
    },
    open(token) {
      const buf = Buffer.from(token, "base64");
      const decipher = createDecipheriv("aes-256-gcm", key, buf.subarray(0, 12));
      decipher.setAuthTag(buf.subarray(12, 28));
      const plain = Buffer.concat([
        decipher.update(buf.subarray(28)),
        decipher.final(),
      ]);
      return JSON.parse(plain.toString("utf8"));
    },
  };
}

function createFixtureHarness({
  sealCardBlocks = true,
  sealReplyBlocks = true,
  sealEventPayload = true,
  leakInSealed = null,
  dropReplyRow = false,
} = {}) {
  const cipher = makeCipher(randomBytes(32));
  const tenant = new AsyncLocalStorage();
  const actor = { spaceId: "s", userId: "person" };
  const thread = {
    id: "direct",
    spaceId: "s",
    groupId: null,
    nextEventSeq: 1,
    nextMessageSeq: 1,
  };
  // Pre-seed unrelated sealed rows to verify the SQL predicate scopes strictly to the
  // two synthetic DM card/reply rows in thread "direct".
  const sealBlocks = (blocks, enabled) =>
    enabled
      ? blocks.map((block) => ({
          kind: block.kind,
          $sealed: cipher.seal(block),
          ...(leakInSealed === "blocks" ? { note: block.text } : {}),
        }))
      : structuredClone(blocks);
  const sealPayload = (payload, enabled) =>
    enabled
      ? {
          messageId: payload.messageId,
          $sealed: cipher.seal(payload),
          ...(leakInSealed === "payload" ? { note: payload.blocks?.[0]?.text } : {}),
        }
      : structuredClone(payload);
  const openBlocks = (blocks) =>
    blocks.map((block) => (block.$sealed ? cipher.open(block.$sealed) : structuredClone(block)));
  const openPayload = (payload) =>
    payload.$sealed ? cipher.open(payload.$sealed) : structuredClone(payload);

  const messages = [
    {
      id: "room-1",
      threadId: "room",
      seq: 1,
      role: "user",
      botId: null,
      authorUserId: "person",
      blocks: sealBlocks([{ kind: "text", text: "unrelated room" }], true),
      clientNonce: null,
      replyToMessageId: null,
      replyQuote: null,
      replyQuotes: null,
      createdAt: new Date(),
    },
    {
      id: "direct-0",
      threadId: "direct",
      seq: 0,
      role: "user",
      botId: null,
      authorUserId: "person",
      blocks: sealBlocks([{ kind: "text", text: "private fixture" }], true),
      clientNonce: "api:dm",
      replyToMessageId: null,
      replyQuote: null,
      replyQuotes: null,
      createdAt: new Date(),
    },
  ];
  const events = [
    {
      id: "ev-room-1",
      spaceId: "s",
      threadId: "room",
      botId: "b",
      seq: 1,
      type: "thread.message.created",
      payload: sealPayload({ messageId: "room-1", seq: 1, blocks: [{ kind: "text", text: "unrelated room" }] }, true),
    },
    {
      id: "ev-direct-0",
      spaceId: "s",
      threadId: "direct",
      botId: "b",
      seq: 0,
      type: "thread.message.created",
      payload: sealPayload({ messageId: "direct-0", seq: 0, blocks: [{ kind: "text", text: "private fixture" }] }, true),
    },
  ];

  const writeTx = {
    message: {
      async create({ data }) {
        messages.push({
          authorUserId: null,
          botId: null,
          clientNonce: null,
          replyToMessageId: null,
          replyQuote: null,
          replyQuotes: null,
          createdAt: new Date(),
          ...data,
          blocks: sealBlocks(data.blocks, sealCardBlocks),
        });
      },
    },
    event: {
      async create({ data }) {
        events.push({
          id: `ev-${data.threadId}-${data.seq}`,
          ...data,
          payload: sealPayload(data.payload, sealEventPayload),
        });
      },
    },
    thread: {
      async update({ where, data }) {
        assert.equal(where.id, thread.id);
        Object.assign(thread, data);
      },
    },
  };

  const runAsTenant = async (ctx, fn) => tenant.run(ctx, fn);
  const write = (op) => runAsTenant(actor, () => op(writeTx));

  const sendThreadMessage = async (_deps, ctx, chat, input) => {
    assert.deepEqual(ctx, actor);
    assert.equal(chat.threadId, thread.id);
    const seq = thread.nextMessageSeq;
    thread.nextMessageSeq += 1;
    thread.nextEventSeq += 1;
    const id = `dm-reply-${seq}`;
    const blocks = [{ kind: "text", text: input.text }];
    const parent = messages.find(
      (m) => m.threadId === chat.threadId && m.id === input.replyToMessageId,
    );
    const parentText = parent ? openBlocks(parent.blocks)[0].text : null;
    if (!dropReplyRow) {
      messages.push({
        id,
        threadId: chat.threadId,
        seq,
        role: "user",
        botId: null,
        authorUserId: ctx.userId,
        blocks: sealBlocks(blocks, sealReplyBlocks),
        clientNonce: input.clientNonce ?? null,
        replyToMessageId: input.replyToMessageId ?? null,
        replyQuote: parentText,
        replyQuotes: null,
        createdAt: new Date(),
      });
      events.push({
        id: `ev-${chat.threadId}-${seq}`,
        spaceId: ctx.spaceId,
        threadId: chat.threadId,
        botId: chat.botId,
        seq,
        type: "thread.message.created",
        payload: sealPayload(
          {
            messageId: id,
            role: "user",
            author: { id: ctx.userId },
            seq,
            blocks,
            replyToMessageId: input.replyToMessageId ?? null,
            replyQuote: parentText,
            replyPreview: parentText
              ? { role: "bot", botId: chat.botId, text: parentText }
              : null,
          },
          sealEventPayload,
        ),
      });
    }
    return { seq };
  };

  const admin = {
    async query(sql, params) {
      assert.equal(sql, EXPECTED_SQL);
      const [threadId, seqA, seqB] = params;
      const wanted = new Set([seqA, seqB]);
      const rows = [];
      for (const m of messages) {
        if (m.threadId !== threadId || !wanted.has(m.seq)) continue;
        for (const e of events) {
          if (e.threadId === m.threadId && e.seq === m.seq) {
            rows.push({
              id: m.id,
              blocks: structuredClone(m.blocks),
              payload: structuredClone(e.payload),
            });
          }
        }
      }
      return { rows };
    },
  };

  let connects = 0;
  const connect = () => {
    connects += 1;
    let threadContext;
    const tx = {
      $executeRaw: async () => 0,
      $queryRaw: async () => [{ permitted: true, login: "fixture_reader" }],
      spaceMember: {
        async findFirst() {
          return { spaceId: actor.spaceId, userId: actor.userId };
        },
      },
      thread: {
        async findFirst({ where, select }) {
          assert.deepEqual(where, { id: thread.id, spaceId: actor.spaceId, groupId: null });
          assert.deepEqual(select, { nextEventSeq: true });
          threadContext = where.id;
          return { nextEventSeq: thread.nextEventSeq };
        },
      },
      message: {
        async findMany({ where }) {
          assert.equal(threadContext, where.threadId);
          return messages
            .filter(
              (m) =>
                m.threadId === where.threadId &&
                m.role === where.role &&
                m.botId === where.botId &&
                m.authorUserId === where.authorUserId &&
                m.replyToMessageId === where.replyToMessageId &&
                m.createdAt >= where.createdAt.gte &&
                m.createdAt < where.createdAt.lt,
            )
            .sort((a, b) => a.seq - b.seq)
            .map((m) => ({ id: m.id, blocks: openBlocks(m.blocks) }));
        },
        async findFirst({ where, select }) {
          if (select.id && !select.clientNonce) {
            const match = messages
              .filter(
                (m) =>
                  m.threadId === where.threadId &&
                  m.replyToMessageId === where.replyToMessageId,
              )
              .sort((a, b) => a.seq - b.seq)[0];
            return match ? { id: match.id } : null;
          }
          assert.equal(threadContext, where.threadId);
          const match = messages.find(
            (m) =>
              m.id === where.id &&
              m.threadId === where.threadId &&
              m.role === where.role &&
              m.botId === where.botId &&
              m.authorUserId === where.authorUserId &&
              m.replyToMessageId === where.replyToMessageId,
          );
          if (!match) return null;
          return { ...match, blocks: openBlocks(match.blocks) };
        },
      },
      event: {
        async findMany({ where }) {
          const messageId = where.payload.equals;
          return events
            .filter(
              (e) =>
                e.threadId === where.threadId &&
                e.spaceId === where.spaceId &&
                e.type.startsWith(where.type.startsWith) &&
                e.payload.messageId === messageId,
            )
            .map((e) => ({ ...e, payload: openPayload(e.payload) }));
        },
        async count({ where }) {
          return events.filter(
            (e) =>
              e.threadId === where.threadId &&
              e.spaceId === where.spaceId &&
              e.seq >= where.seq.gte &&
              e.seq < where.seq.lt &&
              where.type.in.includes(e.type),
          ).length;
        },
      },
    };
    return {
      async $transaction(fn, opts) {
        assert.equal(opts.isolationLevel, "RepeatableRead");
        assert.deepEqual(tenant.getStore(), actor);
        threadContext = undefined;
        return fn(tx);
      },
    };
  };

  return {
    admin,
    write,
    runAsTenant,
    sendThreadMessage,
    deps: {},
    actor,
    connect,
    readerUrl: "postgres://fixture_reader:mock@127.0.0.1:5432/postgres",
    provider: {},
    getConnects: () => connects,
  };
}

function assertNoPlaintextLogged(error, plaintexts) {
  const rendered = [
    error?.message ?? "",
    error?.stack ?? "",
    String(error?.actual ?? ""),
    String(error?.expected ?? ""),
  ].join("\n");
  for (const text of plaintexts) {
    assert.equal(
      rendered.includes(text),
      false,
      "error output leaked message plaintext",
    );
  }
}

export async function runDmSealedFixture({ runColdDmCardProbe }) {
  const cardText = "fixture card";
  const replyText = "核准";
  const plaintexts = [cardText, replyText];
  const folder = mkdtempSync(join(tmpdir(), "zp-dm-"));
  try {
    // 1. Sealed DM card + reply passes the sealed-at-rest check and cold lookup.
    const sealed = createFixtureHarness();
    await runColdDmCardProbe({ ...sealed, folder, cardText, replyText });
    assert.equal(sealed.getConnects(), 1);

    // 2. Unsealed, leaked, or missing DM rows must fail BEFORE cold client connect,
    //    and never log message plaintext.
    const failures = [
      ["unsealed card blocks", { sealCardBlocks: false }],
      ["unsealed reply blocks", { sealReplyBlocks: false }],
      ["unsealed event payload", { sealEventPayload: false }],
      ["plaintext leaked in sealed blocks", { leakInSealed: "blocks" }],
      ["plaintext leaked in sealed payload", { leakInSealed: "payload" }],
      ["missing reply row", { dropReplyRow: true }],
    ];
    for (const [label, opts] of failures) {
      const harness = createFixtureHarness(opts);
      let caught = null;
      try {
        await runColdDmCardProbe({ ...harness, folder, cardText, replyText });
      } catch (error) {
        caught = error;
      }
      assert.ok(caught, `expected failure for ${label}`);
      assert.equal(
        caught.code,
        "ERR_ASSERTION",
        `expected assertion failure for ${label}`,
      );
      assert.equal(
        harness.getConnects(),
        0,
        `cold restricted client opened before rejecting ${label}`,
      );
      assertNoPlaintextLogged(caught, plaintexts);
    }
    console.log(
      "PASS local DM sealed-at-rest fixture (simulated PG16/Rakazo storage; real probe_prisma.mjs assertion, cardAuthorize and createCardProvider): sealed pass, unsealed/leaked/missing rejected before cold lookup without logging content",
    );
  } finally {
    rmSync(folder, { recursive: true, force: true });
  }
}
