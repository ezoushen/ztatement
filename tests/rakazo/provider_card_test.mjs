import { createHash, generateKeyPairSync, randomBytes } from "node:crypto";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { once } from "node:events";
import {
  createCardProvider,
  resolveCardScope,
  startProvider,
} from "../../adapters/rakazo/rakazo_provider.mjs";

const scope = { space: "test", group: null, thread: "dm-room", bot: "zozo", subject: "account" };
const card = {
  id: "card",
  threadId: scope.thread,
  authorUserId: null,
  role: "bot",
  botId: scope.bot,
  clientNonce: "user-progress:run-1:0:mjb8x2k0:5f3a9c1e",
  seq: 3,
  replyToMessageId: null,
  replyQuote: null,
  replyQuotes: null,
  blocks: [{ kind: "text", text: "zloop 授權請求\n編號: 1" }],
  createdAt: new Date(),
};
const reply = {
  ...card,
  id: "answer",
  authorUserId: scope.subject,
  role: "user",
  botId: null,
  clientNonce: "54ce24bd-7208-42ce-a02b-ed7fbce2fcb8",
  seq: 4,
  replyToMessageId: card.id,
  replyQuote: "zloop 授權請求",
  blocks: [{ kind: "text", text: "核准" }],
};
const preview = { role: "bot", botId: scope.bot, text: "zloop 授權請求" };
const events = {
  card: { seq: 5, payload: { messageId: "card", seq: 3, role: "bot", blocks: card.blocks } },
  answer: {
    seq: 7,
    payload: {
      messageId: "answer",
      seq: 4,
      role: "user",
      blocks: reply.blocks,
      author: { id: scope.subject, name: "Person" },
      runIds: ["run-2"],
      replyToMessageId: "card",
      replyQuote: reply.replyQuote,
      replyPreview: preview,
    },
  },
};
let allowed = true, retained = true, invalidation = null, edits = null, grant = null, cardRole = "bot";
// Lookup: bot root messages in the window, and the first direct reply by seq from any author.
let candidates = [card], replies = [reply], window = null;
const reads = [];
const direct = {
  spaceId: scope.space,
  groupId: null,
  helperBotId: null,
  externalConversationId: null,
  OR: [
    { botId: "zozo", bot: { spaceId: "test", archivedAt: null }, memberUserId: null, memberBotId: null },
    { botId: null, memberBotId: "zozo", memberBot: { spaceId: "test", archivedAt: null }, memberUserId: "account" },
  ],
};
// Simulate a cold Rakazo thread context on every transaction. A scoped
// Thread result populates it before encrypted Message blocks can be read.
let threadContext;
const tx = {
  thread: {
    // Prisma rejects null in a unique selector even when the id is present.
    async findUnique({ where }) {
      assert.notEqual(where.groupId, null, "groupId must not be null in findUnique");
    },
    async findFirst({ where, select }) {
      assert.deepEqual(where, { id: scope.thread, spaceId: scope.space, groupId: null });
      assert.deepEqual(select, { nextEventSeq: true });
      threadContext = where.id;
      return { nextEventSeq: 9 };
    },
  },
  message: {
    async findMany({ where, select, orderBy, take }) {
      assert.deepEqual(where, {
        threadId: scope.thread,
        role: "bot",
        botId: scope.bot,
        authorUserId: null,
        replyToMessageId: null,
        createdAt: { gte: new Date(window.after * 1000), lt: new Date(window.before * 1000) },
        thread: direct,
      });
      assert.deepEqual([select, orderBy, take], [{ id: true, blocks: true }, { seq: "asc" }, 201]);
      assert.equal(threadContext, where.threadId);
      return candidates;
    },
    async findFirst({ where, select, orderBy }) {
      assert.equal(where.threadId, scope.thread);
      // The direct thread: the shared bot's or the member's own private bot thread, never a group.
      assert.deepEqual(where.thread, direct);
      if (select.id && !select.clientNonce) {
        const { threadId, replyToMessageId, thread: shape, ...filters } = where;
        assert.deepEqual([replyToMessageId, shape, select, orderBy], [card.id, direct, { id: true }, { seq: "asc" }]);
        const match = replies.find((m) => Object.entries(filters).every(([k, v]) => m[k] === v));
        return match ? { id: match.id } : null;
      }
      assert.ok(select.clientNonce && !select.toolHistory);
      assert.equal(threadContext, where.threadId);
      reads.push(where.id);
      if (where.id === card.id) {
        assert.deepEqual(
          [where.role, where.botId, where.authorUserId, where.replyToMessageId],
          ["bot", scope.bot, null, null],
        );
        return cardRole === "bot" ? card : null;
      }
      assert.deepEqual(
        [where.role, where.botId, where.authorUserId, where.replyToMessageId],
        ["user", null, scope.subject, card.id],
      );
      // Prisma returns nothing when the first reply is not the account's own.
      return where.id === reply.id ? reply : null;
    },
  },
  event: {
    async count({ where }) {
      const { type, ...range } = where;
      assert.deepEqual(range, { threadId: scope.thread, spaceId: scope.space, seq: { gte: 5, lt: 9 } });
      // Slots 6 and 8 can be pruned thread.progress / thinking thread.meta.
      const retained = ["thread.message.created", "thread.message.created"];
      if (invalidation) retained.push(invalidation);
      return retained.filter((kind) => !type || type.in.includes(kind)).length;
    },
    async findMany({ where, take }) {
      assert.equal(take, 2);
      assert.equal(where.threadId, scope.thread);
      const id = where.payload.equals;
      const event = {
        spaceId: scope.space,
        threadId: scope.thread,
        botId: scope.bot,
        type: "thread.message.created",
        ...events[id],
      };
      return edits === id ? [event, { ...event, type: "thread.message.updated" }] : [event];
    },
  },
};
const client = {
  async $transaction(fn, opts) {
    assert.equal(opts.isolationLevel, "RepeatableRead");
    threadContext = undefined;
    return fn(tx);
  },
};
const target = { ...scope, parent: card.id, reply: reply.id };
const authorize = async (transaction, request, mode) => {
  assert.equal(transaction, tx);
  const { digest, after, before } = request;
  assert.deepEqual(request, mode === "lookup" ? { ...scope, digest, after, before } : target);
  return { authorized: allowed, historyComplete: retained, apiGrants: grant ? [grant] : [] };
};

// Binding: group null selects the direct thread of the bot's conversationMode. After a mode switch
// Rakazo keeps both direct threads, so matching either shape would be ambiguous.
let mode = "shared";
const lookups = [];
const binding = {
  bot: {
    async findFirst({ where, select }) {
      assert.deepEqual(where, { id: scope.bot, spaceId: scope.space, archivedAt: null });
      assert.deepEqual(select, { conversationMode: true });
      return mode === "missing" ? null : { conversationMode: mode };
    },
  },
  thread: {
    async findMany({ where, select, take }) {
      lookups.push(where);
      assert.deepEqual(select, { id: true, spaceId: true });
      assert.equal(take, 2);
      if (typeof where.groupId === "string")
        return where.groupId === "missing" ? [] : [{ id: "group-room", spaceId: where.spaceId }];
      assert.equal(where.groupId, null);
      const shared = where.botId === scope.bot && where.memberUserId === null && where.memberBotId === null;
      const member = where.botId === null && where.memberBotId === scope.bot && where.memberUserId === subject;
      return [
        ...(shared || where.OR ? [{ id: scope.thread, spaceId: where.spaceId }] : []),
        ...(member || where.OR ? [{ id: "member-room", spaceId: where.spaceId }] : []),
      ];
    },
  },
};
const { thread, subject, ...locator } = scope;
assert.deepEqual(await resolveCardScope(binding, locator, subject), scope);
mode = null;
assert.deepEqual(await resolveCardScope(binding, locator, subject), scope);
mode = "private";
assert.deepEqual(await resolveCardScope(binding, locator, subject), { ...scope, thread: "member-room" });
mode = "missing";
await assert.rejects(resolveCardScope(binding, locator, subject));
mode = "shared";
const grouped = await resolveCardScope(binding, { ...locator, group: "g1" }, subject);
assert.deepEqual(grouped, { ...scope, group: "g1", thread: "group-room" });
assert.equal(lookups.at(-1).group.members.some.botId, scope.bot);
await assert.rejects(resolveCardScope(binding, { ...locator, group: "missing" }, subject));
await assert.rejects(resolveCardScope(binding, locator, null));
await assert.rejects(resolveCardScope(binding, { ...locator, parent: "card" }, subject));
assert.throws(() => createCardProvider({ ...scope, parent: "card" }, client, authorize));

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object")
    return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`).join(",")}}`;
  return JSON.stringify(value);
}
const digest = (value) => createHash("sha256").update(canonical(value)).digest("hex");

const dir = mkdtempSync(join(tmpdir(), "zc-"));
const provider = join(dir, "host.sock"), config = join(dir, "config.json");
process.umask(0o077);
const server = await startProvider(provider, scope, client, authorize, createCardProvider);
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const key = join(dir, "fixture.key");
writeFileSync(key, Buffer.from(privateKey.export({ format: "jwk" }).d, "base64url"));
const source = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url").toString("hex");
async function read(query, change = {}) {
  writeFileSync(
    config,
    JSON.stringify({ cards: true, scope: { ...scope, ...change }, provider, key, source, index: join(dir, "refs.db") }),
  );
  const proc = spawn(".venv/bin/python", ["-IB", "ztatement/source/source_reader.py", config]);
  let out = "";
  proc.stdout.on("data", (data) => {
    out += data;
  });
  proc.stdin.end(JSON.stringify(query) + "\n");
  const [code] = await once(proc, "close");
  assert.equal(code, 0);
  return JSON.parse(out);
}
const after = Math.floor(card.createdAt.getTime() / 1000) - 10;
window = { digest: createHash("sha256").update(card.blocks[0].text).digest("hex"), after, before: after + 600 };
const proofs = { op: "card", ...window };
try {
  const found = await read(proofs);
  assert.deepEqual(Object.keys(found).sort(), ["card", "source"]);
  assert.equal(found.card.id, card.id);
  assert.equal(found.card.text, card.blocks[0].text);
  const body = found.source.body;
  assert.equal(body.text, "核准");
  assert.equal(body.context.origin, "account-only");
  assert.equal(body.context.replyTo, card.id);
  const cardBody = {
    issuer: scope.space,
    subject: "bot:zozo",
    conversation: scope.thread,
    id: card.id,
    revision: 1,
    text: card.blocks[0].text,
    context: { origin: "bot" },
    audience: body.audience,
    issued: Math.floor(card.createdAt.getTime() / 1000),
    expires: Math.floor(card.createdAt.getTime() / 1000) + 300,
  };
  assert.equal(body.context.parentDigest, digest(cardBody));
  assert.deepEqual(found.card, cardBody);
  const status = {
    ref: digest([body.issuer, body.subject, body.conversation, body.id]),
    sid: digest(body),
    challenge: randomBytes(32).toString("hex"),
  };
  assert.equal((await read(status)).body.active, true);
  edits = card.id;
  assert.equal((await read(status)).body.active, false);
  assert.ok((await read(proofs)).error);
  edits = reply.id;
  assert.ok((await read(proofs)).error);
  edits = null;
  assert.equal((await read({ ...status, ref: randomBytes(32).toString("hex") })).body.active, false);
  for (const query of [
    { op: "proofs", parent: card.id, reply: reply.id },
    { ...proofs, digest: "0".repeat(64) },
    { ...proofs, before: after + 3601 },
    { ...proofs, before: after },
    { ...proofs, after: 0 },
    { ...proofs, extra: 1 },
    { op: "parent" },
  ])
    assert.ok((await read(query)).error);
  // The first direct reply decides: another author's, or none, refuses; so do two matching cards.
  replies = [{ ...reply, id: "intruder", authorUserId: "someone-else" }, reply];
  assert.ok((await read(proofs)).error);
  replies = [];
  assert.ok((await read(proofs)).error);
  replies = [reply];
  candidates = [card, { ...card, id: "copy" }];
  assert.ok((await read(proofs)).error);
  candidates = [{ ...card, id: "other", blocks: [{ kind: "text", text: "other" }] }, card];
  assert.equal((await read(proofs)).card.id, card.id);
  candidates = [{ ...card, blocks: [card.blocks[0], card.blocks[0]] }];
  assert.ok((await read(proofs)).error);
  const others = Array.from({ length: 200 }, (_, n) => ({ ...card, id: `bot-${n}`, blocks: [{ kind: "text", text: `${n}` }] }));
  candidates = [...others.slice(1), card];
  assert.equal((await read(proofs)).card.id, card.id);
  candidates = [...others, card];
  assert.ok((await read(proofs)).error);
  candidates = [card];
  for (const change of [{ space: "other" }, { thread: "other" }, { bot: "other" }, { subject: "other" }, { group: "g1" }])
    assert.ok((await read(proofs, change)).error);
  allowed = false;
  assert.ok((await read(proofs)).error);
  allowed = true;
  retained = false;
  assert.ok((await read(proofs)).error);
  retained = true;
  assert.equal((await read(proofs)).card.id, card.id);
  for (const type of ["thread.message.deleted", "thread.cleared"]) {
    invalidation = type;
    assert.ok((await read(proofs)).error);
    assert.equal((await read(status)).body.active, false);
  }
  invalidation = null;
  const now = Date.now;
  try {
    Date.now = () => card.createdAt.getTime() + 86_400_000;
    assert.ok((await read(proofs)).error);
    assert.equal((await read(status)).body.active, false);
  } finally {
    Date.now = now;
  }
  cardRole = "user";
  assert.ok((await read(proofs)).error);
  cardRole = "bot";
  const nonce = reply.clientNonce;
  reply.clientNonce = "api:" + nonce;
  assert.ok((await read(proofs)).error);
  grant = { scope: target, messageId: reply.id, nonce: reply.clientNonce, active: true };
  assert.equal((await read(proofs)).source.body.context.origin, "api-authorized");
  grant = { scope, messageId: reply.id, nonce: reply.clientNonce, active: true };
  assert.ok((await read(proofs)).error);
  reply.clientNonce = nonce;
  grant = null;
  // Only the automatic preview of the card is accepted as a quote; a picked passage is refused.
  reply.replyQuote = events.answer.payload.replyQuote = "編號: 1";
  assert.ok((await read(proofs)).error);
  reply.replyQuote = events.answer.payload.replyQuote = preview.text;
  events.answer.payload.replyPreview = { ...preview, text: "other" };
  assert.ok((await read(proofs)).error);
  events.answer.payload.replyPreview = preview;
  assert.equal((await read(proofs)).source.body.context.origin, "account-only");
  console.log(
    "PASS card provider: DM thread by conversationMode (both threads present), card lookup by text digest in the request window, first direct reply only, duplicate and overflow refusal, message_user card, UI reply with automatic preview only, live status by ref, edits, scope, access, pruned transient events, deletion, clear, retention, API grant per card",
  );
} finally {
  server.close();
  rmSync(dir, { recursive: true, force: true });
}
