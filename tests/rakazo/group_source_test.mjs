import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { matchReference } from "../../adapters/rakazo/reference_check.mjs";
import { project, tenantSource } from "../../adapters/rakazo/group_source.mjs";

const cfg = { space: "s", subject: "u" };
const thread = {
  spaceId: "s",
  id: "t",
  groupId: "g",
  memberUserId: null,
  botId: null,
  memberBotId: null,
  helperBotId: null,
  externalConversationId: null,
  nextEventSeq: 2,
  createdAt: new Date(1000),
};
const events = [
  {
    id: "create",
    threadId: "t",
    spaceId: "s",
    type: "thread.message.created",
    createdAt: new Date(2000),
    seq: 0,
    payload: {
      messageId: "m",
      seq: 8,
      author: { id: "u" },
      role: "user",
      blocks: [{ kind: "text", text: "first" }],
    },
  },
  {
    id: "clear",
    threadId: "t",
    spaceId: "s",
    seq: 1,
    type: "thread.cleared",
    payload: {},
    createdAt: new Date(3000),
  },
];
const row = {
  id: "m",
  seq: 8,
  threadId: "t",
  authorUserId: "u",
  role: "user",
  botId: null,
  replyToMessageId: null,
  blocks: events[0].payload.blocks,
};
let allowed = true;
const db = {
  $queryRaw: async (sql, ...params) => {
    assert.deepEqual(params, [
      "s",
      "t",
      -1,
      1,
      new Date(0),
      new Date(0),
      "u",
      32,
    ]);
    assert.match(sql.join("?"), /authorUserId/);
    return events.map(({ id, seq, type, createdAt, payload }) => ({
      id,
      seq,
      type,
      createdAt,
      messageId: payload.messageId,
    }));
  },
  thread: {
    findMany: async ({ where }) => {
      assert.equal(where.spaceId, "s");
      assert.equal(where.memberUserId, null);
      assert.equal(where.externalConversationId, null);
      assert.deepEqual(where.group, { spaceId: "s", archivedAt: null });
      return [thread];
    },
  },
  message: {
    findMany: async ({ where }) => {
      assert.equal(where.authorUserId, "u");
      assert.equal(where.threadId, "t");
      return [row];
    },
  },
  event: {
    findMany: async ({ where }) => {
      assert.equal(where.threadId, "t");
      assert.equal(where.spaceId, "s");
      assert.deepEqual(where.id.in, ["create"]);
      assert.equal(where.type, "thread.message.created");
      return [events[0]];
    },
  },
};
const source = {
  ...cfg,
  read: async (fn) => {
    assert.ok(allowed);
    return fn(db);
  },
};
const result = await project(source, { op: "groups" });
assert.equal(result[0].cursor, 1);
const q = { op: "batch", group: "g", thread: "t", after: -1, through: 1 };
const direct = { ...thread, groupId: null, botId: "example-bot" };
const member = {
  ...direct,
  botId: null,
  memberUserId: "u",
  memberBotId: "other",
};
function chat(t, directFrom = 1) {
  return {
    ...cfg,
    directFrom,
    read: (fn) =>
      fn({
        ...db,
        thread: {
          findMany: async ({ where }) => {
            if (directFrom) {
              assert.equal(where.OR[2].memberUserId, "u");
              assert.equal(where.OR[1].bot.archivedAt, null);
              assert.equal(where.helperBotId, null);
              assert.equal(where.externalConversationId, null);
            }
            return [t];
          },
        },
        $queryRaw: (sql, ...params) => {
          assert.equal(params[4].getTime(), directFrom * 1000);
          assert.equal(params[5].getTime(), directFrom * 1000);
          params[4] = params[5] = new Date(0);
          return db.$queryRaw(sql, ...params);
        },
      }),
  };
}
const list = { op: "groups" };
const routes = [];
for (const t of [direct, member]) {
  const [route] = await project(chat(t), list);
  assert.match(route.groupId, /^dm_[0-9a-f]{64}$/);
  assert.equal(route.directFrom, 1);
  assert.equal(route.botId, null);
  routes.push(route.groupId);
  const req = { ...q, group: route.groupId };
  assert.equal((await project(chat(t), req)).events[0].payload.messageId, "m");
  await assert.rejects(project(chat(t, 3), req));
  await assert.rejects(project(chat(t), q));
  await assert.rejects(project({ ...chat(t), directFrom: undefined }, list));
}
assert.notEqual(routes[0], routes[1]);
for (const t of [
  { ...member, memberUserId: "other" },
  { ...member, botId: "other" },
  { ...direct, externalConversationId: "external" },
  { ...direct, helperBotId: "helper" },
  { ...direct, spaceId: "other" },
  { ...direct, botId: null },
])
  await assert.rejects(project(chat(t), list));
await assert.rejects(project(chat(member), { ...q, group: routes[0] }));
console.log(
  "PASS explicit DM approval, recipient binding, private member, group-only denial and cutoff",
);
const out = await project(source, q);
assert.equal(out.events[0].payload.blocks[0].text, "first");
assert.equal(out.events[1].type, "thread.cleared");
assert.equal(out.cursor, 1);
const preview = "parent text";
const rootPayload = events[0].payload;
const plainReply = {
  ...rootPayload,
  replyToMessageId: "parent",
  replyQuote: preview,
  replyPreview: { role: "user", text: preview },
};
events[0].payload = plainReply;
row.replyToMessageId = "parent";
row.replyQuote = preview;
const projected = (await project(source, q)).events[0];
assert.deepEqual(projected.payload, {
  ...out.events[0].payload,
  replyToMessageId: "parent",
});
assert(!JSON.stringify(projected).includes(preview));
for (const patch of [
  { replyQuote: "part" },
  { replyToMessageId: "wrong" },
  { replyPreview: { text: "different" } },
  { replyQuotes: [{ messageId: "parent", quote: preview }] },
  { replyPreview: null },
]) {
  events[0].payload = { ...plainReply, ...patch };
  assert(
    !(await project(source, q)).events.some((e) => e.type === events[0].type),
  );
}
row.replyToMessageId = null;
row.replyQuote = "";
events[0].payload = { ...rootPayload, replyQuote: "", replyPreview: null };
assert(
  !(await project(source, q)).events.some((e) => e.type === events[0].type),
);
events[0].payload = rootPayload;
row.replyQuote = null;
console.log(
  "PASS automatic reply preview retained only as a parent ID, altered, partial, missing and multiple quotes denied",
);
for (const patch of [
  { groupId: null },
  { memberUserId: "member" },
  { spaceId: "other" },
  { botId: "bot" },
  { helperBotId: "helper" },
  { memberBotId: "private" },
  { externalConversationId: "external" },
]) {
  const bad = {
    ...source,
    read: (fn) =>
      fn({
        ...db,
        thread: { findMany: async () => [{ ...thread, ...patch }] },
      }),
  };
  await assert.rejects(project(bad, q));
}
await assert.rejects(project(source, { ...q, group: "other" }));
await assert.rejects(project(source, { ...q, through: 2 }));
row.blocks = [{ kind: "text", text: "edited" }];
assert.equal(
  (await project(source, q)).events[0].type,
  "thread.message.updated",
);
row.blocks = events[0].payload.blocks;
row.authorUserId = "peer";
await assert.rejects(project(source, q));
allowed = false;
await assert.rejects(project(source, q));
console.log(
  "PASS group source: zero-based head, scope, tenant denial, private exclusion, edit invalidation, row/author correlation",
);
import { listen } from "../../adapters/rakazo/group_port.mjs";
import { mkdtemp, rm } from "node:fs/promises";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
const folder = await mkdtemp(join(tmpdir(), "z-"));
const path = join(folder, "feed");
allowed = true;
row.authorUserId = "u";
let membership = { userId: "u", spaceId: "s" };
let permitted = true;
const host = {
  ...cfg,
  db: {
    $transaction: async (fn, options) => {
      assert.equal(options.isolationLevel, "RepeatableRead");
      let readonly = false;
      return fn({
        ...db,
        $executeRaw: async ([stmt]) => {
          assert.equal(stmt, "SET TRANSACTION READ ONLY");
          readonly = true;
        },
        $queryRaw: async (parts, ...values) => {
          assert.ok(readonly);
          if (parts[0].includes("current_setting")) {
            // The two flags: this source never reads runs.
            assert.deepEqual(values, [false, false, "s", "u"]);
            return [{ permitted }];
          }
          return db.$queryRaw(parts, ...values);
        },
        spaceMember: {
          findFirst: async ({ where }) => {
            assert.deepEqual(where.space, { pausedAt: null, deletingAt: null });
            return membership;
          },
        },
      });
    },
  },
};
const server = await listen(host, path);
try {
  const request = (body) =>
    new Promise((resolve, reject) => {
      const sock = createConnection(path);
      sock.on("error", reject);
      sock.write(JSON.stringify(body) + "\n");
      let buffer = "";
      sock.on("data", (data) => (buffer += data));
      sock.on("end", () => resolve(buffer));
    });
  const raw = await request(q);
  assert(!raw.includes("first") && !raw.includes("blocks"));
  const wire = JSON.parse(raw);
  const expected = structuredClone(out);
  const payload = expected.events[0].payload;
  delete payload.blocks;
  payload.textSha256 = createHash("sha256").update("first").digest("hex");
  assert.deepEqual(wire, expected);
  assert.equal(await request({ ...q, subject: "other" }), "");
  assert.equal(await request({ op: "groups", space: "s" }), "");
  assert.equal(await request({ op: "decrypt", id: "m" }), "");
  console.log(
    "PASS socket returns only the checked digest, rejects overrides and arbitrary lookups",
  );
  const tenant = tenantSource(host);
  for (const invalid of [null, { userId: "u", spaceId: "other" }]) {
    membership = invalid;
    await assert.rejects(project(tenant, q));
  }
  membership = { userId: "u", spaceId: "s" };
  permitted = false;
  await assert.rejects(project(tenant, q));
  console.log("PASS operator socket projects only checked group data");
} finally {
  server.close();
  await rm(folder, { recursive: true });
}

const reference = {
  group: "g",
  bot: "b",
  messageId: "m",
  textSha256: createHash("sha256").update("first").digest("hex"),
};
permitted = true;
const original = host.db.$transaction;
let edited = false;
host.db.$transaction = (op, opts) =>
  original(
    (tx) =>
      op({
        ...tx,
        $queryRaw: (parts, ...values) => {
          if (parts[0].includes("current_setting"))
            return tx.$queryRaw(parts, ...values);
          assert.deepEqual(values, [
            "s",
            "t",
            -1,
            0,
            new Date(0),
            new Date(0),
            "u",
            32,
          ]);
          return [
            { id: "create", seq: 0, type: events[0].type, messageId: "m" },
          ];
        },
        event: {
          findMany: async ({ where }) => {
            if (where.id) return [events[0]];
            assert.deepEqual(where.payload, {
              path: ["messageId"],
              equals: "m",
            });
            return edited ? events : [events[0]];
          },
        },
        message: {
          ...tx.message,
          findFirst: async ({ where }) => {
            assert.equal(where.thread.groupId, "g");
            assert.equal(where.thread.group.members.some.botId, "b");
            assert.equal(where.authorUserId, "u");
            return where.id === "m" ? row : null;
          },
        },
      }),
    opts,
  );
const resultRef = await matchReference(host, reference);
assert.deepEqual(resultRef, {
  messageId: "m",
  matched: true,
  origin: "account-only",
  humanPresenceProved: false,
  executionGranted: false,
  historyComplete: false,
});
for (const patch of [
  { messageId: "other" },
  { textSha256: "0".repeat(64) },
  { bot: "other" },
  { group: "other" },
])
  await assert.rejects(matchReference(host, { ...reference, ...patch }));
edited = true;
await assert.rejects(matchReference(host, reference));
console.log(
  "PASS designated root and group, exact digest, author and bot scope, edited or mismatched root denied; no history import",
);
