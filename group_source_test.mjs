import assert from "node:assert/strict";
import { project } from "./group_source.mjs";

const cfg = { space: "s", subject: "u" };
const thread = {
  spaceId: "s",
  id: "t",
  groupId: "g",
  memberUserId: null,
  botId: null,
  memberBotId: null,
  helperBotId: null,
  nextEventSeq: 2,
  createdAt: new Date(1000),
};
const events = [
  {
    threadId: "t",
    spaceId: "s",
    type: "thread.message.created",
    createdAt: new Date(2000),
    seq: 0,
    payload: {
      messageId: "m",
      seq: 0,
      author: { id: "u" },
      role: "user",
      blocks: [{ kind: "text", text: "first" }],
    },
  },
  {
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
  seq: 0,
  threadId: "t",
  authorUserId: "u",
  role: "user",
  botId: null,
  replyToMessageId: null,
  blocks: events[0].payload.blocks,
};
let allowed = true;
const db = {
  thread: {
    findMany: async ({ where }) => {
      assert.equal(where.spaceId, "s");
      assert.equal(where.memberUserId, null);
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
      return events;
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
const out = await project(source, q);
assert.equal(out.events[0].payload.blocks[0].text, "first");
assert.equal(out.events[1].type, "thread.cleared");
assert.equal(out.cursor, 1);
for (const patch of [
  { groupId: null },
  { memberUserId: "member" },
  { spaceId: "other" },
  { botId: "bot" },
  { helperBotId: "helper" },
  { memberBotId: "private" },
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
import { listen } from "./group_port.mjs";
import { mkdtemp, rm } from "node:fs/promises";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
const folder = await mkdtemp(join(tmpdir(), "z-"));
const path = join(folder, "feed");
allowed = true;
row.authorUserId = "u";
const server = await listen(source, path);
try {
  const result = await new Promise((resolve, reject) => {
    const sock = createConnection(path);
    sock.on("error", reject);
    sock.write(JSON.stringify(q) + "\n");
    let buffer = "";
    sock.on("data", (data) => (buffer += data));
    sock.on("end", () => resolve(JSON.parse(buffer)));
  });
  assert.deepEqual(result, out);
  console.log("PASS operator socket projects only checked group data");
} finally {
  server.close();
  await rm(folder, { recursive: true });
}
