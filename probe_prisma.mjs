import { readFileSync, mkdirSync } from "node:fs";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { listen } from "./group_port.mjs";
import assert from "node:assert/strict";
import { randomBytes, createHash } from "node:crypto";
import { createRequire } from "node:module";
import { project, tenantSource } from "./group_source.mjs";
import { matchReference } from "./reference_check.mjs";

const [db, addr, python] = process.argv.slice(2);
assert(/^127\.0\.0\.1:[0-9]+$/.test(addr));
const { Client } = createRequire(db + "/package.json")("pg");
const { createDb } = await import(db + "/src/database/client.ts");
const { runAsTenant } = await import(db + "/src/database/row-security.ts");
const { LocalKeyProvider } = await import(
  db + "/src/encryption/content-keys.ts"
);
const { password, pair } = JSON.parse(readFileSync(0, "utf8"));
assert(/^[a-f0-9]{64}$/.test(password));
const url = (login, pw) => `postgres://${login}:${pw}@${addr}/postgres`;
const admin = new Client({ connectionString: url("postgres", password) });
const provider = new LocalKeyProvider([
  { id: "fixture", key: randomBytes(32) },
]);
const clients = [];
const connect = (url, keyProvider) => {
  const client = createDb(url, { keyProvider, encryptContent: true });
  clients.push(client);
  return client.prisma;
};
const migration = (name) =>
  readFileSync(db + "/prisma/migrations/" + name + "/migration.sql", "utf8");
const policy = migration("20261021140000_row_level_security");
const rls = policy.slice(
  policy.indexOf('ALTER TABLE "threads" ENABLE'),
  policy.indexOf('ALTER TABLE "memory_documents" ENABLE'),
);
const membership = migration("20270116000009_member_chat_row_security").split(
  "ALTER POLICY artifacts_tenant",
)[0];
const actor = { spaceId: "s", userId: "person" };
const text = pair?.plan ?? "fixture 自動驗證";
const reply = pair?.reply ?? "fixture 自動驗證";
const blocks = [{ kind: "text", text }];
const pin = {
  messageId: "plan",
  bot: "b",
  group: "g",
  textSha256: createHash("sha256").update(text).digest("hex"),
};
await admin.connect();
try {
  const { rows } = await admin.query("SHOW server_version");
  assert(rows[0].server_version.startsWith("16.13"));
  const pwd = randomBytes(32).toString("hex");
  await admin.query(`${rls}
    ${membership}
    CREATE ROLE fixture_reader LOGIN PASSWORD '${pwd}';
    GRANT SELECT ON threads,messages,events,space_members,spaces,space_keys,bots,chat_groups,chat_group_members TO fixture_reader;
    ALTER ROLE fixture_reader SET default_transaction_read_only=on;`);
  const writer = connect(url("postgres", password), provider);
  const write = (op) => runAsTenant(actor, () => writer.$transaction(op));
  await write(async (t) => {
    const createdAt = new Date(Date.now() - 5000);
    const org = { organizationId: "o", createdAt };
    await t.user.create({
      data: {
        id: "person",
        name: "Fixture",
        email: "u@example.test",
        emailVerified: false,
      },
    });
    await t.organization.create({
      data: { id: "o", name: "Fixture", slug: "fixture", createdAt },
    });
    await t.member.create({
      data: { ...org, id: "member", userId: "person", role: "member" },
    });
    await t.space.create({ data: { ...org, id: "s", name: "Fixture" } });
    await t.spaceMember.create({ data: { ...org, ...actor, id: "sm" } });
    await t.bot.create({
      data: { ...actor, id: "b", name: "Test", color: "ink" },
    });
    for (const suffix of ["", "2"]) {
      await t.chatGroup.create({
        data: { ...actor, id: "g" + suffix, name: "Fixture" },
      });
      await t.chatGroupMember.create({
        data: { groupId: "g" + suffix, botId: "b" },
      });
      await t.thread.create({
        data: { ...actor, id: "room" + suffix, groupId: "g" + suffix, createdAt },
      });
    }
    await t.thread.create({
      data: { ...actor, id: "direct", memberUserId: "person", memberBotId: "b" },
    });
  });
  async function append(id, seq, userId, replyToMessageId = null) {
    const blocks = [{ kind: "text", text: seq === 0 ? text : reply }];
    await write(async (t) => {
      const data = {
        id,
        threadId: "room",
        role: "user",
        authorUserId: userId,
        blocks,
        seq,
        replyToMessageId,
        clientNonce: seq === 1 ? "api:test" : null,
      };
      await t.message.create({ data, select: { id: true } });
      const payload = {
        messageId: id,
        role: "user",
        author: { id: userId },
        blocks,
        seq,
        replyToMessageId,
      };
      await t.event.create({
        data: {
          spaceId: "s",
          botId: "b",
          threadId: "room",
          seq,
          type: "thread.message.created",
          payload,
        },
        select: { id: true },
      });
      await t.thread.update({
        where: { id: "room" },
        data: { nextEventSeq: seq + 1, nextMessageSeq: seq + 1 },
        select: { id: true },
      });
    });
  }
  await append("plan", 0, "person");
  await append("reply", 1, "person", "plan");
  await append("peer", 2, "someone");
  const ciphertext = (
    await admin.query(
      "SELECT m.blocks,e.payload FROM messages m INNER JOIN events e ON m.seq=e.seq",
    )
  ).rows;
  assert.equal(ciphertext.length, 3);
  assert(
    ciphertext.every(
      (r) =>
        r.payload.$sealed &&
        r.blocks[0].$sealed &&
        !JSON.stringify(r).includes(text) &&
        !JSON.stringify(r).includes(reply),
    ),
  );
  console.log(
    "PASS pinned Prisma generated schema, committed encrypted group writes and API marker in disposable PG16",
  );
  let opens = 0;
  const reader = connect(url("fixture_reader", pwd), {
    unwrap: async (wrapped, ctx) => {
      assert.equal(ctx.spaceId, "s");
      opens++;
      return provider.unwrap(wrapped, ctx);
    },
    wrap: async () => assert.fail("read side tried to wrap a key"),
  });
  const host = { db: reader, space: "s", subject: "person" };
  const src = tenantSource(host);
  const query = { op: "batch", thread: "room", group: "g", after: -1, through: 2 };
  await runAsTenant(actor, async () => {
    assert.deepEqual(
      (await project(src, { op: "groups" })).map((t) => t.groupId),
      ["g", "g2"],
    );
    const { events } = await project(src, query);
    assert.deepEqual(
      events.map((e) => e.payload.messageId),
      ["plan", "reply"],
    );
    assert.equal(events[0].payload.blocks[0].text, text);
    assert.equal(events[1].payload.replyToMessageId, "plan");
    assert.equal(events[1].payload.blocks[0].text, reply);
    assert.equal(opens, 1);
    assert((await matchReference(host, pin)).matched);
    await assert.rejects(matchReference(host, { ...pin, bot: "other" }));
    await assert.rejects(
      matchReference(host, { ...pin, textSha256: "0".repeat(64) }),
    );
    await assert.rejects(project(src, { ...query, thread: "direct" }));
  });
  const folder = db + "/socket";
  mkdirSync(folder, { mode: 0o700 });
  const server = await runAsTenant(actor, () =>
    listen(host, folder + "/fixture.sock"),
  );
  try {
    const test = fileURLToPath(
      new URL("./probe_prisma_flow.py", import.meta.url),
    );
    const { stdout } = await promisify(execFile)(python, ["-IB", test], {
      cwd: folder,
      timeout: 20000,
    });
    process.stdout.write(stdout);
  } finally {
    server.close();
  }
  await assert.rejects(
    runAsTenant({ ...actor, userId: "someone" }, () => project(src, query)),
  );
  await assert.rejects(
    runAsTenant({ ...actor, spaceId: "another" }, () => project(src, query)),
  );
  await write(async (t) => {
    await t.event.create({
      data: {
        id: "peer-edit",
        spaceId: "s",
        botId: "b",
        threadId: "room",
        seq: 3,
        type: "thread.message.updated",
        payload: { messageId: "peer", blocks },
      },
      select: { id: true },
    });
    await t.thread.update({
      where: { id: "room" },
      data: { nextEventSeq: 4 },
      select: { id: true },
    });
  });
  await admin.query(
    `UPDATE events SET payload=(SELECT payload FROM events WHERE seq=2) WHERE id='peer-edit'`,
  );
  await runAsTenant(actor, async () => {
    const changes = await project(src, { ...query, after: 2, through: 3 });
    assert.deepEqual(
      changes.events.map((e) => e.payload),
      [{ messageId: "peer" }],
    );
  });
  await admin.query(`UPDATE chat_groups SET "archivedAt"=now() WHERE id='g2'`);
  assert.deepEqual(
    (await runAsTenant(actor, () => project(src, { op: "groups" }))).map(
      (t) => t.groupId,
    ),
    ["g"],
  );
  console.log("PASS invalidations use metadata only, archived groups excluded");
  await admin.query('UPDATE spaces SET "pausedAt"=now()');
  await assert.rejects(runAsTenant(actor, () => project(src, query)));
  console.log(
    "PASS restricted reader, two groups, no DM, matching root and reply, wrong bot/digest/tenant/actor and paused Space denied",
  );
} finally {
  await admin.end();
  for (const client of clients) {
    await client.prisma.$disconnect();
    await client.pool.end();
  }
}
