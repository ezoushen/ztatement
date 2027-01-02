import { readFileSync, mkdirSync, writeFileSync, unlinkSync, realpathSync } from "node:fs";
import { execFile, spawn } from "node:child_process";
import { createConnection } from "node:net";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { once } from "node:events";
import assert from "node:assert/strict";
import { randomBytes, createHash } from "node:crypto";
import { createRequire } from "node:module";
import { project, tenantSource } from "../../adapters/rakazo/group_source.mjs";
import { envelopeId, delegatedReader } from "../../adapters/rakazo/group_origin.mjs";
import { matchReference } from "../../adapters/rakazo/reference_check.mjs";

import { cardAuthorize } from "../../adapters/rakazo/card_origin.mjs";
import { startProvider, createCardProvider } from "../../adapters/rakazo/rakazo_provider.mjs";

export function assertSealedRows(rows, expected, plaintexts) {
  assert.equal(rows.length, expected, `expected ${expected} sealed rows`);
  assert.ok(
    Array.isArray(plaintexts) &&
      plaintexts.length > 0 &&
      plaintexts.every((value) => typeof value === "string" && value.length > 0),
    "non-empty plaintext markers required",
  );
  for (const row of rows) {
    const sealedPayload = Boolean(
      row?.payload && typeof row.payload === "object" && row.payload.$sealed,
    );
    const sealedBlocks =
      Array.isArray(row?.blocks) &&
      row.blocks.length > 0 &&
      row.blocks.every(
        (block) =>
          Boolean(block && typeof block === "object" && block.$sealed) &&
          block.text === undefined,
      );
    assert.ok(
      sealedPayload && sealedBlocks,
      "stored row is not sealed at rest",
    );
    const raw = JSON.stringify({ blocks: row.blocks, payload: row.payload });
    assert.ok(
      plaintexts.every((value) => !raw.includes(value)),
      "stored row leaked plaintext at rest",
    );
  }
}

// Verify both synthetic DM message/event rows seal blocks and payload at rest
// (matching the group fixture check; Rakazo does not encrypt messages.replyQuote).
export async function assertDmSealedAtRest(
  admin,
  { threadId, cardId = "card", cardSeq = 1, replySeq, plaintexts },
) {
  assert.ok(
    Number.isSafeInteger(cardSeq) &&
      Number.isSafeInteger(replySeq) &&
      cardSeq !== replySeq,
    "distinct DM card and reply sequence numbers required",
  );
  const { rows } = await admin.query(
    'SELECT m.id, m.blocks, e.payload FROM messages m INNER JOIN events e ON e."threadId" = m."threadId" AND e.seq = m.seq WHERE m."threadId" = $1 AND m.seq IN ($2, $3)',
    [threadId, cardSeq, replySeq],
  );
  assertSealedRows(rows, 2, plaintexts);
  assert.ok(
    rows.some((row) => row.id === cardId) &&
      rows.some(
        (row) => typeof row.id === "string" && row.id.length > 0 && row.id !== cardId,
      ),
    "expected both synthetic DM card and reply rows",
  );
}

export async function runColdDmCardProbe({
  admin,
  write,
  runAsTenant,
  sendThreadMessage,
  deps,
  actor,
  connect,
  readerUrl,
  provider,
  folder,
  scope = { space: "s", subject: "person", bot: "b", thread: "direct", group: null },
  cardText = "fixture card",
  replyText = "核准",
}) {
  const threadId = scope.thread;
  await write(async (tx) => {
    const blocks = [{ kind: "text", text: cardText }];
    await tx.message.create({
      data: { id: "card", threadId, seq: 1, role: "bot", botId: "b", blocks },
    });
    await tx.event.create({
      data: {
        spaceId: "s", threadId, botId: "b", seq: 1, type: "thread.message.created",
        payload: { messageId: "card", role: "bot", seq: 1, blocks },
      },
    });
    await tx.thread.update({
      where: { id: threadId }, data: { nextEventSeq: 2, nextMessageSeq: 2 },
    });
  });
  const chat = { kind: "bot", threadId, botId: "b", bot: { thread: { memberUserId: "person" } } };
  const { seq: replySeq } = await runAsTenant(actor, () => sendThreadMessage(deps, actor, chat, {
    text: replyText, replyToMessageId: "card", clientNonce: "54ce24bd-7208-42ce-a02b-ed7fbce2fcb8",
  }));
  await assertDmSealedAtRest(admin, {
    threadId,
    cardId: "card",
    cardSeq: 1,
    replySeq,
    plaintexts: [cardText, replyText],
  });
  const cold = connect(readerUrl, provider);
  const authorize = cardAuthorize({
    grant: { space: "s", subject: "person", reader: "fixture_reader" }, check() {},
  }, scope);
  const path = folder + "/card.sock";
  const mask = process.umask(0o077);
  let server;
  try {
    server = await runAsTenant(actor, () =>
      startProvider(path, scope, cold, authorize, createCardProvider),
    );
  } finally {
    process.umask(mask);
  }
  try {
    const before = Math.floor(Date.now() / 1000) + 60;
    const digest = createHash("sha256").update(cardText).digest("hex");
    const challenge = randomBytes(32).toString("hex");
    const socket = createConnection(path);
    socket.write(JSON.stringify({
      scope, mode: "lookup", challenge, locator: { digest, after: before - 600, before },
    }) + "\n");
    let raw = "";
    for await (const chunk of socket) raw += chunk;
    assert(raw, "cold DM lookup returned no records");
    const found = JSON.parse(raw);
    assert.equal(found.challenge, challenge);
    assert.deepEqual(found.records.map(r => r.message.blocks[0].text), [cardText, replyText]);
  } finally {
    server.close();
  }
}

async function runPinnedProbe() {
const [db, addr, python] = process.argv.slice(2);
assert(/^127\.0\.0\.1:[0-9]+$/.test(addr));
const { Client } = createRequire(db + "/package.json")("pg");
const { sendThreadMessage } = await import(
  db + "/../../apps/api/src/threads/thread-dispatch.ts"
);
const { createDb } = await import(db + "/src/database/client.ts");
const { clearThread } = await import(db + "/src/threads/events.ts");
const { runAsTenant } = await import(db + "/src/database/row-security.ts");
const { LocalKeyProvider } = await import(
  db + "/src/encryption/content-keys.ts"
);
const { password, pair } = JSON.parse(readFileSync(0, "utf8"));
assert(/^[a-f0-9]{64}$/.test(password));
const url = (login, pw) => `postgres://${login}:${pw}@${addr}/postgres`;
const admin = new Client({ connectionString: url("postgres", password) });
const fixtureKey = randomBytes(32);
const provider = new LocalKeyProvider([{ id: "fixture", key: fixtureKey }]);
const serviceKey = randomBytes(32);
const delegated = new LocalKeyProvider([
  { id: "ztatement-reader", key: serviceKey },
]);
let envelope;
let scoped;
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
  messageId: null,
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
  // Dual-wrap only newly generated fixture material in this disposable database.
  const writer = connect(url("postgres", password), {
    unwrap: provider.unwrap.bind(provider),
    async wrap(data, ctx) {
      assert.equal(ctx.spaceId, "s");
      const record = await provider.wrap(data, ctx);
      const { wrappedKey } = await delegated.wrap(data, ctx);
      envelope = { wrappedKey, envelope: envelopeId(record, ctx) };
      scoped = { ctx, record };
      return record;
    },
  });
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
    await t.bot.create({
      data: { ...actor, id: "c", name: "Second", color: "ink" },
    });
    for (const suffix of ["", "2"]) {
      await t.chatGroup.create({
        data: { ...actor, id: "g" + suffix, name: "Fixture" },
      });
      await t.chatGroupMember.create({
        data: { groupId: "g" + suffix, botId: "b" },
      });
      await t.chatGroupMember.create({
        data: { groupId: "g" + suffix, botId: "c" },
      });
      await t.thread.create({
        data: {
          ...actor,
          id: "room" + suffix,
          groupId: "g" + suffix,
          createdAt,
        },
      });
    }
    await t.thread.create({
      data: {
        ...actor,
        id: "direct",
        memberUserId: "person",
        memberBotId: "b",
      },
    });
  });
  const notices = [];
  const deps = {
    prisma: writer,
    jobs: { enqueue: async () => {} },
    events: { notify: async (thread, seq) => notices.push([thread, seq]) },
  };
  const target = { kind: "group", threadId: "room", groupId: "g" };
  async function send(input) {
    const { seq } = await runAsTenant(actor, () =>
      sendThreadMessage(deps, actor, target, input),
    );
    return write((tx) =>
      tx.message.findFirstOrThrow({ where: { threadId: "room", seq } }),
    );
  }
  const parent = await send({ text });
  pin.messageId = parent.id;
  const response = await send({
    text: reply,
    replyToMessageId: parent.id,
    clientNonce: "api:test",
  });
  assert.equal(response.clientNonce, "api:test");
  assert.equal(response.replyToMessageId, parent.id);
  assert(response.replyQuote);
  assert.deepEqual(notices, [
    ["room", 0],
    ["room", 1],
  ]);
  console.log(
    "PASS pinned Rakazo sendThreadMessage committed a group post and a plain reply with automatic preview",
  );
  await write(async (tx) => {
    await tx.message.create({
      data: {
        id: "peer",
        threadId: "room",
        role: "user",
        authorUserId: "someone",
        blocks,
        seq: 2,
      },
      select: { id: true },
    });
    await tx.event.create({
      data: {
        spaceId: "s",
        botId: "b",
        threadId: "room",
        seq: 2,
        type: "thread.message.created",
        payload: {
          messageId: "peer",
          role: "user",
          author: { id: "someone" },
          blocks,
          seq: 2,
        },
      },
      select: { id: true },
    });
    await tx.thread.update({
      where: { id: "room" },
      data: { nextEventSeq: 3, nextMessageSeq: 3 },
      select: { id: true },
    });
  });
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
  const query = {
    op: "batch",
    thread: "room",
    group: "g",
    after: -1,
    through: 2,
  };
  const groups = () => runAsTenant(actor, () => project(src, { op: "groups" }));
  assert.equal((await groups()).length, 2);
  for (const excess of [
    "DELETE ON events",
    "UPDATE (blocks) ON messages",
    'SELECT ON "user"',
    'SELECT (email) ON "user"',
    "CREATE ON SCHEMA public",
    "pg_read_all_data",
  ]) {
    await admin.query(`GRANT ${excess} TO fixture_reader`);
    await assert.rejects(groups, { code: "ERR_ASSERTION" }, excess);
    await admin.query(`REVOKE ${excess} FROM fixture_reader`);
    assert.equal((await groups()).length, 2);
  }
  await admin.query("REVOKE SELECT ON messages FROM fixture_reader");
  await assert.rejects(groups, { code: "ERR_ASSERTION" });
  await admin.query("GRANT SELECT ON messages TO fixture_reader");
  assert.equal(opens, 0);
  console.log(
    "PASS privilege changes refused before decryption, dedicated reader recovered after grant repair",
  );
  await runAsTenant(actor, async () => {
    const late = tenantSource({
      ...host,
      validFrom: Math.floor(Date.now() / 1000) + 60,
    });
    assert.deepEqual(await project(late, query), {
      events: [],
      cursor: query.through,
    });
    assert.equal(opens, 0);
    console.log(
      "PASS activation cutoff excludes earlier rows before decryption",
    );
    assert.deepEqual(
      (await project(src, { op: "groups" })).map((t) => t.groupId),
      ["g", "g2"],
    );
    const { events } = await project(src, query);
    assert.deepEqual(
      events.map((e) => e.payload.messageId),
      [parent.id, response.id],
    );
    assert.equal(events[0].payload.blocks[0].text, text);
    assert.equal(events[1].payload.replyToMessageId, parent.id);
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
  const authorization = {
    ...envelope,
    space: actor.spaceId,
    subject: actor.userId,
    reader: "fixture_reader",
    audience: "urn:t3:project:mcp:00000000-0000-4000-8000-000000000001",
    purpose: "group-observation",
    validFrom: Math.floor(Date.now() / 1000) - 300,
    expiresAt: Math.floor(Date.now() / 1000) + 600,
  };
  const restricted = delegatedReader(
    { LocalKeyProvider },
    { grant: authorization, check: () => {} },
    serviceKey.toString("hex"),
  );
  await assert.rejects(restricted.wrap());
  await assert.rejects(
    restricted.unwrap(scoped.record, { ...scoped.ctx, spaceId: "other" }),
  );
  await assert.rejects(
    restricted.unwrap(scoped.record, { ...scoped.ctx, version: 2 }),
  );
  await assert.rejects(
    restricted.unwrap({ ...scoped.record, wrappedKey: "other" }, scoped.ctx),
  );
  const incorrect = delegatedReader(
    { LocalKeyProvider },
    { grant: authorization, check: () => {} },
    randomBytes(32).toString("hex"),
  );
  await assert.rejects(incorrect.unwrap(scoped.record, scoped.ctx));
  console.log(
    "PASS single-Space envelope rejects a different Space, rotation, replacement, wrong key and writes",
  );
  const grant = folder + "/grant.json";
  const issue = (value) =>
    writeFileSync(grant, JSON.stringify(value), { mode: 0o400, flag: "wx" });
  issue(authorization);
  const child = spawn(
    process.execPath,
    [fileURLToPath(new URL("./probe_origin.mjs", import.meta.url)), db],
    {
      cwd: folder,
      stdio: ["pipe", "pipe", "inherit"],
      env: { PATH: process.env.PATH, HOME: folder },
      timeout: 45000,
    },
  );
  const exited = once(child, "exit");
  child.stdin.end(
    JSON.stringify({
      reader: url("fixture_reader", pwd),
      key: serviceKey.toString("hex"),
    }),
  );
  try {
    const ready = await Promise.race([once(child.stdout, "data"), exited]);
    assert.equal(ready[0]?.toString(), "ready\n");
    const test = fileURLToPath(
      new URL("./probe_prisma_flow.py", import.meta.url),
    );
    const downstream = promisify(execFile)(
      python,
      ["-IB", test, parent.id, response.id],
      {
        cwd: folder,
        timeout: 20000,
      },
    );
    downstream.child.stdin.end(
      JSON.stringify({ [parent.id]: text, [response.id]: reply }),
    );
    const { stdout } = await downstream;
    process.stdout.write(stdout);
    const list = () =>
      new Promise((resolve, reject) => {
        const socket = createConnection(folder + "/fixture.sock");
        socket.setTimeout(5000, () => socket.destroy(new Error("timeout")));
        let raw = "";
        socket.on("error", reject);
        socket.on("data", (chunk) => (raw += chunk));
        socket.on("end", () => resolve(raw));
        socket.write('{"op":"groups"}\n');
      });
    assert.equal(JSON.parse(await list()).length, 2);
    await admin.query("ALTER ROLE fixture_reader NOLOGIN");
    assert.equal(await list(), "");
    await admin.query("ALTER ROLE fixture_reader LOGIN");
    assert.equal(JSON.parse(await list()).length, 2);
    await admin.query("ALTER ROLE fixture_reader VALID UNTIL '2001-01-01'");
    assert.equal(await list(), "");
    await admin.query("ALTER ROLE fixture_reader VALID UNTIL 'infinity'");
    assert.equal(JSON.parse(await list()).length, 2);
    console.log(
      "PASS live socket refuses disabled or expired login on a pooled connection",
    );
    unlinkSync(grant);
    assert.equal(await list(), "");
    issue({ ...authorization, subject: "other" });
    assert.equal(await list(), "");
    console.log(
      "PASS independent Rakazo origin refuses revoked or rebound authority while the same client is running",
    );
  } finally {
    child.kill("SIGTERM");
    const [code] = await exited;
    assert.equal(code, 0);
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
  const partial = await send({
    text: "selection",
    replyToMessageId: parent.id,
    replyQuote: text.slice(0, 7),
  });
  assert.equal(partial.replyQuote, text.slice(0, 7));
  const missing = await send({ text: "missing", replyToMessageId: "absent" });
  assert.equal(missing.replyQuote, "");
  await runAsTenant(actor, async () => {
    const result = await project(src, { ...query, after: 3, through: 5 });
    assert.deepEqual(result, { events: [], cursor: 5 });
    const { event } = await clearThread(writer, {
      spaceId: "s",
      threadId: "room",
      groupId: "g",
      botId: "b",
    });
    const resumed = tenantSource({
      ...host,
      validFrom: Math.floor(Date.now() / 1000) + 60,
    });
    const beforeResume = opens;
    const afterGap = await project(resumed, { ...query, after: 2, through: event.seq });
    assert.deepEqual(afterGap.events.map((e) => e.type), ["thread.cleared"]);
    assert.equal(opens, beforeResume);
    console.log("PASS clear during an authorization gap without opening earlier content");
    const cleared = await project(src, {
      ...query,
      after: 2,
      through: event.seq,
    });
    assert.deepEqual(
      cleared.events.map((e) => e.type),
      ["thread.cleared"],
    );
    await assert.rejects(matchReference(host, pin));
  });
  console.log(
    "PASS pinned group sends filtered partial and missing parents, clearThread invalidation delivered and reference denied",
  );
  await admin.query(`UPDATE chat_groups SET "archivedAt"=now() WHERE id='g2'`);
  assert.deepEqual(
    (await runAsTenant(actor, () => project(src, { op: "groups" }))).map(
      (t) => t.groupId,
    ),
    ["g"],
  );
  console.log("PASS invalidations use metadata only, archived groups excluded");
  // Exercise the actual Rakazo bot send path and encrypted PG rows. A
  // group-only grant must not expose either direct thread.
  await write(async (tx) => {
    await tx.thread.create({ data: { ...actor, id: "shared", botId: "c" } });
    await tx.bot.update({ where: { id: "b" }, data: { conversationMode: "private" } });
  });
  const directFrom = Math.floor(Date.now() / 1000) - 1;
  const extended = tenantSource({ ...host, directFrom });
  for (const [threadId, botId, memberUserId] of [
    ["direct", "b", "person"],
    ["shared", "c", null],
  ]) {
    const chat = { kind: "bot", threadId, botId, bot: { thread: { memberUserId } } };
    const { seq } = await runAsTenant(actor, () =>
      sendThreadMessage(deps, actor, chat, { text: "private fixture", clientNonce: "api:dm" }),
    );
    const sent = await write((tx) =>
      tx.message.findFirstOrThrow({ where: { threadId, seq } }),
    );
    await runAsTenant(actor, async () => {
      const list = { op: "groups" };
      const rows = await project(extended, list);
      const route = rows.find((r) => r.threadId === threadId);
      assert.match(route.groupId, /^dm_[a-f0-9]{64}$/);
      const request = { ...query, thread: threadId, group: route.groupId, through: route.cursor };
      await assert.rejects(project(src, request));
      const result = await project(extended, request);
      assert.deepEqual(result.events.map((e) => e.payload.messageId), [sent.id]);
      assert.equal(result.events[0].payload.blocks[0].text, "private fixture");
      const later = tenantSource({ ...host, directFrom: directFrom + 300 });
      assert.deepEqual((await project(later, request)).events, []);
    });
  }
  console.log("PASS pinned Rakazo private member and shared Bot send, encrypted projection, cutoff and original grant denial");
  // Use the real Prisma validator and an empty reader key ring for a DM.
  await runColdDmCardProbe({
    admin,
    write,
    runAsTenant,
    sendThreadMessage,
    deps,
    actor,
    connect,
    readerUrl: url("fixture_reader", pwd),
    provider,
    folder,
  });
  console.log("PASS cold encrypted DM card and first reply through restricted Prisma reader");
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
}

if (
  process.argv[1] &&
  realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url))
) {
  if (process.argv.length === 2) {
    const { runDmSealedFixture } = await import("./probe_prisma_dm_fixture.mjs");
    await runDmSealedFixture({ runColdDmCardProbe });
  } else {
    await runPinnedProbe();
  }
}
