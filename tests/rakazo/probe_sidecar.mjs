// Isolated feasibility probe. No host mounts, network, real account or application secrets.
import { probeTenant } from "./probe_tenant.mjs";
import { followFixture } from "./probe_follow.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import {
  createHash,
  randomBytes,
  generateKeyPairSync,
  sign,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { setTimeout as wait } from "node:timers/promises";

const root = resolve(process.argv[2]);
const pin = "b26b8a8695f3c0a72e3343d895efa334447a9929";
const source = (path) =>
  execFileSync("git", ["-C", root, "show", pin + ":packages/db/" + path], {
    encoding: "utf8",
  });
const cryptoPath = "src/encryption/content-crypto.ts";
const file = resolve(root, "packages/db", cryptoPath);
assert.equal(readFileSync(file, "utf8"), source(cryptoPath));
const { sealJson, openJson, encryptText, decryptText } = await import(file);
const specs = source("src/encryption/content-encryption.ts");
function keys(name) {
  const list = specs.split("const " + name + " = new Set([")[1].split("]);")[0];
  return new Set(JSON.parse("[" + list.trim().replace(/,$/, "") + "]"));
}
const key = { id: "lab", spaceId: "s", version: 1, key: randomBytes(32) };
const loc = (table, column, rowId) => ({ table, column, rowId, owner: "t" });
const text = "synthetic 內容\n";
const blocks = [{ kind: "text", text }];
const payload = {
  messageId: "m",
  role: "user",
  author: { id: "u" },
  blocks,
  seq: 0,
};
const seal = (data, name, at) =>
  sealJson(data, keys(name), (v) => encryptText(key, at, v));
const eventLoc = loc("events", "payload", "e");
const sealed = seal(payload, "EVENT_PAYLOAD_PLAIN_KEYS", eventLoc);
const message = seal(
  blocks,
  "MESSAGE_BLOCK_PLAIN_KEYS",
  loc("messages", "blocks", "m"),
);
assert.equal(message[0].text, undefined);
assert.deepEqual(Object.keys(sealed).sort(), ["$sealed", "messageId"]);
assert.throws(() =>
  openJson(sealed, (v) => decryptText(key, { ...eventLoc, rowId: "other" }, v)),
);
assert.throws(() =>
  openJson(sealed, (v) =>
    decryptText({ ...key, key: randomBytes(32) }, eventLoc, v),
  ),
);
console.log(
  "PASS pinned Rakazo crypto: sealed blocks and payload, wrong synthetic key and row rejected",
);
const migration = (name) =>
  source("prisma/migrations/" + name + "/migration.sql");
const initial = migration("20261021140000_row_level_security");
const policy = migration("20270116000009_member_chat_row_security");
const rls = initial.slice(
  initial.indexOf('ALTER TABLE "threads" ENABLE'),
  initial.indexOf('ALTER TABLE "memory_documents" ENABLE'),
);
const member = policy.split("ALTER POLICY artifacts_tenant")[0];
const docker = (...args) =>
  execFileSync("docker", args, { encoding: "utf8" }).trim();
const id = docker(
  "run",
  "-d",
  "--pull=never",
  "--network",
  "none",
  "--tmpfs",
  "/var/lib/postgresql/data",
  "-e",
  "POSTGRES_HOST_AUTH_METHOD=trust",
  "postgres:16.13",
  "-c",
  "listen_addresses=",
);
try {
  const sql = (input, user = "postgres") =>
    execFileSync(
      "docker",
      [
        "exec",
        "-i",
        id,
        "psql",
        "-XqAt",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        user,
        "postgres",
      ],
      { input, encoding: "utf8" },
    ).trim();
  for (let i = 0; i < 80; i++) {
    if (docker("exec", id, "cat", "/proc/1/comm") === "postgres") break;
    await wait(250);
  }
  sql(`
    CREATE TABLE bots(id text, "conversationMode" text);
    CREATE TABLE threads(id text, "spaceId" text, "groupId" text, "memberUserId" text, "botId" text);
    CREATE TABLE messages(id text, "threadId" text, "authorUserId" text, role text, "botId" text, blocks jsonb);
    CREATE TABLE events(id text, "spaceId" text, "threadId" text, type text, payload jsonb);
    INSERT INTO threads VALUES ('t','s','g',NULL),('other','s','g2',NULL),('private','s',NULL,'u'),('outside','s2','g3',NULL);
    INSERT INTO messages (id,"threadId","authorUserId",role,"botId",blocks) VALUES ('m','t','u','user',NULL,'${JSON.stringify(message)}'),
      ('peer','t','peer','user',NULL,NULL),('bot','t','u','bot',NULL,NULL),('second','other','u','user',NULL,NULL),
      ('dm','private','u','user',NULL,NULL),('out','outside','u','user',NULL,NULL);
    INSERT INTO events SELECT 'e','s','t','thread.message.created','${JSON.stringify(sealed)}'::jsonb;
    INSERT INTO events SELECT m.id,t."spaceId",t.id,'thread.message.created',jsonb_build_object('messageId',m.id)
      FROM messages m JOIN threads t ON m."threadId"=t.id WHERE m.id <> 'm';
    ${rls}
    ${member}
    CREATE ROLE projector NOLOGIN;
    CREATE ROLE observer LOGIN;
    GRANT SELECT ON threads,messages,events TO projector;
    CREATE VIEW receipts WITH (security_barrier=true) AS
      SELECT e.id, m.id AS mid, e.payload ? '$sealed' AS encrypted,
        CASE WHEN NOT (e.payload ? '$sealed') AND e.payload->>'role'='user'
          AND e.payload#>>'{author,id}'='u' AND m.blocks=e.payload->'blocks'
          AND jsonb_array_length(m.blocks)=1 AND m.blocks#>>'{0,kind}'='text'
          AND jsonb_typeof(m.blocks#>'{0,text}')='string'
          THEN encode(sha256(convert_to(m.blocks#>>'{0,text}','UTF8')),'hex') END AS digest
      FROM threads t JOIN messages m ON m."threadId"=t.id
      JOIN events e ON e."threadId"=t.id AND e."spaceId"=t."spaceId" AND e.payload->>'messageId'=m.id
      WHERE t."spaceId"='s' AND t."groupId"='g' AND t.id='t' AND t."memberUserId" IS NULL
        AND m."authorUserId"='u' AND m.role='user' AND m."botId" IS NULL AND e.type='thread.message.created';
    ALTER VIEW receipts OWNER TO projector;
    GRANT SELECT ON receipts TO observer;
  `);
  // Exercise the same owner filter as a routine's history read, on synthetic rows.
  const messagesPath = "src/threads/messages.ts";
  const filePath = resolve(root, "packages/db", messagesPath);
  const predicate = (s) =>
    s.split("export function routineReadableSql")[1].split("\n}")[0];
  assert.equal(
    predicate(readFileSync(filePath, "utf8")),
    predicate(source(messagesPath)),
  );
  const { routineReadableSql } = await import(filePath);
  const filter = routineReadableSql("u", "bot");
  const args = filter.values
    .map((v) => {
      assert.match(v, /^[a-zA-Z0-9_-]+$/);
      return "'" + v + "'";
    })
    .join(",");
  assert.equal(
    sql(`
    BEGIN;
    CREATE TEMP TABLE runs(id text,"userId" text,trigger text);
    ALTER TABLE messages ADD COLUMN "runId" text;
    UPDATE messages SET blocks=(SELECT blocks FROM messages WHERE id='m') WHERE id IN ('peer','bot');
    INSERT INTO messages VALUES ('channel','t','u','user',NULL,'[{"kind":"channel_message"}]',NULL);
    PREPARE owner_query AS SELECT m.id FROM messages m WHERE m."threadId"='t' AND m.role='user' AND ${filter.text};
    EXECUTE owner_query(${args});
    ROLLBACK;
  `),
    "m",
  );
  console.log(
    "PASS routine owner SQL: encrypted owner row selected, same-content peer and channel excluded",
  );
  const read = (query) => sql("SET app.space_id='s'; " + query, "observer");
  assert.equal(read("SELECT * FROM receipts"), "e|m|t|");
  assert.equal(
    sql("SET app.space_id='s2'; SELECT count(*) FROM receipts", "observer"),
    "0",
  );
  assert.equal(
    read(
      "SELECT bool_or(has_table_privilege(current_user,t,'SELECT')) FROM unnest(ARRAY['messages','events','threads']) t",
    ),
    "f",
  );
  assert.equal(
    read(
      "SELECT has_table_privilege(current_user,'receipts','INSERT,UPDATE,DELETE')",
    ),
    "f",
  );
  console.log(
    "PASS PG16 restricted view: only selected metadata, no body, no base-table reads or view writes",
  );
  // Synthetic source process alone has the test key. Never supply it to the reader.
  const frame = await followFixture({
    root,
    source,
    sql,
    read,
    second: seal(
      { ...payload, messageId: "second" },
      "EVENT_PAYLOAD_PLAIN_KEYS",
      { ...eventLoc, rowId: "second", owner: "other" },
    ),
    open: (row) =>
      openJson(row.payload, (v) =>
        decryptText(
          key,
          { ...loc("events", "payload", row.id), owner: row.threadId },
          v,
        ),
      ),
  });
  await probeTenant({
    sql,
    openEvent: (e) => openJson(e.payload, (v) =>
      decryptText(key, loc("events", "payload", e.id), v)),
    openMessage: (m) => openJson(m.blocks, (v) =>
      decryptText(key, loc("messages", "blocks", m.id), v)),
  });
  const original = frame.payload;
  assert.deepEqual(original, payload);
  const hash = (v) => createHash("sha256").update(v).digest("hex");
  assert.equal(hash(original.blocks[0].text), hash(text));
  assert.notEqual(hash(JSON.stringify(sealed)), hash(text));
  console.log(
    "PASS synthetic trusted source can recover exact UTF-8 digest; ciphertext digest does not match",
  );
  // Only this synthetic source holds the signing key. Flat keys in canonical order.
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const scope = hash(
    JSON.stringify({
      collector: "lab",
      group: "g",
      space: "s",
      subject: original.author.id,
      thread: "t",
    }),
  );
  const body = {
    created: Math.floor(Date.parse(frame.createdAt) / 1000),
    messageId: original.messageId,
    replyTo: original.replyToMessageId ?? "",
    scope,
    seq: frame.seq,
    textSha256: hash(original.blocks[0].text),
  };
  const pinHex = Buffer.from(
    publicKey.export({ format: "jwk" }).x,
    "base64url",
  ).toString("hex");
  function verifyProjection(committed) {
    const bytes = Buffer.from(
      "personal-statement/1/rakazo-account-observation-v1\0" +
        JSON.stringify(committed, Object.keys(committed).sort()),
    );
    const signature = sign(null, bytes, privateKey).toString("hex");

    execFileSync(".venv/bin/python", ["-IB", "tests/rakazo/projection_test.py", pinHex], {
      input: JSON.stringify({ body: committed, signature }),
      stdio: ["pipe", "inherit", "inherit"],
    });
  }
  // The standalone watcher needs no writes to the source database.
  verifyProjection(body);
  console.log(
    "PASS direct signed watcher digest -> HTTPS MCP without source outbox or reverse lookup",
  );
  // Proposed source-side outbox, exercised only in this disposable database.
  // Stage a fresh encrypted event and its digest in one transaction.
  sql(`CREATE TABLE outbox (event_id text PRIMARY KEY, body jsonb NOT NULL);
       CREATE UNIQUE INDEX event_ids ON events(id);`);
  const stage = `
    INSERT INTO events SELECT 'new', "spaceId","threadId",type,payload FROM events WHERE id='e'
      ON CONFLICT DO NOTHING;
    INSERT INTO outbox VALUES ('new','${JSON.stringify(body)}') ON CONFLICT DO NOTHING;`;
  const count =
    "SELECT (SELECT count(*) FROM events WHERE id='new'), count(*) FROM outbox";
  assert.equal(sql(`BEGIN; ${stage} ROLLBACK; ${count}`), "0|0");
  assert.equal(
    sql(`BEGIN; ${stage} COMMIT; BEGIN; ${stage} COMMIT; ${count}`),
    "1|1",
  );
  const committed = JSON.parse(
    sql("SELECT body FROM outbox WHERE event_id='new'"),
  );
  assert.deepEqual(committed, body);
  sql("DELETE FROM events WHERE id='new'");
  console.log(
    "PASS synthetic PG16 outbox: rollback leaves no event or digest, commit and retry leave one pair",
  );
  verifyProjection(committed);
  // Plaintext control in this disposable lab only.
  sql(`UPDATE messages SET blocks='${JSON.stringify(blocks)}' WHERE id='m';
       UPDATE events SET payload='${JSON.stringify(payload)}' WHERE id='e';`);
  assert.equal(read("SELECT * FROM receipts"), "e|m|f|" + hash(text));
  sql(
    `UPDATE messages SET blocks='[{"kind":"text","text":"edited"}]' WHERE id='m'`,
  );
  assert.equal(read("SELECT * FROM receipts"), "e|m|f|");
  console.log(
    "PASS plaintext control: digest only, mismatch after edit rejected",
  );
} finally {
  docker("rm", "-f", id);
}
