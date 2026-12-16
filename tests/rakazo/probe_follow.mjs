// Isolated PG fixture only. The reader gets a restricted projection and an
// injected synthetic opener. Neither is an installed Rakazo service.
import { execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

export async function followFixture({ root, source, sql, read, open, second }) {
  const path = "src/threads/event-stream.ts";
  const file = resolve(root, "packages/db", path);
  assert.equal(readFileSync(file, "utf8"), source(path));
  const { followThreadEvents } = await import(file);
  sql(`
    ALTER TABLE events ADD COLUMN seq integer DEFAULT 1;
    ALTER TABLE events ADD COLUMN "createdAt" timestamptz DEFAULT now();
    CREATE VIEW watcher_input WITH (security_barrier=true) AS
      SELECT e.id,e."spaceId",e."threadId",e.seq,e.type,e."createdAt",e.payload
      FROM events e JOIN threads t ON t.id=e."threadId" AND t."spaceId"=e."spaceId"
      JOIN messages m ON m.id=e.payload->>'messageId' AND m."threadId"=t.id
      WHERE t.id='t' AND t."spaceId"='s' AND t."groupId"='g' AND t."memberUserId" IS NULL
        AND m.role='user' AND m."authorUserId"='u' AND m."botId" IS NULL
        AND e.type='thread.message.created';
    ALTER VIEW watcher_input OWNER TO projector;
    GRANT SELECT ON watcher_input TO observer;
  `);
  assert.equal(read("SELECT id FROM watcher_input"), "e");
  assert.equal(
    read(
      "SELECT has_table_privilege(current_user,'watcher_input','INSERT,UPDATE,DELETE')",
    ),
    "f",
  );
  assert.equal(
    sql(
      "SET app.space_id='s2'; SELECT count(*) FROM watcher_input",
      "observer",
    ),
    "0",
  );
  const client = (decode) => ({
    event: {
      findMany: async ({ where, orderBy, take }) => {
        assert.equal(where.threadId, "t");
        assert.equal(orderBy.seq, "asc");
        assert.equal(take, 200);
        const cursor = where.seq.gt;
        assert.ok(Number.isSafeInteger(cursor));
        const rows = JSON.parse(
          read(`SELECT coalesce(json_agg(w),'[]') FROM
      (SELECT * FROM watcher_input WHERE seq > ${cursor} ORDER BY seq LIMIT 200) w`),
        );
        return rows.map((row) => ({
          ...row,
          createdAt: new Date(row.createdAt),
          payload: decode(row),
        }));
      },
    },
  });
  async function first(decode) {
    const stream = followThreadEvents(
      client(decode),
      "t",
      0,
      undefined,
      AbortSignal.timeout(3000),
    );
    try {
      return (await stream.next()).value;
    } finally {
      await stream.return();
    }
  }
  const raw = await first((row) => row.payload);
  assert.equal(raw.payload.messageId, "m");
  assert.equal(raw.payload.author, undefined);
  assert.equal(raw.payload.blocks, undefined);
  const frame = await first(open);
  assert.equal(frame.payload.author.id, "u");
  assert.equal(frame.payload.role, "user");
  assert.equal(frame.payload.messageId, "m");
  assert.equal(frame.seq, 1);
  console.log(
    "PASS PG16 scoped event view -> Rakazo followThreadEvents: sealed ID only without opener, synthetic source recovers author and text",
  );
  // New space-wide candidate. Keep the single-group control above.
  sql(`
    UPDATE events SET payload='${JSON.stringify(second)}' WHERE id='second';
    CREATE VIEW space_input WITH (security_barrier=true) AS
      SELECT e.id,e."spaceId",e."threadId",t."groupId",t."memberUserId",t."botId",
             e.seq AS cursor,e.type,e.payload
      FROM events e JOIN threads t ON t.id=e."threadId" AND t."spaceId"=e."spaceId"
      JOIN messages m ON m.id=e.payload->>'messageId' AND m."threadId"=t.id
      WHERE t."spaceId"='s' AND t."groupId" IS NOT NULL AND t."memberUserId" IS NULL
        AND t."botId" IS NULL AND m.role='user' AND m."authorUserId"='u'
        AND m."botId" IS NULL AND e.type='thread.message.created';
    ALTER VIEW space_input OWNER TO projector;
    GRANT SELECT ON space_input TO observer;`);
  const groups = JSON.parse(
    read("SELECT json_agg(w ORDER BY id) FROM space_input w"),
  );
  assert.deepEqual(
    groups.map((r) => r.id),
    ["e", "second"],
  );
  for (const row of groups) {
    const payload = open(row);
    assert.equal(payload.messageId, row.payload.messageId);
    assert.equal(payload.author.id, "u");
    row.payload = payload;
  }
  execFileSync(".venv/bin/python", ["-IB", "tests/rakazo/space_test.py"], {
    input: JSON.stringify(groups),
    stdio: ["pipe", "inherit", "inherit"],
  });
  sql("DROP VIEW space_input");
  // Exercise native catch-up with an in-memory event table. No push notices.
  const rows = [];
  const cursors = [];
  const db = {
    event: {
      findMany: async ({ where, take }) => {
        cursors.push(where.seq.gt);
        return rows.filter((e) => e.seq > where.seq.gt).slice(0, take);
      },
    },
  };
  const append = (seq) =>
    rows.push({
      id: "n" + seq,
      threadId: "t",
      spaceId: "s",
      type: "thread.cleared",
      createdAt: new Date(),
      seq,
      payload: {},
    });
  const stream = followThreadEvents(
    db,
    "t",
    1,
    undefined,
    AbortSignal.timeout(3000),
    10,
  );
  const pending = stream.next();
  await new Promise((resolve) => setTimeout(resolve, 25));
  append(2);
  assert.equal((await pending).value.seq, 2);
  await stream.return();
  assert.ok(cursors.length >= 2);
  cursors.length = 0;
  for (let i = 3; i <= 203; i++) append(i);
  append(205);
  const resumed = followThreadEvents(
    db,
    "t",
    2,
    undefined,
    AbortSignal.timeout(3000),
  );
  for (let i = 3; i <= 203; i++)
    assert.equal((await resumed.next()).value.seq, i);
  assert.equal((await resumed.next()).value.seq, 205);
  assert.deepEqual(cursors, [2, 202]);
  await resumed.return();
  console.log(
    "PASS native polling with synthetic rows: no push, resume after seq 2, 200-row paging, missing seq 204 silently skipped",
  );
  sql(
    'DROP VIEW watcher_input; ALTER TABLE events DROP COLUMN seq, DROP COLUMN "createdAt";',
  );
  return frame;
}
