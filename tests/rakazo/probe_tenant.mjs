// Only the disposable PG16 fixture invokes this adapter. The database runs
// the same parameterized metadata queries used by the host-side projection.
import assert from "node:assert/strict";
import { project, tenantSource } from "../../adapters/rakazo/group_source.mjs";

export async function probeTenant({ sql, openEvent, openMessage }) {
  // The small crypto fixture omits the catalog tables in the generated-schema
  // test. Mirror their grants and log in directly as the dedicated reader.
  sql(`CREATE TABLE chat_group_members(id text);
       CREATE TABLE chat_groups(id text);
       CREATE TABLE space_keys(id text);
       CREATE TABLE space_members(id text);
       CREATE TABLE spaces(id text);
       CREATE ROLE tenant_reader LOGIN;
       ALTER ROLE tenant_reader SET default_transaction_read_only=on;
       GRANT SELECT ON bots,chat_group_members,chat_groups,events,messages,
         space_keys,space_members,spaces,threads TO tenant_reader;
       ALTER TABLE events ADD COLUMN seq integer DEFAULT 0;
       UPDATE events SET seq=CASE id WHEN 'peer' THEN 1 WHEN 'bot' THEN 2 ELSE 0 END;
       ALTER TABLE events ADD COLUMN "createdAt" timestamptz DEFAULT now();`);
  let actor = "u";
  let opened = 0;
  const read = (query) => {
    const result = sql(`BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
      SET LOCAL app.space_id='s';
      SET LOCAL app.user_id='${actor}';
      SET LOCAL app.rls_bypass='off';
      SELECT COALESCE(json_agg(x),'[]'::json) FROM (${query}) AS x;
      ROLLBACK;`, "tenant_reader");
    return JSON.parse(result);
  };
  const db = {
    $transaction: (op, options) => {
      assert.equal(options.isolationLevel, "RepeatableRead");
      return op({
        $executeRaw: ([stmt]) =>
          assert.equal(stmt, "SET TRANSACTION READ ONLY"),
        $queryRaw: (parts, ...values) => {
          const guard = parts[0].includes("current_setting");
          assert.deepEqual(
            values,
            guard ? [false, false, "s", "u"] : ["s", "t", -1, 2, new Date(0), new Date(0), "u", 32],
          );
          const query = parts.reduce(
            (text, part, i) =>
              text +
              (i ? JSON.stringify(values[i - 1]).replaceAll('"', "'") : "") +
              part,
            "",
          );
          return read(query);
        },
        spaceMember: { findFirst: () => ({ userId: "u", spaceId: "s" }) },
        thread: {
          findMany: () =>
            read(`SELECT * FROM threads WHERE id='t'`).map((t) => ({
              ...t,
              externalConversationId: null,
              memberBotId: null,
              helperBotId: null,
              createdAt: new Date(4000),
              nextEventSeq: 3,
            })),
        },
        event: {
          findMany: ({ where }) => {
            assert.deepEqual(where.id.in, ["e"]);
            return read("SELECT * FROM events WHERE id='e'").map((r) => {
              opened++;
              return {
                ...r,
                createdAt: new Date(r.createdAt),
                payload: openEvent(r),
              };
            });
          },
        },
        message: {
          findMany: ({ where }) => {
            assert.deepEqual(where.id.in, ["m"]);
            return read("SELECT * FROM messages WHERE id='m'").map((m) => ({
              ...m,
              seq: 0,
              replyToMessageId: null,
              blocks: openMessage(m),
            }));
          },
        },
      });
    },
  };
  const source = tenantSource({ db, space: "s", subject: "u" });
  const query = { op: "batch", thread: "t", group: "g", after: -1, through: 2 };
  const batch = await project(source, query);
  assert.equal(batch.cursor, 2);
  assert.deepEqual(
    batch.events.map((e) => e.payload.messageId),
    ["m"],
  );
  assert.equal(batch.events[0].payload.blocks[0].text, "synthetic 內容\n");
  actor = "peer";
  await assert.rejects(project(source, query));
  assert.equal(opened, 1);
  sql('ALTER TABLE events DROP COLUMN seq, DROP COLUMN "createdAt";');
  console.log(
    "PASS PG16 tenant and read-only guard, encrypted owner creation opened once, peer and bot filtered before decryption, wrong actor rejected",
  );
}
