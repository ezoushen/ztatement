import { generateKeyPairSync } from "node:crypto";
import assert from "node:assert/strict";

import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { resolveScope, startProvider } from "../../adapters/rakazo/rakazo_provider.mjs";

const scope = {
  space: "test",
  subject: "account",
  group: "selected-group",
  thread: "room",
  bot: "example-bot",
  parent: "plan",
  reply: "answer",
};
const message = {
  id: scope.parent,
  threadId: scope.thread,
  authorUserId: scope.subject,
  role: "user",
  botId: null,
  clientNonce: "f4df5adb-4aea-480a-a090-2d504dee5584",
  seq: 0,
  replyToMessageId: null,
  replyQuote: null,
  replyQuotes: null,
  blocks: [{ kind: "text", text: "Verify only" }],
  createdAt: new Date(),
};
const event = {
  seq: 5,
  spaceId: scope.space,
  threadId: scope.thread,
  botId: scope.bot,
  type: "thread.message.created",
  payload: {
    messageId: message.id,
    author: { id: scope.subject },
    role: message.role,
    seq: 0,
    blocks: message.blocks,
  },
};
let allowed = true,
  retained = true,
  gap = false, grant = null, edits = false,
  reads = 0;
// Simulate a cold Rakazo thread context on every transaction. A scoped
// Thread result populates it before encrypted Message blocks can be read.
let threadContext;
const tx = {
  thread: {
    async findFirst({where,select}) {
      assert.deepEqual(where,{id:scope.thread,spaceId:scope.space,groupId:scope.group});
      assert.deepEqual(select,{nextEventSeq:true});
      threadContext = where.id;
      return {nextEventSeq:9};
    }
  },
  message: {
    async findFirst({ where, select }) {
      assert.ok([scope.parent, scope.reply].includes(where.id));
      assert.equal(
        where.replyToMessageId,
        where.id === scope.reply ? scope.parent : null,
      );
      assert.equal(where.threadId, scope.thread);
      assert.equal(where.authorUserId, scope.subject);
      assert.equal(where.thread.spaceId, scope.space);
      assert.equal(where.thread.groupId, scope.group);
      assert.equal(where.thread.group.members.some.botId, scope.bot);
      assert.ok(select.clientNonce && !select.toolHistory);
      assert.equal(threadContext, where.threadId);
      reads++;
      return where.id === scope.reply
        ? {
            ...message,
            id: scope.reply,
            seq: 1,
            replyToMessageId: scope.parent,
            clientNonce: "54ce24bd-7208-42ce-a02b-ed7fbce2fcb8",
          }
        : message;
    },
  },
  event: {
    async count({where}) {
      assert.deepEqual(where,{threadId:scope.thread,spaceId:scope.space,seq:{gte:5,lt:9}});
      return gap ? 3 : 4;
    },
    async findMany({ where, take }) {
      if (where.payload.equals === scope.reply)
        return [
          {
            ...event,
            seq: 7,
            payload: {
              ...event.payload,
              seq: 1,
              replyToMessageId: scope.parent,
              messageId: scope.reply,
            },
          },
        ];
      assert.deepEqual(where.payload, {
        path: ["messageId"],
        equals: scope.parent,
      });
      assert.equal(where.threadId, scope.thread);
      assert.equal(take, 2);
      return edits
        ? [event, { ...event, type: "thread.message.updated" }]
        : [event];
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
const authorize = async (transaction, request) => {
  assert.equal(transaction, tx);
  assert.deepEqual(request, scope);
  return { authorized: allowed, historyComplete: retained, apiGrants: grant ? [grant] : [] };
};
const { thread, subject, ...locator } = scope;
const binding = {
  thread: {
    async findUnique({ where, select }) {
      assert.equal(where.groupId, scope.group);
      if (where.spaceId !== scope.space) return null;
      assert.deepEqual(select, { id: true, spaceId: true });
      return { id: thread, spaceId: scope.space };
    },
  },
};
assert.deepEqual(await resolveScope(binding, locator, subject), scope);
await assert.rejects(
  resolveScope(binding, { ...locator, space: "elsewhere" }, subject),
);
await assert.rejects(resolveScope(binding, locator, null));
await assert.rejects(
  resolveScope(binding, { ...locator, thread: "override" }, subject),
);
const dir = mkdtempSync(join(tmpdir(), "zr-"));
const provider = join(dir, "host.sock"),
  config = join(dir, "config.json");
process.umask(0o077);
const server = await startProvider(provider, scope, client, authorize);
const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const key = join(dir, "fixture.key");
writeFileSync(
  key,
  Buffer.from(privateKey.export({ format: "jwk" }).d, "base64url"),
);
const source = Buffer.from(
  publicKey.export({ format: "jwk" }).x,
  "base64url",
).toString("hex");
async function inspect(change = {}, op = "parent") {
  writeFileSync(
    config,
    JSON.stringify({
      scope: { ...scope, ...change },
      provider,
      key,
      source,
      expectedText: "Verify only",
    }),
  );
  const proc = spawn(".venv/bin/python", ["-IB", "ztatement/source/source_reader.py", config]);
  let out = "";
  proc.stdout.on("data", (data) => {
    out += data;
  });
  proc.stdin.end(JSON.stringify({ op }) + "\n");
  const [code] = await once(proc, "close");
  assert.equal(code, 0);
  return JSON.parse(out);
}
try {
  assert.equal((await inspect()).matched, true);
  for (const key of Object.keys(scope))
    assert.equal(
      (await inspect({ [key]: "other" })).error,
      "UNAVAILABLE_OR_DENIED",
    );
  assert.ok((await inspect({ group: undefined })).error);
  allowed = false;
  assert.ok((await inspect()).error);
  allowed = true;
  retained = false;
  assert.ok((await inspect()).error);
  assert.equal(reads, 1);
  retained = true;
  edits = true;
  assert.ok((await inspect()).error);
  assert.equal(reads, 2);
  edits = false;
  const result = await inspect({}, "proofs");
  assert.equal(result.source.body.context.replyTo, scope.parent);
  assert.equal(result.parent.body.id, scope.parent);
  assert.equal(reads, 4);
  gap=true;
  assert.ok((await inspect()).error);
  assert.ok((await inspect({}, "proofs")).error);
  gap=false;
  const nonce=message.clientNonce;
  message.clientNonce="api:"+nonce;
  assert.ok((await inspect()).error);
  grant={scope, messageId:scope.parent, nonce:message.clientNonce, active:true};
  const api=await inspect({}, "proofs");
  assert.equal(api.parent.body.context.origin,"api-authorized");
  assert.equal(api.source.body.context.origin,"account-only");
  assert.notEqual(api.source.body.context.parentDigest,result.source.body.context.parentDigest);
  for (const patch of [{active:false},{messageId:scope.reply},{nonce},{scope:{...scope,subject:"other"}}]) {
    const saved=grant;
    grant={...saved,...patch};
    assert.ok((await inspect()).error);
    grant=saved;
  }
  console.log("PASS event continuity and explicit scoped API grant, withdrawal, wrong account, nonce and message");
  console.log(
    "PASS Node host to Python reader: scope, access, lifetime history, edit, parent and direct reply",
  );
} finally {
  server.close();
  rmSync(dir, { recursive: true, force: true });
}
