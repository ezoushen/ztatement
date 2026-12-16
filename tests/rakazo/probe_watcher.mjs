// Use only synthetic DB results. No account, network or production message reads.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
const root = process.argv[2];
async function pinned(file) {
  const path = resolve(root, file);
  assert.ok(
    readFileSync(path).equals(
      execFileSync("git", ["-C", root, "show", "4288e398:" + file]),
    ),
  );
  return import(path);
}
const { notifyCommittedEvent } = await pinned(
  "packages/db/src/threads/event-stream.ts",
);
const { readHistory } = await pinned(
  "packages/db/src/history/history-retrieval.ts",
);
const { parsePluginDirectory } = await pinned(
  "packages/adapters/src/integrations/plugin-connectors.ts",
);
const files = [".grok-plugin/plugin.json", "skills/ztatement/SKILL.md"].map(
  (path) => ({
    path,
    content: readFileSync(new URL("../../plugin/" + path, import.meta.url), "utf8"),
  }),
);
const plugin = parsePluginDirectory({ files, resolvedSha: "a".repeat(40) });
assert.equal(plugin.format, "grok");
assert.deepEqual(
  plugin.skills.map((s) => s.name),
  ["ztatement"],
);
assert.deepEqual(plugin.mcpServers, []);
const notices = [];
await notifyCommittedEvent(
  {},
  { publish: async (topic, data) => notices.push([topic, JSON.parse(data)]) },
  "thread-1",
  8,
);
assert.deepEqual(notices, [["thread:thread-1", { cursor: 8 }]]);
async function page(authorUserId, text, replyToMessageId = null) {
  const row = {
    id: "msg-1",
    seq: 1,
    role: "user",
    blocks: [{ kind: "text", text }],
    createdAt: new Date(0),
    runId: null,
    groupId: "group-1",
    replyToMessageId,
    authorUserId,
  };
  const db = {
    $queryRaw: async () => [row],
    run: { findMany: async () => [] },
    artifact: { findMany: async () => [] },
  };
  return readHistory(
    db,
    { spaceId: "workspace-1", threadId: "thread-1", botId: "bot-1" },
    { messageId: row.id },
  );
}
const hash = (s) => createHash("sha256").update(s).digest("hex");
const text = "both of you?";
const history = await page("user-1", text);
assert.equal(history.untrusted, true);
assert.deepEqual(history, await page("other", text));
assert.notEqual(history.snapshots[0].version, hash(text));
assert.equal(
  (await page("user-1", "x".repeat(3000))).messages[0].truncated,
  true,
);
const msg = history.messages[0];
assert.equal(msg.text, text);
assert.equal(msg.truncated, false);
assert.equal(
  (await page("user-1", text, "parent")).messages[0].replyToMessageId,
  "parent",
);
console.log(
  JSON.stringify({
    messageId: msg.messageId,
    replyTo: msg.replyToMessageId ?? "",
    textSha256: hash(msg.text),
  }),
);
for (const dir of ["hooks", "automations"]) {
  const parsed = parsePluginDirectory({
    files: [...files, { path: dir + "/events.json", content: "{}" }],
    resolvedSha: "a".repeat(40),
  });
  assert.ok(
    parsed.skipped.some(
      (entry) => entry.name === dir + "/" && entry.kind === "editor_only",
    ),
  );
}
