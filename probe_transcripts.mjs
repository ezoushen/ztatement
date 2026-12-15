// Compare repository code against synthetic data only. No running worker or user history.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const [, , cm, rakazo] = process.argv;
async function pinned(root, revision, file) {
  const path = resolve(root, file);
  assert.ok(
    readFileSync(path).equals(
      execFileSync("git", ["-C", root, "show", revision + ":" + file]),
    ),
  );
  return import(path);
}
const cmFile = (file) =>
  pinned(
    cm,
    "60b1e47d91cd1b48f0b34e5ca4c0f83b659f4462",
    "src/services/" + file + ".ts",
  );
const piFile = (file) =>
  pinned(
    rakazo,
    "4288e398707f98bfbcfbc80370cf66c2c575569a",
    "packages/adapters/src/runtime/pi/" + file + ".ts",
  );
const { GROK_BOT_SCHEMA: schema } = await cmFile(
  "integrations/GrokBotInstaller",
);
const { matchesRule, resolveFields } = await cmFile("transcripts/field-utils");
const rule = schema.events.find((r) => r.action === "user_message");
function extract(entry) {
  if (matchesRule(entry, rule.match, schema))
    return resolveFields(rule.fields, entry, { watch: {}, schema });
}
const sample = {
  role: "user",
  message: { content: [{ text: "hello" }] },
  authorId: "owner",
  replyToMessageId: "parent",
};
assert.deepEqual(extract(sample), { prompt: "hello" });
assert.deepEqual(
  extract({ ...sample, authorId: "peer", replyToMessageId: "other" }),
  extract(sample),
);
console.log(
  "PASS Claude-Mem Grok user rule: identical prompt for distinct authors and parents",
);
const { toHistory } = await piFile("pi-runtime-history");
const { PiJsonlSessionRecorder, resolvePiSessionRoot } =
  await piFile("pi-session");
const root = mkdtempSync(join(tmpdir(), "ztatement-pi-"));
try {
  assert.equal(resolvePiSessionRoot(root, {}), undefined);
  const history = toHistory(
    [
      { id: "a", role: "user", speaker: "Person", content: "hello" },
      {
        id: "b",
        role: "assistant",
        speaker: "Other Bot",
        content: "bot reply",
      },
      { id: "c", role: "system", content: "expired" },
    ],
    "next",
    "d",
  );
  const recorder = new PiJsonlSessionRecorder(root);
  await recorder.start({
    userId: "owner",
    botId: "bot",
    threadId: "thread",
    runId: "run",
    provider: "synthetic",
    model: "demo",
    thinkingLevel: "off",
    systemPrompt: "synthetic system prompt",
    initialMessages: history,
  });
  const files = readdirSync(root, { recursive: true }).filter((f) =>
    f.endsWith(".jsonl"),
  );
  assert.equal(files.length, 1);
  const rows = readFileSync(join(root, files[0]), "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.equal(rows.filter(extract).length, 0);
  const messages = rows
    .flat()
    .filter((r) => r.type === "message")
    .map((r) => r.message);
  assert.deepEqual(
    messages.map((m) => m.role),
    ["user", "user", "user"],
  );
  assert.deepEqual(
    messages.map((m) => m.content),
    ["[Person]: hello", "[Other Bot]: bot reply", "System note: expired"],
  );
  assert.ok(messages.every((m) => !m.authorUserId && !m.replyToMessageId));
  console.log(
    "PASS Rakazo Pi: recording opt-in, Grok rule matches zero rows; human, peer bot and system all map to user",
  );
} finally {
  rmSync(root, { recursive: true, force: true });
}
