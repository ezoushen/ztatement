// Host-only entry. The authenticated client is never available to a bot or MCP caller.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { isAbsolute } from "node:path";

export async function checkAccount(client, { group, thread, space, subject, collector }) {
  if (![group, thread, space, subject, collector].every(
    id => typeof id === "string" && /^[A-Za-z0-9_-]{1,192}$/.test(id)
  )) throw Error("Incomplete account binding");
  const me = await client.me();
  if (!collector || collector === subject || me.userId !== collector ||
      me.spaceId !== space || me.isAdmin !== false || me.isDeploymentOwner !== false)
    throw Error("Collector identity mismatch");
  const head = await client.threads.head({groupId: group});
  if (head.threadId !== thread || !Number.isSafeInteger(head.cursor) || head.cursor < -1) throw Error("Group binding changed");
  return head.cursor;
}

export async function followAccount(client, python, config) {
  if (!isAbsolute(config) || !isAbsolute(python)) throw Error("Absolute paths required");
  const binding = JSON.parse(readFileSync(config, "utf8"));
  const { group, thread, space, subject } = binding;
  const start = await checkAccount(client, binding);
  const child = spawn(python, ["-IB", fileURLToPath(new URL("../../ztatement/runtime/observations.py", import.meta.url)), config, String(start)],
    { stdio: ["pipe", "pipe", "ignore"], env: {} });
  const closed = new Promise(resolve => {
    child.once("error", () => resolve(-1));
    child.once("close", resolve);
  });
  child.stdin.on("error", () => child.kill());
  const lines = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
  async function ack() {
    const line = await lines.next();
    if (line.done || !/^(?:-1|[0-9]+)$/.test(line.value)) throw Error("Collector unavailable");
    return Number(line.value);
  }
  try {
    let cursor = await ack();
    if (cursor > start) throw Error("Group cursor moved backwards");
    const stream = await client.threads.subscribe({groupId: group, cursor});
    for await (const frame of stream) {
      const {spaceId, threadId, seq, type, createdAt, payload} = frame;
      if (spaceId !== space || threadId !== thread) throw Error("Scope mismatch");
      if (type === "heartbeat") continue;
      if (!Number.isSafeInteger(seq) || seq < 0) throw Error("Unexpected sequence");
      if (seq <= cursor) continue;
      const event = {spaceId, threadId, seq, type, createdAt};
      if (type === "thread.message.created" && payload.role === "user" &&
          payload.author?.id === subject && payload.botId == null) {
        const {messageId, blocks, replyToMessageId, replyQuote, replyQuotes} = payload;
        event.payload = {messageId, blocks, replyToMessageId, replyQuote, replyQuotes,
          role:"user", author:{id:subject}};
      } else if (type.startsWith("thread.message.") && type !== "thread.message.created") {
        event.payload = {messageId:payload.messageId};
      } else if (type !== "thread.cleared") {
        event.type = "skip";
      }
      child.stdin.write(JSON.stringify(event)+"\n");
      cursor = await ack();
      if (cursor !== seq) throw Error("Uncommitted event");
    }
  } finally {
    child.stdin.end();
    if (await closed !== 0) throw Error("Collector stopped");
  }
}
