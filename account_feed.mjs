// Host-only entry. The authenticated client is never available to a bot or MCP caller.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { isAbsolute } from "node:path";

export async function followAccount(client, python, config) {
  if (!isAbsolute(config) || !isAbsolute(python)) throw Error("Absolute paths required");
  const { group, thread, space, subject } = JSON.parse(readFileSync(config, "utf8"));
  const head = await client.threads.head({groupId: group});
  if (head.threadId !== thread) throw Error("Group binding changed");
  const child = spawn(python, ["-IB", fileURLToPath(new URL("./observations.py", import.meta.url)), config],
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
    const cursor = await ack();
    const stream = await client.threads.subscribe({groupId: group, cursor});
    for await (const frame of stream) {
      const {spaceId, threadId, seq, type, createdAt, payload} = frame;
      if (spaceId !== space || threadId !== thread) throw Error("Scope mismatch");
      if (type === "heartbeat") continue;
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
      if (await ack() < seq) throw Error("Uncommitted event");
    }
  } finally {
    child.stdin.end();
    if (await closed !== 0) throw Error("Collector stopped");
  }
}
