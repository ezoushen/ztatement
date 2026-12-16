// Host side only. The client must enforce read-only access, row scope and content decoding.
import { createServer } from "node:net";
import { lstatSync } from "node:fs";
import { dirname, isAbsolute } from "node:path";
import { once } from "node:events";
import { isDeepStrictEqual } from "node:util";

const select = {
  id: true,
  threadId: true,
  seq: true,
  role: true,
  blocks: true,
  botId: true,
  authorUserId: true,
  clientNonce: true,
  replyToMessageId: true,
  replyQuote: true,
  replyQuotes: true,
  createdAt: true,
};

// Only the authenticated host can supply subject. Never infer it from a message.
export async function resolveScope(client, locator, subject) {
  const { space, group, bot, parent, reply } = locator;
  if (
    !isDeepStrictEqual(locator, { space, group, bot, parent, reply }) ||
    ![space, group, bot, parent, subject].every(
      (v) => typeof v === "string" && /^[A-Za-z0-9_-]{1,192}$/.test(v),
    )
  ) {
    throw new Error("Incomplete group binding");
  }
  const thread = await client.thread.findUnique({
    where: { groupId: group, spaceId: space },
    select: { id: true, spaceId: true },
  });
  if (!thread?.id || thread.spaceId !== space)
    throw new Error("Group unavailable");
  return Object.freeze({
    space,
    group,
    bot,
    parent,
    reply,
    subject,
    thread: thread.id,
  });
}

export function createProvider(pins, client, authorize) {
  const scope = Object.freeze({ ...pins });
  const { space, group, thread, bot, parent, reply, subject } = scope;
  if (
    ![space, group, thread, bot, parent, subject].every(
      (v) => typeof v === "string" && v.length,
    ) ||
    !(
      reply === null ||
      (typeof reply === "string" && reply.length && reply !== parent)
    )
  ) {
    throw new Error("Incomplete source scope");
  }
  async function read(tx, id, parentId) {
    const message = await tx.message.findFirst({
      where: {
        id,
        threadId: thread,
        authorUserId: subject,
        role: "user",
        botId: null,
        replyToMessageId: parentId,
        thread: {
          groupId: group,
          spaceId: space,
          group: {
            spaceId: space,
            archivedAt: null,
            members: {
              some: { botId: bot, bot: { spaceId: space, archivedAt: null } },
            },
          },
        },
      },
      select,
    });
    if (!message) throw new Error("Missing row");
    // Do not filter by bot: an edit routed to a different bot must also deny.
    const history = await tx.event.findMany({
      where: {
        threadId: thread,
        spaceId: space,
        type: { startsWith: "thread.message." },
        payload: { path: ["messageId"], equals: id },
      },
      select: {
        spaceId: true,
        threadId: true,
        botId: true,
        seq: true,
        type: true,
        payload: true,
      },
      take: 2,
    });
    if (history.length !== 1 || history[0].type !== "thread.message.created") {
      throw new Error("Ambiguous history");
    }
    return { message, history, active: true, complete: true };
  }
  async function respond(query) {
    const { challenge, mode } = query;
    if (
      !isDeepStrictEqual(query, { challenge, mode, scope }) ||
      typeof challenge !== "string" ||
      !/^[0-9a-f]{64}$/.test(challenge) ||
      !(mode === "parent" || (mode === "reply" && reply))
    )
      throw new Error("Invalid scope");
    return client.$transaction(
      async (tx) => {
        const access = await authorize(tx, scope, mode);
        if (access.authorized !== true || access.historyComplete !== true)
          throw new Error("Denied");
        const records = [await read(tx, parent, null)];
        if (mode === "reply") records.push(await read(tx, reply, parent));
        // Event.seq is unique per thread and allocated from nextEventSeq.
        // Count metadata only, without fetching unrelated event payloads.
        const start = records[0].history[0].seq;
        const head = await tx.thread.findUnique({
          where: { id: thread, spaceId: space, groupId: group },
          select: { nextEventSeq: true },
        });
        const end = head?.nextEventSeq;
        if (!Number.isSafeInteger(start) || start < 0 ||
            !Number.isSafeInteger(end) || end <= start ||
            (records.length === 2 && !(Number.isSafeInteger(records[1].history[0].seq) &&
              records[1].history[0].seq > start && records[1].history[0].seq < end)))
          throw new Error("Invalid event range");
        const count = await tx.event.count({
          where: { threadId: thread, spaceId: space, seq: { gte: start, lt: end } },
        });
        if (count !== end - start) throw new Error("Event gap");
        for (const record of records) {
          const { id, clientNonce } = record.message;
          if (!clientNonce?.startsWith("api:")) continue;
          const expected = { scope, messageId: id, nonce: clientNonce, active: true };
          if (!Array.isArray(access.apiGrants) ||
              !access.apiGrants.some((grant) => isDeepStrictEqual(grant, expected)))
            throw new Error("No matching API delegation");
          record.apiAuthorized = true;
        }
        return { challenge, records };
      },
      { isolationLevel: "RepeatableRead", timeout: 1100, maxWait: 150 },
    );
  }
  return (socket) => {
    const timer = setTimeout(() => socket.destroy(), 1450);
    socket.on("close", () => clearTimeout(timer));
    socket.on("error", () => socket.destroy());
    let input = "";
    socket.setEncoding("utf8");
    socket.on("data", async (chunk) => {
      input += chunk;
      if (input.length > 2048) return socket.destroy();
      if (!input.includes("\n")) return;
      socket.pause();
      try {
        const result = await respond(JSON.parse(input));
        socket.end(JSON.stringify(result) + "\n");
      } catch {
        socket.destroy();
      }
    });
  };
}

// Launch only in a dedicated process with a host-owned, message-scoped binding.
export async function startProvider(path, scope, client, authorize) {
  const dir = lstatSync(dirname(path));
  if (
    !isAbsolute(path) ||
    !dir.isDirectory() ||
    dir.uid !== process.getuid() ||
    dir.mode & 0o077 ||
    (process.umask() & 0o077) !== 0o077
  ) {
    throw new Error("Private runtime directory and umask required");
  }
  const server = createServer(createProvider(scope, client, authorize));
  server.maxConnections = 2;
  server.listen(path);
  await once(server, "listening");
  return server;
}
