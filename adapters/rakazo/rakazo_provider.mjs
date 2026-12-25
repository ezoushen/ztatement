// Host side only. The client must enforce read-only access, row scope and content decoding.
import { AsyncLocalStorage } from "node:async_hooks";
import { createHash } from "node:crypto";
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

// A null group selects the account's direct thread with the bot. Rakazo keeps the shared thread
// for conversationMode "shared" and a member thread for "private"; a switch leaves both rows, so
// binding picks by the bot's current mode. Reads within a bound thread accept either shape.
function threadWhere({ space, group, bot, subject }, mode) {
  const active = { spaceId: space, archivedAt: null };
  if (group !== null)
    return {
      groupId: group,
      spaceId: space,
      group: {
        spaceId: space,
        archivedAt: null,
        members: { some: { botId: bot, bot: active } },
      },
    };
  const shared = { botId: bot, bot: active, memberUserId: null, memberBotId: null };
  const member = { botId: null, memberBotId: bot, memberBot: active, memberUserId: subject };
  const direct = {
    spaceId: space,
    groupId: null,
    helperBotId: null,
    externalConversationId: null,
  };
  if (mode === undefined) return { ...direct, OR: [shared, member] };
  return { ...direct, ...(mode === "private" ? member : shared) };
}

async function readRecord(tx, scope, id, author) {
  const { space, thread } = scope;
  const message = await tx.message.findFirst({
    where: { id, threadId: thread, ...author, thread: threadWhere(scope) },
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

// The code a lookup may answer with, instead of a closed socket. It names no record.
class Refusal extends Error {}

// A card asked as a question: Rakazo writes the picked option into the card itself and adds one
// updated event. Neither names the person, so the account is the run's user, the only one Rakazo
// lets answer. The answer is identified by its event, never by a message id.
const CHOICE = "choice_";
async function readChoice(tx, scope, id, end) {
  const { space, thread, bot, subject } = scope;
  const found = await tx.message.findFirst({
    where: {
      id,
      threadId: thread,
      role: "bot",
      botId: bot,
      authorUserId: null,
      replyToMessageId: null,
      thread: threadWhere(scope),
    },
    select: { ...select, runId: true },
  });
  if (!found?.runId) throw new Error("Missing row");
  const { runId, ...message } = found;
  const history = await tx.event.findMany({
    where: {
      threadId: thread,
      spaceId: space,
      type: { startsWith: "thread.message." },
      payload: { path: ["messageId"], equals: id },
    },
    select: {
      id: true,
      spaceId: true,
      threadId: true,
      botId: true,
      seq: true,
      type: true,
      payload: true,
      createdAt: true,
    },
    orderBy: { seq: "asc" },
    take: 3,
  });
  const [created, picked] = history;
  if (created?.type !== "thread.message.created") throw new Error("Ambiguous history");
  if (history.length === 1) throw new Refusal("no_reply");
  if (history.length !== 2 || picked.type !== "thread.message.updated")
    throw new Error("Ambiguous history");
  if (!(Number.isSafeInteger(picked.seq) && picked.seq > created.seq && picked.seq < end))
    throw new Error("Invalid event range");
  const run = await tx.run.findFirst({
    where: { id: runId, spaceId: space, threadId: thread, botId: bot },
    select: { userId: true },
  });
  if (run?.userId !== subject) throw new Error("Not the account's run");
  // A typed or spoken answer adds a message of the same run before the update.
  const said = await tx.event.count({
    where: {
      threadId: thread,
      spaceId: space,
      runId,
      type: "thread.message.created",
      seq: { gt: created.seq, lt: picked.seq },
    },
  });
  if (said !== 0) throw new Error("Not a picked option");
  return [
    { message, history: [created], active: true, complete: true },
    { choice: { id: picked.id, account: run.userId, event: picked } },
  ];
}

// Read the scoped Thread before encrypted messages. Rakazo uses the Thread
// result to populate its parent context, which can expire between requests.
async function threadEnd(tx, { space, group, thread }) {
  // The id is unique. Prisma only accepts a null DM groupId in a filter.
  const head = await tx.thread.findFirst({
    where: { id: thread, spaceId: space, groupId: group },
    select: { nextEventSeq: true },
  });
  if (!Number.isSafeInteger(head?.nextEventSeq)) throw new Error("Invalid thread head");
  return head.nextEventSeq;
}

// grantScope is what the host's API grant must name for an api:-marked message.
async function checkRecords(tx, scope, grantScope, access, records, end, card = false) {
  const { space, thread } = scope;
  const start = records[0].history[0].seq;
  if (!Number.isSafeInteger(start) || start < 0 ||
      end <= start ||
      (records.length === 2 && !(Number.isSafeInteger(records[1].history[0].seq) &&
        records[1].history[0].seq > start && records[1].history[0].seq < end)))
    throw new Error("Invalid event range");
  const range = { threadId: thread, spaceId: space, seq: { gte: start, lt: end } };
  if (card) {
    // Rakazo removes progress and thinking events at run completion. Their
    // sequence numbers stay allocated. Only rely on retained message history
    // inside the shortest supported chat retention period (one whole day).
    const created = records[0].message.createdAt.getTime();
    if (!(created > Date.now() - 86_400_000)) throw new Error("Card outside retention");
    const invalidations = await tx.event.count({
      where: { ...range, type: { in: ["thread.cleared", "thread.message.deleted"] } },
    });
    if (invalidations !== 0) throw new Error("Card history invalidated");
  } else {
    const count = await tx.event.count({ where: range });
    if (count !== end - start) throw new Error("Event gap");
  }
  for (const record of records) {
    const { id, clientNonce } = record.message;
    if (!clientNonce?.startsWith("api:")) continue;
    const expected = { scope: grantScope, messageId: id, nonce: clientNonce, active: true };
    if (!Array.isArray(access.apiGrants) ||
        !access.apiGrants.some((grant) => isDeepStrictEqual(grant, expected)))
      throw new Error("No matching API delegation");
    record.apiAuthorized = true;
  }
}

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
  const read = (tx, id, parentId) =>
    readRecord(tx, scope, id, {
      authorUserId: subject,
      role: "user",
      botId: null,
      replyToMessageId: parentId,
    });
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
        const end = await threadEnd(tx, scope);
        const records = [await read(tx, parent, null)];
        if (mode === "reply") records.push(await read(tx, reply, parent));
        await checkRecords(tx, scope, scope, access, records, end);
        return { challenge, records };
      },
      { isolationLevel: "RepeatableRead", timeout: 1100, maxWait: 150 },
    );
  }
  return serve(respond);
}

function serve(respond) {
  // Socket callbacks run outside the tenant context the provider was started in. Rakazo's pool
  // applies the settings of the context that checks the connection out, so bind it here.
  const handle = AsyncLocalStorage.bind(respond);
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
        const result = await handle(JSON.parse(input));
        socket.end(JSON.stringify(result) + "\n");
      } catch (error) {
        if (!(error instanceof Refusal)) return socket.destroy();
        const { challenge } = JSON.parse(input);
        socket.end(JSON.stringify({ challenge, refused: error.message }) + "\n");
      }
    });
  };
}

const ID = /^[A-Za-z0-9_-]{1,192}$/;
const LOOKUP_LIMIT = 200;

// SHA-256 of the card text in a message's only block, or null for any other block shape. Rakazo
// limits a question to 240 characters, so a card asked as a question holds its text in the detail.
function cardDigest(blocks) {
  if (!Array.isArray(blocks) || blocks.length !== 1) return null;
  const [block] = blocks;
  const text = { text: block?.text, ask: block?.detail }[block?.kind];
  if (typeof text !== "string") return null;
  return createHash("sha256").update(text, "utf8").digest("hex");
}

// Card mode: one long-lived host process, scoped to one thread, bot and account. The thread is a group
// with the bot as member, or (group null) the account's direct thread with the bot. A lookup finds the
// bot's root card by its text and the first direct reply to it; a re-read names that card and reply.
export async function resolveCardScope(client, locator, subject) {
  const { space, group, bot } = locator;
  if (
    !isDeepStrictEqual(locator, { space, group, bot }) ||
    ![space, bot, subject].every((v) => typeof v === "string" && ID.test(v)) ||
    !(group === null || (typeof group === "string" && ID.test(group)))
  ) {
    throw new Error("Incomplete card binding");
  }
  let mode;
  if (group === null) {
    const owner = await client.bot.findFirst({
      where: { id: bot, spaceId: space, archivedAt: null },
      select: { conversationMode: true },
    });
    if (!owner) throw new Error("Bot unavailable");
    // Rakazo treats any mode other than "private" as shared.
    mode = owner.conversationMode === "private" ? "private" : "shared";
  }
  const threads = await client.thread.findMany({
    where: { ...threadWhere({ space, group, bot, subject }, mode), spaceId: space },
    select: { id: true, spaceId: true },
    take: 2,
  });
  if (threads.length !== 1 || !threads[0].id || threads[0].spaceId !== space)
    throw new Error("Thread unavailable");
  return Object.freeze({ space, group, bot, subject, thread: threads[0].id });
}

export function createCardProvider(pins, client, authorize) {
  const scope = Object.freeze({ ...pins });
  const { space, group, thread, bot, subject } = scope;
  if (
    !isDeepStrictEqual(scope, { space, group, thread, bot, subject }) ||
    ![space, thread, bot, subject].every((v) => typeof v === "string" && v.length) ||
    !(group === null || (typeof group === "string" && group.length))
  ) {
    throw new Error("Incomplete source scope");
  }
  // "card" re-reads one known card and reply. "lookup" finds the bot's root card in a time window
  // by its text digest and takes the first direct reply to it, whoever wrote it: only that one counts.
  // A card asked as a question takes the picked option instead.
  async function respond(query) {
    const { challenge, mode, locator } = query;
    if (
      !isDeepStrictEqual(query, { challenge, mode, scope, locator }) ||
      typeof challenge !== "string" ||
      !/^[0-9a-f]{64}$/.test(challenge)
    )
      throw new Error("Invalid scope");
    let target;
    if (mode === "card") {
      const { parent, reply } = locator ?? {};
      if (
        !isDeepStrictEqual(locator, { parent, reply }) ||
        ![parent, reply].every((v) => typeof v === "string" && ID.test(v)) ||
        parent === reply
      )
        throw new Error("Invalid scope");
      target = Object.freeze({ ...scope, parent, reply });
    } else if (mode === "lookup") {
      const { digest, after, before } = locator ?? {};
      if (
        !isDeepStrictEqual(locator, { digest, after, before }) ||
        typeof digest !== "string" ||
        !/^[0-9a-f]{64}$/.test(digest) ||
        !Number.isSafeInteger(after) ||
        !Number.isSafeInteger(before) ||
        !(after > 0 && after < before && before <= after + 3600)
      )
        throw new Error("Invalid scope");
      target = Object.freeze({ ...scope, digest, after, before });
    } else throw new Error("Invalid scope");
    return client.$transaction(
      async (tx) => {
        const access = await authorize(tx, target, mode);
        if (access.authorized !== true || access.historyComplete !== true)
          throw new Error("Denied");
        const end = await threadEnd(tx, scope);
        let { parent, reply } = target;
        let choice = mode === "card" && reply.startsWith(CHOICE);
        if (mode === "lookup") {
          const candidates = await tx.message.findMany({
            where: {
              threadId: thread,
              role: "bot",
              botId: bot,
              authorUserId: null,
              replyToMessageId: null,
              createdAt: {
                gte: new Date(target.after * 1000),
                lt: new Date(target.before * 1000),
              },
              thread: threadWhere(scope),
            },
            select: { id: true, blocks: true },
            orderBy: { seq: "asc" },
            take: LOOKUP_LIMIT + 1,
          });
          if (candidates.length > LOOKUP_LIMIT) throw new Error("Too many bot messages");
          const cards = candidates.filter((m) => cardDigest(m.blocks) === target.digest);
          if (cards.length === 0) throw new Refusal("no_card");
          if (cards.length !== 1) throw new Error("No single card");
          parent = cards[0].id;
          choice = cards[0].blocks[0].kind === "ask";
        }
        if (choice) {
          const records = await readChoice(tx, scope, parent, end);
          const id = CHOICE + records[1].choice.id;
          if (mode === "card" && id !== reply) throw new Error("Another answer");
          const [card] = records;
          await checkRecords(tx, scope, { ...scope, parent, reply: id }, access, [card], end, true);
          return { challenge, records };
        }
        if (mode === "lookup") {
          const first = await tx.message.findFirst({
            where: { threadId: thread, replyToMessageId: parent, thread: threadWhere(scope) },
            orderBy: { seq: "asc" },
            select: { id: true },
          });
          if (!first) throw new Refusal("no_reply");
          reply = first.id;
        }
        const records = [
          await readRecord(tx, scope, parent, {
            authorUserId: null,
            role: "bot",
            botId: bot,
            replyToMessageId: null,
          }),
          await readRecord(tx, scope, reply, {
            authorUserId: subject,
            role: "user",
            botId: null,
            replyToMessageId: parent,
          }),
        ];
        await checkRecords(tx, scope, { ...scope, parent, reply }, access, records, end, true);
        return { challenge, records };
      },
      { isolationLevel: "RepeatableRead", timeout: 1100, maxWait: 150 },
    );
  }
  return serve(respond);
}

// Launch only in a dedicated process with a host-owned, message- or card-scoped binding.
export async function startProvider(path, scope, client, authorize, create = createProvider) {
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
  // Capture the tenant context at listen time; connection callbacks run later.
  const open = AsyncLocalStorage.bind(() => create(scope, client, authorize));
  const server = createServer((socket) => open()(socket));
  server.maxConnections = 2;
  server.listen(path);
  await once(server, "listening");
  return server;
}
