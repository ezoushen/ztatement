// Run via node --input-type=module in the read-only source release.
import assert from "node:assert/strict";
import { listen } from "./adapters/rakazo/group_port.mjs";
const space = "fixture",
  subject = "synthetic-owner",
  threadId = "t";
const blocks = [{ kind: "text", text: "fixture 自動驗證" }];
let cursor = -1;
const db = {
  $transaction: async (use, opts) => {
    assert.equal(opts.isolationLevel, "RepeatableRead");
    return use({
      $executeRaw: ([s]) => assert.equal(s, "SET TRANSACTION READ ONLY"),
      $queryRaw: ([s], ...args) => {
        if (s.includes("current_setting")) return [{ permitted: true }];
        assert.deepEqual(args, [
          space,
          threadId,
          cursor - 1,
          cursor,
          new Date(0),
          subject,
          32,
        ]);
        if (cursor === 2)
          setImmediate(() => {
            clearTimeout(stop);
            server.close();
          });
        return [
          {
            id: "e" + cursor,
            seq: cursor,
            type:
              cursor < 2 ? "thread.message.created" : "thread.message.updated",
            messageId: cursor === 1 ? "r" : "m",
            createdAt: new Date(),
          },
        ];
      },
      spaceMember: { findFirst: () => ({ spaceId: space, userId: subject }) },
      thread: {
        findMany: ({ where }) => {
          if (!where.id) cursor++;
          return [
            {
              id: threadId,
              spaceId: space,
              groupId: "g",
              externalConversationId: null,
              memberUserId: null,
              memberBotId: null,
              helperBotId: null,
              botId: null,
              createdAt: new Date(Date.now() - 3000),
              nextEventSeq: cursor + 1,
            },
          ];
        },
      },
      message: {
        findMany: () => [
          {
            threadId,
            id: cursor ? "r" : "m",
            authorUserId: subject,
            role: "user",
            botId: null,
            seq: 20 + cursor,
            blocks,
            replyToMessageId: cursor ? "m" : null,
            replyQuote: cursor ? blocks[0].text : null,
            replyQuotes: null,
          },
        ],
      },
      event: {
        findMany: () => [
          {
            id: "e" + cursor,
            seq: cursor,
            spaceId: space,
            threadId,
            createdAt: new Date(),
            type:
              cursor < 2 ? "thread.message.created" : "thread.message.updated",
            payload: {
              messageId: cursor === 1 ? "r" : "m",
              seq: 20 + cursor,
              author: { id: subject },
              role: "user",
              blocks,
              replyToMessageId: cursor === 1 ? "m" : null,
              replyQuote: cursor === 1 ? blocks[0].text : undefined,
              replyPreview:
                cursor === 1
                  ? { role: "user", text: blocks[0].text }
                  : undefined,
            },
          },
        ],
      },
    });
  },
};
const stop = setTimeout(() => process.exit(1), 30000);
const server = await listen({ db, space, subject }, "/fixture/source.sock");
console.log("ready");
