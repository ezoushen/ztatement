// Runs in the Rakazo trust domain, like the Space origin, for one card bot's direct thread with the
// owner. It reads with the dedicated login and a delegated Space key under a card-authorization grant.
import assert from "node:assert/strict";
import { delegatedReader } from "./group_origin.mjs";
import { permittedRead } from "./group_source.mjs";
import { createCardProvider, resolveCardScope, startProvider } from "./rakazo_provider.mjs";

export const PURPOSE = "card-authorization";

// The provider calls this first in each REPEATABLE READ transaction. It checks the grant, the
// bound scope and the login's read-only, row-secured access. The provider checks the event range
// itself. The dedicated login cannot read API delegations, so a reply sent through the API never
// counts.
export function cardAuthorize({ grant, check }, scope) {
  const { space, subject, reader } = grant;
  return async (tx, target, mode) => {
    check();
    assert(mode === "card" || mode === "lookup");
    assert(
      target.space === space &&
        target.subject === subject &&
        target.group === null &&
        target.bot === scope.bot &&
        target.thread === scope.thread,
    );
    await permittedRead(tx, { space, subject, reader, runs: true });
    check();
    return { authorized: true, historyComplete: true, apiGrants: [] };
  };
}

export async function startCardOrigin({ native, authorization, connection, key, socket, bot }) {
  const { grant, check } = authorization;
  const { space, subject, reader } = grant;
  assert(grant.purpose === PURPOSE && !Object.hasOwn(grant, "directFrom"));
  check();
  const url = new URL(connection);
  assert(["postgres:", "postgresql:"].includes(url.protocol) && url.username === reader);
  assert(!url.search && !url.hash);
  const client = native.createDb(connection, {
    applicationName: "ztatement-card-origin",
    poolMax: 2,
    encryptContent: true,
    keyProvider: delegatedReader(native, authorization, key),
  });
  const disconnect = async () => {
    await client.prisma.$disconnect();
    await client.pool.end();
  };
  try {
    const server = await native.runAsTenant({ spaceId: space, userId: subject }, async () => {
      // Bind the thread once, under the same checks as every later read.
      const scope = await client.prisma.$transaction(
        async (tx) => {
          await permittedRead(tx, { space, subject, reader, runs: true });
          return resolveCardScope(tx, { space, group: null, bot }, subject);
        },
        { isolationLevel: "RepeatableRead" },
      );
      check();
      return startProvider(
        socket,
        scope,
        client.prisma,
        cardAuthorize(authorization, scope),
        createCardProvider,
      );
    });
    return async () => {
      await new Promise((resolve) => server.close(resolve));
      await disconnect();
    };
  } catch (error) {
    await disconnect();
    throw error;
  }
}
