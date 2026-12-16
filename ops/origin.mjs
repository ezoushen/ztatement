// Entrypoint for the authorization boundary on the Rakazo host. No external
// listener, general DATABASE_URL, account sessions, or command-line credentials.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { authority, nativeDb, startOrigin } from "../adapters/rakazo/group_origin.mjs";

const { space } = JSON.parse(readFileSync(new URL("./site.json", import.meta.url)));
const reader = "ztatement_reader";
const root = "/run/rakazo-ztatement";
const socket = "/run/ztatement/space-provider.sock";

async function main() {
  assert(process.getuid() !== 0 && process.argv.length === 2);
  process.umask(0o077);
  const authorization = authority(root + "/grant.json", 0, space, reader);
  const native = await nativeDb("/app/packages/db");
  assert(
    !process.env.DATABASE_URL &&
      !process.env.ENCRYPTION_MASTER_KEYS &&
      !process.env.ENCRYPTION_KEY,
  );
  const { reader: connection, key } = JSON.parse(readFileSync(0, "utf8"));
  const stop = await startOrigin({
    native,
    authorization,
    connection,
    socket,
    key,
  });
  process.once("SIGTERM", async () => {
    await stop();
    process.exit(0);
  });
  console.log("ready");
}
main().catch(() => {
  console.error("Rakazo origin unavailable");
  process.exit(1);
});
