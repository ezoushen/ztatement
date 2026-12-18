// Entrypoint for the card provider on the Rakazo host. No external listener, general
// DATABASE_URL, account sessions, or command-line credentials. The reader login and the
// delegated key arrive on stdin; the bot comes from the card binding.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { PURPOSE, startCardOrigin } from "../adapters/rakazo/card_origin.mjs";
import { authority, nativeDb } from "../adapters/rakazo/group_origin.mjs";

const { space } = JSON.parse(readFileSync(new URL("./site.json", import.meta.url)));
const reader = "ztatement_card_reader";
const root = "/run/rakazo-ztatement-card";
const socket = "/run/ztatement-card/provider.sock";

async function main() {
  assert(process.getuid() !== 0 && process.argv.length === 2);
  process.umask(0o077);
  const authorization = authority(root + "/grant.json", 0, space, reader, PURPOSE);
  const { bot } = JSON.parse(readFileSync(root + "/binding.json", "utf8"));
  assert(typeof bot === "string" && /^[A-Za-z0-9_-]{1,192}$/.test(bot));
  const native = await nativeDb("/app/packages/db");
  assert(
    !process.env.DATABASE_URL &&
      !process.env.ENCRYPTION_MASTER_KEYS &&
      !process.env.ENCRYPTION_KEY,
  );
  const { reader: connection, key } = JSON.parse(readFileSync(0, "utf8"));
  const stop = await startCardOrigin({ native, authorization, connection, key, socket, bot });
  process.once("SIGTERM", async () => {
    await stop();
    process.exit(0);
  });
  console.log("ready");
}
main().catch(() => {
  console.error("Rakazo card origin unavailable");
  process.exit(1);
});
