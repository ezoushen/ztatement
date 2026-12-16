// Only run with the disposable database created by probe_prisma.py.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { authority, nativeDb, startOrigin } from "../../adapters/rakazo/group_origin.mjs";
const { reader, key } = JSON.parse(readFileSync(0, "utf8"));
assert(
  /^postgres:\/\/fixture_reader:[a-f0-9]{64}@127\.0\.0\.1:[0-9]+\/postgres$/.test(
    reader,
  ),
);
assert(/^[a-f0-9]{64}$/.test(key));
const authorization = authority(
  resolve("grant.json"),
  process.getuid(),
  "s",
  "fixture_reader",
);
const native = await nativeDb(process.argv[2]);
const close = await startOrigin({
  native,
  authorization,
  connection: reader,
  socket: resolve("fixture.sock"),
  key,
});
process.once("SIGTERM", async () => {
  await close();
  process.exit(0);
});
console.log("ready");
