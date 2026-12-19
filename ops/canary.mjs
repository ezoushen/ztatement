// Entrypoint for the canary on the Rakazo host: the reference match in the api image an origin is
// about to use. The supervisor starts it with the Space origin's login. It prints "match", or
// "mismatch" with exit status 1 when the pinned root reads differently, or fails without either.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { CanaryMismatch, checkCanary } from "../adapters/rakazo/canary.mjs";
import { authority, nativeDb } from "../adapters/rakazo/group_origin.mjs";

const { space } = JSON.parse(readFileSync(new URL("./site.json", import.meta.url)));

async function main() {
  assert(process.getuid() !== 0 && process.argv.length === 2);
  process.umask(0o077);
  const authorization = authority(
    "/run/rakazo-ztatement/grant.json",
    0,
    space,
    "ztatement_reader",
  );
  const native = await nativeDb("/app/packages/db");
  assert(
    !process.env.DATABASE_URL &&
      !process.env.ENCRYPTION_MASTER_KEYS &&
      !process.env.ENCRYPTION_KEY,
  );
  const input = JSON.parse(readFileSync(0, "utf8"));
  assert.deepEqual(Object.keys(input).sort(), ["key", "pin", "reader"]);
  await checkCanary({
    native,
    authorization,
    connection: input.reader,
    key: input.key,
    pin: input.pin,
  });
  console.log("match");
}
main().catch((error) => {
  if (error instanceof CanaryMismatch) {
    process.stdout.write("mismatch\n", () => process.exit(1));
    return;
  }
  console.error("Rakazo canary unavailable");
  process.exit(1);
});
