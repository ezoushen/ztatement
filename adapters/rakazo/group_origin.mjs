// Runs in the Rakazo trust domain. No database or key access in the Watcher.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  constants as flags,
  openSync,
  closeSync,
  fstatSync,
  readFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { listen } from "./group_port.mjs";
import { project, tenantSource } from "./group_source.mjs";

const { audience } = JSON.parse(readFileSync(new URL("../../ops/site.json", import.meta.url)));

// The authority is installed by the origin after account verification. The
// service cannot create or refresh it. Replacement requires a fresh process.
export function authority(path, owner, space, reader, purpose = "group-observation") {
  function read() {
    const fd = openSync(
      path,
      flags.O_RDONLY | flags.O_NOFOLLOW | flags.O_NONBLOCK,
    );
    try {
      const st = fstatSync(fd, { bigint: true });
      assert(
        st.isFile() &&
          st.uid === BigInt(owner) &&
          st.nlink === 1n &&
          !(st.mode & 0o027n),
      );
      assert(st.size > 0n && st.size <= 4096n);
      const raw = readFileSync(fd, "utf8");
      assert(BigInt(Buffer.byteLength(raw)) === st.size);
      return { raw, dev: st.dev, ino: st.ino, ctime: st.ctimeNs };
    } finally {
      closeSync(fd);
    }
  }
  const first = read();
  const grant = JSON.parse(first.raw);
  assert.deepEqual(Object.keys(grant).sort(), [
    "audience",
    ...(Object.hasOwn(grant, "directFrom") ? ["directFrom"] : []),
    "envelope",
    "expiresAt",
    "purpose",
    "reader",
    "space",
    "subject",
    "validFrom",
    "wrappedKey",
  ]);
  assert(grant.purpose === purpose && grant.audience === audience);
  // Only the Space observation grant has a supplemental direct-message start.
  assert(purpose === "group-observation" || !Object.hasOwn(grant, "directFrom"));
  assert(grant.space === space && grant.reader === reader);
  assert(
    typeof grant.envelope === "string" && /^[a-f0-9]{64}$/.test(grant.envelope),
  );
  assert(
    typeof grant.wrappedKey === "string" &&
      /^[A-Za-z0-9_-]{80}$/.test(grant.wrappedKey),
  );
  assert(
    typeof grant.subject === "string" &&
      /^[A-Za-z0-9_-]{1,192}$/.test(grant.subject),
  );
  assert(
    Number.isSafeInteger(grant.validFrom) &&
      grant.validFrom > 0 &&
      Number.isSafeInteger(grant.expiresAt),
  );
  if (Object.hasOwn(grant, "directFrom")) {
    assert(
      grant.expiresAt === 253402300799 &&
        Number.isSafeInteger(grant.directFrom) &&
        grant.directFrom > grant.validFrom &&
        grant.directFrom <= Math.floor(Date.now() / 1000),
    );
  }
  const check = () => {
    assert.deepEqual(read(), first);
    const now = Math.floor(Date.now() / 1000);
    assert(grant.validFrom <= now && now < grant.expiresAt);
  };
  check();
  return { grant: Object.freeze(grant), check };
}

export async function nativeDb(db) {
  const require = createRequire(join(db, "../..", "apps/api/package.json"));
  const { register } = await import(require.resolve("tsx/esm/api"));
  const release = register();
  try {
    const { createDb } = await import(join(db, "src/database/client.ts"));
    const { runAsTenant } = await import(
      join(db, "src/database/row-security.ts")
    );
    const { LocalKeyProvider } = await import(
      join(db, "src/encryption/content-keys.ts")
    );
    return { createDb, runAsTenant, LocalKeyProvider };
  } finally {
    release();
  }
}

export function envelopeId(record, context) {
  return createHash("sha256")
    .update(
      JSON.stringify([
        context.spaceId,
        context.version,
        record.masterKeyId,
        record.wrappedKey,
      ]),
    )
    .digest("hex");
}

// A separate, origin-issued envelope for a single Space key. No deployment
// master key or fallback to the application's default provider.
export function delegatedReader(native, { grant, check }, key) {
  assert(typeof key === "string" && /^[a-f0-9]{64}$/.test(key));
  const id = "ztatement-reader";
  const provider = new native.LocalKeyProvider([
    { id, key: Buffer.from(key, "hex") },
  ]);
  return {
    async unwrap(record, context) {
      check();
      assert(
        context.spaceId === grant.space &&
          Number.isSafeInteger(context.version) &&
          context.version > 0,
      );
      assert(envelopeId(record, context) === grant.envelope);
      const data = await provider.unwrap(
        { masterKeyId: id, wrappedKey: grant.wrappedKey },
        context,
      );
      check();
      return data;
    },
    async wrap() {
      assert.fail("reader cannot write");
    },
  };
}

export async function startOrigin({
  native,
  authorization,
  connection,
  key,
  socket,
}) {
  const { grant, check } = authorization;
  const { space, subject, reader, validFrom } = grant;
  check();
  const url = new URL(connection);
  assert(
    ["postgres:", "postgresql:"].includes(url.protocol) &&
      url.username === reader,
  );
  assert(!url.search && !url.hash);
  const client = native.createDb(connection, {
    applicationName: "ztatement-origin",
    poolMax: 2,
    encryptContent: true,
    keyProvider: delegatedReader(native, authorization, key),
  });
  const disconnect = async () => {
    await client.prisma.$disconnect();
    await client.pool.end();
  };
  try {
    const host = {
      db: client.prisma,
      space,
      subject,
      validFrom,
      directFrom: grant.directFrom,
      reader,
      check,
    };
    const server = await native.runAsTenant(
      { spaceId: space, userId: subject },
      async () => {
        await project(tenantSource(host), { op: "groups" });
        return listen(host, socket);
      },
    );
    return async () => {
      await new Promise((resolve) => server.close(resolve));
      await disconnect();
    };
  } catch (error) {
    await disconnect();
    throw error;
  }
}
