import { AsyncLocalStorage } from "node:async_hooks";
import { createServer } from "node:net";
import { dirname, isAbsolute } from "node:path";
import { chmod, lstat } from "node:fs/promises";
import assert from "node:assert/strict";
import { project, tenantSource } from "./group_source.mjs";

// The trusted host supplies the bound client and owns the private socket directory.
export async function listen(host, path) {
  assert(isAbsolute(path));
  const dir = await lstat(dirname(path));
  assert(
    dir.isDirectory() && dir.uid === process.getuid() && !(dir.mode & 0o027),
  );
  const source = tenantSource(host);
  // Socket callbacks run outside the host's tenant context.
  const read = AsyncLocalStorage.bind((request) => project(source, request));
  const server = createServer((socket) => {
    socket.setTimeout(15000, () => socket.destroy());
    socket.on("error", () => socket.destroy());
    let input = "";
    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      input += chunk;
      if (input.length > 2048) {
        socket.destroy();
        return;
      }
      if (!input.includes("\n")) return;
      socket.pause();
      Promise.resolve()
        .then(async () => {
          const q = JSON.parse(input);
          const output = JSON.stringify(await read(q)) + "\n";
          assert(Buffer.byteLength(output) <= 4 * 1024 * 1024);
          socket.end(output);
        })
        .catch(() => socket.destroy());
    });
  });
  server.maxConnections = 4;
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(path, resolve);
  });
  try {
    await chmod(path, 0o660);
    return server;
  } catch (error) {
    server.close();
    throw error;
  }
}
