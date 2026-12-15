import { createServer } from "node:net";
import { isAbsolute } from "node:path";
import { chmod } from "node:fs/promises";
import assert from "node:assert/strict";
import { project } from "./group_source.mjs";

// Caller owns the private socket directory and provides the tenant-scoped reader.
export async function listen(source, path) {
  assert(isAbsolute(path));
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
          const output = JSON.stringify(await project(source, q)) + "\n";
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
