// The suite's own HTTP helper: a broken exchange must end in an error that names the request, never in a promise that hangs until the test times out.
import { readFileSync } from "node:fs";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "vitest";
import { request } from "./http.js";
import { ROOT } from "./stack.js";

const secret = (name: string) => readFileSync(join(ROOT, "secrets-dev/prod-like", name));
let server: https.Server;
let port: number;
beforeAll(async () => {
  server = https.createServer({ key: secret("tls.key"), cert: secret("tls.crt") }, (req, res) => {
    if (req.url === "/silent") return;
    res.writeHead(200, { "content-length": 100 });
    res.write("partial");
    if (req.url === "/cut") setTimeout(() => res.socket?.destroy(), 50);
    else {
      const drip = setInterval(() => res.write("."), 50);
      res.on("close", () => clearInterval(drip));
    }
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  port = (server.address() as AddressInfo).port;
});
afterAll(() => {
  server.closeAllConnections();
  server.close();
});

it.each(["/cut", "/silent", "/drip"])("a response that is cut off, never comes or drips is an error with the path: %s", async (path) => {
  await expect(request("vault.localhost", path, { port, timeoutMs: 1000 })).rejects.toThrow(`GET ${path}`);
}, 3000);
