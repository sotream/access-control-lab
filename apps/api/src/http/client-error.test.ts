import { connect } from "node:net";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
import { boot, type Booted } from "../../test/harness.js";

let a: Booted;
beforeAll(async () => {
  a = await boot("http://127.0.0.1:1/certs");
});
afterAll(() => a.close());

/** Sends the parts 20 ms apart and never closes its own side, as a proxy or a hostile client may do. */
const raw = (parts: string[]) =>
  new Promise<{ data: string; error?: string; close: () => void }>((resolve) => {
    let data = "";
    let error: string | undefined;
    const s = connect({ port: Number(new URL(a.url).port), host: "127.0.0.1", allowHalfOpen: true });
    s.on("data", (d) => (data += d.toString("latin1")));
    const done = () => resolve({ data, error, close: () => s.destroy() });
    s.on("error", (e) => (error = e.message));
    s.on("close", done);
    s.on("end", done);
    parts.forEach((p, i) => setTimeout(() => s.writable && s.write(p), i * 20));
  });
const open = () => new Promise<number>((r) => a.app.getHttpServer().getConnections((_e: unknown, n: number) => r(n)));
const HEAD = "HTTP/1.1\r\nHost: x\r\n";

it.each([
  ["a URL over the header limit", [`GET /audit-log?actor=${"a".repeat(20_000)}`, "a".repeat(5000), ` ${HEAD}\r\n`], 431, "Request Header Fields Too Large"],
  ["a header over the limit", [`GET /health ${HEAD}X-Big: ${"b".repeat(20_000)}`, "b".repeat(5000), "\r\n\r\n"], 431, "Request Header Fields Too Large"],
  ["something that is not HTTP", ["nonsense\r\n\r\n", "more"], 400, "Bad Request"],
])("%s gets a complete answer in the common shape, then the connection is closed", async (_n, parts, status, text) => {
  const r = await raw(parts);
  const [head, body] = r.data.split("\r\n\r\n");
  expect(head).toMatch(new RegExp(`^HTTP/1.1 ${status} ${text}\r\n`));
  expect(head).toContain(`Content-Length: ${body!.length}`);
  expect(JSON.parse(body!)).toEqual({ statusCode: status, error: text });
  expect(r.data.match(/HTTP\/1\.1/g)).toHaveLength(1);
  expect(r.error).toBeUndefined();
  await vi.waitFor(async () => expect(await open()).toBe(0), { timeout: 2500 }); // the server does not wait for the client to close
  r.close();
});

it("a second request on a used connection is answered too", async () => {
  const r = await raw([`GET /health ${HEAD}\r\n`, "", "", "", "", `GET /${"a".repeat(20_000)} ${HEAD}\r\n`]);
  expect([...r.data.matchAll(/HTTP\/1\.1 (\d+)/g)].map((m) => m[1])).toEqual(["200", "431"]);
  r.close();
});
