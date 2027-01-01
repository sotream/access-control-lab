import type { Server, ServerResponse } from "node:http";
import type { Socket } from "node:net";

const STATUS: Record<string, [number, string]> = {
  HPE_HEADER_OVERFLOW: [431, "Request Header Fields Too Large"],
  HPE_CHUNK_EXTENSIONS_OVERFLOW: [413, "Payload Too Large"],
  ERR_HTTP_REQUEST_TIMEOUT: [408, "Request Timeout"],
};
const LINGER_MS = 1000;

/**
 * Requests Node's parser refuses never reach Express. Node's own handler answers without a length and destroys the socket at once; with unread input that is a
 * TCP reset, and a proxy in front may pass on a truncated response. Same status codes here, but a complete answer, then a normal close.
 */
export function answerClientErrors(server: Server): void {
  server.on("clientError", (err: NodeJS.ErrnoException, socket: Socket) => {
    if (socket.writableEnded) return; // already answered: the rest of the same bad request
    // what Node's default handler checks: never write into a response that has started
    const current = (socket as Socket & { _httpMessage?: ServerResponse | null })._httpMessage;
    if (!socket.writable || err.code === "ECONNRESET" || current?.headersSent) {
      socket.destroy();
      return;
    }
    const [status, text] = STATUS[err.code ?? ""] ?? [400, "Bad Request"];
    const body = JSON.stringify({ statusCode: status, error: text });
    socket.end(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: ${body.length}\r\n\r\n${body}`);
    setTimeout(() => socket.destroy(), LINGER_MS).unref(); // a client that never closes does not keep the connection
  });
}
