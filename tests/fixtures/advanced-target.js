const http = require("node:http");
const http2 = require("node:http2");
const crypto = require("node:crypto");
function frame(payload, opcode = 1) {
  const body = Buffer.isBuffer(payload)
    ? payload
    : Buffer.from(String(payload));
  const header = Buffer.alloc(body.length < 126 ? 2 : 4);
  header[0] = 0x80 | opcode;
  if (body.length < 126) header[1] = body.length;
  else {
    header[1] = 126;
    header.writeUInt16BE(body.length, 2);
  }
  return Buffer.concat([header, body]);
}
function attachEcho(server, { onUpgrade = () => {} } = {}) {
  const sockets = new Set();
  server.on("upgrade", (req, socket) => {
    if (req.url !== "/ws") {
      socket.destroy();
      return;
    }
    onUpgrade(req);
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    const accept = crypto
      .createHash("sha1")
      .update(
        String(req.headers["sec-websocket-key"]) +
          "258EAFA5-E914-47DA-95CA-C5AB0DC85B11",
      )
      .digest("base64");
    socket.write(
      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
        accept +
        "\r\n\r\n",
    );
    let buffer = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 2) {
        const opcode = buffer[0] & 15,
          masked = !!(buffer[1] & 128);
        let length = buffer[1] & 127,
          offset = 2;
        if (length === 126) {
          if (buffer.length < 4) return;
          length = buffer.readUInt16BE(2);
          offset = 4;
        }
        if (length === 127 || length > 65536) {
          socket.destroy();
          return;
        }
        const total = offset + (masked ? 4 : 0) + length;
        if (buffer.length < total) return;
        const mask = masked ? buffer.subarray(offset, offset + 4) : null;
        if (masked) offset += 4;
        const payload = Buffer.from(buffer.subarray(offset, offset + length));
        if (mask)
          for (let i = 0; i < payload.length; i++) payload[i] ^= mask[i % 4];
        buffer = buffer.subarray(total);
        if (opcode === 8) {
          socket.end(frame(Buffer.alloc(0), 8));
          return;
        }
        if (opcode === 9) socket.write(frame(payload, 10));
        else if (opcode === 1)
          socket.write(frame("server:" + payload.toString("utf8")));
        else if (opcode === 2) socket.write(frame(payload, 2));
      }
    });
  });
  return {
    close: () => {
      for (const s of sockets) s.destroy();
    },
  };
}
async function advancedTarget({
  port = 0,
  h2Port = 0,
  callbackOrigin = "http://127.0.0.1:8090",
} = {}) {
  let upgrades = 0,
    pending = 0,
    maxPending = 0,
    redeemed = false;
  const hits = [];
  const httpServer = http.createServer(async (req, res) => {
    hits.push(req.url);
    const url = new URL(req.url, "http://target.invalid");
    res.setHeader("content-type", "application/json");
    if (url.pathname === "/fetch") {
      try {
        const destination = new URL(url.searchParams.get("url"));
        if (destination.origin !== callbackOrigin)
          throw Error("Fixture only calls its configured receiver");
        await fetch(destination, {
          redirect: "manual",
          signal: AbortSignal.timeout(2000),
        });
        const delay = Math.min(
          2000,
          Math.max(0, Number(url.searchParams.get("delay")) || 0),
        );
        if (delay) await new Promise((r) => setTimeout(r, delay));
        res.end(JSON.stringify({ queued: true }));
      } catch (e) {
        res.writeHead(400);
        res.end(JSON.stringify({ error: e.message }));
      }
      return;
    }
    if (url.pathname === "/graphql") {
      let body = "";
      for await (const chunk of req) {
        body += chunk;
        if (body.length > 65536) {
          res.writeHead(413);
          res.end();
          return;
        }
      }
      try {
        const input = JSON.parse(body);
        const value = String(input.query).includes("__schema")
          ? {
              __schema: {
                queryType: { name: "Query" },
                types: [
                  {
                    kind: "OBJECT",
                    name: "Query",
                    fields: [
                      {
                        name: "invoice",
                        args: [
                          { name: "id", type: { kind: "SCALAR", name: "ID" } },
                        ],
                        type: { kind: "OBJECT", name: "Invoice" },
                      },
                    ],
                  },
                ],
              },
            }
          : String(input.query).includes("__typename")
            ? { __typename: "Query" }
            : {
                invoice: {
                  id: input.variables?.id || 42,
                  tenant: "synthetic",
                  amount: 100,
                },
              };
        res.end(JSON.stringify({ data: value }));
      } catch {
        res.writeHead(400);
        res.end(
          JSON.stringify({
            errors: [{ message: "Synthetic fixture expects JSON" }],
          }),
        );
      }
      return;
    }
    if (url.pathname === "/api/invoices/42") {
      res.end(JSON.stringify({ id: 42, total: 100 }));
      return;
    }
    if (url.pathname === "/race") {
      let body = "";
      for await (const chunk of req) body += chunk;
      const allowed = !redeemed;
      pending++;
      maxPending = Math.max(maxPending, pending);
      setTimeout(() => {
        pending--;
        redeemed = true;
        res.writeHead(allowed ? 200 : 409);
        res.end(JSON.stringify({ accepted: allowed, synthetic: true }));
      }, 25);
      return;
    }
    if (url.pathname === "/reset") {
      redeemed = false;
      res.end('{"reset":true}');
      return;
    }
    res.setHeader("content-type", "text/html");
    res.end(
      '<!doctype html><html><title>Advanced local fixture</title><h1>Synthetic advanced target</h1><p>Only local demo data. Race and GraphQL routes are transport fixtures, not production implementations.</p><script>window.messages=[];window.socket=new WebSocket("ws://"+location.host+"/ws");window.socket.onmessage=e=>window.messages.push(e.data);window.opened=new Promise(r=>window.socket.onopen=r);</script></html>',
    );
  });
  const echo = attachEcho(httpServer, { onUpgrade: () => upgrades++ });
  const h2 = http2.createServer();
  const h2Sockets = new Set();
  h2.on("session", (s) => {
    h2Sockets.add(s);
    s.on("close", () => h2Sockets.delete(s));
    s.on("error", () => {});
  });
  h2.on("stream", (stream, headers) => {
    let bytes = 0;
    stream.on("error", () => {});
    stream.on("data", (chunk) => (bytes += chunk.length));
    stream.on("end", () => {
      const allowed = !redeemed;
      pending++;
      maxPending = Math.max(maxPending, pending);
      setTimeout(() => {
        pending--;
        redeemed = true;
        if (stream.destroyed) return;
        stream.respond({
          ":status": allowed ? 200 : 409,
          "content-type": "application/json",
        });
        stream.end(
          JSON.stringify({
            accepted: allowed,
            receivedBytes: bytes,
            synthetic: true,
          }),
        );
      }, 25);
    });
  });
  await new Promise((r) => httpServer.listen(port, "127.0.0.1", r));
  await new Promise((r) => h2.listen(h2Port, "127.0.0.1", r));
  return {
    httpServer,
    h2,
    hits,
    get upgrades() {
      return upgrades;
    },
    get maxPending() {
      return maxPending;
    },
    url: "http://127.0.0.1:" + httpServer.address().port,
    h2URL: "http://127.0.0.1:" + h2.address().port,
    reset: () => {
      redeemed = false;
      maxPending = 0;
    },
    close: async () => {
      echo.close();
      for (const s of h2Sockets) s.destroy();
      await Promise.all(
        [httpServer, h2].map((s) => new Promise((r) => s.close(r))),
      );
    },
  };
}
module.exports = { advancedTarget, attachEcho, frame };
