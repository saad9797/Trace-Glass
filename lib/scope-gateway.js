const http = require("node:http");
const net = require("node:net");
const { assertScope, permitsTunnel } = require("./program-scope");

// Local egress gate for cooperative CLI adapters. Not a sandbox for untrusted executables.
async function scopeGateway(
  scope,
  { signal, maxRequests = 250, delay = 350, onRequest = () => {} } = {},
) {
  const sockets = new Set();
  let count = 0,
    nextAt = 0,
    blocked = 0;
  async function budget() {
    signal?.throwIfAborted();
    if (count >= maxRequests) throw Error("CLI egress budget reached");
    count++;
    const wait = Math.max(0, nextAt - Date.now());
    nextAt = Math.max(Date.now(), nextAt) + delay;
    await new Promise((r) => setTimeout(r, wait));
    signal?.throwIfAborted();
  }
  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url);
      assertScope(scope, url.href, {
        active: true,
        automation: true,
        method: req.method,
      });
      await budget();
      if (url.protocol !== "http:") throw Error("Use CONNECT for HTTPS");
      const headers = { ...req.headers, host: url.host };
      delete headers["proxy-authorization"];
      delete headers["proxy-connection"];
      onRequest(url.href, req.method);
      const upstream = http.request(
        url,
        { method: req.method, headers, signal },
        (r) => {
          res.writeHead(r.statusCode, r.headers);
          r.pipe(res);
        },
      );
      upstream.setTimeout(12000, () =>
        upstream.destroy(Error("Gateway timeout")),
      );
      upstream.on("error", () => {
        if (!res.headersSent) res.writeHead(502);
        res.end();
      });
      req.pipe(upstream);
    } catch (e) {
      blocked++;
      res.writeHead(403, { "content-type": "text/plain" });
      res.end(e.message);
    }
  });
  server.on("connection", (s) => {
    sockets.add(s);
    s.on("close", () => sockets.delete(s));
    s.setTimeout(20000, () => s.destroy());
  });
  server.on("connect", async (req, client, head) => {
    try {
      const url = new URL("https://" + req.url);
      permitsTunnel(scope, url.href);
      await budget();
      const upstream = net.connect({
        host: url.hostname.replace(/^\[|\]$/g, ""),
        port: Number(url.port || 443),
      });
      sockets.add(upstream);
      upstream.on("close", () => sockets.delete(upstream));
      upstream.on("error", () => client.destroy());
      upstream.setTimeout(15000, () => upstream.destroy());
      upstream.once("connect", () => {
        if (signal?.aborted) {
          upstream.destroy();
          return;
        }
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        if (head.length) upstream.write(head);
        upstream.pipe(client);
        client.pipe(upstream);
        onRequest(url.href, "CONNECT");
      });
      client.on("error", () => upstream.destroy());
      client.on("close", () => upstream.destroy());
    } catch {
      blocked++;
      client.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
    }
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const close = () => {
    for (const s of sockets) s.destroy();
    server.close();
  };
  signal?.addEventListener("abort", close, { once: true });
  return {
    url: "http://127.0.0.1:" + server.address().port,
    close: () => {
      signal?.removeEventListener("abort", close);
      close();
    },
    get count() {
      return count;
    },
    get blocked() {
      return blocked;
    },
  };
}
module.exports = { scopeGateway };
