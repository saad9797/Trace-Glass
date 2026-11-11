const http = require("node:http");
const net = require("node:net");
const dgram = require("node:dgram");
const crypto = require("node:crypto");
const TOKEN = /^[a-f0-9]{32}$/;
const digest = (x) =>
  crypto.createHash("sha256").update(String(x)).digest("hex");
const dnsName = (name) =>
  Buffer.concat([
    ...name
      .split(".")
      .map((label) =>
        Buffer.concat([Buffer.from([label.length]), Buffer.from(label)]),
      ),
    Buffer.from([0]),
  ]);
function dnsQuestion(packet) {
  if (packet.length < 17 || packet.length > 512 || packet.readUInt16BE(4) !== 1)
    throw Error("One bounded DNS question required");
  if (packet.readUInt16BE(2) & 0xf800)
    throw Error("Only standard DNS queries are accepted");
  let offset = 12;
  const labels = [];
  while (offset < packet.length) {
    const n = packet[offset++];
    if (n === 0) break;
    if (n > 63 || offset + n > packet.length)
      throw Error("Compressed/malformed DNS query");
    labels.push(
      packet
        .subarray(offset, offset + n)
        .toString("ascii")
        .toLowerCase(),
    );
    offset += n;
  }
  if (offset + 4 > packet.length || labels.join(".").length > 253)
    throw Error("Malformed DNS question");
  return {
    name: labels.join("."),
    type: packet.readUInt16BE(offset),
    end: offset + 4,
  };
}
// A deliberately small, original receiver. Not wire-compatible with Interactsh.
async function createOobServer({
  bind = "127.0.0.1",
  controlBind = "127.0.0.1",
  httpPort = 8090,
  controlPort = 8091,
  dnsPort = 1053,
  smtpPort = 1025,
  domain = "oob.local.test",
  advertiseIP = "",
  ttl = 3600000,
  maxTests = 1000,
} = {}) {
  domain = String(domain).toLowerCase().replace(/\.$/, "");
  if (!/^(?:[a-z0-9-]+\.)+[a-z0-9-]+$/.test(domain))
    throw Error("A DNS domain is required");
  const tests = new Map(),
    peers = new Map(),
    sockets = new Set();
  let seq = 0;
  const events = [];
  const cleanup = () => {
    const now = Date.now();
    for (const [id, t] of tests) if (t.expires < now) tests.delete(id);
    for (const [peer, t] of peers) if (t.at < now - 60000) peers.delete(peer);
  };
  const record = (token, protocol, metadata = {}) => {
    cleanup();
    const item = tests.get(token);
    if (!item || item.events.length >= 100) return;
    const event = {
      id: String(++seq),
      token,
      protocol,
      observedAt: new Date().toISOString(),
      ...metadata,
    };
    item.events.push(event);
    events.push(event);
    if (events.length > 10000) events.shift();
    return event;
  };
  const tokenInDomain = (name) => {
    const lower = String(name).toLowerCase().replace(/\.$/, "");
    if (!lower.endsWith("." + domain)) return null;
    const token = lower
      .slice(0, -domain.length - 1)
      .split(".")
      .find((s) => TOKEN.test(s));
    return token || null;
  };
  const callback = http.createServer((req, res) => {
    const url = new URL(req.url, "http://receiver.invalid");
    const pathToken = url.pathname.split("/")[2],
      hostToken = tokenInDomain(String(req.headers.host || "").split(":")[0]);
    const token =
      url.pathname.startsWith("/c/") && TOKEN.test(pathToken || "")
        ? pathToken
        : hostToken;
    let size = 0;
    req.on("data", (b) => {
      size += b.length;
      if (size > 65536) req.destroy();
    });
    req.on("error", () => {});
    if (token)
      record(token, "http", {
        method: req.method,
        peer: req.socket.remoteAddress,
        transport: "http",
      });
    res.writeHead(204, { "cache-control": "no-store" });
    res.end();
  });
  const control = http.createServer(async (req, res) => {
    const json = (status, data) => {
      res.writeHead(status, {
        "content-type": "application/json",
        "cache-control": "no-store",
      });
      res.end(JSON.stringify(data));
    };
    try {
      cleanup();
      const url = new URL(req.url, "http://receiver.invalid");
      if (req.method === "GET" && url.pathname === "/v1/health")
        return json(200, {
          product: "traceglass-oob",
          version: 1,
          domain,
          serverTime: new Date().toISOString(),
          protocols: [
            "http",
            ...(dnsPort === null ? [] : ["dns"]),
            ...(smtpPort === null ? [] : ["smtp"]),
          ],
        });
      if (req.method === "POST" && url.pathname === "/v1/tests") {
        const peer = req.socket.remoteAddress || "unknown",
          limit = peers.get(peer) || { at: Date.now(), count: 0 };
        if (++limit.count > 60)
          return json(429, { error: "Registration rate limit" });
        peers.set(peer, limit);
        let body = "";
        for await (const chunk of req) {
          body += chunk;
          if (body.length > 4096) throw Error("Registration too large");
        }
        const input = JSON.parse(body);
        if (!TOKEN.test(input.token) || !/^[a-f0-9]{64}$/.test(input.readHash))
          throw Error("Invalid registration");
        if (tests.has(input.token))
          return json(409, { error: "Token already registered" });
        if (tests.size >= maxTests)
          return json(429, { error: "Receiver capacity reached" });
        tests.set(input.token, {
          readHash: input.readHash,
          expires: Date.now() + Math.min(ttl, 3600000),
          events: [],
        });
        return json(201, {
          token: input.token,
          serverTime: new Date().toISOString(),
          expiresAt: new Date(tests.get(input.token).expires).toISOString(),
        });
      }
      const match = /^\/v1\/tests\/([a-f0-9]{32})$/.exec(url.pathname);
      if (req.method === "GET" && match) {
        const item = tests.get(match[1]),
          cap = String(req.headers["x-oob-capability"] || "");
        if (
          !item ||
          !crypto.timingSafeEqual(
            Buffer.from(item.readHash),
            Buffer.from(digest(cap)),
          )
        )
          return json(404, { error: "Unknown capability" });
        const after = Number(url.searchParams.get("after")) || 0;
        return json(200, {
          events: item.events.filter((e) => Number(e.id) > after),
          serverTime: new Date().toISOString(),
        });
      }
      json(404, { error: "Not found" });
    } catch (e) {
      if (!res.headersSent) json(400, { error: e.message });
    }
  });
  let dns, smtp;
  if (dnsPort !== null) {
    dns = dgram.createSocket("udp4");
    dns.on("error", () => {});
    dns.on("message", (packet, peer) => {
      try {
        const q = dnsQuestion(packet);
        const token = tokenInDomain(q.name);
        if (token)
          record(token, "dns", {
            query: q.name,
            qtype: q.type,
            peer: peer.address,
          });
        const allowed = q.name === domain || q.name.endsWith("." + domain),
          header = Buffer.alloc(12);
        packet.copy(header, 0, 0, 2);
        header.writeUInt16BE(allowed ? 0x8400 : 0x8405, 2);
        header.writeUInt16BE(1, 4);
        let answer = Buffer.alloc(0);
        if (allowed && q.type === 1 && net.isIP(advertiseIP) === 4) {
          header.writeUInt16BE(1, 6);
          answer = Buffer.alloc(16);
          answer.writeUInt16BE(0xc00c);
          answer.writeUInt16BE(1, 2);
          answer.writeUInt16BE(1, 4);
          answer.writeUInt32BE(0, 6);
          answer.writeUInt16BE(4, 10);
          advertiseIP
            .split(".")
            .forEach((n, i) => (answer[12 + i] = Number(n)));
        }
        if (allowed && q.name === domain && [2, 6, 15].includes(q.type)) {
          const ns = dnsName("ns1." + domain);
          let data = ns;
          if (q.type === 15) data = Buffer.concat([Buffer.from([0, 10]), ns]);
          if (q.type === 6) {
            const timers = Buffer.alloc(20);
            [1, 3600, 600, 86400, 60].forEach((n, i) =>
              timers.writeUInt32BE(n, i * 4),
            );
            data = Buffer.concat([ns, dnsName("hostmaster." + domain), timers]);
          }
          const recordHeader = Buffer.alloc(12);
          recordHeader.writeUInt16BE(0xc00c);
          recordHeader.writeUInt16BE(q.type, 2);
          recordHeader.writeUInt16BE(1, 4);
          recordHeader.writeUInt16BE(data.length, 10);
          answer = Buffer.concat([recordHeader, data]);
          header.writeUInt16BE(1, 6);
        }
        dns.send(
          Buffer.concat([header, packet.subarray(12, q.end), answer]),
          peer.port,
          peer.address,
        );
      } catch {}
    });
  }
  if (smtpPort !== null) {
    smtp = net.createServer((socket) => {
      sockets.add(socket);
      socket.setTimeout(15000, () => socket.destroy());
      socket.on("close", () => sockets.delete(socket));
      socket.on("error", () => {});
      socket.write("220 traceglass-oob local callback receiver\r\n");
      let buffer = "",
        bytes = 0,
        data = false;
      socket.on("data", (chunk) => {
        bytes += chunk.length;
        if (bytes > 65536) {
          socket.destroy();
          return;
        }
        buffer += chunk.toString("utf8");
        let end;
        while ((end = buffer.indexOf("\n")) !== -1) {
          const line = buffer.slice(0, end).replace(/\r$/, "");
          buffer = buffer.slice(end + 1);
          if (data) {
            if (line === ".") {
              data = false;
              socket.write("250 Recorded; message discarded\r\n");
            }
            continue;
          }
          if (/^EHLO|^HELO/i.test(line)) socket.write("250 traceglass-oob\r\n");
          else if (/^MAIL FROM:/i.test(line)) socket.write("250 OK\r\n");
          else if (/^RCPT TO:/i.test(line)) {
            const address = /<([^>]+)>/.exec(line)?.[1] || line.slice(8).trim(),
              [local, host] = address.toLowerCase().split("@");
            const token =
              host === domain && TOKEN.test(local)
                ? local
                : tokenInDomain(host || "");
            if (token)
              record(token, "smtp", {
                peer: socket.remoteAddress,
                recipient: token + "@" + domain,
              });
            socket.write(
              token ? "250 Recipient recorded\r\n" : "550 No relay\r\n",
            );
          } else if (/^DATA$/i.test(line)) {
            data = true;
            socket.write("354 End with a dot\r\n");
          } else if (/^QUIT/i.test(line)) {
            socket.end("221 Bye\r\n");
          } else socket.write("250 OK\r\n");
        }
      });
    });
  }
  for (const server of [callback, control]) {
    server.on("connection", (s) => {
      sockets.add(s);
      s.on("close", () => sockets.delete(s));
      s.on("error", () => {});
      s.setTimeout(15000, () => s.destroy());
    });
    server.requestTimeout = 15000;
    server.headersTimeout = 10000;
  }
  const close = async () => {
    for (const s of sockets) s.destroy();
    await Promise.all(
      [callback, control, smtp]
        .filter(Boolean)
        .map((s) => new Promise((r) => (s.listening ? s.close(r) : r()))),
    );
    if (dns)
      try {
        dns.close();
      } catch {}
  };
  try {
    await new Promise((r, j) => {
      callback.once("error", j);
      callback.listen(httpPort, bind, r);
    });
    await new Promise((r, j) => {
      control.once("error", j);
      control.listen(controlPort, controlBind, r);
    });
    if (dns)
      await new Promise((r, j) => {
        dns.once("error", j);
        dns.bind(dnsPort, bind, r);
      });
    if (smtp)
      await new Promise((r, j) => {
        smtp.once("error", j);
        smtp.listen(smtpPort, bind, r);
      });
  } catch (e) {
    await close();
    throw e;
  }
  return {
    callback,
    control,
    dns,
    smtp,
    domain,
    close,
    events,
    record,
    httpURL: "http://127.0.0.1:" + callback.address().port,
    controlURL: "http://127.0.0.1:" + control.address().port,
  };
}
module.exports = { createOobServer, dnsQuestion, digest };
