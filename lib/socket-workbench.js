const crypto = require("node:crypto");
const { atomic, redact } = require("./evidence-files");
const scopeURL = (url) =>
  String(url).replace(/^ws:/, "http:").replace(/^wss:/, "https:");
class SocketWorkbench {
  constructor(store, guard) {
    this.store = store;
    this.guard = guard;
    this.connections = new Map();
    this.held = new Map();
    this.db = store.db;
    this.db.exec(
      "CREATE TABLE IF NOT EXISTS ws_messages(id TEXT PRIMARY KEY,target TEXT,connection TEXT,created TEXT,direction TEXT,binary INTEGER,payload BLOB,document TEXT);CREATE INDEX IF NOT EXISTS ws_message_target ON ws_messages(target,created);",
    );
  }
  attach(socket, { target, session }) {
    if ([...this.connections.values()].filter((c) => c.open).length >= 20) {
      socket.close();
      return;
    }
    if (this.connections.size >= 200)
      for (const [key, c] of this.connections)
        if (!c.open) {
          this.connections.delete(key);
          break;
        }
    this.guard(scopeURL(socket.url()), { target, session, active: true });
    const server = socket.connectToServer(),
      id = crypto.randomUUID(),
      connection = {
        id,
        target,
        session,
        url: socket.url(),
        created: new Date().toISOString(),
        open: true,
        intercept: false,
        socket,
        server,
        count: 0,
      };
    this.connections.set(id, connection);
    const receive = (direction, message) => {
      if (!connection.open) return;
      try {
        this.guard(scopeURL(connection.url), {
          target,
          session,
          active: true,
          method: direction === "client-to-server" ? "POST" : "GET",
          automation: false,
        });
        const binary = Buffer.isBuffer(message),
          bytes = binary ? message : Buffer.from(String(message));
        if (bytes.length > 65536) {
          this.close(id);
          return;
        }
        connection.count++;
        if (connection.count > 1000) {
          this.close(id);
          return;
        }
        const frameId = crypto.randomUUID(),
          created = new Date().toISOString(),
          metadata = {
            id: frameId,
            connection: id,
            url: connection.url,
            direction,
            created,
            binary,
            length: bytes.length,
          };
        this.db
          .prepare("INSERT INTO ws_messages VALUES(?,?,?,?,?,?,?,?)")
          .run(
            frameId,
            target,
            id,
            created,
            direction,
            +binary,
            bytes,
            JSON.stringify(metadata),
          );
        const file = "requests/websocket/" + frameId + ".json";
        atomic(
          this.store.folder(this.store.get(target)),
          file,
          redact({
            ...metadata,
            message: binary
              ? "[OMITTED: binary message; private bytes remain in SQLite]"
              : redact(bytes.toString("utf8")),
            status: connection.intercept ? "held" : "forwarded",
          }),
        );
        this.store.add(target, "websocket", frameId, { ...metadata, file });
        const destination = direction === "client-to-server" ? server : socket;
        if (connection.intercept) {
          if (this.held.size >= 100) {
            this.close(id);
            return;
          }
          const timer = setTimeout(() => {
            this.held.delete(frameId);
            atomic(
              this.store.folder(this.store.get(target)),
              "requests/websocket/" + frameId + "-resolution.json",
              {
                frameId,
                action: "dropped-timeout",
                at: new Date().toISOString(),
              },
            );
          }, 30000);
          timer.unref();
          this.held.set(frameId, {
            id: frameId,
            target,
            connection: id,
            direction,
            binary,
            bytes,
            destination,
            timer,
            created,
          });
        } else destination.send(binary ? bytes : bytes.toString("utf8"));
      } catch {
        this.close(id);
      }
    };
    socket.onMessage((message) => receive("client-to-server", message));
    server.onMessage((message) => receive("server-to-client", message));
    const closed = () => {
      if (!connection.open) return;
      connection.open = false;
      for (const [key, item] of this.held)
        if (item.connection === id) {
          clearTimeout(item.timer);
          this.held.delete(key);
        }
      try {
        socket.close();
        server.close();
      } catch {}
    };
    socket.onClose(closed);
    server.onClose(closed);
    return id;
  }
  list(target) {
    this.store.get(target);
    return [...this.connections.values()]
      .filter((c) => c.target === target)
      .map(({ socket, server, ...c }) => c);
  }
  frames(target, { connection, limit = 100 } = {}) {
    this.store.get(target);
    return this.db
      .prepare(
        "SELECT id,created,direction,binary,payload,document FROM ws_messages WHERE target=?" +
          (connection ? " AND connection=?" : "") +
          " ORDER BY created DESC LIMIT ?",
      )
      .all(
        ...(connection ? [target, connection] : [target]),
        Math.min(200, Math.max(1, Number(limit) || 100)),
      )
      .map((r) => ({
        ...JSON.parse(r.document),
        message: r.binary
          ? Buffer.from(r.payload).toString("base64")
          : redact(Buffer.from(r.payload).toString("utf8")),
        encoding: r.binary ? "base64" : "utf8",
      }));
  }
  queue(target) {
    return [...this.held.values()]
      .filter((h) => h.target === target)
      .map(({ id, connection, direction, binary, bytes, created }) => ({
        id,
        connection,
        direction,
        binary,
        created,
        message: binary
          ? bytes.toString("base64")
          : redact(bytes.toString("utf8")),
        encoding: binary ? "base64" : "utf8",
        note: "Text previews are masked. Forward without an edited message to preserve original bytes.",
      }));
  }
  connection(target, id) {
    const c = this.connections.get(id);
    if (!c || c.target !== target || !c.open)
      throw Error("WebSocket is no longer open");
    return c;
  }
  settings(target, id, enabled) {
    const c = this.connection(target, id);
    this.guard(scopeURL(c.url), { target, active: true });
    c.intercept = enabled === true;
    if (!c.intercept)
      for (const [key, h] of [...this.held])
        if (h.connection === id)
          this.resolve(target, key, { action: "forward" });
    return { id, intercept: c.intercept };
  }
  bytes(input) {
    if (typeof input.message !== "string" || input.message.length > 90000)
      throw Error("Message exceeds the 64 KiB limit");
    if (
      input.encoding === "base64" &&
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(
        input.message,
      )
    )
      throw Error("Invalid padded Base64");
    const data = Buffer.from(
      input.message,
      input.encoding === "base64" ? "base64" : "utf8",
    );
    if (data.length > 65536) throw Error("Message exceeds the 64 KiB limit");
    return input.encoding === "base64" ? data : data.toString("utf8");
  }
  resolve(target, id, input) {
    const h = this.held.get(id);
    if (!h || h.target !== target) throw Error("Message is no longer held");
    const c = this.connection(target, h.connection);
    if (input.action !== "drop")
      this.guard(scopeURL(c.url), {
        target,
        active: true,
        method: h.direction === "client-to-server" ? "POST" : "GET",
      });
    if (!["forward", "drop"].includes(input.action))
      throw Error("Choose forward or drop");
    const message =
      input.message === undefined
        ? h.binary
          ? h.bytes
          : h.bytes.toString("utf8")
        : this.bytes(input);
    clearTimeout(h.timer);
    this.held.delete(id);
    if (input.action === "forward") h.destination.send(message);
    const file = "requests/websocket/" + id + "-resolution.json";
    atomic(
      this.store.folder(this.store.get(target)),
      file,
      redact({
        frameId: id,
        action: input.action,
        edited: input.message !== undefined,
        at: new Date().toISOString(),
        message: Buffer.isBuffer(message) ? "[OMITTED binary]" : message,
        payloadSHA256: crypto
          .createHash("sha256")
          .update(message)
          .digest("hex"),
      }),
    );
    return { id, action: input.action, file };
  }
  replay(target, id, input) {
    const c = this.connection(target, id);
    this.guard(scopeURL(c.url), {
      target,
      active: true,
      method: input.direction === "server-to-client" ? "GET" : "POST",
      automation: false,
    });
    let message;
    if (input.frameId) {
      const row = this.db
        .prepare(
          "SELECT * FROM ws_messages WHERE id=? AND target=? AND connection=?",
        )
        .get(input.frameId, target, id);
      if (!row) throw Error("Unknown frame for this connection");
      message = row.binary
        ? Buffer.from(row.payload)
        : Buffer.from(row.payload).toString("utf8");
    } else message = this.bytes(input);
    (input.direction === "server-to-client" ? c.socket : c.server).send(
      message,
    );
    const file = "requests/websocket/replay-" + crypto.randomUUID() + ".json";
    atomic(this.store.folder(this.store.get(target)), file, {
      connection: id,
      url: c.url,
      direction: input.direction || "client-to-server",
      created: new Date().toISOString(),
      sourceFrame: input.frameId || null,
      message: Buffer.isBuffer(message) ? "[OMITTED binary]" : redact(message),
      note: "Explicit replay; server outcome is recorded if a reply arrives",
    });
    return { sent: true, file };
  }
  close(id) {
    const c = this.connections.get(id);
    if (!c) return;
    c.open = false;
    for (const [key, h] of this.held)
      if (h.connection === id) {
        clearTimeout(h.timer);
        this.held.delete(key);
      }
    try {
      c.socket.close();
      c.server.close();
    } catch {}
  }
  kill() {
    for (const id of this.connections.keys()) this.close(id);
  }
}
module.exports = { SocketWorkbench, scopeURL };
