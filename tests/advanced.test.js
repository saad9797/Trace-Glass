const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const dgram = require("node:dgram");
const net = require("node:net");
const crypto = require("node:crypto");
const Database = require("better-sqlite3");
const { createOobServer, digest } = require("../lib/oob-server");
const { OobWorkspace, receiverConfig } = require("../lib/oob-workspace");
const { compareMessages, parseMessage } = require("../lib/message-diff");
const { inferAPI, shape, merge } = require("../lib/api-inference");
const { runRace } = require("../lib/race-test");
const { TargetStore } = require("../lib/target-store");
const { buildReport, reviewFinding } = require("../lib/finding-report");
const { SocketWorkbench } = require("../lib/socket-workbench");
const { advancedTarget } = require("./fixtures/advanced-target");
function setup(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "traceglass-advanced-")),
    db = new Database(":memory:");
  db.exec(
    "CREATE TABLE traffic(id INTEGER PRIMARY KEY,session TEXT);CREATE TABLE sessions(id TEXT PRIMARY KEY,name TEXT,created TEXT);",
  );
  t.after(() => {
    db.close();
    assert.ok(
      path.resolve(root).startsWith(path.resolve(os.tmpdir()) + path.sep),
    );
    fs.rmSync(root, { recursive: true, force: true });
  });
  return { root, db, store: new TargetStore(db, { root }) };
}
const policy = (url) => ({
  name: "Advanced synthetic",
  policy:
    "Policy\nAuthorized synthetic testing including controlled bursts.\nScope-In\n" +
    url +
    "\nScope-Out\n" +
    url +
    "/denied",
  reviewed: true,
  activeAllowed: true,
  profile: { rate: 5, maxRequests: 100 },
});
function question(name) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(1234);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const labels = Buffer.concat(
    name
      .split(".")
      .map((s) => Buffer.concat([Buffer.from([s.length]), Buffer.from(s)])),
  );
  return Buffer.concat([header, labels, Buffer.from([0, 0, 1, 0, 1])]);
}
test("published advanced example is independently navigable and contains OOB/race evidence without polling capabilities", () => {
  const folder = path.resolve(__dirname, "../docs/examples/advanced-demo"),
    active = JSON.parse(
      fs.readFileSync(path.join(folder, "recon/active-tests.json")),
    ),
    model = fs.readFileSync(path.join(folder, "THREAT_MODEL.md"), "utf8");
  assert.ok(active.oob.some((t) => t.events.some((e) => e.correlated)));
  assert.ok(
    active.oob.some(
      (t) =>
        t.attempt?.transport === "repeater-start" && t.attempt.status === 0,
    ),
  );
  for (const t of active.oob) {
    assert.match(model, new RegExp(t.token));
    assert.ok(fs.existsSync(path.join(folder, t.attempt.requestFile)));
    assert.ok(fs.existsSync(path.join(folder, t.finding.file)));
  }
  for (const race of active.race) {
    assert.equal(race.mode, "h2-barrier");
    assert.ok(Number.isFinite(race.statistics.releaseSpreadMs));
    for (const file of race.requestFiles)
      assert.ok(fs.existsSync(path.join(folder, file)));
  }
  const report = JSON.parse(
    fs.readFileSync(path.join(folder, "reports/all-findings.json")),
  );
  assert.ok(report.findings.length >= 2);
  assert.ok(
    report.findings.every(
      (f) => f.title && f.steps_to_reproduce && f.impact && f.suggested_fix,
    ),
  );
  function inspect(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const file = path.join(dir, entry.name);
      if (entry.isDirectory()) inspect(file);
      else {
        const text = fs.readFileSync(file, "utf8");
        assert.ok(!text.includes("readCapability"), file);
        assert.ok(!text.includes("SYNTHETIC_E2E_SECRET"), file);
      }
    }
  }
  inspect(folder);
});
test("self-hosted HTTP/DNS/SMTP receiver records exact registered tokens and protects polling", async (t) => {
  const receiver = await createOobServer({
    httpPort: 0,
    controlPort: 0,
    dnsPort: 0,
    smtpPort: 0,
    domain: "oob.test.invalid",
    advertiseIP: "127.0.0.1",
  });
  t.after(() => receiver.close());
  const token = crypto.randomBytes(16).toString("hex"),
    cap = crypto.randomBytes(32).toString("hex");
  const registration = await fetch(receiver.controlURL + "/v1/tests", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token, readHash: digest(cap) }),
  });
  assert.equal(registration.status, 201);
  assert.equal(
    (await fetch(receiver.controlURL + "/v1/tests/" + token)).status,
    404,
  );
  await fetch(receiver.httpURL + "/c/" + token);
  const udp = dgram.createSocket("udp4");
  await new Promise((resolve, reject) => {
    udp.once("error", reject);
    udp.once("message", (packet) => {
      assert.equal(packet.readUInt16BE(0), 1234);
      udp.close();
      resolve();
    });
    udp.send(
      question(token + ".oob.test.invalid"),
      receiver.dns.address().port,
      "127.0.0.1",
    );
  });
  await new Promise((resolve, reject) => {
    const socket = net.connect(receiver.smtp.address().port, "127.0.0.1");
    let sent = false;
    socket.on("error", reject);
    socket.on("data", (chunk) => {
      const text = chunk.toString();
      if (!sent && text.startsWith("220")) {
        sent = true;
        socket.write(
          "EHLO local\r\nMAIL FROM:<test@local>\r\nRCPT TO:<" +
            token +
            "@oob.test.invalid>\r\nQUIT\r\n",
        );
      }
    });
    socket.on("close", resolve);
  });
  const poll = await (
    await fetch(receiver.controlURL + "/v1/tests/" + token, {
      headers: { "x-oob-capability": cap },
    })
  ).json();
  assert.deepEqual([...new Set(poll.events.map((e) => e.protocol))].sort(), [
    "dns",
    "http",
    "smtp",
  ]);
  assert.ok(poll.events.every((e) => e.token === token));
  assert.ok(!JSON.stringify(poll).includes(cap));
  await fetch(receiver.httpURL + "/c/" + "a".repeat(32));
  assert.equal(receiver.events.length, 3);
  assert.throws(
    () =>
      receiverConfig({
        controlURL: "http://remote.test",
        callbackURL: "https://own.test",
        selfHostedConfirmed: true,
      }),
    /HTTPS/,
  );
  assert.throws(
    () =>
      receiverConfig({
        controlURL: "http://127.0.0.1",
        callbackURL: "https://oast.fun",
        selfHostedConfirmed: true,
      }),
    /Public/,
  );
});
test("OOB injection correlates one scoped request, writes a candidate, and rejects reuse/out-of-scope sends", async (t) => {
  const { store } = setup(t),
    receiver = await createOobServer({
      httpPort: 0,
      controlPort: 0,
      dnsPort: null,
      smtpPort: null,
    });
  t.after(() => receiver.close());
  const fixture = await advancedTarget({ callbackOrigin: receiver.httpURL });
  t.after(() => fixture.close());
  const target = store.create(policy(fixture.url));
  const guard = (url, options) =>
    require("../lib/program-scope").assertScope(target.scope, url, options);
  const oob = new OobWorkspace(store, guard);
  t.after(() => oob.kill());
  await oob.configure(target.id, {
    controlURL: receiver.controlURL,
    callbackURL: receiver.httpURL,
    selfHostedConfirmed: true,
  });
  const test = await oob.create(target.id, {
    targetURL: fixture.url + "/fetch",
  });
  assert.ok(!("readCapability" in test));
  await assert.rejects(
    oob.inject(target.id, test.id, {
      url: "http://outside.invalid/?url={{oob}}",
    }),
    /Scope/,
  );
  const sent = await oob.inject(target.id, test.id, {
    url: fixture.url + "/fetch?url={{oob}}",
  });
  assert.ok(sent.attempt.requestFile);
  const polled = await oob.poll(target.id, test.id);
  assert.equal(polled.status, "callback-observed");
  assert.equal(polled.events[0].correlated, true);
  assert.ok(polled.finding.file);
  assert.match(
    fs.readFileSync(
      path.join(store.folder(target), polled.finding.file),
      "utf8",
    ),
    /UNVERIFIED/,
  );
  await assert.rejects(
    oob.inject(target.id, test.id, { url: fixture.url + "/fetch?url={{oob}}" }),
    /fresh/,
  );
  const untriggered = await oob.create(target.id, {
    targetURL: fixture.url + "/fetch",
  });
  await fetch(untriggered.callbackURL);
  const observed = await oob.poll(target.id, untriggered.id);
  assert.equal(observed.events[0].correlated, false);
  assert.ok(!observed.finding);
  const raw = oob.raw(test.id, target.id);
  assert.ok(
    !fs
      .readFileSync(
        path.join(store.folder(target), "recon/oob", test.id + ".json"),
        "utf8",
      )
      .includes(raw.readCapability),
  );
});
test("HTTP/2 barrier and HTTP/1 baseline record concurrent outcomes without single-packet claims", async (t) => {
  const fixture = await advancedTarget();
  t.after(() => fixture.close());
  let checks = 0;
  const result = await runRace(
    {
      url: fixture.h2URL + "/redeem",
      method: "POST",
      headers: { "content-type": "application/json" },
      body: '{"demo":true}',
      count: 5,
      allowBurst: true,
    },
    { guard: () => checks++ },
  );
  assert.equal(result.outcomes.length, 5);
  assert.ok(result.outcomes.every((o) => o.status === 200));
  assert.ok(fixture.maxPending >= 2);
  assert.ok(checks >= 10);
  assert.match(result.limitation, /not guaranteed/);
  assert.ok(Number.isFinite(result.statistics.releaseSpreadMs));
  fixture.reset();
  const baseline = await runRace({
    url: fixture.url + "/race",
    method: "POST",
    headers: {},
    body: "x",
    count: 3,
    allowBurst: true,
    mode: "http1-parallel",
  });
  assert.equal(baseline.outcomes.length, 3);
  assert.match(baseline.limitation, /Not a single-packet/);
  await assert.rejects(
    runRace({ url: fixture.h2URL, count: 20, headers: {}, allowBurst: true }),
    /2–10/,
  );
  await assert.rejects(
    runRace({ url: fixture.h2URL, count: 2, headers: {} }),
    /authorize/,
  );
  const c = new AbortController();
  c.abort(Error("stopped"));
  await assert.rejects(
    runRace(
      { url: fixture.h2URL, count: 2, headers: {}, allowBurst: true },
      { signal: c.signal },
    ),
    /stopped/,
  );
});
test("shared comparer handles status, duplicate headers, JSON paths, raw HTTP, timing and masked credentials", () => {
  const diff = compareMessages(
    {
      status: 200,
      headers: [
        { name: "Set-Cookie", value: "SECRET_A" },
        { name: "X-Mode", value: "a" },
      ],
      text: '{"ok":true,"password":"SECRET_A"}',
      duration: 4,
    },
    {
      status: 403,
      headers: { "x-mode": "b", "set-cookie": "SECRET_B" },
      text: '{"ok":false,"password":"SECRET_B"}',
      duration: 9,
    },
  );
  assert.equal(diff.status.changed, true);
  assert.equal(diff.timing.delta, 5);
  assert.ok(diff.body.json.changes.some((c) => c.path === "/ok"));
  assert.ok(!JSON.stringify(diff).includes("SECRET_"));
  const raw = compareMessages(
    "HTTP/1.1 200 OK\r\nX-Test: a\r\n\r\nhello",
    "HTTP/1.1 201 Created\r\nX-Test: b\r\n\r\nworld",
  );
  assert.equal(raw.status.after, 201);
  assert.equal(raw.body.lines[0].after, "world");
  assert.equal(
    parseMessage("POST /items HTTP/1.1\r\nHost: x\r\n\r\nx").method,
    "POST",
  );
  const requests = compareMessages(
    { method: "GET", url: "/a", body: "x" },
    { method: "POST", url: "/b", body: "y" },
  );
  assert.equal(requests.request.method.after, "POST");
  const insertion = compareMessages(
    { text: "first\nlast" },
    { text: "first\ninserted\nlast" },
  );
  assert.equal(insertion.body.lines.length, 1);
  assert.equal(insertion.body.lines[0].change, "added");
  const missing = compareMessages(
    { text: "[OMITTED: body exceeds preview limit]", size: 2000000 },
    { text: "[OMITTED: body exceeds preview limit]", size: 2000000 },
  );
  assert.equal(missing.body.equal, null);
  const binary = compareMessages(
    {
      headers: { "content-type": "application/octet-stream" },
      text: "�",
      bodyBase64: "/w==",
    },
    {
      headers: { "content-type": "application/octet-stream" },
      text: "�",
      bodyBase64: "/g==",
    },
  );
  assert.equal(binary.body.equal, false);
  assert.equal(binary.body.beforeBytes, 1);
});
test("API inference merges ID paths and observed request/response shapes without guessing auth requirements", () => {
  const doc = inferAPI([
    {
      id: "one",
      request: {
        url: "https://demo.test/api/items/42?page=1",
        method: "POST",
        headers: { authorization: "[REDACTED]" },
        body: '{"name":"one","optional":1}',
      },
      response: { status: 200, text: '{"id":42,"active":true}' },
    },
    {
      id: "two",
      request: {
        url: "https://demo.test/api/items/43?page=2",
        method: "POST",
        headers: {},
        body: '{"name":"two"}',
      },
      response: { status: 403, text: '{"error":"denied"}' },
    },
  ]);
  const op = doc.paths["/api/items/{objectId1}"].post;
  assert.equal(doc.openapi, "3.1.0");
  assert.equal(
    op.parameters.find((p) => p.in === "path").schema.type,
    "integer",
  );
  assert.deepEqual(op.requestBody.content["application/json"].schema.required, [
    "name",
  ]);
  assert.deepEqual(op["x-observed-auth-headers"], ["authorization"]);
  assert.ok(!op.security);
  assert.equal(
    op.responses["200"].content["application/json"].schema.properties.active
      .type,
    "boolean",
  );
  assert.ok(!JSON.stringify(doc).includes("Bearer"));
  assert.ok(
    merge(shape([1, "x"]), shape([true])).items.oneOf.some(
      (s) => s.type === "boolean",
    ),
  );
});
test("finding reports preserve drafts, include structured submission fields and append manual verification", (t) => {
  const { store } = setup(t),
    target = store.create(policy("https://demo.test"));
  const finding = store.finding(target.id, {
    title: "Synthetic candidate",
    url: "https://demo.test/api",
    poc: "Synthetic reproduction",
    detail: "Synthetic impact",
    evidence: "requests/example.json",
  });
  const before = fs.readFileSync(
    path.join(store.folder(target), finding.file),
    "utf8",
  );
  const first = buildReport(store, target.id);
  assert.equal(first.report.findings[0].status, "DRAFT_UNVERIFIED");
  assert.match(first.markdown, /Suggested fix/);
  fs.writeFileSync(
    path.join(store.folder(target), "findings", "manual-agent-draft.md"),
    "# Manual agent draft\n\n## Impact and limitations\nUnverified synthetic hypothesis.\n",
  );
  assert.equal(buildReport(store, target.id).report.findings.length, 2);
  assert.throws(
    () =>
      reviewFinding(store, target.id, finding.id, {
        verified: true,
        summary: "incomplete",
      }),
    /requires/,
  );
  reviewFinding(store, target.id, finding.id, {
    verified: true,
    title: "Reviewed synthetic candidate",
    summary: "Demo",
    steps: "1. Reproduce",
    impact: "Synthetic only",
    poc: "Local fixture",
    suggestedFix: "Enforce invariant",
    severity: "Low",
  });
  const exported = buildReport(store, target.id, { findingId: finding.id });
  assert.equal(exported.report.findings[0].status, "VERIFIED_BY_TESTER");
  assert.equal(
    exported.report.findings[0].title,
    "Reviewed synthetic candidate",
  );
  assert.ok(
    fs
      .readFileSync(path.join(store.folder(target), finding.file), "utf8")
      .startsWith(before),
  );
});
test("WebSocket workbench holds, edits, drops, replays binary/text frames and rechecks scope", (t) => {
  const { store } = setup(t),
    target = store.create(policy("http://demo.test")),
    sentClient = [],
    sentServer = [];
  let clientMessage,
    serverMessage,
    closed = false,
    allowed = true;
  const server = {
    send: (m) => sentServer.push(m),
    onMessage: (fn) => (serverMessage = fn),
    onClose: () => {},
    close: () => (closed = true),
  };
  const socket = {
    url: () => "ws://demo.test/ws",
    connectToServer: () => server,
    send: (m) => sentClient.push(m),
    onMessage: (fn) => (clientMessage = fn),
    onClose: () => {},
    close: () => (closed = true),
  };
  const ws = new SocketWorkbench(store, () => {
    if (!allowed) throw Error("Scope blocked");
  });
  t.after(() => ws.kill());
  const id = ws.attach(socket, { target: target.id, session: "fixture" });
  ws.settings(target.id, id, true);
  clientMessage("original");
  assert.equal(sentServer.length, 0);
  const held = ws.queue(target.id)[0];
  ws.resolve(target.id, held.id, {
    action: "forward",
    message: "edited",
    encoding: "utf8",
  });
  assert.equal(sentServer[0], "edited");
  serverMessage(Buffer.from([1, 2, 3]));
  const binary = ws.queue(target.id)[0];
  assert.equal(binary.binary, true);
  ws.resolve(target.id, binary.id, { action: "drop" });
  assert.equal(sentClient.length, 0);
  ws.replay(target.id, id, {
    message: Buffer.from([4, 5]).toString("base64"),
    encoding: "base64",
  });
  assert.deepEqual(sentServer[1], Buffer.from([4, 5]));
  allowed = false;
  assert.throws(() => ws.replay(target.id, id, { message: "denied" }), /Scope/);
  ws.kill();
  assert.equal(closed, true);
});
