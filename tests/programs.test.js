const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const http = require("node:http");
const Database = require("better-sqlite3");
const { parseScope, decision, permitsTunnel } = require("../lib/program-scope");
const { TargetStore, parameterNames } = require("../lib/target-store");
const { ReconPipeline, discoveryBase } = require("../lib/recon-pipeline");
const { runProcess } = require("../lib/tool-manager");
const { redact, safePath } = require("../lib/evidence-files");
const { scopeGateway } = require("../lib/scope-gateway");
test("published synthetic example supports a cold evidence-led review", () => {
  assert.equal(
    discoveryBase("https://demo.test/api?view=one#fragment"),
    "https://demo.test/api/",
  );
  const root = path.resolve(__dirname, "../docs/examples/local-demo");
  const priority = JSON.parse(
    fs.readFileSync(path.join(root, "recon/slice-priority.json")),
  );
  assert.equal(priority.slices[0].slice, "access-control");
  assert.equal(priority.slices[0].status, "UNVERIFIED");
  for (const slice of priority.slices)
    for (const e of slice.evidence)
      if (e.requestFile)
        assert.ok(fs.existsSync(path.join(root, e.requestFile)), e.requestFile);
  for (const file of fs.readdirSync(path.join(root, "findings"))) {
    const text = fs.readFileSync(path.join(root, "findings", file), "utf8");
    assert.match(text, /UNVERIFIED/);
    for (const match of text.matchAll(/requests\/[a-z0-9-]+\.json/g))
      assert.ok(fs.existsSync(path.join(root, match[0])));
  }
  assert.match(
    fs.readFileSync(path.join(root, "THREAT_MODEL.md"), "utf8"),
    /127\.0\.0\.1:8088/,
  );
});
function setup(t) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "traceglass-program-")),
    db = new Database(":memory:");
  db.exec(
    "CREATE TABLE sessions(id TEXT PRIMARY KEY,name TEXT,created TEXT); CREATE TABLE traffic(id INTEGER PRIMARY KEY,session TEXT);",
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
function policy(url, extra = {}) {
  return {
    name: "Local test",
    policy:
      "Policy\nRead-only testing\nScope-In\n" +
      url +
      "\nScope-Out\n" +
      url.replace(/\/$/, "") +
      "/denied\nNo account data may be exported.",
    reviewed: true,
    activeAllowed: true,
    ...extra,
  };
}
test("scope preserves original policy, rejects lookalikes, URL-prefix collisions and ambiguous rules", () => {
  const raw =
    "Policy\nRead-only\nScope-In\nhttps://example.test/app\n*.example.test\nScope-Out\nhttps://example.test/app/private\nExcept narrowly authorized internal reviews";
  const scope = parseScope(raw, { reviewed: true, activeAllowed: true });
  assert.equal(scope.verbatim, raw);
  assert.equal(scope.warnings.length, 1);
  assert.equal(decision(scope, "https://example.test/app/items").allowed, true);
  for (const url of [
    "https://example.test/application",
    "https://example.test/app/private",
    "https://example.test.evil.test/app",
    "https://evil-example.test/app",
    "https://example.test:8443/app",
    "https://example.test/app/%2e%2e/private",
    "https://example.test/app/%252fprivate",
  ])
    assert.equal(decision(scope, url).allowed, false, url);
  assert.equal(decision(scope, "https://api.example.test/").allowed, true);
  assert.equal(
    decision(scope, "https://example.test/app", {
      active: true,
      method: "POST",
    }).allowed,
    false,
  );
  assert.equal(
    decision({ ...scope, reviewed: false }, "https://example.test/app").allowed,
    false,
  );
  assert.throws(
    () => permitsTunnel(scope, "https://example.test/app"),
    /whole-origin/,
  );
  assert.throws(
    () => parseScope("", { include: ["ftp://example.test"] }),
    /HTTP/,
  );
});
test("scope denies active automation when disabled or prohibited by policy", () => {
  const s = parseScope("Policy\nNo automated testing\nScope-In\nexample.test", {
    reviewed: true,
    activeAllowed: true,
  });
  assert.equal(
    decision(s, "https://example.test/", { active: true, automation: true })
      .allowed,
    false,
  );
  assert.equal(
    decision({ ...s, activeAllowed: false }, "https://example.test/", {
      active: true,
    }).allowed,
    false,
  );
});
test("entry-point parameters include bounded JSON/GraphQL and form field names without values", () => {
  const names = parameterNames({
    url: "https://demo.test/graphql?operation=GetInvoice",
    body: JSON.stringify({
      variables: { tenantId: 42 },
      password: "SYNTHETIC_SECRET",
    }),
    headers: {},
  });
  assert.ok(names.includes("query.operation"));
  assert.ok(names.includes("body.variables.tenantId"));
  assert.ok(!names.includes("SYNTHETIC_SECRET"));
  assert.ok(
    parameterNames({
      url: "https://demo.test/login",
      body: "username=alice&password=secret",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
    }).includes("body.username"),
  );
});
test("workspace files are populated, scoped, redacted and usable without chat context", (t) => {
  const { store } = setup(t),
    target = store.create(policy("https://demo.test"));
  const saved = store.saveRequest(
    target.id,
    {
      url: "https://demo.test/api/tenants/42/invoices?token=SYNTHETIC_SECRET",
      method: "GET",
      headers: {
        authorization: "Bearer SYNTHETIC_SECRET",
        cookie: "session=SYNTHETIC_SECRET",
      },
      body: JSON.stringify({ password: "SYNTHETIC_SECRET" }),
    },
    {
      status: 200,
      text: JSON.stringify({ refresh_token: "SYNTHETIC_SECRET", ok: true }),
    },
  );
  store.note(target.id, {
    text: "Test tenant isolation",
    evidence: "requests/" + saved.id + ".json",
  });
  const f = store.finding(target.id, {
    title: "Tenant isolation candidate",
    url: "https://demo.test/api/tenants/42/invoices",
    slice: "access-control",
    evidence: "requests/" + saved.id + ".json",
  });
  const result = store.materialize(target.id),
    folder = store.folder(target);
  assert.equal(result.slices[0].slice, "access-control");
  store.saveRequest(
    target.id,
    {
      url: "https://demo.test/api/tenants/42/invoices?token=SYNTHETIC_SECRET",
      method: "GET",
      headers: {},
    },
    { status: 403 },
    "role:Other account",
  );
  const merged = store.records(target.id).find((r) => r.kind === "endpoint");
  assert.equal(merged.data.observations.length, 2);
  assert.equal(merged.data.authObserved, true);
  assert.ok(
    !redact(
      "Cookie: SID=SYNTHETIC_SECRET\nAuthorization: Bearer SYNTHETIC_SECRET",
    ).includes("SYNTHETIC_SECRET"),
  );
  assert.equal(
    redact([{ name: "set-cookie", value: "SID=SYNTHETIC_SECRET" }])[0].value,
    "[REDACTED]",
  );
  const oversized = store.saveRequest(
    target.id,
    {
      url: "https://demo.test/api/large",
      method: "GET",
      headers: {},
      body: "x".repeat(70000),
    },
    {
      text: JSON.stringify({
        password: "SYNTHETIC_SECRET",
        padding: "x".repeat(70000),
      }),
      headers: [{ name: "set-cookie", value: "SID=SYNTHETIC_SECRET" }],
    },
  );
  assert.match(oversized.response.text, /OMITTED/);
  assert.equal(
    fs.readFileSync(path.join(folder, "scope.md"), "utf8"),
    target.scope.verbatim,
  );
  const model = fs.readFileSync(path.join(folder, "THREAT_MODEL.md"), "utf8");
  assert.match(model, /UNVERIFIED/);
  assert.match(model, /api\/tenants\/42\/invoices/);
  assert.match(model, /request/);
  assert.match(
    fs.readFileSync(path.join(folder, f.file), "utf8"),
    /Call chain/,
  );
  function inspect(dir) {
    for (const item of fs.readdirSync(dir, { withFileTypes: true })) {
      const file = path.join(dir, item.name);
      if (item.isDirectory()) inspect(file);
      else
        assert.ok(
          !fs.readFileSync(file, "utf8").includes("SYNTHETIC_SECRET"),
          file,
        );
    }
  }
  inspect(folder);
  assert.throws(() => safePath(folder, "../escape"), /leaves/);
  assert.throws(
    () =>
      store.saveRequest(target.id, {
        url: "https://evil.test/",
        method: "GET",
      }),
    /Scope blocked/,
  );
});
test("native pipeline follows only scoped links, preserves redirects, produces diffs and takeover drafts", async (t) => {
  const { store } = setup(t),
    received = [];
  const server = http.createServer((req, res) => {
    received.push(req.url);
    res.setHeader("content-type", "text/html");
    if (req.url === "/jump") {
      res.writeHead(302, { location: "/denied" });
      res.end();
    } else if (req.url === "/api/tenants/42/invoices") res.end("NoSuchBucket");
    else
      res.end(
        '<a href="/api/tenants/42/invoices">invoice</a><a href="/denied">blocked</a><a href="http://outside.invalid/">outside</a>',
      );
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => new Promise((r) => server.close(r)));
  const url = "http://127.0.0.1:" + server.address().port,
    target = store.create(
      policy(url, { profile: { rate: 5, maxRequests: 40, timeout: 15 } }),
    );
  const tools = { status: [], binary: (n) => n },
    pipeline = new ReconPipeline(store, tools);
  const first = pipeline.start(target.id, {
    url,
    stages: ["httpx", "katana", "scan"],
    native: true,
  });
  await first.done;
  assert.equal(pipeline.get(first.run.id).status, "finished");
  assert.ok(!received.includes("/denied"));
  assert.ok(received.includes("/api/tenants/42/invoices"));
  assert.ok(store.records(target.id).some((r) => r.kind === "finding"));
  const second = pipeline.start(target.id, {
    url,
    stages: ["httpx"],
    native: true,
  });
  await second.done;
  const diff = JSON.parse(
    fs.readFileSync(
      path.join(store.folder(target), "recon", second.run.id, "diff.json"),
    ),
  );
  assert.equal(diff.baseline, first.run.id);
  assert.equal(diff.comparable, false);
  assert.ok(diff.notObserved.length);
  const redirect = pipeline.start(target.id, {
    url: url + "/jump",
    stages: ["httpx"],
    native: true,
  });
  await redirect.done;
  assert.ok(!received.includes("/denied"));
});
test("CLI adapters build arrays, filter out-of-scope output, and preserve partial coverage", async (t) => {
  const { store } = setup(t),
    target = store.create(
      policy("https://example.test", {
        include: ["https://example.test", "*.example.test"],
        exclude: [],
        profile: { rate: 5, timeout: 10, maxRequests: 30 },
      }),
    );
  const calls = [],
    tools = {
      status: ["subfinder", "httpx", "katana", "gau", "ffuf"].map((name) => ({
        name,
        installed: true,
      })),
      binary: (n) => n,
    };
  const runner = async (binary, args, options) => {
    assert.ok(Array.isArray(args));
    assert.ok(args.every((a) => typeof a === "string"));
    calls.push({ binary, args });
    const line =
      binary === "subfinder"
        ? "api.example.test"
        : binary === "gau"
          ? "https://api.example.test/api/history"
          : JSON.stringify({
              url: "https://api.example.test/api/users/4",
              status_code: 200,
            });
    options.onLine(line);
    options.onLine(JSON.stringify({ url: "https://example.test.evil.test/" }));
    return { stdout: line, stderr: "", code: 0 };
  };
  const pipeline = new ReconPipeline(store, tools, { runner });
  const nativePlan = pipeline.preview(target, {
    url: "https://example.test/",
    stages: ["subfinder", "gau", "nuclei"],
    native: true,
  });
  assert.deepEqual(
    nativePlan.stages.map((s) => s.engine),
    ["subfinder", "gau", "nuclei"],
  );
  const r = pipeline.start(target.id, {
    url: "https://example.test/",
    stages: ["subfinder", "httpx", "katana", "gau", "ffuf"],
  });
  await r.done;
  assert.equal(pipeline.get(r.run.id).status, "finished");
  assert.equal(calls.length, 5);
  assert.ok(calls.find((c) => c.binary === "ffuf").args.includes("-ac"));
  assert.ok(calls.find((c) => c.binary === "httpx").args.includes("-proxy"));
  assert.ok(
    !store.records(target.id).some((r) => r.data.url.includes("evil.test")),
  );
});
test("subprocess cancellation terminates promptly and line streaming remains bounded", async () => {
  const c = new AbortController();
  const run = runProcess(
    process.execPath,
    ["-e", 'console.log("ready");setInterval(()=>{},1000)'],
    { signal: c.signal, onLine: () => c.abort(Error("fixture stop")) },
  );
  await assert.rejects(run, /fixture stop/);
  await assert.rejects(
    runProcess(process.execPath, ["-e", 'console.log("x".repeat(5000))'], {
      maxBytes: 100,
    }),
    /output limit/,
  );
});
test("scope gateway blocks path exclusions and CONNECT to ungranted origins", async (t) => {
  let hits = 0;
  const fixture = http.createServer((req, res) => {
    hits++;
    res.end("ok");
  });
  await new Promise((r) => fixture.listen(0, "127.0.0.1", r));
  t.after(() => new Promise((r) => fixture.close(r)));
  const origin = "http://127.0.0.1:" + fixture.address().port,
    scope = parseScope(
      "Scope-In\n" + origin + "\nScope-Out\n" + origin + "/private",
      { reviewed: true, activeAllowed: true },
    );
  const gate = await scopeGateway(scope, { delay: 0, maxRequests: 2 });
  t.after(() => gate.close());
  const via = (url) =>
    new Promise((resolve, reject) => {
      const r = http.request(gate.url, { path: url }, (s) => {
        s.resume();
        s.on("end", () => resolve(s.statusCode));
      });
      r.on("error", reject);
      r.end();
    });
  assert.equal(await via(origin + "/ok"), 200);
  assert.equal(await via(origin + "/private"), 403);
  assert.equal(hits, 1);
  assert.equal(gate.blocked, 1);
  const status = await new Promise((resolve, reject) => {
    const r = http.request(gate.url, {
      method: "CONNECT",
      path: "outside.invalid:443",
    });
    r.on("connect", (res, s) => {
      s.destroy();
      resolve(res.statusCode);
    });
    r.on("error", reject);
    r.end();
  });
  assert.equal(status, 403);
});
test("100k observation inventory uses an indexed keyset page rather than loading history", (t) => {
  const { store, db } = setup(t),
    target = store.create(policy("https://demo.test"));
  const insert = db.prepare(
    "INSERT INTO program_records(target,kind,key,document) VALUES(?,?,?,?)",
  );
  db.transaction(() => {
    for (let i = 0; i < 100000; i++)
      insert.run(
        target.id,
        "endpoint",
        String(i),
        JSON.stringify({ url: "https://demo.test/api/" + i, method: "GET" }),
      );
  })();
  const page = store.records(target.id, { after: 99000, limit: 100 });
  assert.equal(page.length, 100);
  assert.equal(page[0].id, 99001);
  const plan = db
    .prepare(
      "EXPLAIN QUERY PLAN SELECT id FROM program_records WHERE target=? AND id>? ORDER BY id LIMIT 100",
    )
    .all(target.id, 99000);
  assert.match(JSON.stringify(plan), /program_record_page/);
});
