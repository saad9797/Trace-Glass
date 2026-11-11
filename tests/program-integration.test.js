const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const http = require("node:http");
const { chromium } = require("playwright");
const { findBinary } = require("../lib/tool-manager");

test("managed scope controls browser redirects, Repeater, role comparisons, disk artifacts, UI and kill switch", async (t) => {
  const root = fs.mkdtempSync(
    path.join(os.tmpdir(), "traceglass-managed-integration-"),
  );
  process.env.PORT = "0";
  process.env.TRACEGLASS_DB = path.join(root, "capture.sqlite");
  process.env.TRACEGLASS_TARGETS = path.join(root, "targets");
  const service = require("../server");
  let ctx, ui;
  if (!service.server.listening)
    await new Promise((r) => service.server.once("listening", r));
  await service.programs.ready;
  const base = "http://127.0.0.1:" + service.server.address().port,
    bootstrap = await (await fetch(base + "/bootstrap.js")).text(),
    token = JSON.parse(bootstrap.split("=")[1]);
  const call = async (route, body, expected = 200) => {
    const r = await fetch(base + "/api/" + route, {
      method: body === undefined ? "GET" : "POST",
      headers: { "x-capture-token": token, "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    assert.equal(r.status, expected, await r.clone().text());
    return r.json();
  };
  let outside = 0;
  const other = http.createServer((req, res) => {
    outside++;
    res.end("OUTSIDE");
  });
  await new Promise((r) => other.listen(0, "127.0.0.1", r));
  const hits = [];
  const fixture = http.createServer((req, res) => {
    hits.push(req.url);
    res.setHeader("content-type", "text/html");
    if (req.url === "/redirect-denied") {
      res.writeHead(302, { location: "/denied" });
      res.end();
    } else if (req.url === "/redirect-foreign") {
      res.writeHead(302, {
        location: "http://127.0.0.1:" + other.address().port + "/",
      });
      res.end();
    } else if (req.url === "/slow") setTimeout(() => res.end("late"), 3000);
    else if (req.url.startsWith("/api/tenants/42/invoices")) {
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          invoice: 42,
          synthetic: true,
          refresh_token: "SYNTHETIC_PRIVATE_TOKEN",
        }),
      );
    } else
      res.end(
        '<a href="/api/tenants/42/invoices">invoice</a><a href="/denied">deny</a>',
      );
  });
  await new Promise((r) => fixture.listen(0, "127.0.0.1", r));
  const url = "http://127.0.0.1:" + fixture.address().port;
  try {
    const target = await call("programs", {
      name: "Integration demo",
      policy:
        "Policy\nRead-only\nScope-In\n" +
        url +
        "\nScope-Out\n" +
        url +
        "/denied",
      reviewed: true,
      activeAllowed: true,
      profile: { rate: 5, maxRequests: 30, timeout: 15 },
    });
    const prefix = "programs/" + target.id;
    const session = "managed-fixture";
    service.db
      .prepare("INSERT INTO sessions VALUES(?,?,?)")
      .run(session, "Managed test", new Date().toISOString());
    service.programs.store.bind(session, target.id);
    ctx = await service.launch(session, "chromium", true);
    const page = ctx.pages()[0];
    await page.goto(url);
    await page.goto(url + "/redirect-denied").catch(() => {});
    await page.goto(url + "/redirect-foreign").catch(() => {});
    assert.ok(
      !hits.includes("/denied"),
      "browser must block excluded redirect before transmission",
    );
    assert.equal(
      outside,
      0,
      "browser must block foreign redirect before transmission",
    );
    const before = outside;
    await call(
      "recon/start",
      { session, target: url + "/denied", modules: ["crawl"] },
      400,
    );
    assert.ok(!hits.includes("/denied"));
    await call(
      "repeater/send",
      {
        session,
        url: "http://127.0.0.1:" + other.address().port + "/",
        method: "GET",
        headers: {},
      },
      400,
    );
    assert.equal(outside, before);
    await call(
      "repeater/send",
      {
        session,
        url: url + "/api/tenants/42/invoices",
        method: "GET",
        headers: { host: "outside.invalid" },
      },
      400,
    );
    const repeated = await call("repeater/send", {
      session,
      url: url + "/api/tenants/42/invoices",
      method: "GET",
      headers: { authorization: "Bearer SYNTHETIC_PRIVATE_TOKEN" },
    });
    assert.equal(repeated.response.status, 200);
    await page.goto(url);
    await call("intercept", { enabled: true, url: "/held" });
    const heldFetch = page.evaluate(() =>
      fetch("/held")
        .then((r) => r.text())
        .catch(() => null),
    );
    let held;
    for (let attempt = 0; attempt < 50; attempt++) {
      held = (await call("intercept")).queue.find((r) =>
        r.url.endsWith("/held"),
      );
      if (held) break;
      await new Promise((r) => setTimeout(r, 20));
    }
    assert.ok(held, "managed request must enter the interception queue");
    await call(
      "intercept/" + held.id,
      {
        action: "forward",
        request: {
          url: "http://127.0.0.1:" + other.address().port + "/",
          method: "GET",
          headers: {},
          body: "",
        },
      },
      400,
    );
    await heldFetch;
    await call("intercept", { enabled: false });
    assert.equal(outside, 0);
    const beforeBatch = hits.length;
    await call(
      prefix + "/replay-batch",
      { url: url + "/{{payload}}", payloads: ["api", "denied"] },
      400,
    );
    assert.equal(
      hits.length,
      beforeBatch,
      "entire batch must be checked before its first request",
    );
    const batch = await call(prefix + "/replay-batch", {
      url: url + "/api/tenants/42/invoices?view={{payload}}",
      payloads: ["one", "two"],
    });
    assert.equal(batch.results.length, 2);
    assert.ok(batch.results.every((r) => r.file.startsWith("requests/")));
    const comparison = await call(prefix + "/compare-roles", {
      url: url + "/api/tenants/42/invoices",
      roleA: "Owner A",
      roleB: "Other tenant B",
      headersA: { authorization: "Bearer A" },
      headersB: { authorization: "Bearer B" },
      expectedDenial: "B cannot read tenant A invoice",
    });
    assert.equal(comparison.candidate, true);
    assert.match(comparison.verdict, /UNVERIFIED/);
    const native = await call(prefix + "/pipeline", {
      url,
      stages: ["httpx", "katana", "scan"],
      native: true,
    });
    await service.programs.pipeline.running.get(native.id)?.done;
    const generated = await call(prefix + "/materialize", {});
    assert.ok(
      generated.slices.some((s) => s.slice === "access-control" && s.score > 0),
    );
    const model = await call(prefix + "/files?path=THREAT_MODEL.md");
    assert.match(model.text, /api\/tenants\/42\/invoices/);
    await call(prefix + "/notes", {
      text: "Verify ownership using the saved synthetic invoice pair",
      evidence: comparison.results[0].file,
    });
    assert.equal((await call(prefix + "/records?limit=1")).rows.length, 1);
    const exported = await fetch(
      base + "/api/" + prefix + "/export?q=invoices",
      { headers: { "x-capture-token": token } },
    );
    assert.equal(exported.status, 200);
    const exportedText = await exported.text();
    assert.ok(exportedText.split("\n").filter(Boolean).length > 0);
    assert.ok(!exportedText.includes("SYNTHETIC_PRIVATE_TOKEN"));
    await call(prefix + "/files?path=..%2F..%2Foutside.txt", undefined, 400);
    const folder = service.programs.store.folder(target),
      requests = fs.readdirSync(path.join(folder, "requests"));
    assert.ok(requests.length > 4);
    for (const file of requests)
      assert.ok(
        !fs
          .readFileSync(path.join(folder, "requests", file), "utf8")
          .includes("SYNTHETIC_PRIVATE_TOKEN"),
        file,
      );
    ui = await chromium.launch({ headless: true });
    const view = await ui.newPage({ viewport: { width: 1440, height: 1000 } });
    const errors = [];
    view.on("pageerror", (e) => errors.push(e.message));
    await view.goto(base);
    await view.locator('[data-tab="recon"]').click();
    await view.locator("#pgName").waitFor({ state: "attached" });
    await view.waitForFunction(
      () => document.getElementById("pgName").value === "Integration demo",
    );
    await view.locator("#pgThreat").click();
    await view.waitForFunction(() =>
      document
        .getElementById("pgArtifact")
        .textContent.includes("Threat model"),
    );
    await view
      .locator("#pgUtilityInput")
      .evaluate((e) => (e.closest("details").open = true));
    await view.locator("#pgUtilityInput").fill('{"ok":true}');
    await view.locator("#pgConvert").click();
    await view.waitForFunction(() =>
      document
        .getElementById("pgUtilityResult")
        .textContent.includes('"ok": true'),
    );
    fs.mkdirSync("test-results", { recursive: true });
    await view.screenshot({
      path: "test-results/program-workspace.png",
      fullPage: true,
    });
    assert.deepEqual(errors, []);
    const started = await call(prefix + "/pipeline", {
      url: url + "/slow",
      stages: ["httpx"],
      native: true,
    });
    await call("tools/kill", {});
    await service.programs.pipeline.running.get(started.id)?.done;
    await call(
      "repeater/send",
      { session, url, method: "GET", headers: {} },
      400,
    );
    assert.equal(service.programs.halted, true);
    await call("tools/resume", {});
    assert.equal(service.programs.halted, false);
    const copyRoot = path.resolve("test-results/managed-example");
    fs.mkdirSync(copyRoot, { recursive: true });
    for (const file of ["scope.md", "scope.parsed.json", "THREAT_MODEL.md"])
      fs.copyFileSync(path.join(folder, file), path.join(copyRoot, file));
    fs.cpSync(path.join(folder, "recon"), path.join(copyRoot, "recon"), {
      recursive: true,
    });
    fs.cpSync(path.join(folder, "findings"), path.join(copyRoot, "findings"), {
      recursive: true,
    });
    fs.cpSync(path.join(folder, "notes"), path.join(copyRoot, "notes"), {
      recursive: true,
    });
    fs.cpSync(path.join(folder, "requests"), path.join(copyRoot, "requests"), {
      recursive: true,
    });
  } finally {
    if (ui) await ui.close();
    if (ctx) await ctx.close();
    await service.programs.shutdown();
    await Promise.allSettled([...service.pending]);
    await new Promise((r) => service.server.close(r));
    service.db.close();
    await new Promise((r) => fixture.close(r));
    await new Promise((r) => other.close(r));
    assert.ok(
      path.resolve(root).startsWith(path.resolve(os.tmpdir()) + path.sep),
    );
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test(
  "installed httpx and ffuf execute through the scope gateway against a local fixture",
  {
    skip:
      !fs.existsSync(findBinary("httpx")) || !fs.existsSync(findBinary("ffuf")),
  },
  async (t) => {
    const Database = require("better-sqlite3"),
      { TargetStore } = require("../lib/target-store"),
      { ToolManager } = require("../lib/tool-manager"),
      { ReconPipeline } = require("../lib/recon-pipeline");
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "traceglass-real-cli-")),
      db = new Database(":memory:");
    db.exec(
      "CREATE TABLE sessions(id TEXT PRIMARY KEY,name TEXT,created TEXT);CREATE TABLE traffic(id INTEGER PRIMARY KEY,session TEXT);",
    );
    const seen = [];
    const fixture = http.createServer((req, res) => {
      seen.push(req.url);
      res.writeHead(req.url === "/api" ? 200 : 404, {
        "content-type": "text/html",
      });
      res.end(req.url === "/api" ? "<title>Found API</title>" : "missing");
    });
    await new Promise((r) => fixture.listen(0, "127.0.0.1", r));
    try {
      const store = new TargetStore(db, { root }),
        url = "http://127.0.0.1:" + fixture.address().port,
        target = store.create({
          name: "CLI test",
          policy: "Scope-In\n" + url + "\nScope-Out\n" + url + "/denied",
          reviewed: true,
          activeAllowed: true,
          profile: { rate: 5, maxRequests: 40, timeout: 20 },
        }),
        tools = new ToolManager();
      await tools.detect();
      const pipeline = new ReconPipeline(store, tools),
        r = pipeline.start(target.id, { url, stages: ["httpx", "ffuf"] });
      await r.done;
      const result = pipeline.get(r.run.id);
      assert.equal(
        result.status,
        "finished",
        JSON.stringify({ stages: result.stages, logs: result.logs }),
      );
      assert.ok(seen.includes("/api"));
      assert.ok(!seen.includes("/denied"));
      assert.ok(
        store.records(target.id).some((r) => r.data.source === "httpx"),
      );
    } finally {
      await new Promise((r) => fixture.close(r));
      db.close();
      assert.ok(
        path.resolve(root).startsWith(path.resolve(os.tmpdir()) + path.sep),
      );
      fs.rmSync(root, { recursive: true, force: true });
    }
  },
);
