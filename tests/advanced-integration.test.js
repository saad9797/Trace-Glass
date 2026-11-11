const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { chromium } = require("playwright");
const { advancedTarget } = require("./fixtures/advanced-target");
const { createOobServer } = require("../lib/oob-server");
async function waitFor(fn) {
  for (let i = 0; i < 100; i++) {
    const value = await fn();
    if (value) return value;
    await new Promise((r) => setTimeout(r, 30));
  }
  throw Error("Timed out waiting for local event");
}
test(
  "advanced workflows run end to end: callback → finding, H2 race, editable GraphQL/WS, shared diff, submission and cold artifacts",
  { timeout: 90000 },
  async () => {
    const root = fs.mkdtempSync(
      path.join(os.tmpdir(), "traceglass-advanced-e2e-"),
    );
    process.env.PORT = "0";
    process.env.TRACEGLASS_DB = path.join(root, "capture.sqlite");
    process.env.TRACEGLASS_TARGETS = path.join(root, "targets");
    const receiver = await createOobServer({
        httpPort: 0,
        controlPort: 0,
        dnsPort: 0,
        smtpPort: 0,
      }),
      fixture = await advancedTarget({ callbackOrigin: receiver.httpURL }),
      service = require("../server");
    let browser, context;
    if (!service.server.listening)
      await new Promise((r) => service.server.once("listening", r));
    await service.programs.ready;
    const base = "http://127.0.0.1:" + service.server.address().port,
      bootstrap = await (await fetch(base + "/bootstrap.js")).text(),
      token = JSON.parse(bootstrap.split("=")[1]);
    const call = async (route, body, status = 200) => {
      const r = await fetch(base + "/api/" + route, {
        method: body === undefined ? "GET" : "POST",
        headers: {
          "content-type": "application/json",
          "x-capture-token": token,
        },
        body: body === undefined ? undefined : JSON.stringify(body),
      });
      assert.equal(r.status, status, await r.clone().text());
      return r.json();
    };
    try {
      const target = await call("programs", {
          name: "Advanced E2E",
          policy:
            "Policy\nAuthorized synthetic testing with controlled request bursts and message editing.\nScope-In\n" +
            fixture.url +
            "\n" +
            fixture.h2URL +
            "\nScope-Out\n" +
            fixture.url +
            "/denied",
          reviewed: true,
          activeAllowed: true,
          profile: { rate: 5, maxRequests: 30, timeout: 15 },
        }),
        prefix = "programs/" + target.id;
      await call(prefix + "/oob/config", {
        controlURL: receiver.controlURL,
        callbackURL: receiver.httpURL,
        selfHostedConfirmed: true,
      });
      const oob = await call(prefix + "/oob", {
        targetURL: fixture.url + "/fetch",
      });
      assert.ok(oob.callbackURL.includes(oob.token));
      await call(prefix + "/oob/" + oob.id + "/inject", {
        url: fixture.url + "/fetch?url={{oob}}",
      });
      const observed = await call(prefix + "/oob/" + oob.id + "/poll", {});
      assert.equal(observed.status, "callback-observed");
      assert.ok(observed.events.some((e) => e.correlated));
      await call(
        prefix + "/oob",
        { targetURL: "http://outside.invalid/" },
        400,
      );
      const race = await call(prefix + "/races", {
        url: fixture.h2URL + "/redeem",
        method: "POST",
        headers: { "content-type": "application/json" },
        body: '{"demo":true}',
        count: 4,
        allowBurst: true,
      });
      const finished = await waitFor(async () => {
        const r = (await call(prefix + "/races")).runs.find(
          (r) => r.id === race.id,
        );
        return r.status !== "running" ? r : null;
      });
      assert.equal(finished.status, "finished", JSON.stringify(finished));
      assert.equal(finished.outcomes.length, 4);
      assert.ok(fixture.maxPending > 1);
      assert.ok(finished.preparedRequests.length === 4);
      await call(
        prefix + "/races",
        {
          url: fixture.url + "/denied",
          method: "POST",
          headers: {},
          body: "x",
          count: 3,
          allowBurst: true,
        },
        400,
      );
      const introspection = await call(prefix + "/graphql", {
        url: fixture.url + "/graphql",
        introspection: true,
        variables: {},
        headers: {},
      });
      assert.ok(JSON.parse(introspection.response.text).data.__schema);
      const query = await call(prefix + "/graphql", {
        url: fixture.url + "/graphql",
        query:
          "query Invoice($id: ID!) { invoice(id: $id) { id tenant amount } }",
        variables: { id: 77 },
        operationName: "Invoice",
        headers: { authorization: "Bearer SYNTHETIC_E2E_SECRET" },
      });
      assert.equal(JSON.parse(query.response.text).data.invoice.id, 77);
      await call(
        prefix + "/graphql",
        {
          url: fixture.url + "/denied",
          query: "query { __typename }",
          variables: {},
        },
        400,
      );
      const schema = await call(prefix + "/api-schema", {});
      assert.ok(schema.paths["/graphql"].post);
      assert.ok(
        schema.paths["/graphql"].post["x-observed-auth-headers"].includes(
          "authorization",
        ),
      );
      const comparison = await call(prefix + "/compare", {
        left: { source: "file", path: introspection.file },
        right: { source: "file", path: query.file },
      });
      assert.equal(comparison.body.equal, false);
      const rawCompare = await call(prefix + "/compare", {
        left: {
          source: "paste",
          message: { raw: "HTTP/1.1 200 OK\r\nX-Test: a\r\n\r\none" },
        },
        right: {
          source: "paste",
          message: { raw: "HTTP/1.1 404 Missing\r\nX-Test: b\r\n\r\ntwo" },
        },
      });
      assert.equal(rawCompare.status.after, 404);
      const session = "advanced-browser";
      service.db
        .prepare("INSERT INTO sessions VALUES(?,?,?)")
        .run(session, "Advanced browser", new Date().toISOString());
      service.programs.store.bind(session, target.id);
      context = await service.launch(session, "chromium", true);
      const page = context.pages()[0];
      await context.grantPermissions(["local-network-access"], {
        origin: fixture.url,
      });
      page.on("console", (m) => {
        if (m.type() === "error") console.log("Fixture browser:", m.text());
      });
      await page.goto(fixture.url);
      await page
        .waitForFunction(
          () => window.socket?.readyState === 1,
          {},
          { timeout: 5000 },
        )
        .catch(async (e) => {
          throw Error(
            "WS open failed; upgrades " +
              fixture.upgrades +
              "; state " +
              JSON.stringify(await call(prefix + "/websockets")) +
              "; " +
              e.message,
          );
        });
      const socket = await waitFor(async () =>
        (await call(prefix + "/websockets")).connections.find((c) => c.open),
      );
      assert.equal(fixture.upgrades, 1);
      await call(prefix + "/websockets/" + socket.id + "/settings", {
        enabled: true,
      });
      await page.evaluate(() => window.socket.send("held-original"));
      const held = await waitFor(async () =>
        (await call(prefix + "/websockets")).queue.find(
          (q) => q.direction === "client-to-server",
        ),
      );
      assert.equal(await page.evaluate(() => window.messages.length), 0);
      await call(prefix + "/websocket-message/" + held.id, {
        action: "forward",
        message: "edited",
        encoding: "utf8",
      });
      const returning = await waitFor(async () =>
        (await call(prefix + "/websockets")).queue.find(
          (q) => q.direction === "server-to-client",
        ),
      );
      await call(prefix + "/websocket-message/" + returning.id, {
        action: "forward",
      });
      await page.waitForFunction(() =>
        window.messages.includes("server:edited"),
      );
      await call(prefix + "/websockets/" + socket.id + "/settings", {
        enabled: false,
      });
      const frame = (await call(prefix + "/websockets")).frames.find(
        (f) => f.id === held.id,
      );
      assert.ok(frame);
      await call(prefix + "/websockets/" + socket.id + "/replay", {
        frameId: frame.id,
        direction: "client-to-server",
      });
      await page.waitForFunction(() =>
        window.messages.includes("server:held-original"),
      );
      await call(prefix + "/websockets/" + socket.id + "/replay", {
        message: "AQID",
        encoding: "base64",
        direction: "client-to-server",
      });
      await waitFor(async () =>
        (await call(prefix + "/websockets")).frames.some((f) => f.binary),
      );
      const upgrades = fixture.upgrades;
      await page.evaluate(
        (url) => {
          const denied = new WebSocket(url);
          denied.onerror = () => {};
        },
        fixture.url.replace("http", "ws") + "/denied",
      );
      await new Promise((r) => setTimeout(r, 100));
      assert.equal(fixture.upgrades, upgrades);
      const repeaterTest = await call(prefix + "/oob", {
        targetURL: fixture.url + "/fetch",
      });
      const replayRequest = {
        session,
        url:
          fixture.url +
          "/fetch?url=" +
          encodeURIComponent(repeaterTest.callbackURL) +
          "&delay=1500",
        method: "GET",
        headers: {},
        timeout: 1000,
      };
      const replayed = await call("repeater/send", replayRequest);
      assert.equal(
        replayed.response.status,
        0,
        "callback correlation must survive a target response timeout",
      );
      const replayHit = await call(
        prefix + "/oob/" + repeaterTest.id + "/poll",
        {},
      );
      assert.equal(replayHit.attempt.transport, "repeater-start");
      assert.equal(replayHit.attempt.repeaterId, replayed.id);
      assert.ok(replayHit.events.some((e) => e.correlated));
      await call("repeater/send", replayRequest, 400);
      const reportFields = {
        verified: true,
        title: "Synthetic callback observation",
        summary: "A controlled target called its configured receiver.",
        steps: "1. Inject unique local callback\n2. Poll receiver",
        impact: "Synthetic observation only; real impact requires review.",
        poc: "See " + observed.attempt.requestFile,
        suggestedFix: "Validate outbound destinations and permissions.",
        severity: "Informational",
      };
      await call(
        prefix + "/submission-findings/" + observed.finding.id,
        reportFields,
      );
      const response = await fetch(
        base + "/api/" + prefix + "/report?format=hackerone",
        { headers: { "x-capture-token": token } },
      );
      assert.equal(response.status, 200);
      const report = await response.json();
      assert.equal(report.findings[0].status, "VERIFIED_BY_TESTER");
      assert.ok(report.findings[0].steps_to_reproduce);
      const markdownResponse = await fetch(
        base + "/api/" + prefix + "/report?format=markdown",
        { headers: { "x-capture-token": token } },
      );
      assert.match(await markdownResponse.text(), /Suggested fix/);
      await call(prefix + "/materialize", {});
      const folder = service.programs.store.folder(target),
        model = fs.readFileSync(path.join(folder, "THREAT_MODEL.md"), "utf8");
      assert.match(model, /Active test evidence/);
      assert.match(model, new RegExp(oob.token));
      assert.match(model, new RegExp(race.id));
      const active = JSON.parse(
        fs.readFileSync(path.join(folder, "recon/active-tests.json")),
      );
      assert.ok(active.oob[0].events.some((e) => e.correlated));
      assert.ok(
        active.race[0].requestFiles.every((f) =>
          fs.existsSync(path.join(folder, f)),
        ),
      );
      assert.ok(fs.existsSync(path.join(folder, observed.finding.file)));
      assert.ok(
        !fs
          .readFileSync(
            path.join(folder, "recon/openapi.inferred.json"),
            "utf8",
          )
          .includes("SYNTHETIC_E2E_SECRET"),
      );
      browser = await chromium.launch({ headless: true });
      const ui = await browser.newPage({
          viewport: { width: 1440, height: 1000 },
        }),
        errors = [];
      ui.on("pageerror", (e) => errors.push(e.message));
      await ui.goto(base);
      await ui.locator('[data-tab="advanced"]').click();
      await ui.locator("#atOobGenerate").waitFor();
      await ui.waitForFunction(
        () => document.getElementById("atProgram").value !== "",
      );
      await ui.locator('[data-advanced="graphql"]').click();
      await ui.locator("#atGraphqlUrl").fill(fixture.url + "/graphql");
      await ui
        .locator("#atGraphqlQuery")
        .fill(
          "query Invoice($id: ID!) { invoice(id: $id) { id tenant amount } }",
        );
      await ui.locator("#atGraphqlVariables").fill('{"id":88}');
      await ui.locator("#atGraphqlRepeater").click();
      await ui.locator("#repeatSend").waitFor();
      assert.equal(await ui.locator("#repeatMethod").inputValue(), "POST");
      assert.equal(
        JSON.parse(await ui.locator("#repeatBody").inputValue()).variables.id,
        88,
      );
      await ui.locator("#repeatSend").click();
      await ui.waitForFunction(() =>
        document.getElementById("repeatSummary").textContent.includes("200"),
      );
      await ui.locator('[data-tab="advanced"]').click();
      await ui.locator('[data-advanced="compare"]').click();
      await ui.locator("#atCompareRun").click();
      await ui.waitForFunction(() =>
        document
          .getElementById("atCompareResult")
          .textContent.includes("Status 200"),
      );
      await ui.locator('[data-advanced="reports"]').click();
      await ui.waitForFunction(
        () => document.getElementById("atFinding").options.length >= 2,
      );
      const downloadPromise = ui.waitForEvent("download");
      await ui.locator("#atReportAllJson").click();
      const download = await downloadPromise;
      const downloaded = JSON.parse(
        fs.readFileSync(await download.path(), "utf8"),
      );
      assert.ok(downloaded.findings.length >= 2);
      await ui.locator('[data-tab="race"]').click();
      await ui.locator("#atRaceForm").waitFor();
      assert.equal(await ui.locator("#atRaceMode").inputValue(), "h2-barrier");
      assert.equal(
        await ui.locator("#workspaceHeading").textContent(),
        "Race Test",
      );
      assert.equal(
        await ui.locator('[data-tab="race"]').getAttribute("aria-current"),
        "page",
      );
      assert.equal(await ui.locator(".stats").isVisible(), false);
      await ui.locator('[data-tab="race"]').focus();
      await ui.keyboard.press("ArrowDown");
      assert.equal(
        await ui
          .locator('[data-tab="advanced"]')
          .evaluate((node) => node === document.activeElement),
        true,
      );
      fs.mkdirSync("test-results", { recursive: true });
      await ui.locator("#toast").waitFor({ state: "hidden" });
      await ui.evaluate(() => window.scrollTo(0, 0));
      await ui.screenshot({
        path: "test-results/advanced-race.png",
        fullPage: true,
      });
      await ui.setViewportSize({ width: 390, height: 844 });
      await ui.evaluate(() => window.scrollTo(0, 0));
      await ui.screenshot({
        path: "test-results/workspace-mobile.png",
        fullPage: true,
      });
      assert.ok(
        await ui.evaluate(
          () => document.documentElement.scrollWidth <= window.innerWidth + 1,
        ),
        "mobile workspace must not overflow horizontally",
      );
      await ui.locator('[data-tab="advanced"]').click();
      await ui.locator('[data-advanced="compare"]').click();
      assert.equal(
        await ui
          .locator('[data-advanced="compare"]')
          .getAttribute("aria-pressed"),
        "true",
      );
      await ui.locator('[data-tab="traffic"]').click();
      assert.equal(await ui.locator(".stats").isVisible(), true);
      await ui.locator(".workspaceHelp summary").click();
      await ui.locator("#guideScope").click();
      assert.equal(
        await ui.locator("#workspaceHeading").textContent(),
        "Recon & scope",
      );
      await ui.setViewportSize({ width: 1440, height: 1000 });
      assert.deepEqual(errors, []);
      await call("tools/kill", {});
      await call(
        prefix + "/graphql",
        {
          url: fixture.url + "/graphql",
          query: "query { __typename }",
          variables: {},
        },
        400,
      );
      assert.ok(
        !(await call(prefix + "/websockets")).connections.some((c) => c.open),
      );
      const exportedFolder = path.resolve(
        "test-results/advanced-example",
        target.id,
      );
      fs.cpSync(folder, exportedFolder, {
        recursive: true,
      });
      fs.writeFileSync(
        "test-results/advanced-example-latest.json",
        JSON.stringify({ target: target.id, folder: exportedFolder }, null, 2),
      );
    } finally {
      if (browser) await browser.close();
      if (context) await context.close();
      await service.programs.shutdown();
      await Promise.allSettled([...service.pending]);
      await new Promise((r) => service.server.close(r));
      service.db.close();
      await fixture.close();
      await receiver.close();
      assert.ok(
        path.resolve(root).startsWith(path.resolve(os.tmpdir()) + path.sep),
      );
      fs.rmSync(root, { recursive: true, force: true });
    }
  },
);
