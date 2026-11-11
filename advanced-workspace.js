const fs = require("node:fs");
const crypto = require("node:crypto");
const { atomic, redact, safePath } = require("./lib/evidence-files");
const { decision } = require("./lib/program-scope");
const { OobWorkspace } = require("./lib/oob-workspace");
const { SocketWorkbench } = require("./lib/socket-workbench");
const { runRace } = require("./lib/race-test");
const { compareMessages } = require("./lib/message-diff");
const { materializeAPI } = require("./lib/api-inference");
const {
  buildReport,
  reviewFinding,
  findingDocuments,
} = require("./lib/finding-report");
const { requestSpec, sendRequest } = require("./workbench");
const INTROSPECTION =
  "query TraceglassIntrospection { __schema { queryType { name } mutationType { name } subscriptionType { name } types { kind name description fields(includeDeprecated: true) { name args { name type { kind name ofType { kind name ofType { kind name } } } } type { kind name ofType { kind name ofType { kind name } } } } inputFields { name type { kind name ofType { kind name } } } } } }";
function mountAdvanced(app, { store, guard, isHalted }) {
  const db = store.db,
    oob = new OobWorkspace(store, guard),
    sockets = new SocketWorkbench(store, guard),
    operations = new Map();
  db.exec(
    "CREATE TABLE IF NOT EXISTS race_runs(id TEXT PRIMARY KEY,target TEXT,created TEXT,status TEXT,document TEXT);CREATE INDEX IF NOT EXISTS race_target ON race_runs(target,created);",
  );
  db.prepare(
    "UPDATE race_runs SET status='interrupted' WHERE status='running'",
  ).run();
  const route = (method, url, fn) =>
    app[method](url, async (req, res, next) => {
      try {
        const value = await fn(req, res);
        if (value !== undefined && !res.headersSent) res.json(value);
      } catch (e) {
        next(e);
      }
    });
  const scoped = (target, url, options = {}) =>
    guard(url, { target, ...options });
  const active = () => {
    if (isHalted()) throw Error("Global kill switch is engaged");
  };
  const races = (target) =>
    db
      .prepare(
        "SELECT id,created,status,document FROM race_runs WHERE target=? ORDER BY created DESC LIMIT 50",
      )
      .all(target)
      .map((r) => ({ ...r, ...JSON.parse(r.document), document: undefined }));
  const prior = store.afterMaterialize;
  store.afterMaterialize = (target, context) => {
    prior?.(target, context);
    const api = materializeAPI(store, target),
      tests = oob.list(target),
      race = races(target),
      ws = sockets.list(target);
    atomic(context.folder, "recon/active-tests.json", {
      oob: tests,
      race,
      websockets: redact(ws),
      note: "All outcomes are observations. OOB token/timestamp correlation, race variance and WS responses need manual root-cause/impact verification.",
    });
    const file = safePath(context.folder, "THREAT_MODEL.md");
    fs.appendFileSync(
      file,
      "\n## Active test evidence and protocol coverage\n\n- Inferred API schema: recon/openapi.inferred.json (" +
        Object.keys(api.paths).length +
        " observed route patterns; not a verified contract).\n- OOB tests: " +
        tests.length +
        "; correlated callback tests: " +
        tests.filter((t) => t.finding).length +
        ". See recon/oob/*.json and linked request files. No root-cause verdict is inferred.\n- Race tests: " +
        race.length +
        "; see recon/races/<id>.json and .md. HTTP/2 END_STREAM release is not a guaranteed single TCP packet.\n- Browser WebSocket connections: " +
        ws.length +
        "; messages are under requests/websocket/.\n- GraphQL: explicit introspection and editable query/variables via Repeater; schema/authz semantics unverified.\n- gRPC editing/testing: NOT IMPLEMENTED.\n\n" +
        tests
          .filter((t) => t.attempt)
          .slice(0, 20)
          .map(
            (t) =>
              "- OOB " +
              t.id +
              ": " +
              t.status +
              "; token " +
              t.token +
              "; attempt " +
              t.attempt.requestFile +
              "; events recon/oob/" +
              t.id +
              ".json",
          )
          .join("\n") +
        "\n" +
        race
          .slice(0, 20)
          .map(
            (r) =>
              "- Race " +
              r.id +
              ": " +
              r.status +
              "; results recon/races/" +
              r.id +
              ".json",
          )
          .join("\n") +
        "\n",
    );
  };
  route("post", "/api/programs/:id/oob/config", async (req) => {
    active();
    return oob.track(oob.configure(req.params.id, req.body));
  });
  route("get", "/api/programs/:id/oob", (req) => ({
    tests: oob.list(req.params.id),
  }));
  route("post", "/api/programs/:id/oob", async (req) => {
    active();
    const r = await oob.track(oob.create(req.params.id, req.body));
    store.materialize(req.params.id);
    return r;
  });
  route("post", "/api/programs/:id/oob/:test/inject", async (req) => {
    active();
    return oob.track(oob.inject(req.params.id, req.params.test, req.body));
  });
  route("post", "/api/programs/:id/oob/:test/poll", async (req) => {
    active();
    return oob.track(oob.poll(req.params.id, req.params.test));
  });
  route("post", "/api/programs/:id/oob/:test/watch", (req) => {
    active();
    return oob.watch(req.params.id, req.params.test, req.body.enabled);
  });
  route("post", "/api/programs/:id/races", (req) => {
    active();
    const target = store.get(req.params.id),
      input = req.body,
      count = Number(input.count || 5);
    if (
      !Number.isInteger(count) ||
      count < 2 ||
      count > 10 ||
      count > target.profile.maxRequests
    )
      throw Error("Race size exceeds the bounded target budget (2–10)");
    if (input.allowBurst !== true)
      throw Error("Confirm the program permits this burst");
    if (
      /no\s+race|race\s+testing\s+(?:is\s+)?(?:prohibited|not allowed)/i.test(
        target.scope.verbatim,
      )
    )
      throw Error("Policy prohibits race testing");
    requestSpec({ ...input, headers: input.headers || {} });
    scoped(target.id, input.url, {
      active: true,
      automation: true,
      method: input.method || "GET",
      headers: input.headers || {},
    });
    if (operations.size >= 3)
      throw Error("At most three advanced operations at once");
    const id = crypto.randomUUID(),
      controller = new AbortController(),
      created = new Date().toISOString();
    const persist = (status, data) => {
      db.prepare(
        "INSERT INTO race_runs VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,document=excluded.document",
      ).run(id, target.id, created, status, JSON.stringify(redact(data)));
      atomic(store.folder(target), "recon/races/" + id + ".json", {
        id,
        status,
        created,
        ...redact(data),
      });
    };
    const prepared = [];
    for (let index = 0; index < count; index++) {
      const saved = store.saveRequest(
        target.id,
        {
          url: input.url,
          method: input.method || "GET",
          headers: input.headers || {},
          body: input.body || "",
          encoding: input.encoding || "utf8",
        },
        {
          status: 0,
          text: "Prepared race attempt; actual transmission is not yet confirmed",
        },
        "race:" + id + ":prepared:" + index,
      );
      prepared.push("requests/" + saved.id + ".json");
    }
    persist("running", {
      mode: input.mode || "h2-barrier",
      url: input.url,
      count,
      preparedRequests: prepared,
    });
    operations.set(id, { controller, done: null });
    const done = (async () => {
      try {
        const result = await runRace(input, {
          signal: controller.signal,
          guard: (url, options) => scoped(target.id, url, options),
        });
        const files = result.responses.map((response, index) => {
          const saved = store.saveRequest(
            target.id,
            result.request,
            response,
            "race:" + id + ":" + index,
          );
          return "requests/" + saved.id + ".json";
        });
        const { responses, request, ...summary } = result;
        summary.url = input.url;
        summary.requestFiles = files;
        summary.preparedRequests = prepared;
        persist("finished", summary);
        atomic(
          store.folder(target),
          "recon/races/" + id + ".md",
          "# Race test " +
            id +
            "\n\n" +
            result.limitation +
            "\n\n" +
            result.verdict +
            "\n\nStatistics:\n" +
            JSON.stringify(result.statistics, null, 2) +
            "\n\nEvidence:\n" +
            files.map((f) => "- " + f).join("\n") +
            "\n",
        );
      } catch (e) {
        persist(controller.signal.aborted ? "cancelled" : "failed", {
          error: redact(e.message),
          mode: input.mode || "h2-barrier",
          url: input.url,
          preparedRequests: prepared,
          coverage:
            "These files record prepared attempts; failed/cancelled transport does not prove which requests reached the application.",
        });
      } finally {
        operations.delete(id);
        store.materialize(target.id);
      }
    })();
    if (operations.has(id)) operations.get(id).done = done;
    done.catch((e) =>
      console.error("Race finalization failed:", redact(e.message)),
    );
    return { id, status: "running" };
  });
  route("get", "/api/programs/:id/races", (req) => {
    store.get(req.params.id);
    return { runs: races(req.params.id) };
  });
  route("post", "/api/programs/:id/races/:run/cancel", (req) => {
    const row = db
      .prepare("SELECT id FROM race_runs WHERE id=? AND target=?")
      .get(req.params.run, req.params.id);
    if (!row) throw Error("Unknown race");
    operations.get(req.params.run)?.controller.abort(Error("Race cancelled"));
    return { ok: true };
  });
  route("post", "/api/programs/:id/graphql", async (req) => {
    if (operations.size >= 3)
      throw Error("At most three advanced operations at once");
    active();
    const target = store.get(req.params.id),
      input = req.body,
      query = input.introspection ? INTROSPECTION : String(input.query || "");
    if (!query.trim() || query.length > 65536)
      throw Error("A GraphQL query of at most 64 KiB is required");
    if (
      input.variables !== undefined &&
      (!input.variables ||
        typeof input.variables !== "object" ||
        Array.isArray(input.variables))
    )
      throw Error("GraphQL variables must be a JSON object");
    const request = {
      url: input.url,
      method: "POST",
      headers: { ...(input.headers || {}), "content-type": "application/json" },
      body: JSON.stringify({
        query,
        variables: input.variables || {},
        ...(input.operationName
          ? { operationName: String(input.operationName) }
          : {}),
      }),
      encoding: "utf8",
    };
    const spec = requestSpec(request);
    scoped(target.id, spec.url, {
      active: true,
      method: "POST",
      headers: spec.headers,
      automation: input.introspection === true,
    });
    if (spec.body.length > 1024 * 1024)
      throw Error("GraphQL request exceeds 1 MiB");
    const id = crypto.randomUUID(),
      controller = new AbortController();
    let complete;
    operations.set(id, {
      controller,
      done: new Promise((resolve) => (complete = resolve)),
    });
    try {
      const response = await sendRequest(spec, {
          timeout: 15000,
          signal: controller.signal,
          maxBody: 1024 * 1024,
        }),
        saved = store.saveRequest(
          target.id,
          request,
          response,
          input.introspection ? "graphql-introspection" : "graphql-query",
        );
      if (input.introspection)
        atomic(store.folder(target), "recon/graphql-introspection.json", {
          url: input.url,
          status: response.status,
          result: redact(response.text),
          note: "Introspection may be disabled or return errors; read the actual result. Responses above workspace preview limits are not evidence of a complete schema.",
        });
      store.materialize(target.id);
      return {
        request,
        response: {
          ...response,
          bodyBase64: undefined,
          text: redact(response.text),
        },
        file: "requests/" + saved.id + ".json",
      };
    } finally {
      complete();
      operations.delete(id);
    }
  });
  function message(target, selection = {}) {
    if (selection.source === "paste") return selection.message || {};
    if (selection.source === "file") {
      if (!String(selection.path).startsWith("requests/"))
        throw Error("Choose a saved request file");
      const file = safePath(store.folder(store.get(target)), selection.path);
      if (fs.statSync(file).size > 1048576)
        throw Error("Saved message exceeds comparer limit");
      return JSON.parse(fs.readFileSync(file, "utf8"));
    }
    if (selection.source === "traffic") {
      const row = db
        .prepare(
          "SELECT id,url,method,status,requestHeaders,substr(requestBody,1,1048576) requestBody,length(requestBody) requestLength,CASE WHEN length(requestBase64)<=1400000 THEN requestBase64 ELSE NULL END requestBase64,responseHeaders,substr(text,1,1048576) text,length(text) textLength,length(body) size,CASE WHEN length(body)<=1048576 THEN body ELSE NULL END bodyPreview,duration FROM traffic WHERE id=?",
        )
        .get(Number(selection.id));
      if (!row) throw Error("Unknown traffic");
      if (!decision(store.get(target).scope, row.url).allowed)
        throw Error("Traffic is outside target scope");
      return {
        request: {
          url: row.url,
          method: row.method,
          headers: JSON.parse(row.requestHeaders || "{}"),
          body: row.requestBody,
          ...(row.requestBase64 ? { bodyBase64: row.requestBase64 } : {}),
          bodyUnavailable: row.requestLength > 1048576,
        },
        response: {
          status: row.status,
          headers: JSON.parse(row.responseHeaders || "{}"),
          text: row.text,
          size: row.size,
          ...(row.bodyPreview !== null
            ? { bodyBase64: Buffer.from(row.bodyPreview).toString("base64") }
            : {}),
          bodyUnavailable:
            row.size > 1048576 ||
            row.textLength > 1048576 ||
            (row.bodyPreview === null && !row.text),
          duration: row.duration,
        },
      };
    }
    if (selection.source === "repeater") {
      const row = db
        .prepare("SELECT request,response FROM repeater WHERE id=?")
        .get(selection.id);
      if (!row) throw Error("Unknown Repeater result");
      const request = JSON.parse(row.request);
      if (!decision(store.get(target).scope, request.url).allowed)
        throw Error("Repeater result is outside target scope");
      const response = JSON.parse(row.response);
      return { request, response };
    }
    throw Error("Select paste, file, traffic or repeater messages");
  }
  route("post", "/api/programs/:id/compare", (req) => {
    store.get(req.params.id);
    const left = message(req.params.id, req.body.left),
      right = message(req.params.id, req.body.right);
    return compareMessages(
      req.body.side === "request" ? left.request || left : left,
      req.body.side === "request" ? right.request || right : right,
      req.body,
    );
  });
  route("get", "/api/programs/:id/compare-options", (req) => {
    const target = store.get(req.params.id),
      allowed = (url) => decision(target.scope, url).allowed;
    const traffic = db
      .prepare(
        "SELECT t.id,t.url,t.method,t.status FROM traffic t JOIN program_sessions p ON p.session=t.session WHERE p.target=? ORDER BY t.id DESC LIMIT 100",
      )
      .all(target.id)
      .filter((r) => allowed(r.url));
    const repeater = db
      .prepare(
        "SELECT r.id,json_extract(r.request,'$.url') url,json_extract(r.request,'$.method') method FROM repeater r JOIN program_sessions p ON p.session=r.session WHERE p.target=? ORDER BY r.created DESC LIMIT 100",
      )
      .all(target.id)
      .filter((r) => allowed(r.url));
    const files = new Set();
    for (const r of store.records(target.id, {
      kind: "endpoint",
      limit: 200,
    })) {
      if (r.data.requestFile) files.add(r.data.requestFile);
      for (const o of (r.data.observations || []).slice(-5))
        if (o.requestFile) files.add(o.requestFile);
    }
    return {
      traffic: redact(traffic),
      repeater: redact(repeater),
      files: [...files].slice(0, 200),
    };
  });
  route("get", "/api/programs/:id/websockets", (req) => ({
    connections: sockets.list(req.params.id),
    frames: sockets.frames(req.params.id, req.query),
    queue: sockets.queue(req.params.id),
  }));
  route("post", "/api/programs/:id/websockets/:socket/settings", (req) => {
    active();
    return sockets.settings(req.params.id, req.params.socket, req.body.enabled);
  });
  route("post", "/api/programs/:id/websocket-message/:message", (req) => {
    active();
    return sockets.resolve(req.params.id, req.params.message, req.body);
  });
  route("post", "/api/programs/:id/websockets/:socket/replay", (req) => {
    active();
    return sockets.replay(req.params.id, req.params.socket, req.body);
  });
  route("post", "/api/programs/:id/websockets/:socket/close", (req) => {
    sockets.connection(req.params.id, req.params.socket);
    sockets.close(req.params.socket);
    return { ok: true };
  });
  route("post", "/api/programs/:id/api-schema", (req) => {
    store.get(req.params.id);
    return materializeAPI(store, req.params.id);
  });
  route("get", "/api/programs/:id/submission-findings", (req) => ({
    findings: findingDocuments(store, req.params.id)
      .slice(0, 500)
      .map((r) => ({ ...JSON.parse(r.document), id: r.key })),
  }));
  route("post", "/api/programs/:id/submission-findings/:finding", (req) =>
    reviewFinding(store, req.params.id, req.params.finding, req.body),
  );
  route("get", "/api/programs/:id/report", async (req, res) => {
    const { report, markdown } = buildReport(store, req.params.id, {
      findingId: req.query.findingId,
    });
    const json = req.query.format === "hackerone";
    res
      .attachment(json ? "submission-report.json" : "submission-report.md")
      .type(json ? "application/json" : "text/markdown")
      .send(json ? JSON.stringify(report, null, 2) : markdown);
  });
  const kill = () => {
    oob.kill();
    sockets.kill();
    for (const operation of operations.values())
      operation.controller.abort(Error("Global stop"));
  };
  return {
    oob,
    sockets,
    operations,
    races,
    kill,
    shutdown: async () => {
      kill();
      await Promise.allSettled(
        [...operations.values()]
          .map((o) => o.done)
          .filter(Boolean)
          .concat([...oob.pending]),
      );
    },
    compareMessages,
  };
}
module.exports = { mountAdvanced, INTROSPECTION };
