const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { TargetStore } = require("./lib/target-store");
const { ToolManager, runProcess } = require("./lib/tool-manager");
const { ReconPipeline } = require("./lib/recon-pipeline");
const { parseScope, decision, assertScope } = require("./lib/program-scope");
const { redact, atomic, safePath } = require("./lib/evidence-files");
const { requestSpec, sendRequest } = require("./workbench");

function mountTargets(
  app,
  { db, root, tools, fetcher, runner, onKill = async () => {} },
) {
  const store = new TargetStore(db, { root });
  const configFile = path.resolve("data/tool-config.json");
  let config = {};
  try {
    config = JSON.parse(fs.readFileSync(configFile, "utf8"));
  } catch {}
  tools ||= new ToolManager(config);
  const pipeline = new ReconPipeline(store, tools, { fetcher, runner });
  const operations = new Set();
  let halted = false;
  const ready = tools.detect().catch(() => []);
  const guard = (url, options = {}) => {
    if (halted)
      throw Error(
        "Global kill switch is engaged; resume explicitly in Scope & Tools",
      );
    if (options.target) {
      const host = Object.entries(options.headers || {}).find(
        ([k]) => k.toLowerCase() === "host",
      )?.[1];
      if (
        host &&
        String(host).toLowerCase() !== new URL(url).host.toLowerCase()
      )
        throw Error("Scope blocked: Host override differs from scoped URL");
      return {
        ...assertScope(store.get(options.target).scope, url, options),
        strict: true,
      };
    }
    return store.guard(url, options);
  };
  const route = (method, url, fn) =>
    app[method](url, async (req, res, next) => {
      try {
        const value = await fn(req, res);
        if (value !== undefined && !res.headersSent) res.json(value);
      } catch (e) {
        next(e);
      }
    });
  const advanced = require("./advanced-workspace").mountAdvanced(app, {store,guard,isHalted:()=>halted});
  route("get", "/api/programs", () => ({
    targets: store.list(),
    active: store.active()?.id || null,
    halted,
    warning: store.active()
      ? null
      : "Legacy unscoped mode: create/select a program to enforce its policy.",
  }));
  route("post", "/api/programs/parse", (req) =>
    parseScope(req.body.policy || "", req.body),
  );
  route("post", "/api/programs", (req) => {
    if (pipeline.running.size)
      throw Error("Finish or cancel pipeline runs before switching programs");
    return store.create(req.body);
  });
  route("get", "/api/programs/:id", (req) => store.get(req.params.id));
  route("post", "/api/programs/:id/select", (req) => {
    if (pipeline.running.size)
      throw Error("Finish or cancel pipeline runs before switching programs");
    return store.select(req.params.id);
  });
  route("post", "/api/programs/:id/update", (req) => {
    if (pipeline.running.size)
      throw Error("Cancel pipeline runs before changing their policy");
    return store.update(req.params.id, req.body);
  });
  route("post", "/api/programs/:id/check", (req) =>
    decision(store.get(req.params.id).scope, req.body.url, req.body),
  );
  route("get", "/api/programs/:id/records", (req) => ({
    rows: store.records(req.params.id, req.query),
  }));
  route("get", "/api/programs/:id/export", async (req, res) => {
    store.get(req.params.id);
    res.attachment("program-inventory.jsonl").type("application/x-ndjson");
    let after = 0;
    while (!res.destroyed) {
      const rows = store.records(req.params.id, {
        after,
        limit: 500,
        q: String(req.query.q || ""),
        kind: String(req.query.kind || ""),
      });
      if (!rows.length) break;
      for (const row of rows) {
        if (res.destroyed) break;
        if (!res.write(JSON.stringify(row) + "\n"))
          await new Promise((resolve) => {
            const finish = () => {
              res.off("drain", finish);
              res.off("close", finish);
              resolve();
            };
            res.once("drain", finish);
            res.once("close", finish);
          });
      }
      after = rows.at(-1).id;
      await new Promise((resolve) => setImmediate(resolve));
    }
    res.end();
  });
  route("post", "/api/programs/:id/notes", (req) =>
    store.note(req.params.id, req.body),
  );
  route("post", "/api/programs/:id/findings", (req) => {
    const r = store.finding(req.params.id, req.body);
    store.materialize(req.params.id);
    return r;
  });
  route("post", "/api/programs/:id/request", (req) => {
    const t = store.get(req.params.id);
    const url = new URL(req.body.url).href;
    assertScope(t.scope, url);
    let session = req.body.session;
    if (!session) {
      session = crypto.randomUUID();
      db.prepare("INSERT INTO sessions VALUES(?,?,?)").run(
        session,
        t.name + " / requests",
        new Date().toISOString(),
      );
    }
    store.bind(session, t.id);
    const method = String(req.body.method || "GET").toUpperCase();
    requestSpec({
      url,
      method: method === "UNKNOWN" ? "GET" : method,
      headers: {},
      body: "",
    });
    let request = {
      url,
      method: method === "UNKNOWN" ? "GET" : method,
      headers: {},
      body: "",
      encoding: "utf8",
    };
    if (req.body.trafficId) {
      const row = db
        .prepare("SELECT * FROM traffic WHERE id=? AND session=?")
        .get(Number(req.body.trafficId), session);
      if (!row) throw Error("Unknown traffic record");
      request = {
        url: row.url,
        method: row.method,
        headers: JSON.parse(row.requestHeaders || "{}"),
        body: row.requestBody || "",
        encoding: "utf8",
      };
    }
    const saved = store.saveRequest(t.id, request, {}, "send-to-repeater");
    return { session, request, savedFile: "requests/" + saved.id + ".json" };
  });
  route("post", "/api/programs/:id/collect", (req) => {
    const t = store.get(req.params.id),
      session = req.body.session;
    if (!session) throw Error("Choose a capture session");
    store.bind(session, t.id);
    let count = 0,
      skipped = 0;
    const traffic = db
      .prepare(
        "SELECT id,url,method,status,requestHeaders,requestBody,responseHeaders,substr(text,1,65536) text FROM traffic WHERE session=? ORDER BY id DESC LIMIT 5000",
      )
      .all(session);
    for (const row of traffic) {
      if (!decision(t.scope, row.url).allowed) {
        skipped++;
        continue;
      }
      store.saveRequest(
        t.id,
        {
          url: row.url,
          method: row.method,
          headers: JSON.parse(row.requestHeaders || "{}"),
          body: row.requestBody || "",
        },
        {
          status: row.status,
          headers: JSON.parse(row.responseHeaders || "{}"),
          text: row.text || "",
        },
        "capture:" + row.id,
      );
      count++;
    }
    const jobs = db
      .prepare(
        "SELECT id FROM recon_jobs WHERE session=? ORDER BY created DESC LIMIT 10",
      )
      .all(session);
    for (const job of jobs)
      for (const row of db
        .prepare(
          "SELECT category,key,data FROM recon_records WHERE job=? ORDER BY id DESC LIMIT 5000",
        )
        .all(job.id)) {
        const data = JSON.parse(row.data),
          url = data.url || (/^https?:\/\//.test(row.key) ? row.key : null);
        if (!url || !decision(t.scope, url).allowed) continue;
        store.add(
          t.id,
          ["hosts", "subdomains"].includes(row.category) ? "host" : "endpoint",
          row.category + " " + row.key,
          {
            ...data,
            url,
            method: data.method || "UNKNOWN",
            source: "recon:" + job.id,
          },
        );
        count++;
      }
    const analysis = store.materialize(t.id);
    return {
      count,
      skipped,
      analysis,
      coverage:
        "Latest 5,000 captured rows and latest 10 recon runs (5,000 records each); repeat collection overwrites inventory keys but preserves request snapshots.",
    };
  });
  route("post", "/api/programs/:id/materialize", (req) =>
    store.materialize(req.params.id),
  );
  route("get", "/api/programs/:id/files", (req) => {
    const target = store.get(req.params.id),
      folder = store.folder(target),
      relative = String(req.query.path || "THREAT_MODEL.md");
    const file = safePath(folder, relative);
    if (
      !fs.existsSync(file) ||
      !fs.statSync(file).isFile() ||
      fs.statSync(file).size > 2 * 1024 * 1024
    )
      throw Error("File unavailable or exceeds preview limit");
    return { path: relative, text: fs.readFileSync(file, "utf8") };
  });
  route("get", "/api/tools", async () => {
    await ready;
    return {
      tools: tools.status,
      config: tools.config,
      scopeLimit:
        "Active CLI adapters are cooperative clients of a local scope gateway, not sandboxed plugins. HTTPS tunnels require whole-origin grants and count connections, not requests.",
    };
  });
  route("post", "/api/tools/config", async (req) => {
    if (pipeline.running.size)
      throw Error("Cancel tool runs before changing executables");
    const paths = req.body.paths || {};
    for (const [name, binary] of Object.entries(paths)) {
      if (
        !require("./lib/tool-manager").TOOLS[name] ||
        typeof binary !== "string" ||
        !path.isAbsolute(binary)
      )
        throw Error("Use known tool names and absolute executable paths");
    }
    config = { paths };
    atomic(path.dirname(configFile), path.basename(configFile), config);
    tools.config = config;
    await tools.detect();
    return { tools: tools.status };
  });
  route("post", "/api/tools/refresh", async () => ({
    tools: await tools.detect(),
  }));
  route("post", "/api/programs/:id/pipeline/preview", async (req) => {
    await ready;
    return pipeline.preview(store.get(req.params.id), req.body);
  });
  route("post", "/api/programs/:id/pipeline", async (req) => {
    if (halted) throw Error("Kill switch engaged");
    await ready;
    if (halted) throw Error("Kill switch engaged");
    const { run } = pipeline.start(req.params.id, req.body);
    return { id: run.id, status: run.status };
  });
  route("get", "/api/programs/:id/runs", (req) => pipeline.list(req.params.id));
  route("post", "/api/pipeline/:id/cancel", (req) => {
    pipeline.cancel(req.params.id);
    return { ok: true };
  });
  route("post", "/api/programs/:id/import-subzy", (req) => {
    const t = store.get(req.params.id),
      rows = req.body.results;
    if (!Array.isArray(rows) || rows.length > 1000)
      throw Error("Supply at most 1,000 subzy result objects");
    let imported = 0;
    for (const row of rows) {
      const host = String(row.subdomain || row.url || "");
      const url = /^https?:\/\//i.test(host) ? host : "https://" + host;
      if (!decision(t.scope, url).allowed) continue;
      store.add(t.id, "host", url, {
        url,
        source: "subzy-import",
        status: row.status,
        engine: row.engine,
      });
      if (
        /vulnerable/i.test(String(row.status)) &&
        !/not vulnerable/i.test(String(row.status))
      )
        store.finding(t.id, {
          title:
            "Subzy takeover candidate: " + (row.engine || "unknown service"),
          url,
          evidence: "Imported subzy result; validate provenance and freshness",
          detail:
            "Unverified candidate. Validate DNS, platform claimability and program permission; do not claim resources.",
        });
      imported++;
    }
    store.materialize(t.id);
    return { imported };
  });
  route("post", "/api/programs/:id/compare-roles", async (req) => {
    if (halted) throw Error("Kill switch engaged");
    const t = store.get(req.params.id),
      input = req.body;
    if (
      !input.expectedDenial ||
      !input.roleA ||
      !input.roleB ||
      input.roleA === input.roleB
    )
      throw Error(
        "Supply distinct account labels and the expected denial for B",
      );
    if (!["GET", "HEAD"].includes(input.method || "GET"))
      throw Error("Role comparison supports GET/HEAD only");
    const controller = new AbortController();
    operations.add(controller);
    const results = [];
    const comparedResponses = [];
    try {
      for (const [label, headers] of [
        [input.roleA, input.headersA || {}],
        [input.roleB, input.headersB || {}],
      ]) {
        guard(input.url, {
          target: t.id,
          active: true,
          method: input.method || "GET",
          automation: true,
          headers,
        });
        const request = {
          url: input.url,
          method: input.method || "GET",
          headers,
          body: "",
        };
        const response = await sendRequest(requestSpec(request), {
          timeout: 10000,
          signal: controller.signal,
        });
        const saved = store.saveRequest(
          t.id,
          request,
          response,
          "role:" + label,
        );
        comparedResponses.push({request,response});
        results.push({
          role: label,
          status: response.status,
          size: response.size,
          bodyHash: crypto
            .createHash("sha256")
            .update(response.bodyBase64 || "")
            .digest("hex"),
          file: "requests/" + saved.id + ".json",
        });
        await new Promise((r) =>
          setTimeout(r, Math.ceil(1000 / t.profile.rate)),
        );
      }
    } finally {
      operations.delete(controller);
    }
    const candidate = results[1].status >= 200 && results[1].status < 300;
    const finding = candidate
      ? store.finding(t.id, {
          title: "Authorization comparison requires review",
          url: input.url,
          slice: "access-control",
          attackerModel: input.roleB,
          evidence: results.map((r) => r.file).join(", "),
          invariant: input.expectedDenial,
          detail:
            "B received a 2xx response. This alone does not establish data access, ownership or an authorization flaw.",
        })
      : null;
    store.materialize(t.id);
    return {
      results,
      candidate,
      finding,
      diff: advanced.compareMessages(comparedResponses[0],comparedResponses[1]),
      verdict:
        "UNVERIFIED; compare response semantics, ownership and intended permissions manually",
    };
  });
  route("post", "/api/programs/:id/replay-batch", async (req) => {
    if (halted) throw Error("Kill switch engaged");
    const t = store.get(req.params.id),
      input = req.body;
    if (
      !Array.isArray(input.payloads) ||
      !input.payloads.length ||
      input.payloads.length > 20
    )
      throw Error("Supply 1–20 explicit payload strings");
    if (!String(input.url || "").includes("{{payload}}"))
      throw Error("URL requires the literal {{payload}} marker");
    if (!["GET", "HEAD"].includes(input.method || "GET"))
      throw Error("Bounded replay supports GET/HEAD only");
    const requests = input.payloads.map((p) => {
      if (typeof p !== "string" || p.length > 200)
        throw Error("Payloads must be strings of at most 200 characters");
      const request = {
        url: input.url.replaceAll("{{payload}}", encodeURIComponent(p)),
        method: input.method || "GET",
        headers: input.headers || {},
        body: "",
      };
      guard(request.url, {
        target: t.id,
        active: true,
        automation: true,
        method: request.method,
        headers: request.headers,
      });
      return request;
    });
    const controller = new AbortController();
    operations.add(controller);
    const results = [];
    try {
      for (const request of requests) {
        controller.signal.throwIfAborted();
        guard(request.url, {
          target: t.id,
          active: true,
          automation: true,
          method: request.method,
          headers: request.headers,
        });
        const response = await sendRequest(requestSpec(request), {
          timeout: 10000,
          signal: controller.signal,
        });
        const saved = store.saveRequest(
          t.id,
          request,
          response,
          "bounded-replay",
        );
        results.push({
          url: redact(request.url),
          status: response.status,
          size: response.size,
          duration: response.duration,
          bodyHash: crypto
            .createHash("sha256")
            .update(response.bodyBase64 || "")
            .digest("hex"),
          error: response.error,
          file: "requests/" + saved.id + ".json",
        });
        await new Promise((r) =>
          setTimeout(r, Math.ceil(1000 / t.profile.rate)),
        );
      }
    } finally {
      operations.delete(controller);
      store.materialize(t.id);
    }
    return {
      results,
      warning:
        "No redirects, automatic ID changes, credential guessing, race scheduling or vulnerability verdicts.",
    };
  });
  route("post", "/api/tools/kill", async () => {
    halted = true;
    advanced.kill();
    pipeline.kill();
    for (const c of operations) c.abort(Error("Global kill switch"));
    await onKill();
    return { halted };
  });
  route("post", "/api/tools/resume", () => {
    halted = false;
    return { halted };
  });
  route("post", "/api/utilities", (req) => {
    const value = String(req.body.value || "");
    if (value.length > 1024 * 1024) throw Error("Utility input exceeds 1 MiB");
    switch (req.body.operation) {
      case "base64-encode":
        return { value: Buffer.from(value).toString("base64") };
      case "base64-decode":
        return { value: Buffer.from(value, "base64").toString("utf8") };
      case "url-encode":
        return { value: encodeURIComponent(value) };
      case "url-decode":
        return { value: decodeURIComponent(value) };
      case "json":
        return { value: JSON.stringify(JSON.parse(value), null, 2) };
      case "jwt": {
        const parts = value.split(".");
        if (parts.length !== 3) throw Error("Expected three JWT segments");
        return {
          value: JSON.stringify(
            {
              header: JSON.parse(Buffer.from(parts[0], "base64url")),
              claims: JSON.parse(Buffer.from(parts[1], "base64url")),
              signature: "NOT VERIFIED; decoding is not validation",
            },
            null,
            2,
          ),
        };
      }
      default:
        throw Error("Unknown utility operation");
    }
  });
  return {
    store,
    tools,
    pipeline,
    ready,
    guard,
    advanced,
    get halted() {
      return halted;
    },
    shutdown: async () => {
      halted = true;
      await advanced.shutdown();
      pipeline.kill();
      for (const c of operations) c.abort();
      await Promise.allSettled(
        [...pipeline.running.values()].map((r) => r.done),
      );
    },
  };
}
module.exports = { mountTargets };
