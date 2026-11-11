const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const cheerio = require("cheerio");
const { assertScope, decision, permitsTunnel } = require("./program-scope");
const { atomic, redact, safePath } = require("./evidence-files");
const { runProcess } = require("./tool-manager");
const { scopeGateway } = require("./scope-gateway");
const PRESETS = {
  Quick: ["httpx", "katana"],
  Standard: ["subfinder", "httpx", "katana", "gau", "ffuf", "subzy"],
  Deep: ["subfinder", "httpx", "katana", "gau", "ffuf", "subzy", "scan"],
};
const DEFAULT_WORDS = [
  "robots.txt",
  "api",
  "api/users",
  "login",
  "upload",
  "graphql",
  "health",
  "openapi.json",
];
function discoveryBase(value) {
  const url = new URL(value);
  url.search = "";
  url.hash = "";
  if (!url.pathname.endsWith("/")) url.pathname += "/";
  return url.href;
}
function parseOutput(tool, line) {
  try {
    const d = JSON.parse(line);
    const url =
      d.url || d["matched-at"] || d.endpoint || d.request?.endpoint || d.input;
    if (!url) return null;
    return {
      kind:
        tool === "nuclei"
          ? "finding"
          : tool === "subfinder"
            ? "host"
            : "endpoint",
      url: String(url),
      method: d.method || d.request?.method || "GET",
      status: d.status_code || d.status || d["status-code"] || null,
      title: d.title || d.info?.name || "",
      technology: d.tech || [],
      source: tool,
      template: d["template-id"],
      detail: d.info?.description || "",
      raw: redact(d),
    };
  } catch {
    if (["subfinder", "gau", "katana"].includes(tool)) {
      const url = line.trim();
      if (/^(?:https?:\/\/|[a-z0-9][a-z0-9.-]+\.[a-z]{2,})/i.test(url))
        return {
          kind: tool === "subfinder" ? "host" : "endpoint",
          url,
          method: "GET",
          source: tool,
        };
    }
    return null;
  }
}
class ReconPipeline {
  constructor(store, tools, { fetcher = fetch, runner = runProcess } = {}) {
    this.store = store;
    this.tools = tools;
    this.fetcher = fetcher;
    this.runner = runner;
    this.running = new Map();
    store.db.exec(
      "CREATE TABLE IF NOT EXISTS program_runs(id TEXT PRIMARY KEY,target TEXT,created TEXT,status TEXT,document TEXT); CREATE INDEX IF NOT EXISTS program_runs_target ON program_runs(target,created);",
    );
    store.db
      .prepare(
        "UPDATE program_runs SET status='interrupted' WHERE status='running'",
      )
      .run();
  }
  list(id) {
    return this.store.db
      .prepare(
        "SELECT id,target,created,status,document FROM program_runs WHERE target=? ORDER BY created DESC LIMIT 30",
      )
      .all(id)
      .map((r) => ({ ...r, ...JSON.parse(r.document), document: undefined }));
  }
  get(id) {
    const r = this.store.db
      .prepare("SELECT * FROM program_runs WHERE id=?")
      .get(id);
    if (!r) throw Error("Unknown pipeline run");
    return { ...r, ...JSON.parse(r.document), document: undefined };
  }
  preview(target, input) {
    const stages = input.stages || PRESETS[input.preset || "Quick"];
    if (
      !Array.isArray(stages) ||
      !stages.length ||
      stages.length > 7 ||
      stages.some(
        (s) =>
          ![
            "subfinder",
            "httpx",
            "katana",
            "gau",
            "ffuf",
            "subzy",
            "nuclei",
            "scan",
          ].includes(s),
      )
    )
      throw Error("Unknown pipeline stages");
    const url = new URL(input.url);
    url.hash = "";
    assertScope(target.scope, url.href, {
      active: stages.some((s) => !["subfinder", "gau"].includes(s)),
      automation: true,
    });
    const commands = stages.map((stage) => {
      const native =
        ["subzy", "scan"].includes(stage) ||
        (["httpx", "katana", "ffuf"].includes(stage) &&
          (input.native === true ||
            !this.tools.status.find((s) => s.name === stage)?.installed));
      return {
        stage,
        mode: ["subfinder", "gau"].includes(stage)
          ? "passive (contacts public providers)"
          : "active",
        engine: native ? "native" : stage,
        command: native
          ? null
          : {
              executable: this.tools.binary(stage),
              args: this.args(
                stage,
                url.href,
                target,
                "<SCOPED_PROXY>",
                "<RUN_DIRECTORY>",
              ).concat(
                stage === "nuclei" && input.nucleiTemplate
                  ? ["-t", input.nucleiTemplate]
                  : [],
              ),
            },
        note:
          stage === "subzy"
            ? "Native candidate signatures: installed subzy cannot guarantee scoped egress. Import its JSON separately."
            : stage === "nuclei"
              ? "Requires explicit reviewed local HTTP templates; OOB disabled."
              : stage === "gau"
                ? "Historical candidates only; never automatically follow archive URLs."
                : "",
      };
    });
    return {
      url: url.href,
      stages: commands,
      limits: target.profile,
      scopeRevision: crypto
        .createHash("sha256")
        .update(JSON.stringify(target.scope))
        .digest("hex"),
      nucleiTemplate: input.nucleiTemplate || null,
    };
  }
  args(stage, url, target, proxy, dir) {
    const p = target.profile,
      host = new URL(url).hostname;
    switch (stage) {
      case "subfinder":
        return [
          "-d",
          host,
          "-silent",
          "-sources",
          "crtsh,hackertarget,rapiddns",
          "-rl",
          String(p.rate),
          "-timeout",
          "10",
          "-max-time",
          "1",
          "-duc",
        ];
      case "httpx":
        return [
          "-silent",
          "-json",
          "-u",
          url,
          "-nfs",
          "-status-code",
          "-title",
          "-tech-detect",
          "-rl",
          String(p.rate),
          "-threads",
          String(p.threads),
          "-timeout",
          "10",
          "-duc",
          "-proxy",
          proxy,
        ];
      case "katana":
        return [
          "-u",
          url,
          "-silent",
          "-jsonl",
          "-d",
          "2",
          "-ct",
          String(p.timeout) + "s",
          "-c",
          String(p.threads),
          "-rl",
          String(p.rate),
          "-cs",
          "^" +
            new URL(url).origin.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") +
            "(?:/|$)",
          "-dr",
          "-proxy",
          proxy,
          "-duc",
        ];
      case "gau":
        return [
          "--threads",
          "1",
          "--timeout",
          "15",
          "--providers",
          "wayback,commoncrawl",
          host,
        ];
      case "ffuf":
        return [
          "-u",
          discoveryBase(url) + "FUZZ",
          "-w",
          path.join(dir, "wordlist.txt"),
          "-ac",
          "-rate",
          String(p.rate),
          "-t",
          String(p.threads),
          "-timeout",
          "10",
          "-maxtime",
          String(p.timeout),
          "-noninteractive",
          "-json",
          "-x",
          proxy,
          "-config",
          path.join(dir, "ffufrc"),
        ];
      case "nuclei":
        return [
          "-u",
          url,
          "-jsonl",
          "-silent",
          "-rl",
          String(p.rate),
          "-c",
          String(p.threads),
          "-timeout",
          "10",
          "-duc",
          "-ni",
          "-dr",
          "-proxy",
          proxy,
        ];
      default:
        throw Error("No executable adapter for " + stage);
    }
  }
  start(id, input) {
    if (this.running.size >= 2)
      throw Error("At most two pipeline runs can execute at once");
    const target = this.store.get(id),
      plan = this.preview(target, input),
      run = {
        id: crypto.randomUUID(),
        target: id,
        created: new Date().toISOString(),
        status: "running",
        url: plan.url,
        stages: [],
        logs: [],
        records: 0,
        requests: 0,
        plan,
      };
    const controller = new AbortController();
    this.running.set(run.id, { controller, target: id });
    this.persist(run);
    const done = this.execute(run, target, input, controller)
      .catch((e) => {
        run.status = controller.signal.aborted ? "cancelled" : "failed";
        run.logs.push(redact(e.message));
      })
      .finally(() => {
        this.persist(run);
        this.running.delete(run.id);
        this.store.materialize(id);
      });
    this.running.get(run.id).done = done;
    return { run, done };
  }
  persist(run) {
    this.store.db
      .prepare(
        "INSERT INTO program_runs VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET status=excluded.status,document=excluded.document",
      )
      .run(
        run.id,
        run.target,
        run.created,
        run.status,
        JSON.stringify({
          ...run,
          logs: run.logs.slice(-100),
          plan: redact(run.plan),
        }),
      );
    atomic(
      this.store.folder(this.store.get(run.target)),
      "recon/" + run.id + "/run.json",
      redact(run),
    );
  }
  async execute(run, target, input, controller) {
    const scope = target.scope,
      p = target.profile,
      folder = this.store.folder(target),
      dir = safePath(folder, "recon/" + run.id);
    fs.mkdirSync(dir, { recursive: true });
    const timeout = setTimeout(
      () => controller.abort(Error("Pipeline wall-clock limit reached")),
      Math.min(600000, p.timeout * 1000 * run.plan.stages.length),
    );
    const urls = new Set([run.url]),
      raw = [],
      snapshot = [];
    let next = 0;
    const add = (record) => {
      if (!record) return;
      let url;
      try {
        url = new URL(
          /^https?:\/\//i.test(record.url)
            ? record.url
            : "https://" + record.url,
        ).href;
        assertScope(scope, url);
      } catch {
        return;
      }
      record = { ...record, url };
      delete record.raw;
      if (run.records >= 10000) throw Error("Pipeline record limit reached");
      const key =
        (record.kind === "endpoint" ? "" : record.kind + " ") +
        (record.method || "UNKNOWN") +
        " " +
        url;
      this.store.add(target.id, record.kind, key, { ...record, run: run.id });
      snapshot.push(redact(key));
      run.records++;
      if (["endpoint", "host"].includes(record.kind) && record.source !== "gau")
        urls.add(url);
      if (record.kind === "finding")
        this.store.finding(target.id, {
          ...record,
          evidence: "recon/" + run.id + "/raw.json",
          title: record.title || "Scanner candidate",
          slice: "request-parsing",
        });
      if (run.records % 20 === 0) {
        this.persist(run);
        atomic(folder, "recon/" + run.id + "/raw.json", raw);
      }
    };
    const request = async (url) => {
      controller.signal.throwIfAborted();
      assertScope(scope, url, { active: true, automation: true });
      if (run.requests >= p.maxRequests)
        throw Error("Target request budget reached");
      const wait = Math.max(0, next - Date.now());
      next = Math.max(Date.now(), next) + Math.ceil(1000 / p.rate);
      await new Promise((r) => setTimeout(r, wait));
      controller.signal.throwIfAborted();
      run.requests++;
      const r = await this.fetcher(url, {
        redirect: "manual",
        signal: AbortSignal.any([
          controller.signal,
          AbortSignal.timeout(10000),
        ]),
        headers: { "user-agent": "Traceglass-Managed/1.1" },
      });
      const chunks = [];
      let n = 0;
      try {
        for await (const chunk of r.body || []) {
          n += chunk.length;
          if (n > 1024 * 1024)
            throw Error("Response body exceeds 1 MiB managed limit");
          chunks.push(Buffer.from(chunk));
        }
      } finally {
      }
      const text = Buffer.concat(chunks).toString("utf8"),
        headers = Object.fromEntries(r.headers);
      const saved = this.store.saveRequest(
        target.id,
        { url, method: "GET", headers: {} },
        { status: r.status, headers, text },
        "pipeline",
      );
      const record = {
        kind: "endpoint",
        url,
        method: "GET",
        status: r.status,
        params: [...new URL(url).searchParams.keys()].map((k) => "query." + k),
        requestFile: "requests/" + saved.id + ".json",
        source: "native",
        authObserved: false,
      };
      raw.push({
        stage: "native",
        ...redact(record),
        headers: redact(headers),
      });
      add(record);
      // Redirects remain evidence, never implicit authorization to follow.
      return {
        status: r.status,
        text,
        headers,
        requestFile: record.requestFile,
      };
    };
    try {
      const words = this.wordlist(target);
      atomic(
        folder,
        "recon/" + run.id + "/wordlist.txt",
        words.join("\n") + "\n",
      );
      atomic(folder, "recon/" + run.id + "/ffufrc", "");
      for (const stage of run.plan.stages) {
        controller.signal.throwIfAborted();
        const status = {
          name: stage.stage,
          engine: stage.engine,
          status: "running",
        };
        run.stages.push(status);
        this.persist(run);
        try {
          if (stage.engine === "native") {
            if (stage.stage === "httpx" || stage.stage === "scan") {
              const response = await request(run.url);
              if (stage.stage === "httpx")
                for (const candidate of [...urls]
                  .filter((u) => u !== run.url)
                  .slice(0, p.maxRequests - 1))
                  await request(candidate);
              if (stage.stage === "scan") {
                for (const h of [
                  "content-security-policy",
                  "x-content-type-options",
                ])
                  if (!response.headers[h])
                    this.store.finding(target.id, {
                      title: "Missing " + h + " header",
                      url: run.url,
                      slice: "request-parsing",
                      evidence: response.requestFile,
                      detail:
                        "Configuration observation only; assess route context and practical impact.",
                      severity: "UNASSESSED",
                    });
              }
            } else if (stage.stage === "katana") {
              const queue = [...urls].slice(0, 20),
                seen = new Set();
              while (queue.length && seen.size < Math.min(30, p.maxRequests)) {
                const url = queue.shift();
                if (seen.has(url)) continue;
                seen.add(url);
                if (!decision(scope, url).allowed) continue;
                const r = await request(url),
                  $ = cheerio.load(r.text);
                $("a[href],script[src],form[action]").each((_, el) => {
                  const v =
                    $(el).attr("href") ||
                    $(el).attr("src") ||
                    $(el).attr("action");
                  try {
                    const u = new URL(v, url).href;
                    if (decision(scope, u).allowed) {
                      add({
                        kind: "endpoint",
                        url: u,
                        method:
                          el.tagName === "form"
                            ? String(
                                $(el).attr("method") || "GET",
                              ).toUpperCase()
                            : "GET",
                        source: "native-crawl",
                        observedOnly: true,
                      });
                      if (el.tagName !== "form" && !seen.has(u)) queue.push(u);
                    }
                  } catch {}
                });
              }
            } else if (stage.stage === "ffuf") {
              for (const word of words.slice(0, p.maxRequests)) {
                const u = new URL(word, discoveryBase(run.url)).href;
                if (decision(scope, u).allowed) await request(u);
              }
              run.logs.push(
                "Native path discovery: bounded GET inventory; no soft-404 filtering. Install ffuf for calibrated filtering.",
              );
            } else if (stage.stage === "subzy") {
              const signatures = [
                ["GitHub Pages", "There isn't a GitHub Pages site here."],
                ["Heroku", "No such app"],
                ["Amazon S3", "NoSuchBucket"],
              ];
              for (const url of [
                ...new Set([...urls].map((u) => new URL(u).origin + "/")),
              ].slice(0, 20)) {
                if (!decision(scope, url).allowed) continue;
                const r = await request(url);
                for (const [service, signature] of signatures)
                  if (r.text.includes(signature))
                    this.store.finding(target.id, {
                      title: "Possible dangling service: " + service,
                      url,
                      slice: "access-control",
                      evidence: r.requestFile,
                      detail:
                        "Response fingerprint only. Verify DNS/CNAME, ownership, platform claimability and program rules; do not claim resources.",
                      severity: "UNASSESSED",
                    });
              }
            }
          } else if (
            !this.tools.status.find((s) => s.name === stage.stage)?.installed
          ) {
            status.status = "skipped";
            status.note = "Tool missing; see tool manager installation hint";
          } else {
            let templates = [];
            if (stage.stage === "nuclei") {
              const template = input.nucleiTemplate;
              if (
                !input.templatesReviewed ||
                !template ||
                !path.isAbsolute(template)
              )
                throw Error(
                  "Nuclei requires an absolute path to an explicitly reviewed HTTP-only template",
                );
              const stat = fs.statSync(template);
              if (stat.size > 256 * 1024)
                throw Error("Template exceeds 256 KiB");
              const d = require("yaml").parse(
                fs.readFileSync(template, "utf8"),
              );
              if (
                !d.http ||
                [
                  "code",
                  "headless",
                  "dns",
                  "network",
                  "tcp",
                  "file",
                  "flow",
                  "javascript",
                  "workflows",
                ].some((k) => k in d)
              )
                throw Error(
                  "Only reviewed HTTP-only Nuclei templates are allowed",
                );
              if (
                /interactsh|oast\.|https?:\/\/(?!\{\{)/i.test(
                  JSON.stringify(d.http),
                )
              )
                throw Error("External/OOB template destinations are disabled");
              templates = ["-t", template];
            }
            if (
              stage.stage === "subfinder" &&
              !target.scope.include.some(
                (r) => r.wildcard && r.host === new URL(run.url).hostname,
              )
            )
              throw Error(
                "Subfinder requires an explicit *.root-domain discovery grant; an apex-only grant does not grant subdomain discovery",
              );
            const passive = ["subfinder", "gau"].includes(stage.stage);
            if (!passive && new URL(run.url).protocol === "https:")
              permitsTunnel(scope, run.url);
            const gateway = passive
              ? null
              : await scopeGateway(scope, {
                  signal: controller.signal,
                  maxRequests: p.maxRequests - run.requests,
                  delay: 1000 / p.rate,
                });
            try {
              let args = this.args(
                stage.stage,
                run.url,
                target,
                gateway?.url || "",
                dir,
              ).concat(templates);
              if (["httpx", "katana"].includes(stage.stage)) {
                const targets = [...urls]
                  .filter(
                    (u) =>
                      decision(scope, u, { active: true, automation: true })
                        .allowed,
                  )
                  .slice(0, p.maxRequests);
                atomic(
                  folder,
                  "recon/" + run.id + "/targets.txt",
                  targets.join("\n") + "\n",
                );
                args.splice(
                  args.indexOf("-u"),
                  2,
                  "-list",
                  path.join(dir, "targets.txt"),
                );
              }
              const isolated = path.join(dir, "config");
              fs.mkdirSync(isolated, { recursive: true });
              const result = await this.runner(
                this.tools.binary(stage.stage),
                args,
                {
                  cwd: dir,
                  signal: controller.signal,
                  timeout: p.timeout * 1000,
                  maxBytes: 8 * 1024 * 1024,
                  env: {
                    HTTP_PROXY: gateway?.url || "",
                    HTTPS_PROXY: gateway?.url || "",
                    ALL_PROXY: "",
                    NO_PROXY: "",
                    HOME: isolated,
                    USERPROFILE: isolated,
                    XDG_CONFIG_HOME: isolated,
                    APPDATA: isolated,
                  },
                  onLine: (line) => {
                    if (raw.length < 10000)
                      raw.push({
                        stage: stage.stage,
                        line: redact(line).slice(0, 16000),
                      });
                    add(parseOutput(stage.stage, line));
                    this.persist(run);
                  },
                },
              );
              if (result.stderr) {
                run.logs.push(redact(result.stderr).slice(-1500));
                if (
                  /\[(?:ERR|ERRO|ERROR|FTL|FATAL)\]|(?:^|\n)\s*(?:ERROR|FATAL)[:\s]|(?:request|provider|connection) (?:failed|timed out)|rate limit (?:exceeded|reached)|\bErrors:\s*[1-9]\d*|context deadline exceeded|i\/o timeout/i.test(
                    result.stderr.replace(/\x1b\[[0-9;]*m/g, ""),
                  )
                ) {
                  status.status = "partial";
                  status.note =
                    "Tool reported provider/runtime errors; review preserved logs";
                }
              }
            } finally {
              if (gateway) {
                run.requests += gateway.count;
                if (gateway.blocked) {
                  status.status = "partial";
                  status.note =
                    gateway.blocked +
                    " gateway requests/connections blocked by scope or budget; not all CLI requests completed";
                }
                gateway.close();
              }
            }
          }
          if (status.status === "running") status.status = "finished";
        } catch (e) {
          if (controller.signal.aborted) throw e;
          status.status = "partial";
          status.note = redact(e.message);
          run.logs.push(stage.stage + ": " + status.note);
        }
        this.persist(run);
        atomic(folder, "recon/" + run.id + "/raw.json", raw);
      }
      const previous = this.list(target.id).find(
        (r) =>
          r.id !== run.id &&
          ["finished", "partial"].includes(r.status) &&
          r.url === run.url,
      );
      let baseline = [];
      if (previous) {
        const file = safePath(
          folder,
          "recon/" + previous.id + "/inventory.json",
        );
        if (fs.existsSync(file))
          baseline = JSON.parse(fs.readFileSync(file, "utf8"));
      }
      const inventory = [...new Set(snapshot)].sort();
      atomic(folder, "recon/" + run.id + "/inventory.json", inventory);
      const comparable =
        previous &&
        previous.plan?.scopeRevision === run.plan.scopeRevision &&
        JSON.stringify(previous.plan?.limits) ===
          JSON.stringify(run.plan.limits) &&
        JSON.stringify(
          previous.plan?.stages.map((s) => [s.stage, s.engine]),
        ) === JSON.stringify(run.plan.stages.map((s) => [s.stage, s.engine]));
      atomic(folder, "recon/" + run.id + "/diff.json", {
        baseline: previous?.id || null,
        comparable: !!comparable,
        coverage: run.stages,
        added: inventory.filter((x) => !baseline.includes(x)),
        notObserved: baseline.filter((x) => !inventory.includes(x)),
        warning:
          "Not observed is not removed. Compare scope, tool availability, configuration and partial stages before drawing conclusions.",
      });
      run.status = run.stages.some((s) => s.status !== "finished")
        ? "partial"
        : "finished";
    } finally {
      clearTimeout(timeout);
      atomic(folder, "recon/" + run.id + "/raw.json", raw);
    }
  }
  wordlist(target) {
    if (!target.profile.wordlist) return DEFAULT_WORDS;
    const file = target.profile.wordlist;
    if (!path.isAbsolute(file)) throw Error("Wordlist path must be absolute");
    if (fs.statSync(file).size > 2 * 1024 * 1024)
      throw Error("Wordlist exceeds 2 MiB");
    return fs
      .readFileSync(file, "utf8")
      .split(/\r?\n/)
      .filter(
        (x) =>
          /^[a-zA-Z0-9_./-]{1,128}$/.test(x) &&
          !x.includes("..") &&
          !x.startsWith("/"),
      )
      .slice(0, target.profile.maxRequests);
  }
  cancel(id) {
    this.running.get(id)?.controller.abort(Error("Cancelled by user"));
  }
  kill() {
    for (const item of this.running.values())
      item.controller.abort(Error("Global kill switch"));
  }
}
module.exports = { ReconPipeline, PRESETS, parseOutput, discoveryBase };
