// HTTP routes for the Auto Recon tab. One run at a time; the pipeline itself lives in ./index.js.
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const { runAutoRecon } = require("./index");
const { parseHeaderList } = require("./util");

const ARCHIVE = /^[a-z0-9][a-z0-9._-]{0,150}\.zip$/i;
const list = (v) => (Array.isArray(v) ? v : String(v || "").split(/[\s,]+/)).map((x) => String(x).trim()).filter(Boolean);

function mountAutoRecon(app, { root = path.join(process.cwd(), "data", "autorecon"), isHalted = () => false } = {}) {
  let current = null;

  const archives = () => {
    if (!fs.existsSync(root)) return [];
    return fs
      .readdirSync(root)
      .filter((f) => ARCHIVE.test(f))
      .map((f) => {
        const s = fs.statSync(path.join(root, f));
        return { file: f, bytes: s.size, created: s.mtime.toISOString() };
      })
      .sort((a, b) => b.created.localeCompare(a.created))
      .slice(0, 50);
  };
  const view = (run) =>
    run && {
      id: run.id,
      status: run.status,
      targets: run.targets,
      profile: run.profile,
      started: run.started,
      finished: run.finished,
      stages: run.stages,
      log: run.log.slice(-200),
      result: run.result,
      error: run.error,
    };

  app.get("/api/autorecon/state", (req, res) => res.json({ current: view(current), archives: archives() }));

  app.post("/api/autorecon/start", (req, res) => {
    if (isHalted()) return res.status(400).json({ error: "Global kill switch is engaged" });
    if (current?.status === "running") return res.status(409).json({ error: "A run is already in progress" });
    const b = req.body || {};
    const targets = list(b.targets);
    if (!targets.length && !String(b.scope || "").trim()) return res.status(400).json({ error: "Enter at least one domain" });
    if (targets.length > 20) return res.status(400).json({ error: "Up to 20 root domains per run" });
    const profile = ["passive", "standard", "deep"].includes(b.profile) ? b.profile : "standard";
    const headers = String(b.headers || "").split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
    try {
      parseHeaderList(headers);
    } catch (e) {
      return res.status(400).json({ error: e.message });
    }
    const controller = new AbortController();
    const run = (current = {
      id: crypto.randomBytes(6).toString("hex"),
      status: "running",
      targets,
      profile,
      started: new Date().toISOString(),
      stages: {},
      log: [],
      controller,
    });
    run.promise = runAutoRecon(
      {
        roots: targets,
        profile,
        authorized: b.authorized === true,
        scopeText: String(b.scope || "").slice(0, 200000),
        exclude: list(b.exclude),
        headers,
        noPassive: b.noPassive === true,
        outDir: root,
        maxMinutes: Number.isFinite(Number(b.maxMinutes)) && Number(b.maxMinutes) > 0 ? Math.min(Number(b.maxMinutes), 720) : undefined,
        screenshots: b.screenshots === false ? false : undefined,
        skipCloud: b.cloud === false,
      },
      {
        signal: controller.signal,
        onLog: (line) => {
          run.log.push(line);
          if (run.log.length > 2000) run.log.splice(0, 500);
        },
        onStage: (s) => {
          if (s.name !== "start") run.stages[s.name] = { status: s.status, detail: s.detail, ms: s.ms };
        },
      },
    )
      .then((result) => {
        run.result = { ...result, zipFile: path.basename(result.zip), dir: undefined, zip: undefined };
        run.status = result.aborted ? "stopped" : "done";
      })
      .catch((e) => {
        run.status = "failed";
        run.error = e.message;
      })
      .finally(() => {
        run.finished = new Date().toISOString();
        delete run.controller;
      });
    res.json({ id: run.id });
  });

  app.post("/api/autorecon/cancel", (req, res) => {
    if (current?.status !== "running") return res.status(409).json({ error: "No run in progress" });
    current.controller.abort(Error("Stopped by operator"));
    res.json({ ok: true });
  });

  app.get("/api/autorecon/download", (req, res) => {
    const file = String(req.query.file || "");
    if (!ARCHIVE.test(file)) return res.status(400).json({ error: "Invalid archive name" });
    const full = path.resolve(root, file);
    if (path.dirname(full) !== path.resolve(root) || !fs.existsSync(full)) return res.status(404).json({ error: "Archive not found" });
    res.download(full, file);
  });

  return {
    running: () => current?.status === "running",
    stop: async () => {
      if (current?.status !== "running") return;
      current.controller.abort(Error("Server shutting down"));
      await current.promise?.catch(() => {});
    },
  };
}

module.exports = { mountAutoRecon };
