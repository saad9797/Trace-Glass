const fs = require("node:fs");
const path = require("node:path");
const { buildScope } = require("./scope");
const { createNet } = require("./net");
const { createDnsClient } = require("./dns");
const { normalizeHost, sha256, parseHeaderList } = require("./util");
const hosts = require("./stage-hosts");
const http = require("./stage-http");
const content = require("./stage-content");
const cloud = require("./stage-cloud");
const { priority } = require("./priority");
const { screenshots } = require("./screenshots");
const { renderOutputs, writeManifest, zipRun } = require("./report");

const PROFILES = {
  passive: { authorized: false },
  standard: {
    rate: 15, concurrency: 16, perHost: 3, perGroup: 2, ports: [80, 443], crawlPages: 30, crawlDepth: 2, crawlConcurrency: 6,
    jsFiles: 300, guessSourceMaps: true, bruteforce: false, permutationLimit: 0, bucketGuess: 60, screenshots: true, screenshotLimit: 250,
    historyLimit: 50000, commonCrawlIndexes: 1, maxRequests: 25000, maxMinutes: 180, maxHosts: 5000,
  },
  deep: {
    rate: 25, concurrency: 24, perHost: 4, perGroup: 4, ports: [80, 443, 8080, 8443, 8000, 8888, 3000], crawlPages: 100, crawlDepth: 3, crawlConcurrency: 8,
    jsFiles: 800, guessSourceMaps: true, bruteforce: true, permutationLimit: 4000, bucketGuess: 200, screenshots: true, screenshotLimit: 600,
    historyLimit: 150000, commonCrawlIndexes: 2, maxRequests: 80000, maxMinutes: 480, maxHosts: 15000,
  },
};

function resolveOptions(input = {}) {
  const profile = PROFILES[input.profile] ? input.profile : "standard";
  const base = { ...PROFILES.standard, ...PROFILES[profile] };
  const env = process.env;
  const options = {
    ...base,
    ...Object.fromEntries(Object.entries(input).filter(([, v]) => v !== undefined && v !== null && v !== "")),
    profile,
    keys: {
      securitytrails: input.keys?.securitytrails || env.SECURITYTRAILS_API_KEY || "",
      virustotal: input.keys?.virustotal || env.VIRUSTOTAL_API_KEY || "",
      shodan: input.keys?.shodan || env.SHODAN_API_KEY || "",
      urlscan: input.keys?.urlscan || env.URLSCAN_API_KEY || "",
    },
    dnsServers: input.dnsServers || ["1.1.1.1", "8.8.8.8", "9.9.9.9"],
    dnsRate: input.dnsRate || 150,
    dnsConcurrency: input.dnsConcurrency || 60,
    screenshotConcurrency: input.screenshotConcurrency || 4,
    headers: parseHeaderList(input.headers),
    authorized: input.authorized === true,
    allowPrivate: input.allowPrivate === true,
  };
  options.effectiveProfile = profile;
  if (!options.authorized && profile !== "passive") {
    options.effectiveProfile = "passive";
    options.downgradeReason = "active stages disabled: operator did not confirm authorisation (--authorized)";
  }
  return options;
}

const emptyState = (target) => ({
  version: 1,
  target,
  started: new Date().toISOString(),
  roots: [],
  hosts: {},
  excludedSeen: {},
  related: {},
  rootRecords: {},
  wildcards: {},
  sourceReport: [],
  urls: {},
  probes: {},
  crawl: { done: {}, forms: [], meta: {} },
  exposure: { checked: {} },
  api: { specs: [], endpoints: [], graphql: [], notes: [] },
  js: { files: {}, pending: {}, inline: {}, endpoints: {}, secrets: [], keywords: {}, thirdParty: {}, maps: [] },
  cloud: { refs: {}, checked: {}, buckets: [], takeover: [], dangling: [] },
  screenshots: {},
  mobile: {},
  priority: [],
  findings: [],
  stages: {},
  truncated: false,
});

function mergeState(base, saved) {
  for (const [k, v] of Object.entries(saved)) {
    if (v && typeof v === "object" && !Array.isArray(v) && base[k] && typeof base[k] === "object") base[k] = { ...base[k], ...v };
    else base[k] = v;
  }
  return base;
}

const slug = (s) =>
  String(s)
    .toLowerCase()
    .replace(/[^a-z0-9.-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 60) || "target";
const stamp = () => new Date().toISOString().replace(/[-:]/g, "").replace(/\..+/, "").replace("T", "-");

async function runAutoRecon(input = {}, hooks = {}) {
  const options = resolveOptions(input);
  const scope = buildScope({ roots: input.roots || [], scopeText: input.scopeText || "", exclude: input.exclude || [] });
  if (!scope.enumRoots.length && !scope.seeds.length) throw Error("Give at least one root domain (or a scope file with Scope-In rules)");
  if (scope.policy.automationProhibited && !input.force && options.effectiveProfile !== "passive") {
    options.effectiveProfile = "passive";
    options.downgradeReason = "program policy appears to prohibit automated testing; ran passive stages only (override with --force if that reading is wrong)";
  }
  const active = options.effectiveProfile !== "passive";
  const label = slug(scope.enumRoots[0] || scope.seeds[0]);
  let dir = input.resumeDir ? path.resolve(input.resumeDir) : null;
  const outRoot = path.resolve(input.outDir || "data/autorecon");
  const runName = dir ? path.basename(dir) : `${label}-${stamp()}`;
  dir ||= path.join(outRoot, runName);
  fs.mkdirSync(path.join(dir, ".work"), { recursive: true });

  const stateFile = path.join(dir, ".work", "state.json");
  const state = emptyState(label);
  if (input.resumeDir && fs.existsSync(stateFile)) mergeState(state, JSON.parse(fs.readFileSync(stateFile, "utf8")));
  state.roots = scope.enumRoots;

  const controller = new AbortController();
  const timeLimit = setTimeout(() => controller.abort(Error("Time limit reached")), options.maxMinutes * 60000);
  const forward = () => controller.abort(hooks.signal.reason || Error("Cancelled"));
  hooks.signal?.addEventListener("abort", forward, { once: true });
  if (hooks.signal?.aborted) forward();
  const signal = controller.signal;

  const logLines = [];
  const log = (message) => {
    const line = `[${new Date().toISOString().slice(11, 19)}] ${message}`;
    logLines.push(line);
    hooks.onLog?.(line);
  };
  const safe = (rel) => {
    const p = path.resolve(dir, rel);
    if (!p.startsWith(dir + path.sep)) throw Error("Path escapes run directory: " + rel);
    return p;
  };
  const dns = createDnsClient({ servers: options.dnsServers, rate: options.dnsRate, signal, backend: input.dnsBackend });
  const resolveAddrs = async (host) => (await dns.lookup(host)).addresses;
  const net = createNet({ scope, signal, options, resolveAddrs });
  let findingId = 0;
  let currentStage = "";

  const ctx = {
    options, scope, signal, state, dns, net, dir, logLines, log,
    write(rel, data) {
      const p = safe(rel);
      fs.mkdirSync(path.dirname(p), { recursive: true });
      fs.writeFileSync(p, typeof data === "string" || Buffer.isBuffer(data) ? data : JSON.stringify(data, null, 1) + "\n");
    },
    read(rel) {
      try {
        return fs.readFileSync(safe(rel));
      } catch {
        return null;
      }
    },
    discoverHost(raw, sources = []) {
      const host = normalizeHost(raw);
      if (!host) return false;
      if (!scope.inScope(host)) {
        const underRoot = scope.rootOf(host);
        if (underRoot && Object.keys(state.excludedSeen).length < 20000) state.excludedSeen[host] = sources;
        return false;
      }
      const cur = state.hosts[host];
      if (cur) {
        cur.sources = [...new Set([...cur.sources, ...sources])];
        return false;
      }
      if (Object.keys(state.hosts).length >= options.maxHosts) {
        state.truncated = true;
        return false;
      }
      state.hosts[host] = { sources: [...new Set(sources)] };
      return true;
    },
    addUrl(raw, sources = []) {
      let u;
      try {
        u = new URL(raw);
      } catch {
        return;
      }
      if (!/^https?:$/.test(u.protocol) || !scope.inScope(u.hostname) || raw.length > 2000) return;
      u.hash = "";
      const url = u.href;
      const have = state.urls[url];
      if (!have) {
        if (Object.keys(state.urls).length >= 400000) return;
        state.urls[url] = [...new Set(sources)].join(",");
      } else for (const s of sources) if (!have.split(",").includes(s)) state.urls[url] = have + "," + s;
    },
    addJs(raw, source) {
      let u;
      try {
        u = new URL(raw);
      } catch {
        return;
      }
      if (!/^https?:$/.test(u.protocol)) return;
      if (!scope.inScope(u.hostname)) state.js.thirdParty[u.hostname] = (state.js.thirdParty[u.hostname] || 0) + 1;
      else if (Object.keys(state.js.pending).length < 8000 && !(raw in state.js.pending)) state.js.pending[raw] = source;
    },
    addInlineJs(pageUrl, index, text) {
      const id = sha256(text).slice(0, 12);
      if (state.js.inline[id]) return;
      const file = `06-javascript/inline/${id}.js`;
      ctx.write(file, text);
      state.js.inline[id] = { page: pageUrl, file, analyzed: false };
    },
    addFinding(f) {
      const key = [f.type, f.host, f.url, f.title].join("|");
      if (state.findings.some((x) => x.key === key)) return;
      state.findings.push({ id: ++findingId, key, stage: currentStage, ...f });
    },
  };

  const startedAt = Date.now();
  const checkpoint = () => fs.writeFileSync(stateFile, JSON.stringify(state));
  async function stage(name, fn, { optional = false } = {}) {
    const prior = state.stages[name];
    if (prior?.status === "done" || prior?.status === "skipped") return;
    if (signal.aborted) {
      state.stages[name] = { status: "skipped", note: "run was stopped before this stage", ms: 0 };
      return;
    }
    currentStage = name;
    const t = Date.now();
    log(`▶ ${name}`);
    hooks.onStage?.({ name, status: "running" });
    try {
      const note = await fn(ctx);
      const skipped = typeof note === "string" && /^skipped|^disabled/.test(note);
      state.stages[name] = { status: skipped ? "skipped" : "done", note, ms: Date.now() - t };
    } catch (e) {
      state.stages[name] = { status: signal.aborted ? "stopped" : "failed", note: e.message, ms: Date.now() - t };
      if (!optional) log(`  ${name} ${state.stages[name].status}: ${e.message}`);
    }
    log(`✔ ${name}: ${state.stages[name].status} — ${state.stages[name].note || ""}`);
    hooks.onStage?.({ name, ...state.stages[name] });
    try {
      checkpoint();
    } catch {}
  }

  log(`Target ${label} · profile ${options.effectiveProfile}${options.downgradeReason ? " (" + options.downgradeReason + ")" : ""}`);
  for (const w of scope.warnings) log("scope warning: " + w);
  if (state.roots.length) hooks.onStage?.({ name: "start", roots: state.roots });
  try {
    await stage("passive-subdomains", hosts.passive);
    await stage("archive-history", hosts.history);
    await stage("dns-resolve", hosts.resolve);
    if (active && options.bruteforce) await stage("dns-bruteforce", hosts.bruteforce);
    if (active) {
      await stage("http-probe", http.probe);
      await stage("crawl", http.crawl);
      await stage("exposure-and-api", content.exposure);
      await stage("javascript", content.javascript);
      // Hosts first seen in certificates, redirects, crawled links or JavaScript get the same treatment.
      for (let round = 1; round <= 2 && !signal.aborted; round++) {
        const fresh = Object.keys(state.hosts).filter((h) => !state.hosts[h].dns);
        if (!fresh.length) break;
        log(`expansion round ${round}: ${fresh.length} newly discovered hosts`);
        await stage(`round${round}:dns-resolve`, hosts.resolve);
        await stage(`round${round}:http-probe`, http.probe);
        await stage(`round${round}:crawl`, http.crawl);
        await stage(`round${round}:exposure-and-api`, content.exposure);
        await stage(`round${round}:javascript`, content.javascript);
      }
    }
    await stage("takeover-check", cloud.takeover);
    if (active && !options.skipCloud) await stage("cloud-storage", cloud.buckets);
    if (active && input.apk) await stage("mobile-apk", require("./mobile").mobile);
    await stage("prioritise", priority);
    if (active) await stage("screenshots", screenshots);
  } finally {
    clearTimeout(timeLimit);
    hooks.signal?.removeEventListener("abort", forward);
  }

  // Finalisation never depends on the abort signal, so partial runs still produce a complete archive.
  currentStage = "report";
  if (!state.priority.length || signal.aborted) priority(ctx);
  state.finished = new Date().toISOString();
  renderOutputs(ctx, Date.now() - startedAt);
  writeManifest(dir);
  checkpoint();
  const zipPath = path.join(path.dirname(dir), runName + ".zip");
  await zipRun(dir, zipPath, runName);
  log(`Archive written: ${zipPath}`);
  return {
    dir,
    zip: zipPath,
    aborted: signal.aborted,
    reason: signal.aborted ? String(signal.reason?.message || signal.reason) : null,
    counts: {
      hosts: Object.keys(state.hosts).length,
      live: Object.values(state.probes).filter((x) => x.length).length,
      urls: Object.keys(state.urls).length,
      findings: state.findings.length,
      high: state.findings.filter((f) => f.severity === "high").length,
    },
    top: state.priority.slice(0, 10).map((h) => ({ host: h.host, score: h.score, tier: h.tier })),
  };
}

module.exports = { runAutoRecon, resolveOptions, PROFILES };
