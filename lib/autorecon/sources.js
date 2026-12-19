const { normalizeHost, registrable } = require("./util");
const { runTool } = require("./tools");

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const sources = (map, host, name) => {
  if (!map[host]) map[host] = new Set();
  map[host].add(name);
};

// Extracts hostnames that sit at or below `root` from arbitrary text.
function hostsFrom(text, root) {
  const re = new RegExp(
    "(?:^|[^a-z0-9_.-])((?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?\\.)*" +
      escapeRe(root) +
      ")(?![a-z0-9_-]|\\.[a-z0-9])",
    "gi",
  );
  const found = new Set();
  for (const m of String(text).matchAll(re)) {
    const h = normalizeHost(m[1]);
    if (h) found.add(h);
  }
  return [...found];
}
const under = (host, root) => host === root || host.endsWith("." + root);

async function getJSON(ctx, url, options) {
  const r = await ctx.net.external(url, options);
  if (r.status !== 200) throw Error(r.error || "HTTP " + r.status);
  try {
    return JSON.parse(r.text);
  } catch {
    throw Error("response was not JSON (provider may be rate limiting)");
  }
}

const PASSIVE = [
  {
    name: "crt.sh",
    async run(root, ctx) {
      const hosts = [],
        related = {};
      const data = await getJSON(ctx, `https://crt.sh/?q=%25.${encodeURIComponent(root)}&output=json`, { timeout: 60000, retries: 2 });
      for (const row of data) {
        const names = String(row.name_value || "")
          .split(/\s+/)
          .map(normalizeHost)
          .filter(Boolean);
        const mine = names.filter((n) => under(n, root));
        hosts.push(...mine);
        // Other registrable domains on the same certificate are candidate related roots.
        if (mine.length)
          for (const n of new Set(names.filter((x) => !under(x, root)).map(registrable)))
            related[n] = (related[n] || 0) + 1;
      }
      return { hosts, related };
    },
  },
  {
    name: "certspotter",
    async run(root, ctx) {
      const hosts = [];
      let after = "";
      for (let page = 0; page < 5; page++) {
        const url = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(root)}&include_subdomains=true&expand=dns_names${after ? "&after=" + after : ""}`;
        const rows = await getJSON(ctx, url, { timeout: 40000, retries: 1 });
        if (!Array.isArray(rows) || !rows.length) break;
        for (const row of rows) for (const n of row.dns_names || []) hosts.push(normalizeHost(n));
        after = rows.at(-1).id;
      }
      return { hosts: hosts.filter((h) => h && under(h, root)) };
    },
  },
  {
    name: "hackertarget",
    async run(root, ctx) {
      const r = await ctx.net.external(`https://api.hackertarget.com/hostsearch/?q=${encodeURIComponent(root)}`, { timeout: 30000, retries: 1 });
      if (/api count exceeded|error/i.test(r.text.slice(0, 200))) throw Error(r.text.slice(0, 120).trim());
      return { hosts: hostsFrom(r.text, root) };
    },
  },
  {
    name: "rapiddns",
    async run(root, ctx) {
      const r = await ctx.net.external(`https://rapiddns.io/subdomain/${encodeURIComponent(root)}?full=1`, { timeout: 40000, retries: 1 });
      if (r.status !== 200) throw Error(r.error || "HTTP " + r.status);
      return { hosts: hostsFrom(r.text, root) };
    },
  },
  {
    name: "urlscan",
    async run(root, ctx) {
      const hosts = [],
        urls = [];
      const headers = ctx.options.keys.urlscan ? { "API-Key": ctx.options.keys.urlscan } : {};
      let searchAfter = "";
      for (let page = 0; page < 3; page++) {
        const data = await getJSON(
          ctx,
          `https://urlscan.io/api/v1/search/?q=${encodeURIComponent("domain:" + root)}&size=100${searchAfter ? "&search_after=" + encodeURIComponent(searchAfter) : ""}`,
          { headers, timeout: 40000, retries: 1 },
        );
        const results = data.results || [];
        for (const r of results) {
          for (const h of [r.page?.domain, r.task?.domain]) if (h) hosts.push(normalizeHost(h));
          if (r.page?.url) urls.push(r.page.url);
        }
        if (!data.has_more || !results.length) break;
        searchAfter = (results.at(-1).sort || []).join(",");
        if (!searchAfter) break;
      }
      return { hosts: hosts.filter((h) => h && under(h, root)), urls };
    },
  },
  {
    name: "securitytrails",
    key: "securitytrails",
    async run(root, ctx) {
      const data = await getJSON(
        ctx,
        `https://api.securitytrails.com/v1/domain/${encodeURIComponent(root)}/subdomains?children_only=false&include_inactive=true`,
        { headers: { APIKEY: ctx.options.keys.securitytrails }, timeout: 40000, retries: 1 },
      );
      return { hosts: (data.subdomains || []).map((l) => normalizeHost(l + "." + root)).filter(Boolean) };
    },
  },
  {
    name: "virustotal",
    key: "virustotal",
    async run(root, ctx) {
      const hosts = [];
      let url = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(root)}/subdomains?limit=40`;
      for (let page = 0; page < 15 && url; page++) {
        const data = await getJSON(ctx, url, { headers: { "x-apikey": ctx.options.keys.virustotal }, timeout: 40000, retries: 1 });
        for (const d of data.data || []) hosts.push(normalizeHost(d.id));
        url = data.links?.next || "";
      }
      return { hosts: hosts.filter(Boolean) };
    },
  },
  {
    name: "shodan",
    key: "shodan",
    async run(root, ctx) {
      const data = await getJSON(ctx, `https://api.shodan.io/dns/domain/${encodeURIComponent(root)}?key=${encodeURIComponent(ctx.options.keys.shodan)}`, { timeout: 40000, retries: 1 });
      return { hosts: (data.subdomains || []).map((l) => normalizeHost(l + "." + root)).filter(Boolean) };
    },
  },
];

const TOOLS = [
  { name: "subfinder", args: (root) => ["-d", root, "-all", "-silent", "-nc", "-max-time", "8"], timeout: 10 * 60 * 1000 },
  { name: "amass", args: (root) => ["enum", "-passive", "-d", root, "-timeout", "8"], timeout: 10 * 60 * 1000 },
  { name: "assetfinder", args: (root) => ["--subs-only", root], timeout: 4 * 60 * 1000 },
];

// Each source gets its own time budget so one unavailable provider cannot stall the run.
async function runSafely(ctx, label, fn) {
  const started = Date.now();
  const budget = new AbortController();
  const timer = setTimeout(() => budget.abort(Error("source time budget exceeded")), ctx.options.sourceBudgetMs || 240000);
  const signal = AbortSignal.any([ctx.signal, budget.signal]);
  const sub = { ...ctx, net: { ...ctx.net, external: (url, opts = {}) => ctx.net.external(url, { ...opts, signal }) } };
  try {
    const out = (await fn(sub)) || {};
    return { ok: true, label, ms: Date.now() - started, ...out };
  } catch (e) {
    if (ctx.signal.aborted || e?.budget) throw e;
    return { ok: false, label, ms: Date.now() - started, error: e.message };
  } finally {
    clearTimeout(timer);
  }
}

// Passive subdomain discovery for one root. Contacts public providers only, never the target.
async function discoverSubdomains(ctx, root) {
  const hosts = {},
    related = {},
    urls = {},
    report = [];
  const record = (source, list) => {
    for (const h of list || []) {
      const host = normalizeHost(h);
      if (host && under(host, root)) sources(hosts, host, source);
    }
  };
  const jobs = PASSIVE.filter((s) => !s.key || ctx.options.keys[s.key]).map((s) =>
    runSafely(ctx, s.name, (c) => s.run(root, c)).then((r) => {
      if (r.ok) {
        record(s.name, r.hosts);
        for (const [d, n] of Object.entries(r.related || {})) related[d] = (related[d] || 0) + n;
        for (const u of r.urls || []) (urls[u] ||= new Set()).add(s.name);
      }
      report.push({ source: s.name, root, ok: r.ok, count: r.ok ? new Set(r.hosts).size : 0, ms: r.ms, error: r.error || "" });
    }),
  );
  for (const t of TOOLS)
    jobs.push(
      runSafely(ctx, t.name, async () => {
        const out = await runTool(t.name, t.args(root), { signal: ctx.signal, timeout: t.timeout });
        if (!out.installed) return { skipped: true };
        return { hosts: hostsFrom(out.lines.join("\n"), root), error: out.error };
      }).then((r) => {
        if (r.skipped) return;
        if (r.ok) record(t.name, r.hosts);
        report.push({ source: t.name, root, ok: r.ok && !r.error, count: r.ok ? new Set(r.hosts).size : 0, ms: r.ms, error: r.error || "" });
      }),
    );
  await Promise.all(jobs);
  return { hosts, related, urls, report };
}

// Historical URLs from public archives and optional gau/waybackurls. Passive: archive data only.
async function discoverHistory(ctx, root) {
  const urls = {},
    report = [];
  const add = (source, list) => {
    for (const u of list || []) {
      if (!/^https?:\/\//i.test(u)) continue;
      let host;
      try {
        host = new URL(u).hostname.toLowerCase();
      } catch {
        continue;
      }
      if (!under(host, root)) continue;
      (urls[u] ||= new Set()).add(source);
    }
  };
  const limit = ctx.options.historyLimit;
  const jobs = [
    runSafely(ctx, "wayback", async (ctx) => {
      const r = await ctx.net.external(
        `https://web.archive.org/cdx/search/cdx?url=${encodeURIComponent(root)}&matchType=domain&fl=original&collapse=urlkey&limit=${limit}`,
        { timeout: 120000, retries: 0 },
      );
      if (r.status !== 200) throw Error(r.error || "HTTP " + r.status);
      return { list: r.text.split(/\r?\n/).filter(Boolean) };
    }),
    runSafely(ctx, "commoncrawl", async (ctx) => {
      const info = await getJSON(ctx, "https://index.commoncrawl.org/collinfo.json", { timeout: 30000, retries: 1 });
      const list = [];
      let lastStatus = 0;
      for (const index of info.slice(0, ctx.options.commonCrawlIndexes)) {
        const r = await ctx.net.external(
          `${index["cdx-api"]}?url=${encodeURIComponent(root)}&matchType=domain&output=json&fl=url&limit=${limit}`,
          { timeout: 120000, retries: 1 },
        );
        lastStatus = r.status;
        if (r.status !== 200) continue;
        for (const line of r.text.split(/\r?\n/)) {
          try {
            if (line) list.push(JSON.parse(line).url);
          } catch {}
        }
      }
      if (!list.length) throw Error("no results (index unavailable or domain not crawled; last HTTP status " + lastStatus + ")");
      return { list };
    }),
  ];
  for (const t of [
    { name: "gau", args: ["--subs", "--threads", "2", "--timeout", "30", root], timeout: 5 * 60 * 1000 },
    { name: "waybackurls", args: [], input: root + "\n", timeout: 5 * 60 * 1000 },
  ])
    jobs.push(
      runSafely(ctx, t.name, async () => {
        const out = await runTool(t.name, t.args, { signal: ctx.signal, timeout: t.timeout, input: t.input || "" });
        if (!out.installed) return { skipped: true };
        return { list: out.lines, error: out.error };
      }),
    );
  for (const r of await Promise.all(jobs)) {
    if (r.skipped) continue;
    if (r.ok) add(r.label, r.list);
    report.push({ source: r.label, root, ok: r.ok && !r.error, count: r.ok ? r.list.length : 0, ms: r.ms, error: r.error || "" });
  }
  return { urls, report };
}

module.exports = { discoverSubdomains, discoverHistory, hostsFrom, PASSIVE };
