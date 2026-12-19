const fs = require("node:fs");
const path = require("node:path");
const { pool } = require("./util");
const { discoverSubdomains, discoverHistory } = require("./sources");

const hostOf = (url) => {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
};

async function passive(ctx) {
  const { state } = ctx;
  for (const seed of ctx.scope.seeds) ctx.discoverHost(seed, ["seed"]);
  for (const h of ctx.options.hostsList || []) ctx.discoverHost(h, ["provided"]);
  for (const root of state.roots) {
    ctx.signal.throwIfAborted();
    ctx.discoverHost(root, ["root"]);
    if (ctx.options.noPassive) continue;
    ctx.log(`passive sources for ${root}`);
    const r = await discoverSubdomains(ctx, root);
    for (const [host, srcs] of Object.entries(r.hosts)) ctx.discoverHost(host, [...srcs]);
    for (const [url, srcs] of Object.entries(r.urls)) ctx.addUrl(url, [...srcs]);
    for (const [domain, n] of Object.entries(r.related)) state.related[domain] = (state.related[domain] || 0) + n;
    state.sourceReport.push(...r.report);
    const ok = r.report.filter((x) => x.ok).map((x) => `${x.source}:${x.count}`);
    ctx.log(`  ${Object.keys(r.hosts).length} unique hosts (${ok.join(", ") || "no source answered"})`);
  }
  return `${Object.keys(state.hosts).length} hosts`;
}

async function history(ctx) {
  const { state } = ctx;
  let total = 0;
  if (ctx.options.noPassive) return "skipped: passive sources disabled";
  for (const root of state.roots) {
    ctx.signal.throwIfAborted();
    ctx.log(`archive history for ${root}`);
    const r = await discoverHistory(ctx, root);
    for (const [url, srcs] of Object.entries(r.urls)) {
      ctx.addUrl(url, [...srcs]);
      const host = hostOf(url);
      if (host) ctx.discoverHost(host, ["archive"]);
      total++;
    }
    state.sourceReport.push(...r.report);
    ctx.log("  " + r.report.map((x) => `${x.source}:${x.ok ? x.count : "failed"}`).join(", "));
  }
  return `${total} historical URLs`;
}

// Wildcard zones answer for every label, so wildcard-only answers must not be reported as real hosts.
async function markWildcards(ctx) {
  const { state } = ctx;
  const parents = new Map();
  for (const host of Object.keys(state.hosts)) {
    const labels = host.split(".");
    for (let i = 1; i < labels.length - 1; i++) {
      const parent = labels.slice(i).join(".");
      const root = ctx.scope.rootOf(host);
      if (root && (parent === root || parent.endsWith("." + root))) parents.set(parent, (parents.get(parent) || 0) + 1);
    }
  }
  const candidates = [...parents.entries()]
    .filter(([parent, n]) => state.roots.includes(parent) || n >= 3)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 60)
    .map(([p]) => p);
  const found = {};
  await pool(candidates, 6, async (parent) => {
    const w = await ctx.dns.wildcard(parent);
    if (w.active) found[parent] = w;
  });
  state.wildcards = Object.fromEntries(Object.entries(found).map(([k, v]) => [k, { addresses: v.addresses, cnames: v.cnames }]));
  for (const [host, info] of Object.entries(state.hosts)) {
    if (!info.dns?.addresses?.length) continue;
    const labels = host.split(".");
    for (let i = 1; i < labels.length - 1; i++) {
      const w = found[labels.slice(i).join(".")];
      if (!w) continue;
      const same = info.dns.addresses.every((a) => w.addresses.includes(a));
      const sameCname = !info.dns.cname.length || info.dns.cname.every((c) => w.cnames.includes(c));
      if (same && sameCname) info.wildcard = true;
    }
  }
}

async function resolve(ctx) {
  const { state } = ctx;
  for (let pass = 0; pass < 2; pass++) {
    const pending = Object.keys(state.hosts).filter((h) => !state.hosts[h].dns || state.hosts[h].dns.error);
    if (!pending.length) break;
    ctx.log(`resolving ${pending.length} hosts${pass ? " (retry)" : ""}`);
    await pool(
      pending,
      ctx.options.dnsConcurrency,
      async (host) => {
        const r = await ctx.dns.lookup(host);
        state.hosts[host].dns = { a: r.a, aaaa: r.aaaa, cname: r.cname, addresses: r.addresses, nxdomain: r.nxdomain, error: r.error };
        state.hosts[host].resolved = r.addresses.length > 0;
      },
      { signal: ctx.signal },
    );
  }
  await markWildcards(ctx);
  for (const root of state.roots) {
    if (state.rootRecords[root]) continue;
    const rec = await ctx.dns.records(root);
    state.rootRecords[root] = rec;
    // A delegated nameserver that no longer resolves can often be registered by someone else.
    for (const ns of rec.ns || []) {
      const r = await ctx.dns.lookup(ns.toLowerCase());
      if (r.nxdomain && !r.error)
        ctx.addFinding({
          type: "dangling-nameserver",
          severity: "high",
          host: root,
          title: `Nameserver ${ns} for ${root} does not resolve`,
          detail: "If the nameserver's domain is unregistered it may be claimable, allowing control of the zone. Verify registration status manually.",
        });
    }
  }
  const resolved = Object.values(state.hosts).filter((h) => h.resolved).length;
  const wild = Object.values(state.hosts).filter((h) => h.wildcard).length;
  return `${resolved}/${Object.keys(state.hosts).length} resolve${wild ? `, ${wild} match a wildcard record` : ""}`;
}

function permutations(labels, limit) {
  const affixes = ["dev", "stg", "stage", "staging", "test", "qa", "uat", "prod", "old", "new", "internal", "api", "admin", "v2", "beta", "int"];
  const out = new Set();
  for (const label of labels) {
    for (const a of affixes) {
      out.add(`${label}-${a}`);
      out.add(`${a}-${label}`);
      out.add(`${a}.${label}`);
    }
    for (const n of ["1", "2", "3"]) out.add(label + n);
    if (out.size > limit) break;
  }
  return [...out].slice(0, limit);
}

async function bruteforce(ctx) {
  const { state } = ctx;
  const words = fs
    .readFileSync(path.join(__dirname, "data", "subdomains.txt"), "utf8")
    .split(/\r?\n/)
    .map((w) => w.trim().toLowerCase())
    .filter(Boolean);
  let added = 0;
  for (const root of state.roots) {
    ctx.signal.throwIfAborted();
    const known = Object.keys(state.hosts).filter((h) => h.endsWith("." + root));
    const labels = [...new Set(known.map((h) => h.slice(0, -root.length - 1).split(".").pop()))].slice(0, 200);
    const candidates = [...new Set([...words, ...permutations(labels, ctx.options.permutationLimit)])]
      .map((w) => `${w}.${root}`)
      .filter((h) => !state.hosts[h]);
    const wc = await ctx.dns.wildcard(root);
    ctx.log(`brute force ${candidates.length} names under ${root}${wc.active ? " (wildcard zone: filtering)" : ""}`);
    await pool(
      candidates,
      ctx.options.dnsConcurrency,
      async (name) => {
        if (!(await ctx.dns.exists(name))) return;
        const r = await ctx.dns.lookup(name);
        if (!r.addresses.length && !r.cname.length) return;
        if (wc.active && r.addresses.length && r.addresses.every((a) => wc.addresses.includes(a)) && (!r.cname.length || r.cname.every((c) => wc.cnames.includes(c)))) return;
        if (ctx.discoverHost(name, ["bruteforce"])) {
          added++;
          state.hosts[name].dns = { a: r.a, aaaa: r.aaaa, cname: r.cname, addresses: r.addresses, nxdomain: r.nxdomain, error: r.error };
          state.hosts[name].resolved = r.addresses.length > 0;
        }
      },
      { signal: ctx.signal },
    );
  }
  return `${added} new hosts`;
}

module.exports = { passive, history, resolve, bruteforce, permutations };
