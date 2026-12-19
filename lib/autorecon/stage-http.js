const cheerio = require("cheerio");
const { pool, sha256, isPublicIP, fileSafe } = require("./util");
const { detectTech, detectCdn } = require("./fingerprint");
const { pageSignals } = require("./signals");
const { STATIC_URL_RE } = require("./analyze");

const HTTPS_PORTS = new Set([443, 8443, 9443]);
const HTTP_PORTS = new Set([80, 8080, 8000, 8888, 3000, 5000, 9000]);
const UNSAFE_PATH = /(?:log-?out|sign-?out|logoff|delete|remove|destroy|unsubscribe|deactivate|revoke)/i;

const originOf = (url) => {
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
};
const looksHtml = (res) => /html/i.test(res.headers?.["content-type"] || "") || /^\s*<(?:!doctype|html|head|body|\?xml)/i.test(res.body.subarray(0, 200).toString("utf8"));

function parsePage(html, base) {
  const $ = cheerio.load(html);
  const abs = (v) => {
    try {
      if (!v || /^(?:javascript|mailto|tel|data|blob|#)/i.test(v.trim())) return null;
      const u = new URL(v.trim(), base);
      u.hash = "";
      return /^https?:$/.test(u.protocol) ? u.href : null;
    } catch {
      return null;
    }
  };
  const meta = {};
  $("meta[name]").each((_, el) => {
    (meta[($(el).attr("name") || "").toLowerCase()] ||= []).push($(el).attr("content") || "");
  });
  const inline = [];
  $("script:not([src])").each((_, el) => {
    const type = ($(el).attr("type") || "").toLowerCase();
    const text = $(el).text();
    if (text.length > 20 && !/ld\+json|template|x-tmpl/.test(type)) inline.push(text.slice(0, 500_000));
  });
  const forms = [];
  $("form").each((_, el) => {
    const f = $(el);
    forms.push({
      action: abs(f.attr("action") || base) || base,
      method: (f.attr("method") || "GET").toUpperCase(),
      inputs: f
        .find("input[name],select[name],textarea[name]")
        .map((__, i) => $(i).attr("name"))
        .get()
        .slice(0, 60),
      hasPassword: f.find("input[type=password]").length > 0,
      hasFile: f.find("input[type=file]").length > 0,
    });
  });
  return {
    title: $("title").first().text().replace(/\s+/g, " ").trim().slice(0, 200),
    links: [...new Set($("a[href],area[href],iframe[src],frame[src]").map((_, el) => abs($(el).attr("href") || $(el).attr("src"))).get().filter(Boolean))],
    scripts: [...new Set($("script[src]").map((_, el) => abs($(el).attr("src"))).get().filter(Boolean))],
    inline,
    forms,
    meta,
    refresh: abs(/url=([^;]+)/i.exec($("meta[http-equiv=refresh]").attr("content") || "")?.[1]),
  };
}

function cookieNames(headers) {
  const out = {};
  for (const c of [].concat(headers["set-cookie"] || [])) {
    const [pair] = String(c).split(";");
    const i = pair.indexOf("=");
    if (i > 0) out[pair.slice(0, i).trim()] = [pair.slice(i + 1).trim()];
  }
  return out;
}

async function probeHost(ctx, host) {
  const info = ctx.state.hosts[host];
  const addrs = info.dns?.addresses || [];
  if (!ctx.options.allowPrivate && !addrs.some(isPublicIP)) {
    info.skipped = "non-public-address";
    if (addrs.length)
      ctx.addFinding({
        type: "internal-ip-in-public-dns",
        severity: "low",
        host,
        title: `${host} resolves to non-public address ${addrs.join(", ")}`,
        detail: "Public DNS exposes internal addressing. Not probed. Often indicates an internal service name worth noting.",
      });
    return [];
  }
  const entries = [];
  for (const port of ctx.options.ports) {
    const schemes = HTTPS_PORTS.has(port) ? ["https"] : HTTP_PORTS.has(port) ? ["http"] : ["https", "http"];
    for (const scheme of schemes) {
      const std = (scheme === "https" && port === 443) || (scheme === "http" && port === 80);
      const url = `${scheme}://${host}${std ? "" : ":" + port}/`;
      ctx.signal.throwIfAborted();
      const res = await ctx.net.follow(url, { timeout: 10000, maxBytes: 512 * 1024 });
      if (!res.status) continue;
      const html = looksHtml(res);
      const text = res.body.toString("utf8");
      const page = html ? parsePage(text, res.finalUrl) : null;
      const tls = res.tls || null;
      const lastTls = scheme === "https" ? tls : null;
      const entry = {
        host,
        port,
        scheme,
        url,
        finalUrl: res.finalUrl,
        status: res.status,
        title: page?.title || "",
        server: res.headers.server || "",
        poweredBy: res.headers["x-powered-by"] || "",
        contentType: res.headers["content-type"] || "",
        length: res.body.length + (res.truncated ? 1 : 0),
        truncated: !!res.truncated,
        bodyHash: sha256(res.body),
        ms: res.ms,
        redirects: res.chain,
        offScopeRedirect: res.offScopeRedirect || null,
        tls: lastTls,
        cdn: detectCdn(res.headers),
        tech: detectTech({ url: res.finalUrl, headers: res.headers, html: html ? text : "", scriptSrc: page?.scripts || [], meta: page?.meta, cookies: cookieNames(res.headers) }),
        headers: Object.fromEntries(Object.entries(res.headers).map(([k, v]) => [k, [].concat(v).join(", ").slice(0, 500)])),
        ips: addrs,
        wildcard: !!info.wildcard,
        forms: page?.forms?.length || 0,
        pageFile: null,
        signals: [],
      };
      const textual = !/^(?:image|audio|video|font)\//i.test(entry.contentType) && !res.body.subarray(0, 512).includes(0);
      const sig = pageSignals({
        host, port, scheme, status: res.status, headers: res.headers, setCookies: [].concat(res.headers["set-cookie"] || []),
        body: textual ? text : "", html, tls: lastTls,
      });
      entry.signals = sig.signals;
      for (const f of sig.findings) ctx.addFinding({ ...f, host, url: res.finalUrl, signal: true });
      if (text && res.body.length && !/^(?:image|audio|video|font)\//i.test(entry.contentType) && !res.body.subarray(0, 512).includes(0)) {
        entry.pageFile = `03-http/pages/${fileSafe(host)}_${port}_${scheme}.html`;
        ctx.write(entry.pageFile, res.body.subarray(0, 100 * 1024));
      }
      entries.push(entry);
      // TLS certificates and redirects disclose other in-scope names.
      for (const san of lastTls?.san || []) ctx.discoverHost(san, ["tls-san"]);
      for (const hop of res.chain) {
        const h = originOf(hop.location);
        if (h) ctx.discoverHost(new URL(h).hostname, ["redirect"]);
      }
    }
  }
  // Drop plain-http entries that merely redirect to an https entry already recorded.
  const finals = new Set();
  return entries.filter((e) => {
    if (finals.has(e.finalUrl)) return false;
    finals.add(e.finalUrl);
    return true;
  });
}

async function probe(ctx) {
  const { state } = ctx;
  const pending = Object.keys(state.hosts).filter((h) => state.hosts[h].resolved && !(h in state.probes));
  ctx.log(`probing ${pending.length} resolved hosts on ports ${ctx.options.ports.join(",")}`);
  let done = 0;
  await pool(
    pending,
    ctx.options.concurrency,
    async (host) => {
      state.probes[host] = await probeHost(ctx, host);
      if (++done % 25 === 0) ctx.log(`  probed ${done}/${pending.length}`);
    },
    { signal: ctx.signal, onError: (e, host) => ctx.log(`  probe ${host} failed: ${e.message}`) },
  );
  const live = Object.values(state.probes).flat().length;
  return `${live} live endpoints on ${Object.values(state.probes).filter((x) => x.length).length} hosts`;
}

// One representative per group of identical responses; avoids re-testing 100 hosts that all serve one parked page.
function representatives(entries, perGroup) {
  const groups = new Map();
  for (const e of entries) {
    const key = e.status + ":" + e.bodyHash;
    const list = groups.get(key) || [];
    list.push(e);
    groups.set(key, list);
  }
  return [...groups.values()].flatMap((list) => list.slice(0, perGroup));
}

function liveEntries(ctx) {
  return Object.values(ctx.state.probes)
    .flat()
    .filter((e) => e.status > 0 && !e.offScopeRedirect);
}

async function crawlOrigin(ctx, entry) {
  const { options, state } = ctx;
  const origin = originOf(entry.finalUrl);
  const queue = [{ url: entry.finalUrl, depth: 0 }],
    seen = new Set(),
    shapes = new Map();
  let pages = 0;
  // robots.txt and sitemaps reveal paths the site wants indexed or hidden.
  for (const file of ["/robots.txt", "/sitemap.xml"]) {
    const res = await ctx.net.req(origin + file, { timeout: 10000, maxBytes: 1024 * 1024 });
    if (res.status !== 200 || /<html/i.test(res.body.subarray(0, 300).toString("utf8"))) continue;
    const text = res.body.toString("utf8");
    state.crawl.meta[origin + file] = text.slice(0, 20000);
    const paths = file === "/robots.txt" ? [...text.matchAll(/^\s*(?:allow|disallow):\s*(\S+)/gim)].map((m) => m[1]).filter((p) => p !== "/") : [];
    for (const p of paths.slice(0, 500)) ctx.addUrl(new URL(p.replace(/[*$]+$/, ""), origin).href, ["robots"]);
    const locs = [...text.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => m[1]);
    for (const loc of locs.slice(0, 2000)) {
      const h = originOf(loc) && new URL(loc).hostname;
      if (h && ctx.scope.inScope(h)) ctx.addUrl(loc, ["sitemap"]);
    }
    for (const m of text.matchAll(/^\s*sitemap:\s*(\S+)/gim)) ctx.addUrl(m[1], ["robots"]);
  }
  while (queue.length && pages < options.crawlPages) {
    ctx.signal.throwIfAborted();
    const { url, depth } = queue.shift();
    if (seen.has(url)) continue;
    seen.add(url);
    let u;
    try {
      u = new URL(url);
    } catch {
      continue;
    }
    const shape = u.origin + u.pathname + "?" + [...u.searchParams.keys()].sort().join("&");
    const n = shapes.get(shape) || 0;
    if (n >= 2) continue;
    shapes.set(shape, n + 1);
    const res = await ctx.net.follow(url, { timeout: 12000, maxBytes: 1.5 * 1024 * 1024 });
    pages++;
    if (!res.status) continue;
    ctx.addUrl(url, ["crawl"]);
    if (res.finalUrl !== url) ctx.addUrl(res.finalUrl, ["crawl"]);
    if (res.status >= 400 || !looksHtml(res)) continue;
    const page = parsePage(res.body.toString("utf8"), res.finalUrl);
    for (const form of page.forms) if (state.crawl.forms.length < 3000) state.crawl.forms.push({ page: res.finalUrl, ...form });
    for (const s of page.scripts) ctx.addJs(s, "crawl");
    page.inline.slice(0, 20).forEach((text, i) => ctx.addInlineJs(res.finalUrl, i, text));
    const next = [...page.links, ...(page.refresh ? [page.refresh] : [])];
    for (const link of next) {
      let lu;
      try {
        lu = new URL(link);
      } catch {
        continue;
      }
      if (STATIC_URL_RE.test(lu.pathname)) continue;
      if (!ctx.scope.inScope(lu.hostname)) continue;
      ctx.addUrl(link, ["crawl"]);
      if (lu.hostname !== u.hostname) {
        ctx.discoverHost(lu.hostname, ["crawl"]);
        continue;
      }
      if (lu.hostname === u.hostname && depth < options.crawlDepth && !UNSAFE_PATH.test(lu.pathname) && !seen.has(link) && queue.length < 400)
        queue.push({ url: link, depth: depth + 1 });
    }
  }
  state.crawl.done[origin] = pages;
}

async function crawl(ctx) {
  const { state } = ctx;
  const byOrigin = new Map();
  for (const e of representatives(liveEntries(ctx), ctx.options.perGroup)) {
    const origin = originOf(e.finalUrl);
    if (origin && !(origin in state.crawl.done) && !byOrigin.has(origin) && e.status < 500) byOrigin.set(origin, e);
  }
  const targets = [...byOrigin.values()];
  ctx.log(`crawling ${targets.length} origins (max ${ctx.options.crawlPages} pages, depth ${ctx.options.crawlDepth})`);
  await pool(targets, ctx.options.crawlConcurrency, (e) => crawlOrigin(ctx, e), {
    signal: ctx.signal,
    onError: (err, e) => ctx.log(`  crawl ${e.host} failed: ${err.message}`),
  });
  return `${Object.keys(state.urls).length} URLs known, ${state.crawl.forms.length} forms`;
}

module.exports = { probe, crawl, parsePage, representatives, liveEntries, originOf, looksHtml };
