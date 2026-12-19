const { pool, registrable } = require("./util");
const { findBuckets } = require("./analyze");
const FINGERPRINTS = require("./data/takeover-fingerprints.json");

const normalizeFp = (s) => String(s).replace(/&#124;/g, "|").replace(/&rsquo;/g, "\u2019");
function matchesFingerprint(fp, text) {
  const wanted = normalizeFp(fp.fingerprint);
  if (!wanted || /^NXDOMAIN$/i.test(wanted) || /^HTTP_STATUS=/.test(wanted)) return false;
  if (text.includes(wanted)) return true;
  if (/[.*+?\\|()[\]]/.test(wanted)) {
    try {
      return new RegExp(wanted, "i").test(text);
    } catch {
      return false;
    }
  }
  return false;
}
const cnameMatches = (fp, chain) =>
  fp.cname.length > 0 && fp.cname.some((c) => chain.some((t) => t === c || t.endsWith("." + c)));

// Subdomain takeover candidates: a CNAME to a claimable service plus either a dead target or the service's "unclaimed" page.
async function takeover(ctx) {
  const { state } = ctx;
  let candidates = 0;
  for (const [host, info] of Object.entries(state.hosts)) {
    const chain = info.dns?.cname || [];
    if (!chain.length) continue;
    for (const b of findBuckets(chain.join(" "))) state.cloud.refs[b.provider + ":" + b.name] ||= { ...b, sources: ["cname:" + host] };
    const text = (state.probes[host] || [])
      .map((e) => (e.pageFile ? ctx.read(e.pageFile)?.toString("utf8") || "" : ""))
      .join("\n");
    const hits = FINGERPRINTS.filter((fp) => cnameMatches(fp, chain));
    let matched = false;
    for (const fp of hits) {
      const dead = fp.nxdomain && info.dns.nxdomain;
      const page = !fp.nxdomain && matchesFingerprint(fp, text);
      if (!dead && !page) continue;
      matched = true;
      candidates++;
      ctx.addFinding({
        type: "subdomain-takeover-candidate",
        severity: "high",
        host,
        title: `Possible subdomain takeover via ${fp.service}`,
        detail: `${host} → ${chain.join(" → ")}. ${dead ? "The CNAME target does not resolve." : "The page matches the service's unclaimed-resource fingerprint."} Candidate only: confirm the resource is actually claimable and that claiming is allowed by the program before any action.`,
        evidence: dead ? "NXDOMAIN" : normalizeFp(fp.fingerprint).slice(0, 160),
      });
      state.cloud.takeover.push({ host, service: fp.service, chain, evidence: dead ? "NXDOMAIN" : "fingerprint", verified: false });
    }
    if (!matched && info.dns.nxdomain) {
      state.cloud.dangling.push({ host, chain });
      ctx.addFinding({
        type: "dangling-cname",
        severity: "medium",
        host,
        title: `${host} has a CNAME to a name that does not resolve`,
        detail: `${chain.join(" → ")}. If the final domain is unregistered it may be registrable. Check registration status.`,
      });
    }
  }
  return `${candidates} takeover candidates, ${state.cloud.dangling.length} dangling CNAMEs`;
}

const SUFFIXES = ["", "-dev", "-prod", "-production", "-staging", "-stage", "-test", "-qa", "-uat", "-backup", "-backups", "-assets", "-static", "-media", "-uploads", "-files", "-data", "-logs", "-public", "-private", "-internal", "-cdn", "-images", "-docs", "-web", "-app", "-archive", "-db", "-dump", "-config"];
const PREFIXES = ["dev-", "prod-", "staging-", "backup-", "assets-", "static-"];

function guessNames(ctx) {
  const names = new Set();
  for (const root of ctx.state.roots) {
    const base = registrable(root).split(".")[0];
    if (base.length < 3) continue;
    const variants = new Set([base, base.replace(/-/g, "")]);
    for (const v of variants) {
      for (const s of SUFFIXES) names.add(v + s);
      for (const p of PREFIXES) names.add(p + v);
    }
  }
  return [...names].slice(0, ctx.options.bucketGuess);
}

const keysFrom = (xml, tag = "Key") => [...xml.matchAll(new RegExp(`<${tag}>([^<]{1,200})</${tag}>`, "g"))].map((m) => m[1]).slice(0, 20);

async function checkBucket(ctx, { provider, name }) {
  const ext = (url) => ctx.net.external(url, { timeout: 15000, retries: 1 });
  if (provider === "s3") {
    const r = await ext(name.includes(".") ? `https://s3.amazonaws.com/${name}?max-keys=5` : `https://${name}.s3.amazonaws.com/?max-keys=5`);
    if (/NoSuchBucket/.test(r.text) || r.status === 0) return r.status === 0 ? { state: "error", error: r.error } : { state: "absent" };
    if (r.status === 200 && /<ListBucketResult/.test(r.text)) return { state: "public-list", sample: keysFrom(r.text), truncated: /<IsTruncated>true/.test(r.text) };
    return { state: "exists-private", status: r.status };
  }
  if (provider === "gcs") {
    const r = await ext(`https://storage.googleapis.com/${name}/?max-keys=5`);
    if (/NoSuchBucket|specified bucket does not exist/i.test(r.text) || r.status === 404) return { state: "absent" };
    if (r.status === 200 && /<ListBucketResult/.test(r.text)) return { state: "public-list", sample: keysFrom(r.text), truncated: /<IsTruncated>true/.test(r.text) };
    if (!r.status) return { state: "error", error: r.error };
    return { state: "exists-private", status: r.status };
  }
  if (provider === "azure") {
    if (!/^[a-z0-9]{3,24}$/.test(name)) return { state: "absent" };
    const d = await ctx.dns.lookup(`${name}.blob.core.windows.net`);
    if (!d.addresses.length) return { state: "absent" };
    const r = await ext(`https://${name}.blob.core.windows.net/?comp=list`);
    if (r.status === 200 && /<EnumerationResults/.test(r.text)) return { state: "public-list", sample: keysFrom(r.text, "Name") };
    return { state: "exists-private", status: r.status, note: "Storage account exists; container names unknown" };
  }
  if (provider === "firebase") {
    const r = await ext(`https://${name}.firebaseio.com/.json?shallow=true`);
    if (r.status === 200) return { state: "public-list", sample: [r.text.slice(0, 120)] };
    if (r.status === 401 || /Permission denied/i.test(r.text)) return { state: "exists-private", status: r.status };
    if (!r.status) return { state: "error", error: r.error };
    return { state: "absent" };
  }
  return { state: "unchecked" };
}

async function buckets(ctx) {
  const { state } = ctx;
  // References from probed pages and archived URLs complement those found in JavaScript.
  for (const entries of Object.values(state.probes))
    for (const e of entries) {
      if (!e.pageFile) continue;
      for (const b of findBuckets(ctx.read(e.pageFile)?.toString("utf8") || "")) state.cloud.refs[b.provider + ":" + b.name] ||= { ...b, sources: [e.finalUrl] };
    }
  const urlText = Object.keys(state.urls).join("\n");
  for (const b of findBuckets(urlText)) state.cloud.refs[b.provider + ":" + b.name] ||= { ...b, sources: ["archive/crawl URL"] };
  const tasks = [];
  const seen = new Set();
  const push = (provider, name, origin, sources) => {
    const key = provider + ":" + name;
    if (seen.has(key) || key in state.cloud.checked) return;
    seen.add(key);
    tasks.push({ provider, name, origin, sources });
  };
  for (const ref of Object.values(state.cloud.refs)) if (["s3", "gcs", "azure", "firebase"].includes(ref.provider)) push(ref.provider, ref.name, "referenced", ref.sources);
  if (ctx.options.bucketGuess > 0)
    for (const name of guessNames(ctx)) {
      push("s3", name, "guessed", []);
      push("gcs", name, "guessed", []);
      push("firebase", name, "guessed", []);
      const compact = name.replace(/[^a-z0-9]/g, "");
      if (compact.length >= 3 && compact.length <= 24) push("azure", compact, "guessed", []);
    }
  ctx.log(`checking ${tasks.length} cloud storage names (${tasks.filter((t) => t.origin === "referenced").length} referenced by the target)`);
  await pool(
    tasks,
    4,
    async (t) => {
      const r = await checkBucket(ctx, t);
      state.cloud.checked[t.provider + ":" + t.name] = r.state;
      if (["absent", "error", "unchecked"].includes(r.state)) return;
      const entry = { provider: t.provider, name: t.name, found: t.origin, sources: t.sources, ...r };
      state.cloud.buckets.push(entry);
      if (r.state === "public-list")
        ctx.addFinding({
          type: "public-bucket",
          severity: "high",
          host: ctx.state.roots[0],
          title: `Publicly listable ${t.provider} storage: ${t.name} (${t.origin})`,
          detail: t.origin === "referenced"
            ? "Referenced by the target and listable without credentials. Confirm ownership, then assess whether sensitive objects are exposed."
            : "Name was guessed from the company name; ownership is NOT verified. Do not access objects; confirm the owner before reporting.",
          evidence: (r.sample || []).join(", "),
        });
    },
    { signal: ctx.signal, onError: () => {} },
  );
  const pub = state.cloud.buckets.filter((b) => b.state === "public-list").length;
  return `${state.cloud.buckets.length} existing storage names, ${pub} publicly listable`;
}

module.exports = { takeover, buckets, matchesFingerprint, cnameMatches, guessNames };
