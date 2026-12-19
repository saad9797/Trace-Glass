const fs = require("node:fs");
const zlib = require("node:zlib");
const { findSecrets, findBuckets } = require("./analyze");

// Minimal ZIP reader (APK/IPA are ZIP files) so no decompiler is required for the string pass.
function readZip(buf, { maxEntries = 20000, maxEntryBytes = 24 * 1024 * 1024 } = {}) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65557); i--)
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  if (eocd < 0) throw Error("Not a ZIP/APK/IPA file");
  const count = buf.readUInt16LE(eocd + 10);
  let p = buf.readUInt32LE(eocd + 16);
  const entries = [];
  for (let n = 0; n < Math.min(count, maxEntries); n++) {
    if (buf.readUInt32LE(p) !== 0x02014b50) break;
    const method = buf.readUInt16LE(p + 10),
      csize = buf.readUInt32LE(p + 20),
      usize = buf.readUInt32LE(p + 24),
      nlen = buf.readUInt16LE(p + 28),
      elen = buf.readUInt16LE(p + 30),
      clen = buf.readUInt16LE(p + 32),
      offset = buf.readUInt32LE(p + 42),
      name = buf.toString("utf8", p + 46, p + 46 + nlen);
    p += 46 + nlen + elen + clen;
    if (name.endsWith("/") || name.includes("..")) continue;
    entries.push({
      name,
      size: usize,
      data() {
        if (usize > maxEntryBytes) return null;
        const lh = offset;
        const start = lh + 30 + buf.readUInt16LE(lh + 26) + buf.readUInt16LE(lh + 28);
        const raw = buf.subarray(start, start + csize);
        return method === 0 ? raw : method === 8 ? zlib.inflateRawSync(raw, { maxOutputLength: maxEntryBytes }) : null;
      },
    });
  }
  return entries;
}

function strings(buf, min = 6) {
  const out = [];
  let run = [];
  const flush = () => {
    if (run.length >= min) out.push(String.fromCharCode(...run));
    run = [];
  };
  for (const b of buf) {
    if (b >= 0x20 && b < 0x7f) run.push(b);
    else flush();
    if (run.length > 4000) flush();
  }
  flush();
  return out;
}

async function mobile(ctx) {
  const file = ctx.options.apk;
  if (!file || !fs.existsSync(file)) return "skipped: --apk file not found";
  const buf = fs.readFileSync(file);
  const entries = readZip(buf);
  const interesting = /(?:\.dex|\.plist|\.json|\.xml|\.properties|\.js|\.txt|\.html|\.config|\.yml|\.yaml|\.arsc)$|^Payload\/[^/]+\.app\/[^/.]+$/i;
  const urls = new Set(),
    secrets = [],
    buckets = new Map(),
    paths = new Set();
  let scanned = 0;
  for (const entry of entries) {
    if (!interesting.test(entry.name) || entry.size > 24 * 1024 * 1024) continue;
    let data;
    try {
      data = entry.data();
    } catch {
      continue;
    }
    if (!data) continue;
    scanned++;
    const text = strings(data).join("\n");
    for (const m of text.matchAll(/https?:\/\/[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]{4,300}/g)) urls.add(m[0].replace(/[.,;)]+$/, ""));
    for (const m of text.matchAll(/["'\s](\/(?:api|v\d|rest|graphql|auth|oauth|user|users|admin|internal)[A-Za-z0-9_\-./{}]{0,120})/g)) paths.add(m[1]);
    for (const s of findSecrets(text)) secrets.push({ ...s, file: entry.name });
    for (const b of findBuckets(text)) buckets.set(b.provider + ":" + b.name, b);
  }
  const inScope = [...urls].filter((u) => {
    try {
      return ctx.scope.inScope(new URL(u).hostname);
    } catch {
      return false;
    }
  });
  for (const u of inScope) {
    ctx.addUrl(u, ["mobile"]);
    ctx.discoverHost(new URL(u).hostname, ["mobile"]);
  }
  for (const [k, b] of buckets) ctx.state.cloud.refs[k] ||= { ...b, sources: ["mobile:" + file] };
  for (const s of secrets.filter((x) => x.severity === "high"))
    ctx.addFinding({ type: "secret-in-mobile-app", severity: "high", host: ctx.state.roots[0], title: `${s.type} in mobile app (${s.file})`, detail: "Hard-coded credential found in app strings. Verify validity read-only.", evidence: s.context });
  ctx.write("09-mobile/urls.txt", [...urls].sort().join("\n") + "\n");
  ctx.write("09-mobile/in-scope-urls.txt", inScope.sort().join("\n") + "\n");
  ctx.write("09-mobile/api-paths.txt", [...paths].sort().join("\n") + "\n");
  ctx.write("09-mobile/secrets.json", secrets);
  ctx.write("09-mobile/buckets.json", [...buckets.values()]);
  ctx.state.mobile = { scanned: true, file, entries: entries.length, urls: urls.size, secrets: secrets.length };
  return `${scanned} files scanned, ${urls.size} URLs (${inScope.length} in scope), ${secrets.length} secret candidates`;
}

module.exports = { mobile, readZip, strings };
