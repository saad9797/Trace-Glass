const YAML = require("yaml");
const { pool, sha256, fileSafe } = require("./util");
const { analyzeJS } = require("./analyze");
const { representatives, liveEntries, originOf } = require("./stage-http");

const tryJSON = (buf) => {
  try {
    return JSON.parse(Buffer.isBuffer(buf) ? buf.toString("utf8") : buf);
  } catch {
    return null;
  }
};

// ---------------------------------------------------------------------------------------------
// Exposure checks: every hit must match content, not just a status code, to avoid soft-404 noise.
// ---------------------------------------------------------------------------------------------
const SPEC_PATHS = [
  "/swagger.json",
  "/openapi.json",
  "/openapi.yaml",
  "/openapi.yml",
  "/v2/api-docs",
  "/v3/api-docs",
  "/api-docs",
  "/api/swagger.json",
  "/api/openapi.json",
  "/api/v1/openapi.json",
  "/api/v2/openapi.json",
  "/swagger/v1/swagger.json",
  "/swagger/docs/v1",
  "/.well-known/openapi.json",
  "/docs/swagger.json",
  "/api/docs.json",
];
const DOC_UI_PATHS = ["/swagger-ui.html", "/swagger-ui/", "/swagger/", "/swagger/index.html", "/docs", "/api/docs", "/redoc", "/api-docs/"];
const GQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1", "/gql", "/query", "/api/gql", "/graphiql", "/playground"];
const SPECS = [
  { id: "git-head", paths: ["/.git/HEAD"], severity: "high", title: "Exposed .git repository", test: (t) => /^ref:\s*refs\//m.test(t) },
  { id: "git-config", paths: ["/.git/config"], severity: "high", title: "Exposed .git/config", test: (t) => /\[core\]/.test(t) && /repositoryformatversion|\[remote|\[branch/.test(t) },
  { id: "env-file", paths: ["/.env", "/.env.local", "/.env.production", "/config/.env"], severity: "high", title: "Exposed environment file", test: (t, r) => !/html/i.test(r.headers["content-type"] || "") && /^[A-Z][A-Z0-9_]{2,}\s*=\s*\S*/m.test(t) },
  { id: "svn", paths: ["/.svn/entries", "/.svn/wc.db"], severity: "high", title: "Exposed Subversion metadata", test: (t, r) => /^\d+\s*\n/.test(t) || r.body.subarray(0, 15).toString("latin1") === "SQLite format 3" },
  { id: "ds-store", paths: ["/.DS_Store"], severity: "low", title: "Exposed .DS_Store", test: (t, r) => r.body.subarray(0, 8).toString("latin1") === "\u0000\u0000\u0000\u0001Bud1" },
  { id: "phpinfo", paths: ["/phpinfo.php", "/info.php", "/php_info.php"], severity: "medium", title: "phpinfo() page exposed", test: (t) => /PHP Version|phpinfo\(\)/.test(t) },
  { id: "server-status", paths: ["/server-status", "/server-info"], severity: "medium", title: "Apache status page exposed", test: (t) => /Apache Server (?:Status|Information)|Server Version:/.test(t) },
  { id: "actuator", paths: ["/actuator", "/actuator/"], severity: "medium", title: "Spring Boot Actuator index exposed", test: (t) => /"_links"/.test(t) && /"(?:health|env|beans|mappings)"/.test(t) },
  { id: "actuator-env", paths: ["/actuator/env", "/env"], severity: "high", title: "Spring Boot /env exposed", test: (t) => /"propertySources"|"activeProfiles"/.test(t) },
  { id: "actuator-mappings", paths: ["/actuator/mappings", "/actuator/configprops"], severity: "medium", title: "Spring Boot internals exposed", test: (t) => /"(?:contexts|dispatcherServlets|beans)"/.test(t) },
  { id: "prometheus", paths: ["/metrics"], severity: "low", title: "Prometheus metrics exposed", test: (t) => /^# (?:HELP|TYPE) /m.test(t) },
  { id: "elasticsearch", paths: ["/_cat/indices", "/_cluster/health"], severity: "high", title: "Elasticsearch API exposed", test: (t) => /^(?:green|yellow|red)\s+open/m.test(t) || /"cluster_name"/.test(t) },
  { id: "jenkins-script", paths: ["/script", "/jenkins/script"], severity: "high", title: "Jenkins script console reachable", test: (t) => /Script Console/.test(t) && /Jenkins/i.test(t) },
  { id: "jenkins-api", paths: ["/api/json"], severity: "medium", title: "Jenkins API readable", test: (t) => /"_class"\s*:\s*"hudson/.test(t) },
  { id: "docker-registry", paths: ["/v2/_catalog"], severity: "high", title: "Docker registry catalog exposed", test: (t) => /"repositories"\s*:/.test(t) },
  { id: "wp-users", paths: ["/wp-json/wp/v2/users"], severity: "low", title: "WordPress user enumeration via REST", test: (t) => /^\s*\[\s*\{[^]*"slug"/.test(t) },
  { id: "wp-debug-log", paths: ["/wp-content/debug.log"], severity: "high", title: "WordPress debug.log exposed", test: (t) => /PHP (?:Notice|Warning|Fatal error)|\[\d{2}-\w{3}-\d{4}/.test(t) },
  { id: "laravel-ignition", paths: ["/_ignition/health-check"], severity: "high", title: "Laravel Ignition endpoint exposed", test: (t) => /can_execute_commands/.test(t) },
  { id: "symfony-profiler", paths: ["/_profiler/", "/app_dev.php"], severity: "medium", title: "Symfony profiler/dev front controller exposed", test: (t) => /Symfony Profiler|sf-toolbar/.test(t) },
  { id: "werkzeug-console", paths: ["/console"], severity: "high", title: "Werkzeug interactive console exposed", test: (t) => /Interactive Console|werkzeug/i.test(t) && /console/i.test(t) },
  { id: "aspnet-trace", paths: ["/elmah.axd", "/trace.axd"], severity: "medium", title: "ASP.NET diagnostics exposed", test: (t) => /Error Log for|Application Trace/.test(t) },
  { id: "crossdomain", paths: ["/crossdomain.xml", "/clientaccesspolicy.xml"], severity: "low", title: "Permissive cross-domain policy", test: (t) => /allow-access-from\s+domain="\*"|domain uri="\*"/.test(t) },
  { id: "security-txt", paths: ["/.well-known/security.txt", "/security.txt"], severity: "info", title: "security.txt present", test: (t) => /^\s*Contact:/im.test(t) },
];

const INTROSPECTION =
  "query IntrospectionQuery{__schema{queryType{name}mutationType{name}subscriptionType{name}types{kind name fields(includeDeprecated:true){name args{name type{kind name ofType{kind name ofType{kind name}}}} type{kind name ofType{kind name ofType{kind name}}}} inputFields{name type{kind name ofType{kind name}}} enumValues{name}}}}";

function parseSpec(text) {
  let doc = tryJSON(text);
  if (!doc) {
    try {
      doc = YAML.parse(text);
    } catch {
      return null;
    }
  }
  if (!doc || typeof doc !== "object" || !doc.paths || typeof doc.paths !== "object" || !(doc.swagger || doc.openapi)) return null;
  const endpoints = [];
  const base = doc.basePath || "";
  for (const [p, item] of Object.entries(doc.paths).slice(0, 5000))
    for (const [method, op] of Object.entries(item || {})) {
      if (!["get", "post", "put", "patch", "delete", "head", "options"].includes(method)) continue;
      endpoints.push({
        method: method.toUpperCase(),
        path: base + p,
        summary: String(op?.summary || op?.operationId || "").slice(0, 120),
        auth: Array.isArray(op?.security) ? op.security.length > 0 : undefined,
        params: (op?.parameters || []).map((x) => x?.name).filter(Boolean).slice(0, 30),
      });
    }
  return {
    title: doc.info?.title || "",
    version: doc.info?.version || "",
    servers: (doc.servers || []).map((s) => s.url).slice(0, 5),
    securitySchemes: Object.keys(doc.components?.securitySchemes || doc.securityDefinitions || {}),
    endpoints,
  };
}

async function baseline(ctx, origin) {
  const res = await ctx.net.req(origin + "/tg-" + sha256(origin + Date.now()).slice(0, 14), { timeout: 10000, maxBytes: 256 * 1024 });
  return { status: res.status, hash: res.status ? sha256(res.body) : "", length: res.body.length };
}
const isSoft404 = (res, base) =>
  base && base.status === res.status && (base.hash === sha256(res.body) || (base.status === 200 && Math.abs(base.length - res.body.length) <= 25));

async function checkSpecPath(ctx, origin, p, base) {
  const res = await ctx.net.req(origin + p, { timeout: 12000, maxBytes: 8 * 1024 * 1024 });
  if (res.status !== 200 || isSoft404(res, base)) return;
  const text = res.body.toString("utf8");
  const spec = parseSpec(text);
  if (spec) return recordSpec(ctx, origin, origin + p, text, spec);
  if (DOC_UI_PATHS.includes(p) && /swagger-ui|SwaggerUIBundle|redoc/i.test(text)) {
    ctx.addFinding({ type: "api-docs-ui", severity: "low", host: new URL(origin).hostname, url: origin + p, title: "API documentation UI exposed", detail: "Interactive API documentation is reachable." });
    const refs = [...text.matchAll(/(?:url\s*[:=]|spec-url=)\s*["']([^"']+\.(?:json|ya?ml)[^"']*)["']/gi)].map((m) => m[1]);
    for (const ref of refs.slice(0, 3)) {
      let target;
      try {
        target = new URL(ref, origin + p).href;
      } catch {
        continue;
      }
      const r2 = await ctx.net.req(target, { timeout: 12000, maxBytes: 8 * 1024 * 1024 });
      const s2 = r2.status === 200 && parseSpec(r2.body.toString("utf8"));
      if (s2) recordSpec(ctx, origin, target, r2.body.toString("utf8"), s2);
    }
  }
}

function recordSpec(ctx, origin, url, text, spec) {
  if (ctx.state.api.specs.some((s) => s.url === url)) return;
  const file = `07-api/specs/${fileSafe(new URL(origin).hostname)}_${ctx.state.api.specs.length}.${/^\s*[{[]/.test(text) ? "json" : "yaml"}`;
  ctx.write(file, text.slice(0, 8 * 1024 * 1024));
  ctx.state.api.specs.push({ url, file, title: spec.title, version: spec.version, servers: spec.servers, securitySchemes: spec.securitySchemes, endpointCount: spec.endpoints.length });
  for (const e of spec.endpoints) ctx.state.api.endpoints.push({ host: new URL(origin).hostname, ...e });
  ctx.addFinding({
    type: "api-spec-exposed",
    severity: "medium",
    host: new URL(origin).hostname,
    url,
    title: `OpenAPI/Swagger specification exposed (${spec.endpoints.length} operations)`,
    detail: "Full API surface including undocumented or internal routes may be listed. Review auth requirements per operation.",
  });
  for (const e of spec.endpoints) ctx.addUrl(origin + e.path, ["openapi"]);
}

async function checkGraphql(ctx, origin, p) {
  if (ctx.scope.policy.readOnly) {
    ctx.state.api.notes.push("GraphQL probing skipped for " + origin + p + ": policy is read-only (POST required).");
    return;
  }
  const url = origin + p;
  const hit = await ctx.net.req(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query: "{__typename}" }), timeout: 12000, maxBytes: 256 * 1024 });
  const j = tryJSON(hit.body);
  const gql = j && (j.data?.__typename || (Array.isArray(j.errors) && /graphql|query|syntax|field|document|operation/i.test(JSON.stringify(j.errors).slice(0, 600))));
  if (!gql) return;
  const intro = await ctx.net.req(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ query: INTROSPECTION }), timeout: 30000, maxBytes: 12 * 1024 * 1024 });
  const ij = tryJSON(intro.body);
  const schema = ij?.data?.__schema;
  const host = new URL(origin).hostname;
  const entry = { url, status: intro.status, introspection: !!schema, host };
  if (schema) {
    const named = (n) => schema.types.find((t) => t.name === n)?.fields?.map((f) => ({ name: f.name, args: (f.args || []).map((a) => a.name) })) || [];
    entry.queries = named(schema.queryType?.name);
    entry.mutations = schema.mutationType ? named(schema.mutationType.name) : [];
    entry.typeCount = schema.types.length;
    entry.schemaFile = `07-api/graphql/${fileSafe(host)}_${ctx.state.api.graphql.length}.json`;
    ctx.write(entry.schemaFile, JSON.stringify(ij.data, null, 1).slice(0, 12 * 1024 * 1024));
    ctx.addFinding({
      type: "graphql-introspection",
      severity: "medium",
      host,
      url,
      title: `GraphQL introspection enabled (${entry.queries.length} queries, ${entry.mutations.length} mutations)`,
      detail: "Full schema is retrievable. Review mutations and object-level authorization.",
    });
  } else {
    entry.note = String(ij?.errors?.[0]?.message || "introspection disabled or blocked").slice(0, 200);
    ctx.addFinding({ type: "graphql-endpoint", severity: "info", host, url, title: "GraphQL endpoint found (introspection unavailable)", detail: entry.note });
  }
  ctx.state.api.graphql.push(entry);
}

async function exposure(ctx) {
  const { state } = ctx;
  const origins = [...new Set(representatives(liveEntries(ctx), ctx.options.perGroup).filter((e) => e.status < 500).map((e) => originOf(e.finalUrl)))].filter(Boolean);
  const tasks = [];
  const gqlExtra = {};
  for (const url of Object.keys(state.urls)) {
    if (!/graphql|gql/i.test(url)) continue;
    try {
      const u = new URL(url);
      (gqlExtra[u.origin] ||= new Set()).add(u.pathname);
    } catch {}
  }
  for (const [endpoint] of Object.entries(state.js.endpoints)) {
    if (!/graphql|gql/i.test(endpoint) || !endpoint.startsWith("/")) continue;
    for (const o of origins) (gqlExtra[o] ||= new Set()).add(endpoint.split("?")[0]);
  }
  for (const origin of origins) {
    const add = (kind, p, spec) => {
      const key = kind + ":" + origin + p;
      if (!state.exposure.checked[key]) tasks.push({ origin, kind, p, spec, key });
    };
    for (const p of SPEC_PATHS) add("spec", p);
    for (const p of DOC_UI_PATHS) add("spec", p);
    for (const spec of SPECS) for (const p of spec.paths) add("exposure", p, spec);
    for (const p of new Set([...GQL_PATHS, ...(gqlExtra[origin] || [])])) add("graphql", p);
  }
  ctx.log(`exposure checks: ${tasks.length} requests across ${origins.length} origins`);
  const bases = {};
  await pool([...new Set(tasks.map((t) => t.origin))], ctx.options.concurrency, async (o) => (bases[o] = await baseline(ctx, o)), { signal: ctx.signal });
  await pool(
    tasks,
    ctx.options.concurrency,
    async (t) => {
      state.exposure.checked[t.key] = 1;
      if (t.kind === "spec") return checkSpecPath(ctx, t.origin, t.p, bases[t.origin]);
      if (t.kind === "graphql") return checkGraphql(ctx, t.origin, t.p);
      const res = await ctx.net.req(t.origin + t.p, { timeout: 12000, maxBytes: 512 * 1024 });
      if (res.status !== 200 || isSoft404(res, bases[t.origin])) return;
      const text = res.body.toString("utf8");
      if (!t.spec.test(text, res)) return;
      const host = new URL(t.origin).hostname;
      ctx.addFinding({
        type: t.spec.id,
        severity: t.spec.severity,
        host,
        url: t.origin + t.p,
        title: t.spec.title,
        detail: "Verified by response content, not status code alone.",
        evidence: text.slice(0, 300).replace(/\s+/g, " "),
      });
      if (t.spec.id === "security-txt") ctx.write(`07-api/exposures/${fileSafe(host)}_security.txt`, text.slice(0, 20000));
    },
    { signal: ctx.signal, onError: () => {} },
  );
  return `${state.api.specs.length} specs, ${state.api.graphql.length} GraphQL endpoints, ${state.findings.filter((f) => f.stage === "exposure").length} exposures`;
}

// ---------------------------------------------------------------------------------------------
// JavaScript reconnaissance
// ---------------------------------------------------------------------------------------------
function ingest(ctx, analysis, label, fileHost) {
  const js = ctx.state.js;
  const base = /^https?:\/\//.test(label) ? new URL(label).origin : "https://" + fileHost;
  for (const e of analysis.endpoints) {
    const rec = (js.endpoints[e] ||= { files: [] });
    if (rec.files.length < 5 && !rec.files.includes(label)) rec.files.push(label);
    if (e.startsWith("/") && !e.startsWith("//") && fileHost) ctx.addUrl(base + e.replace(/\{param\}/g, "1"), ["js"]);
    else if (/^https?:\/\//i.test(e)) {
      try {
        if (ctx.scope.inScope(new URL(e).hostname)) ctx.addUrl(e, ["js"]);
      } catch {}
    }
  }
  for (const c of analysis.calls) {
    if (!c.method) continue;
    const rec = (js.endpoints[c.endpoint] ||= { files: [] });
    rec.methods ||= [];
    if (!rec.methods.includes(c.method)) rec.methods.push(c.method);
  }
  for (const h of analysis.hosts) {
    if (ctx.scope.inScope(h)) ctx.discoverHost(h, ["js"]);
    else js.thirdParty[h] = (js.thirdParty[h] || 0) + 1;
  }
  for (const s of analysis.secrets) {
    const key = s.type + ":" + s.value;
    let rec = js.secrets.find((x) => x.key === key);
    if (!rec) {
      rec = { key, type: s.type, severity: s.severity, value: s.value, note: s.note, jwt: s.jwt, locations: [] };
      js.secrets.push(rec);
      if (s.severity === "high")
        ctx.addFinding({ type: "secret-in-javascript", severity: "high", host: fileHost, url: label, title: `${s.type} found in ${label}`, detail: "Verify validity and scope before reporting; never use credentials beyond confirming impact.", evidence: s.context });
    }
    if (rec.locations.length < 10) rec.locations.push({ file: label, line: s.line, column: s.column, context: s.context });
  }
  for (const b of analysis.buckets) {
    const key = b.provider + ":" + b.name;
    const rec = (ctx.state.cloud.refs[key] ||= { ...b, sources: [] });
    if (rec.sources.length < 5 && !rec.sources.includes(label)) rec.sources.push(label);
  }
  for (const [kw, hits] of Object.entries(analysis.keywords)) {
    const list = (js.keywords[kw] ||= []);
    for (const context of hits) if (list.length < 40) list.push({ file: label, context });
  }
}

async function analyzeSourceMap(ctx, mapUrl, bodyText, label, host) {
  const map = tryJSON(bodyText);
  if (!map || !Array.isArray(map.sources)) return;
  const record = { url: mapUrl, for: label, sources: map.sources.length, hasSourcesContent: Array.isArray(map.sourcesContent), names: map.sources.filter((s) => !/node_modules|webpack\/(?:bootstrap|runtime)/.test(s)).slice(0, 300) };
  ctx.state.js.maps.push(record);
  ctx.addFinding({ type: "sourcemap-exposed", severity: record.hasSourcesContent ? "medium" : "low", host, url: mapUrl, title: `Source map exposed (${map.sources.length} sources${record.hasSourcesContent ? ", with original source" : ""})`, detail: "Original file paths" + (record.hasSourcesContent ? " and source code" : "") + " are recoverable." });
  if (!record.hasSourcesContent) return;
  let budget = 4 * 1024 * 1024;
  for (let i = 0; i < map.sources.length && budget > 0; i++) {
    const src = String(map.sources[i]),
      content = map.sourcesContent[i];
    if (typeof content !== "string" || /node_modules|\.css$|\.scss$/.test(src)) continue;
    budget -= content.length;
    ingest(ctx, analyzeJS(content, { url: src }), mapUrl + "::" + src, host);
  }
}

async function fetchJs(ctx, url) {
  const { state } = ctx;
  const js = state.js;
  const res = await ctx.net.follow(url, { timeout: 25000, maxBytes: 3 * 1024 * 1024 });
  const u = new URL(url);
  if (res.status !== 200 || !res.body.length || res.body.subarray(0, 40).toString("utf8").trimStart().startsWith("<")) {
    js.files[url] = { status: res.status || 0 };
    return;
  }
  const text = res.body.toString("utf8");
  const sha = sha256(res.body);
  const dup = Object.entries(js.files).find(([, f]) => f.sha === sha);
  const name = fileSafe((u.pathname.split("/").pop() || "index").replace(/\.m?js$/i, "")) + ".js";
  const file = dup ? dup[1].file : `06-javascript/files/${fileSafe(u.hostname)}/${sha.slice(0, 8)}_${name}`;
  if (!dup) ctx.write(file, res.body);
  js.files[url] = { status: 200, sha, size: res.body.length, file, host: u.hostname, duplicateOf: dup ? dup[0] : undefined };
  if (dup) return;
  const analysis = analyzeJS(text, { url });
  js.files[url].endpoints = analysis.endpoints.length;
  js.files[url].secrets = analysis.secrets.length;
  ingest(ctx, analysis, url, u.hostname);
  // Source maps: referenced by comment/header, otherwise guessed next to the bundle.
  let mapUrl = null,
    inline = null;
  const ref = analysis.sourceMap || res.headers.sourcemap || res.headers["x-sourcemap"];
  if (ref && ref.startsWith("data:")) inline = Buffer.from(ref.split(",")[1] || "", "base64").toString("utf8");
  else if (ref) mapUrl = new URL(ref, res.finalUrl).href;
  else if (ctx.options.guessSourceMaps && !analysis.vendor) mapUrl = url.split("?")[0] + ".map";
  if (inline) return analyzeSourceMap(ctx, "inline:" + url, inline, url, u.hostname);
  if (mapUrl && ctx.scope.inScope(new URL(mapUrl).hostname)) {
    const m = await ctx.net.req(mapUrl, { timeout: 25000, maxBytes: 12 * 1024 * 1024 });
    if (m.status === 200 && /^\s*\{/.test(m.body.subarray(0, 50).toString("utf8")))
      await analyzeSourceMap(ctx, mapUrl, m.body.toString("utf8"), url, u.hostname);
  }
}

async function javascript(ctx) {
  const { state } = ctx;
  const js = state.js;
  for (const url of Object.keys(state.urls)) {
    if (!/\.m?js(?:[?#]|$)/i.test(url)) continue;
    let host;
    try {
      host = new URL(url).hostname;
    } catch {
      continue;
    }
    if (state.probes[host]?.length) ctx.addJs(url, "archive");
  }
  const fetched = Object.keys(js.files).length;
  const pending = Object.keys(js.pending)
    .filter((u) => !(u in js.files))
    .sort((a, b) => (js.pending[a] === "archive") - (js.pending[b] === "archive"))
    .slice(0, Math.max(0, ctx.options.jsFiles - fetched));
  ctx.log(`analyzing ${pending.length} JavaScript files`);
  await pool(pending, ctx.options.concurrency, (u) => fetchJs(ctx, u), { signal: ctx.signal, onError: () => {} });
  for (const [id, rec] of Object.entries(js.inline)) {
    if (rec.analyzed) continue;
    rec.analyzed = true;
    const text = ctx.read(rec.file)?.toString("utf8") || "";
    const a = analyzeJS(text, { url: rec.page });
    ingest(ctx, a, rec.page + "#inline-" + id, new URL(rec.page).hostname);
  }
  const secrets = js.secrets.filter((s) => s.severity === "high").length;
  return `${Object.values(js.files).filter((f) => f.sha).length} files, ${Object.keys(js.endpoints).length} endpoints, ${js.secrets.length} secret candidates (${secrets} high), ${js.maps.length} source maps`;
}

module.exports = { exposure, javascript, parseSpec, SPECS, SPEC_PATHS, GQL_PATHS };
