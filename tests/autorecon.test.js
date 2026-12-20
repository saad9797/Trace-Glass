const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const archiver = require("archiver");
const { buildScope } = require("../lib/autorecon/scope");
const { isPublicIP, normalizeHost, registrable } = require("../lib/autorecon/util");
const { analyzeJS, findSecrets, findBuckets, classifyUrl, cleanEndpoint } = require("../lib/autorecon/analyze");
const { parseSpec } = require("../lib/autorecon/stage-content");
const { matchesFingerprint, cnameMatches, guessNames } = require("../lib/autorecon/stage-cloud");
const { readZip, strings } = require("../lib/autorecon/mobile");
const { hostsFrom } = require("../lib/autorecon/sources");
const { permutations } = require("../lib/autorecon/stage-hosts");
const { runAutoRecon, resolveOptions } = require("../lib/autorecon");
const { pageSignals, scoreSignals, hostnameMatchesCert } = require("../lib/autorecon/signals");
const { parseHeaderList } = require("../lib/autorecon/util");

test("scope: wildcard, apex, exclusions and policy flags", () => {
  const s = buildScope({
    scopeText: "# Scope-In\n*.example.com\napi.partner.io\n\n# Scope-Out\nadmin.example.com\n\n# Policy\nNo automated scanning allowed.\n",
    exclude: ["*.legacy.example.com"],
  });
  assert.equal(s.inScope("www.example.com"), true);
  assert.equal(s.inScope("example.com"), false, "wildcard-only rule excludes the apex");
  assert.equal(s.inScope("admin.example.com"), false);
  assert.equal(s.inScope("x.admin.example.com"), false, "exclusions cover subdomains");
  assert.equal(s.inScope("a.legacy.example.com"), false);
  assert.equal(s.inScope("api.partner.io"), true);
  assert.equal(s.inScope("evil-example.com"), false);
  assert.deepEqual(s.enumRoots, ["example.com"]);
  assert.deepEqual(s.seeds, ["api.partner.io"]);
  assert.equal(s.policy.automationProhibited, true);
  const roots = buildScope({ roots: ["Example.COM"] });
  assert.equal(roots.inScope("example.com"), true);
  assert.equal(roots.inScope("a.b.example.com"), true);
});

test("util: private address detection and host normalisation", () => {
  for (const ip of ["10.0.0.1", "127.0.0.1", "192.168.1.5", "169.254.169.254", "172.20.0.1", "100.64.0.1", "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1"])
    assert.equal(isPublicIP(ip), false, ip);
  for (const ip of ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700::1111"]) assert.equal(isPublicIP(ip), true, ip);
  assert.equal(normalizeHost("*.Foo.Example.com."), "foo.example.com");
  assert.equal(normalizeHost("user@example.com"), null);
  assert.equal(normalizeHost("exa mple.com"), null);
  assert.equal(registrable("a.b.example.co.uk"), "example.co.uk");
  assert.equal(registrable("a.b.example.com"), "example.com");
});

test("sources: hostnames are extracted only at or below the root", () => {
  const text = "a.example.com, b.c.example.com. evil.example.com.attacker.org notexample.com example.com";
  const found = hostsFrom(text, "example.com");
  assert.ok(found.includes("a.example.com") && found.includes("b.c.example.com"));
  assert.ok(!found.some((h) => h.includes("attacker")));
  assert.ok(!found.includes("notexample.com"));
  assert.ok(permutations(["api"], 100).includes("api-dev"));
});

test("analysis: endpoints, call methods, secrets, buckets, keywords", () => {
  const js = `
    var a = "/api/v2/accounts/" + id; fetch("/api/v1/users/${"${id}"}/orders", {method:"POST"});
    axios.delete("/api/v1/session"); var img = "/static/logo.png"; var m = "application/json";
    var k = "AKIAIOSFODNN7EXAMPLE"; var s = "sk_live_" + "x"; var cfg = {apiKey: "Zx81kQpL93mNvB4tRw7YcD2hGfJ5sAeU"};
    var t = "xoxb-123456789012-abcdefghijkl"; var u = "https://assets-prod.s3.amazonaws.com/a.png";
    var host = "https://staging.example.com/graphql"; var placeholder = {password: "your_password_here"};
    //# sourceMappingURL=app.js.map`;
  const a = analyzeJS(js, { url: "https://x.example.com/app.js" });
  assert.ok(a.endpoints.includes("/api/v2/accounts/"));
  assert.ok(a.endpoints.includes("/api/v1/users/{param}/orders"));
  assert.ok(!a.endpoints.includes("/static/logo.png"));
  assert.ok(!a.endpoints.includes("application/json"));
  assert.ok(a.calls.some((c) => c.method === "DELETE" && c.endpoint === "/api/v1/session"));
  assert.ok(a.hosts.includes("staging.example.com"));
  const types = a.secrets.map((s) => s.type);
  assert.ok(types.includes("aws-access-key-id"));
  assert.ok(types.includes("slack-token"));
  assert.ok(types.includes("generic-secret-assignment"));
  assert.ok(!a.secrets.some((s) => /your_password/.test(s.value)));
  assert.deepEqual(a.buckets, [{ provider: "s3", name: "assets-prod" }]);
  assert.equal(a.sourceMap, "app.js.map");
  assert.ok(a.keywords.graphql?.length);
  assert.equal(analyzeJS("fetch('/api/x')", { url: "https://x.com/jquery.min.js" }).endpoints.length, 0, "vendor libraries skip endpoint noise");
  assert.equal(cleanEndpoint("text/html"), null);
  assert.equal(cleanEndpoint("12/05/2024"), null);
  assert.deepEqual(findSecrets("password = 'aaaaaaaaaaaaaaaa'"), [], "low entropy is ignored");
  assert.ok(findBuckets("gs://my-company-backups/x").some((b) => b.provider === "gcs"));
});

test("analysis: URL and parameter classification", () => {
  const tags = classifyUrl("https://a.example.com/admin/export?redirect_url=http://x&user_id=7&debug=1");
  for (const t of ["interesting-path", "param:ssrf/redirect", "param:id/object", "param:debug/admin"]) assert.ok(tags.includes(t), t);
  assert.ok(classifyUrl("https://a.example.com/db.sql.bak").includes("sensitive-extension"));
});

test("api spec parsing handles OpenAPI 3 and Swagger 2, rejects other JSON", () => {
  const oas = parseSpec(JSON.stringify({ openapi: "3.0.0", info: { title: "T", version: "1" }, paths: { "/users/{id}": { get: { parameters: [{ name: "id" }], security: [{ a: [] }] }, post: {} } } }));
  assert.equal(oas.endpoints.length, 2);
  assert.deepEqual(oas.endpoints[0].params, ["id"]);
  const sw = parseSpec("swagger: '2.0'\nbasePath: /v1\npaths:\n  /a:\n    get: {}\n");
  assert.equal(sw.endpoints[0].path, "/v1/a");
  assert.equal(parseSpec('{"hello":"world"}'), null);
  assert.equal(parseSpec("<html></html>"), null);
});

test("takeover fingerprints require both service CNAME and unclaimed-page evidence", () => {
  const fp = { cname: ["bitbucket.io"], fingerprint: "Repository not found", nxdomain: false };
  assert.equal(cnameMatches(fp, ["acme.bitbucket.io"]), true);
  assert.equal(cnameMatches(fp, ["bitbucket.io.evil.com"]), false);
  assert.equal(matchesFingerprint(fp, "<h1>Repository not found</h1>"), true);
  assert.equal(matchesFingerprint(fp, "<h1>Welcome</h1>"), false);
  assert.ok(guessNames({ state: { roots: ["acme-corp.com"] }, options: { bucketGuess: 500 } }).includes("acme-corp-backup"));
});

test("mobile: APK-style ZIP is read and strings extracted", async () => {
  const buf = await new Promise((resolve, reject) => {
    const chunks = [];
    const zip = new archiver.ZipArchive();
    zip.on("data", (c) => chunks.push(c));
    zip.on("end", () => resolve(Buffer.concat(chunks)));
    zip.on("error", reject);
    zip.append(Buffer.concat([Buffer.from([0, 1, 2]), Buffer.from("https://api.example.com/v1/login\0\0"), Buffer.from([9])]), { name: "classes.dex" });
    zip.append("stored", { name: "readme.txt", store: true });
    zip.finalize();
  });
  const entries = readZip(buf);
  assert.deepEqual(entries.map((e) => e.name).sort(), ["classes.dex", "readme.txt"]);
  assert.ok(strings(entries.find((e) => e.name === "classes.dex").data()).join(" ").includes("https://api.example.com/v1/login"));
  assert.throws(() => readZip(Buffer.from("not a zip")), /Not a ZIP/);
});

test("options: unauthorised runs are downgraded to passive", () => {
  assert.equal(resolveOptions({ profile: "deep" }).effectiveProfile, "passive");
  assert.equal(resolveOptions({ profile: "deep", authorized: true }).effectiveProfile, "deep");
  assert.ok(resolveOptions({ profile: "deep", authorized: true }).bruteforce);
});

// ---------------------------------------------------------------------------------------------
// End-to-end against a local fixture with a fake DNS backend (no public network used).
// ---------------------------------------------------------------------------------------------
function fixture() {
  const hits = [];
  const sentHeader = new Set();
  const html = (title, body = "") => `<!doctype html><html><head><title>${title}</title></head><body>${body}</body></html>`;
  const spec = { openapi: "3.0.0", info: { title: "Acme API", version: "2" }, paths: { "/api/v1/users/{id}": { get: { summary: "Get user", parameters: [{ name: "id" }] } } } };
  const schema = { __schema: { queryType: { name: "Query" }, mutationType: { name: "Mutation" }, types: [{ kind: "OBJECT", name: "Query", fields: [{ name: "me", args: [] }, { name: "user", args: [{ name: "id" }] }] }, { kind: "OBJECT", name: "Mutation", fields: [{ name: "deleteUser", args: [{ name: "id" }] }] }] } };
  const server = http.createServer((req, res) => {
    const host = String(req.headers.host).split(":")[0];
    hits.push(host + req.url);
    sentHeader.add(req.headers["x-bug-bounty"] || "");
    const send = (code, body, type = "text/html", extra = {}) => res.writeHead(code, { "content-type": type, server: "nginx/1.25", ...extra }).end(body);
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const url = req.url.split("?")[0];
      if (host === "app.test.local") {
        if (url === "/") return send(200, html("Acme Login", `<form action="/session" method="post"><input name="email"><input type="password" name="password"></form><a href="/admin/">admin</a><script src="/static/app.js"></script>`), "text/html", { "set-cookie": "sessionid=abc123; Path=/" });
        if (url === "/admin/") return send(403, html("Forbidden"));
        if (url === "/static/app.js")
          return send(200, `var base="/api/v1/users/";function load(id){return fetch("/api/v1/users/"+id+"/orders")}axios.post("/api/v1/session/login",{});var cfg={tenantId:"acme",awsKey:"AKIAIOSFODNN7EXAMPLE",img:"https://acme-assets.s3.amazonaws.com/logo.png",next:"https://staging.test.local/admin"};\n//# sourceMappingURL=app.js.map`, "application/javascript");
        if (url === "/static/app.js.map") {
          // Built from two literals, not one contiguous "sk_live_..." string, so this fixture
          // cannot be mistaken for a real credential by source-level secret scanners; the
          // analyzer still receives the full value at runtime and must still flag it.
          const fakeStripeKey = "sk_" + "live_" + "abcdefghijklmnopqrstuvwx1234";
          return send(200, JSON.stringify({ version: 3, sources: ["src/App.jsx"], sourcesContent: [`const stripe='${fakeStripeKey}'`], mappings: "" }), "application/json");
        }
        if (url === "/robots.txt") return send(200, "User-agent: *\nDisallow: /internal-reports/\n", "text/plain");
      }
      if (host === "api.test.local") {
        if (url === "/") return send(200, JSON.stringify({ ok: true }), "application/json");
        if (url === "/openapi.json") return send(200, JSON.stringify(spec), "application/json");
        if (url === "/graphql" && req.method === "POST") return send(200, JSON.stringify(/__schema/.test(body) ? { data: schema } : { data: { __typename: "Query" } }), "application/json");
      }
      if (host === "old.test.local") {
        if (url === "/") return send(200, html("Index of /", "<pre>listing</pre>"));
        if (url === "/.git/HEAD") return send(200, "ref: refs/heads/main\n", "text/plain");
        if (url === "/.env") return send(200, "DB_PASSWORD=hunter2hunter2\nAPP_ENV=prod\n", "text/plain");
      }
      if (host === "dangling.test.local" && url === "/") return send(404, html("404", "<h1>Repository not found</h1>"));
      if (host === "staging.test.local" && url === "/") return send(200, html("Staging Dashboard", "<pre>Traceback (most recent call last):\n  File \"/srv/app.py\", line 4, in &lt;module&gt;</pre>"));
      return send(404, html("Not found"));
    });
  });
  return { server, hits, sentHeader };
}
const DNS = {
  "test.local": { a: ["127.0.0.1"] },
  "app.test.local": { a: ["127.0.0.1"] },
  "api.test.local": { a: ["127.0.0.1"] },
  "old.test.local": { a: ["127.0.0.1"] },
  "staging.test.local": { a: ["127.0.0.1"] },
  "dangling.test.local": { cname: ["acme.bitbucket.io"], a: ["127.0.0.1"] },
  "gone.test.local": { cname: ["x.eu-west-1.elasticbeanstalk.com"], nxdomain: true },
};

test("end to end: passive stage only touches no target when not authorised", async () => {
  const { server, hits } = fixture();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "ar-passive-"));
  try {
    const result = await runAutoRecon({
      roots: ["test.local"], profile: "standard", authorized: false, outDir: out, noPassive: true,
      hostsList: ["app.test.local", "gone.test.local"], allowPrivate: true, dnsBackend: async (n) => DNS[n],
    });
    assert.equal(hits.length, 0, "no HTTP to the fixture without authorisation");
    assert.ok(fs.existsSync(result.zip));
    assert.ok(fs.existsSync(path.join(result.dir, "00-START-HERE.md")));
    const dangling = JSON.parse(fs.readFileSync(path.join(result.dir, "08-cloud", "takeover-candidates.json"), "utf8"));
    assert.equal(dangling.length, 1, "NXDOMAIN-style takeover candidate found from DNS alone");
    assert.match(fs.readFileSync(path.join(result.dir, "99-meta", "coverage.md"), "utf8"), /passive only/);
  } finally {
    server.close();
    fs.rmSync(out, { recursive: true, force: true });
  }
});

test("end to end: full pipeline finds hosts, exposures, secrets, API and takeovers and writes a ZIP", { timeout: 120000 }, async () => {
  const { server, sentHeader } = fixture();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "ar-full-"));
  try {
    const result = await runAutoRecon({
      roots: ["test.local"], profile: "standard", authorized: true, outDir: out, noPassive: true, skipCloud: true,
      hostsList: ["app.test.local", "api.test.local", "old.test.local", "dangling.test.local", "gone.test.local"],
      headers: ["X-Bug-Bounty: tester"], allowPrivate: true, ports: [port], dnsBackend: async (n) => DNS[n], rate: 200, screenshotLimit: 3,
      browserArgs: ["--host-resolver-rules=MAP *.test.local 127.0.0.1"],
    });
    const read = (p) => fs.readFileSync(path.join(result.dir, p), "utf8");
    const json = (p) => JSON.parse(read(p));
    const findings = json("01-priority/findings.json");
    const types = findings.map((f) => f.type);
    for (const t of ["git-head", "env-file", "api-spec-exposed", "graphql-introspection", "secret-in-javascript", "sourcemap-exposed", "subdomain-takeover-candidate"])
      assert.ok(types.includes(t), "missing finding " + t + " in " + types.join(","));

    const hosts = read("02-subdomains/all.txt").split("\n").filter(Boolean);
    assert.ok(hosts.includes("staging.test.local"), "host discovered from JavaScript is added");
    assert.ok(read("02-subdomains/live-web.txt").includes("staging.test.local"), "newly discovered host is probed in an expansion round");
    assert.ok(read("03-http/live.txt").includes("Acme Login"));
    assert.ok(read("06-javascript/endpoints.txt").includes("/api/v1/session/login"));
    const secrets = json("06-javascript/secrets.json").secrets.map((s) => s.type);
    assert.ok(secrets.includes("aws-access-key-id") && secrets.includes("stripe-secret-key"), "secrets from JS and from the source map");
    assert.ok(read("05-urls/all.txt").includes("/api/v1/users/"));
    assert.ok(read("05-urls/all.txt").includes("internal-reports"), "robots.txt paths are listed");
    assert.ok(json("05-urls/parameters.json").some((p) => p.name === "password"), "form inputs feed the parameter list");
    assert.match(read("07-api/endpoints.txt"), /GET api\.test\.local\/api\/v1\/users\/\{id\}/);
    assert.equal(json("07-api/graphql.json")[0].mutations[0].name, "deleteUser");
    assert.ok(json("08-cloud/references.json")["s3:acme-assets"], "bucket references from JS are recorded");

    const priority = json("01-priority/priority.json");
    const app = priority.find((h) => h.host === "app.test.local");
    assert.ok(app.reasons.includes("login form on the landing page"), "login form signal: " + app.reasons.join("|"));
    assert.ok(app.reasons.includes("session cookie without HttpOnly"));
    const staging = priority.find((h) => h.host === "staging.test.local");
    assert.ok(staging.reasons.some((r) => /verbose error output \(Python traceback\)/.test(r)), "stack trace signal");
    assert.ok(types.includes("verbose-error"));
    assert.deepEqual([...sentHeader], ["tester"], "required header is sent on every request to the target");
    assert.deepEqual(json("99-meta/options.json").requestHeaders, ["x-bug-bounty"], "header values are not written to the archive");
    assert.ok(!read("99-meta/options.json").includes("tester"));
    assert.ok(priority.slice(0, 3).some((h) => h.host === "old.test.local"), "host with exposed .git/.env ranks near the top");
    assert.match(read("00-START-HERE.md"), /Where to start/);
    assert.ok(fs.existsSync(path.join(result.dir, "04-screenshots", "index.html")), "screenshot gallery written");
    assert.ok(fs.readdirSync(path.join(result.dir, "04-screenshots")).some((f) => f.endsWith(".jpg")));
    assert.ok(!fs.readFileSync(path.join(result.dir, "04-screenshots", "index.html"), "utf8").includes("<script src"), "gallery has no external scripts");

    const manifest = json("99-meta/manifest.json");
    assert.ok(manifest.files.some((f) => f.path === "00-START-HERE.md"));
    const entries = readZip(fs.readFileSync(result.zip)).map((e) => e.name);
    assert.ok(entries.every((n) => !n.includes(".work/")), "internal state is not shipped");
    assert.ok(entries.some((n) => n.endsWith("/00-START-HERE.md")));
    assert.ok(entries.some((n) => /\/06-javascript\/files\/app\.test\.local\/.+app\.js$/.test(n)));
    assert.equal(result.aborted, false);
  } finally {
    server.close();
    fs.rmSync(out, { recursive: true, force: true });
  }
});

test("a stopped run still writes a complete archive", async () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "ar-stop-"));
  const controller = new AbortController();
  controller.abort(Error("stop now"));
  try {
    const result = await runAutoRecon({ roots: ["test.local"], authorized: true, outDir: out, noPassive: true, allowPrivate: true, dnsBackend: async (n) => DNS[n] }, { signal: controller.signal });
    assert.equal(result.aborted, true);
    assert.ok(fs.existsSync(result.zip));
  } finally {
    fs.rmSync(out, { recursive: true, force: true });
  }
});

test("UI routes validate input, run one job at a time, cancel cleanly and serve only known archives", { timeout: 30000 }, async () => {
  const express = require("express");
  const { mountAutoRecon } = require("../lib/autorecon/server");
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "ar-ui-"));
  const app = express();
  app.use(express.json());
  const control = mountAutoRecon(app, { root: out });
  const server = await new Promise((resolve) => { const s = app.listen(0, "127.0.0.1", () => resolve(s)); });
  const base = `http://127.0.0.1:${server.address().port}/api/autorecon`;
  const post = (p, body) => fetch(base + p, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  try {
    assert.equal((await post("/start", {})).status, 400);
    assert.equal((await fetch(base + "/download?file=../../package.json")).status, 400);
    assert.equal((await fetch(base + "/download?file=missing.zip")).status, 404);
    assert.equal((await post("/start", { targets: "a.invalid", headers: "Host: evil" })).status, 400);
    assert.equal((await post("/cancel", {})).status, 409);
    const started = await post("/start", { targets: "nonexistent-host.invalid", profile: "passive", noPassive: true });
    assert.equal(started.status, 200);
    assert.equal((await post("/start", { targets: "again.invalid" })).status, 409);
    await post("/cancel", {});
    let state;
    for (let i = 0; i < 100; i++) {
      state = await (await fetch(base + "/state")).json();
      if (state.current.status !== "running") break;
      await new Promise((r) => setTimeout(r, 200));
    }
    assert.equal(state.current.status, "stopped");
    assert.ok(state.current.result.zipFile.endsWith(".zip"));
    assert.equal(state.archives.length, 1);
    assert.equal((await fetch(`${base}/download?file=${state.archives[0].file}`)).status, 200);
  } finally {
    await control.stop();
    server.close();
    fs.rmSync(out, { recursive: true, force: true });
  }
});

test("signals: distinctive evidence is scored, universal hygiene is capped", () => {
  const now = Date.parse("2026-06-01T00:00:00Z");
  const r = pageSignals({
    host: "dev.example.com", port: 8443, scheme: "https", status: 200, html: true, now,
    headers: { server: "Apache/2.4.1", "access-control-allow-origin": "https://a.example", "access-control-allow-credentials": "true" },
    setCookies: ["sid=1; Path=/"],
    body: '<form><input type="password"></form><pre>Traceback (most recent call last):</pre> http://10.1.2.3/x',
    tls: { validTo: "2026-01-01T00:00:00Z", san: ["www.example.com"], subject: "www.example.com", issuer: "Acme / www.example.com", trusted: false },
  });
  const ids = r.signals.map((s) => s.id);
  for (const id of ["login-form", "stack-trace", "internal-ip-leak", "tls-expired", "tls-name-mismatch", "cors-credentialed", "non-standard-port", "cookie-no-httponly", "version-banner", "no-csp"])
    assert.ok(ids.includes(id), "missing " + id);
  assert.ok(r.findings.some((f) => f.type === "verbose-error"));
  const plain = pageSignals({ host: "www.example.com", port: 443, scheme: "https", status: 200, html: true, headers: {}, body: "<p>hello</p>", tls: null });
  assert.ok(scoreSignals(plain.signals).total <= 4, "a plain page with no CSP earns very little");
  const many = scoreSignals(["a", "b", "c", "d", "e"].map((id) => ({ id, points: 5, group: "hygiene", label: id })));
  assert.equal(many.total, 8, "group cap applies");
  assert.ok(hostnameMatchesCert("a.example.com", ["*.example.com"]) && !hostnameMatchesCert("a.b.example.com", ["*.example.com"]) && !hostnameMatchesCert("example.com", ["*.example.com"]));
  const secret = pageSignals({ host: "x.example.com", port: 443, scheme: "https", status: 200, html: true, headers: {}, body: '<script>var k="AKIAIOSFODNN7ABCDEFG";</script>' });
  assert.ok(secret.findings.some((f) => f.type === "secret-in-page" && f.severity === "high"));
});

test("required headers: parsed strictly, protocol headers cannot be overridden", () => {
  assert.deepEqual(parseHeaderList(["X-Bug-Bounty: me", "X-Other:v"]), { "x-bug-bounty": "me", "x-other": "v" });
  for (const bad of ["nocolon", "Host: evil.example", "X-A: a\r\nX-B: b", ": v", "X-A:", "Content-Length: 5"]) assert.throws(() => parseHeaderList([bad]), undefined, bad);
  assert.throws(() => resolveOptions({ headers: ["bad header"] }));
});
