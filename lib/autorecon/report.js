const fs = require("node:fs");
const path = require("node:path");
const archiver = require("archiver");
const { sha256, esc, mask } = require("./util");
const { classifyUrl, classifyParam } = require("./analyze");

const SEV_ORDER = { high: 0, medium: 1, low: 2, info: 3 };
const lines = (arr) => arr.join("\n") + (arr.length ? "\n" : "");

function analyzeUrls(state) {
  const params = {};
  const interesting = {};
  const note = (name, url, host) => {
    const p = (params[name] ||= { count: 0, hosts: new Set(), examples: [], classes: classifyParam(name) });
    p.count++;
    p.hosts.add(host);
    if (p.examples.length < 3) p.examples.push(url);
  };
  for (const url of Object.keys(state.urls)) {
    let u;
    try {
      u = new URL(url);
    } catch {
      continue;
    }
    for (const k of u.searchParams.keys()) note(k, url, u.hostname);
    for (const tag of classifyUrl(url)) {
      const list = (interesting[tag] ||= []);
      if (list.length < 2000) list.push(url);
    }
  }
  for (const f of state.crawl.forms) for (const name of f.inputs) note(name, f.page, safeHost(f.page));
  for (const e of state.api.endpoints) for (const name of e.params || []) note(name, e.path, e.host);
  return {
    params: Object.entries(params)
      .map(([name, p]) => ({ name, count: p.count, hosts: [...p.hosts].slice(0, 10), classes: p.classes, examples: p.examples }))
      .sort((a, b) => b.count - a.count),
    interesting,
  };
}
const safeHost = (u) => {
  try {
    return new URL(u).hostname;
  } catch {
    return "";
  }
};

function gallery(ctx) {
  const { state } = ctx;
  const cards = state.priority
    .filter((h) => state.screenshots[h.host]?.file)
    .map((h) => {
      const shot = state.screenshots[h.host];
      return `<article data-q="${esc((h.host + " " + h.title + " " + h.tech.join(" ") + " " + h.reasons.join(" ")).toLowerCase())}" class="${esc(h.tier)}">
<a href="${esc(h.url || "#")}" rel="noreferrer noopener" target="_blank"><img loading="lazy" src="${esc(path.basename(shot.file))}" alt="${esc(h.host)}"></a>
<h3>${esc(h.host)} <span class="tier">${esc(h.tier)} ${h.score}</span></h3>
<p class="meta">HTTP ${esc(h.status)} · ${esc(h.title || "no title")}</p>
<p class="tech">${h.tech.map((t) => `<b>${esc(t)}</b>`).join("")}</p>
<p class="why">${esc(h.reasons.slice(0, 4).join(" · "))}</p>
</article>`;
    });
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Screenshots — ${esc(state.target)}</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{font:14px system-ui,sans-serif;margin:0;background:#0f1218;color:#e7eaf0}header{position:sticky;top:0;background:#151a23;padding:12px 20px;border-bottom:1px solid #2a3140}input{width:min(520px,90%);padding:8px 10px;border-radius:6px;border:1px solid #3a4357;background:#0f1218;color:inherit}
main{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:16px;padding:20px}article{background:#171c26;border:1px solid #2a3140;border-radius:8px;padding:10px;overflow:hidden}
article.critical{border-color:#e5484d}article.high{border-color:#f5a524}img{width:100%;border-radius:4px;background:#000;display:block}h3{margin:8px 0 2px;font-size:15px;word-break:break-all}.tier{font-size:11px;background:#2a3140;padding:2px 6px;border-radius:10px;margin-left:6px}
.meta,.why{margin:2px 0;color:#9aa4b5;font-size:12px}.tech b{display:inline-block;font-size:11px;font-weight:500;background:#212a3a;margin:2px 4px 2px 0;padding:1px 6px;border-radius:4px}</style></head>
<body><header><strong>${esc(state.target)}</strong> — ${cards.length} screenshots, highest priority first &nbsp; <input id="q" placeholder="Filter by host, title, technology, reason…" autofocus></header>
<main id="grid">${cards.join("\n") || "<p>No screenshots were captured.</p>"}</main>
<script>document.getElementById("q").addEventListener("input",function(e){var v=e.target.value.toLowerCase();document.querySelectorAll("article").forEach(function(a){a.style.display=a.dataset.q.indexOf(v)<0?"none":""})})</script></body></html>`;
}

function findingsMarkdown(findings) {
  const sorted = [...findings].sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity] || String(a.host).localeCompare(String(b.host)));
  return (
    "# Findings\n\nEvery item is a lead to verify manually, not a confirmed vulnerability.\n\n" +
    sorted
      .map((f) => `## [${f.severity.toUpperCase()}] ${f.title}\n- Host: ${f.host || "-"}\n- URL: ${f.url || "-"}\n- Type: ${f.type}\n- ${f.detail || ""}\n${f.evidence ? "- Evidence: `" + String(f.evidence).replace(/`/g, "'").slice(0, 300) + "`\n" : ""}`)
      .join("\n") || "No findings.\n"
  );
}

function priorityMarkdown(state) {
  return (
    `# Prioritised hosts\n\nRanked by naming, technology, exposure and findings. Start at the top. Scores are heuristics, not vulnerability verdicts.\n\n` +
    state.priority
      .slice(0, 100)
      .map((h, i) => {
        const shot = state.screenshots[h.host]?.file;
        return `## ${i + 1}. ${h.host} — ${h.tier.toUpperCase()} (${h.score})\n${h.url ? `- URL: ${h.url} (HTTP ${h.status}${h.title ? ", “" + h.title.replace(/[\r\n]+/g, " ") + "”" : ""})\n` : "- No web service responded on probed ports\n"}${h.tech.length ? `- Stack: ${h.tech.join(", ")}\n` : ""}${h.cdn.length ? `- CDN/WAF: ${h.cdn.join(", ")}\n` : ""}- Why: ${h.reasons.join("; ")}\n${h.next.length ? `- Try: ${h.next.join("; ")}\n` : ""}${shot ? `- Screenshot: ../${shot}\n` : ""}`;
      })
      .join("\n")
  );
}

function summary(ctx, durationMs) {
  const { state, options } = ctx;
  const hosts = Object.entries(state.hosts);
  const live = Object.values(state.probes).filter((x) => x.length).length;
  const bySev = (s) => state.findings.filter((f) => f.severity === s).length;
  const highSecrets = state.js.secrets.filter((s) => s.severity === "high");
  const top = state.priority.slice(0, 15);
  const notable = [...state.findings].sort((a, b) => SEV_ORDER[a.severity] - SEV_ORDER[b.severity]).filter((f) => f.severity !== "info").slice(0, 25);
  const related = Object.entries(state.related)
    .filter(([d]) => !state.roots.includes(d))
    .sort((a, b) => b[1] - a[1])
    .slice(0, 15);
  return `# Recon report: ${state.target}

Generated ${new Date().toISOString()} · profile **${options.effectiveProfile}**${options.downgradeReason ? ` (${options.downgradeReason})` : ""} · ${(durationMs / 60000).toFixed(1)} min · ${ctx.net.stats.requests} requests to the target

> Every result is an observation or a lead. Nothing here is a confirmed vulnerability. Verify scope and policy before testing anything.

## At a glance

| | |
|---|---|
| Root domains | ${state.roots.join(", ") || "-"} |
| Subdomains found | ${hosts.length} (${hosts.filter(([, h]) => h.resolved).length} resolve, ${live} serve HTTP) |
| URLs collected | ${Object.keys(state.urls).length} |
| JavaScript files analysed | ${Object.values(state.js.files).filter((f) => f.sha).length} (${Object.keys(state.js.endpoints).length} endpoints) |
| API specs / GraphQL | ${state.api.specs.length} / ${state.api.graphql.length} |
| Findings | ${bySev("high")} high · ${bySev("medium")} medium · ${bySev("low")} low · ${bySev("info")} info |
| Secret candidates in JS | ${state.js.secrets.length} (${highSecrets.length} high-confidence formats) |
| Takeover candidates | ${state.cloud.takeover.length} (+${state.cloud.dangling.length} dangling CNAMEs) |
| Public cloud storage | ${state.cloud.buckets.filter((b) => b.state === "public-list").length} listable of ${state.cloud.buckets.length} existing |

## Where to start: top ${top.length} hosts

${top.map((h, i) => `${i + 1}. **${h.host}** — ${h.tier}, ${h.score}. ${h.reasons.slice(0, 3).join("; ")}.`).join("\n") || "No ranked hosts."}

Full ranking with next steps: \`01-priority/priority.md\`. Visual triage: open \`04-screenshots/index.html\`.

## Notable findings

${notable.map((f) => `- **[${f.severity}]** ${f.title}${f.host ? ` (${f.host})` : ""}${f.url ? ` — ${f.url}` : ""}`).join("\n") || "None."}

${highSecrets.length ? `## High-confidence secret formats in JavaScript (masked here; full values in \`06-javascript/secrets.json\`)\n\n${highSecrets.slice(0, 15).map((s) => `- ${s.type}: \`${mask(s.value)}\` in ${s.locations[0]?.file}`).join("\n")}\n\nConfirming a key is live and what it grants is the only follow-up that is usually permitted; do not use it further.\n` : ""}
${related.length ? `## Candidate related domains\n\nSeen on the same certificates as the target. NOT in scope unless the program says so. Re-run with \`--roots\` for any that belong to the company.\n\n${related.map(([d, n]) => `- ${d} (${n} shared certificates)`).join("\n")}\n` : ""}
## What is in this archive

| Folder | Contents |
|---|---|
| \`01-priority\` | ranked hosts, all findings |
| \`02-subdomains\` | every host, resolved/live lists, per-source results, DNS, wildcard and related-domain data |
| \`03-http\` | live endpoints with status/title/tech/TLS, stored landing pages |
| \`04-screenshots\` | screenshots and a filterable gallery |
| \`05-urls\` | crawled and archived URLs, parameters grouped by risk class, forms |
| \`06-javascript\` | downloaded JS, endpoints, secrets, keywords, source maps |
| \`07-api\` | OpenAPI specs, GraphQL schemas, exposed files |
| \`08-cloud\` | storage buckets, takeover candidates |
| \`99-meta\` | coverage report, run log, options, SHA-256 manifest |

Read \`99-meta/coverage.md\` to see what ran, what failed and what this report cannot tell you.
`;
}

function coverage(ctx) {
  const { state, options } = ctx;
  const failed = state.sourceReport.filter((s) => !s.ok);
  return `# Coverage and limitations

## Run configuration
- Profile requested: ${options.profile}; effective: ${options.effectiveProfile}${options.downgradeReason ? ` — ${options.downgradeReason}` : ""}
- Active testing authorised by operator: ${options.authorized ? "yes" : "no (passive only)"}
- Scope: ${ctx.scope.describe().include.join(", ") || "-"}; excluded: ${ctx.scope.describe().exclude.join(", ") || "none"}
- Rate limit ${options.rate} req/s, ${options.perHost} concurrent per host, request budget ${options.maxRequests}${state.truncated ? "; host limit reached, list truncated" : ""}
${ctx.scope.describe().warnings.map((w) => "- Scope warning: " + w).join("\n")}

## Stages
| Stage | Status | Time | Result |
|---|---|---|---|
${Object.entries(state.stages).map(([n, s]) => `| ${n} | ${s.status} | ${((s.ms || 0) / 1000).toFixed(1)}s | ${String(s.note || "").replace(/\|/g, "/")} |`).join("\n")}

## Passive sources
| Source | Root | Result | Detail |
|---|---|---|---|
${state.sourceReport.map((s) => `| ${s.source} | ${s.root} | ${s.ok ? s.count + " items" : "FAILED"} | ${String(s.error || "").slice(0, 120).replace(/\|/g, "/")} |`).join("\n") || "| none | | | |"}
${failed.length ? "\nFailed sources mean fewer results, not zero results. Re-run later or add provider keys (SECURITYTRAILS_API_KEY, VIRUSTOTAL_API_KEY, SHODAN_API_KEY, URLSCAN_API_KEY).\n" : ""}
## Not covered by this tool
- Ownership checks: acquisitions and sister domains are only suggested (certificate co-occurrence). Confirm against the program policy.
- Authenticated areas: nothing is tested behind a login. JavaScript is analysed statically; SPA routes that need execution are not crawled.
- Ports beyond ${options.ports.join(", ")}; no port scanning is performed.
- Leaked credentials or source on GitHub, Postman workspaces and paste sites; Shodan/Censys dorking.
- Mobile apps unless \`--apk\` was supplied (${state.mobile.scanned ? "scanned" : "not scanned"}).
- Subdomain takeover results are candidates; claimability is never tested.
- Bucket names guessed from the company name do not prove ownership.
${state.screenshotNote ? `\n## Screenshots\n${state.screenshotNote}\n` : ""}
## Policy notes
${options.downgradeReason ? "- " + options.downgradeReason + "\n" : ""}- Only GET/HEAD requests were sent to the target, plus read-only GraphQL introspection POSTs${ctx.scope.policy.readOnly ? " (skipped: policy is read-only)" : ""}.
- Private/reserved IP addresses were not contacted${options.allowPrivate ? " (disabled by --allow-private)" : ""}.
`;
}

function listFiles(dir) {
  const out = [];
  (function walk(d) {
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, entry.name);
      if (entry.name === ".work") continue;
      if (entry.isDirectory()) walk(p);
      else if (entry.isFile()) out.push(p);
    }
  })(dir);
  return out;
}

function renderOutputs(ctx, durationMs) {
  const { state } = ctx;
  const w = ctx.write;
  const hostNames = Object.keys(state.hosts).sort();
  const liveHosts = hostNames.filter((h) => state.probes[h]?.length);
  const live = Object.values(state.probes).flat();
  const stats = analyzeUrls(state);

  w("02-subdomains/all.txt", lines(hostNames));
  w("02-subdomains/resolved.txt", lines(hostNames.filter((h) => state.hosts[h].resolved)));
  w("02-subdomains/unresolved.txt", lines(hostNames.filter((h) => !state.hosts[h].resolved)));
  w("02-subdomains/live-web.txt", lines(liveHosts));
  w("02-subdomains/wildcard-matches.txt", lines(hostNames.filter((h) => state.hosts[h].wildcard)));
  w("02-subdomains/hosts.json", Object.fromEntries(hostNames.map((h) => [h, { ...state.hosts[h], live: !!state.probes[h]?.length }])));
  w("02-subdomains/source-results.json", state.sourceReport);
  w("02-subdomains/related-root-candidates.json", {
    note: "Domains seen on the same certificates as the target. Not in scope unless the program says so.",
    candidates: Object.entries(state.related).filter(([d]) => !state.roots.includes(d)).sort((a, b) => b[1] - a[1]).slice(0, 100).map(([domain, sharedCertificates]) => ({ domain, sharedCertificates })),
  });
  w("02-subdomains/root-dns-records.json", state.rootRecords);
  w("02-subdomains/wildcards.json", state.wildcards);
  w("02-subdomains/excluded-seen-passively.txt", lines(Object.keys(state.excludedSeen).sort()));

  w("03-http/live.json", live);
  w("03-http/live.txt", lines(live.map((e) => `${e.finalUrl} [${e.status}] [${e.title.replace(/\s+/g, " ")}] [${e.server}] [${e.tech.map((t) => t.name + (t.version ? " " + t.version : "")).join(", ")}]${e.cdn.length ? " [" + e.cdn.join(",") + "]" : ""}`)));
  const tech = {};
  for (const e of live) for (const t of e.tech) (tech[t.name + (t.version ? " " + t.version : "")] ||= new Set()).add(e.host);
  w("03-http/technologies.json", Object.fromEntries(Object.entries(tech).sort((a, b) => b[1].size - a[1].size).map(([k, v]) => [k, [...v]])));
  w("03-http/tls-certificates.json", live.filter((e) => e.tls).map((e) => ({ host: e.host, ...e.tls })));

  const urls = Object.keys(state.urls).sort();
  w("05-urls/all.txt", lines(urls));
  w("05-urls/archived.txt", lines(urls.filter((u) => /wayback|commoncrawl|gau|waybackurls|urlscan/.test(state.urls[u]))));
  w("05-urls/crawled.txt", lines(urls.filter((u) => state.urls[u].includes("crawl"))));
  w("05-urls/parameters.json", stats.params);
  w("05-urls/parameters.txt", lines(stats.params.map((p) => p.name)));
  w("05-urls/interesting.json", stats.interesting);
  w("05-urls/forms.json", state.crawl.forms);
  for (const [name, text] of Object.entries(state.crawl.meta)) w("05-urls/site-files/" + sha256(name).slice(0, 8) + "_" + name.split("/").pop(), text);

  const endpoints = Object.entries(state.js.endpoints).sort((a, b) => a[0].localeCompare(b[0]));
  w("06-javascript/endpoints.txt", lines(endpoints.map(([e]) => e)));
  w("06-javascript/endpoints.json", Object.fromEntries(endpoints));
  w("06-javascript/secrets.json", { warning: "Contains full credential values found in the target's own JavaScript. Handle as sensitive.", secrets: state.js.secrets.map(({ key, ...s }) => s) });
  w("06-javascript/keywords.json", state.js.keywords);
  w("06-javascript/sourcemaps.json", state.js.maps);
  w("06-javascript/third-party-hosts.json", Object.fromEntries(Object.entries(state.js.thirdParty).sort((a, b) => b[1] - a[1]).slice(0, 500)));
  w("06-javascript/files-index.json", state.js.files);

  w("07-api/endpoints.txt", lines(state.api.endpoints.map((e) => `${e.method} ${e.host}${e.path}`)));
  w("07-api/specs.json", state.api.specs);
  w("07-api/graphql.json", state.api.graphql);
  w("07-api/exposures.json", state.findings.filter((f) => f.stage === "exposure-and-api" || /^(?:api-|graphql)/.test(f.type)));
  if (state.api.notes.length) w("07-api/notes.txt", lines(state.api.notes));

  w("08-cloud/buckets.json", state.cloud.buckets);
  w("08-cloud/takeover-candidates.json", state.cloud.takeover);
  w("08-cloud/dangling-cnames.json", state.cloud.dangling);
  w("08-cloud/references.json", state.cloud.refs);

  w("01-priority/priority.json", state.priority);
  w("01-priority/priority.md", priorityMarkdown(state));
  w("01-priority/findings.json", state.findings);
  w("01-priority/findings.md", findingsMarkdown(state.findings));
  if (Object.values(state.screenshots).some((s) => s.file)) w("04-screenshots/index.html", gallery(ctx));
  w("00-START-HERE.md", summary(ctx, durationMs));
  w("99-meta/coverage.md", coverage(ctx));
  w("99-meta/run.log", lines(ctx.logLines));
  const { keys, headers, ...safeOptions } = ctx.options;
  w("99-meta/options.json", { ...safeOptions, requestHeaders: Object.keys(headers || {}), keys: Object.fromEntries(Object.entries(keys).map(([k, v]) => [k, v ? "configured" : "not set"])) });
  w("99-meta/stages.json", state.stages);
}

function writeManifest(dir) {
  const files = listFiles(dir).filter((f) => !f.endsWith(path.join("99-meta", "manifest.json")));
  const manifest = files.map((f) => ({ path: path.relative(dir, f).split(path.sep).join("/"), bytes: fs.statSync(f).size, sha256: sha256(fs.readFileSync(f)) }));
  fs.mkdirSync(path.join(dir, "99-meta"), { recursive: true });
  fs.writeFileSync(path.join(dir, "99-meta", "manifest.json"), JSON.stringify({ generated: new Date().toISOString(), files: manifest }, null, 1));
}

function zipRun(dir, zipPath, rootName) {
  return new Promise((resolve, reject) => {
    const out = fs.createWriteStream(zipPath);
    const zip = new archiver.ZipArchive({ zlib: { level: 6 } });
    out.on("close", () => resolve(zipPath));
    out.on("error", reject);
    zip.on("error", reject);
    zip.pipe(out);
    for (const file of listFiles(dir)) zip.file(file, { name: rootName + "/" + path.relative(dir, file).split(path.sep).join("/") });
    zip.finalize();
  });
}

module.exports = { renderOutputs, writeManifest, zipRun, analyzeUrls, gallery, listFiles };
