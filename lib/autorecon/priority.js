const { liveEntries } = require("./stage-http");
const { scoreSignals } = require("./signals");
const { classifyUrl } = require("./analyze");

const SEVERITY_POINTS = { high: 30, medium: 15, low: 5, info: 0 };
const DEVOPS_TECH =
  /^(?:Jenkins|GitLab|Grafana|Kibana|phpMyAdmin|Apache Tomcat|Jira|Confluence|SonarQube|Nexus Repository|Artifactory|Apache Airflow|Splunk|Zabbix|Nagios|Oracle WebLogic Server|JBoss Web|WildFly|Portainer|RabbitMQ|Consul|HashiCorp Vault|Rancher|Argo CD|Kubernetes Dashboard|Swagger UI|Elasticsearch|Prometheus|Webmin|cPanel|Plesk|Adminer|Metabase|Redash|Superset|Netdata|Traefik|Harbor|Gitea|Bitbucket|Mattermost|Rocket\.Chat|Keycloak|Okta|Jupyter|Home Assistant|Pi-hole|Roundcube|Zimbra|Outlook Web App|SharePoint|Citrix|Fortinet|Pulse Secure|GlobalProtect|Cisco|Palo Alto|F5 BIG-IP)/i;
const NAME_RULES = [
  [/(?:^|[.-])(?:admin|administrator|backoffice|console|manage|manager|root|cpanel|whm)(?:[.-]|\d|$)/, 12, "administrative-looking name"],
  [/(?:^|[.-])(?:stag(?:e|ing)?|stg|dev|devel|development|test|testing|qa|uat|beta|alpha|preprod|pre-prod|sandbox|demo|int|internal|corp|intranet|old|legacy|backup|bak|tmp|temp|poc|preview|canary|rc)(?:[.-]|\d|$)/, 15, "non-production / internal-looking name"],
  [/(?:^|[.-])(?:api|graphql|gateway|rest|ws|rpc|gql|services?|svc)(?:[.-]|\d|$)/, 8, "API-style host"],
  [/(?:^|[.-])(?:sso|auth|login|oauth|idp|accounts?|id|identity|signin|saml|okta|keycloak)(?:[.-]|\d|$)/, 8, "authentication-related host"],
  [/(?:^|[.-])(?:jenkins|gitlab|git|jira|confluence|grafana|kibana|vpn|ci|sonar|nexus|artifactory|vault|consul|rancher|argocd|splunk|zabbix|nagios|phpmyadmin|pma|elk|logs?|monitor|metrics|status|k8s|kube|docker|registry|build|deploy|bastion|jump)(?:[.-]|\d|$)/, 14, "internal tooling name"],
  [/(?:^|[.-])[a-z]+-?v\d{1,2}(?:[.-]|$)|(?:^|[.-])v\d{1,2}(?:[.-]|$)/, 4, "versioned name"],
];
const TITLE_RULES = [
  [/log ?in|sign ?in|\bsso\b|authenticate/i, 8, "login portal"],
  [/dashboard|admin|console|control panel|management/i, 10, "admin/dashboard title"],
  [/index of \//i, 14, "directory listing"],
  [/swagger|api documentation|graphiql|playground|redoc/i, 10, "API documentation UI"],
  [/welcome to nginx|apache2? (?:ubuntu |debian )?default|it works!|iis windows|test page|coming soon|parked|domain (?:is )?for sale|default web site/i, -10, "default or parked page"],
];
const TENANT_RE = /tenant|organi[sz]ations?[/_-]?id|\/organi[sz]ations?\/|\/workspaces?\/|\/teams?\/|account[_-]?id|\/accounts?\/\d|org[_-]?id/i;

function recommend(reasons) {
  const r = reasons.join(" | ");
  const out = [];
  if (/takeover|dangling/i.test(r)) out.push("Verify the dangling resource is claimable and in policy; do not claim without permission");
  if (/secret/i.test(r)) out.push("Check whether the credential is live and what it grants (read-only validation only)");
  if (/multi-tenant/i.test(r)) out.push("Create two accounts in different tenants and compare object access (IDOR/BOLA)");
  if (/login|authentication/i.test(r)) out.push("Review auth flows: registration, reset, SSO redirect_uri, session handling");
  if (/non-production|internal/i.test(r)) out.push("Look for debug features, verbose errors, default credentials and weaker access control");
  if (/API|GraphQL|OpenAPI/i.test(r)) out.push("Enumerate operations from the spec/schema and test authorization per operation");
  if (/debug or diagnostic|verbose error/i.test(r)) out.push("Read the exposed diagnostics for paths, versions and configuration; trigger errors elsewhere to see what else leaks");
  if (/does not cover this hostname|expired/i.test(r)) out.push("Likely a default or neglected vhost: compare behaviour with the Host header of known-good names");
  if (/directory listing|\.git|\.env|exposed/i.test(r)) out.push("Review exposed files for credentials and source; avoid downloading more than needed to prove impact");
  return out.slice(0, 3);
}

function scoreHosts(ctx) {
  const { state } = ctx;
  const findingsByHost = new Map();
  for (const f of state.findings) {
    const list = findingsByHost.get(f.host) || [];
    list.push(f);
    findingsByHost.set(f.host, list);
  }
  const apexTitles = new Set(state.roots.flatMap((r) => (state.probes[r] || []).map((e) => e.title).filter(Boolean)));
  const apexCdn = state.roots.some((r) => (state.probes[r] || []).some((e) => e.cdn.length));
  const formsByHost = new Map();
  for (const f of state.crawl.forms) {
    try {
      const h = new URL(f.page).hostname;
      const x = formsByHost.get(h) || { password: 0, upload: 0 };
      if (f.hasPassword) x.password++;
      if (f.hasFile) x.upload++;
      formsByHost.set(h, x);
    } catch {}
  }
  const tenantByHost = new Map(),
    paramNames = new Map(),
    interestingByHost = new Map();
  for (const url of Object.keys(state.urls)) {
    let u;
    try {
      u = new URL(url);
    } catch {
      continue;
    }
    if (classifyUrl(url).some((t) => t === "interesting-path" || t === "sensitive-extension")) interestingByHost.set(u.hostname, (interestingByHost.get(u.hostname) || 0) + 1);
    if (TENANT_RE.test(u.pathname + u.search)) tenantByHost.set(u.hostname, (tenantByHost.get(u.hostname) || 0) + 1);
    if (u.search) {
      const set = paramNames.get(u.hostname) || new Set();
      for (const k of u.searchParams.keys()) set.add(k);
      paramNames.set(u.hostname, set);
    }
  }
  const results = [];
  for (const [host, info] of Object.entries(state.hosts)) {
    const entries = (state.probes[host] || []).filter((e) => e.status > 0);
    const best = entries.find((e) => e.status === 200 && e.scheme === "https") || entries.find((e) => e.status === 200) || entries[0];
    const reasons = [];
    let score = 0;
    const add = (points, why) => {
      score += points;
      reasons.push(why);
    };
    for (const [re, pts, why] of NAME_RULES) if (re.test(host)) add(pts, why);
    if (best) {
      for (const [re, pts, why] of TITLE_RULES) if (re.test(best.title || "")) add(pts, why);
      for (const e of entries) for (const t of e.tech) if (DEVOPS_TECH.test(t.name)) add(18, `exposed ${t.name}${t.version ? " " + t.version : ""}`);
      if ([401, 403].includes(best.status)) add(6, `access-controlled (HTTP ${best.status}) — test bypass and exposed sub-paths`);
      else if (best.status >= 500) add(4, `server error (HTTP ${best.status}) — probe for debug output`);
      else if (best.status === 200) add(2, "serves content");
      if (!best.cdn.length && apexCdn) add(6, "origin not behind the CDN the main site uses");
      else if (!best.cdn.length && best.tech.length <= 2 && best.title && !apexTitles.has(best.title)) add(5, "bespoke application (little recognisable stack)");
    } else if (info.resolved) add(1, "resolves but no web service on probed ports");
    // Landing-page evidence gathered while probing (login form, debug output, TLS state, cookie and CORS handling).
    const signals = new Map();
    for (const e of entries) for (const sig of e.signals || []) if (!signals.has(sig.id)) signals.set(sig.id, sig);
    const scored = scoreSignals([...signals.values()]);
    for (const r of scored.reasons) add(r.points, r.why);
    const forms = formsByHost.get(host);
    if (forms?.password && !signals.has("login-form")) add(5, "password form");
    if (forms?.upload && !signals.has("upload-form")) add(5, "file upload form");
    const interesting = interestingByHost.get(host) || 0;
    if (interesting) add(Math.min(interesting * 2, 10), `${interesting} URLs with admin, backup, config or debug-style paths`);
    if (tenantByHost.get(host)) add(10, `multi-tenant signals in ${tenantByHost.get(host)} URLs`);
    if ((paramNames.get(host)?.size || 0) >= 10) add(5, `${paramNames.get(host).size} distinct parameters seen`);
    let findingPoints = 0;
    for (const f of (findingsByHost.get(host) || []).filter((x) => !x.signal)) {
      findingPoints += SEVERITY_POINTS[f.severity] || 0;
      reasons.push(`${f.severity}: ${f.title}`);
    }
    score += Math.min(findingPoints, 90);
    if (info.wildcard) add(-15, "matches a wildcard DNS record (likely not a distinct host)");
    // Names that do not resolve and carry no finding are noise, however interesting the label sounds.
    if (!best && !info.resolved && !(findingsByHost.get(host) || []).length) continue;
    if (score <= 0 && !best && !(findingsByHost.get(host) || []).length) continue;
    results.push({
      host,
      score: Math.round(score),
      tier: score >= 50 ? "critical" : score >= 30 ? "high" : score >= 15 ? "medium" : "low",
      reasons,
      next: recommend(reasons),
      url: best?.finalUrl || null,
      status: best?.status || null,
      title: best?.title || "",
      tech: (best?.tech || []).map((t) => t.name + (t.version ? " " + t.version : "")).slice(0, 8),
      cdn: best?.cdn || [],
      server: best?.server || "",
    });
  }
  return results.sort((a, b) => b.score - a.score || a.host.localeCompare(b.host));
}

function priority(ctx) {
  ctx.state.priority = scoreHosts(ctx);
  const tiers = ctx.state.priority.reduce((a, h) => ((a[h.tier] = (a[h.tier] || 0) + 1), a), {});
  return Object.entries(tiers).map(([t, n]) => `${n} ${t}`).join(", ") || "no ranked hosts";
}

module.exports = { priority, scoreHosts, liveEntries };
