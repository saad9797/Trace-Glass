// Passive page-level triage signals. Every input is a response the probe stage already received, so
// this adds no traffic. Signals raise a host's priority; they are leads, never confirmed vulnerabilities.
// The signal catalogue is inspired by the ROI scoring in R-s0n/ars0n-framework-v2 (GPL-3.0), re-implemented
// here with per-group caps so that universal hygiene gaps cannot drown out distinctive evidence.
const { findSecrets } = require("./analyze");

const GROUP_CAP = { auth: 16, input: 8, disclosure: 34, hygiene: 8, tls: 12, infra: 6 };

const PRIVATE_IP_RE = /(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?![\d.])/;

const TRACE_PATTERNS = [
  [/Traceback \(most recent call last\)/, "Python traceback"],
  [/\bat (?:[\w$]+\.){2,}[\w$<>]+\([\w$]+\.java:\d+\)/, "Java stack trace"],
  [/\bat [\w$.<>]+ \((?:\/|[A-Za-z]:\\)[^)\n]{1,200}:\d+:\d+\)/, "Node.js stack trace"],
  [/(?:Fatal error|Parse error|Warning|Notice): [^\n]{1,200} in (?:\/|[A-Za-z]:\\)[^\n]{1,200} on line \d+/, "PHP error with file path"],
  [/\bat [\w.]+\([^)\n]{0,200}\) in (?:\/|[A-Za-z]:\\)[^\n]{1,200}:line \d+/, ".NET stack trace"],
  [/(?:SQLSTATE\[\w+\]|You have an error in your SQL syntax|ORA-\d{5}|PG::\w+Error|Unclosed quotation mark after the character string|SQLite3?::\w+Exception)/, "database error message"],
  [/\.rb:\d+:in [`']/, "Ruby backtrace"],
];
const DEBUG_PATTERNS = [
  [/You're seeing this error because you have\s+DEBUG\s*=\s*True/i, "Django debug page"],
  [/Werkzeug Debugger|The debugger caught an exception in your WSGI application/i, "Flask/Werkzeug debugger"],
  [/Whoops! There was an error|Ignition|facade\/ignition/i, "Laravel debug page"],
  [/Action Controller: Exception caught|Rails\.root:/i, "Rails debug page"],
  [/Server Error in '\/[^']*' Application/i, "ASP.NET detailed error page"],
  [/Symfony Profiler|sf-toolbar|_profiler\//i, "Symfony profiler"],
  [/<title>phpinfo\(\)|PHP Version \d+\.\d+/i, "phpinfo output"],
  [/Whitelabel Error Page/i, "Spring default error page"],
];
const SSO_RE = /(?:\/oauth2?\/(?:authorize|v2)|\/openid-connect|\/saml2?\/|\/sso\/|accounts\.google\.com\/o\/oauth2|login\.microsoftonline\.com|\.okta\.com|\.auth0\.com|keycloak|\/adfs\/ls)/i;
const SESSION_COOKIE_RE = /sess|sid\b|auth|token|jwt|login|sso|remember|user/i;

const decode = (v) => [].concat(v || []).join(", ");

function hostnameMatchesCert(host, sans = []) {
  host = host.toLowerCase();
  return sans.some((raw) => {
    const san = String(raw).toLowerCase();
    if (san === host) return true;
    if (san.startsWith("*.")) {
      const suffix = san.slice(1);
      return host.endsWith(suffix) && host.slice(0, -suffix.length).length > 0 && !host.slice(0, -suffix.length).includes(".");
    }
    return false;
  });
}

function tlsSignals({ tls, host }, now, push) {
  if (!tls) return;
  const to = Date.parse(tls.validTo || "");
  if (Number.isFinite(to)) {
    const days = Math.floor((to - now) / 86400000);
    if (days < 0) push("tls-expired", 10, "tls", `TLS certificate expired ${-days} days ago — unmaintained service`);
    else if (days <= 14) push("tls-expiring", 3, "tls", `TLS certificate expires in ${days} days`);
  }
  const selfSigned = tls.subject && tls.issuer && tls.issuer.split(" / ").pop() === tls.subject && !tls.trusted;
  if (selfSigned) push("tls-self-signed", 5, "tls", "self-signed TLS certificate — likely an internal or unmanaged service");
  else if (tls.error && /UNABLE_TO_VERIFY|UNABLE_TO_GET_ISSUER|UNTRUSTED/i.test(tls.error)) push("tls-untrusted", 3, "tls", "TLS certificate chain is not trusted");
  if (tls.san?.length && !hostnameMatchesCert(host, tls.san))
    push("tls-name-mismatch", 6, "tls", "TLS certificate does not cover this hostname — default virtual host or misrouted service");
}

// Returns { signals: [{id, points, group, label}], findings: [...] }.
function pageSignals({ host, port, scheme, status, headers = {}, setCookies = [], body = "", html = false, tls = null, now = Date.now() }) {
  const signals = [];
  const findings = [];
  const seen = new Set();
  const push = (id, points, group, label) => {
    if (seen.has(id)) return;
    seen.add(id);
    signals.push({ id, points, group, label });
  };
  const lower = (name) => decode(headers[name]).toLowerCase();

  if (scheme === "https") tlsSignals({ tls, host }, now, push);
  if (![80, 443].includes(port)) push("non-standard-port", 6, "infra", `web service on non-standard port ${port} — often a dev, admin or forgotten service`);

  const text = String(body || "").slice(0, 200 * 1024); // callers pass an empty body for binary content
  if (text && status >= 200) {
    if (/<input[^>]{0,300}type\s*=\s*["']?password/i.test(text)) push("login-form", 8, "auth", "login form on the landing page");
    if (SSO_RE.test(text) || /^(?:https?:\/\/)?[^\s]*\/(?:sso|saml|oauth)/i.test(decode(headers.location)))
      push("sso-reference", 4, "auth", "SSO/OAuth endpoints referenced — test redirect_uri, state and account-linking handling");
    if (/<input[^>]{0,300}type\s*=\s*["']?file/i.test(text)) push("upload-form", 6, "input", "file upload control on the landing page");
    const hidden = (text.match(/<input[^>]{0,300}type\s*=\s*["']?hidden/gi) || []).length;
    if (hidden >= 3) push("hidden-inputs", 2, "input", `${hidden} hidden form fields — parameter tampering and object-reference candidates`);

    for (const [re, name] of TRACE_PATTERNS)
      if (re.test(text)) {
        push("stack-trace", 12, "disclosure", `verbose error output (${name})`);
        findings.push({ type: "verbose-error", severity: "low", title: `Verbose error output (${name})`, detail: "The landing page contains internal error details. Check whether errors can be triggered on other paths and what they reveal." });
        break;
      }
    for (const [re, name] of DEBUG_PATTERNS)
      if (re.test(text)) {
        push("debug-mode", 14, "disclosure", `debug or diagnostic page exposed (${name})`);
        findings.push({ type: "debug-mode", severity: "medium", title: `Debug or diagnostic page exposed (${name})`, detail: "Debug interfaces frequently reveal configuration, source paths and secrets. Review the page and stop once impact is evident." });
        break;
      }
    const secret = findSecrets(text, { max: 5 }).find((s) => s.severity === "high");
    if (secret) {
      push("secret-in-page", 20, "disclosure", `${secret.type} candidate in the landing page`);
      findings.push({ type: "secret-in-page", severity: "high", title: `${secret.type} candidate in landing page`, detail: "Pattern match, not verified. Validate read-only before reporting.", evidence: secret.context });
    }
    const ipHit = PRIVATE_IP_RE.exec(text) || PRIVATE_IP_RE.exec(decode(Object.values(headers).flat()));
    if (ipHit) push("internal-ip-leak", 5, "disclosure", `internal address ${ipHit[0]} disclosed in the response`);
  }

  // Cookie handling matters only for cookies that look like they carry a session.
  const sessionCookies = setCookies.map((c) => String(c)).filter((c) => SESSION_COOKIE_RE.test(c.split("=")[0]));
  if (sessionCookies.length) {
    push("session-cookie", 3, "auth", "sets a session-style cookie on the landing page");
    if (sessionCookies.some((c) => !/;\s*httponly/i.test(c))) push("cookie-no-httponly", 2, "hygiene", "session cookie without HttpOnly");
    if (scheme === "https" && sessionCookies.some((c) => !/;\s*secure/i.test(c))) push("cookie-no-secure", 2, "hygiene", "session cookie without Secure");
  }

  const acao = lower("access-control-allow-origin");
  if (acao === "null") push("cors-null", 8, "hygiene", "CORS trusts the null origin");
  else if (acao && acao !== "*" && lower("access-control-allow-credentials") === "true")
    push("cors-credentialed", 6, "hygiene", `credentialed CORS for ${acao} — test whether arbitrary origins are reflected`);
  if (html && status === 200) {
    const csp = lower("content-security-policy");
    if (!csp) push("no-csp", 2, "hygiene", "no Content-Security-Policy");
    else if (/'unsafe-eval'|script-src[^;]*'unsafe-inline'/.test(csp)) push("weak-csp", 2, "hygiene", "Content-Security-Policy allows unsafe script execution");
    if (!lower("x-frame-options") && !/frame-ancestors/.test(csp)) push("no-framing-protection", 2, "hygiene", "no clickjacking protection on a page with content");
  }
  if (/\d+\.\d+/.test(decode(headers.server)) || headers["x-powered-by"] || headers["x-aspnet-version"])
    push("version-banner", 1, "hygiene", "server or framework version disclosed in headers");

  return { signals, findings };
}

// Total points per group, honouring the caps; used by the prioritiser.
function scoreSignals(signals) {
  const used = {};
  const reasons = [];
  let total = 0;
  for (const s of [...signals].sort((a, b) => b.points - a.points)) {
    const room = (GROUP_CAP[s.group] ?? 10) - (used[s.group] || 0);
    if (room <= 0) continue;
    const pts = Math.min(s.points, room);
    used[s.group] = (used[s.group] || 0) + pts;
    total += pts;
    reasons.push({ points: pts, why: s.label, id: s.id });
  }
  return { total, reasons };
}

module.exports = { pageSignals, scoreSignals, hostnameMatchesCert, GROUP_CAP };
