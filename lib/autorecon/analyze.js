const { entropy, mask } = require("./util");

// ---------- endpoints (LinkFinder-style, with bounded quantifiers to stay linear on minified bundles) ----------
const ENDPOINT_RE =
  /(?:"|'|`)((?:(?:https?:)?\/\/[a-zA-Z0-9.-]{3,200}(?::\d{1,5})?(?:\/[^"'`\s<>\\]{0,300})?)|(?:\.{0,2}\/[a-zA-Z0-9_\-.~%:@!$&*+=;,{}\[\]\/?#]{2,300})|(?:[a-zA-Z0-9_\-]{1,60}(?:\/[a-zA-Z0-9_\-.{}$]{1,60}){1,8}(?:[?#][^"'`\s<>\\]{0,200})?)|(?:[a-zA-Z0-9_\-]{1,60}\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)(?:[?#][^"'`\s<>\\]{0,200})?))(?:"|'|`)/g;
const CALL_RE =
  /(?:\bfetch|\baxios(?:\.(get|post|put|patch|delete|head|request))?|\$\.(get|post|ajax|getJSON)|\bhttp\.(get|post|put|patch|delete)|\brequest\.(get|post|put|patch|delete)|\.open\(\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`]\s*,)\s*\(?\s*["'`]([^"'`\s]{2,300})["'`]/g;
const MIME_RE = /^(?:application|text|image|audio|video|font|multipart|model|message)\/[\w.+-]+$/i;
const STATIC_RE = /\.(?:png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|css|scss|less|mp4|mp3|webm|ogg|map|md|ts|tsx|jsx|vue|wasm|pdf|zip|gz|mjs\.map)(?:[?#].*)?$/i;
const NOISE_RE = /^(?:\.{0,2}\/?|[\d/.\-: ]+|[a-z]{1,3}\/[a-z]{1,3})$/i;
const ENDPOINT_NOISE_HOSTS =
  /(?:w3\.org|schema\.org|ietf\.org|xmlns|apache\.org\/licenses|mozilla\.org|googleapis\.com\/css|fonts\.g|reactjs\.org|angular\.io\/|npmjs\.|github\.com\/(?:facebook|angular|vuejs)|momentjs\.com|jquery\.com)/i;

function cleanEndpoint(raw) {
  let s = raw.replace(/\$\{[^}]{0,80}\}/g, "{param}").replace(/[.,;:)]+$/, "");
  if (s.length < 3 || s.length > 400) return null;
  if (MIME_RE.test(s) || STATIC_RE.test(s) || NOISE_RE.test(s)) return null;
  if (/[<>\n\r\\]/.test(s) || /^\/\/[^a-z0-9]/i.test(s)) return null;
  if (/^(?:https?:)?\/\//i.test(s) && ENDPOINT_NOISE_HOSTS.test(s)) return null;
  if (/^[\d.]+\/[\d.]+$/.test(s)) return null;
  return s;
}

const KEYWORDS = [
  ["graphql", /graphql|graphiql/i],
  ["admin", /\/admin\b|\badmin[_-]?(?:panel|api|console)|isAdmin|is_admin/i],
  ["internal", /\binternal\b|\.internal\b|\.corp\b|intranet/i],
  ["versioned-api", /\/v[0-9]{1,2}\/[a-z]/i],
  ["staging/dev", /\b(?:staging|stage|dev|uat|preprod|sandbox)\.[a-z0-9-]+\.[a-z]{2,}/i],
  ["debug", /\bdebug(?:ger)?\b\s*[:=]\s*(?:true|1|!0)|\/debug\b|X-Debug/i],
  ["swagger/openapi", /swagger|openapi|api-docs/i],
  ["localhost", /localhost(?::\d+)?|127\.0\.0\.1/i],
  ["feature-flag", /feature[_-]?flag|launchdarkly|flagsmith|isEnabled\(/i],
  ["multi-tenant", /tenant[_-]?id|organi[sz]ation[_-]?id|workspace[_-]?id|account[_-]?id|team[_-]?id/i],
  ["role/authz", /\broles?\b\s*[:=]|permission|isSuperuser|is_staff|impersonat/i],
  ["upload", /multipart\/form-data|\/upload|presign|signedUrl/i],
  ["oauth/sso", /oauth|openid|saml|sso\/|redirect_uri|client_id/i],
];

// ---------- secrets ----------
const SECRET_PATTERNS = [
  { type: "aws-access-key-id", severity: "high", re: /\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[A-Z0-9]{16}\b/g },
  { type: "aws-secret-access-key", severity: "high", re: /aws.{0,30}(?:secret|sk)[^"'`\n]{0,20}["'`]([A-Za-z0-9/+=]{40})["'`]/gi, group: 1 },
  { type: "google-oauth-client-secret", severity: "high", re: /\bGOCSPX-[A-Za-z0-9_-]{28}\b/g },
  { type: "google-api-key", severity: "info", re: /\bAIza[0-9A-Za-z_-]{35}\b/g, note: "Often intentionally public; verify HTTP-referrer/API restrictions." },
  { type: "github-token", severity: "high", re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/g },
  { type: "gitlab-token", severity: "high", re: /\bglpat-[A-Za-z0-9_-]{20}\b/g },
  { type: "slack-token", severity: "high", re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g },
  { type: "slack-webhook", severity: "high", re: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/g },
  { type: "discord-webhook", severity: "high", re: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+/g },
  { type: "stripe-secret-key", severity: "high", re: /\b(?:sk|rk)_live_[0-9a-zA-Z]{20,}\b/g },
  { type: "stripe-publishable-key", severity: "info", re: /\bpk_live_[0-9a-zA-Z]{20,}\b/g, note: "Publishable by design." },
  { type: "twilio-api-key", severity: "high", re: /\bSK[0-9a-f]{32}\b/g },
  { type: "sendgrid-api-key", severity: "high", re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g },
  { type: "mailgun-api-key", severity: "high", re: /\bkey-[0-9a-f]{32}\b/g },
  { type: "mapbox-secret-token", severity: "high", re: /\bsk\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\b/g },
  { type: "npm-token", severity: "high", re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { type: "telegram-bot-token", severity: "high", re: /\b\d{8,10}:AA[A-Za-z0-9_-]{33}\b/g },
  { type: "private-key", severity: "high", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g },
  { type: "azure-storage-connection-string", severity: "high", re: /DefaultEndpointsProtocol=https?;AccountName=[A-Za-z0-9]+;AccountKey=[A-Za-z0-9+/=]{40,}/g },
  { type: "azure-sas-token", severity: "high", re: /[?&]sv=\d{4}-\d{2}-\d{2}&[^"'`\s]{0,200}?sig=[A-Za-z0-9%]{30,}/g },
  { type: "credentials-in-url", severity: "medium", re: /\bhttps?:\/\/[A-Za-z0-9._~%-]{1,64}:[A-Za-z0-9._~%!$*-]{3,64}@[A-Za-z0-9.-]{3,100}/g },
  { type: "jwt", severity: "medium", re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g },
  { type: "sentry-dsn", severity: "info", re: /https:\/\/[0-9a-f]{32}@[a-z0-9.-]*sentry\.io\/\d+/g, note: "Client-side DSN; usually public." },
  { type: "firebase-database", severity: "info", re: /https:\/\/[a-z0-9-]{3,60}\.firebaseio\.com/g },
  {
    type: "generic-secret-assignment",
    severity: "medium",
    re: /(?:api[_-]?key|apikey|secret(?:[_-]?key)?|client[_-]?secret|access[_-]?token|auth[_-]?token|password|passwd|private[_-]?key)["']?\s*[:=]\s*["']([A-Za-z0-9_\-+/=.]{12,120})["']/gi,
    group: 1,
    minEntropy: 3.3,
  },
];
const PLACEHOLDER_RE =
  /^(?:x{4,}|\*{4,}|0{6,}|1234|test|example|dummy|sample|changeme|your[_-]|insert|placeholder|<|\$\{|process\.env|undefined|null|true|false|password$|secret$|token$)/i;

function decodeJwt(token) {
  try {
    const [h, p] = token.split(".").map((x) => JSON.parse(Buffer.from(x, "base64url").toString("utf8")));
    return { alg: h.alg, iss: p.iss, sub: p.sub, aud: p.aud, exp: p.exp ? new Date(p.exp * 1000).toISOString() : undefined };
  } catch {
    return null;
  }
}

function lineCol(text, index) {
  let line = 1,
    last = -1;
  for (let i = text.indexOf("\n"); i !== -1 && i < index; i = text.indexOf("\n", i + 1)) {
    line++;
    last = i;
  }
  return { line, column: index - last };
}

function findSecrets(text, { max = 200 } = {}) {
  const found = [];
  for (const p of SECRET_PATTERNS) {
    p.re.lastIndex = 0;
    for (const m of text.matchAll(p.re)) {
      const value = p.group ? m[p.group] : m[0];
      if (!value || PLACEHOLDER_RE.test(value)) continue;
      if (p.minEntropy && entropy(value) < p.minEntropy) continue;
      const at = m.index + (p.group ? m[0].indexOf(value) : 0);
      const { line, column } = lineCol(text, at);
      const context = text
        .slice(Math.max(0, at - 40), at + Math.min(value.length, 200) + 20)
        .replace(/\s+/g, " ")
        .replace(value, mask(value));
      found.push({
        type: p.type,
        severity: p.severity,
        value,
        line,
        column,
        context,
        ...(p.note ? { note: p.note } : {}),
        ...(p.type === "jwt" ? { jwt: decodeJwt(value) } : {}),
      });
      if (found.length >= max) return found;
    }
  }
  return found;
}

// ---------- cloud storage references ----------
const BUCKET_PATTERNS = [
  ["s3", /\b([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\b/gi, 1],
  ["s3", /(?<![.\w-])s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\b/gi, 1],
  ["gcs", /\bstorage\.googleapis\.com\/(?:storage\/v1\/b\/)?([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\b/gi, 1],
  ["gcs", /\b([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\.storage\.googleapis\.com\b/gi, 1],
  ["gcs", /\bgs:\/\/([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])\b/gi, 1],
  ["azure", /\b([a-z0-9]{3,24})\.blob\.core\.windows\.net\b/gi, 1],
  ["spaces", /\b([a-z0-9][a-z0-9-]{1,61})\.[a-z0-9-]+\.digitaloceanspaces\.com\b/gi, 1],
  ["firebase", /\b([a-z0-9-]{3,60})\.firebaseio\.com\b/gi, 1],
  ["firebase-storage", /firebasestorage\.googleapis\.com\/v0\/b\/([a-z0-9._-]{3,80})/gi, 1],
];
const BUCKET_NOISE = new Set(["s3", "www", "static", "assets", "cdn", "storage", "bucket", "example", "my-bucket", "your-bucket", "bucket-name"]);
function findBuckets(text) {
  const seen = new Map();
  for (const [provider, re, group] of BUCKET_PATTERNS) {
    re.lastIndex = 0;
    for (const m of text.matchAll(re)) {
      const name = m[group].toLowerCase();
      if (BUCKET_NOISE.has(name) || name.includes("..")) continue;
      seen.set(provider + ":" + name, { provider, name });
    }
  }
  return [...seen.values()];
}

// ---------- JavaScript ----------
const VENDOR_RE = /(?:jquery|bootstrap|angular(?:\.min)?|react(?:-dom)?\.|vue(?:\.runtime)?\.|lodash|underscore|moment|polyfill|vendor|runtime~|core-js|zone\.js|popper|d3\.|chart\.|three\.|gsap|swiper|slick|fontawesome|modernizr|axios\.min)/i;

function analyzeJS(text, { url = "", maxEndpoints = 3000 } = {}) {
  const vendor = VENDOR_RE.test(url.split("?")[0].split("/").pop() || "");
  const endpoints = new Set(),
    calls = [];
  if (!vendor) {
    for (const m of text.matchAll(ENDPOINT_RE)) {
      const e = cleanEndpoint(m[1]);
      if (e) endpoints.add(e);
      if (endpoints.size >= maxEndpoints) break;
    }
    for (const m of text.matchAll(CALL_RE)) {
      let method = String(m[1] || m[3] || m[4] || m[5] || m[2] || "").toUpperCase();
      if (method === "GETJSON") method = "GET";
      if (method === "AJAX" || method === "REQUEST") method = "";
      const e = cleanEndpoint(m[6]);
      if (!e) continue;
      endpoints.add(e);
      calls.push({ method, endpoint: e });
      if (calls.length >= 1500) break;
    }
  }
  const keywords = {};
  for (const [name, re] of KEYWORDS) {
    const g = new RegExp(re.source, "gi");
    for (const m of text.matchAll(g)) {
      const list = (keywords[name] ||= []);
      if (list.length >= 5) break;
      list.push(text.slice(Math.max(0, m.index - 60), m.index + m[0].length + 60).replace(/\s+/g, " "));
    }
  }
  const hosts = new Set();
  for (const e of endpoints) {
    const m = /^(?:https?:)?\/\/([a-zA-Z0-9.-]+)/.exec(e);
    if (m) hosts.add(m[1].toLowerCase());
  }
  const sourceMap = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)\s*$/m.exec(text.slice(-1024));
  return {
    endpoints: [...endpoints],
    calls,
    hosts: [...hosts],
    secrets: findSecrets(text),
    buckets: findBuckets(text),
    keywords,
    sourceMap: sourceMap?.[1] || null,
    vendor,
  };
}

// ---------- URLs and parameters ----------
const STATIC_URL_RE = /\.(?:png|jpe?g|gif|svg|ico|webp|avif|bmp|tiff?|woff2?|ttf|eot|otf|css|mp4|mp3|webm|ogg|avi|mov|flv|wav)(?:[?#].*)?$/i;
const SENSITIVE_EXT_RE = /\.(?:bak|old|orig|save|swp|sql|sqlite|db|dump|zip|tar|gz|tgz|7z|rar|log|conf|config|ini|env|yml|yaml|pem|key|p12|pfx|htpasswd|htaccess|csv|xlsx?|docx?|git|svn|ds_store|properties|tfstate|map)(?:[?#].*)?$/i;
const INTERESTING_PATH_RE =
  /\/(?:admin|administrator|internal|debug|console|actuator|swagger|api-docs|graphql|graphiql|backup|backups|staging|test|dev|private|manage|manager|dashboard|upload|uploads|export|import|download|webhook|oauth|callback|sso|saml|reset|impersonate|billing|invoice|tenant|organizations?|workspaces?|teams?|users?|accounts?|v[0-9]{1,2})(?:\/|$|\.|\?)/i;
const PARAM_CLASSES = {
  "ssrf/redirect": /^(?:url|uri|u|link|href|redirect|redirect_uri|redirect_url|redirecturl|return|returnurl|return_url|returnto|return_to|next|continue|dest|destination|target|callback|cb|webhook|proxy|feed|domain|host|site|image|img|src|source|forward|goto|out|ref)$/i,
  "file/path": /^(?:file|filename|path|filepath|dir|folder|document|doc|template|page|include|inc|load|read|download|view|lang|locale|content|style|theme)$/i,
  "id/object": /(?:^|[_-])(?:id|uid|uuid|guid|user|userid|user_id|account|accountid|org|orgid|tenant|team|project|order|invoice|customer|member)(?:$|[_-])|^id$/i,
  "auth/session": /^(?:token|access_token|refresh_token|jwt|auth|session|sessionid|sid|apikey|api_key|key|secret|password|pass|code|state|nonce|csrf|otp)$/i,
  "debug/admin": /^(?:debug|test|admin|internal|dev|verbose|trace|mode|env|role|is_admin|isadmin|impersonate|sudo)$/i,
  "injection-prone": /^(?:q|query|search|s|keyword|filter|sort|order|orderby|order_by|where|select|cmd|exec|command|ping|sql|xml|json|data|payload|expr|eval)$/i,
};

function classifyParam(name) {
  return Object.entries(PARAM_CLASSES)
    .filter(([, re]) => re.test(name))
    .map(([k]) => k);
}

function classifyUrl(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return [];
  }
  const tags = [];
  const full = u.pathname + u.search;
  if (SENSITIVE_EXT_RE.test(u.pathname)) tags.push("sensitive-extension");
  if (INTERESTING_PATH_RE.test(u.pathname + "/")) tags.push("interesting-path");
  if (/\/(?:api|rest|rpc|ajax|json)\b|\.json$|\/v\d+\//i.test(full)) tags.push("api");
  for (const k of u.searchParams.keys()) for (const c of classifyParam(k)) if (!tags.includes("param:" + c)) tags.push("param:" + c);
  return tags;
}

module.exports = {
  analyzeJS,
  findSecrets,
  findBuckets,
  cleanEndpoint,
  classifyUrl,
  classifyParam,
  STATIC_URL_RE,
  SECRET_PATTERNS,
  KEYWORDS,
};
