const net = require("node:net");

// Deliberately conservative: prose is retained, never promoted to permission.
function ruleFrom(value) {
  const raw = String(value).trim().replace(/^`|`$/g, "");
  if (!raw || /\s|[?#@\\]/.test(raw))
    throw Error("Use a hostname, *.domain, or HTTP(S) URL: " + raw);
  const wildcard = /^(?:https?:\/\/)?\*\./i.test(raw);
  const text = raw.replace("*.", "");
  const hasScheme = /^https?:\/\//i.test(text);
  if (!hasScheme && text.includes("://"))
    throw Error("Only HTTP(S) scope schemes are supported");
  const u = new URL(hasScheme ? text : "https://" + text);
  if (!["http:", "https:"].includes(u.protocol) || u.username || u.password)
    throw Error("Invalid scope rule");
  if (
    !u.hostname ||
    (!net.isIP(u.hostname.replace(/^\[|\]$/g, "")) &&
      !/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(
        u.hostname,
      ))
  )
    throw Error("Invalid scope hostname");
  if (raw.includes("*") && !wildcard)
    throw Error("Only a leading *. wildcard is supported");
  if (/%|\.\./.test(raw))
    throw Error("Scope paths must be literal, without escapes or dot segments");
  return {
    raw,
    host: u.hostname.toLowerCase(),
    wildcard,
    protocol: hasScheme ? u.protocol : null,
    port: hasScheme
      ? u.port || (u.protocol === "https:" ? "443" : "80")
      : u.port || null,
    path: u.pathname.replace(/\/$/, "") || "/",
  };
}
function parseScope(verbatim, explicit = {}) {
  if (typeof verbatim !== "string" || verbatim.length > 200000)
    throw Error("Policy text must be at most 200,000 characters");
  const sections = { policy: [], in: [], out: [] },
    warnings = [];
  let section = "policy";
  for (const line of verbatim.split(/\r?\n/)) {
    const heading = line
      .trim()
      .replace(/^#+\s*/, "")
      .replace(/:$/, "")
      .toLowerCase();
    if (
      /^(?:scope[- ]?out|out[- ]of[- ]scope|excluded(?: assets)?)$/.test(
        heading,
      )
    ) {
      section = "out";
      continue;
    }
    if (/^(?:scope[- ]?in|in[- ]scope|included(?: assets)?)$/.test(heading)) {
      section = "in";
      continue;
    }
    if (/^(?:policy|program rules|rules|restrictions)$/.test(heading)) {
      section = "policy";
      continue;
    }
    sections[section].push(line);
  }
  const parse = (lines, name) =>
    lines.flatMap((line) => {
      const token = line
        .trim()
        .replace(/^[-*+]\s+/, "")
        .replace(/^\|\s*/, "")
        .split("|")[0]
        .trim();
      if (!token) return [];
      try {
        return [ruleFrom(token)];
      } catch {
        warnings.push(name + ": retained unparsed: " + line.slice(0, 300));
        return [];
      }
    });
  const inRules =
    explicit.include === undefined
      ? parse(sections.in, "Scope-In")
      : explicit.include.map(ruleFrom);
  const outRules =
    explicit.exclude === undefined
      ? parse(sections.out, "Scope-Out")
      : explicit.exclude.map(ruleFrom);
  if (inRules.length > 200 || outRules.length > 200)
    throw Error("At most 200 rules per scope section");
  return {
    verbatim,
    sections,
    include: inRules,
    exclude: outRules,
    warnings,
    reviewed: explicit.reviewed === true,
    activeAllowed: explicit.activeAllowed === true,
    readOnly: /(?:read[- ]only|no\s+(?:post|write|state[- ]changing))/i.test(
      sections.policy.join("\n"),
    ),
    automationProhibited:
      /(?:no\s+(?:automated|automation|scanning)|automated\s+(?:scanning|testing)\s+(?:is\s+)?(?:not allowed|prohibited))/i.test(
        sections.policy.join("\n"),
      ),
  };
}
function normalizedURL(value) {
  const u = new URL(value);
  if (!["http:", "https:"].includes(u.protocol) || u.username || u.password)
    throw Error("HTTP(S) without URL credentials required");
  // Reject ambiguous encoded separators and repeated encoding rather than guessing server normalization.
  if (/%(?:2f|5c|25|00|2e)/i.test(u.pathname))
    throw Error("Ambiguous encoded path is blocked");
  return u;
}
function matches(u, r) {
  const host = u.hostname.toLowerCase();
  return (
    (r.wildcard
      ? host.endsWith("." + r.host) && host !== r.host
      : host === r.host) &&
    (!r.protocol || u.protocol === r.protocol) &&
    (r.port
      ? (u.port || (u.protocol === "https:" ? "443" : "80")) === r.port
      : !u.port) &&
    (r.path === "/" ||
      u.pathname === r.path ||
      u.pathname.startsWith(r.path + "/"))
  );
}
function decision(
  scope,
  value,
  { active = false, method = "GET", automation = false } = {},
) {
  try {
    const u = normalizedURL(value);
    if (!scope.reviewed)
      return {
        allowed: false,
        reason:
          "Review the parsed scope and acknowledge the verbatim policy first",
      };
    if (scope.exclude.some((r) => matches(u, r)))
      return { allowed: false, reason: "Explicit Scope-Out rule" };
    if (!scope.include.some((r) => matches(u, r)))
      return { allowed: false, reason: "No explicit Scope-In rule" };
    if (active && !scope.activeAllowed)
      return {
        allowed: false,
        reason: "Active requests are disabled for this program",
      };
    if (automation && scope.automationProhibited)
      return { allowed: false, reason: "Policy prohibits automated testing" };
    if (
      active &&
      scope.readOnly &&
      !["GET", "HEAD", "OPTIONS"].includes(method.toUpperCase())
    )
      return { allowed: false, reason: "Policy is read-only" };
    return { allowed: true, reason: "Explicit Scope-In rule" };
  } catch (e) {
    return { allowed: false, reason: e.message };
  }
}
function assertScope(scope, url, options) {
  const result = decision(scope, url, options);
  if (!result.allowed) throw Error("Scope blocked: " + result.reason);
  return result;
}
function permitsTunnel(scope, url) {
  const u = normalizedURL(url);
  assertScope(scope, u.href, { active: true, automation: true });
  // CONNECT is encrypted: never claim to enforce a narrow path through a tunnel.
  if (
    !scope.include.some((r) => r.path === "/" && matches(u, r)) ||
    scope.exclude.some((r) => matches(new URL(r.path, u), r))
  )
    throw Error(
      "HTTPS CLI requires a whole-origin grant with no matching path exclusions; use native scoped requests instead",
    );
  return true;
}
module.exports = {
  ruleFrom,
  parseScope,
  decision,
  assertScope,
  normalizedURL,
  matches,
  permitsTunnel,
};
