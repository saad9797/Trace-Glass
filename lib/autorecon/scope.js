const { parseScope } = require("../program-scope");
const { normalizeHost } = require("./util");

// Host-level scope for automated recon. Paths and ports in scope text are ignored: every
// request is gated on the hostname, and policy limits that cannot be honoured are surfaced.
function buildScope({ roots = [], scopeText = "", exclude = [] } = {}) {
  const include = [],
    excluded = [],
    warnings = [],
    enumRoots = new Set(),
    seeds = new Set();
  for (const raw of roots) {
    const host = normalizeHost(raw);
    if (!host) {
      warnings.push("Ignored invalid root: " + raw);
      continue;
    }
    include.push({ host, wildcard: true, apex: true });
    enumRoots.add(host);
  }
  let policy = { automationProhibited: false, readOnly: false };
  if (String(scopeText).trim()) {
    const parsed = parseScope(String(scopeText), { reviewed: true });
    warnings.push(...parsed.warnings);
    policy = {
      automationProhibited: parsed.automationProhibited,
      readOnly: parsed.readOnly,
    };
    for (const rule of parsed.include) {
      include.push({ host: rule.host, wildcard: rule.wildcard, apex: false });
      if (rule.wildcard) enumRoots.add(rule.host);
      else seeds.add(rule.host);
    }
    for (const rule of parsed.exclude)
      excluded.push({ host: rule.host, wildcard: rule.wildcard });
    if (!parsed.include.length)
      warnings.push("Scope text contained no parseable Scope-In rule");
  }
  for (const raw of exclude) {
    const wildcard = /^\*\./.test(String(raw).trim());
    const host = normalizeHost(raw);
    if (host) excluded.push({ host, wildcard });
    else warnings.push("Ignored invalid exclusion: " + raw);
  }
  const under = (host, rule) => host === rule.host || host.endsWith("." + rule.host);
  const matches = (host, rule) =>
    rule.wildcard
      ? host.endsWith("." + rule.host) || (rule.apex && host === rule.host)
      : host === rule.host;
  return {
    include,
    excluded,
    warnings,
    policy,
    enumRoots: [...enumRoots],
    seeds: [...seeds],
    // Exclusions are subtree-wide: excluding a host also excludes its subdomains.
    inScope(value) {
      const host = normalizeHost(value);
      if (!host) return false;
      if (
        excluded.some((r) => (r.wildcard ? host.endsWith("." + r.host) : under(host, r)))
      )
        return false;
      return include.some((r) => matches(host, r));
    },
    isExcluded(value) {
      const host = normalizeHost(value);
      return !!host && excluded.some((r) => (r.wildcard ? host.endsWith("." + r.host) : under(host, r)));
    },
    rootOf(host) {
      return (
        [...enumRoots]
          .filter((r) => host === r || host.endsWith("." + r))
          .sort((a, b) => b.length - a.length)[0] || null
      );
    },
    describe() {
      return {
        include: include.map((r) => (r.wildcard ? "*." : "") + r.host + (r.apex ? " (+apex)" : "")),
        exclude: excluded.map((r) => (r.wildcard ? "*." : "") + r.host),
        enumRoots: [...enumRoots],
        seeds: [...seeds],
        policy,
        warnings,
      };
    },
  };
}
module.exports = { buildScope };
