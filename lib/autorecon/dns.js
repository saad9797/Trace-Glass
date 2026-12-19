const dns = require("node:dns").promises;
const net = require("node:net");
const crypto = require("node:crypto");
const { RateLimiter } = require("./util");

const TRANSIENT = new Set(["ETIMEOUT", "ESERVFAIL", "ECONNREFUSED", "ETIMEDOUT", "EREFUSED"]);

// Resolves through explicit public resolvers so results are consistent and independent of the
// local network. A custom `backend` (name -> {a,aaaa,cname}) can replace the network for tests.
function createDnsClient({ servers = ["1.1.1.1", "8.8.8.8", "9.9.9.9"], timeout = 4000, tries = 2, rate = 150, signal, backend } = {}) {
  const resolver = new dns.Resolver({ timeout, tries });
  resolver.setServers(servers);
  const limiter = new RateLimiter(rate);
  const cache = new Map();

  async function query(method, name) {
    for (let attempt = 0; attempt < 2; attempt++) {
      await limiter.take(signal);
      try {
        return { ok: true, value: await resolver[method](name) };
      } catch (e) {
        if (TRANSIENT.has(e.code) && attempt === 0) continue;
        return { ok: false, code: e.code || "ERROR" };
      }
    }
  }

  async function networkLookup(name) {
    const chain = [];
    let current = name,
      transient = false;
    for (let hop = 0; hop < 8; hop++) {
      const cn = await query("resolveCname", current);
      if (!cn.ok) {
        if (TRANSIENT.has(cn.code)) transient = true;
        break;
      }
      const target = String(cn.value[0] || "")
        .toLowerCase()
        .replace(/\.$/, "");
      if (!target || chain.includes(target)) break;
      chain.push(target);
      current = target;
    }
    const [a, aaaa] = await Promise.all([query("resolve4", current), query("resolve6", current)]);
    const addresses = [...(a.ok ? a.value : []), ...(aaaa.ok ? aaaa.value : [])];
    const nx = [a, aaaa].every((r) => !r.ok && r.code === "ENOTFOUND");
    if ([a, aaaa].some((r) => !r.ok && TRANSIENT.has(r.code))) transient = true;
    return {
      name,
      a: a.ok ? a.value : [],
      aaaa: aaaa.ok ? aaaa.value : [],
      cname: chain,
      addresses,
      nxdomain: nx && !addresses.length,
      error: transient && !addresses.length ? "transient-dns-failure" : "",
    };
  }

  async function lookup(name) {
    if (cache.has(name)) return cache.get(name);
    const promise = (async () => {
      if (net.isIP(name)) return { name, a: net.isIPv4(name) ? [name] : [], aaaa: net.isIPv6(name) ? [name] : [], cname: [], addresses: [name], nxdomain: false, error: "" };
      if (backend) {
        const r = (await backend(name)) || {};
        const addresses = [...(r.a || []), ...(r.aaaa || [])];
        return { name, a: r.a || [], aaaa: r.aaaa || [], cname: r.cname || [], addresses, nxdomain: !addresses.length && r.nxdomain !== false, error: "" };
      }
      return networkLookup(name);
    })();
    cache.set(name, promise);
    const result = await promise;
    if (result.error) cache.delete(name);
    return result;
  }

  async function records(name) {
    const out = {};
    for (const [key, method] of [
      ["ns", "resolveNs"],
      ["mx", "resolveMx"],
      ["txt", "resolveTxt"],
      ["caa", "resolveCaa"],
      ["soa", "resolveSoa"],
    ]) {
      if (backend) break;
      const r = await query(method, name);
      if (r.ok) out[key] = key === "txt" ? r.value.map((c) => c.join("")) : r.value;
    }
    return out;
  }

  const wildcards = new Map();
  // A parent zone answers for random labels when it has a wildcard record.
  async function wildcard(parent) {
    if (wildcards.has(parent)) return wildcards.get(parent);
    const promise = (async () => {
      const probes = await Promise.all(
        [0, 1, 2].map(() => lookup("zz" + crypto.randomBytes(6).toString("hex") + "." + parent)),
      );
      const hits = probes.filter((p) => p.addresses.length || p.cname.length);
      return {
        parent,
        active: hits.length >= 2,
        addresses: [...new Set(hits.flatMap((p) => p.addresses))],
        cnames: [...new Set(hits.flatMap((p) => p.cname))],
      };
    })();
    wildcards.set(parent, promise);
    return promise;
  }

  // Cheap existence test used by brute force: one A query, confirmed with a full lookup by the caller.
  async function exists(name) {
    if (backend) {
      const r = await lookup(name);
      return r.addresses.length > 0 || r.cname.length > 0;
    }
    const r = await query("resolve4", name);
    return r.ok || r.code === "ENODATA";
  }

  return { lookup, records, wildcard, query, exists };
}

module.exports = { createDnsClient };
