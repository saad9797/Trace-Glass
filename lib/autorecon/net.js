const http = require("node:http");
const https = require("node:https");
const zlib = require("node:zlib");
const net = require("node:net");
const { RateLimiter, Semaphore, BudgetError, isPublicIP, sleep } = require("./util");

const DEFAULT_UA = "Mozilla/5.0 (compatible; TraceglassRecon/1.0; +open-source recon)";
const httpAgent = new http.Agent({ keepAlive: true, maxSockets: 64 });
const httpsAgent = new https.Agent({ keepAlive: true, maxSockets: 64, rejectUnauthorized: false });

function certInfo(socket) {
  try {
    const c = socket.getPeerCertificate?.();
    if (!c || !Object.keys(c).length) return null;
    const san = String(c.subjectaltname || "")
      .split(/,\s*/)
      .filter((x) => x.startsWith("DNS:"))
      .map((x) => x.slice(4).toLowerCase());
    return {
      protocol: socket.getProtocol?.() || null,
      subject: c.subject?.CN || null,
      issuer: [c.issuer?.O, c.issuer?.CN].filter(Boolean).join(" / ") || null,
      san,
      validFrom: c.valid_from || null,
      validTo: c.valid_to || null,
      trusted: socket.authorized === true,
      error: socket.authorizationError ? String(socket.authorizationError) : null,
    };
  } catch {
    return null;
  }
}

// Low-level request: never throws; returns { status, headers, body, error, ... }.
function httpRequest(
  urlStr,
  { method = "GET", headers = {}, body, timeout = 15000, maxBytes = 2 * 1024 * 1024, lookup, signal, ua } = {},
) {
  return new Promise((resolve) => {
    let url;
    try {
      url = new URL(urlStr);
    } catch {
      return resolve({ url: urlStr, status: 0, error: "invalid-url", body: Buffer.alloc(0), headers: {} });
    }
    const secure = url.protocol === "https:";
    const started = Date.now();
    let done = false,
      timer;
    const finish = (r) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ url: urlStr, ms: Date.now() - started, status: 0, headers: {}, body: Buffer.alloc(0), ...r });
    };
    const reqHeaders = {
      "user-agent": ua || DEFAULT_UA,
      accept: "*/*",
      "accept-encoding": "gzip, deflate, br",
      ...headers,
    };
    if (body !== undefined) reqHeaders["content-length"] = Buffer.byteLength(body);
    let req;
    try {
      req = (secure ? https : http).request(
        url,
        {
          method,
          headers: reqHeaders,
          agent: secure ? httpsAgent : httpAgent,
          rejectUnauthorized: false,
          lookup,
          signal,
          servername: secure && !net.isIP(url.hostname) ? url.hostname : undefined,
        },
        (res) => {
          const tls = secure ? certInfo(res.socket) : null;
          const chunks = [];
          let size = 0,
            truncated = false,
            decodeError = "";
          const encoding = String(res.headers["content-encoding"] || "").toLowerCase();
          let source = res;
          if (method !== "HEAD" && ["gzip", "x-gzip", "deflate", "br"].includes(encoding)) {
            const decoder =
              encoding === "br"
                ? zlib.createBrotliDecompress()
                : encoding === "deflate"
                  ? zlib.createInflate({ finishFlush: zlib.constants.Z_SYNC_FLUSH })
                  : zlib.createGunzip({ finishFlush: zlib.constants.Z_SYNC_FLUSH });
            decoder.on("error", (e) => {
              decodeError = e.message;
              end();
            });
            res.on("error", () => {});
            res.pipe(decoder);
            source = decoder;
          }
          const end = () =>
            finish({
              status: res.statusCode,
              statusText: res.statusMessage,
              headers: res.headers,
              rawHeaders: res.rawHeaders,
              body: Buffer.concat(chunks),
              truncated,
              tls,
              error: decodeError ? "decode: " + decodeError : "",
            });
          source.on("data", (c) => {
            size += c.length;
            if (size > maxBytes) {
              truncated = true;
              chunks.push(c.subarray(0, Math.max(0, c.length - (size - maxBytes))));
              res.destroy();
              source.destroy?.();
              end();
              return;
            }
            chunks.push(c);
          });
          source.on("end", end);
          source.on("error", end);
          source.on("close", end);
        },
      );
    } catch (e) {
      return finish({ error: e.code || e.message });
    }
    timer = setTimeout(() => req.destroy(Object.assign(Error("timeout"), { code: "ETIMEOUT" })), timeout);
    req.on("error", (e) => finish({ error: e.code || e.name || e.message }));
    if (body !== undefined) req.write(body);
    req.end();
  });
}

// Third-party API access (public passive sources). Retries transient failures; never throws.
async function external(url, { headers = {}, timeout = 45000, retries = 2, maxBytes = 120 * 1024 * 1024, signal, ua } = {}) {
  let last = { status: 0, text: "", error: "not attempted" };
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      signal?.throwIfAborted();
      const res = await fetch(url, {
        headers: { "user-agent": ua || DEFAULT_UA, accept: "*/*", ...headers },
        redirect: "follow",
        signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(timeout)]) : AbortSignal.timeout(timeout),
      });
      const chunks = [];
      let size = 0;
      for await (const chunk of res.body || []) {
        size += chunk.length;
        if (size > maxBytes) throw Error("response too large");
        chunks.push(Buffer.from(chunk));
      }
      const text = Buffer.concat(chunks).toString("utf8");
      last = { status: res.status, text, error: "" };
      if (res.status === 429 || res.status >= 500) throw Error("HTTP " + res.status);
      return last;
    } catch (e) {
      if (signal?.aborted) throw signal.reason || e;
      last = { ...last, error: e.name === "TimeoutError" ? "timeout" : e.message };
      if (attempt < retries) await sleep(2000 * (attempt + 1) ** 2, signal);
    }
  }
  return last;
}

// Scope-, rate- and budget-aware HTTP access to the target. All target traffic flows through here.
function createNet({ scope, signal, options, resolveAddrs }) {
  const limiter = new RateLimiter(options.rate);
  const perHost = new Map();
  const stats = { requests: 0, blocked: 0, errors: 0 };
  const semaphore = (host) => {
    let s = perHost.get(host);
    if (!s) perHost.set(host, (s = new Semaphore(options.perHost)));
    return s;
  };
  function lookup(hostname, opts, cb) {
    if (typeof opts === "function") [cb, opts] = [opts, {}];
    resolveAddrs(hostname)
      .then((addrs) => {
        const ok = addrs.filter((a) => options.allowPrivate || isPublicIP(a));
        if (!ok.length)
          return cb(Object.assign(Error("No public address for " + hostname), { code: "ENOPUBLIC" }));
        if (opts?.all) cb(null, ok.map((a) => ({ address: a, family: net.isIPv6(a) ? 6 : 4 })));
        else cb(null, ok[0], net.isIPv6(ok[0]) ? 6 : 4);
      })
      .catch((e) => cb(e));
  }
  async function req(url, opts = {}) {
    signal?.throwIfAborted();
    let u;
    try {
      u = new URL(url);
    } catch {
      return { url, status: 0, error: "invalid-url", body: Buffer.alloc(0), headers: {} };
    }
    if (!["http:", "https:"].includes(u.protocol) || !scope.inScope(u.hostname)) {
      stats.blocked++;
      return { url, status: 0, error: "out-of-scope", body: Buffer.alloc(0), headers: {} };
    }
    if (net.isIP(u.hostname) && !options.allowPrivate && !isPublicIP(u.hostname)) {
      stats.blocked++;
      return { url, status: 0, error: "non-public-address", body: Buffer.alloc(0), headers: {} };
    }
    if (stats.requests >= options.maxRequests) throw new BudgetError();
    const gate = semaphore(u.hostname);
    await gate.acquire();
    try {
      await limiter.take(signal);
      if (stats.requests >= options.maxRequests) throw new BudgetError();
      stats.requests++;
      const r = await httpRequest(url, { ...opts, headers: { ...(options.headers || {}), ...(opts.headers || {}) }, lookup, signal, ua: options.userAgent });
      if (r.error && !r.status) stats.errors++;
      return r;
    } finally {
      gate.release();
    }
  }
  // Follows redirects while each hop stays in scope. Records the chain; never leaves scope.
  async function follow(url, opts = {}, maxHops = 5) {
    const chain = [];
    let current = url,
      res;
    for (let hop = 0; hop <= maxHops; hop++) {
      res = await req(current, opts);
      const loc = res.headers?.location;
      if (!(res.status >= 300 && res.status < 400 && loc)) break;
      let next;
      try {
        next = new URL(loc, current).href;
      } catch {
        break;
      }
      chain.push({ url: current, status: res.status, location: next });
      if (!scope.inScope(new URL(next).hostname)) {
        res.offScopeRedirect = next;
        break;
      }
      current = next;
    }
    return { ...res, finalUrl: current, chain };
  }
  return { req, follow, lookup, stats, external: (u, o) => external(u, { ua: options.userAgent, signal, ...o }) };
}

module.exports = { httpRequest, external, createNet, DEFAULT_UA };
