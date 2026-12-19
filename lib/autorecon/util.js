const crypto = require("node:crypto");
const net = require("node:net");

const sha256 = (b) => crypto.createHash("sha256").update(b).digest("hex");

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason || Error("Aborted"));
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal.reason || Error("Aborted"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

class BudgetError extends Error {
  constructor(message = "Request budget reached") {
    super(message);
    this.budget = true;
  }
}

// Runs fn over items with bounded concurrency. Errors are passed to onError and never abort siblings,
// except budget exhaustion which stops scheduling new work.
async function pool(items, concurrency, fn, { signal, onError } = {}) {
  const results = new Array(items.length);
  let next = 0,
    stopped = false;
  async function worker() {
    while (!stopped && !signal?.aborted) {
      const i = next++;
      if (i >= items.length) return;
      try {
        results[i] = await fn(items[i], i);
      } catch (e) {
        if (e?.budget) stopped = true;
        if (signal?.aborted) return;
        onError?.(e, items[i], i);
      }
    }
  }
  await Promise.all(
    Array.from({ length: Math.min(Math.max(1, concurrency), items.length) }, worker),
  );
  return results;
}

class RateLimiter {
  constructor(perSecond) {
    this.interval = perSecond > 0 ? 1000 / perSecond : 0;
    this.next = 0;
  }
  async take(signal) {
    if (!this.interval) return;
    const now = Date.now(),
      at = Math.max(now, this.next);
    this.next = at + this.interval;
    if (at > now) await sleep(at - now, signal);
  }
}

class Semaphore {
  constructor(limit) {
    this.limit = limit;
    this.active = 0;
    this.queue = [];
  }
  async acquire() {
    if (this.active < this.limit) {
      this.active++;
      return;
    }
    await new Promise((resolve) => this.queue.push(resolve));
  }
  release() {
    const next = this.queue.shift();
    if (next) next();
    else this.active--;
  }
}

const V4_RESERVED = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
];
const v4int = (ip) => ip.split(".").reduce((a, o) => a * 256 + Number(o), 0);
function inCidr(ip, [base, bits]) {
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return ((v4int(ip) & mask) >>> 0) === ((v4int(base) & mask) >>> 0);
}
// Private, loopback, link-local and other non-routable addresses are never probed unless allowPrivate is set.
function isPublicIP(ip) {
  ip = String(ip || "").toLowerCase();
  if (net.isIPv4(ip)) return !V4_RESERVED.some((c) => inCidr(ip, c));
  if (net.isIPv6(ip)) {
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(ip);
    if (mapped) return isPublicIP(mapped[1]);
    if (ip === "::" || ip === "::1") return false;
    if (/^f[cd]/.test(ip) || /^fe[89ab]/.test(ip) || /^ff/.test(ip)) return false;
    if (ip.startsWith("2001:db8")) return false;
    return true;
  }
  return false;
}

const HOST_RE =
  /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/;
function normalizeHost(value) {
  let h = String(value ?? "")
    .trim()
    .toLowerCase()
    .replace(/^\*\./, "")
    .replace(/\.$/, "");
  if (!h || /[\s/@:?#]/.test(h)) return null;
  if (net.isIP(h)) return h;
  if (h === "localhost" || HOST_RE.test(h)) return h;
  return null;
}

const SECOND_LEVEL = new Set(
  "co.uk org.uk ac.uk gov.uk com.au net.au org.au co.nz co.jp co.in com.br com.mx com.ar com.cn com.hk com.sg com.tr com.tw co.za co.kr com.my com.ph com.pk com.ng com.eg".split(
    " ",
  ),
);
// Approximation of a registrable domain without shipping the Public Suffix List.
function registrable(host) {
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const last2 = parts.slice(-2).join(".");
  return SECOND_LEVEL.has(last2) ? parts.slice(-3).join(".") : last2;
}

function entropy(s) {
  const counts = new Map();
  for (const c of s) counts.set(c, (counts.get(c) || 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

const esc = (s) =>
  String(s ?? "").replace(
    /[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c],
  );

function mask(value, keep = 4) {
  const s = String(value);
  if (s.length <= keep * 2 + 2) return s.slice(0, 2) + "…";
  return s.slice(0, keep) + "…" + s.slice(-keep);
}

const fileSafe = (s) =>
  String(s)
    .replace(/[^a-zA-Z0-9._-]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 80) || "x";

// Programs often require an identifying header on all test traffic (e.g. "X-Bug-Bounty: handle").
const FORBIDDEN_HEADERS = new Set(["host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "expect", "accept-encoding"]);
function parseHeaderList(list) {
  const out = {};
  for (const raw of [].concat(list || [])) {
    const line = String(raw).trim();
    if (!line) continue;
    const i = line.indexOf(":");
    const name = line.slice(0, i).trim();
    const value = line.slice(i + 1).trim();
    if (i < 1 || !/^[A-Za-z0-9-]{1,64}$/.test(name)) throw Error(`Invalid header "${line.slice(0, 40)}": use Name: value`);
    if (FORBIDDEN_HEADERS.has(name.toLowerCase())) throw Error(`Header ${name} cannot be overridden`);
    if (!value || value.length > 512 || /[\r\n\0]/.test(value)) throw Error(`Invalid value for header ${name}`);
    out[name.toLowerCase()] = value;
  }
  return out;
}

module.exports = {
  parseHeaderList,
  sha256,
  sleep,
  pool,
  BudgetError,
  RateLimiter,
  Semaphore,
  isPublicIP,
  normalizeHost,
  registrable,
  entropy,
  esc,
  mask,
  fileSafe,
};
