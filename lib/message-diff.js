const crypto = require("node:crypto");
const { redact } = require("./evidence-files");
const hash = (x) =>
  crypto
    .createHash("sha256")
    .update(Buffer.isBuffer(x) ? x : String(x))
    .digest("hex");
function bodyInfo(message, normalizedHeaders) {
  let text = String(message.text ?? message.body ?? ""),
    bytes,
    representation = "bytes";
  const encoded =
    message.bodyBase64 !== undefined
      ? String(message.bodyBase64)
      : message.encoding === "base64"
        ? String(message.body || "")
        : null;
  const large =
    text.length > 1048576 || (encoded !== null && encoded.length > 1400000);
  if (encoded !== null && !large) {
    bytes = Buffer.from(encoded, "base64");
    if (!text || message.encoding === "base64") text = bytes.toString("utf8");
  }
  const unavailable =
    /^\[OMITTED:/.test(text) ||
    message.bodyUnavailable === true ||
    (encoded === null && !text && Number(message.size) > 0);
  if (encoded !== null && large) representation = "base64-text";
  const fingerprint = unavailable
    ? null
    : hash(encoded !== null && large ? encoded : bytes || text);
  const binary =
    (normalizedHeaders["content-type"] || []).some(
      (v) => !/(?:text|json|xml|javascript|graphql|form|yaml)/i.test(v),
    ) && encoded !== null;
  return {
    text: large || unavailable ? "" : text,
    large,
    unavailable,
    binary,
    representation,
    fingerprint,
    size:
      bytes?.length ??
      (encoded !== null
        ? Number(message.size) || Math.floor((encoded.length * 3) / 4)
        : Number(message.size) || Buffer.byteLength(text)),
  };
}
function parseMessage(value) {
  if (typeof value !== "string" && !(value && typeof value.raw === "string"))
    return value || {};
  const text = typeof value === "string" ? value : value.raw;
  if (text.length > 1048576) throw Error("Pasted message exceeds 1 MiB");
  const split = text.search(/\r?\n\r?\n/),
    head = split < 0 ? text : text.slice(0, split),
    body = split < 0 ? "" : text.slice(split).replace(/^\r?\n\r?\n/, ""),
    lines = head.split(/\r?\n/),
    first = lines.shift() || "",
    list = lines
      .filter((l) => l.includes(":"))
      .map((line) => ({
        name: line.slice(0, line.indexOf(":")).trim(),
        value: line.slice(line.indexOf(":") + 1).trim(),
      }));
  const status = /^HTTP\/[\d.]+\s+(\d{3})/.exec(first);
  if (status) return { status: Number(status[1]), headers: list, text: body };
  const request = /^([A-Z]+)\s+(\S+)(?:\s+HTTP\/[\d.]+)?$/.exec(first);
  if (request)
    return { method: request[1], url: request[2], headers: list, body };
  return { text };
}
function headers(value) {
  if (typeof value === "string") {
    try {
      value = JSON.parse(value);
    } catch {
      value = Object.fromEntries(
        value
          .split(/\r?\n/)
          .filter((l) => l.includes(":"))
          .map((l) => [
            l.slice(0, l.indexOf(":")),
            l.slice(l.indexOf(":") + 1).trim(),
          ]),
      );
    }
  }
  const out = {};
  for (const [k, v] of Array.isArray(value)
    ? value.map((h) => [h.name, h.value])
    : Object.entries(value || {})) {
    const key = String(k).toLowerCase();
    (out[key] ||= []).push(String(v));
  }
  for (const key in out) out[key].sort();
  return out;
}
function jsonChanges(left, right, limit = 300) {
  const changes = [];
  function visit(a, b, path, depth) {
    if (changes.length >= limit || depth > 12) return;
    if (JSON.stringify(a) === JSON.stringify(b)) return;
    if (
      a &&
      b &&
      typeof a === "object" &&
      typeof b === "object" &&
      Array.isArray(a) === Array.isArray(b)
    ) {
      for (const k of [
        ...new Set([...Object.keys(a), ...Object.keys(b)]),
      ].sort())
        visit(
          a[k],
          b[k],
          path + "/" + k.replace(/~/g, "~0").replace(/\//g, "~1"),
          depth + 1,
        );
    } else
      changes.push({
        path: path || "/",
        change:
          a === undefined ? "added" : b === undefined ? "removed" : "changed",
        before: a,
        after: b,
      });
  }
  visit(left, right, "", 0);
  return { changes, truncated: changes.length >= limit };
}
function lineChanges(a, b) {
  const left = a.slice(0, 1000),
    right = b.slice(0, 1000),
    width = right.length + 1,
    matrix = new Uint16Array((left.length + 1) * width);
  for (let i = left.length - 1; i >= 0; i--)
    for (let j = right.length - 1; j >= 0; j--)
      matrix[i * width + j] =
        left[i] === right[j]
          ? matrix[(i + 1) * width + j + 1] + 1
          : Math.max(matrix[(i + 1) * width + j], matrix[i * width + j + 1]);
  const changes = [];
  let i = 0,
    j = 0;
  while ((i < left.length || j < right.length) && changes.length < 200) {
    if (i < left.length && j < right.length && left[i] === right[j]) {
      i++;
      j++;
      continue;
    }
    const before = [],
      after = [],
      startI = i,
      startJ = j;
    while (
      (i < left.length || j < right.length) &&
      !(i < left.length && j < right.length && left[i] === right[j])
    ) {
      if (
        j >= right.length ||
        (i < left.length &&
          matrix[(i + 1) * width + j] >= matrix[i * width + j + 1])
      )
        before.push(left[i++]);
      else after.push(right[j++]);
    }
    changes.push({
      line: startI + 1,
      leftLine: startI + 1,
      rightLine: startJ + 1,
      change:
        before.length && after.length
          ? "changed"
          : before.length
            ? "removed"
            : "added",
      before: before.join("\n"),
      after: after.join("\n"),
    });
  }
  return changes;
}
function compareMessages(left = {}, right = {}, options = {}) {
  left = parseMessage(left);
  right = parseMessage(right);
  const a = left.response || left,
    b = right.response || right,
    ah = headers(a.headers || a.responseHeaders),
    bh = headers(b.headers || b.responseHeaders),
    ignore = new Set((options.ignoreHeaders || []).map((k) => k.toLowerCase()));
  const headerDiff = { added: [], removed: [], changed: [] };
  for (const name of [
    ...new Set([...Object.keys(ah), ...Object.keys(bh)]),
  ].sort()) {
    if (ignore.has(name)) continue;
    if (JSON.stringify(ah[name]) === JSON.stringify(bh[name])) continue;
    const entry = {
      name,
      before: redact({ [name]: ah[name] })[name],
      after: redact({ [name]: bh[name] })[name],
    };
    headerDiff[!ah[name] ? "added" : !bh[name] ? "removed" : "changed"].push(
      entry,
    );
  }
  const infoA = bodyInfo(a, ah),
    infoB = bodyInfo(b, bh),
    bodyA = infoA.text,
    bodyB = infoB.text,
    omitted =
      infoA.large ||
      infoB.large ||
      infoA.unavailable ||
      infoB.unavailable ||
      infoA.binary ||
      infoB.binary;
  let structure = null;
  try {
    if (!omitted)
      structure = jsonChanges(
        JSON.parse(redact(bodyA)),
        JSON.parse(redact(bodyB)),
      );
  } catch {}
  const linesA = redact(bodyA).split(/\r?\n/),
    linesB = redact(bodyB).split(/\r?\n/),
    lines = structure || omitted ? [] : lineChanges(linesA, linesB);
  return {
    status: {
      before: a.status ?? null,
      after: b.status ?? null,
      changed: a.status !== b.status,
    },
    timing: {
      before: Number(a.duration) || 0,
      after: Number(b.duration) || 0,
      delta: (Number(b.duration) || 0) - (Number(a.duration) || 0),
    },
    headers: headerDiff,
    body: {
      equal:
        infoA.unavailable ||
        infoB.unavailable ||
        infoA.representation !== infoB.representation
          ? null
          : infoA.fingerprint === infoB.fingerprint,
      beforeBytes: infoA.size,
      afterBytes: infoB.size,
      beforeHash: infoA.fingerprint,
      afterHash: infoB.fingerprint,
      hashRepresentations: {
        before: infoA.representation,
        after: infoB.representation,
      },
      omitted,
      json: structure,
      lines: structure ? undefined : lines,
      coverage:
        "JSON: 300 changed paths / depth 12; LCS text: first 1,000 lines, 200 hunks. Over-1-MiB and binary bodies use identity metadata only; unavailable previews have unknown equality. Values are heuristically masked.",
    },
    request: {
      method: {
        before: left.request?.method || a.method,
        after: right.request?.method || b.method,
      },
      url: {
        before: redact(left.request?.url || a.url || ""),
        after: redact(right.request?.url || b.url || ""),
      },
    },
    note: "Timing and content differences are observations, not vulnerability verdicts; masking can hide sensitive-field differences.",
  };
}
module.exports = {
  compareMessages,
  headers,
  jsonChanges,
  parseMessage,
  lineChanges,
};
