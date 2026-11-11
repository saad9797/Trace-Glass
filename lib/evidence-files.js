const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const sensitive =
  /authorization|cookie|password|passwd|secret|token|api[-_]?key|session|credential|private[-_]?key/i;
function redact(value, key = "") {
  if (sensitive.test(key)) return "[REDACTED]";
  if (Array.isArray(value)) return value.map((x) => redact(x));
  if (
    value &&
    typeof value === "object" &&
    typeof value.name === "string" &&
    "value" in value &&
    sensitive.test(value.name)
  )
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [
        k,
        k === "value" ? "[REDACTED]" : redact(v, k),
      ]),
    );
  if (value && typeof value === "object")
    return Object.fromEntries(
      Object.entries(value).map(([k, v]) => [k, redact(v, k)]),
    );
  if (typeof value === "string") {
    let s = value
      .replace(
        /^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key):)[^\r\n]*/gim,
        "$1 [REDACTED]",
      )
      .replace(/\b(Bearer|Basic)\s+[^\s"<>]+/gi, "$1 [REDACTED]")
      .replace(
        /([?&](?:[^=&\s]*(?:token|secret|password|key|session|code)[^=&\s]*)=)[^&#\s]*/gi,
        "$1[REDACTED]",
      )
      .replace(
        /((?:password|passwd|secret|access_token|refresh_token|api_key)\s*[=:]\s*)[^\s,;]+/gi,
        "$1[REDACTED]",
      );
    try {
      const parsed = JSON.parse(s);
      if (parsed && typeof parsed === "object")
        s = JSON.stringify(redact(parsed));
    } catch {}
    return s;
  }
  return value;
}
function safePath(root, relative) {
  const base = path.resolve(root),
    dest = path.resolve(base, relative);
  if (!dest.startsWith(base + path.sep))
    throw Error("Path leaves target directory");
  if (String(relative).includes("\\") && path.sep !== "\\")
    throw Error("Backslash paths are not portable");
  let current = base;
  for (const part of path.relative(base, dest).split(path.sep)) {
    current = path.join(current, part);
    if (fs.existsSync(current) && fs.lstatSync(current).isSymbolicLink())
      throw Error("Symbolic links are not permitted in target workspaces");
  }
  if (fs.existsSync(base) && fs.lstatSync(base).isSymbolicLink())
    throw Error("Target root cannot be a symbolic link");
  return dest;
}
function atomic(root, relative, value) {
  const dest = safePath(root, relative);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = dest + "." + crypto.randomUUID() + ".tmp";
  try {
    fs.writeFileSync(
      tmp,
      typeof value === "string" ? value : JSON.stringify(value, null, 2) + "\n",
      { mode: 0o600 },
    );
    fs.renameSync(tmp, dest);
  } finally {
    if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
  }
  return dest;
}
function slug(value) {
  return (
    String(value)
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-|-$/g, "")
      .slice(0, 60) || "target"
  );
}
module.exports = { redact, atomic, safePath, slug };
