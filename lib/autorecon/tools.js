const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { runProcess } = require("../tool-manager");

// Optional passive helpers. Everything works without them; when present they add sources that
// use the operator's own provider keys (for example subfinder's provider-config.yaml).
function locate(name) {
  const env = process.env[name.toUpperCase().replace(/-/g, "_") + "_PATH"];
  if (env && path.isAbsolute(env) && fs.existsSync(env)) return env;
  const exe = name + (process.platform === "win32" ? ".exe" : "");
  const roots = [
    path.resolve("tools"),
    path.join(os.homedir(), "go", "bin"),
    ...(process.env.PATH || "").split(path.delimiter),
  ];
  for (const root of roots) {
    const candidate = path.join(root, exe);
    try {
      if (root && fs.statSync(candidate).isFile()) return candidate;
    } catch {}
  }
  return null;
}

async function runTool(name, args, { signal, timeout = 600000, input = "", maxBytes = 64 * 1024 * 1024 } = {}) {
  const binary = locate(name);
  if (!binary) return { installed: false, lines: [] };
  const lines = [];
  let error = "";
  try {
    await runProcess(binary, args, {
      signal,
      timeout,
      input,
      maxBytes,
      onLine: (line) => {
        if (lines.length < 2_000_000) lines.push(line);
      },
    });
  } catch (e) {
    error = e.message;
    if (signal?.aborted) throw e;
  }
  return { installed: true, binary, lines, error };
}

module.exports = { locate, runTool };
