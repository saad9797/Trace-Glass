const fs = require("node:fs");
const path = require("node:path");
const os = require("node:os");
const { spawn } = require("node:child_process");
const { redact } = require("./evidence-files");
const TOOLS = {
  subfinder: {
    version: ["-version"],
    mode: "passive",
    install:
      "go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
  },
  httpx: {
    version: ["-version"],
    mode: "active",
    install: "go install github.com/projectdiscovery/httpx/cmd/httpx@latest",
  },
  ffuf: {
    version: ["-V"],
    mode: "active",
    install: "go install github.com/ffuf/ffuf/v2@latest",
  },
  subzy: {
    version: ["version"],
    mode: "active",
    install: "go install github.com/PentestPad/subzy@latest",
  },
  katana: {
    version: ["-version"],
    mode: "active",
    install: "go install github.com/projectdiscovery/katana/cmd/katana@latest",
  },
  gau: {
    version: ["--version"],
    mode: "passive",
    install: "go install github.com/lc/gau/v2/cmd/gau@latest",
  },
  nuclei: {
    version: ["-version"],
    mode: "active, optional",
    install:
      "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
  },
  dnsx: {
    version: ["-version"],
    mode: "DNS, optional",
    install: "go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
  },
  assetfinder: {
    version: ["-h"],
    mode: "passive, optional",
    install: "go install github.com/tomnomnom/assetfinder@latest",
  },
  amass: {
    version: ["-version"],
    mode: "optional",
    install: "https://github.com/owasp-amass/amass",
  },
  naabu: {
    version: ["-version"],
    mode: "active, optional",
    install: "go install github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
  },
  arjun: {
    version: ["--help"],
    mode: "active, optional",
    install: "https://github.com/s0md3v/Arjun",
  },
  gowitness: {
    version: ["version"],
    mode: "active, optional",
    install: "go install github.com/sensepost/gowitness@latest",
  },
  "interactsh-client": {
    version: ["-version"],
    mode: "self-hosted OOB, optional",
    install:
      "go install github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest",
  },
  puredns: {
    version: ["--version"],
    mode: "DNS, optional",
    install: "go install github.com/d3mondev/puredns/v2@latest",
  },
};
function findBinary(name, configured = {}) {
  if (!TOOLS[name]) throw Error("Unknown tool");
  const envName = name.toUpperCase().replace(/-/g, "_") + "_PATH";
  const explicit = configured[name] || process.env[envName];
  if (explicit) {
    if (!path.isAbsolute(explicit))
      throw Error("Tool override must be an absolute executable path");
    return explicit;
  }
  const executable = name + (process.platform === "win32" ? ".exe" : "");
  const roots = [
    path.resolve("tools"),
    path.join(os.homedir(), "go", "bin"),
    ...(process.env.PATH || "").split(path.delimiter),
  ];
  return (
    roots.map((p) => path.join(p, executable)).find((p) => fs.existsSync(p)) ||
    executable
  );
}
function terminate(child) {
  if (!child.pid) return;
  if (process.platform === "win32") {
    const killer = spawn("taskkill", ["/PID", String(child.pid), "/T", "/F"], {
      shell: false,
      windowsHide: true,
      stdio: "ignore",
    });
    killer.on("error", () => child.kill());
  } else {
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {
      child.kill("SIGKILL");
    }
  }
}
function runProcess(
  binary,
  args,
  {
    cwd,
    signal,
    timeout = 60000,
    maxBytes = 8 * 1024 * 1024,
    onLine = () => {},
    input = "",
    env = {},
  } = {},
) {
  if (!Array.isArray(args) || args.some((x) => typeof x !== "string"))
    throw Error("Arguments must be a string array");
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason || Error("Cancelled"));
    const child = spawn(binary, args, {
      cwd,
      shell: false,
      windowsHide: true,
      detached: process.platform !== "win32",
      env: { ...process.env, ...env },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "",
      stderr = "",
      buffer = "",
      size = 0,
      error;
    const stop = (reason) => {
      error = reason;
      terminate(child);
    };
    const cancel = () => stop(signal.reason || Error("Cancelled"));
    const timer = setTimeout(
      () => stop(Error("Tool time limit exceeded")),
      timeout,
    );
    signal?.addEventListener("abort", cancel, { once: true });
    function finish() {
      clearTimeout(timer);
      signal?.removeEventListener("abort", cancel);
    }
    child.stdout.on("data", (b) => {
      size += b.length;
      if (size > maxBytes) {
        stop(Error("Tool output limit exceeded"));
        return;
      }
      const s = b.toString("utf8");
      stdout += s;
      buffer += s;
      let pos;
      while ((pos = buffer.indexOf("\n")) !== -1) {
        const line = buffer.slice(0, pos).replace(/\r$/, "");
        buffer = buffer.slice(pos + 1);
        try {
          onLine(line);
        } catch (e) {
          stop(e);
        }
      }
    });
    child.stderr.on("data", (b) => {
      size += b.length;
      if (size > maxBytes) {
        stop(Error("Tool output limit exceeded"));
        return;
      }
      stderr += b.toString("utf8");
    });
    child.on("error", (e) => {
      finish();
      reject(e);
    });
    child.on("close", (code) => {
      finish();
      if (buffer)
        try {
          onLine(buffer);
        } catch (e) {
          error = e;
        }
      if (error) return reject(error);
      if (code !== 0)
        return reject(
          Error("Tool exited " + code + ": " + redact(stderr).slice(-1000)),
        );
      resolve({ stdout, stderr, code });
    });
    child.stdin.on("error", () => {});
    child.stdin.end(input);
  });
}
class ToolManager {
  constructor(config = {}) {
    this.config = config;
    this.status = [];
  }
  async detect() {
    const names = Object.keys(TOOLS),
      result = [];
    for (let i = 0; i < names.length; i += 4)
      await Promise.all(
        names.slice(i, i + 4).map(async (name) => {
          let binary;
          try {
            binary = findBinary(name, this.config.paths);
            const r = await runProcess(binary, TOOLS[name].version, {
              timeout: 4000,
              maxBytes: 128 * 1024,
            });
            const text = (r.stdout + "\n" + r.stderr).replace(
              /\x1b\[[0-9;]*m/g,
              "",
            );
            result.push({
              name,
              path: binary,
              installed: true,
              version:
                text
                  .split("\n")
                  .find((l) => /version|\bv\d+\.\d+/i.test(l))
                  ?.trim()
                  .slice(0, 160) || "Present; version not advertised",
              ...TOOLS[name],
            });
          } catch (e) {
            result.push({
              name,
              path: binary,
              installed: false,
              version: null,
              error: redact(e.message).slice(0, 250),
              ...TOOLS[name],
            });
          }
        }),
      );
    this.status = result.sort((a, b) => a.name.localeCompare(b.name));
    return this.status;
  }
  binary(name) {
    return findBinary(name, this.config.paths);
  }
}
module.exports = { TOOLS, ToolManager, findBinary, runProcess, terminate };
