#!/usr/bin/env node
const fs = require("node:fs");
const readline = require("node:readline");
const { runAutoRecon } = require("../lib/autorecon");

const HELP = `Traceglass Auto Recon — one command from domain to a browsable ZIP.

Usage: npm run recon -- <domain> [more domains] [options]

  --authorized          Confirm you may actively test this target. Enables HTTP probing, crawling,
                        JavaScript analysis, exposure checks, cloud checks and screenshots.
                        Without it (and without a TTY to confirm) only passive stages run.
  --profile <name>      passive | standard (default) | deep (adds DNS brute force, more ports, bigger limits)
  --scope <file>        Paste the program's scope/policy into a file. Scope-In/Scope-Out rules are enforced.
  --exclude <a,b>       Hosts to never touch (subdomains are excluded too)
  --roots <a,b>         Additional root domains to enumerate
  --out <dir>           Output directory (default data/autorecon)
  --rate <n>            Max HTTP requests per second to the target
  --max-minutes <n>     Stop after n minutes and still write the archive
  --no-screenshots      Skip screenshots
  --no-cloud            Skip cloud storage checks entirely
  --no-bucket-guess     Only check cloud storage referenced by the target
  --hosts <file>        Known hosts (one per line) from other tools; added alongside discovered hosts
  --no-passive          Do not query public sources or archives (use with --hosts)
  --apk <file>          Also scan an APK/IPA for URLs, endpoints and secrets
  --resume <dir>        Continue an interrupted run directory
  --allow-private       Allow private/loopback addresses (labs only)
  --header "Name: value" Send this header on every request to the target (repeatable). Use it when the program
                        requires an identifying header, e.g. --header "X-Bug-Bounty: yourhandle"
  --user-agent <ua>     Override the User-Agent sent to the target
  --force               Ignore a policy that appears to prohibit automation (you take responsibility)

Optional provider keys (environment): SECURITYTRAILS_API_KEY, VIRUSTOTAL_API_KEY, SHODAN_API_KEY, URLSCAN_API_KEY.
Optional tools used when installed: subfinder, amass, assetfinder, gau, waybackurls.
`;

function parse(argv) {
  const out = { roots: [], flags: {} };
  const valued = new Set(["header", "user-agent", "profile", "scope", "exclude", "roots", "out", "rate", "max-minutes", "apk", "resume", "dns", "hosts"]);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-h" || a === "--help") out.flags.help = true;
    else if (a.startsWith("--")) {
      const name = a.slice(2);
      if (name === "header") (out.flags.header ||= []).push(argv[++i]);
      else if (valued.has(name)) out.flags[name] = argv[++i];
      else out.flags[name] = true;
    } else out.roots.push(a);
  }
  return out;
}

const ask = (q) =>
  new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    rl.question(q, (a) => {
      rl.close();
      resolve(a);
    });
  });

(async () => {
  const { roots, flags } = parse(process.argv.slice(2));
  if (flags.help || (!roots.length && !flags.scope && !flags.resume)) {
    process.stdout.write(HELP);
    process.exit(flags.help ? 0 : 1);
  }
  let authorized = flags.authorized === true;
  const profile = flags.profile || "standard";
  if (!authorized && profile !== "passive" && process.stdin.isTTY) {
    process.stderr.write(
      `\nActive recon sends HTTP requests to the target's hosts (probing, crawling, path checks, screenshots).\nOnly continue if you are authorised to test: ${roots.join(", ") || "the scope file targets"}.\n`,
    );
    authorized = /^y(es)?$/i.test((await ask("Do you have permission to actively test this target? [y/N] ")).trim());
    if (!authorized) process.stderr.write("Continuing with passive stages only.\n");
  } else if (!authorized && profile !== "passive") process.stderr.write("No --authorized flag: running passive stages only.\n");

  const controller = new AbortController();
  let interrupts = 0;
  process.on("SIGINT", () => {
    if (++interrupts > 1) process.exit(130);
    process.stderr.write("\nStopping after the current step; the archive will still be written. Press Ctrl+C again to force quit.\n");
    controller.abort(Error("Interrupted by operator"));
  });

  const list = (v) => (v ? String(v).split(/[\s,]+/).filter(Boolean) : []);
  const result = await runAutoRecon(
    {
      roots: [...roots, ...list(flags.roots)],
      profile,
      authorized,
      scopeText: flags.scope ? fs.readFileSync(flags.scope, "utf8") : "",
      exclude: list(flags.exclude),
      outDir: flags.out,
      rate: flags.rate ? Number(flags.rate) : undefined,
      maxMinutes: flags["max-minutes"] ? Number(flags["max-minutes"]) : undefined,
      screenshots: flags["no-screenshots"] ? false : undefined,
      skipCloud: flags["no-cloud"] === true,
      bucketGuess: flags["no-bucket-guess"] ? 0 : undefined,
      apk: flags.apk,
      hostsList: flags.hosts ? fs.readFileSync(flags.hosts, "utf8").split(/\r?\n/).map((x) => x.trim()).filter(Boolean) : undefined,
      noPassive: flags["no-passive"] === true,
      resumeDir: flags.resume,
      allowPrivate: flags["allow-private"] === true,
      force: flags.force === true,
      headers: flags.header,
      userAgent: flags["user-agent"],
      dnsServers: flags.dns ? list(flags.dns) : undefined,
    },
    { signal: controller.signal, onLog: (line) => process.stderr.write(line + "\n") },
  );
  process.stdout.write(
    `\nDone${result.aborted ? " (stopped early: " + result.reason + ")" : ""}.\n` +
      `  Hosts: ${result.counts.hosts} (${result.counts.live} live)   URLs: ${result.counts.urls}   Findings: ${result.counts.findings} (${result.counts.high} high)\n` +
      `  Top targets:\n${result.top.map((t) => `    ${String(t.score).padStart(3)}  ${t.tier.padEnd(8)} ${t.host}`).join("\n")}\n\n` +
      `  Archive : ${result.zip}\n  Folder  : ${result.dir}\n  Start with 00-START-HERE.md\n`,
  );
})().catch((e) => {
  process.stderr.write("Error: " + e.message + "\n");
  process.exit(1);
});
