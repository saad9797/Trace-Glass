<h1 align="center">
Traceglass
</h1>

<p align="center">
  <a href="#about">About</a> •
  <a href="#what-you-get">What You Get</a> •
  <a href="#download-and-install">Download &amp; Install</a> •
  <a href="#getting-started">Getting Started</a> •
  <a href="#workflows">Workflows</a> •
  <a href="#understanding-the-results">Results</a> •
  <a href="#safety-and-scope">Safety</a> •
  <a href="#troubleshooting">Troubleshooting</a> •
  <a href="#frequently-asked-questions">FAQ</a>
</p>

<p align="center">
  <img alt="License GPL-3.0" src="https://img.shields.io/badge/license-GPL--3.0-blue">
  <img alt="Node 22.19+" src="https://img.shields.io/badge/node-%E2%89%A5%2022.19-339933">
  <img alt="Windows, macOS, Linux" src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey">
  <img alt="No API key required" src="https://img.shields.io/badge/API%20key-not%20required-success">
</p>

<p align="center"><b>Type a domain. Get a ZIP that tells you where to start hunting.</b></p>

<p align="center">Traceglass is a local, open-source workspace for web security research. Its <em>Auto Recon</em> turns a root domain into a browsable archive of subdomains, live hosts, screenshots, URLs, JavaScript findings, exposed APIs, cloud misconfigurations and a ranked priority list. Around it sits a browser capture tool with Repeater, interception and evidence packages, so the same app covers recon and manual testing.</p>

<div align="center"><img src="docs/images/auto-recon.png" alt="The Auto Recon tab: one domain field, optional scope, one authorization checkbox and a Run button" width="760"></div>

## About

Recon is repetitive: enumerate subdomains, drop the dead ones, probe what is alive, crawl, read the JavaScript, check for exposed specs and buckets, then decide what is worth your limited time. Traceglass does that chain for you, honestly and locally, and hands you the result in a form you can open and read.

- **One action.** A domain and a checkbox. The result is a single ZIP with a `00-START-HERE.md` that says what to open first.
- **A ranked list, not a pile of data.** Hosts are scored from their names, stack, what their landing page reveals (login forms, debug pages, expired certificates and more), crawled paths and findings, and every score shows its reasons.
- **Local and private.** Everything stays on your machine in `data/`. No account, no cloud, no AI service, no API key required.
- **Safe by default.** Active steps need explicit authorization, scope is enforced per hostname, internal addresses are never contacted, and only read-only requests are sent.
- **Honest.** Findings are leads with evidence, not confirmed vulnerabilities. Every source that failed or returned nothing is listed in the report instead of being silently skipped.

Traceglass is built for bug bounty hunters and security engineers who test systems they are authorized to test. Read [Safety and scope](#safety-and-scope) before your first run.

## What You Get

| Area | What it does | Guide |
| --- | --- | --- |
| **Auto Recon** | Domain to ZIP in one step: passive subdomains, history, DNS, HTTP probing, crawl, exposure and API checks, JavaScript analysis, takeover and cloud-storage checks, prioritisation, screenshots. Runs from the app or the command line. | [docs/AUTORECON.md](docs/AUTORECON.md) |
| **Browser capture** | A dedicated Chromium records every request and response: searchable history, JavaScript library, technology detection, JSON/HAR export. | [docs/REFERENCE.md](docs/REFERENCE.md) |
| **Intercept and Repeater** | Hold, edit, forward or drop requests; resend with history, diffing and cancellation. | [docs/REFERENCE.md](docs/REFERENCE.md) |
| **Program workspaces** | Keep a program's verbatim rules, reviewed scope and limits; managed recon pipeline stays inside them. | [docs/PROGRAM_WORKSPACES.md](docs/PROGRAM_WORKSPACES.md) |
| **Advanced tools** | Self-hosted out-of-band callbacks, HTTP/2 race tests, WebSocket and GraphQL editing, response diffs, API inference, report exports. | [docs/PROGRAM_WORKSPACES.md](docs/PROGRAM_WORKSPACES.md#continuation-oob-races-protocols-and-submission-reports) |
| **Handoff package** | One traceable ZIP of assets, endpoints, JavaScript findings, auth map and diffs from your collected evidence. | [docs/REFERENCE.md](docs/REFERENCE.md#consolidated-handoff-package) |

## Download and Install

You need **Node.js 22.19 or newer** and npm. Git is optional (it enables repository imports). Windows, macOS and Linux share the same Node entry point.

1. Clone the repository, or download and extract the source ZIP.
2. Open a terminal in the project folder.
3. Run:

```sh
npm ci
npm run setup:browser
npm run doctor
npm start
```

4. Open **http://127.0.0.1:4310**.

`npm run doctor` checks your installation and prints repair hints; it never launches a browser or touches a target.

### Windows

Use PowerShell or Command Prompt with the commands above (use `npm.cmd` if script policy blocks `npm.ps1`). After the first setup you can start the app by double-clicking `start.bat`.

### macOS

The commands above work as written. Install Node 22 with your preferred method (for example `brew install node@22`).

### Linux

Install the browser's system libraries once with `npx playwright install --with-deps chromium` instead of `npm run setup:browser`.

If the native SQLite module has no prebuilt binary for your Node and OS, npm needs a C++ build toolchain.

### Optional tools

Everything works without these; Auto Recon uses them for extra coverage when it finds them.

- **subfinder, amass, assetfinder, gau, waybackurls** — extra passive subdomain and URL sources. Found in `./tools`, `~/go/bin` or `PATH`; override with `SUBFINDER_PATH` and the like.
- **Provider keys** — `SECURITYTRAILS_API_KEY`, `VIRUSTOTAL_API_KEY`, `SHODAN_API_KEY`, `URLSCAN_API_KEY` in your shell environment add more passive data.
- **ProjectDiscovery httpx** — only for the explicit technology probe in the capture tool. On Windows `npm run setup:httpx` downloads and checksum-verifies it; elsewhere install it yourself or set `HTTPX_PATH`.

### Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `4310` | Loopback port; `0` picks a free one |
| `TRACEGLASS_DB` | `data/capture.sqlite` | SQLite path (its folder must exist) |
| `HTTPX_PATH` | bundled binary or `PATH` | Optional ProjectDiscovery executable |

Set variables in your shell (`.env` files are not loaded). PowerShell: `$env:PORT='4311'; npm.cmd start`. Bash: `PORT=4311 npm start`. The server always binds to `127.0.0.1`.

## Getting Started

### Option 1: Run Auto Recon (fastest way to value)

**In the app:** open the **Auto Recon** tab, enter the domain, tick *I am authorized to test this target*, press **Run Auto Recon**. Progress and a live log appear on the page; the ZIP link shows up when it finishes.

**From the command line:**

```sh
npm run recon -- target.com --authorized
```

Then open the ZIP (or the folder next to it in `data/autorecon/`) and start with **`00-START-HERE.md`**.

Useful additions, all optional:

```sh
# enforce the program's rules: paste its scope/policy text into a file
npm run recon -- target.com --authorized --scope scope.md

# programs that require an identifying header on test traffic
npm run recon -- target.com --authorized --header "X-Bug-Bounty: yourhandle"

# never touch these hosts, cap the runtime, lower the request rate
npm run recon -- target.com --authorized --exclude admin.target.com --max-minutes 90 --rate 5

# bigger sweep with DNS brute force
npm run recon -- target.com --authorized --profile deep

# public sources and DNS only, no HTTP requests to the target (the default without --authorized)
npm run recon -- target.com --profile passive
```

`npm run recon -- --help` lists every option. Press Ctrl+C at any time: Auto Recon finishes the current step and still writes the ZIP. `--resume <folder>` continues an interrupted run.

### Option 2: Capture and test a web application

1. Create a capture session.
2. Enter a URL you own or are authorized to inspect, choose Chromium and launch the dedicated browser.
3. Browse the application. Select a request to inspect it; filter and search the history.
4. Send interesting requests to **Repeater** to edit and resend, or turn on **Intercept** to hold requests before they leave.
5. Export JSON/HAR, or build a **Handoff Package** from what you collected.

### Option 3: Try it on a local demo

Run `npm run demo` in a second terminal to start a synthetic target on loopback and point the capture tool at it. `npm run demo:advanced` and `npm run oob:server` provide fixtures for the advanced tools. Example outputs are in [docs/examples/](docs/examples/local-demo/README.md); they are synthetic, not real findings.

## Workflows

### Auto Recon

Auto Recon runs these stages in order. Active stages are skipped unless you authorized the run; a failed source or stage is recorded and the run continues.

| # | Stage | What happens |
| --- | --- | --- |
| 1 | Passive subdomains | Certificate logs, passive DNS and URL indexes (crt.sh, CertSpotter, HackerTarget, RapidDNS, urlscan, plus subfinder/amass/assetfinder and keyed providers if available). Related root domains are suggested from certificates. |
| 2 | Archive history | Historical URLs from the Wayback Machine and Common Crawl (and gau/waybackurls if installed). |
| 3 | DNS resolve | Drops dead names, follows CNAME chains, detects wildcard DNS, records NS/MX/TXT/CAA. |
| 4 | Brute force *(deep)* | Built-in wordlist and permutations of names found so far. |
| 5 | HTTP probe | Status, title, server, technologies, CDN/WAF, redirects, TLS certificate (its names feed discovery). |
| 6 | Crawl | robots.txt, sitemaps, bounded same-scope crawl, forms, scripts. Logout and delete-style paths are skipped. |
| 7 | Exposure and API | `.git`, `.env`, actuator, phpinfo, Swagger/OpenAPI, GraphQL (read-only introspection) and similar, each validated by content and a soft-404 baseline. |
| 8 | JavaScript | Endpoints and call methods, hosts, keywords (graphql, admin, internal, `/v2/`), secrets, bucket names, source maps. |
| 9 | Expansion | New hosts found in certificates, redirects, links and JavaScript go through steps 3 to 8 again, up to two rounds. |
| 10 | Takeover and cloud | Dangling CNAMEs matched to service fingerprints; S3/GCS/Azure/Firebase buckets named in the target's code or guessed from its name. |
| 11 | Prioritise | Scores every host and explains why. |
| 12 | Screenshots | Headless Chromium captures of the top-ranked live hosts. |

An optional `--apk app.apk` adds a static string scan of an Android or iOS app for URLs, API paths, secrets and buckets.

### Capture and manual testing

Capture → inspect → Repeater or Intercept → compare → export. Use the Race Test and Advanced tools tabs for concurrency, callback, WebSocket and GraphQL work. Full behaviour and limits are in [docs/REFERENCE.md](docs/REFERENCE.md).

### Program-scoped hunting

Open **Recon & scope**, create a program workspace, paste the program's verbatim rules, review the parsed scope and choose limits. The managed recon pipeline and replay helpers then stay inside it. Details: [docs/PROGRAM_WORKSPACES.md](docs/PROGRAM_WORKSPACES.md).

## Understanding the Results

An Auto Recon archive looks like this:

```text
target.com-20260101-120000/
  00-START-HERE.md     summary, counts, top targets, what to open next
  01-priority/         ranked hosts with reasons and next steps, all findings
  02-subdomains/       all hosts, live hosts, DNS records, wildcard and related roots
  03-http/             probe table (CSV/JSON), saved page snapshots
  04-screenshots/      images and an index.html gallery you can filter
  05-urls/             all, archived, crawled, parameters, interesting, forms, site files
  06-javascript/       files, endpoints, secrets.json, source maps, cloud references
  07-api/              OpenAPI/Swagger specs, GraphQL schema, endpoint inventory
  08-cloud/            bucket results and takeover candidates
  09-mobile/           APK/IPA results (only when used)
  99-meta/             coverage report, run log, options, SHA-256 manifest
```

**How to read it**

1. Open `00-START-HERE.md`, then `01-priority/priority.md`. Start at the top.
2. Each host lists **why** it ranked (for example *non-production name*, *login form on the landing page*, *TLS certificate expired*, *debug page exposed*) and suggested next steps.
3. Open `04-screenshots/index.html` for a visual skim of the best candidates.
4. Check `99-meta/coverage.md` to see which sources answered, which failed and what was skipped, so you know what the run did not see.

Scores are heuristics for ordering your time, not verdicts. `06-javascript/secrets.json` contains full secret values so you can verify them; the Markdown summaries mask them. Treat the ZIP as sensitive.

## Safety and Scope

Traceglass is designed so that a mistake is hard to make:

- **Authorization first.** Active stages run only with `--authorized` (or the checkbox, or a yes at the terminal prompt). Otherwise the run is passive: public data sources and DNS lookups through public resolvers, with no HTTP request sent to the target.
- **Policy aware.** If pasted scope text appears to prohibit automated testing, the run drops to passive unless you pass `--force`.
- **Scope per hostname.** In-scope and out-of-scope rules are enforced on every request, on every redirect and again at connection time. Excluding a host also excludes its subdomains.
- **No internal addresses.** Hosts resolving to private, loopback or link-local addresses are never contacted (including from the screenshot browser) unless you pass `--allow-private` for a lab.
- **Read-only.** GET and HEAD, plus read-only GraphQL introspection. No fuzzing, no credential guessing, no exploitation.
- **Bounded.** Request budget, per-host concurrency, a default rate limit and a time limit apply to every run.
- **Your identifying header.** `--header` is sent only to in-scope hosts, never to third-party data sources.
- **Private by design.** Third-party sources and DNS resolvers see only the target's domain and host names. Results stay in `data/`.

Even so: you are responsible for staying within the program's rules. Lower `--rate` when a program asks for it.

## Troubleshooting

- **Start with `npm run doctor`.** It checks your installation and suggests repairs without touching any target.
- **Missing browser:** run `npm run setup:browser` (Linux: `npx playwright install --with-deps chromium`). Without Chromium, Auto Recon still runs and simply skips screenshots.
- **SQLite load error after changing Node:** run `npm ci` with the Node version you intend to use.
- **Port in use:** stop the other instance or set `PORT`.
- **Empty capture history:** use the browser window Traceglass launched; your normal browser is not captured.
- **A source shows "failed" in `99-meta/coverage.md`:** public providers rate-limit and go down (Common Crawl and the Wayback Machine are frequent). The run continues; re-run later or add provider keys for more coverage.
- **A run is slow:** large targets take time. Lower scope with `--exclude`, use `--max-minutes`, or run `--profile passive` first.
- **No live hosts:** check that you ticked authorization. Without it nothing is probed.
- **Partial results:** read the body errors and coverage notes before interpreting anything.

## Frequently Asked Questions

**Q: Is it free? Do I need an API key or an AI account?**
A: It is free and open source under GPL-3.0-only. No API key or AI account is needed. Optional provider keys increase passive coverage.

**Q: Does it replace Burp Suite?**
A: No. It is a browser-capture workbench plus an automated recon pipeline. It does not capture other applications or act as a system-wide proxy, and it is not an active vulnerability scanner. See the capture limits in [docs/REFERENCE.md](docs/REFERENCE.md#capture-boundaries).

**Q: What does a run send to the target?**
A: With authorization: DNS queries, HTTP GET/HEAD requests to in-scope hosts (probing, crawling, a short list of well-known paths, JavaScript files) and a read-only GraphQL introspection where a GraphQL endpoint exists. Without authorization: no HTTP requests at all; names are only looked up in public data sources and through public DNS resolvers.

**Q: How long does a run take?**
A: From minutes for a small domain to a few hours for a large one. The standard profile stops after three hours by default; use `--max-minutes` to choose. You always get a ZIP, even if you stop early.

**Q: Are the findings vulnerabilities?**
A: No. They are leads with evidence (an exposed file, a spec, a dangling DNS record, a secret-like string). Verify manually and within the program's rules before reporting.

**Q: Where is my data?**
A: In `data/` (archives in `data/autorecon/`). It is unencrypted and may contain secrets, so keep it private and never commit it.

**Q: Can I run it against a program that bans scanners?**
A: Run passive only, or ask the program. If scope text prohibits automation, Auto Recon refuses to go active unless you override with `--force`, which makes the responsibility yours.

**Q: Can I use my own tools' output?**
A: Yes. `--hosts file.txt` adds hosts from other tools, and `--no-passive` skips public sources.

**Q: Which operating systems are supported?**
A: Windows, macOS and Linux. CI is configured for all three; a local run does not prove every platform.

**Q: How do I report a bug or contribute?**
A: Open an issue with your OS, Node version, the command or steps, and the error. See [CONTRIBUTING.md](CONTRIBUTING.md). Never paste real captures, secrets or target data.

## Legal and Ethical Use

Use Traceglass only on systems you own or have explicit permission to test, and follow each program's rules. If you find a vulnerability, report it through the program's official channel (or the organization's security contact), do not exploit it beyond what is needed to prove impact, and give the owner reasonable time to fix it before any disclosure. The authors accept no responsibility for misuse.

## Development

```sh
npm run check            # syntax check of all JavaScript
npm test                 # unit, integration and browser tests
npm run test:autorecon   # Auto Recon tests only
npm run release:check    # publishable-paths check (not a credential scanner)
```

Tests use headless Chromium, local fixtures and temporary databases; Auto Recon's end-to-end tests run against a local server with a fake DNS backend and need no internet. See the [roadmap](docs/ROADMAP.md), [validation record](docs/VALIDATION.md), [contributing guide](CONTRIBUTING.md), [security policy](SECURITY.md) and [changelog](CHANGELOG.md).

## More Documentation

| Document | Contents |
| --- | --- |
| [docs/AUTORECON.md](docs/AUTORECON.md) | Auto Recon options, sources, output, safety model, limits |
| [docs/REFERENCE.md](docs/REFERENCE.md) | Capture, Repeater, interception, recon workspace, handoff package, capture boundaries |
| [docs/PROGRAM_WORKSPACES.md](docs/PROGRAM_WORKSPACES.md) | Program scope, managed pipeline, advanced tools |
| [docs/FEATURE_ANALYSIS.md](docs/FEATURE_ANALYSIS.md) | Research and feature matrix |
| [docs/VALIDATION.md](docs/VALIDATION.md) | What has and has not been verified |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Threat-model template |
| [THIRD_PARTY.md](THIRD_PARTY.md) | Third-party components and attributions |

## Acknowledgements

Traceglass builds on the Wappalyzer technology database (GPL-3.0), ProjectDiscovery httpx (MIT), Playwright, can-i-take-over-xyz fingerprints (CC BY 4.0) and public data from crt.sh, CertSpotter, HackerTarget, RapidDNS, urlscan, the Wayback Machine and Common Crawl. Its page-signal prioritisation is inspired by the [Ars0n Framework v2](https://github.com/R-s0n/ars0n-framework-v2). See [THIRD_PARTY.md](THIRD_PARTY.md).

## License

GNU General Public License v3.0 only. You may use, modify and distribute this software; if you distribute modified versions you must make the source available under the same license, keep the copyright notices and document your changes. The bundled Wappalyzer engine is also GPL-3.0, which is why this whole distribution is. See [LICENSE](LICENSE).
