# Auto Recon

One command (or one tab) from a domain to a browsable ZIP: subdomains, live hosts, screenshots, URLs, JavaScript findings, APIs, cloud exposure and a ranked "look here first" list. It is a lead generator, not a vulnerability scanner: every item is something to verify by hand.

```
npm run recon -- target.com --authorized
```

or open the **Auto Recon** tab, type the domain, tick the authorization box and press **Run Auto Recon**. The finished ZIP is in `data/autorecon/` and downloadable from the tab. Open `00-START-HERE.md` first.

## What it automates

| Stage | What happens | Sources / tools |
| --- | --- | --- |
| Passive subdomains | Public certificate logs, passive DNS, URL indexes | crt.sh, CertSpotter, HackerTarget, RapidDNS, urlscan; SecurityTrails / VirusTotal / Shodan with your keys; subfinder, amass, assetfinder if installed |
| Archive history | Historical URLs for every discovered host | Wayback CDX, Common Crawl; gau, waybackurls if installed |
| Resolve | Drops dead names, follows CNAME chains, detects wildcard DNS, records NS/MX/TXT/CAA | Built-in DNS client (1.1.1.1, 8.8.8.8, 9.9.9.9 by default) |
| Brute force (deep) | Built-in wordlist plus permutations of known names | `data/subdomains.txt` |
| HTTP probe | Status, title, server, technologies, CDN, redirects, TLS certificate and its SAN hosts | Built-in; vendored Wappalyzer rules |
| Crawl | robots.txt, sitemaps, bounded same-scope BFS, forms, scripts | Built-in |
| Exposure and API | Exposed `.git`, `.env`, actuator, phpinfo, Swagger/OpenAPI, GraphQL and introspection and similar, each validated by content and a soft-404 baseline | Built-in; GET/HEAD plus read-only GraphQL introspection only |
| JavaScript | Endpoints, call methods, hosts, keywords (graphql, admin, internal, `/v2/`), secrets, S3/GCS/Azure names, source maps | Built-in analyzer |
| Takeover and cloud | Dangling CNAMEs matched to service fingerprints; bucket names found in JS and guessed from the target name | Built-in, `lib/autorecon/data/takeover-fingerprints.json` |
| Mobile (optional) | URLs, endpoints, secrets and buckets inside an APK/IPA | `--apk app.apk` |
| Prioritise | Scores hosts from names, DevOps tech, landing-page evidence (below), forms, multi-tenant URLs, interesting crawled paths and findings | Built-in |
| Screenshots | Headless Chromium of the highest-ranked live hosts | Playwright Chromium (`npm run setup:browser`) |

### Landing-page evidence in the ranking

While probing, each live endpoint's response is checked passively (no extra requests) for signals that make a host worth a human's time: login form, SSO/OAuth references, upload controls, verbose error output or debug pages, secret-like strings, internal addresses, expired, self-signed or mismatched TLS certificates, session cookies without HttpOnly/Secure, credentialed or `null`-origin CORS, non-standard ports. Each signal appears in `01-priority/priority.md` under *Why*. Points are capped per group, so universal gaps such as a missing CSP can never outrank distinctive evidence. Debug pages, stack traces and secret candidates also become findings. The catalogue is inspired by the ROI scoring in the Ars0n Framework v2.

Hosts first seen in certificates, redirects, crawled links or JavaScript are fed back through resolve, probe, crawl, exposure and JavaScript for up to two extra rounds.

## ZIP layout

```
00-START-HERE.md     summary, counts, top targets, what to open next
01-priority/         ranked hosts with reasons, findings
02-subdomains/       all hosts, live hosts, DNS records, wildcard and related roots
03-http/             probe table (CSV/JSON), saved page snapshots
04-screenshots/      images and index.html gallery
05-urls/             all, archived, crawled, parameters, interesting, forms, site files
06-javascript/       files, endpoints, secrets.json (full values), source maps, buckets
07-api/              specs, GraphQL, endpoint inventory
08-cloud/            bucket results, takeover candidates
09-mobile/           APK/IPA results (when used)
99-meta/             coverage, run.log, options.json (keys masked), stages.json, manifest SHA-256
```

`06-javascript/secrets.json` contains full secret values so you can verify them; the Markdown summaries mask them. Treat the ZIP as sensitive.

## Options

`npm run recon -- --help` lists everything. The common ones:

- `--authorized` confirms you may actively test the target. Without it, or without answering **y** at the prompt, only passive public-source stages run.
- `--profile passive|standard|deep` (default `standard`). `deep` adds DNS brute force, more ports and larger limits.
- `--scope file.md` paste the program's scope and policy text; In/Out rules are enforced per hostname, excluded hosts exclude their subdomains.
- `--exclude a.example.com,b.example.com`, `--roots other.com`, `--hosts known.txt`, `--no-passive`
- `--header "X-Bug-Bounty: yourhandle"` (repeatable) adds the identifying header many programs require. It is sent on every request to in-scope hosts and in screenshots, never to third-party sources or resources; the archive records only the header names. `--user-agent` overrides the User-Agent.
- `--rate`, `--max-minutes`, `--no-screenshots`, `--no-cloud`, `--no-bucket-guess`
- `--resume data/autorecon/<run>` continues an interrupted run from its checkpoint.
- Ctrl+C stops after the current step and still writes the ZIP. A time limit does the same.

Provider keys are optional and read from the environment: `SECURITYTRAILS_API_KEY`, `VIRUSTOTAL_API_KEY`, `SHODAN_API_KEY`, `URLSCAN_API_KEY`. Optional tools are used when found in `./tools`, `~/go/bin` or `PATH`: subfinder, amass, assetfinder, gau, waybackurls (override with `<NAME>_PATH`).

## Safety model

- Active stages need explicit authorization. A scope policy that appears to prohibit automated testing downgrades the run to passive unless you pass `--force`.
- Every request is checked against scope by hostname, again on each redirect, and again at connection time. Hosts that resolve to private, loopback, link-local or reserved addresses are never contacted unless `--allow-private` (for labs).
- Only GET and HEAD, plus read-only GraphQL introspection. No fuzzing, no credentials guessing, no exploitation, no state-changing paths (logout, delete and similar are skipped by the crawler).
- Request budget, rate limit and per-host concurrency are bounded; defaults are conservative. Respect the program's own rate rules and lower `--rate` when asked.
- Third-party sources receive only the target's domain name.

## Limitations

- Public sources change and rate-limit; a source that is down is logged in `99-meta/coverage.md` and the run continues. Coverage depends on what those sources know.
- Takeover and exposure results are candidates with evidence, not confirmed vulnerabilities. Confirm manually and within the program's rules.
- Mobile support is a static string scan, not a decompiler.
- JavaScript analysis is pattern-based and can miss dynamically built URLs.
- Authenticated areas, brute-forced content directories and port scans beyond the profile's web ports are intentionally out of scope.
