# Feature analysis and implementation record

Research date: 2026-11-11. Decisions below are engineering judgments for this repository, not a market-share study or a claim of Burp parity. Proprietary code and assets were not inspected or copied. Sources are public vendor documentation, upstream open-source projects and first-person community discussion.

## 1. Repository baseline and architecture

Before changing existing files, all 15 baseline tests passed on Windows / Node 22.19.0, including real Chromium capture, interception, Repeater, recon, handoff packages, worker cancellation and release guards. Git started clean at `32149b3`.

The stack is CommonJS Node, Express 5, better-sqlite3/WAL, Playwright Chromium and a vanilla HTML/CSS/JavaScript interface. `server.js` launches a dedicated persistent browser context, stores observed HTTP messages, exposes loopback/token-protected APIs and performs passive fingerprinting. `workbench.js` owns Playwright route interception and a Node HTTP/1.1 Repeater. `recon.js` implements bounded public-provider collection and an HTTP crawler; `source-recon.js` inventories authorized local/public repository source without running it. The handoff modules snapshot evidence, analyze JavaScript in bounded workers, record manual authorization reviews and compare packages.

Existing functionality was already substantial: history/search, interception, Repeater, HAR/JSON/ZIP export, scoped collectors, source imports, account-role evidence, analysis budgets and provenance. A full rewrite would lose tested workflows. Integration points are optional guard/result callbacks, a new mount module, new indexed tables and an additive panel inside the existing Recon view. No old route or UI was removed.

Architectural limits matter: this is browser observation, not a system MITM proxy; Node's Repeater normalizes framing; SQLite writes are synchronous; full-text history search uses LIKE; response capture may hold large bodies in memory. Browser routing alone does not reliably intercept later redirect hops. These are not solved by adding a generic scanner button.

## 2. What users pay for and repeatedly do

PortSwigger describes Community as a manual toolkit and lists persistence, full Intruder, scanning, crawling, search and Collaborator among Professional additions. The practical value is fewer repetitive steps and durable state, not a replacement for authorization and business-logic reasoning. Traceglass already has persistence and search; duplicating a full scanner here has lower value than linking scope, evidence and reproducible experiments. [PortSwigger edition comparison](https://portswigger.net/burp/communitydownload).

Extension designs expose specific recurring tasks:

| Workflow / extension | Pain it addresses | Decision for Traceglass |
| --- | --- | --- |
| [Autorize](https://github.com/PortSwigger/autorize) | Repeating requests under another identity and interpreting differences | Ship explicit read-only two-account comparisons, expected-denial input, saved evidence and UNVERIFIED drafts; never equate status with ownership |
| [Logger++](https://github.com/nccgroup/LoggerPlusPlus) | Keeping/searching evidence across tool activity | Add a common paginated inventory, per-run raw/normalized files and saved HTTP artifacts; retain existing history |
| [Param Miner](https://portswigger.net/bappstore/17d2949a985c4b7ca092728dba871943) | Finding unlinked input surface | Retain observed parameter extraction and calibrated ffuf path discovery; exhaustive hidden-header/parameter mining is not shipped |
| [Turbo Intruder](https://github.com/PortSwigger/turbo-intruder) | Efficient request variation and result analysis | Ship a small sequential, rate-limited GET/HEAD replay batch with explicit values; do not claim race or high-throughput transport support |
| [JWT Editor](https://github.com/PortSwigger/jwt-editor) | Inspecting and manipulating token structures | Ship offline header/claim inspection with an explicit NOT VERIFIED signature label; no cryptographic attack verdicts |
| [Hackvertor](https://github.com/hackvertor/hackvertor) | Repeated encoding and transformations | Ship bounded offline Base64/URL/JSON operations; no arbitrary expression execution |
| [ActiveScan++](https://github.com/PortSwigger/active-scan-plus-plus) | Supplemental contextual checks | Ship narrow header observations as candidates, not a general vulnerability scanner |
| [Collaborator Everywhere](https://github.com/PortSwigger/collaborator-everywhere) | Surfacing blind backend interactions | Do not silently inject callbacks or use public OAST; a self-hosted correlation lifecycle remains future work |
| Match & Replace / copy request scripts | Reusing edits and reproductions outside the proxy | Reuse existing request editor, add saved plain-text/JSON requests; rule-based rewriting and Python code generation remain future work |

These choices are based on workflow fit and documented behavior, not a claim that these extensions are the statistically most-used ones. Param Miner, for example, performs substantial differential parameter discovery; a path wordlist is not its equivalent.

## 3. Recon-to-experiment tools and interoperability

[ffuf](https://github.com/ffuf/ffuf) exposes explicit concurrency, rate, calibration and proxy controls; its adapter uses argument arrays, `-ac`, limited duration and an isolated empty config. [httpx](https://docs.projectdiscovery.io/opensource/httpx/usage) provides structured probing and explicit proxies; redirects/fallback scheme expansion are not enabled. [Katana](https://docs.projectdiscovery.io/opensource/katana/running) provides crawl scope, JSONL and rate controls; the adapter also uses the gateway. [subfinder](https://github.com/projectdiscovery/subfinder) and [gau](https://github.com/lc/gau) provide passive candidate discovery; keyless source subsets are selected and unavailable providers produce partial coverage, not a false empty-surface conclusion.

The implemented managed sequence is subfinder → httpx → katana/gau → ffuf → native takeover-candidate review; Nuclei is a separate explicit, optional stage. Discovered, permitted host/URL inputs feed the subsequent HTTP/crawl stage. Archive candidates are inventoried but not automatically requested. Each stage can run alone; Quick/Standard/Deep are saved with each run alongside a scope revision and limits. Standalone profiles are persisted per target, including a bounded local SecLists/wordlist path.

The installed subzy executable advertises v1.2.0; the locally available upstream module source is v1.2.1. Its `runner/config.go` constructs an `http.Transport` without Proxy and an `http.Client` without CheckRedirect. That does not prove every possible version behaves identically; it is sufficient reason not to promise enforced egress for this installed adapter. We detect it, import its JSON and use original native, scoped signature checks for three common service-error strings instead. These are unverified candidates, not claimability tests. [Subzy upstream](https://github.com/PentestPad/subzy).

The [Nuclei execution model](https://docs.projectdiscovery.io/opensource/nuclei/running) distinguishes HTTP, code, headless and other template types. This adapter accepts only an explicitly reviewed local HTTP template, rejects other top-level execution types and disables public OOB interaction. It has no hosted-scanning or AI dependency. This is not an assurance that an arbitrary unreviewed HTTP template is harmless; trusted local executable/template review remains necessary.

Other tools fit different jobs: ZAP supplies a broad scanner/automation ecosystem; [mitmproxy](https://docs.mitmproxy.org/stable/concepts/protocols/) supplies programmable transport/proxy behavior. Feroxbuster overlaps path discovery; sqlmap and dalfox specialize in active injection testing; Arjun specializes in parameter discovery; Postman/Bruno organize developer API collections; jwt_tool and GraphQL-specific tools deepen protocol testing. Their value does not justify automatically launching all of them against a target. dnsx, amass, assetfinder, naabu, arjun, gowitness, puredns and interactsh-client are inventoried with install hints; no execution adapter for these is claimed. [Interactsh](https://github.com/projectdiscovery/interactsh) supports a self-hostable direction for future blind-interaction support without requiring paid infrastructure.

## 4. Frustrations and what the evidence supports

Community discussions mention repetitive authorization work, saving work, extension dependence and replay speed. These are anecdotes, not measured prevalence or trustworthy performance comparisons. [First-person extension discussion](https://www.reddit.com/r/hacking/comments/18eo1ur/), [first-person project-persistence question](https://www.reddit.com/r/Pentesting/comments/1tghjx6/burpsuite/). Product documentation independently explains why context/session handling matters: [ZAP context authentication](https://www.zaproxy.org/docs/authentication/use-the-context/) ties automation to configured users; [Caido workflows](https://docs.caido.io/app/concepts/workflows_intro) connects reusable actions with scope conditions, and [Replay](https://docs.caido.io/app/quickstart/replay) retains request/result pairs.

We did not establish reliable population-level evidence that any named product has categorically bad RAM usage or JSON/GraphQL support. Here, the actionable evidence comes from the actual code: unbounded browser bodies, synchronous writes and non-indexable substring search are real limits. New normalized inventory uses `(target,id)` keyset pagination and a 100,000-row regression fixture; analysis materialization is capped at the latest 5,000 observations and labels that limit. This is not a 100k-row full-text-history benchmark or proof that all existing history operations scale equally well.

## 5. Modern surface coverage and honest boundaries

OWASP's API risks motivate object/property/function authorization, authentication, resource consumption, sensitive business flows, SSRF and inventory attention. They do not let a tool infer business permissions from HTTP status. The new slice priorities identify route/parameter evidence, distinguish credential presence from enforcement, and keep every internal invariant UNVERIFIED. [OWASP API Security Top 10](https://api-security.owasp.org/editions/2023/en/0x00-header/).

| Surface | Evidence available now | Not claimed |
| --- | --- | --- |
| REST / multi-tenant SaaS | Method/URL/parameters, request files, labels, read-only two-role comparison | Automatic BOLA/BFLA or tenant ownership verdicts |
| GraphQL | Existing discovered API docs/introspection and route evidence, JSON formatter | Resolver-aware authorization, batching/depth or alias attack testing |
| JWT / OAuth / SAML | Observed route signals, token structure inspection, saved messages | Signature validation, OAuth/SAML state-machine audit, key-management proof |
| SPAs | Existing dedicated-browser capture and passive JavaScript analysis | Complete dynamic call graphs or program/data-flow analysis |
| gRPC / WebSocket | Scope check for WebSocket connection destinations | gRPC decoder, editable WebSocket frames or message-level testing |
| Races / request smuggling | Hypothesis and manual evidence scaffolding | Racing, raw framing, desync verification or HTTP/2 downgrade tests |
| Cache poisoning / mass assignment / SSRF | Input and integration signals, UNVERIFIED invariants | Automated exploitation or blind interaction detection |
| Takeovers | Scoped service-error patterns and imported subzy candidates | DNS ownership/claimability proof or resource registration |
| Business logic | High-risk route hints, test-account labels, expected-denial and hypothesis notes | Inferred balances, intended state transitions or exploitability |

Raw HTTP framing and HTTP/2 require purpose-built transport handling; normalizing Repeater headers cannot test desynchronization faithfully. [PortSwigger HTTP/2 documentation](https://portswigger.net/burp/documentation/desktop/http2), [request-smuggling background](https://portswigger.net/kb/issues/00200140_http-request-smuggling).

## 6. Prioritization and shipped core

1. **Scope and project files:** highest leverage, prerequisite to safely composing all later actions. Preserve verbatim policy, require reviewed interpretation, make exclusions win, bind sessions and check active operations. Natural language is never automatically a permission grant.
2. **Recon adapters and lifecycle:** reduce context switching, enforce array-only subprocess invocation, bound output/time, isolate configs, expose missing/partial stages and stop work globally. No new paid/cloud key.
3. **Reviewable agent inputs:** deterministic threat model, ranked slices with concrete references, saved request pairs, timestamped hypotheses and finding scaffolds. The tool sends none of these to an AI service.
4. **Focused manual helpers:** read-only authorization comparison, bounded replay and offline decoder. These close practical loops without pretending to implement a full scanner.

All four are implemented. More extensive scanner, transport, OAST and protocol features listed above are explicitly not part of this core delivery.

## 7. Scope and runtime limitations

- Existing sessions without any selected/bound program retain compatible legacy behavior with a persistent **unscoped-mode warning**. New managed pipelines always require reviewed explicit scope. Select a program before capture if enforcement is required. This compatibility mode is not fail-closed organization-wide policy enforcement.
- Program-bound browser capture fetches without automatic redirects. Because Chromium routing can skip later redirect hops, any allowed redirect is paused as a 409 page with a separately guarded continuation link; denied destinations are aborted. Original status/location are recorded in `x-traceglass-*` response headers. This changes behavior only in managed mode and may disrupt redirect-driven login flows; legacy capture is unchanged.
- CLI HTTP requests are checked by the local gateway. HTTPS CONNECT can enforce host/scheme/port, not decrypted paths. Therefore HTTPS CLI use needs a full-origin grant without matching path carve-outs. Use native adapters for narrow paths. The CONNECT budget counts connections; CLI rate/runtime flags bound work, but a TLS tunnel is not a strict per-request counter.
- Executables and reviewed templates are trusted local code, not sandboxed plugins. A malicious executable can ignore a proxy. No arbitrary shell command or user-supplied flags are accepted by the API.
- Public passive providers necessarily learn the queried domain. Provider traffic is separate from target HTTP request counts. DNS/infrastructure context is not permission to probe shared IP ranges.
- New workspace evidence masks credential headers, structured sensitive fields and common token patterns; opaque Base64 bodies are omitted. This is not certified sanitization of arbitrary prose/binary content. Existing raw captures and old exports retain their original behavior and may contain secrets. Verbatim scope.md is deliberately unchanged.
- No Docker executable was available. Verification uses a purpose-built loopback fixture, real Chromium, real installed httpx/ffuf, mocked passive/other CLI outputs, cancellation tests and explicit unsupported/live-verification notes.

## 8. Feature matrix

“Available” indicates a documented product capability, not identical depth. Caido plan entitlements are not asserted here; the feature name refers to its documented application ecosystem. ZAP capabilities may require add-ons. Traceglass entries distinguish native bounded helpers from complete implementations. Product details can change.

| Capability | Burp Community | Burp Professional | ZAP | Caido ecosystem | Traceglass now |
| --- | --- | --- | --- | --- | --- |
| HTTP proxy/capture | Full proxy | Full proxy | Full proxy | Full proxy | Dedicated-browser capture; no system MITM |
| Manual replay | Repeater | Repeater | Requester/manual editor | Replay | Existing persistent Repeater + scoped saved requests |
| Automated variants | Demo/throttled Intruder | Full Intruder | Fuzzer | Automate | 20-value sequential GET/HEAD batch + ffuf path adapter |
| Broad active scanner | No | Yes | Yes | Plugin/workflow-dependent | No; narrow header observations + optional reviewed Nuclei HTTP template |
| OAST | No built-in Collaborator | Collaborator | OAST add-on | Integration-dependent | Not shipped; no public OAST fallback |
| Context/scope | Yes | Yes | Contexts | Scope/workflows | Verbatim program policy + explicit parsed rules + guarded managed mode |
| Authz assistance | Extensions/manual | Extensions/manual | Context users/scripts | Workflows/plugins | Read-only two-account evidence comparison; verdict manual |
| Decoder / comparer | Yes | Yes | Encode/diff add-ons | Convert/compare workflows | New Base64/URL/JSON/JWT inspection + existing Repeater comparison |
| Persistence | Community limitations | Project files | Sessions | Projects | Existing SQLite + new per-target plain files |
| Recon CLI orchestration | Extensions/external | Extensions/external | Automation/integrations | Workflows/plugins | Managed array-based adapters, native fallbacks, progress, diff, kill switch |
| Agent-ready threat model | Not asserted | Not asserted | Not asserted | Not asserted | Deterministic evidence-linked Markdown + slice JSON/Markdown |

Sources for the comparative columns: [PortSwigger comparison](https://portswigger.net/burp/communitydownload), [ZAP feature map](https://www.zaproxy.org/docs/burp-to-zap-feature-map/), [Caido command/features reference](https://docs.caido.io/app/reference/command_palette), plus the workflow and Replay documentation above. No claim is made about current subscription prices or full plan entitlements.
