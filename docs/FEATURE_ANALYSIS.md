# Feature analysis and implementation record

Research date: 2026-11-11. Decisions below are engineering judgments for this repository, not a market-share study or a claim of Burp parity. Proprietary code and assets were not inspected or copied. Sources are public vendor documentation, upstream open-source projects and first-person community discussion.

Continuation status (2026-11-11): the second pass ships original self-hosted OOB, a separate HTTP/2 barrier race tester, GraphQL editing/introspection, live WebSocket message controls, a shared structured comparer, submission exports and inferred API shapes. Section 9 below is the current support/deferral record; earlier research decisions describe the first pass where not explicitly updated.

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
| [Collaborator Everywhere](https://github.com/PortSwigger/collaborator-everywhere) | Surfacing blind backend interactions | Ship explicit self-hosted callback generation/injection/correlation; no silent injection into all traffic or public OAST fallback |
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
| GraphQL | Explicit introspection, query/variable editing and Repeater handoff; stored route evidence | Resolver-aware authorization, batching/depth or alias attack testing |
| JWT / OAuth / SAML | Observed route signals, token structure inspection, saved messages | Signature validation, OAuth/SAML state-machine audit, key-management proof |
| SPAs | Existing dedicated-browser capture and passive JavaScript analysis | Complete dynamic call graphs or program/data-flow analysis |
| gRPC / WebSocket | Live browser WebSocket message interception/edit/replay; gRPC HTTP metadata only | gRPC decoding/editing; raw WebSocket framing tests |
| Races / request smuggling | Dedicated HTTP/2 completion barrier / HTTP1 parallel test, variance and evidence | Guaranteed single-packet packing, raw framing, desync verdicts |
| Cache poisoning / mass assignment / SSRF | Input/schema signals, self-hosted blind interaction observations, UNVERIFIED invariants | Automatic cache/field-permission/root-cause exploitation verdicts |
| Takeovers | Scoped service-error patterns and imported subzy candidates | DNS ownership/claimability proof or resource registration |
| Business logic | High-risk route hints, test-account labels, expected-denial and hypothesis notes | Inferred balances, intended state transitions or exploitability |

Raw HTTP framing and HTTP/2 require purpose-built transport handling; normalizing Repeater headers cannot test desynchronization faithfully. [PortSwigger HTTP/2 documentation](https://portswigger.net/burp/documentation/desktop/http2), [request-smuggling background](https://portswigger.net/kb/issues/00200140_http-request-smuggling).

## 6. Prioritization and shipped core

1. **Scope and project files:** highest leverage, prerequisite to safely composing all later actions. Preserve verbatim policy, require reviewed interpretation, make exclusions win, bind sessions and check active operations. Natural language is never automatically a permission grant.
2. **Recon adapters and lifecycle:** reduce context switching, enforce array-only subprocess invocation, bound output/time, isolate configs, expose missing/partial stages and stop work globally. No new paid/cloud key.
3. **Reviewable agent inputs:** deterministic threat model, ranked slices with concrete references, saved request pairs, timestamped hypotheses and finding scaffolds. The tool sends none of these to an AI service.
4. **Focused manual helpers:** read-only authorization comparison, bounded replay and offline decoder. These close practical loops without pretending to implement a full scanner.

All four first-pass priorities are implemented. The continuation adds the bounded OOB, race, protocol, comparison and reporting features in section 9; broader scanners, raw transport and the explicit deferred detectors remain outside this delivery.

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
| OAST | No built-in Collaborator | Collaborator | OAST add-on | Integration-dependent | Shipped: original self-hosted HTTP/DNS/SMTP receiver, unique request correlation and finding drafts; not Interactsh wire parity |
| Race testing | Manual / extension-dependent | Synchronized request workflows | Script/add-on-dependent | Workflow/plugin-dependent | Dedicated HTTP/2 END_STREAM barrier + HTTP/1 concurrent baseline; single TCP packet not guaranteed |
| Context/scope | Yes | Yes | Contexts | Scope/workflows | Verbatim program policy + explicit parsed rules + guarded managed mode |
| Authz assistance | Extensions/manual | Extensions/manual | Context users/scripts | Workflows/plugins | Read-only two-account evidence comparison; verdict manual |
| Decoder / comparer | Yes | Yes | Encode/diff add-ons | Convert/compare workflows | Offline utilities plus dedicated shared status/header/JSON/text/timing comparer |
| Persistence | Community limitations | Project files | Sessions | Projects | Existing SQLite + new per-target plain files |
| Recon CLI orchestration | Extensions/external | Extensions/external | Automation/integrations | Workflows/plugins | Managed array-based adapters, native fallbacks, progress, diff, kill switch |
| Agent-ready threat model | Not asserted | Not asserted | Not asserted | Not asserted | Deterministic evidence-linked Markdown + slice JSON/Markdown |

Sources for the comparative columns: [PortSwigger comparison](https://portswigger.net/burp/communitydownload), [ZAP feature map](https://www.zaproxy.org/docs/burp-to-zap-feature-map/), [Caido command/features reference](https://docs.caido.io/app/reference/command_palette), plus the workflow and Replay documentation above. No claim is made about current subscription prices or full plan entitlements.

## 9. Continuation: current coverage, implementation decisions and explicit deferrals

### Self-hosted OOB: shipped, original minimal protocol

`lib/oob-server.js` implements a small receiver rather than silently depending on a public [Interactsh](https://github.com/projectdiscovery/interactsh) deployment. It is **not Interactsh wire-compatible**. HTTP callbacks, authoritative UDP DNS questions and SMTP recipients are associated with registered 128-bit correlation IDs. A separate control endpoint uses random per-test read capabilities; these are local private correlation state, not user-supplied paid/cloud API keys. HTTP bodies, SMTP message contents and arbitrary headers are not retained. Bounded registrations expire after one hour and are in memory on the receiver; restarting it requires new test registrations.

`lib/oob-workspace.js` creates distinct HTTP URLs, DNS names and SMTP addresses, injects them only into explicitly scoped target requests, watches/polls the declared owned receiver and writes `recon/oob/<id>.json`. The Repeater start/result hooks bind a token to a unique send ID before network transmission, including requests that later time out. Token reuse is rejected to avoid falsely attributing a second request to the first. Findings link the prepared request, completed response where available, correlation token and timing. A callback remains an UNVERIFIED observation: manually visited callback URLs, browser prefetches, scanners and intermediate services must be ruled out before claiming SSRF/XXE/SQLi/RCE or impact.

DNS follows a narrow subset of the [DNS message format](https://www.rfc-editor.org/rfc/rfc1035): bounded uncompressed questions, A answers and zone NS/SOA/MX records, no recursion. SMTP is a non-relaying observation sink, not a full mail server; [SMTP protocol background](https://www.rfc-editor.org/rfc/rfc5321). DNS TCP/DNSSEC, SMTP STARTTLS/delivery, multi-tenant administration, persistent receiver storage, ACME/TLS termination and hardened Internet-scale deployment are not implemented. Use a reverse proxy and a controlled host; public delegation must be verified manually. The implementation and tests are complete for the documented local minimal receiver, not a claim of production Collaborator parity.

### Race Test: shipped barrier, explicit packet limitation

`lib/race-test.js` opens one HTTP/2 session, prepares bounded streams without their final body byte/END_STREAM, warms the connection and releases completion in one event-loop turn. It measures release spread, response min/max/mean/standard deviation, statuses, sizes and body hashes, and records if the peer responded before the barrier. Node's [HTTP/2 API](https://nodejs.org/api/http2.html) owns framing and its session socket is not a supported packet-coalescing interface. Consequently this is **an HTTP/2 end-stream barrier**, not a proven single-packet transport implementation. A separate explicit HTTP/1.1 concurrent baseline uses ordinary requests and is weaker. There is no silent downgrade.

The distinction follows [PortSwigger's race-condition research](https://portswigger.net/research/smashing-the-state-machine): reducing completion jitter helps expose transient state, but application invariants and server-side overlap still need verification. Bursts are 2–10 requests, require an explicit policy acknowledgment, obey target budget/scope/method rules and stop on the global kill switch. Prepared attempts survive failures with transmission uncertainty labeled. Multiple 2xx responses or different bodies are not automatic vulnerability verdicts. Exact frame/TCP/TLS packet packing, packet-capture verification, multi-endpoint scheduling and a mature raw-framing race engine remain deferred.

### Protocol support: explicit current levels

| Protocol | Current level | Shipped behavior | Explicit limits |
| --- | --- | --- | --- |
| GraphQL over HTTP | Full request editing + explicit introspection | Query, variables, operation name, headers; POST send; open in Repeater; saved introspection/evidence | No GraphQL grammar engine, resolver-level authz scanner, subscription protocol automation or complete semantic schema proof |
| WebSocket | Live browser message editing/interception/replay | Both directions; hold, original/edited forward, drop, text/Base64 binary replay; private byte storage and masked artifacts | Logical messages, not raw frame fragmentation/masking tests; open managed browser connection required; 64 KiB/message; no standalone arbitrary client |
| gRPC | Not implemented | HTTP evidence may indicate a gRPC endpoint, without protocol decoding | No protobuf descriptors, HTTP/2 gRPC call editor, streaming RPC replay or gRPC scanner |

GraphQL query/variable separation and schema discovery follow the [official query documentation](https://graphql.org/learn/queries/) and [introspection model](https://graphql.org/learn/introspection/). A successful POST does not establish resolver authorization; disabled introspection and GraphQL `errors` are retained as evidence. Read-only HTTP-method policy conservatively blocks POST, including introspection, until the program permits it.

WebSocket interception uses the documented [Playwright WebSocketRoute](https://playwright.dev/docs/api/class-websocketroute) forwarding controls, with scope checked before connection, forwarding and replay. Client-to-server messages are treated conservatively as POST-like under read-only policy because their business semantics are unknown. Chromium local-network permission can gate loopback sockets; the test grants only the fixture origin, and product users should use the browser's normal site permission flow. See [Chrome's local-network guidance](https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access).

### Comparer, reports and API inference: shipped

- `lib/message-diff.js`: one engine for dedicated comparisons and authz results. It compares status, timing, case-normalized duplicate headers, bounded JSON-pointer changes and LCS-aligned text hunks. Raw HTTP, JSON messages, scoped capture IDs, Repeater IDs and saved files are supported. Sensitive output is masked; raw hashes can show differences hidden by masking.
- `lib/finding-report.js`: review fields and individual/bulk Markdown or HackerOne-style JSON. Disk-authored `findings/*.md` drafts are included, not only database-created candidates. Source Markdown is preserved, reviews append a history section, and exported source hashes refer to the original file. Draft status remains explicit unless a tester fills the verification fields. There is no platform/API submission and no PDF dependency.
- `lib/api-inference.js`: the first pass had parameter names and handoff inventories, **not an inferred OpenAPI-like schema**. This pass generates `recon/openapi.inferred.json` and `recon/api-map.md` from saved traffic. It normalizes numeric/UUID-like route segments, merges observed query/JSON request/response shapes and lists auth headers seen. Credential values/examples and inferred authorization requirements are omitted. It is an observed map with bounded depth/file coverage, not a contractual specification or exhaustive runtime model.

### Named detection gaps: deliberately deferred

- **Request smuggling detector — deferred (raw-framing gap):** the normalizing HTTP clients cannot faithfully control conflicting framing, parser boundaries or connection reuse. The HTTP/2 race barrier does not solve that transport requirement. No desync verdict is claimed.
- **Cache-poisoning detector — deferred (shared-state/variant-validation gap):** a useful detector must prove cache-key behavior and persistence with isolated victim/control requests, avoid poisoning unrelated users, and respect program cache-testing permission. Header differences or missing security headers are not sufficient evidence. No cache-poisoning finding is generated automatically.
- **Mass-assignment detector — deferred (field-permission/business-oracle gap):** observed JSON shapes do not establish which principal may set each property. Automatically adding fields to state-changing requests would need explicit authorization and a trustworthy state/ownership oracle. The schema and manual comparer assist a tester; they are not a detector.

These are explicit scope boundaries for this continuation, not unimplemented features advertised as shipped. The local synthetic service is used because Docker was unavailable; real application semantics, public DNS delegation and Internet callback routing require additional manual verification in the operator's environment.
