# Program workspaces and managed recon

## Start and try the local demo

Use Node.js 22.19 or newer. From the project directory:

```sh
npm ci
npm run setup:browser
npm start
```

In a second terminal run `npm run demo` (Windows PowerShell can use `npm.cmd`). Open Traceglass at http://127.0.0.1:4310 and choose **Recon → Program workspace · Scope & Tools**. Create a program using this verbatim example:

```text
Policy
Read-only testing of synthetic data only.
Scope-In
http://127.0.0.1:8088
Scope-Out
http://127.0.0.1:8088/denied
```

Preview the parsed scope, read warnings, acknowledge review, allow active requests and save. This acknowledgment is about your written authorization; the tool cannot interpret arbitrary program prose or verify ownership. Explicit include/exclude overrides accept one hostname, leading wildcard or HTTP(S) URL per line. Exclusions override grants. `*.example.test` does not include its apex; `/api` does not include `/apiculture`. Unrecognized lines never expand permission. Verbatim text is preserved unchanged in scope.md, with interpretation separate in scope.parsed.json.

Change enforced policies through the UI/API. The on-disk files are maintained evidence outputs for readers, not a hot-reloaded configuration interface; editing scope.md externally does not change the database's parsed policy.

Use the local demo URL, choose Quick and enable **native bounded adapters**, then run. Deep adds path discovery, native takeover-pattern review and header observations; it never enables Nuclei or public OOB automatically. Scan outputs are observations, not confirmed vulnerabilities. Each stage can also run standalone. Missing optional tools show installation hints; they do not prevent native capture and review.

Click **Refresh threat model**, read the ranked slices, save a hypothesis and use **Save → Repeater** on an inventory row. This saves an HTTP artifact and opens the existing editor; it does not send until you click Send. **Inspect headers** sends one explicit GET via the native pipeline. The existing Recon workflow remains below the additive program panel. **Snapshot selected capture + recon evidence** attaches existing authorized evidence and reports its bounded coverage.

Managed capture/Repeater sessions are bound to their selected program. Existing recon collectors also receive program rules. Selecting a different program does not silently reassign a bound browser session. Create a new capture under the intended program, or close the browser and explicitly attach an existing session using **Snapshot selected capture + recon evidence**. If no program is selected or bound, legacy capture remains available with an explicit unscoped-mode warning.

## Files an external agent can read

```text
data/targets/<uuid>-<program-name>/
  scope.md                     # exact original text, not rewritten
  scope.parsed.json            # grants, exclusions, warnings, policy switches
  THREAT_MODEL.md              # deterministic, evidence-linked, UNVERIFIED
  recon/
    summary.json               # normalized inventory + coverage
    slice-priority.json
    slice-priority.md
    <run-id>/run.json           # status, limits, preview, progress, gaps
    <run-id>/raw.json           # bounded, masked CLI/collector records
    <run-id>/inventory.json
    <run-id>/diff.json          # added / notObserved, never “proven removed”
  requests/<id>.json            # masked bounded request/response snapshot
  requests/<id>.txt
  notes/<id>.json               # timestamped hypothesis and evidence reference
  findings/<id>-<title>.md      # attacker model, call chain, invariant, PoC, severity
```

No files are submitted to any AI API. Read scope and coverage first, choose an evidenced slice, inspect its referenced request, and complete an authorized experiment before promoting a draft. HTTP credential presence is evidence of supplied credentials, not authentication or authorization success. Query, bounded JSON/GraphQL and form-body parameter names are retained without their values. Internal call chains and ownership remain unknown unless explicitly verified. The materialized model reads the latest 5,000 inventory records and lists at most 300 entry points; each endpoint includes its latest 50 saved-observation references while all request files remain on disk. The indexed paginated API retains the complete normalized inventory. Collected raw browser data remains in the existing private SQLite/profile storage.

Workspace masking covers credential headers (including header arrays), sensitive JSON keys and common query/token patterns. Opaque Base64 bodies and bodies above the 64 KiB preview limit are explicitly omitted before masking; partial JSON is not passed off as fully sanitized. Review content before sharing: arbitrary response text can still contain private information, and scope.md is intentionally verbatim. Original legacy exports keep their existing byte-preserving behavior and are not sanitized by this new feature.

## Tools, profiles and dry runs

At startup the manager checks PATH, `~/go/bin` and `tools/`, with executable-only version flags and a four-second per-tool limit. Configure absolute executable paths in the UI; they persist in ignored `data/tool-config.json`. No executable is installed or downloaded by detection. Stage command previews show executable plus argument array. They are not shell scripts.

Targets persist rate (1–5 requests/sec), threads (1–3), timeouts (5–300 seconds), request budgets (1–500) and an optional absolute wordlist path. Imported wordlists are capped, reject path traversal/full URLs and are copied as simple relative paths into the private run folder. CLI subprocesses have bounded output, duration, cancellation and isolated configuration homes. ffuf calibration defaults on; the native path fallback is explicitly uncalibrated inventory. Passive stages contact public providers and retain partial status if unavailable. They may disclose the target domain to those providers.

The local egress gateway enforces HTTP request paths, hosts and ports. HTTPS CONNECT is encrypted: CLI stages require an entire origin grant with no matching path exclusions. For path-limited HTTPS policies use native stages. Tunnel counters count connections, not HTTP messages inside TLS; CLI flags/time limits bound those runs. Only trusted installed tools/templates should execute. The gateway is not an operating-system sandbox.

Installed subzy does not provide a reliable scoped proxy/redirect contract, so the managed subzy stage uses native guarded service-error patterns. Existing subzy JSON can be imported, filtered by scope and scaffolded as unverified takeover candidates. No resources are claimed. Nuclei is standalone/opt-in and requires an explicit reviewed local HTTP-only template; public Interactsh/OAST, code, headless, DNS and network templates are disabled. A complete self-hosted OOB lifecycle is not shipped.

## Browser redirects, cancellation and helpers

Playwright can skip route handlers on later redirect hops. Managed browsers therefore fetch with zero automatic redirects and show an allowed redirect as a **409 Managed redirect paused** page with a separately guarded continuation link. Out-of-scope redirects are aborted before their destination is requested. The original status/location are recorded in `x-traceglass-original-status` and `x-traceglass-redirect-location`. Redirect-heavy auth flows may need manual continuation; unscoped legacy behavior is unchanged.

**STOP ALL NETWORK WORK** stops managed subprocesses and local helper operations, cancels existing recon and Repeater sends, drops held requests and closes the capture browser. Further network actions are blocked until explicit Resume. Per-run cancellation retains partial files. Restarted running pipeline rows become interrupted, never silently resumed.

Two-account comparisons send exactly one read-only request per supplied account label, preserve hashes/status/size and scaffold an UNVERIFIED draft when B gets a 2xx response despite a supplied denial expectation. They do not prove unauthorized data access. Bounded replay accepts 1–20 explicit values in a `{{payload}}` URL marker, encodes them, validates the entire batch before sending and rechecks every request. It is not a full Intruder/race engine. The offline utilities format JSON and encode/decode URL/Base64; JWT inspection never verifies a signature.

## API / adapter integration points

The existing per-process `x-capture-token` and loopback/origin checks protect these APIs too. The bootstrap token is a local process token, not a cloud API key.

| API | Purpose |
| --- | --- |
| GET/POST `/api/programs` | List/create programs; creation selects the program |
| POST `/api/programs/parse` | Parse without sending requests |
| POST `/api/programs/:id/check` | Evaluate URL/method/active/automation permission |
| POST `/api/programs/:id/update`, `/select` | Persist policy/profile and select target |
| GET `/api/programs/:id/records?after=…&limit=…&q=…` | Keyset inventory, bounded literal metadata search |
| GET `/api/programs/:id/export?q=…` | Stream all matching normalized inventory as masked JSONL, across pagination |
| POST `/api/programs/:id/pipeline/preview`, `/pipeline` | Dry-run and asynchronous start |
| GET `/api/programs/:id/runs` | Live statuses and coverage |
| POST `/api/pipeline/:run/cancel` | Cancel one run |
| POST `/api/programs/:id/collect`, `/request`, `/materialize` | Snapshot evidence, prepare Repeater request, regenerate files |
| POST `/api/programs/:id/notes`, `/findings`, `/compare-roles`, `/replay-batch` | Evidence-linked manual helpers |
| GET `/api/programs/:id/files?path=THREAT_MODEL.md` | Bounded workspace text preview, traversal/symlink checked |
| GET `/api/tools`; POST `/api/tools/config`, `/refresh`, `/kill`, `/resume` | Tool status, configuration and lifecycle |
| POST `/api/utilities` | Local bounded decoder operations |

For a reviewed adapter add its detection metadata to `lib/tool-manager.js`, array builder/output parser to `lib/recon-pipeline.js`, and scope/cancellation/parser tests. Normalized records use `{kind,url,method,status,source,run,requestFile?}`; findings always remain candidates. `runProcess` accepts a string-array argv, signal, timeout, byte cap and onLine callback, with shell disabled. External plugins are not loaded automatically, and a registered adapter cannot accept arbitrary extra flags from the UI. Optional callbacks added to existing workbench/recon modules preserve their old API behavior when absent.

## Verification

```sh
npm run check
npm test
npm run release:check
```

The suite includes policy parsing/ambiguity, redaction fixtures, cold artifact reading, 100k indexed pagination, native crawl/redirect exclusion, mocked CLI JSON/text outputs, real installed httpx/ffuf when available, subprocess cancellation, live browser redirect enforcement, Repeater guards, role comparisons, artifact previews and UI. Integration artifacts are synthetic and ignored under `test-results/managed-example/`; the screenshot is `test-results/program-workspace.png`.

Docker was not available here. For further manual coverage, run a locally bound Juice Shop/DVWA/crAPI instance in an isolated environment, grant only that origin in a program, capture synthetic accounts, compare an expected-allowed and expected-denied request, stop a run midway, and inspect the complete artifact directory. Also test your actual Katana/gau/Nuclei version against a loopback fixture before trusting a new executable/configuration. No external production target was scanned for this change.

## Continuation: OOB, races, protocols and submission reports

The new **Race Test** and **OOB · Protocols · Comparer** navigation entries are additive. Select the intended program in each view. Its policy applies to the final target URL, method, port, browser connection and messages. OOB receiver administration is a separate explicitly owned service configuration; it never expands the program's attack scope. Existing unscoped compatibility mode does not let these new target-testing APIs bypass their required program.

### Local end-to-end demonstration

Use separate terminals from the repository directory (PowerShell may use `npm.cmd`):

```sh
# Terminal 1: main application
npm start
```

The default URL is `http://127.0.0.1:4310`. If that port is occupied, use a free port in PowerShell: `$env:PORT = '4311'; npm.cmd start`, then open `http://127.0.0.1:4311`. Startup reports the underlying listen error when a port is unavailable.

```sh
# Terminal 2: your own local callback receiver
npm run oob:server
```

```sh
# Terminal 3: synthetic HTTP/GraphQL/WebSocket and HTTP/2 targets
npm run demo:advanced
```

Create a **new** program in Recon with this policy. The earlier read-only demo policy intentionally blocks POST and unstructured client WebSocket messages, so do not reuse it for write-capable tests.

```text
Policy
Only locally owned synthetic fixtures.
Controlled bursts, POST operations and message replay are permitted.
Scope-In
http://127.0.0.1:8089
http://127.0.0.1:8092
Scope-Out
http://127.0.0.1:8089/denied
```

Review and allow active operations. The advanced fixture contains intentionally simplified behavior and a local-only callback fetcher that will only call `http://127.0.0.1:8090`; it is not a real GraphQL engine or production application. Set `OOB_CALLBACK_ORIGIN` when deliberately using another owned receiver origin. The HTTP/2 fixture is cleartext **h2c** for local testing; remote HTTPS HTTP/2 uses normal TLS validation. No target data is sent to an AI service.

### Self-hosted OOB: generate, inject, correlate

1. Open **OOB · Protocols · Comparer → Self-hosted OOB → Receiver configuration**.
2. Use control origin `http://127.0.0.1:8091` and callback origin `http://127.0.0.1:8090`. Confirm you own/operate the receiver, then verify/save it.
3. Enter target URL `http://127.0.0.1:8089/fetch` and generate a unique test. The tool returns an HTTP callback URL, DNS name and SMTP address for the same correlation ID. Generating one does not send a target request.
4. In **Explicit request injection**, set URL `http://127.0.0.1:8089/fetch?url={{oob}}`, method GET and payload HTTP. Click **Send this scoped request once**. URL markers are encoded; body/header markers are replaced with the literal payload. The final request is revalidated against scope.
5. Click **Poll callbacks**, or **Watch every 5 seconds**. The synthetic target calls the configured local receiver; the hit is linked to a unique request attempt and becomes an **UNVERIFIED** draft under `findings/`.
6. Read `recon/oob/<test>.json`, its `attempt.requestFile`, optional `attempt.responseFile` and the draft. Compare the unique token, corrected server timestamp and actual target request. Polling requires a random per-test capability kept only in the private SQLite state; no paid/cloud API key is supplied or needed.

You can instead insert the generated callback into Repeater. The convenience button appends it to the current body; edit the correct URL/header/body insertion point and content type yourself before sending. The Repeater start hook records the exact request/send ID **before transmission**, so a callback can still correlate when the target times out. A token is bound to one attempt; generate a fresh token before resending or testing another candidate. The direct injector likewise rejects reuse. Never treat manually opening a callback URL as proof that the target triggered it.

The receiver returns only events for a matching registered ID/read capability, and client correlation uses token + attempt timing after estimating the receiver's clock offset. Events dated before the recorded attempt remain uncorrelated; near-start events carry a timing-uncertainty flag because network asymmetry and clock drift cannot be eliminated. Callbacks observed before any attempt are retained as uncorrelated, not promoted to findings. Unique-token matching establishes an association, not an exploit class or impact. Verify that the callback came from the target path rather than your browser, an inspection tool or an intermediary. DNS peer addresses may be recursive resolvers. HTTP bodies/headers and SMTP message contents are deliberately discarded; this minimal service observes interactions rather than storing arbitrary exfiltrated data.

The bundled receiver is original and **not Interactsh wire-compatible**. Existing Interactsh deployments require a future adapter; the default never falls back to public Interactsh/Collaborator domains. Registrations expire after one hour, have bounded event counts, and live in receiver memory. If the receiver restarts, generate fresh tests. Background poll errors are written into the test state rather than presented as an empty “no callbacks” result. Stop watchers explicitly or use the global stop control.

The UI lists the latest 200 tests, and Repeater token observation considers that same recent window. Use freshly generated tests in Repeater; the explicit injection API can address a known older, still-valid test ID directly. Old evidence is retained on disk/SQLite; the registration limit applies to the recent hour rather than deleting historical tests.

### Hosting the receiver on your own reachable server

Loopback callbacks work only for local targets. For remote authorized testing, run the receiver on your own reachable VM/server, or route a private target environment to your own receiver through a VPN. No hosted tunnel service or ngrok subscription is required. Public DNS callbacks require a domain/subdomain you control; merely setting a wildcard record at a third-party DNS provider will not deliver its DNS queries to this process.

Receiver environment:

| Variable | Default | Purpose |
| --- | --- | --- |
| OOB_BIND | 127.0.0.1 | Callback HTTP/DNS/SMTP bind interface; set 0.0.0.0 deliberately on the receiver host |
| OOB_CONTROL_BIND | 127.0.0.1 | Control bind; keep private |
| OOB_HTTP_PORT | 8090 | Plain HTTP callback listener; use your reverse proxy for public TLS |
| OOB_CONTROL_PORT | 8091 | Receiver registration/polling endpoint |
| OOB_DNS_PORT | 1053 | Authoritative UDP DNS; `off` disables it |
| OOB_SMTP_PORT | 1025 | SMTP observation sink; `off` disables it |
| OOB_DOMAIN | oob.local.test | Owned delegated zone for token DNS names and mail recipients |
| OOB_ADVERTISE_IP | empty | Public IPv4 A answer; set for reachable public hostname callbacks |

On a dedicated Linux receiver, for example:

```sh
OOB_BIND=0.0.0.0 OOB_DOMAIN=oob.example.net OOB_ADVERTISE_IP=YOUR_PUBLIC_IPV4 npm run oob:server
```

Expose only the intended callback services. Forward public **UDP 53 → UDP 1053**, **TCP 25 → TCP 1025** if SMTP is needed, and route public HTTPS to local HTTP 8090 using your own TLS reverse proxy. Port 25 may be blocked by your provider. DNS support is a small authoritative UDP subset with A/NS/SOA/MX answers, no recursion, DNS TCP or DNSSEC. SMTP has no STARTTLS or delivery/relay capability. This is not a hardened, multi-user mail/DNS platform; verify external routing before using it as evidence.

In the parent DNS zone, delegate `oob.example.net` to `ns1.oob.example.net` and provide the necessary glue A record for that nameserver at your public IPv4 address. Generated `<token>.oob.example.net` A queries must reach the receiver's UDP port. Its zone MX points to `ns1.oob.example.net`, allowing `<token>@oob.example.net` recipients to reach the SMTP sink where TCP 25 is available. Validate with a generated live test and `dig`/an SMTP client from outside your network; CI only verifies local protocol handling, not your public delegation or firewall.

Keep the control plane off the public callback listener. A keyless transport option is your existing SSH authentication and a local forward:

```sh
ssh -N -L 8091:127.0.0.1:8091 YOUR_USER@YOUR_RECEIVER
```

Then configure control `http://127.0.0.1:8091` in Traceglass and callback `https://oob.example.net`. Alternatively use valid HTTPS for a deliberately exposed owned control origin. The client refuses unencrypted non-loopback control URLs and does not follow redirects. The per-test capability is not placed in payloads, callback URLs, reports or public files. Default receiver limits are 1,000 active registrations, 100 events per registration and 60 registrations per peer per minute.

### Dedicated Race Test

Open **Race Test**, select the advanced demo program and use:

```text
URL: http://127.0.0.1:8092/redeem
Method: POST
Mode: HTTP/2 end-stream barrier
Headers: {"content-type":"application/json"}
Body: {"demo":true}
Count: 5
```

Acknowledge that the written policy permits this burst, then start. Group size is 2–10 and cannot exceed the target's configured request budget. The explicit burst is an exception to sequential pacing, not permission for an unbounded load test. Scope/method policy is checked before creating streams and again before releasing the barrier. Policy prohibitions and global cancellation still apply. There is no automatic HTTP/1 downgrade if HTTP/2 negotiation fails.

The implementation holds final body bytes / END_STREAM over one HTTP/2 connection and releases them together after connection warm-up. It does **not** control TCP/TLS packet packing or guarantee server-side overlap. For bodyless requests, a peer may act on headers before release; that condition is reported. The HTTP/1.1 mode is only a concurrently launched baseline using normal requests. Neither mode is the old sequential replay batch, and neither automatically proves a vulnerability.

Review release spread, response latency variance, status/body-hash distributions, sizes and the actual request evidence. `recon/races/<id>.json` and `.md` retain results. Prepared attempt files are written before transport; failed/cancelled runs label uncertainty about which requests reached the server. Confirm duplicate state transitions, consumption or an authoritative business invariant before drafting a vulnerability. The synthetic target intentionally delays state transitions to exercise overlap; it is not evidence of a production flaw. **Cancel race** or the global stop closes in-flight sessions.

### GraphQL and WebSocket editing

**GraphQL editor:** use endpoint `http://127.0.0.1:8089/graphql`, fetch introspection explicitly, or edit query/variables/operation name and send. For example:

```graphql
query Invoice($id: ID!) { invoice(id: $id) { id tenant amount } }
```

```json
{"id":77}
```

**Open query in Repeater** preserves the POST body and headers for subsequent editing. Introspection writes `recon/graphql-introspection.json`, and all sends save bounded request/response files. An HTTP 200 can still contain GraphQL errors; no resolver authorization or grammar/semantic scanner is claimed. Query strings are capped at 64 KiB, requests/responses at 1 MiB for this helper, and all target POSTs require the program to permit them.

**WebSocket messages:** launch a managed capture browser at `http://127.0.0.1:8089/`, which opens a synthetic echo socket. If Chrome asks for local/loopback network access, grant it for this owned fixture origin using normal site settings; no global browser security flag is disabled. Open **WebSocket messages**, select the live connection and enable interception. Send text using your application or the browser console (`socket.send('hello')`). Forward original, edit/forward or drop the held client message; the corresponding server reply may also be held. Disable interception to forward queued originals. Use text or Base64 mode to replay/edit binary messages.

Scope is checked before connecting and on every forwarded/replayed message. Because arbitrary client messages can mutate state, a read-only policy conservatively blocks them as POST-like operations. The workbench supports logical messages, not raw fragmentation/control-frame manipulation or standalone arbitrary WebSocket clients. Messages are limited to 64 KiB, 20 open managed connections, 1,000 observed messages per connection and 100 held messages. Held frames expire after 30 seconds and are dropped with an audit artifact. Raw message bytes remain private in SQLite; `requests/websocket/` contains masked text / binary-omission notes and explicit edit/replay/drop resolutions. A closed connection cannot be replayed.

gRPC decoding, protobuf descriptors, streaming RPC editing and gRPC-specific scanning are **not implemented**. See the current protocol table and explicit request-smuggling/cache-poisoning/mass-assignment deferrals in FEATURE_ANALYSIS.md.

### Comparer, submission reports and inferred API map

**Comparer** accepts raw HTTP or JSON messages, selected capture/Replayer IDs, or saved request paths. ID/path suggestions show recent scoped sources. Choose requests or responses; compare normalized headers (including duplicates), status, timing, structured JSON paths and LCS-aligned text changes. The same engine/renderer is used by the existing two-account authorization helper. Structured body rendering covers up to 1 MiB; larger bodies use identity-only comparison. Missing or truncated previews report unknown equality. Small binary bodies use byte identity; larger encoded fingerprints identify their representation. Text alignment covers the first 1,000 lines and 200 hunks; JSON comparison covers 300 changed paths/depth 12. Credential masking can hide values; raw hashes can still indicate a difference. This is a comparison, not an authz verdict.

**Submission reports** lists generated and manually authored root `findings/*.md` drafts. Fill title, summary, reproduction steps, impact, PoC, suggested fix and severity. Only explicitly tester-verified, completed review fields mark a report `VERIFIED_BY_TESTER`; otherwise it remains `DRAFT_UNVERIFIED`. Reviews append to the original Markdown rather than discarding it. Export one finding or all as Markdown and/or **HackerOne-style JSON** with those fields. Reports preserve original source fingerprints and are also written under `reports/`. This is a structured template, not a platform-specific API import contract, and nothing is submitted to HackerOne. PDF rendering is not part of this pass. Bulk exports refuse more than 200 findings / 10 MiB rather than silently dropping content. Review all content and scope before sharing.

**Generate inferred API map** writes `recon/openapi.inferred.json` and `recon/api-map.md`. It uses bounded saved traffic to group numeric/UUID-like paths, record methods, query/JSON request/response shapes and auth-header names. It contains no credential values or examples, and does not infer which operations require authentication. An observed required-property intersection is not a contract. Coverage is latest 1,000 endpoint records, up to five recent saved observations each and 1,000 unique files, bounded depth/properties. Omitted bodies, dynamically computed routes and unseen roles remain unknown. Regenerate after importing/capturing additional traffic.

The generated threat model now links `recon/active-tests.json`, OOB attempts/hits, race result files, WebSocket artifacts and the inferred schema. A fresh external agent should read policy, active-test coverage, exact request references, timestamps and candidate status before choosing the next experiment. None of these artifacts contains a hidden AI prompt or calls an AI API.

### Continuation API and verification

All application APIs retain the existing loopback/origin/token protection:

| API | Purpose |
| --- | --- |
| POST `/api/programs/:id/oob/config` | Verify owned receiver origins |
| GET/POST `/api/programs/:id/oob` | List/create unique tests |
| POST `/api/programs/:id/oob/:test/inject`, `/poll`, `/watch` | Scoped send, private poll and watcher lifecycle |
| GET/POST `/api/programs/:id/races`; POST `/:run/cancel` | Asynchronous bounded race tests and cancellation |
| POST `/api/programs/:id/graphql` | Explicit introspection or editable query send |
| GET `/api/programs/:id/websockets` | Connections, captured messages and held queue |
| POST `/api/programs/:id/websockets/:socket/settings`, `/replay`, `/close` | Message controls |
| POST `/api/programs/:id/websocket-message/:message` | Held-message original/edited forward or drop |
| POST `/api/programs/:id/compare`; GET `/compare-options` | Shared comparer and scoped source suggestions |
| POST `/api/programs/:id/api-schema` | Materialize inferred API map |
| GET `/api/programs/:id/submission-findings`; POST `/:finding` | List/review drafts including disk-authored files |
| GET `/api/programs/:id/report?format=markdown\|hackerone&findingId=…` | Individual or bulk submission export |

Use `npm run test:advanced` for the new unit/local-integration suite and `npm test` for all regressions. The OOB harness exercises actual local HTTP, UDP DNS and SMTP; the browser test intercepts/replays real text and binary WebSocket messages and checks scope rejection. The HTTP/2 fixture verifies overlapping requests and response statistics. Tests read the resulting directory cold, follow OOB/race request references, verify inferred shapes and export reports. No live Internet callback or external production target is required. Public DNS/TLS/firewall deployment and real GraphQL/business semantics need operator verification; Docker-based Juice Shop/DVWA/crAPI testing remains unavailable in this environment.
