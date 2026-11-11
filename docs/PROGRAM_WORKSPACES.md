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
