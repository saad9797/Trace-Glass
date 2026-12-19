# Validation record

## Continuation validation — 2026-11-12

Baseline: `fa0ef29`. The earlier record below describes the first pass; this section supersedes its feature and test totals.

- `npm test`: **36 passed, 0 failed, 0 skipped**, approximately 16.1 seconds. All 27 previous tests remain passing; eight new unit tests and one end-to-end test cover the continuation.
- `npm run check`: all **55** first-party JavaScript files parsed.
- `npm run doctor`, `npm run release:check` and `git diff --check` passed. The release gate inspected 191 publishable paths and excluded private runtime data; it is not a credential scanner.
- Interactive startup: port 4310 was already occupied; the application served HTTP 200 on port 4311, alongside the advanced target on 8089 and receiver health on 8091. Startup now reports the actual listen error instead of dereferencing a null server address.
- Real loopback HTTP, UDP DNS and SMTP callbacks exercise the original self-hosted receiver, capability-protected polling, exact-token correlation, single-use injection, scope rejection and automatic UNVERIFIED findings. Repeater correlation survives a visible response timeout.
- A synthetic HTTP/2 server exercises the final-byte release barrier and outcome/timing statistics. This verifies concurrent behavior, **not** a single TCP packet or a production business-logic vulnerability. HTTP/1 parallel baseline and cancellation guards are also tested.
- GraphQL introspection, query variables, Repeater handoff, shared structured comparison, observed API inference, individual/bulk submission exports and manual review are exercised. Missing/truncated previews are unknown rather than reported equal; binary identities are tested separately.
- Actual Chromium WebSocket messages are held, edited, forwarded and replayed, including binary data. The fixture origin receives Chromium's local-network-access permission; no global browser security bypass is used. Excluded destinations and global stop are verified.
- The integration test cold-reads one generated target directory, follows OOB and race request references, checks schema/report artifacts and rejects leaked polling capabilities. A coherent published generation is in `docs/examples/advanced-demo/`; ephemeral fixture URLs are evidence, not live services. The Race Test UI screenshot is generated locally under ignored `test-results/`.
- Existing local httpx/ffuf scope-gateway regression coverage remains passing. Docker/Podman were unavailable, so Juice Shop/DVWA/crAPI were not run; synthetic local fixtures cover these new workflows instead. Public DNS delegation, Internet callbacks, Linux/macOS behavior and production performance were not validated.

The receiver is an intentionally minimal original implementation, not Interactsh wire-compatible. It has no durable callback store, recursive/TCP DNS or SMTP delivery/TLS. gRPC editing and the three explicitly deferred vulnerability detectors are not claimed by these results. See `FEATURE_ANALYSIS.md` and `PROGRAM_WORKSPACES.md` for limits and setup.

Prepared on 2026-11-11 (user timezone: Asia/Karachi). Test artifacts carry their actual UTC timestamps independently of this record.

## Environment and baseline

- Windows, Node.js 22.19.0, existing lockfile dependencies and installed Playwright Chromium.
- Baseline commit: `32149b3`; all 15 existing tests passed before existing files were changed.
- Executables verified locally: subfinder v2.16.0, ProjectDiscovery httpx v1.12.0, ffuf 2.1.0-dev and subzy v1.2.0. They were found in ~/go/bin despite that folder not being on the initial PATH. The manager also supports the existing tools/httpx.exe.
- Docker/Podman were not available. No production target or public program was scanned.

## Final local results

| Check | Result |
| --- | --- |
| `npm test` | 27 passed, 0 failed, 0 skipped; final full run approximately 16.4 seconds |
| `npm run check` | All 41 first-party JavaScript files parsed |
| `npm run doctor` | Required Node/native SQLite/Chromium/vendor checks passed |
| `npm run release:check` | Publishable paths/metadata passed; ignored local data excluded |
| `git diff --check` | No whitespace errors |

The old capture, interception, Repeater, exports, fingerprinting, recon, source imports, handoff UI and worker-budget tests still pass. New tests add:

- Conservative policy parsing, exact policy retention, look-alike host/port/path denials, wildcard semantics, encoded-path ambiguity, active/automation/read-only restrictions.
- Body/query/form/GraphQL parameter-name extraction, credential header/JSON/query masking, header-array masking, oversized/opaque-body omission, atomic file output and path-traversal rejection.
- Deterministic threat/slice artifacts and a cold read of the published synthetic example, including valid request references and UNVERIFIED finding status.
- 100,000 normalized observations with indexed `(target,id)` keyset pagination; this does not benchmark every legacy full-text history operation.
- Native scoped collection, blocked redirect destinations, bounded response reads, run diffs and coverage.
- Mocked CLI text/JSON adapters, argument arrays, calibrated ffuf flags, out-of-scope output filtering and unsupported-native-stage prevention.
- Real installed httpx and ffuf through the scope gateway against a loopback HTTP fixture. No target request to an excluded path is accepted.
- Child-process output limits and process cancellation; gateway path and CONNECT exclusions.
- Real Chromium managed redirects, interception edits, Repeater Host/URL guards, existing recon-start scope checks, read-only account comparisons, whole-batch validation, filtered JSONL export, artifact file preview and the global kill/resume controls.
- Additive Recon UI interaction and a screenshot, with no browser page errors.

## Artifacts and independent review

- `docs/examples/local-demo/` is a publishable synthetic example: read its scope, threat model, slice ranking, two invoice request snapshots, note and candidate draft. Access control has the strongest supported priority; ownership and intended denial remain explicitly unverified.
- `test-results/managed-example/` contains a complete generated loopback test workspace. It is ignored by Git, includes ephemeral local ports and can be inspected after running tests.
- `test-results/program-workspace.png` is the generated UI screenshot. It was visually inspected during development.

## Deliberately not claimed

- Hosted Linux/macOS CI has not run in this local session. The existing OS matrix is prepared for the next push; installed-tool tests skip explicitly where those executables are absent.
- Live subfinder/gau providers, installed Katana, reviewed Nuclei templates, and a self-hosted Interactsh deployment were not exercised. Parser/adapter tests use controlled fixtures for these boundaries where applicable. OOB correlation itself is not implemented.
- The installed subzy transport is not run automatically as a managed scanner; its version is detected, JSON can be imported and the managed stage uses native scoped candidate signatures.
- New helpers are not a broad active vulnerability scanner, raw HTTP transport, race engine, gRPC/WebSocket message editor, cryptographic verifier or definitive authorization checker.
- Legacy unselected/unbound operation remains available with an explicit warning. HTTPS CLI tunnels enforce whole-origin grants and connection budgets, not decrypted path rules or exact HTTP message counts.
- Masking is heuristic, not a certification that arbitrary evidence is safe to publish. Legacy raw captures/exports and verbatim scope text retain their established behavior.

## Auto Recon

- `tests/autorecon.test.js` (15 tests, including page-signal scoring/caps and request-header handling verified end to end: every request to the fixture, including screenshot traffic, carried the header and the archive stored only its name) covers scope rules, private-address blocking, source parsing, JavaScript/secret/bucket analysis, API spec parsing, takeover fingerprint evidence rules, APK string scan, authorization downgrade, a passive-only run that sends no request to the target, a full pipeline run against a local fixture server with an injected DNS backend (hosts, exposures, secrets, API, takeover, Chromium screenshots, ZIP and manifest, no checkpoint data in the archive), a stopped run that still writes a complete archive, and the UI routes (validation, single job, cancel, archive download restricted to known names).
- A live passive-only run against `example.com` exercised the public sources. HackerTarget, CertSpotter, RapidDNS, urlscan, crt.sh and subfinder responded; Wayback was slow; Common Crawl's index returned HTTP 504 and was reported as a failed source without stopping the run.
- Active stages have been verified only against local fixtures. No active run against a third-party target was made during development.
- Not claimed: coverage equal to a dedicated tool chain (subfinder with all provider keys, katana, nuclei); takeover and exposure output are candidates that need manual confirmation.
