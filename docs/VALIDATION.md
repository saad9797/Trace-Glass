# Validation record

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
