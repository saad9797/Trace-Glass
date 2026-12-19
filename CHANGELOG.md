# Changelog

## Unreleased — Auto Recon

### Added

- Auto Recon: one command (`npm run recon -- <domain> --authorized`) or one tab that runs passive subdomain discovery, archive history, DNS resolution, HTTP probing, crawling, exposure/API checks, JavaScript analysis, takeover and cloud-storage checks, prioritisation and screenshots, then writes a numbered, browsable ZIP with a `00-START-HERE.md`. See docs/AUTORECON.md.
- Page-signal prioritisation: passive landing-page evidence (login, SSO, upload, debug/verbose errors, secret candidates, TLS state, cookie and CORS handling, non-standard ports) feeds the host ranking with per-group caps, and debug pages, stack traces and secret candidates are reported as findings.
- `--header` / UI field for programs that require an identifying request header; sent only to in-scope hosts.
- Scope and safety controls: explicit authorization for active stages, per-host scope enforcement including redirects and connection-time DNS validation, private-address blocking, request/time budgets, resumable checkpoints and partial archives on Ctrl+C or time limit.

## Unreleased continuation — 2026-11-12

### Added

- Original self-hosted OOB receiver with separate control and callback endpoints, authoritative UDP DNS and SMTP sinks, bounded expiring registrations and per-test polling capabilities. No public OAST fallback, cloud key or automatic third-party registration.
- Unique HTTP/DNS/SMTP payloads, explicit scoped injection and Repeater correlation, token/timestamp-linked callbacks, watch/stop controls, request evidence and automatic UNVERIFIED finding drafts.
- Dedicated Race Test view: HTTP/2 final-byte/END_STREAM barrier and explicitly weaker HTTP/1.1 concurrent baseline, bounded bursts, prepared/completed request evidence, outcome hashes, timing statistics and cancellation. No guaranteed single-TCP-packet claim.
- Explicit GraphQL introspection and query/variable editing with Repeater handoff; live browser WebSocket text/binary interception, edited forwarding, drop, replay and evidence logs.
- A shared structured comparer for raw/pasted/stored requests and responses, status/headers/JSON/text/timing differences and authorization-result rendering.
- Submission review fields, individual and bulk Markdown / HackerOne-style JSON reports, including disk-authored Markdown drafts and original-source fingerprints. No platform submission is performed.
- Inferred OpenAPI 3.1-style inventory from saved target traffic, observed parameter/body/response shapes and auth-header presence with bounded coverage and explicit uncertainty.
- New local advanced fixtures, OOB/DNS/SMTP/HTTP2/WebSocket tests, and extended agent-readable active-test artifacts.

### Explicitly deferred

- Full gRPC decoding/editing; raw-framing request smuggling; cache-poisoning detectors; mass-assignment verdicts; production-grade Interactsh wire compatibility and exact single-packet transport control. Reasons and support levels are in docs/FEATURE_ANALYSIS.md.

The original implementation record below is historical; continuation capabilities supersede its older “not implemented” statements where explicitly listed above.

## Unreleased — 2026-11-11

### Added

- Per-program, disk-backed workspaces with exact verbatim policy, conservative explicit scope rules, exclusions, review/active switches and persisted rate/wordlist profiles.
- Additive Scope & Tools panel inside Recon, startup tool discovery/version hints, configurable executable paths and dry-run previews.
- Managed asynchronous pipeline stages, native fallbacks, progress, capped output/time, cancellation, scope-gated CLI egress, stable inventories/diffs and a global network stop/resume control.
- Deterministic threat models, evidence-linked slice priorities, masked bounded HTTP snapshots, hypothesis logs and UNVERIFIED candidate write-ups for external agents to read without an AI key.
- Read-only two-account comparison, bounded explicit-value GET/HEAD replay and offline Base64/URL/JSON/JWT inspection.
- Native takeover-candidate signatures and scoped subzy JSON import; optional reviewed HTTP-only Nuclei templates with public OOB disabled.
- Synthetic local demo, scope/adapter/filesystem/redaction/performance fixtures and browser/real-CLI integration checks.
- Research record, product comparison matrix, API/workflow guide and root threat-model template.

### Changed (additive compatibility)

- Program-bound capture, interception, Repeater and existing recon use optional scope callbacks. Legacy unbound/unselected behavior remains available with an unscoped warning.
- Managed browser redirects pause for separately guarded navigation; original redirect metadata is retained in x-traceglass headers. This prevents Chromium redirect-hop routing gaps. Legacy redirect handling is unchanged.
- New inventory uses indexed keyset pages. Existing capture/history and raw exports keep their previous behavior; they are not retroactively sanitized or claimed to be benchmarked at 100k full-text rows.

### Known limitations

- Not a full Burp Professional replacement, system MITM proxy, raw-framing/race engine, gRPC/WebSocket message editor, cryptographic verifier or general vulnerability scanner.
- HTTPS CLI tunnels enforce whole-origin grants, not decrypted path rules or exact per-request budgets. Trusted executables are cooperative proxy clients, not sandboxed plugins.
- Managed subzy uses native guarded checks because the installed upstream transport has no scoped proxy/redirect contract. Additional detected tools do not imply execution adapters.
- Complete self-hosted OOB correlation, live OSV querying, advanced auth/session automation and full protocol-specific scanning are not implemented.
- Docker and live passive-provider/Katana/gau/Nuclei/self-hosted-OOB validation were unavailable or deliberately not run; see the verification guide. Header/takeover/authorization candidates require manual verification.
