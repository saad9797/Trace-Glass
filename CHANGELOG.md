# Changelog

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
