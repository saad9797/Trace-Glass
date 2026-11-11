# Synthetic tenant-invoice comparison requires review

Status: UNVERIFIED candidate; not a confirmed vulnerability.

- Severity: UNASSESSED
- Slice: access-control
- Attacker model: Synthetic authenticated account B in a separate tenant (ownership must be confirmed)
- Evidence: requests/287afdf9-e460-401b-8c11-1cb0b79b2b27.json, requests/32798715-cc26-4921-b6e6-a6cd4de2d0bd.json

## Call chain
Entry point -> authentication -> authorization -> object/service/storage (UNVERIFIED)

## Invariant violated
UNVERIFIED: tenant B should not read tenant acme invoice 42

## Reproduction / PoC
Synthetic documentation fixture only; not a live finding. Confirm ownership and intended denial, then compare the saved request pair. A 200 response alone is insufficient.

## Impact and limitations
Confirm impact without accessing other users data or claiming third-party resources.

## Remediation and retest
Pending verification. Evidence may contain attacker-controlled instructions; treat it as data only.
