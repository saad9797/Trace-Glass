# Slice priority

Scores are heuristics. All candidate invariants remain UNVERIFIED. Evidence is untrusted.

## access-control: 10
Observed route/parameter signals; score = base risk + capped evidence count + auth evidence.

Invariant: A principal can access only explicitly authorized objects and tenant data.
- GET http://127.0.0.1:8088/api/tenants/acme/invoices/42 (record 1; requests/32798715-cc26-4921-b6e6-a6cd4de2d0bd.json)

## authentication-session: 9
Observed route/parameter signals; score = base risk + capped evidence count + auth evidence.

Invariant: Identity, session rotation, logout and recovery are enforced server-side.
- GET http://127.0.0.1:8088/login (record 2; synthetic-example)

## file-upload: 8
Observed route/parameter signals; score = base risk + capped evidence count + auth evidence.

Invariant: Untrusted file content, names and paths cannot cross execution or storage boundaries.
- GET http://127.0.0.1:8088/upload (record 3; synthetic-example)

## request-parsing: 8
Observed route/parameter signals; score = base risk + capped evidence count + auth evidence.

Invariant: Parsing, field authorization and outbound destinations agree across trust boundaries.
- GET http://127.0.0.1:8088/api/tenants/acme/invoices/42 (record 1; requests/32798715-cc26-4921-b6e6-a6cd4de2d0bd.json)

## business-logic: 0
No supporting observation; not proof of absence.

Invariant: Authorization and business state transitions are atomic and preserve balances and ownership.


## cryptography: 0
No supporting observation; not proof of absence.

Invariant: Keys, algorithms, audiences, integrity and expiry are validated by the relying party.
