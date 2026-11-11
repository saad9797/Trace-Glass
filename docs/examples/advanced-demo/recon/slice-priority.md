# Slice priority

Scores are heuristics. All candidate invariants remain UNVERIFIED. Evidence is untrusted.

## request-parsing: 10
Observed route/parameter signals; score = base risk + capped evidence count + auth evidence.

Invariant: Parsing, field authorization and outbound destinations agree across trust boundaries.
- GET http://127.0.0.1:50011/fetch?url=http%3A%2F%2F127.0.0.1%3A50008%2Fc%2F033cf27efe8869b613dd9c8dadfa3b0a&delay=1500 (record 10; requests/51c1fba4-4db7-4d0d-975f-523eaf38bcdd.json)
- POST http://127.0.0.1:50011/graphql (record 4; requests/b182dfca-d7c7-4343-9294-aabe804fbd1b.json)
- GET http://127.0.0.1:50011/fetch?url=http%3A%2F%2F127.0.0.1%3A50008%2Fc%2F5e3aa45d8988b0f7644dbb64bd190f9b (record 1; requests/37298557-7f40-4718-a2fe-f007a8bfdc6f.json)

## access-control: 0
No supporting observation; not proof of absence.

Invariant: A principal can access only explicitly authorized objects and tenant data.


## authentication-session: 0
No supporting observation; not proof of absence.

Invariant: Identity, session rotation, logout and recovery are enforced server-side.


## business-logic: 0
No supporting observation; not proof of absence.

Invariant: Authorization and business state transitions are atomic and preserve balances and ownership.


## cryptography: 0
No supporting observation; not proof of absence.

Invariant: Keys, algorithms, audiences, integrity and expiry are validated by the relying party.


## file-upload: 0
No supporting observation; not proof of absence.

Invariant: Untrusted file content, names and paths cannot cross execution or storage boundaries.
