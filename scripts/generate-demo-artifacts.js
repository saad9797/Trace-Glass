const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const Database = require("better-sqlite3");
const { TargetStore } = require("../lib/target-store");
const root = fs.mkdtempSync(path.join(os.tmpdir(), "traceglass-example-")),
  db = new Database(":memory:");
try {
  db.exec(
    "CREATE TABLE sessions(id TEXT PRIMARY KEY,name TEXT,created TEXT);CREATE TABLE traffic(id INTEGER PRIMARY KEY,session TEXT);",
  );
  const store = new TargetStore(db, { root });
  const target = store.create({
    name: "Synthetic local program",
    policy:
      "Policy\nRead-only testing of synthetic data only.\nScope-In\nhttp://127.0.0.1:8088\nScope-Out\nhttp://127.0.0.1:8088/denied",
    reviewed: true,
    activeAllowed: true,
  });
  const owner = store.saveRequest(
    target.id,
    {
      url: "http://127.0.0.1:8088/api/tenants/acme/invoices/42",
      method: "GET",
      headers: { authorization: "Bearer SYNTHETIC_OWNER" },
      body: "",
    },
    {
      status: 200,
      text: JSON.stringify({
        demo: true,
        tenant: "acme",
        invoice: 42,
        total: 100,
      }),
    },
    "synthetic-example:Owner A",
  );
  const other = store.saveRequest(
    target.id,
    {
      url: "http://127.0.0.1:8088/api/tenants/acme/invoices/42",
      method: "GET",
      headers: { authorization: "Bearer SYNTHETIC_OTHER" },
      body: "",
    },
    {
      status: 200,
      text: JSON.stringify({
        demo: true,
        tenant: "acme",
        invoice: 42,
        total: 100,
      }),
    },
    "synthetic-example:Other tenant B",
  );
  store.add(target.id, "endpoint", "GET /login", {
    url: "http://127.0.0.1:8088/login",
    method: "GET",
    authObserved: false,
    params: [],
    source: "synthetic-example",
  });
  store.add(target.id, "endpoint", "GET /upload", {
    url: "http://127.0.0.1:8088/upload",
    method: "GET",
    authObserved: false,
    params: ["attachment"],
    source: "synthetic-example",
  });
  store.note(target.id, {
    text: "Access-control slice has the strongest direct evidence: an ID-bearing invoice route observed with two synthetic account labels. Verify tenant membership and expected denial before concluding anything.",
    evidence:
      "requests/" + owner.id + ".json and requests/" + other.id + ".json",
  });
  store.finding(target.id, {
    title: "Synthetic tenant-invoice comparison requires review",
    url: "http://127.0.0.1:8088/api/tenants/acme/invoices/42",
    slice: "access-control",
    attackerModel:
      "Synthetic authenticated account B in a separate tenant (ownership must be confirmed)",
    evidence: "requests/" + owner.id + ".json, requests/" + other.id + ".json",
    invariant: "UNVERIFIED: tenant B should not read tenant acme invoice 42",
    poc: "Synthetic documentation fixture only; not a live finding. Confirm ownership and intended denial, then compare the saved request pair. A 200 response alone is insufficient.",
    severity: "UNASSESSED",
  });
  store.materialize(target.id);
  const dest = path.resolve("docs/examples/local-demo");
  fs.mkdirSync(dest, { recursive: true });
  // Additive copies; no existing user evidence is removed.
  fs.cpSync(store.folder(target), dest, { recursive: true });
  fs.writeFileSync(
    path.join(dest, "README.md"),
    "# Synthetic agent-readable example\n\nThese are generated local demonstration records, not findings about a real target. Start with scope.md, THREAT_MODEL.md and recon/slice-priority.md. The highest supported slice is access control: inspect the two labeled invoice request snapshots, state the expected tenant boundary, then verify ownership and response semantics. All candidate invariants and severity remain UNVERIFIED/UNASSESSED. No AI API was called. Regenerate with npm run demo:artifacts.\n",
  );
  console.log("Generated synthetic artifact example: " + dest);
} finally {
  db.close();
  if (!path.resolve(root).startsWith(path.resolve(os.tmpdir()) + path.sep))
    throw Error("Unexpected cleanup directory");
  fs.rmSync(root, { recursive: true, force: true });
}
