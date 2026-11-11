const fs = require("node:fs");
const crypto = require("node:crypto");
const { safePath, atomic, redact } = require("./evidence-files");
function sections(markdown) {
  const result = {};
  let current = "preamble";
  for (const line of markdown.split(/\r?\n/)) {
    const heading = /^##\s+(.+)$/.exec(line);
    if (heading) current = heading[1].toLowerCase();
    else (result[current] ||= []).push(line);
  }
  return Object.fromEntries(
    Object.entries(result).map(([k, v]) => [k, v.join("\n").trim()]),
  );
}
function submission(finding, markdown) {
  const parts = sections(markdown),
    review = finding.review || {};
  return {
    id: finding.id || null,
    title:
      review.title ||
      finding.title ||
      /^#\s+(.+)$/m.exec(markdown)?.[1] ||
      "Candidate finding",
    status:
      review.verified === true ? "VERIFIED_BY_TESTER" : "DRAFT_UNVERIFIED",
    severity: review.severity || finding.severity || "UNASSESSED",
    summary:
      review.summary ||
      finding.detail ||
      parts["impact and limitations"] ||
      "Complete summary before submission",
    steps_to_reproduce:
      review.steps ||
      finding.poc ||
      parts["reproduction / poc"] ||
      "NOT TESTED",
    impact: review.impact || parts["impact and limitations"] || "UNVERIFIED",
    proof_of_concept:
      review.poc ||
      finding.poc ||
      parts["reproduction / poc"] ||
      "Attach minimal evidence",
    suggested_fix:
      review.suggestedFix ||
      parts["remediation and retest"] ||
      "Pending verification",
    evidence: finding.evidence || "",
    source_file: finding.file,
    source_sha256: crypto.createHash("sha256").update(markdown).digest("hex"),
  };
}
function findingDocuments(store, target) {
  const t = store.get(target),
    folder = store.folder(t);
  const docs = store.db
    .prepare(
      "SELECT key,document FROM program_records WHERE target=? AND kind='finding' ORDER BY id",
    )
    .all(target);
  const known = new Set(docs.map((r) => JSON.parse(r.document).file));
  const findingFolder = safePath(folder, "findings");
  if (fs.existsSync(findingFolder))
    for (const entry of fs.readdirSync(findingFolder, {
      withFileTypes: true,
    })) {
      if (entry.isSymbolicLink())
        throw Error("Finding export does not follow symbolic links");
      const relative = "findings/" + entry.name;
      if (entry.isFile() && entry.name.endsWith(".md") && !known.has(relative))
        docs.push({
          key:
            "disk-" +
            crypto
              .createHash("sha256")
              .update(relative)
              .digest("hex")
              .slice(0, 16),
          document: JSON.stringify({ file: relative, status: "UNVERIFIED" }),
        });
    }
  return docs;
}
function buildReport(store, target, { findingId } = {}) {
  const t = store.get(target),
    folder = store.folder(t),
    docs = findingDocuments(store, target);
  const items = [];
  let size = 0;
  for (const row of docs) {
    if (findingId && row.key !== findingId) continue;
    const d = { ...JSON.parse(row.document), id: row.key };
    if (!d.file?.startsWith("findings/"))
      throw Error("Invalid finding source path");
    const file = safePath(folder, d.file);
    const stat = fs.statSync(file);
    size += stat.size;
    if (
      stat.size > 1024 * 1024 ||
      size > 10 * 1024 * 1024 ||
      items.length >= 200
    )
      throw Error(
        "Report limit exceeded: export fewer than 200 findings / 10 MiB",
      );
    const original = fs.readFileSync(file, "utf8"),
      markdown = redact(original),
      structured = submission(d, markdown);
    structured.source_sha256 = crypto
      .createHash("sha256")
      .update(original)
      .digest("hex");
    items.push({ structured: redact(structured), markdown });
  }
  if (findingId && !items.length) throw Error("Unknown finding");
  const report = {
    format: "HackerOne-style fields; no platform API submission",
    target: t.name,
    status: "Contains drafts unless individually verified by a tester",
    generatedAt: new Date().toISOString(),
    findings: items.map((x) => x.structured),
  };
  const markdown =
    "# Security review: " +
    redact(t.name) +
    "\n\nGenerated report. Preserve scope authorization; review drafts and sensitive content before submission. No issue was submitted to a platform.\n\n" +
    items
      .map(
        ({ structured: d, markdown: m }, i) =>
          `# ${i + 1}. ${d.title}\n\nStatus: ${d.status}\nSeverity: ${d.severity}\n\n## Summary\n${d.summary}\n\n## Steps to reproduce\n${d.steps_to_reproduce}\n\n## Impact\n${d.impact}\n\n## Proof of concept\n${d.proof_of_concept}\n\n## Suggested fix\n${d.suggested_fix}\n\n## Original finding (${d.source_file})\n${m}\n`,
      )
      .join("\n---\n\n");
  const stem = findingId ? "finding-" + findingId : "all-findings";
  atomic(folder, "reports/" + stem + ".json", report);
  atomic(folder, "reports/" + stem + ".md", markdown);
  return { report, markdown };
}
function reviewFinding(store, target, id, input) {
  const row = findingDocuments(store, target).find((r) => r.key === id);
  if (!row) throw Error("Unknown finding");
  const d = JSON.parse(row.document),
    review = {};
  for (const field of [
    "title",
    "summary",
    "steps",
    "impact",
    "poc",
    "suggestedFix",
    "severity",
  ]) {
    if (input[field] !== undefined) {
      if (typeof input[field] !== "string" || input[field].length > 20000)
        throw Error("Invalid submission field");
      review[field] = redact(input[field]);
    }
  }
  if (
    input.verified === true &&
    ["summary", "steps", "impact", "poc", "suggestedFix"].some(
      (k) => !review[k]?.trim(),
    )
  )
    throw Error(
      "A tester-verified report requires summary, steps, impact, PoC and fix",
    );
  review.verified = input.verified === true;
  review.reviewedAt = new Date().toISOString();
  d.review = review;
  store.add(target, "finding", id, d);
  const folder = store.folder(store.get(target)),
    file = safePath(folder, d.file),
    original = fs.readFileSync(file, "utf8");
  atomic(
    folder,
    d.file,
    original +
      "\n\n## Submission review " +
      review.reviewedAt +
      "\n\n" +
      Object.entries(review)
        .map(([k, v]) => "- " + k + ": " + String(v))
        .join("\n") +
      "\n",
  );
  return { id, review };
}
module.exports = {
  sections,
  submission,
  buildReport,
  reviewFinding,
  findingDocuments,
};
