const fs = require("node:fs");
const path = require("node:path");

let W;
function engine() {
  if (W) return W;
  W = require("../../vendor/wappalyzer/src/wappalyzer");
  const dir = path.join(__dirname, "../../vendor/wappalyzer/src/technologies");
  W.setTechnologies(
    Object.assign(
      {},
      ...fs
        .readdirSync(dir)
        .filter((f) => f.endsWith(".json"))
        .map((f) => JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"))),
    ),
  );
  W.setCategories(require("../../vendor/wappalyzer/src/categories.json"));
  return W;
}

// Passive fingerprinting of one HTTP response using the vendored Wappalyzer dataset.
function detectTech({ url, headers, html, scriptSrc, meta, cookies }) {
  try {
    const w = engine();
    return w
      .resolve(
        w.analyze({
          url,
          headers: Object.fromEntries(Object.entries(headers || {}).map(([k, v]) => [k.toLowerCase(), [].concat(v).map(String)])),
          html: html || "",
          scriptSrc: scriptSrc || [],
          scripts: "",
          meta: meta || {},
          cookies: cookies || {},
        }),
      )
      .map((x) => ({
        name: x.name,
        version: x.version || "",
        confidence: x.confidence,
        categories: (x.categories || []).map((c) => c.name),
      }));
  } catch {
    return [];
  }
}

const CDN_HEADERS = [
  ["Cloudflare", (h) => h["cf-ray"] || /cloudflare/i.test(h.server || "")],
  ["CloudFront", (h) => h["x-amz-cf-id"] || /cloudfront/i.test(h.via || "")],
  ["Akamai", (h) => /akamai/i.test(h.server || "") || h["x-akamai-transformed"] || h["akamai-grn"]],
  ["Fastly", (h) => h["x-fastly-request-id"] || /fastly/i.test(h["x-served-by"] || "")],
  ["Imperva", (h) => h["x-iinfo"] || h["x-cdn"] === "Imperva"],
  ["Sucuri", (h) => h["x-sucuri-id"]],
  ["Azure Front Door", (h) => h["x-azure-ref"]],
  ["Vercel", (h) => h["x-vercel-id"]],
  ["Netlify", (h) => h["x-nf-request-id"]],
  ["GitHub Pages", (h) => h["x-github-request-id"]],
  ["AWS ELB", (h) => /awselb/i.test(h.server || "")],
];
const detectCdn = (headers) => CDN_HEADERS.filter(([, test]) => test(headers || {})).map(([n]) => n);

module.exports = { detectTech, detectCdn };
