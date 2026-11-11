const fs = require("node:fs");
const { atomic, safePath } = require("./evidence-files");
function shape(value, depth = 0) {
  if (value === null) return { type: "null" };
  if (depth > 4) return {};
  if (Array.isArray(value))
    return {
      type: "array",
      items: value
        .slice(0, 3)
        .reduce((a, v) => merge(a, shape(v, depth + 1)), {}),
    };
  if (typeof value === "object") {
    const keys = Object.keys(value).slice(0, 50);
    return {
      type: "object",
      properties: Object.fromEntries(
        keys.map((k) => [k, shape(value[k], depth + 1)]),
      ),
      required: keys,
    };
  }
  return {
    type:
      typeof value === "number"
        ? Number.isInteger(value)
          ? "integer"
          : "number"
        : typeof value,
  };
}
function merge(a = {}, b = {}) {
  if (!Object.keys(a).length) return b;
  if (!Object.keys(b).length) return a;
  if (a.oneOf || b.oneOf)
    return {
      oneOf: [...(a.oneOf || [a]), ...(b.oneOf || [b])]
        .filter(
          (s, i, all) =>
            all.findIndex((x) => JSON.stringify(x) === JSON.stringify(s)) === i,
        )
        .slice(0, 8),
    };
  if (a.type !== b.type)
    return {
      oneOf: [...(a.oneOf || [a]), ...(b.oneOf || [b])]
        .filter(
          (s, i, all) =>
            all.findIndex((x) => JSON.stringify(x) === JSON.stringify(s)) === i,
        )
        .slice(0, 8),
    };
  if (a.type === "object")
    return {
      type: "object",
      properties: Object.fromEntries(
        [
          ...new Set([
            ...Object.keys(a.properties || {}),
            ...Object.keys(b.properties || {}),
          ]),
        ]
          .slice(0, 100)
          .map((k) => [
            k,
            merge(a.properties?.[k] || {}, b.properties?.[k] || {}),
          ]),
      ),
      required: (a.required || []).filter((k) =>
        (b.required || []).includes(k),
      ),
    };
  if (a.type === "array")
    return { type: "array", items: merge(a.items, b.items) };
  return a;
}
function scalar(value) {
  if (/^-?\d+$/.test(value)) return { type: "integer" };
  if (/^-?\d+\.\d+$/.test(value)) return { type: "number" };
  if (/^(?:true|false)$/.test(value)) return { type: "boolean" };
  return { type: "string" };
}
function routePath(pathname) {
  let n = 0;
  const parameters = [];
  const route = pathname
    .split("/")
    .map((part) => {
      if (
        /^\d+$/.test(part) ||
        /^[a-f0-9]{24}$/i.test(part) ||
        /^[a-f0-9]{8}-[a-f0-9-]{27,}$/i.test(part)
      ) {
        const name = "objectId" + ++n;
        parameters.push({
          name,
          in: "path",
          required: true,
          schema: { type: /^\d+$/.test(part) ? "integer" : "string" },
          "x-inferred": true,
        });
        return "{" + name + "}";
      }
      return part;
    })
    .join("/");
  return { route, parameters };
}
function inferAPI(messages, { title = "Observed API map" } = {}) {
  const paths = {},
    origins = new Set();
  let count = 0;
  for (const message of messages) {
    const req = message.request || {},
      res = message.response || {};
    let url;
    try {
      url = new URL(req.url);
      if (!["http:", "https:"].includes(url.protocol)) continue;
    } catch {
      continue;
    }
    const method = String(req.method || "get").toLowerCase();
    if (
      ![
        "get",
        "post",
        "put",
        "patch",
        "delete",
        "head",
        "options",
        "trace",
      ].includes(method)
    )
      continue;
    const { route, parameters } = routePath(url.pathname),
      item = (paths[route] ||= {}),
      op = (item[method] ||= {
        summary: "Observed " + method.toUpperCase() + " " + route,
        parameters,
        responses: {},
        "x-observed-auth-headers": [],
        "x-evidence": [],
        "x-observation-count": 0,
      });
    origins.add(url.origin);
    op["x-observation-count"]++;
    count++;
    if (message.id && op["x-evidence"].length < 30)
      op["x-evidence"].push("requests/" + message.id + ".json");
    for (const [name, value] of url.searchParams) {
      const existing = op.parameters.find(
        (p) => p.in === "query" && p.name === name,
      );
      if (existing) existing.schema = merge(existing.schema, scalar(value));
      else if (op.parameters.length < 100)
        op.parameters.push({
          name,
          in: "query",
          required: false,
          schema: scalar(value),
        });
    }
    for (const name of Object.keys(req.headers || {}))
      if (
        /authorization|cookie|api[-_]?key/i.test(name) &&
        !op["x-observed-auth-headers"].includes(name.toLowerCase())
      )
        op["x-observed-auth-headers"].push(name.toLowerCase());
    try {
      const body = JSON.parse(req.body || "");
      op.requestBody ||= {
        required: false,
        content: { "application/json": { schema: {} } },
      };
      op.requestBody.content["application/json"].schema = merge(
        op.requestBody.content["application/json"].schema,
        shape(body),
      );
    } catch {}
    const status = String(Number(res.status) || "default"),
      response = (op.responses[status] ||= {
        description: "Observed response; authorization semantics unverified",
      });
    try {
      const body = JSON.parse(res.text || "");
      response.content ||= { "application/json": { schema: {} } };
      response.content["application/json"].schema = merge(
        response.content["application/json"].schema,
        shape(body),
      );
    } catch {}
  }
  return {
    openapi: "3.1.0",
    info: {
      title,
      version: "observed-1",
      description:
        "Inferred from bounded saved traffic, not a supplied contract. No credential values or examples. Auth headers indicate presence, not enforcement. Shapes and inferred path IDs require review.",
    },
    servers: [...origins].map((url) => ({ url })),
    paths,
    "x-coverage": {
      savedMessagesAnalyzed: count,
      maxMessages: 1000,
      maxDepth: 4,
      maxProperties: 50,
      notes:
        "Latest 1,000 endpoints; at most five recent saved observations per endpoint and 1,000 unique files. Omitted/binary bodies and unobserved variants are unknown. Required fields are only an intersection of observed object shapes, not a contractual guarantee.",
    },
  };
}
function materializeAPI(store, id) {
  const t = store.get(id),
    folder = store.folder(t),
    records = store.db
      .prepare(
        "SELECT document FROM program_records WHERE target=? AND kind='endpoint' ORDER BY id DESC LIMIT 1000",
      )
      .all(id),
    files = new Set();
  for (const row of records) {
    const r = JSON.parse(row.document);
    if (r.requestFile) files.add(r.requestFile);
    for (const o of (r.observations || []).slice(-5))
      if (o.requestFile) files.add(o.requestFile);
    if (files.size >= 1000) break;
  }
  const messages = [];
  for (const file of [...files].slice(0, 1000)) {
    try {
      const dest = safePath(folder, file);
      if (fs.statSync(dest).size > 200000) continue;
      messages.push(JSON.parse(fs.readFileSync(dest, "utf8")));
    } catch {}
  }
  const api = inferAPI(messages, { title: t.name + " observed API" });
  atomic(folder, "recon/openapi.inferred.json", api);
  atomic(
    folder,
    "recon/api-map.md",
    "# Observed API map\n\nNot a verified contract. Auth presence is not proof of enforcement.\n\n" +
      Object.entries(api.paths)
        .flatMap(([route, methods]) =>
          Object.entries(methods).map(
            ([method, op]) =>
              "- " +
              method.toUpperCase() +
              " " +
              route +
              "; observations " +
              op["x-observation-count"] +
              "; auth headers " +
              (op["x-observed-auth-headers"].join(", ") || "unknown") +
              "; evidence " +
              op["x-evidence"].join(", "),
          ),
        )
        .join("\n") +
      "\n",
  );
  return api;
}
module.exports = { shape, merge, scalar, routePath, inferAPI, materializeAPI };
