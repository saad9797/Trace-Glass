const http2 = require("node:http2");
const { performance } = require("node:perf_hooks");
const crypto = require("node:crypto");
const { requestSpec, sendRequest } = require("../workbench");
function statistics(outcomes, releases) {
  const times = outcomes.map((o) => o.duration).filter(Number.isFinite),
    mean = times.reduce((a, b) => a + b, 0) / (times.length || 1),
    distribution = {};
  for (const o of outcomes) {
    const key = (o.status || "error") + ":" + (o.bodyHash || o.error || "");
    distribution[key] = (distribution[key] || 0) + 1;
  }
  return {
    count: outcomes.length,
    minMs: times.length ? Math.min(...times) : 0,
    maxMs: times.length ? Math.max(...times) : 0,
    meanMs: mean,
    stddevMs: Math.sqrt(
      times.reduce((a, b) => a + (b - mean) ** 2, 0) / (times.length || 1),
    ),
    releaseSpreadMs: releases.length
      ? Math.max(...releases) - Math.min(...releases)
      : 0,
    outcomeDistribution: distribution,
    distinctOutcomes: Object.keys(distribution).length,
  };
}
function outcome(response, index) {
  return {
    index,
    status: response.status || 0,
    duration: response.duration || 0,
    size: response.size || 0,
    error: response.error || "",
    bodyHash: crypto
      .createHash("sha256")
      .update(Buffer.from(response.bodyBase64 || "", "base64"))
      .digest("hex"),
  };
}
async function runRace(input, { signal, guard = () => {} } = {}) {
  signal = signal
    ? AbortSignal.any([signal, AbortSignal.timeout(20000)])
    : AbortSignal.timeout(20000);
  const spec = requestSpec({ ...input, headers: input.headers || {} }),
    count = Number(input.count || 5);
  if (!Number.isInteger(count) || count < 2 || count > 10)
    throw Error("Race count must be 2–10");
  if (input.allowBurst !== true)
    throw Error(
      "Explicitly authorize this bounded burst under the program policy",
    );
  if (spec.body.length > 65536) throw Error("Race body limit is 64 KiB");
  const mode = input.mode || "h2-barrier";
  if (!["h2-barrier", "http1-parallel"].includes(mode))
    throw Error("Unknown race mode");
  for (let i = 0; i < count; i++)
    guard(spec.url, {
      method: spec.method,
      headers: spec.headers,
      active: true,
      automation: true,
    });
  signal?.throwIfAborted();
  const responses = [],
    releases = [],
    start = performance.now();
  let early = false;
  if (mode === "http1-parallel") {
    const settled = await Promise.allSettled(
      Array.from({ length: count }, () => {
        guard(spec.url, {
          method: spec.method,
          headers: spec.headers,
          active: true,
          automation: true,
        });
        releases.push(performance.now() - start);
        return sendRequest(spec, {
          signal,
          timeout: 10000,
          maxBody: 1024 * 1024,
        });
      }),
    );
    settled.forEach((r) =>
      responses.push(
        r.status === "fulfilled"
          ? r.value
          : {
              status: 0,
              duration: 0,
              size: 0,
              error: r.reason.message,
              bodyBase64: "",
              headers: [],
              text: "",
            },
      ),
    );
  } else {
    const url = new URL(spec.url);
    const client = http2.connect(url.origin, {
      rejectUnauthorized: true,
      settings: { enablePush: false },
    });
    client.on("error", () => {});
    const streams = [];
    let timer;
    const abort = () =>
      client.destroy(signal?.reason || Error("Race cancelled"));
    signal?.addEventListener("abort", abort, { once: true });
    try {
      await new Promise((resolve, reject) => {
        timer = setTimeout(
          () => reject(Error("HTTP/2 connection timeout")),
          10000,
        );
        client.once("remoteSettings", () => {
          clearTimeout(timer);
          resolve();
        });
        client.once("error", reject);
      });
      signal?.throwIfAborted();
      if (client.remoteSettings.maxConcurrentStreams < count)
        throw Error("Peer stream limit is below the requested burst size");
      const headers = {
        ":method": spec.method,
        ":path": url.pathname + url.search,
        ":authority": url.host,
        ":scheme": url.protocol.slice(0, -1),
      };
      for (const [k, v] of Object.entries(spec.headers))
        if (
          ![
            "host",
            "connection",
            "content-length",
            "transfer-encoding",
            "keep-alive",
            "proxy-connection",
            "upgrade",
            "te",
          ].includes(k)
        )
          headers[k] = v;
      headers["content-length"] = String(spec.body.length);
      let released = false;
      const completions = [];
      for (let i = 0; i < count; i++) {
        guard(spec.url, {
          method: spec.method,
          headers: spec.headers,
          active: true,
          automation: true,
        });
        const stream = client.request(headers, { endStream: false }),
          chunks = [];
        let size = 0,
          responseHeaders = {},
          error = "",
          done = false,
          releaseAt = performance.now();
        streams.push(stream);
        completions.push(
          new Promise((resolve) => {
            const finish = () => {
              if (done) return;
              done = true;
              responses[i] = {
                status: Number(responseHeaders[":status"]) || 0,
                headers: Object.entries(responseHeaders)
                  .filter(([k]) => !k.startsWith(":"))
                  .map(([name, value]) => ({ name, value: String(value) })),
                text: Buffer.concat(chunks).toString("utf8"),
                bodyBase64: Buffer.concat(chunks).toString("base64"),
                size,
                duration: Math.max(0, performance.now() - releaseAt),
                error,
              };
              resolve();
            };
            stream.on("response", (h) => {
              responseHeaders = h;
              if (!released) early = true;
            });
            stream.on("data", (b) => {
              size += b.length;
              if (size > 1024 * 1024) {
                error = "Race response exceeds 1 MiB";
                stream.close(http2.constants.NGHTTP2_CANCEL);
              } else chunks.push(b);
            });
            stream.on("error", (e) => {
              error = e.message;
              finish();
            });
            stream.on("end", finish);
            stream.on("close", finish);
            stream.release = () => {
              releaseAt = performance.now();
              releases.push(releaseAt - start);
              stream.end(spec.body.length ? spec.body.subarray(-1) : undefined);
            };
          }),
        );
        if (spec.body.length > 1)
          await new Promise((resolve, reject) =>
            stream.write(spec.body.subarray(0, -1), (e) =>
              e ? reject(e) : resolve(),
            ),
          );
      }
      // PING warms the shared connection; no socket-cork or single-packet claim.
      await new Promise((resolve, reject) =>
        client.ping((e) => (e ? reject(e) : resolve())),
      );
      signal?.throwIfAborted();
      for (let i = 0; i < count; i++)
        guard(spec.url, {
          method: spec.method,
          headers: spec.headers,
          active: true,
          automation: true,
        });
      released = true;
      for (const stream of streams) stream.release();
      const expiry = new Promise((_, reject) => {
        timer = setTimeout(() => reject(Error("Race response timeout")), 12000);
      });
      await Promise.race([Promise.all(completions), expiry]);
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
      for (const stream of streams) stream.close();
      client.destroy();
    }
  }
  signal?.throwIfAborted();
  const outcomes = responses.map(outcome);
  return {
    mode,
    request: {
      url: spec.url,
      method: spec.method,
      headers: spec.headers,
      body: spec.body.toString(input.encoding === "base64" ? "base64" : "utf8"),
      encoding: input.encoding === "base64" ? "base64" : "utf8",
    },
    responses,
    outcomes,
    statistics: statistics(outcomes, releases),
    respondedBeforeRelease: early,
    limitation:
      mode === "h2-barrier"
        ? "HTTP/2 final-byte/END_STREAM barrier over one session. TCP packet coalescing and server-side concurrency are not guaranteed. Some servers act on headers before release."
        : "Concurrent HTTP/1.1 baseline over separate requests. Not a single-packet technique.",
    verdict:
      "UNVERIFIED: outcome variance or multiple successful responses alone does not prove a race vulnerability.",
  };
}
module.exports = { runRace, statistics };
