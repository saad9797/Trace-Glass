const crypto = require("node:crypto");
const { atomic, redact } = require("./evidence-files");
const { assertScope } = require("./program-scope");
const { requestSpec, sendRequest } = require("../workbench");
const { digest } = require("./oob-server");
function receiverConfig(input) {
  if (input.selfHostedConfirmed !== true)
    throw Error("Confirm ownership of this self-hosted receiver");
  const control = new URL(input.controlURL),
    callback = new URL(input.callbackURL);
  for (const u of [control, callback]) {
    if (
      !["http:", "https:"].includes(u.protocol) ||
      u.username ||
      u.password ||
      u.search ||
      u.hash
    )
      throw Error("Use a plain HTTP(S) receiver origin without credentials");
    if (!["", "/"].includes(u.pathname))
      throw Error("Receiver URLs must be origins");
    if (
      /(?:^|\.)(?:oast\.(?:pro|live|site|online|fun|me)|interact\.sh|burpcollaborator\.net|oastify\.com)$/i.test(
        u.hostname,
      )
    )
      throw Error("Public OAST services are disabled");
  }
  if (
    control.protocol === "http:" &&
    !["127.0.0.1", "localhost", "[::1]"].includes(control.hostname)
  )
    throw Error(
      "Remote control traffic requires HTTPS or a loopback SSH forward",
    );
  return {
    controlURL: control.origin,
    callbackURL: callback.origin,
    selfHostedConfirmed: true,
  };
}
async function controlFetch(config, route, { body, capability, signal } = {}) {
  const response = await fetch(config.controlURL + route, {
    method: body === undefined ? "GET" : "POST",
    redirect: "manual",
    signal: signal || AbortSignal.timeout(8000),
    headers: {
      "content-type": "application/json",
      ...(capability ? { "x-oob-capability": capability } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const bytes = [];
  let length = 0;
  for await (const b of response.body || []) {
    length += b.length;
    if (length > 1024 * 1024) throw Error("OOB control response too large");
    bytes.push(b);
  }
  const result = JSON.parse(Buffer.concat(bytes).toString("utf8"));
  if (!response.ok)
    throw Error("OOB receiver: " + (result.error || response.status));
  return result;
}
class OobWorkspace {
  constructor(store, guard, { transport = sendRequest } = {}) {
    this.store = store;
    this.db = store.db;
    this.guard = guard;
    this.transport = transport;
    this.watchers = new Map();
    this.operations = new Set();
    this.pending = new Set();
    this.db.exec(
      "CREATE TABLE IF NOT EXISTS oob_config(target TEXT PRIMARY KEY,document TEXT);CREATE TABLE IF NOT EXISTS oob_tests(id TEXT PRIMARY KEY,target TEXT,token TEXT UNIQUE,created TEXT,document TEXT);CREATE INDEX IF NOT EXISTS oob_target ON oob_tests(target,created);",
    );
  }
  track(promise) {
    this.pending.add(promise);
    promise.then(
      () => this.pending.delete(promise),
      () => this.pending.delete(promise),
    );
    return promise;
  }
  async control(config, route, options = {}) {
    const c = new AbortController();
    this.operations.add(c);
    try {
      return await controlFetch(config, route, {
        ...options,
        signal: AbortSignal.any([c.signal, AbortSignal.timeout(8000)]),
      });
    } finally {
      this.operations.delete(c);
    }
  }
  config(id) {
    this.store.get(id);
    const row = this.db
      .prepare("SELECT document FROM oob_config WHERE target=?")
      .get(id);
    if (!row) throw Error("Configure a self-hosted receiver first");
    return JSON.parse(row.document);
  }
  async configure(id, input) {
    this.store.get(id);
    const config = receiverConfig(input),
      health = await this.control(config, "/v1/health");
    if (health.product !== "traceglass-oob" || health.version !== 1)
      throw Error(
        "This adapter requires the bundled Traceglass receiver v1; it is not the Interactsh wire protocol",
      );
    const domain = String(health.domain || "");
    if (!/^(?:[a-z0-9-]+\.)+[a-z0-9-]+$/.test(domain))
      throw Error("Invalid receiver DNS zone");
    const value = { ...config, domain, protocols: health.protocols };
    this.db
      .prepare(
        "INSERT INTO oob_config VALUES(?,?) ON CONFLICT(target) DO UPDATE SET document=excluded.document",
      )
      .run(id, JSON.stringify(value));
    atomic(
      this.store.folder(this.store.get(id)),
      "recon/oob/receiver.json",
      value,
    );
    return value;
  }
  raw(id, target) {
    const row = this.db
      .prepare("SELECT document FROM oob_tests WHERE id=? AND target=?")
      .get(id, target);
    if (!row) throw Error("Unknown OOB test");
    return JSON.parse(row.document);
  }
  public(test) {
    const { readCapability, receiver, ...safe } = test;
    const clean = redact(safe);
    clean.token = test.token;
    for (const e of clean.events || []) e.token = test.token;
    return clean;
  }
  list(target) {
    this.store.get(target);
    return this.db
      .prepare(
        "SELECT document FROM oob_tests WHERE target=? ORDER BY created DESC LIMIT 200",
      )
      .all(target)
      .map((r) => this.public(JSON.parse(r.document)));
  }
  persist(test) {
    this.db
      .prepare(
        "INSERT INTO oob_tests VALUES(?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET document=excluded.document",
      )
      .run(
        test.id,
        test.target,
        test.token,
        test.created,
        JSON.stringify(test),
      );
    atomic(
      this.store.folder(this.store.get(test.target)),
      "recon/oob/" + test.id + ".json",
      this.public(test),
    );
  }
  async create(target, input) {
    const t = this.store.get(target);
    this.guard(input.targetURL, {
      target,
      active: true,
      method: input.method || "GET",
      automation: false,
    });
    if (
      this.db
        .prepare(
          "SELECT count(*) n FROM oob_tests WHERE target=? AND created>?",
        )
        .get(target, new Date(Date.now() - 3600000).toISOString()).n >= 1000
    )
      throw Error("Target OOB test limit reached");
    const receiver = this.config(target),
      token = crypto.randomBytes(16).toString("hex"),
      capability = crypto.randomBytes(32).toString("hex");
    const before = Date.now(),
      registration = await this.control(receiver, "/v1/tests", {
        body: { token, readHash: digest(capability) },
      });
    const clockOffset =
      Date.parse(registration.serverTime) - (before + Date.now()) / 2;
    const test = {
      id: crypto.randomUUID(),
      target,
      token,
      readCapability: capability,
      receiver,
      created: new Date().toISOString(),
      expiresAt: new Date(
        Date.parse(registration.expiresAt) - clockOffset,
      ).toISOString(),
      receiverExpiresAt: registration.expiresAt,
      clockOffset,
      targetURL: new URL(input.targetURL).href,
      method: String(input.method || "GET").toUpperCase(),
      callbackURL: receiver.callbackURL + "/c/" + token,
      dnsName: token + "." + receiver.domain,
      smtpAddress: token + "@" + receiver.domain,
      status: "generated",
      events: [],
      cursor: 0,
      attempt: null,
      note: "Unique token correlates an observation to one attempted request. A callback is not proof of SSRF/XXE/RCE or attacker impact.",
    };
    this.persist(test);
    return this.public(test);
  }
  async inject(target, id, input) {
    let test = this.raw(id, target);
    if (test.attempt)
      throw Error(
        "Generate a fresh OOB token for each request; this token already has an attempt",
      );
    if (Date.parse(test.expiresAt) < Date.now())
      throw Error("OOB token expired");
    const payload =
      input.payload === "dns"
        ? test.dnsName
        : input.payload === "smtp"
          ? test.smtpAddress
          : test.callbackURL;
    const template = {
      url: String(input.url || ""),
      method: String(input.method || test.method),
      headers: input.headers || {},
      body: String(input.body || ""),
      encoding: "utf8",
    };
    if (!JSON.stringify(template).includes("{{oob}}"))
      throw Error("Use {{oob}} in the URL, header or body template");
    const request = {
      ...template,
      url: template.url.replaceAll("{{oob}}", encodeURIComponent(payload)),
      body: template.body.replaceAll("{{oob}}", payload),
      headers: Object.fromEntries(
        Object.entries(template.headers).map(([k, v]) => [
          k,
          String(v).replaceAll("{{oob}}", payload),
        ]),
      ),
    };
    const spec = requestSpec(request);
    this.guard(spec.url, {
      target,
      active: true,
      method: spec.method,
      headers: spec.headers,
    });
    if (
      spec.url !== test.targetURL &&
      new URL(spec.url).origin !== new URL(test.targetURL).origin
    )
      throw Error("OOB attempt must use the registered target origin");
    const controller = new AbortController();
    this.operations.add(controller);
    const pending = this.store.saveRequest(
      target,
      request,
      { status: 0, text: "OOB injection pending" },
      "oob:" + id,
    );
    test.attempt = {
      started: new Date().toISOString(),
      url: request.url,
      method: request.method,
      requestFile: "requests/" + pending.id + ".json",
      transport: "explicit-oob-injection",
    };
    test.status = "sent";
    this.persist(test);
    try {
      const response = await this.transport(spec, {
        timeout: 15000,
        signal: controller.signal,
        maxBody: 1024 * 1024,
      });
      const complete = this.store.saveRequest(
        target,
        request,
        response,
        "oob:" + id,
      );
      test = this.raw(id, target);
      test.attempt.responseFile = "requests/" + complete.id + ".json";
      test.attempt.status = response.status;
      this.persist(test);
    } catch (e) {
      test = this.raw(id, target);
      test.status = "send-failed";
      test.attempt.error = redact(e.message);
      this.persist(test);
    } finally {
      this.operations.delete(controller);
      this.store.materialize(target);
    }
    return this.public(this.raw(id, target));
  }
  startRequest(target, request, repeaterId) {
    const text = JSON.stringify(request),
      matches = [];
    for (const row of this.db
      .prepare(
        "SELECT document FROM oob_tests WHERE target=? ORDER BY created DESC LIMIT 200",
      )
      .all(target)) {
      const test = JSON.parse(row.document);
      if (!text.includes(test.token) || Date.parse(test.expiresAt) < Date.now())
        continue;
      if (test.attempt)
        throw Error(
          "OOB token already belongs to a request; generate a fresh test before resending",
        );
      matches.push(test);
    }
    for (const test of matches) {
      const saved = this.store.saveRequest(
        target,
        request,
        { status: 0, text: "Repeater OOB attempt started; response pending" },
        "oob:" + test.id,
      );
      test.attempt = {
        started: new Date().toISOString(),
        url: request.url,
        method: request.method,
        requestFile: "requests/" + saved.id + ".json",
        transport: "repeater-start",
        repeaterId,
      };
      test.status = "sent";
      this.persist(test);
    }
  }
  observeRequest(target, request, response, saved, repeaterId) {
    const text = JSON.stringify(request);
    for (const row of this.db
      .prepare(
        "SELECT document FROM oob_tests WHERE target=? ORDER BY created DESC LIMIT 200",
      )
      .all(target)) {
      const test = JSON.parse(row.document);
      if (
        test.attempt?.transport === "repeater-start" &&
        test.attempt.repeaterId === repeaterId
      ) {
        test.attempt.responseFile = "requests/" + saved.id + ".json";
        test.attempt.status = response.status;
        this.persist(test);
        continue;
      }
      if (
        test.attempt ||
        !text.includes(test.token) ||
        Date.parse(test.expiresAt) < Date.now()
      )
        continue;
      // Repeater tokens are per attempt, and the network send has already been scoped.
      test.attempt = {
        started: new Date(
          Date.now() - (Number(response.duration) || 0),
        ).toISOString(),
        url: request.url,
        method: request.method,
        requestFile: "requests/" + saved.id + ".json",
        responseFile: "requests/" + saved.id + ".json",
        status: response.status,
        transport: "repeater-token-observation",
      };
      test.status = "sent";
      this.persist(test);
    }
  }
  async poll(target, id) {
    let test = this.raw(id, target);
    if (Date.parse(test.expiresAt) < Date.now()) {
      test.status = "expired";
      this.persist(test);
      this.stop(id);
      return this.public(test);
    }
    const c = new AbortController();
    this.operations.add(c);
    try {
      const result = await controlFetch(
        test.receiver,
        "/v1/tests/" + test.token + "?after=" + test.cursor,
        {
          capability: test.readCapability,
          signal: AbortSignal.any([c.signal, AbortSignal.timeout(8000)]),
        },
      );
      test = this.raw(id, target);
      delete test.lastPollError;
      test.lastPolledAt = new Date().toISOString();
      for (const event of (result.events || []).slice(0, 100)) {
        if (
          event.token !== test.token ||
          !["dns", "http", "smtp"].includes(event.protocol) ||
          test.events.some((e) => e.id === String(event.id))
        )
          continue;
        const observed = Date.parse(event.observedAt) - test.clockOffset,
          started = Date.parse(test.attempt?.started || "");
        const correlated =
          !!test.attempt && Number.isFinite(observed) && observed >= started;
        const safe = {
          id: String(event.id),
          token: test.token,
          protocol: event.protocol,
          observedAt: event.observedAt,
          receivedAt: new Date().toISOString(),
          timingUncertain:
            Number.isFinite(started) && Math.abs(observed - started) < 100,
          peer: String(event.peer || "").slice(0, 100),
          query: String(event.query || "").slice(0, 253),
          correlated,
          clockOffsetMs: test.clockOffset,
        };
        test.events.push(safe);
        test.cursor = Math.max(test.cursor, Number(event.id) || 0);
        if (correlated && !test.finding) {
          const finding = this.store.finding(target, {
            title: "OOB " + event.protocol + " callback observed",
            url: test.attempt.url,
            slice: "request-parsing",
            attackerModel:
              "Authorized tester controlling the configured self-hosted receiver",
            evidence: test.attempt.requestFile + ", recon/oob/" + id + ".json",
            invariant:
              "UNVERIFIED: an untrusted input must not trigger unauthorized outbound interactions",
            poc:
              "One unique token " +
              test.token +
              " was observed over " +
              event.protocol +
              " after the recorded request attempt. Validate destination control and exclude manual/browser/scanner callbacks.",
            detail:
              "Correlation is token + timing, not proof of root cause, exploit class, data exfiltration or business impact.",
            severity: "UNASSESSED",
          });
          test.finding = finding;
          test.status = "callback-observed";
        }
      }
      test.events = test.events.slice(-100);
      this.persist(test);
      this.store.materialize(target);
      return this.public(test);
    } finally {
      this.operations.delete(c);
    }
  }
  watch(target, id, enabled) {
    this.raw(id, target);
    this.stop(id);
    if (enabled) {
      if (this.watchers.size >= 20) throw Error("At most 20 OOB watchers");
      let busy = false;
      const timer = setInterval(async () => {
        if (busy) return;
        busy = true;
        try {
          await this.track(this.poll(target, id));
        } catch (e) {
          if (this.watchers.has(id)) {
            const test = this.raw(id, target);
            test.lastPollError = redact(e.message);
            this.persist(test);
          }
        } finally {
          busy = false;
        }
      }, 5000);
      timer.unref();
      this.watchers.set(id, timer);
    }
    return { watching: enabled === true };
  }
  stop(id) {
    const timer = this.watchers.get(id);
    if (timer) clearInterval(timer);
    this.watchers.delete(id);
  }
  kill() {
    for (const id of this.watchers.keys()) this.stop(id);
    for (const c of this.operations) c.abort(Error("Global stop"));
  }
}
module.exports = { OobWorkspace, receiverConfig, controlFetch };
