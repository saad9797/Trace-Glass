// Shared renderer also used by the two-account authorization helper.
window.renderStructuredDiff = function (container, diff) {
  container.replaceChildren();
  const summary = document.createElement("p");
  summary.textContent =
    "Status " +
    String(diff.status.before) +
    " → " +
    String(diff.status.after) +
    " · timing Δ " +
    diff.timing.delta.toFixed(2) +
    " ms · body " +
    (diff.body.equal === null
      ? "unavailable / preview only"
      : diff.body.equal
        ? "identical"
        : "different") +
    " · bytes " +
    diff.body.beforeBytes +
    " → " +
    diff.body.afterBytes;
  container.append(summary);
  for (const [title, value] of [
    ["Header changes", diff.headers],
    ["Body changes", diff.body],
    ["Request metadata", diff.request],
  ]) {
    const details = document.createElement("details"),
      heading = document.createElement("summary"),
      pre = document.createElement("pre");
    heading.textContent = title;
    pre.className = "programOutput";
    pre.textContent = JSON.stringify(value, null, 2);
    details.append(heading, pre);
    details.open = title === "Body changes";
    container.append(details);
  }
  const note = document.createElement("p");
  note.textContent = diff.note;
  container.append(note);
};
(function () {
  let id = "",
    view = "oob",
    busy = false,
    last = 0,
    findings = [],
    tests = [],
    ws = { connections: [], frames: [], queue: [] };
  const el = (name) => document.getElementById(name),
    out = (name, value) =>
      (el(name).textContent =
        typeof value === "string" ? value : JSON.stringify(value, null, 2));
  const endpoint = (suffix) => {
    if (!id) throw Error("Select a scoped program first");
    return "programs/" + id + suffix;
  };
  const call = async (url, body) => {
    try {
      return await api(url, body);
    } catch (e) {
      toast(e.message);
      throw e;
    }
  };
  const ready = fetch("/advanced-panel.html")
    .then((r) => r.text())
    .then((html) => {
      el("advancedView").innerHTML = html;
      bind();
    });
  function event(name, fn) {
    el(name).onclick = () =>
      Promise.resolve()
        .then(fn)
        .catch((e) => out("atStatus", e.message));
  }
  function show() {
    const race = tab === "race";
    el("atTitle").textContent = race ? "Test configuration" : "Program & tools";
    el("atRace").hidden = !race;
    el("atNavigation").hidden = race;
    document.querySelectorAll("[data-advanced]").forEach((button) => {
      const selected = button.dataset.advanced === view;
      button.classList.toggle("active", selected);
      button.setAttribute("aria-pressed", String(selected));
    });
    for (const name of ["oob", "graphql", "websocket", "compare", "reports"])
      el("at" + name[0].toUpperCase() + name.slice(1)).hidden =
        race || view !== name;
  }
  function selectOptions(select, values) {
    const previous = select.value;
    select.replaceChildren(
      ...values.map(([label, value]) => new Option(label, value)),
    );
    if (values.some(([, value]) => value === previous)) select.value = previous;
  }
  async function programs() {
    const data = await call("programs");
    selectOptions(el("atProgram"), [
      ["Select a program", ""],
      ...data.targets.map((t) => [t.name, t.id]),
    ]);
    if (!id || !data.targets.some((t) => t.id === id)) id = data.active || "";
    el("atProgram").value = id;
    el("atProgramSetup").hidden = !!id;
    el("atScopeState").textContent = data.halted
      ? "Global stop is engaged. Resume in Recon → Scope & Tools."
      : id
        ? "All target operations use this program’s reviewed scope. OOB control traffic uses your separately authorized receiver."
        : "Create and review a program in Recon first.";
  }
  async function oob() {
    if (!id) return;
    tests = (await call(endpoint("/oob"))).tests;
    selectOptions(
      el("atOobTest"),
      tests.map((t) => [t.status + " · " + t.token.slice(0, 8), t.id]),
    );
    const test = tests.find((t) => t.id === el("atOobTest").value);
    if (test) out("atOobEvents", test);
  }
  async function races() {
    if (!id) return;
    const data = await call(endpoint("/races"));
    el("atRaces").replaceChildren();
    for (const run of data.runs) {
      const details = document.createElement("details"),
        summary = document.createElement("summary"),
        pre = document.createElement("pre");
      summary.textContent =
        run.status + " · " + (run.mode || "") + " · " + run.id.slice(0, 8);
      pre.className = "programOutput";
      pre.textContent = JSON.stringify(run, null, 2);
      details.append(summary, pre);
      details.open = run.status === "running";
      if (run.status === "running") {
        const cancel = document.createElement("button");
        cancel.textContent = "Cancel race";
        cancel.onclick = async () => {
          await call(endpoint("/races/" + run.id + "/cancel"), {});
          await races();
        };
        details.append(cancel);
      }
      if (run.status === "finished") {
        const draft = document.createElement("button");
        draft.textContent = "Draft a finding for manual review";
        draft.onclick = async () => {
          out(
            "atStatus",
            await call(endpoint("/findings"), {
              title: "Race-test outcome requires review",
              url: run.url,
              slice: "business-logic",
              evidence: "recon/races/" + run.id + ".json",
              detail:
                "Verify the business invariant using authoritative state; timing variance alone is not a vulnerability.",
            }),
          );
        };
        details.append(draft);
      }
      el("atRaces").append(details);
    }
  }
  async function websocket() {
    if (!id) return;
    ws = await call(endpoint("/websockets"));
    selectOptions(
      el("atWsConnection"),
      ws.connections.map((c) => [
        (c.open ? "OPEN " : "CLOSED ") + c.url + " · " + c.id.slice(0, 8),
        c.id,
      ]),
    );
    selectOptions(el("atWsHeld"), [
      ["No held message", ""],
      ...ws.queue.map((m) => [m.direction + " · " + m.id.slice(0, 8), m.id]),
    ]);
    el("atWsFrames").replaceChildren();
    for (const frame of ws.frames) {
      const details = document.createElement("details"),
        title = document.createElement("summary"),
        pre = document.createElement("pre"),
        edit = document.createElement("button"),
        replay = document.createElement("button");
      title.textContent =
        frame.direction + " · " + frame.length + " bytes · " + frame.created;
      pre.className = "programOutput";
      pre.textContent = frame.message;
      edit.textContent = "Edit this frame";
      edit.onclick = () => {
        el("atWsConnection").value = frame.connection;
        el("atWsMessage").value = frame.message;
        el("atWsEncoding").value = frame.encoding;
        el("atWsDirection").value = frame.direction;
      };
      replay.textContent = "Replay original bytes";
      replay.onclick = async () =>
        out(
          "atStatus",
          await call(endpoint("/websockets/" + frame.connection + "/replay"), {
            frameId: frame.id,
            direction: frame.direction,
          }),
        );
      details.append(title, pre, edit, replay);
      el("atWsFrames").append(details);
    }
  }
  async function reportList() {
    if (!id) return;
    findings = (await call(endpoint("/submission-findings"))).findings;
    selectOptions(
      el("atFinding"),
      findings.map((f) => [
        (f.review?.verified ? "VERIFIED " : "DRAFT ") +
          (f.review?.title || f.title || f.id),
        f.id,
      ]),
    );
    loadFinding();
  }
  function loadFinding() {
    const f = findings.find((x) => x.id === el("atFinding").value);
    if (!f) return;
    const review = f.review || {};
    for (const [name, key, fallback] of [
      ["atFindingTitle", "title", f.title],
      ["atFindingSummary", "summary", f.detail],
      ["atFindingSteps", "steps", f.poc],
      ["atFindingImpact", "impact", ""],
      ["atFindingPoc", "poc", f.poc],
      ["atFindingFix", "suggestedFix", ""],
      ["atFindingSeverity", "severity", f.severity || "UNASSESSED"],
    ])
      el(name).value = review[key] || fallback || "";
    el("atFindingVerified").checked = review.verified === true;
  }
  function download(format, all) {
    const q = new URLSearchParams({ format, token: CAPTURE_TOKEN });
    if (!all) {
      if (!el("atFinding").value) throw Error("Select a finding");
      q.set("findingId", el("atFinding").value);
    }
    const a = document.createElement("a");
    a.href = "/api/" + endpoint("/report?") + q;
    a.download = "";
    a.click();
  }
  function graphRequest() {
    return {
      url: el("atGraphqlUrl").value,
      headers: JSON.parse(el("atGraphqlHeaders").value),
      query: el("atGraphqlQuery").value,
      variables: JSON.parse(el("atGraphqlVariables").value),
      operationName: el("atGraphqlName").value || undefined,
    };
  }
  function selection(side) {
    const source = el("atCompare" + side + "Source").value,
      value = el("atCompare" + side + "Id").value;
    if (source === "paste") {
      const text = el("atCompare" + side).value;
      let message;
      try {
        message = JSON.parse(text);
      } catch {
        message = { raw: text };
      }
      return { source, message };
    }
    return source === "file" ? { source, path: value } : { source, id: value };
  }
  async function getTest() {
    const t = tests.find((t) => t.id === el("atOobTest").value);
    if (!t) throw Error("Generate/select an OOB test");
    return t;
  }
  function bind() {
    el("atProgramSetup").onclick = () =>
      document.querySelector('[data-tab="recon"]').click();
    document.querySelectorAll("[data-advanced]").forEach(
      (b) =>
        (b.onclick = async () => {
          view = b.dataset.advanced;
          show();
          if (view === "oob") await oob();
          if (view === "websocket") await websocket();
          if (view === "reports") await reportList();
          if (view === "compare") await compareOptions();
        }),
    );
    el("atProgram").onchange = async () => {
      id = el("atProgram").value;
      if (id) {
        await call(endpoint("/select"), {});
        window.dispatchEvent(new Event("programchanged"));
        await oob();
      }
    };
    el("atRaceForm").onsubmit = async (event) => {
      event.preventDefault();
      try {
        out(
          "atStatus",
          await call(endpoint("/races"), {
            url: el("atRaceUrl").value,
            method: el("atRaceMethod").value,
            headers: JSON.parse(el("atRaceHeaders").value),
            body: el("atRaceBody").value,
            count: Number(el("atRaceCount").value),
            mode: el("atRaceMode").value,
            allowBurst: el("atRaceBurst").checked,
          }),
        );
        await races();
      } catch (e) {
        out("atStatus", e.message);
      }
    };
    event("atOobConfigure", async () =>
      out(
        "atStatus",
        await call(endpoint("/oob/config"), {
          controlURL: el("atOobControl").value,
          callbackURL: el("atOobCallback").value,
          selfHostedConfirmed: el("atOobOwned").checked,
        }),
      ),
    );
    event("atOobGenerate", async () => {
      const t = await call(endpoint("/oob"), {
        targetURL: el("atOobTarget").value,
      });
      out("atOobPayload", {
        callbackURL: t.callbackURL,
        dnsName: t.dnsName,
        smtpAddress: t.smtpAddress,
        token: t.token,
      });
      await oob();
      el("atOobTest").value = t.id;
    });
    event("atOobPoll", async () => {
      const t = await getTest();
      out("atOobEvents", await call(endpoint("/oob/" + t.id + "/poll"), {}));
      await oob();
    });
    for (const [name, enabled] of [
      ["atOobWatch", true],
      ["atOobUnwatch", false],
    ])
      event(name, async () => {
        const t = await getTest();
        out(
          "atStatus",
          await call(endpoint("/oob/" + t.id + "/watch"), { enabled }),
        );
      });
    event("atOobInject", async () => {
      const t = await getTest();
      out(
        "atOobEvents",
        await call(endpoint("/oob/" + t.id + "/inject"), {
          url: el("atOobUrl").value,
          method: el("atOobMethod").value,
          headers: JSON.parse(el("atOobHeaders").value),
          body: el("atOobBody").value,
          payload: el("atOobType").value,
        }),
      );
      await oob();
    });
    event("atOobRepeater", async () => {
      const t = await getTest();
      el("repeatBody").value += t.callbackURL;
      document.querySelector('[data-tab="repeater"]').click();
      toast(
        "Callback appended to the current Repeater body. Check method, Content-Type, insertion point and target scope before sending.",
      );
    });
    event("atGraphqlIntrospect", async () =>
      out(
        "atGraphqlResult",
        await call(endpoint("/graphql"), {
          ...graphRequest(),
          introspection: true,
        }),
      ),
    );
    event("atGraphqlSend", async () =>
      out("atGraphqlResult", await call(endpoint("/graphql"), graphRequest())),
    );
    event("atGraphqlRepeater", async () => {
      const input = graphRequest(),
        prepared = await call(endpoint("/request"), {
          url: input.url,
          method: "POST",
          session: session || undefined,
        });
      openRepeater(
        {
          url: input.url,
          method: "POST",
          headers: { ...input.headers, "content-type": "application/json" },
          body: JSON.stringify(
            {
              query: input.query,
              variables: input.variables,
              operationName: input.operationName,
            },
            null,
            2,
          ),
          encoding: "utf8",
        },
        prepared.session,
        "GraphQL query",
      );
    });
    event("atInfer", async () =>
      out("atGraphqlResult", await call(endpoint("/api-schema"), {})),
    );
    event("atWsRefresh", websocket);
    for (const [name, enabled] of [
      ["atWsHold", true],
      ["atWsRelease", false],
    ])
      event(name, async () => {
        out(
          "atStatus",
          await call(
            endpoint("/websockets/" + el("atWsConnection").value + "/settings"),
            { enabled },
          ),
        );
        await websocket();
      });
    event("atWsClose", async () => {
      await call(
        endpoint("/websockets/" + el("atWsConnection").value + "/close"),
        {},
      );
      await websocket();
    });
    el("atWsHeld").onchange = () => {
      const h = ws.queue.find((x) => x.id === el("atWsHeld").value);
      if (h) {
        el("atWsMessage").value = h.message;
        el("atWsEncoding").value = h.encoding;
        el("atWsConnection").value = h.connection;
        el("atWsDirection").value = h.direction;
      }
    };
    for (const [name, action, edited] of [
      ["atWsForward", "forward", false],
      ["atWsEdited", "forward", true],
      ["atWsDrop", "drop", false],
    ])
      event(name, async () => {
        out(
          "atStatus",
          await call(endpoint("/websocket-message/" + el("atWsHeld").value), {
            action,
            ...(edited
              ? {
                  message: el("atWsMessage").value,
                  encoding: el("atWsEncoding").value,
                }
              : {}),
          }),
        );
        await websocket();
      });
    event("atWsReplay", async () => {
      out(
        "atStatus",
        await call(
          endpoint("/websockets/" + el("atWsConnection").value + "/replay"),
          {
            message: el("atWsMessage").value,
            encoding: el("atWsEncoding").value,
            direction: el("atWsDirection").value,
          },
        ),
      );
      await websocket();
    });
    event("atCompareRun", async () =>
      window.renderStructuredDiff(
        el("atCompareResult"),
        await call(endpoint("/compare"), {
          left: selection("Left"),
          right: selection("Right"),
          side: el("atCompareSide").value,
        }),
      ),
    );
    for (const side of ["Left", "Right"]) {
      const list = document.createElement("datalist");
      list.id = "atCompare" + side + "Choices";
      el("atCompare" + side + "Id").setAttribute("list", list.id);
      el("atCompare" + side + "Id").after(list);
      el("atCompare" + side + "Source").onchange = () =>
        compareOptions().catch(() => {});
    }
    event("atReportRefresh", reportList);
    el("atFinding").onchange = loadFinding;
    event("atFindingSave", async () => {
      const review = {
        title: el("atFindingTitle").value,
        summary: el("atFindingSummary").value,
        steps: el("atFindingSteps").value,
        impact: el("atFindingImpact").value,
        poc: el("atFindingPoc").value,
        suggestedFix: el("atFindingFix").value,
        severity: el("atFindingSeverity").value,
        verified: el("atFindingVerified").checked,
      };
      out(
        "atReportResult",
        await call(
          endpoint("/submission-findings/" + el("atFinding").value),
          review,
        ),
      );
      await reportList();
    });
    event("atReportOneMd", () => download("markdown", false));
    event("atReportOneJson", () => download("hackerone", false));
    event("atReportAllMd", () => download("markdown", true));
    event("atReportAllJson", () => download("hackerone", true));
  }
  async function compareOptions() {
    if (!id) return;
    const data = await call(endpoint("/compare-options"));
    for (const side of ["Left", "Right"]) {
      const source = el("atCompare" + side + "Source").value,
        list = el("atCompare" + side + "Choices");
      if (!list) continue;
      list.replaceChildren();
      const rows =
        source === "traffic"
          ? data.traffic
          : source === "repeater"
            ? data.repeater
            : source === "file"
              ? data.files.map((path) => ({ id: path, url: path }))
              : [];
      for (const row of rows) {
        const option = document.createElement("option");
        option.value = String(row.id);
        option.label = (row.method || "") + " " + row.url;
        list.append(option);
      }
    }
  }
  window.refreshAdvanced = async () => {
    await ready;
    if (busy) return;
    busy = true;
    try {
      show();
      if (Date.now() - last < 1500) return;
      last = Date.now();
      await programs();
      if (!id) return;
      if (tab === "race") await races();
      else if (view === "oob") await oob();
      else if (view === "websocket") await websocket();
    } catch (e) {
      out("atStatus", e.message);
    } finally {
      busy = false;
    }
  };
})();
