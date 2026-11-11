/* Additive panel: existing capture, recon and handoff interfaces remain intact. */
(async function () {
  const host = document.createElement("div");
  host.innerHTML = await (await fetch("/targets-panel.html")).text();
  document.getElementById("reconView").prepend(host);
  const banner = document.createElement("div");
  banner.id = "programWarning";
  banner.setAttribute("role", "status");
  document.querySelector("main").prepend(banner);
  const el = (id) => document.getElementById(id);
  let id = "",
    after = 0,
    rows = [],
    polling = false,
    liveRuns = false;
  const output = (element, value) =>
    (el(element).textContent =
      typeof value === "string" ? value : JSON.stringify(value, null, 2));
  const call = async (url, body) => {
    try {
      return await api(url, body);
    } catch (e) {
      toast(e.message);
      throw e;
    }
  };
  const event = (name, fn) =>
    el(name).addEventListener("click", () =>
      Promise.resolve()
        .then(fn)
        .catch(() => {}),
    );
  function endpoint(suffix = "") {
    if (!id) throw Error("Create/select a program first");
    return "programs/" + id + suffix;
  }
  function scopeInput() {
    const data = {
      name: el("pgName").value,
      policy: el("pgPolicy").value,
      reviewed: el("pgReviewed").checked,
      activeAllowed: el("pgActive").checked,
      profile: {
        rate: Number(el("pgRate").value),
        threads: Number(el("pgThreads").value),
        timeout: Number(el("pgTimeout").value),
        maxRequests: Number(el("pgBudget").value),
        wordlist: el("pgWordlist").value,
      },
    };
    for (const [key, field] of [
      ["include", "pgInclude"],
      ["exclude", "pgExclude"],
    ])
      if (el(field).value.trim())
        data[key] = el(field)
          .value.split("\n")
          .map((s) => s.trim())
          .filter(Boolean);
    return data;
  }
  function runInput() {
    return {
      url: el("pgUrl").value,
      preset: el("pgPreset").value,
      ...(el("pgStage").value ? { stages: [el("pgStage").value] } : {}),
      native: el("pgNative").checked,
      nucleiTemplate: el("pgTemplate").value,
      templatesReviewed: el("pgTemplateReviewed").checked,
    };
  }
  async function targets() {
    const data = await call("programs");
    id = data.active || "";
    el("pgSelect").replaceChildren(
      new Option("Create a program", ""),
      ...data.targets.map((t) => new Option(t.name, t.id)),
    );
    el("pgSelect").value = id;
    banner.textContent = data.halted
      ? "GLOBAL KILL SWITCH: network work is stopped. Resume in Recon → Scope & Tools."
      : data.warning ||
        "Program scope active. Rules are checked before managed requests; imported evidence is untrusted.";
    if (id) await load();
  }
  async function load() {
    el("pgScope").open = false;
    const t = await call(endpoint());
    el("pgName").value = t.name;
    el("pgPolicy").value = t.scope.verbatim;
    el("pgInclude").value = t.scope.include.map((r) => r.raw).join("\n");
    el("pgExclude").value = t.scope.exclude.map((r) => r.raw).join("\n");
    el("pgReviewed").checked = t.scope.reviewed;
    el("pgActive").checked = t.scope.activeAllowed;
    for (const [field, key] of [
      ["pgRate", "rate"],
      ["pgThreads", "threads"],
      ["pgTimeout", "timeout"],
      ["pgBudget", "maxRequests"],
      ["pgWordlist", "wordlist"],
    ])
      el(field).value = t.profile[key];
    output("pgParsed", t.scope);
    el("pgState").textContent =
      "Files: data/targets/" +
      t.folder +
      " · " +
      (t.scope.activeAllowed
        ? "active requests enabled"
        : "active requests disabled");
    after = 0;
    await inventory();
    await runs();
  }
  async function inventory() {
    if (!id) return;
    const data = await call(
      endpoint("/records?") +
        new URLSearchParams({ after, limit: 100, q: el("pgFilter").value }),
    );
    rows = data.rows;
    el("pgRecords").replaceChildren();
    for (const row of rows) {
      const tr = document.createElement("tr"),
        kind = document.createElement("td"),
        desc = document.createElement("td"),
        actions = document.createElement("td");
      kind.textContent = row.kind;
      desc.textContent =
        (row.data.method || "") +
        " " +
        (row.data.url || row.data.title || row.key);
      if (row.data.url) {
        const button = document.createElement("button");
        button.textContent = "Save → Repeater";
        button.onclick = async () => {
          try {
            const r = await call(endpoint("/request"), {
              url: row.data.url,
              method: row.data.method || "GET",
              trafficId: /^capture:\d+$/.test(row.data.source || "")
                ? Number(row.data.source.split(":")[1])
                : undefined,
              session: session || undefined,
            });
            openRepeater(r.request, r.session);
            toast("Saved " + r.savedFile);
          } catch {}
        };
        actions.append(button);
        const flag = document.createElement("button");
        flag.textContent = "Draft finding";
        flag.onclick = async () => {
          await call(endpoint("/findings"), {
            title: "Candidate: " + row.data.url,
            url: row.data.url,
            evidence: "Inventory record " + row.id,
            slice: "unclassified",
          });
          toast("Unverified finding draft saved.");
        };
        actions.append(flag);
        const batch = document.createElement("button");
        batch.textContent = "Prepare batch";
        batch.onclick = () => {
          el("pgBatchUrl").value = row.data.url;
          el("pgBatchUrl").closest("details").open = true;
          el("pgBatchUrl").scrollIntoView({ block: "center" });
          toast(
            "Choose the URL insertion point using {{payload}} and supply explicit test values. Nothing sent.",
          );
        };
        actions.append(batch);
        const scan = document.createElement("button");
        scan.textContent = "Inspect headers";
        scan.onclick = async () => {
          await call(endpoint("/pipeline"), {
            url: row.data.url,
            stages: ["scan"],
            native: true,
          });
          await runs();
        };
        actions.append(scan);
      }
      tr.append(kind, desc, actions);
      el("pgRecords").append(tr);
    }
    el("pgMore").disabled = rows.length < 100;
  }
  async function runs() {
    if (!id) return;
    const data = await call(endpoint("/runs"));
    liveRuns = data.some((r) => r.status === "running");
    el("pgRuns").replaceChildren();
    for (const run of data) {
      const div = document.createElement("details");
      div.className = "programTool";
      div.open = run.status === "running";
      const summary = document.createElement("summary");
      summary.textContent =
        run.status +
        " · " +
        run.records +
        " records · " +
        run.requests +
        " requests/connections · " +
        run.id.slice(0, 8);
      div.append(summary);
      const text = document.createElement("pre");
      text.className = "programOutput";
      text.textContent = JSON.stringify(
        {
          id: run.id,
          status: run.status,
          records: run.records,
          requests: run.requests,
          stages: run.stages,
          logs: run.logs,
        },
        null,
        2,
      );
      div.append(text);
      if (run.status === "running") {
        const b = document.createElement("button");
        b.textContent = "Cancel run";
        b.onclick = async () => {
          await call("pipeline/" + run.id + "/cancel", {});
          await runs();
        };
        div.append(b);
      }
      el("pgRuns").append(div);
    }
  }
  async function tools() {
    const data = await call("tools");
    el("pgTools").replaceChildren();
    for (const tool of data.tools) {
      const row = document.createElement("div");
      row.className = "programTool";
      row.textContent =
        tool.name +
        " · " +
        (tool.installed ? tool.version : "missing: " + tool.install) +
        " · " +
        tool.mode;
      el("pgTools").append(row);
    }
    el("pgToolPaths").value = JSON.stringify(data.config.paths || {}, null, 2);
  }
  el("pgScopeForm").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const data = await call(
        id ? endpoint("/update") : "programs",
        scopeInput(),
      );
      id = data.id;
      await call(endpoint("/select"), {});
      await targets();
      toast("Program policy saved.");
    } catch {}
  };
  el("pgRunForm").onsubmit = async (e) => {
    e.preventDefault();
    try {
      await call(endpoint("/pipeline"), runInput());
      await runs();
    } catch {}
  };
  el("pgSelect").onchange = async () => {
    if (el("pgSelect").value) {
      id = el("pgSelect").value;
      await call(endpoint("/select"), {});
      await targets();
    }
  };
  event("pgNew", () => {
    id = "";
    el("pgSelect").value = "";
    el("pgScopeForm").reset();
    el("pgScope").open = true;
    output("pgParsed", "");
  });
  event("pgParse", async () =>
    output("pgParsed", await call("programs/parse", scopeInput())),
  );
  event("pgPreview", async () =>
    output(
      "pgPreviewOutput",
      await call(endpoint("/pipeline/preview"), runInput()),
    ),
  );
  event("pgDetect", async () => {
    await call("tools/refresh", {});
    await tools();
  });
  event("pgConfigure", async () => {
    await call("tools/config", { paths: JSON.parse(el("pgToolPaths").value) });
    await tools();
  });
  event("pgKill", async () => {
    await call("tools/kill", {});
    await targets();
  });
  event("pgResume", async () => {
    await call("tools/resume", {});
    await targets();
  });
  event("pgCollect", async () => {
    output("pgArtifact", await call(endpoint("/collect"), { session }));
    await inventory();
  });
  event("pgMaterialize", async () => {
    output("pgArtifact", await call(endpoint("/materialize"), {}));
    await inventory();
  });
  event("pgThreat", async () =>
    output(
      "pgArtifact",
      (await call(endpoint("/files?path=THREAT_MODEL.md"))).text,
    ),
  );
  event("pgSlices", async () =>
    output(
      "pgArtifact",
      (await call(endpoint("/files?path=recon%2Fslice-priority.md"))).text,
    ),
  );
  event("pgSaveNote", async () => {
    output(
      "pgArtifact",
      await call(endpoint("/notes"), {
        text: el("pgNote").value,
        evidence: el("pgEvidence").value,
      }),
    );
  });
  event("pgFinding", async () => {
    output(
      "pgArtifact",
      await call(endpoint("/findings"), {
        title: el("pgNote").value.slice(0, 160) || "Unverified candidate",
        evidence: el("pgEvidence").value,
      }),
    );
    await inventory();
  });
  event("pgImportSubzy", async () => {
    output(
      "pgArtifact",
      await call(endpoint("/import-subzy"), {
        results: JSON.parse(el("pgSubzy").value),
      }),
    );
    await inventory();
  });
  event("pgCompare", async () => {
      const result = await call(endpoint("/compare-roles"), {
        url: el("pgRoleUrl").value,
        roleA: el("pgRoleA").value,
        roleB: el("pgRoleB").value,
        headersA: JSON.parse(el("pgHeadersA").value),
        headersB: JSON.parse(el("pgHeadersB").value),
        expectedDenial: el("pgDenial").value,
      });
      if(window.renderStructuredDiff && result.diff) {
        window.renderStructuredDiff(el("pgRoleResult"),result.diff);
        const note=document.createElement("p");note.textContent=result.verdict+" Evidence: "+result.results.map(r=>r.file).join(", ");el("pgRoleResult").prepend(note);
      } else output("pgRoleResult",result);
  });
  event("pgBatch", async () =>
    output(
      "pgBatchResult",
      await call(endpoint("/replay-batch"), {
        url: el("pgBatchUrl").value,
        payloads: el("pgBatchPayloads").value.split("\n").filter(Boolean),
      }),
    ),
  );
  event("pgConvert", async () =>
    output(
      "pgUtilityResult",
      (
        await call("utilities", {
          value: el("pgUtilityInput").value,
          operation: el("pgUtility").value,
        })
      ).value,
    ),
  );
  event("pgMore", async () => {
    after = rows.at(-1)?.id || 0;
    await inventory();
  });
  event("pgExport", () => {
    const link = document.createElement("a");
    link.href =
      "/api/" +
      endpoint("/export?") +
      new URLSearchParams({ q: el("pgFilter").value, token: CAPTURE_TOKEN });
    link.download = "program-inventory.jsonl";
    link.click();
  });
  let debounce;
  el("pgFilter").oninput = () => {
    clearTimeout(debounce);
    debounce = setTimeout(() => {
      after = 0;
      inventory().catch(() => {});
    }, 250);
  };
  await targets();
  window.addEventListener("programchanged",()=>targets().catch(()=>{}));
  await tools();
  setInterval(async () => {
    if (polling || document.hidden || tab !== "recon" || !id || !liveRuns)
      return;
    polling = true;
    try {
      await runs();
      await inventory();
    } catch {
    } finally {
      polling = false;
    }
  }, 2000);
})().catch((e) => toast("Program panel: " + e.message));
