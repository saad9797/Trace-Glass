let arTimer = null;
const arEl = (tag, text, cls) => {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (cls) e.className = cls;
  return e;
};
const arDownload = (file) => `/api/autorecon/download?file=${encodeURIComponent(file)}&token=${encodeURIComponent(CAPTURE_TOKEN)}`;
const arSize = (n) => (n > 1048576 ? (n / 1048576).toFixed(1) + " MB" : Math.max(1, Math.round(n / 1024)) + " KB");

function arRender(state) {
  const run = state.current;
  const running = run?.status === "running";
  $("arStart").disabled = running;
  $("arCancel").hidden = !running;
  $("arRun").hidden = !run;
  if (run) {
    $("arStatus").textContent =
      { running: "Running…", done: "Finished", stopped: "Stopped early (partial results saved)", failed: "Failed" }[run.status] +
      " · " + run.targets.join(", ");
    $("arBar").hidden = !running;
    const list = $("arStages");
    list.replaceChildren(
      ...Object.entries(run.stages).map(([name, s]) => arEl("li", name + (s.detail ? " — " + s.detail : ""), s.status)),
    );
    const log = $("arLog");
    log.textContent = run.log.join("\n");
    const result = $("arResult");
    result.replaceChildren();
    if (run.error) result.append(arEl("p", run.error));
    if (run.result) {
      const r = run.result;
      result.append(
        arEl("p", `Hosts ${r.counts.hosts} (${r.counts.live} live) · URLs ${r.counts.urls} · Findings ${r.counts.findings} (${r.counts.high} high)`),
      );
      const table = arEl("table", undefined, "arTop");
      for (const t of r.top) {
        const tr = arEl("tr");
        tr.append(arEl("td", String(t.score)), arEl("td", t.tier), arEl("td", t.host));
        table.append(tr);
      }
      result.append(table);
      const a = arEl("a", "↓ Download " + r.zipFile);
      a.href = arDownload(r.zipFile);
      a.className = "button primary";
      result.append(a, arEl("p", "Open 00-START-HERE.md inside the ZIP first.", "workbenchNote"));
    }
  }
  $("arArchives").replaceChildren(
    ...(state.archives.length
      ? state.archives.map((x) => {
          const li = arEl("li");
          const a = arEl("a", x.file);
          a.href = arDownload(x.file);
          li.append(a, arEl("span", `  ${arSize(x.bytes)} · ${new Date(x.created).toLocaleString()}`, "workbenchNote"));
          return li;
        })
      : [arEl("li", "None yet.", "workbenchNote")]),
  );
  clearTimeout(arTimer);
  if (running && tab === "autorecon") arTimer = setTimeout(refreshAutoRecon, 2000);
}

async function refreshAutoRecon() {
  try {
    arRender(await api("autorecon/state"));
  } catch (e) {
    toast(e.message);
  }
}

$("arStart").onclick = async () => {
  try {
    await api("autorecon/start", {
      targets: $("arTargets").value,
      scope: $("arScope").value,
      exclude: $("arExclude").value,
      headers: $("arHeaders").value,
      profile: $("arProfile").value,
      maxMinutes: $("arMinutes").value ? Number($("arMinutes").value) : undefined,
      authorized: $("arAuthorized").checked,
    });
    if (!$("arAuthorized").checked) toast("Authorization not ticked: running passive public-source stages only.");
    await refreshAutoRecon();
  } catch (e) {
    toast(e.message);
  }
};
$("arCancel").onclick = async () => {
  try {
    await api("autorecon/cancel", {});
    await refreshAutoRecon();
  } catch (e) {
    toast(e.message);
  }
};
