const net = require("node:net");
const { pool, isPublicIP, fileSafe } = require("./util");

// Screenshots only the highest-priority live hosts; hosts serving an identical page share one image.
async function screenshots(ctx) {
  const { state, options } = ctx;
  if (!options.screenshots) return "disabled";
  let chromium;
  try {
    ({ chromium } = require("playwright"));
  } catch {
    return "skipped: playwright is not installed";
  }
  const picks = [];
  const groups = new Map();
  for (const item of state.priority) {
    const entries = (state.probes[item.host] || []).filter((e) => e.status > 0 && !e.offScopeRedirect);
    const entry = entries.find((e) => e.status === 200 && e.scheme === "https") || entries.find((e) => e.status === 200) || entries[0];
    if (!entry) continue;
    const key = entry.status + ":" + entry.bodyHash;
    if (groups.has(key)) {
      groups.get(key).same.push(item.host);
      continue;
    }
    const pick = { host: item.host, entry, same: [] };
    groups.set(key, pick);
    if (picks.length < options.screenshotLimit) picks.push(pick);
  }
  if (!picks.length) return "no live hosts to capture";
  let browser;
  try {
    browser = await chromium.launch({ headless: true, args: options.browserArgs || [] });
  } catch (e) {
    state.screenshotNote = "Chromium unavailable (" + String(e.message).split("\n")[0] + "). Run: npm run setup:browser";
    return "skipped: " + state.screenshotNote;
  }
  const onAbort = () => browser.close().catch(() => {});
  ctx.signal.addEventListener("abort", onAbort, { once: true });
  ctx.log(`capturing ${picks.length} screenshots`);
  let ok = 0;
  try {
    const context = await browser.newContext({
      viewport: { width: 1366, height: 800 },
      ignoreHTTPSErrors: true,
      acceptDownloads: false,
      serviceWorkers: "block",
      userAgent: options.userAgent || undefined,
    });
    // The browser must not be steered at internal addresses or out-of-scope hosts by a page it loads.
    // Top-level navigations (including redirects) must stay in scope; sub-resources may come from
    // third-party hosts (CDNs, fonts) but only if every address they resolve to is public.
    const verdicts = new Map();
    const hostAllowed = (h) => {
      if (options.allowPrivate) return Promise.resolve(true);
      if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".internal") || h.endsWith(".local")) return Promise.resolve(false);
      if (net.isIP(h)) return Promise.resolve(isPublicIP(h));
      if (!verdicts.has(h))
        verdicts.set(
          h,
          ctx.dns
            .lookup(h)
            .then((r) => r.addresses.length > 0 && r.addresses.every((a) => isPublicIP(a)))
            .catch(() => false),
        );
      return verdicts.get(h);
    };
    await context.route("**/*", async (route) => {
      try {
        const request = route.request();
        const u = new URL(request.url());
        if (!["http:", "https:"].includes(u.protocol)) return route.abort("blockedbyclient");
        const h = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
        if (request.isNavigationRequest() && request.frame() === request.frame().page().mainFrame() && !ctx.scope.inScope(h))
          return route.abort("blockedbyclient");
        if (!(await hostAllowed(h))) return route.abort("blockedbyclient");
      } catch {
        return route.abort("blockedbyclient");
      }
      if (!Object.keys(options.headers || {}).length) return route.continue();
      // The identifying header goes only to in-scope hosts, never to third-party resources.
      try {
        if (ctx.scope.inScope(new URL(route.request().url()).hostname)) return route.continue({ headers: { ...route.request().headers(), ...options.headers } });
      } catch {}
      return route.continue();
    });
    await pool(
      picks,
      options.screenshotConcurrency,
      async (pick) => {
        const page = await context.newPage();
        page.on("dialog", (d) => d.dismiss().catch(() => {}));
        try {
          await page.goto(pick.entry.finalUrl, { waitUntil: "domcontentloaded", timeout: 20000 });
          await page.waitForLoadState("networkidle", { timeout: 4000 }).catch(() => {});
          const file = `04-screenshots/${fileSafe(pick.host)}_${pick.entry.port}.jpg`;
          ctx.write(file, await page.screenshot({ type: "jpeg", quality: 55 }));
          state.screenshots[pick.host] = { file, url: page.url(), title: await page.title().catch(() => ""), same: pick.same };
          for (const h of pick.same) state.screenshots[h] = { file, sameAs: pick.host };
          ok++;
        } catch (e) {
          state.screenshots[pick.host] = { error: String(e.message).split("\n")[0].slice(0, 160) };
        } finally {
          await page.close().catch(() => {});
        }
      },
      { signal: ctx.signal },
    );
    await context.close().catch(() => {});
  } finally {
    ctx.signal.removeEventListener("abort", onAbort);
    await browser.close().catch(() => {});
  }
  return `${ok}/${picks.length} captured`;
}

module.exports = { screenshots };
