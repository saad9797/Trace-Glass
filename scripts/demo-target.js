const http = require("node:http");
const { parsePort } = require("../runtime");
function createDemo() {
  return http.createServer((req, res) => {
    res.setHeader("content-type", "text/html; charset=utf-8");
    res.setHeader("x-content-type-options", "nosniff");
    if (req.url.startsWith("/api/tenants/acme/invoices/42")) {
      res.setHeader("content-type", "application/json");
      res.end(
        JSON.stringify({
          demo: true,
          notice:
            "Synthetic data only; role comparison requires manual interpretation",
          tenant: "acme",
          invoice: 42,
          total: 100,
        }),
      );
      return;
    }
    if (req.url === "/jump-outside") {
      res.writeHead(302, {
        location:
          "http://localhost:" + req.headers.host.split(":").pop() + "/outside",
      });
      res.end();
      return;
    }
    if (req.url === "/denied") {
      res.writeHead(403);
      res.end("Excluded by demo program policy");
      return;
    }
    if (req.url === "/login") {
      res.end("<h1>Demo login</h1><p>No real accounts or secrets.</p>");
      return;
    }
    if (req.url === "/upload") {
      res.end(
        '<h1>Synthetic upload entry point</h1><form action="/upload" method="POST" enctype="multipart/form-data"><input type="file" name="attachment"></form>',
      );
      return;
    }
    if (req.url !== "/") {
      res.writeHead(404);
      res.end("Not found");
      return;
    }
    res.end(
      '<!doctype html><html lang="en"><title>Traceglass local authorized demo</title><h1>Local test target</h1><p>Synthetic evidence only. The tool does not submit forms.</p><ul><li><a href="/api/tenants/acme/invoices/42">Synthetic tenant invoice</a></li><li><a href="/login">Login</a></li><li><a href="/upload">Upload</a></li><li><a href="/denied">Excluded URL</a></li><li><a href="/jump-outside">Out-of-scope redirect (must be blocked)</a></li></ul></html>',
    );
  });
}
if (require.main === module) {
  const server = createDemo();
  server.listen(parsePort(process.env.DEMO_PORT || "8088"), "127.0.0.1", () =>
    console.log(
      "Synthetic demo target: http://127.0.0.1:" + server.address().port,
    ),
  );
}
module.exports = { createDemo };
