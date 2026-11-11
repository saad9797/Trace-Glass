const { createOobServer } = require("../lib/oob-server");
const { parsePort } = require("../runtime");
if (require.main === module)
  createOobServer({
    bind: process.env.OOB_BIND || "127.0.0.1",
    controlBind: process.env.OOB_CONTROL_BIND || "127.0.0.1",
    httpPort: parsePort(process.env.OOB_HTTP_PORT || 8090),
    controlPort: parsePort(process.env.OOB_CONTROL_PORT || 8091),
    dnsPort:
      process.env.OOB_DNS_PORT === "off"
        ? null
        : parsePort(process.env.OOB_DNS_PORT || 1053),
    smtpPort:
      process.env.OOB_SMTP_PORT === "off"
        ? null
        : parsePort(process.env.OOB_SMTP_PORT || 1025),
    domain: process.env.OOB_DOMAIN || "oob.local.test",
    advertiseIP: process.env.OOB_ADVERTISE_IP || "",
  })
    .then((service) => {
      console.log("Traceglass self-hosted OOB receiver");
      console.log("HTTP callbacks: " + service.httpURL);
      console.log("Control: " + service.controlURL);
      console.log(
        "DNS zone: " +
          service.domain +
          "; configure public delegation explicitly for remote use.",
      );
      const stop = async () => {
        await service.close();
        process.exit(0);
      };
      process.on("SIGINT", stop);
      process.on("SIGTERM", stop);
    })
    .catch((e) => {
      console.error(e.message);
      process.exitCode = 1;
    });
