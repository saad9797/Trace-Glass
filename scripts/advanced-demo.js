const { advancedTarget } = require("../tests/fixtures/advanced-target");
if (require.main === module)
  advancedTarget({
    port: Number(process.env.ADVANCED_DEMO_PORT || 8089),
    h2Port: Number(process.env.ADVANCED_DEMO_H2_PORT || 8092),
    callbackOrigin: process.env.OOB_CALLBACK_ORIGIN || "http://127.0.0.1:8090",
  })
    .then((target) => {
      console.log("Synthetic advanced target: " + target.url);
      console.log("HTTP/2 cleartext race target: " + target.h2URL + "/redeem");
      console.log("GraphQL fixture: " + target.url + "/graphql");
      console.log(
        "WebSocket echo: " + target.url.replace("http", "ws") + "/ws",
      );
      console.log("OOB fetch fixture: " + target.url + "/fetch?url={{oob}}");
      const stop = async () => {
        await target.close();
        process.exit(0);
      };
      process.on("SIGINT", stop);
      process.on("SIGTERM", stop);
    })
    .catch((e) => {
      console.error(e.message);
      process.exitCode = 1;
    });
