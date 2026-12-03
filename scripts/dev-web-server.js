/**
 * Standalone Static Web Server for `web/` (simulates duitku.mukutist.my.id locally on port 5173
 * while API runs independently on port 3000 / api-duitku.mukutist.my.id).
 */
const express = require("express");
const path = require("path");

const WEB_PORT = parseInt(process.env.WEB_PORT || "5173", 10);
const WEB_DIR = path.resolve(__dirname, "../web");

const webApp = express();
webApp.disable("x-powered-by");

webApp.use(
  express.static(WEB_DIR, {
    extensions: ["html"],
    index: "index.html",
    dotfiles: "deny"
  })
);

webApp.use((_req, res) => {
  res.status(404).sendFile(path.join(WEB_DIR, "login.html"));
});

webApp.listen(WEB_PORT, () => {
  console.log(`\n🌐 DuitKu Standalone Web Frontend aktif di http://localhost:${WEB_PORT}`);
  console.log(`🔗 Terhubung otomatis ke API di http://localhost:3000 (atau https://api-duitku.mukutist.my.id di produksi)\n`);
});
