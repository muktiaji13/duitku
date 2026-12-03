const app = require("./src/app");
const { getEnvConfig } = require("./src/config/env");
const { initDatabaseOnStartup } = require("./src/config/database");

const { port } = getEnvConfig();

const server = app.listen(port, async () => {
  console.log(`\n🚀 DuitKu Full-Stack Server aktif di http://localhost:${port}`);
  await initDatabaseOnStartup();
});

server.on("error", (err) => {
  if (err.code === "EADDRINUSE") {
    console.error(
      `\n❌ Port ${port} sedang dipakai oleh proses server lain. Tutup terminal server lama terlebih dahulu atau jalankan: pkill -f "node server.js"\n`
    );
    process.exit(1);
  }
  throw err;
});
