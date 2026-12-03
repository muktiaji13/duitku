/**
 * Syncs `web/` standalone frontend into `../DuitKu-Cordova/www/`
 * - Preserves offline Chart.js bundle (`www/assets/js/chart.umd.min.js`) if present
 * - Injects `<script src="cordova.js"></script>` and Cordova-safe CSP meta tag into each HTML page
 * - Sets default API target to `https://api-duitku.mukutist.my.id`
 */
const fs = require("fs");
const path = require("path");

const WEB_SRC = path.resolve(__dirname, "../web");
const CORDOVA_ROOT = path.resolve(__dirname, "../../DuitKu-Cordova");
const CORDOVA_WWW = path.join(CORDOVA_ROOT, "www");

const EXCLUDED_ADMIN_FILES = new Set([
  "admin.html",
  "admin-login.html",
  "sw.js",
  "vercel.json",
  "admin-ui.js",
  "admin.js",
  "admin-login.js"
]);

function copyRecursive(src, dest) {
  const baseName = path.basename(src);
  if (EXCLUDED_ADMIN_FILES.has(baseName)) {
    return;
  }
  const stat = fs.statSync(src);
  if (stat.isDirectory()) {
    fs.mkdirSync(dest, { recursive: true });
    for (const item of fs.readdirSync(src)) {
      copyRecursive(path.join(src, item), path.join(dest, item));
    }
  } else {
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.copyFileSync(src, dest);
  }
}

function runSync() {
  if (!fs.existsSync(CORDOVA_ROOT)) {
    console.error(`Folder Cordova tidak ditemukan di: ${CORDOVA_ROOT}`);
    process.exit(1);
  }

  // Backup existing chart.umd.min.js if previously downloaded into Cordova www
  const existingChartPath = path.join(CORDOVA_WWW, "assets/js/chart.umd.min.js");
  let cachedChartBuf = null;
  if (fs.existsSync(existingChartPath)) {
    cachedChartBuf = fs.readFileSync(existingChartPath);
  }

  // Copy all standalone user web files into Cordova www (excluding Admin-only files)
  copyRecursive(WEB_SRC, CORDOVA_WWW);

  // Purge any previously synced Admin-only files from Cordova www so user APK stays 100% clean
  for (const rel of [
    "admin.html",
    "admin-login.html",
    "sw.js",
    "assets/js/core/admin-ui.js",
    "assets/js/pages/admin.js",
    "assets/js/pages/admin-login.js"
  ]) {
    const p = path.join(CORDOVA_WWW, rel);
    if (fs.existsSync(p)) fs.unlinkSync(p);
  }

  if (cachedChartBuf) {
    fs.writeFileSync(existingChartPath, cachedChartBuf);
  }

  // Patch HTML files inside Cordova www/ for cordova.js, offline Chart.js fallback, and Cordova CSP
  const htmlFiles = fs.readdirSync(CORDOVA_WWW).filter((f) => f.endsWith(".html"));
  const cordovaCsp = `<meta http-equiv="Content-Security-Policy" content="default-src 'self' data: gap: https://ssl.gstatic.com https://api-duitku.mukutist.my.id http://localhost:3000; script-src 'self' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https://*.googleusercontent.com; connect-src 'self' https://api-duitku.mukutist.my.id http://localhost:3000 http://10.0.2.2:3000;" />`;

  for (const file of htmlFiles) {
    const filePath = path.join(CORDOVA_WWW, file);
    let html = fs.readFileSync(filePath, "utf8");

    if (!html.includes("Content-Security-Policy")) {
      html = html.replace("<head>", `<head>\n  ${cordovaCsp}`);
    }

    if (cachedChartBuf) {
      html = html.replace(
        "https://cdn.jsdelivr.net/npm/chart.js",
        "assets/js/chart.umd.min.js"
      );
    }

    if (!html.includes('src="cordova.js"')) {
      html = html.replace(
        '<script src="assets/js/config.js"></script>',
        '<script src="cordova.js"></script>\n  <script src="assets/js/config.js"></script>'
      );
    }

    fs.writeFileSync(filePath, html, "utf8");
  }

  console.log(`✅ Berhasil menyinkronkan ${htmlFiles.length} halaman dari web/ ke ${CORDOVA_WWW}`);
}

runSync();
