/**
 * DuitKu Application & API Security Testing Suite
 * Validates OWASP API Security Top 10 (2023) & OWASP Top 10 (2025)
 * against a live Express + TiDB Cloud instance using two isolated ephemeral tenants.
 */
const assert = require("assert");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const fs = require("fs");
const path = require("path");
const jwt = require("jsonwebtoken");
const app = require("../src/app");
const { ensurePool } = require("../src/config/database");
const { getEnvConfig } = require("../src/config/env");

async function runSecuritySuite() {
  const results = [];
  const record = (id, category, name, passed, detail) => {
    results.push({ id, category, name, passed, detail });
    const icon = passed ? "✅ PASS" : "❌ FAIL";
    console.log(`${icon} [${id}] ${category} — ${name}: ${detail}`);
    if (!passed) {
      throw new Error(`Security check failed: [${id}] ${name} — ${detail}`);
    }
  };

  // 1. Static / Codebase Hygiene & CSP Inline Script Audit
  const publicDir = path.join(__dirname, "../web");
  const htmlFiles = fs.readdirSync(publicDir).filter((f) => f.endsWith(".html"));
  let inlineScriptCount = 0;
  let inlineEventCount = 0;
  let dummyLeakCount = 0;

  for (const file of htmlFiles) {
    const content = fs.readFileSync(path.join(publicDir, file), "utf8");
    const inlineScripts = [...content.matchAll(/<script(?![^>]*src=)[^>]*>([\s\S]*?)<\/script>/gi)];
    inlineScriptCount += inlineScripts.length;
    const inlineHandlers = [...content.matchAll(/\son(?:click|submit|change|input|keyup)\s*=/gi)];
    inlineEventCount += inlineHandlers.length;
    if (/Nabila Putri|kampus\.ac\.id|Warmindo Mas Adit/i.test(content)) {
      dummyLeakCount += 1;
    }
  }

  record(
    "APPSEC-01",
    "CSP & XSS Surface",
    "Zero inline scripts or inline event handlers in HTML",
    inlineScriptCount === 0 && inlineEventCount === 0,
    `Scanned ${htmlFiles.length} HTML files: ${inlineScriptCount} inline <script>, ${inlineEventCount} inline on* handlers`
  );

  record(
    "APPSEC-02",
    "Data Hygiene",
    "Zero legacy dummy data or campus-only placeholders in views",
    dummyLeakCount === 0,
    `Scanned ${htmlFiles.length} HTML files: ${dummyLeakCount} dummy artifacts found`
  );

  // Verify zero Admin links/mentions in regular user HTML & JS files
  const adminOnlySet = new Set(["admin.html", "admin-login.html"]);
  let userAdminLeak = null;
  for (const file of htmlFiles) {
    if (adminOnlySet.has(file)) continue;
    const html = fs.readFileSync(path.join(publicDir, file), "utf8");
    if (/admin-login|admin\.html|panel\s*admin|masuk\s*admin/i.test(html)) {
      userAdminLeak = file;
      break;
    }
  }
  const duitkuCoreJs = fs.readFileSync(path.join(publicDir, "assets/js/core/duitku.js"), "utf8");
  if (/admin-login|admin\.html/i.test(duitkuCoreJs)) {
    userAdminLeak = "assets/js/core/duitku.js";
  }

  record(
    "APPSEC-ADMIN-STEALTH-01",
    "Admin Stealth Isolation",
    "Zero Admin Panel links or route hints exposed in regular user HTML or core JS",
    !userAdminLeak,
    userAdminLeak ? `Leaked in ${userAdminLeak}` : "Zero Admin references in user-facing pages & scripts"
  );

  // Start ephemeral test server
  const server = await new Promise((resolve) => {
    const s = app.listen(0, "127.0.0.1", () => resolve(s));
  });
  const port = server.address().port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const pool = await ensurePool();
  const runId = Date.now();
  const emailA = `sec.tenanta.${runId}@example.com`;
  const emailB = `sec.tenantb.${runId}@example.com`;
  const tempAdminUser = `qa_admin_${runId}`;
  const tempAdminEmail = `qa.admin.${runId}@mukutist.my.id`;
  let createdNotifId = null;
  let broadcastNotifId = null;

  try {
    // 2. Security Headers & Sensitive File Exposure (OWASP API8:2023 / A02:2025)
    const loginRes = await fetch(`${baseUrl}/login.html`);
    const csp = loginRes.headers.get("content-security-policy") || "";
    const nosniff = loginRes.headers.get("x-content-type-options");
    const xfo = loginRes.headers.get("x-frame-options");
    const poweredBy = loginRes.headers.get("x-powered-by");

    record(
      "API8-01",
      "Security Misconfiguration",
      "Strict HTTP security headers & no X-Powered-By",
      nosniff === "nosniff" &&
        xfo === "DENY" &&
        csp.includes("script-src 'self'") &&
        !csp.includes("script-src 'self' 'unsafe-inline'") &&
        !poweredBy,
      `CSP script-src has no unsafe-inline, XFO=${xfo}, nosniff=${nosniff}`
    );

    // Sensitive file exposure attempts
    for (const secretPath of ["/.env", "/server.js", "/package.json", "/src/app.js"]) {
      const r = await fetch(`${baseUrl}${secretPath}`);
      const text = await r.text();
      const leaked = text.includes("DATABASE_URL") || text.includes("jwtSecret") || text.includes("dependencies");
      record(
        `API8-FILE-${secretPath}`,
        "Sensitive File Exposure",
        `Backend file ${secretPath} is not publicly downloadable`,
        !leaked,
        `HTTP ${r.status} (no source/secret content leaked)`
      );
    }

    // Cross-Origin check: allow duitku.mukutist.my.id, block evil-attacker
    const prodWebCors = await fetch(`${baseUrl}/api/health`, {
      headers: { Origin: "https://duitku.mukutist.my.id" }
    });
    const prodAcao = prodWebCors.headers.get("access-control-allow-origin");

    const evilCors = await fetch(`${baseUrl}/api/health`, {
      headers: { Origin: "https://evil-attacker.example.com" }
    });
    const allowOrigin = evilCors.headers.get("access-control-allow-origin");
    record(
      "API8-02",
      "Split-Domain CORS Policy",
      "Allows https://duitku.mukutist.my.id and blocks untrusted third-party Origin",
      prodWebCors.status === 200 &&
        prodAcao === "https://duitku.mukutist.my.id" &&
        evilCors.status === 403 &&
        allowOrigin !== "*",
      `prodWeb=${prodWebCors.status} (${prodAcao}), evil=${evilCors.status}`
    );

    // 3. Broken Authentication (OWASP API2:2023)
    const unauthState = await fetch(`${baseUrl}/api/state`);
    const algNoneToken = `${Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url")}.${Buffer.from(
      JSON.stringify({ userId: 1, email: "admin@example.com" })
    ).toString("base64url")}.`;
    const algNoneRes = await fetch(`${baseUrl}/api/state`, {
      headers: { Authorization: `Bearer ${algNoneToken}` }
    });
    const forgedJwt = jwt.sign({ userId: 1, email: "admin@example.com" }, "wrong_secret_key");
    const forgedRes = await fetch(`${baseUrl}/api/state`, {
      headers: { Authorization: `Bearer ${forgedJwt}` }
    });

    record(
      "API2-01",
      "Broken Authentication",
      "Rejects missing token, alg:none JWT, and forged JWT signature",
      unauthState.status === 401 && algNoneRes.status === 401 && forgedRes.status === 401,
      `missing=${unauthState.status}, alg:none=${algNoneRes.status}, forged=${forgedRes.status}`
    );

    // Field-level validation check (422 + fields)
    const badReg = await fetch(`${baseUrl}/api/auth/register/request-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "", email: "bukan-email", password: "123" })
    });
    const badRegBody = await badReg.json();
    record(
      "APPSEC-03",
      "Input Validation",
      "Returns 422 with structured per-field error messages",
      badReg.status === 422 &&
        Boolean(badRegBody.fields?.name && badRegBody.fields?.email && badRegBody.fields?.password),
      `HTTP ${badReg.status} fields=${Object.keys(badRegBody.fields || {}).join(",")}`
    );

    // Google OAuth CSRF state defense check
    const csrfCallbackRes = await fetch(
      `${baseUrl}/api/auth/google/callback?code=fake_code&state=forged_state_hex`,
      { redirect: "manual" }
    );
    const csrfRedirectLoc = csrfCallbackRes.headers.get("location") || "";
    record(
      "OAUTH-CSRF-01",
      "OAuth 2.0 CSRF Defense",
      "Blocks Google OAuth callback with missing or mismatched CSRF state cookie",
      csrfCallbackRes.status === 302 && csrfRedirectLoc.includes("oauth_error="),
      `HTTP ${csrfCallbackRes.status} -> ${csrfRedirectLoc.slice(0, 55)}...`
    );

    // Seed OTP pending records for Tenant A & Tenant B to verify 2-step OTP flow end-to-end
    const { jwtSecret } = getEnvConfig();
    const makeOtpRecord = async (email, name, rawPass, code) => {
      const otpHash = crypto.createHmac("sha256", jwtSecret).update(`${email}:register:${code}`).digest("hex");
      const passwordHash = await bcrypt.hash(rawPass, 10);
      const now = Date.now();
      await pool.query(
        `INSERT INTO email_otps (email, purpose, otp_hash, payload_json, attempts, expires_at, last_sent_at)
         VALUES (?, 'register', ?, ?, 0, ?, ?)
         ON DUPLICATE KEY UPDATE otp_hash=VALUES(otp_hash), payload_json=VALUES(payload_json), attempts=0, expires_at=VALUES(expires_at)`,
        [email, otpHash, JSON.stringify({ name, role: "Personal", passwordHash }), now + 300000, now]
      );
    };

    await makeOtpRecord(emailA, "Tenant Alpha", "StrongPassword123!", "482910");
    await makeOtpRecord(emailB, "Tenant Bravo", "StrongPassword456!", "739104");

    // Wrong OTP attempt must fail with 400 and increment attempts
    const wrongOtpRes = await fetch(`${baseUrl}/api/auth/register/verify-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: emailA, otp: "000000" })
    });
    assert.strictEqual(wrongOtpRes.status, 400);

    // Valid OTP verification creates Tenant A & Tenant B
    const regARes = await fetch(`${baseUrl}/api/auth/register/verify-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: emailA, otp: "482910" })
    });
    const regA = await regARes.json();

    const regBRes = await fetch(`${baseUrl}/api/auth/register/verify-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: emailB, otp: "739104" })
    });
    const regB = await regBRes.json();

    assert.strictEqual(regARes.status, 201);
    assert.strictEqual(regBRes.status, 201);

    // Replay of used OTP must fail immediately
    const replayOtpRes = await fetch(`${baseUrl}/api/auth/register/verify-otp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: emailA, otp: "482910" })
    });
    record(
      "OTP-SEC-01",
      "OTP Verification & Anti-Replay",
      "Rejects wrong OTP, activates account on valid 6-digit OTP, and prevents OTP replay",
      wrongOtpRes.status === 400 && regARes.status === 201 && replayOtpRes.status === 400,
      `wrong=${wrongOtpRes.status}, valid=${regARes.status}, replay=${replayOtpRes.status}`
    );

    // Verify new accounts have zero dummy transactions/budgets and never expose password_hash (API3:2023)
    record(
      "API3-01",
      "Excessive Data Exposure & Clean Init",
      "New account has 0 dummy records and never exposes password_hash",
      regA.state.transactions.length === 0 &&
        regA.state.budgets.length === 0 &&
        !("password_hash" in regA.state.user) &&
        !("password" in regA.state.user),
      `tx=${regA.state.transactions.length}, budgets=${regA.state.budgets.length}, userKeys=${Object.keys(regA.state.user).join(",")}`
    );

    // 4. BOLA / IDOR Across Tenants (OWASP API1:2023) & Stored XSS Sanitization (OWASP A05:2025)
    const createTxARes = await fetch(`${baseUrl}/api/transactions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regA.token}`
      },
      body: JSON.stringify({
        title: "Gaji Bulanan Alpha",
        category: "Gaji",
        type: "income",
        amount: 5000000,
        wallet: "Bank BCA",
        icon: "<img src=x onerror=alert(1)>",
        user_id: regB.state.user.id // Mass assignment attempt
      })
    });
    const createTxA = await createTxARes.json();
    const txAId = createTxA.id;
    const savedTxA = createTxA.state.transactions.find((t) => t.id === txAId);

    record(
      "A05-XSS-01",
      "Stored XSS Prevention",
      "Malicious HTML/JS payload in icon field is stripped to safe Material icon token",
      createTxARes.status === 201 && savedTxA.icon === "payments",
      `Submitted '<img src=x onerror=alert(1)>' -> stored '${savedTxA.icon}'`
    );

    const createBudgetARes = await fetch(`${baseUrl}/api/budgets`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regA.token}`
      },
      body: JSON.stringify({
        title: "Makanan Alpha",
        limit: 1500000,
        icon: "<svg onload=alert(1)>"
      })
    });
    const createBudgetA = await createBudgetARes.json();
    const budgetAId = createBudgetA.id;

    // Tenant B attempts BOLA read, update, and delete on Tenant A's objects
    const stateBRes = await fetch(`${baseUrl}/api/state`, {
      headers: { Authorization: `Bearer ${regB.token}` }
    });
    const stateB = await stateBRes.json();
    const leakedToB = stateB.transactions.some((t) => t.id === txAId) || stateB.budgets.some((b) => b.id === budgetAId);

    const bolaUpdateTx = await fetch(`${baseUrl}/api/transactions/${txAId}`, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regB.token}`
      },
      body: JSON.stringify({ amount: 1, title: "Hacked by B" })
    });

    const bolaDeleteTx = await fetch(`${baseUrl}/api/transactions/${txAId}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${regB.token}` }
    });

    const bolaUpdateBudget = await fetch(`${baseUrl}/api/budgets/${budgetAId}`, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regB.token}`
      },
      body: JSON.stringify({ limit: 1 })
    });

    const bolaDeleteBudget = await fetch(`${baseUrl}/api/budgets/${budgetAId}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${regB.token}` }
    });

    record(
      "API1-01",
      "BOLA / IDOR",
      "Tenant B cannot view, modify, or delete Tenant A transactions or budgets",
      !leakedToB &&
        bolaUpdateTx.status === 404 &&
        bolaDeleteTx.status === 404 &&
        bolaUpdateBudget.status === 404 &&
        bolaDeleteBudget.status === 404,
      `leaked=${leakedToB}, putTx=${bolaUpdateTx.status}, delTx=${bolaDeleteTx.status}, putBudget=${bolaUpdateBudget.status}, delBudget=${bolaDeleteBudget.status}`
    );

    // 5. Mass Assignment on Profile (OWASP API3:2023)
    const massAssignRes = await fetch(`${baseUrl}/api/profile`, {
      method: "PUT",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regB.token}`
      },
      body: JSON.stringify({
        id: 1,
        email: "hijacked@example.com",
        password_hash: "hacked",
        name: "Tenant Bravo Updated",
        role: "Engineer",
        monthlyIncomeTarget: 8000000
      })
    });
    const massAssignData = await massAssignRes.json();
    record(
      "API3-02",
      "Mass Assignment (BOPLA)",
      "Profile update ignores injected id, email, and password_hash properties",
      massAssignRes.status === 200 &&
        massAssignData.state.user.email === emailB &&
        massAssignData.state.user.id === regB.state.user.id,
      `User ID & email remained immutable (${massAssignData.state.user.email})`
    );

    // 6. SQL Injection Resilience (OWASP A05:2025)
    const sqliLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "admin@example.com' OR '1'='1",
        password: "' OR '1'='1"
      })
    });
    const sqliTx = await fetch(`${baseUrl}/api/transactions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regA.token}`
      },
      body: JSON.stringify({
        title: "Test'); DROP TABLE transactions;--",
        category: "Lainnya",
        type: "expense",
        amount: 15000
      })
    });
    record(
      "A05-SQLI-01",
      "SQL Injection",
      "SQLi payloads cannot bypass login or corrupt TiDB tables",
      (sqliLogin.status === 422 || sqliLogin.status === 401) && sqliTx.status === 201,
      `SQLi login=${sqliLogin.status}, parameterized insert=${sqliTx.status}`
    );

    // 6b. Admin Separation (BFLA), Privacy Guarantee, & Notification Delivery
    const bflaOverview = await fetch(`${baseUrl}/api/admin/overview`, {
      headers: { Authorization: `Bearer ${regA.token}` }
    });
    const bflaUsers = await fetch(`${baseUrl}/api/admin/users`, {
      headers: { Authorization: `Bearer ${regA.token}` }
    });
    const bflaCreateAdmin = await fetch(`${baseUrl}/api/admin/admins`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regA.token}`
      },
      body: JSON.stringify({
        username: "hacker_admin",
        name: "Hacker",
        email: "hacker@example.com",
        password: "Password123!"
      })
    });
    const userOnAdminLogin = await fetch(`${baseUrl}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ identifier: emailA, password: "StrongPassword123!" })
    });

    record(
      "API5-BFLA-01",
      "Broken Function Level Authorization",
      "Regular user tokens & credentials cannot log into or invoke Admin endpoints",
      bflaOverview.status === 403 &&
        bflaUsers.status === 403 &&
        bflaCreateAdmin.status === 403 &&
        userOnAdminLogin.status === 401,
      `overview=${bflaOverview.status}, users=${bflaUsers.status}, createAdmin=${bflaCreateAdmin.status}, adminLoginWithUser=${userOnAdminLogin.status}`
    );

    // Authenticate with separate `admins` table account
    const envCfg = getEnvConfig();
    const adminLoginRes = await fetch(`${baseUrl}/api/admin/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        identifier: envCfg.adminInitUsername,
        password: envCfg.adminInitPassword
      })
    });
    const adminLogin = await adminLoginRes.json();
    assert.strictEqual(adminLoginRes.status, 200, `Admin login failed: ${adminLogin.error}`);

    // Admin token must not be usable as a regular user session
    const adminOnUserState = await fetch(`${baseUrl}/api/state`, {
      headers: { Authorization: `Bearer ${adminLogin.token}` }
    });

    // Admin creates a fellow Admin account & deletes it cleanly
    const createFellowRes = await fetch(`${baseUrl}/api/admin/admins`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminLogin.token}`
      },
      body: JSON.stringify({
        username: tempAdminUser,
        name: "QA Fellow Admin",
        email: tempAdminEmail,
        roleLabel: "QA Tester",
        password: "FellowAdmin#2026!"
      })
    });
    const createFellow = await createFellowRes.json();
    const delFellowRes = await fetch(`${baseUrl}/api/admin/admins/${createFellow.admin?.id}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${adminLogin.token}` }
    });

    record(
      "ADMIN-AUTH-01",
      "Separate Admin Table & Management",
      "Admin authenticates via `admins` table, is isolated from `/api/state`, and can manage fellow admins",
      adminLoginRes.status === 200 &&
        adminOnUserState.status === 401 &&
        createFellowRes.status === 201 &&
        delFellowRes.status === 200,
      `adminLogin=${adminLoginRes.status}, userStateWithAdminToken=${adminOnUserState.status}, createFellow=${createFellowRes.status}, delFellow=${delFellowRes.status}`
    );

    // Verify ZERO user financial figures leak to Admin endpoints
    await fetch(`${baseUrl}/api/transactions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regA.token}`
      },
      body: JSON.stringify({
        title: "Rahasia Saldo Pribadi Alpha",
        category: "Gaji",
        type: "income",
        amount: 77889911,
        wallet: "Dompet Rahasia"
      })
    });

    const admOverviewRes = await fetch(`${baseUrl}/api/admin/overview`, {
      headers: { Authorization: `Bearer ${adminLogin.token}` }
    });
    const admOverviewJson = JSON.stringify(await admOverviewRes.json());

    const admUsersRes = await fetch(`${baseUrl}/api/admin/users`, {
      headers: { Authorization: `Bearer ${adminLogin.token}` }
    });
    const admUsersJson = JSON.stringify(await admUsersRes.json());

    const combinedAdminPayload = `${admOverviewJson} ${admUsersJson}`;
    const forbiddenFinancialTokens = [
      "77889911",
      "5000000",
      "1500000",
      "Rahasia Saldo Pribadi Alpha",
      "Dompet Rahasia",
      "totalIncome",
      "totalExpense",
      "totalBalance",
      "monthlyIncomeTarget",
      "limit_amount"
    ];
    const leakedToken = forbiddenFinancialTokens.find((tok) => combinedAdminPayload.includes(tok));

    record(
      "PRIVACY-ADMIN-01",
      "Strict User Financial Privacy",
      "Admin overview & user directory expose zero transaction amounts, balances, or titles",
      admOverviewRes.status === 200 && admUsersRes.status === 200 && !leakedToken,
      leakedToken ? `Leaked token: ${leakedToken}` : "Zero financial amounts or titles present in Admin responses"
    );

    // Admin sends notification to Tenant A -> Tenant A receives & marks read; Tenant B never sees it
    const sendNotifRes = await fetch(`${baseUrl}/api/admin/notifications/send`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminLogin.token}`
      },
      body: JSON.stringify({
        targetType: "user",
        targetUserId: regA.state.user.id,
        variant: "info",
        title: "Tes Notif Khusus Alpha",
        message: "Pesan uji coba dari Admin Panel untuk Tenant Alpha."
      })
    });
    const sendNotifData = await sendNotifRes.json();
    createdNotifId = sendNotifData.notification?.id;

    const stateAWithNotif = await (
      await fetch(`${baseUrl}/api/state`, { headers: { Authorization: `Bearer ${regA.token}` } })
    ).json();
    const stateBCheckNotif = await (
      await fetch(`${baseUrl}/api/state`, { headers: { Authorization: `Bearer ${regB.token}` } })
    ).json();

    const aGotNotif = (stateAWithNotif.notifications || []).some((n) => n.id === createdNotifId);
    const bGotNotif = (stateBCheckNotif.notifications || []).some((n) => n.id === createdNotifId);

    const markReadRes = await fetch(`${baseUrl}/api/state/notifications/read`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regA.token}`
      },
      body: JSON.stringify({ notificationIds: [createdNotifId] })
    });
    const stateAAfterRead = await (
      await fetch(`${baseUrl}/api/state`, { headers: { Authorization: `Bearer ${regA.token}` } })
    ).json();
    const aStillUnread = (stateAAfterRead.notifications || []).some((n) => n.id === createdNotifId);

    record(
      "ADMIN-NOTIF-01",
      "Admin Notification Delivery & Isolation",
      "Admin sends targeted notification to Tenant A, isolated from Tenant B, and marks read cleanly",
      sendNotifRes.status === 201 && aGotNotif && !bGotNotif && markReadRes.status === 200 && !aStillUnread,
      `sent=${sendNotifRes.status}, aReceived=${aGotNotif}, bIsolated=${!bGotNotif}, clearedAfterRead=${!aStillUnread}`
    );

    // Device Web Push VAPID Registration + Broadcast Real-Time Poll Verification
    const vapidRes = await fetch(`${baseUrl}/api/state/push/vapid-public-key`, {
      headers: { Authorization: `Bearer ${regB.token}` }
    });
    const vapidData = await vapidRes.json();

    const subPushRes = await fetch(`${baseUrl}/api/state/push/subscribe`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regB.token}`
      },
      body: JSON.stringify({
        subscription: {
          endpoint: `https://fcm.googleapis.com/fcm/send/fake-test-endpoint-${runId}`,
          keys: {
            p256dh: "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQtUbVlUls0VJXg7A8u-Ts1XbjhazAkj7I99e8QcYP7DkM",
            auth: "tBHItJI5svbpez7KI4CCXg"
          }
        }
      })
    });

    const broadcastRes = await fetch(`${baseUrl}/api/admin/notifications/send`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${adminLogin.token}`
      },
      body: JSON.stringify({
        targetType: "all",
        variant: "success",
        title: "Broadcast Ke Device Semua User",
        message: "Pengujian push langsung ke notification bar perangkat."
      })
    });
    const broadcastData = await broadcastRes.json();
    broadcastNotifId = broadcastData.notification?.id;

    const pollARes = await fetch(`${baseUrl}/api/state/notifications/poll`, {
      headers: { Authorization: `Bearer ${regA.token}` }
    });
    const pollAData = await pollARes.json();
    const pollBRes = await fetch(`${baseUrl}/api/state/notifications/poll`, {
      headers: { Authorization: `Bearer ${regB.token}` }
    });
    const pollBData = await pollBRes.json();

    const aPolledBroadcast = (pollAData.notifications || []).some((n) => n.id === broadcastNotifId);
    const bPolledBroadcast = (pollBData.notifications || []).some((n) => n.id === broadcastNotifId);

    record(
      "PUSH-DEVICE-01",
      "Device Web Push VAPID & Live Broadcast",
      "Registers device push subscription, dispatches Web Push on Admin broadcast, and delivers to all devices",
      vapidRes.status === 200 &&
        typeof vapidData.publicKey === "string" &&
        vapidData.publicKey.length >= 80 &&
        subPushRes.status === 201 &&
        broadcastRes.status === 201 &&
        broadcastData.pushStats?.attempted >= 1 &&
        aPolledBroadcast &&
        bPolledBroadcast,
      `vapidLen=${vapidData.publicKey?.length}, sub=${subPushRes.status}, pushAttempted=${broadcastData.pushStats?.attempted}, pollA=${aPolledBroadcast}, pollB=${bPolledBroadcast}`
    );

    // 7. Unrestricted Resource Consumption & Bounds (OWASP API4:2023)
    const negTx = await fetch(`${baseUrl}/api/transactions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regA.token}`
      },
      body: JSON.stringify({
        title: "Negative Exploit",
        category: "Lainnya",
        type: "expense",
        amount: -999999
      })
    });
    const bigPayload = "x".repeat(150 * 1024);
    const oversizeRes = await fetch(`${baseUrl}/api/transactions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regA.token}`
      },
      body: JSON.stringify({ title: bigPayload, category: "Lainnya", type: "expense", amount: 1000 })
    });

    // Rate-limit brute-force verification on /api/auth/login
    let hit429 = false;
    for (let i = 0; i < 25; i++) {
      const r = await fetch(`${baseUrl}/api/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: emailA, password: "WrongPassword!" })
      });
      if (r.status === 429) {
        hit429 = true;
        break;
      }
    }

    record(
      "API4-01",
      "Resource & Rate Limiting",
      "Blocks negative amounts, >100KB bodies, and brute-force auth bursts (HTTP 429)",
      negTx.status === 422 && (oversizeRes.status === 413 || oversizeRes.status === 400) && hit429,
      `negAmount=${negTx.status}, oversizeBody=${oversizeRes.status}, bruteForce429=${hit429}`
    );

    // 8. Offline Queue Sync Idempotency & Anti-Duplicate Verification (/api/sync)
    const offlineTxId = `tx-${crypto.randomUUID()}`;
    const syncPayload = {
      operations: [
        {
          opId: "op-test-dup-1",
          entity: "transaction",
          action: "create",
          recordId: offlineTxId,
          payload: {
            title: "Catatan Offline Pesawat",
            category: "Transportasi",
            type: "expense",
            amount: 85000,
            wallet: "GoPay e-Wallet",
            date: "2026-12-03",
            time: "08:00"
          }
        }
      ]
    };

    const syncRes1 = await fetch(`${baseUrl}/api/sync`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regA.token}`
      },
      body: JSON.stringify(syncPayload)
    });
    const syncData1 = await syncRes1.json();

    // Simulate network retry sending the exact same offline recordId a second time
    const syncRes2 = await fetch(`${baseUrl}/api/sync`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regA.token}`
      },
      body: JSON.stringify(syncPayload)
    });
    const syncData2 = await syncRes2.json();
    const matchingRows = syncData2.state.transactions.filter((t) => t.id === offlineTxId);

    // Tenant B attempts to overwrite Tenant A's offlineTxId via /api/sync
    const crossTenantSync = await fetch(`${baseUrl}/api/sync`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${regB.token}`
      },
      body: JSON.stringify({
        operations: [
          {
            opId: "op-hijack-1",
            entity: "transaction",
            action: "create",
            recordId: offlineTxId,
            payload: { title: "Hijack", category: "Lainnya", type: "expense", amount: 1 }
          }
        ]
      })
    });
    const afterHijackARes = await fetch(`${baseUrl}/api/state`, {
      headers: { Authorization: `Bearer ${regA.token}` }
    });
    const afterHijackA = await afterHijackARes.json();
    const intactTxA = afterHijackA.state ? afterHijackA.state : afterHijackA;
    const checkTxA = intactTxA.transactions.find((t) => t.id === offlineTxId);

    record(
      "SYNC-IDEMPOTENT-01",
      "Offline Queue Anti-Duplicate & Tenant Isolation",
      "Duplicate /api/sync retries create strictly 1 row in TiDB and reject cross-tenant ID collisions",
      syncRes1.status === 200 &&
        syncRes2.status === 200 &&
        matchingRows.length === 1 &&
        syncData1.processedOpIds.includes("op-test-dup-1") &&
        crossTenantSync.status === 200 &&
        checkTxA.title === "Catatan Offline Pesawat",
      `matchingRows=${matchingRows.length}, processedOpIds=${syncData1.processedOpIds.join(",")}`
    );

    console.log(`\n🎉 ALL ${results.length} SECURITY & SYNC CHECKS PASSED!`);
  } finally {
    const notifCleanupIds = [createdNotifId, broadcastNotifId].filter(Boolean);
    if (notifCleanupIds.length > 0) {
      await pool.query("DELETE FROM user_notification_reads WHERE notification_id IN (?)", [notifCleanupIds]);
      await pool.query("DELETE FROM user_notifications WHERE id IN (?)", [notifCleanupIds]);
    }
    await pool.query("DELETE FROM admins WHERE username = ?", [tempAdminUser]);
    await pool.query("DELETE FROM email_otps WHERE email IN (?, ?)", [emailA, emailB]);
    await pool.query("DELETE FROM users WHERE email IN (?, ?)", [emailA, emailB]);
    await new Promise((resolve) => server.close(resolve));
  }
}

runSecuritySuite()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error("\n❌ Security suite error:", err);
    process.exit(1);
  });
