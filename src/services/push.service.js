const crypto = require("crypto");
const webPush = require("web-push");
const { getEnvConfig } = require("../config/env");

let fallbackKeys = null;

function ensureVapidConfigured() {
  const env = getEnvConfig();
  let publicKey = env.vapidPublicKey;
  let privateKey = env.vapidPrivateKey;

  if (!publicKey || !privateKey) {
    if (!fallbackKeys) {
      fallbackKeys = webPush.generateVAPIDKeys();
    }
    publicKey = fallbackKeys.publicKey;
    privateKey = fallbackKeys.privateKey;
  }

  webPush.setVapidDetails(
    env.vapidSubject || "mailto:support_duitku@mukutist.my.id",
    publicKey,
    privateKey
  );

  return { publicKey };
}

function hashEndpoint(endpoint) {
  return crypto.createHash("sha256").update(String(endpoint || "")).digest("hex");
}

function isValidPushEndpoint(endpoint) {
  try {
    const u = new URL(String(endpoint || ""));
    return u.protocol === "https:";
  } catch (_) {
    return false;
  }
}

async function saveUserPushSubscription(pool, userId, subscription, userAgent = "") {
  const endpoint = String(subscription?.endpoint || "").trim();
  const p256dh = String(subscription?.keys?.p256dh || "").trim();
  const authSecret = String(subscription?.keys?.auth || "").trim();

  if (!isValidPushEndpoint(endpoint) || !p256dh || !authSecret) {
    const err = new Error("Data langganan push perangkat tidak valid.");
    err.status = 400;
    throw err;
  }

  const endpointHash = hashEndpoint(endpoint);
  const cleanUa = String(userAgent || "").slice(0, 250);

  await pool.query(
    `INSERT INTO user_push_subscriptions (user_id, endpoint_hash, endpoint, p256dh, auth_secret, user_agent)
     VALUES (?, ?, ?, ?, ?, ?)
     ON DUPLICATE KEY UPDATE
       user_id = VALUES(user_id),
       p256dh = VALUES(p256dh),
       auth_secret = VALUES(auth_secret),
       user_agent = VALUES(user_agent)`,
    [userId, endpointHash, endpoint, p256dh, authSecret, cleanUa]
  );

  return { endpointHash };
}

async function removeUserPushSubscription(pool, userId, endpoint) {
  if (!endpoint) return;
  const endpointHash = hashEndpoint(endpoint);
  await pool.query(
    "DELETE FROM user_push_subscriptions WHERE user_id = ? AND endpoint_hash = ?",
    [userId, endpointHash]
  );
}

async function dispatchWebPushToTargets(pool, { targetUserId = null, payload }) {
  ensureVapidConfigured();

  const [subs] = targetUserId
    ? await pool.query(
        "SELECT id, endpoint, p256dh, auth_secret FROM user_push_subscriptions WHERE user_id = ?",
        [targetUserId]
      )
    : await pool.query(
        "SELECT id, endpoint, p256dh, auth_secret FROM user_push_subscriptions"
      );

  if (!subs.length) {
    return { attempted: 0, delivered: 0, cleanedUp: 0 };
  }

  const bodyStr = JSON.stringify(payload);
  const expiredIds = [];
  let delivered = 0;

  const outcomes = await Promise.allSettled(
    subs.map((row) =>
      webPush.sendNotification(
        {
          endpoint: row.endpoint,
          keys: {
            p256dh: row.p256dh,
            auth: row.auth_secret
          }
        },
        bodyStr,
        {
          TTL: 86400,
          urgency: "high"
        }
      )
    )
  );

  outcomes.forEach((res, idx) => {
    if (res.status === "fulfilled") {
      delivered += 1;
    } else {
      const code = res.reason?.statusCode;
      if (code === 404 || code === 410) {
        expiredIds.push(Number(subs[idx].id));
      }
    }
  });

  if (expiredIds.length > 0) {
    await pool.query("DELETE FROM user_push_subscriptions WHERE id IN (?)", [expiredIds]);
  }

  return {
    attempted: subs.length,
    delivered,
    cleanedUp: expiredIds.length
  };
}

module.exports = {
  ensureVapidConfigured,
  saveUserPushSubscription,
  removeUserPushSubscription,
  dispatchWebPushToTargets
};
