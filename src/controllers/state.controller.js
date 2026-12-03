const { ensurePool } = require("../config/database");
const { fetchUserFullState } = require("../services/state.service");
const {
  ensureVapidConfigured,
  saveUserPushSubscription,
  removeUserPushSubscription
} = require("../services/push.service");

async function getState(req, res, next) {
  try {
    const pool = await ensurePool();
    const state = await fetchUserFullState(pool, req.user.userId);
    if (!state) {
      return res.status(401).json({ error: "Akun pengguna tidak ditemukan." });
    }
    return res.json(state);
  } catch (err) {
    return next(err);
  }
}

async function clearUserData(req, res, next) {
  try {
    const pool = await ensurePool();
    const userId = req.user.userId;
    const includeBudgets = Boolean(req.body?.includeBudgets);

    await pool.query("DELETE FROM transactions WHERE user_id = ?", [userId]);
    if (includeBudgets) {
      await pool.query("DELETE FROM budgets WHERE user_id = ?", [userId]);
    }

    const state = await fetchUserFullState(pool, userId);
    return res.json({
      message: includeBudgets
        ? "Seluruh transaksi dan pos anggaran berhasil dikosongkan."
        : "Seluruh riwayat transaksi berhasil dikosongkan.",
      state
    });
  } catch (err) {
    return next(err);
  }
}

async function markNotificationsRead(req, res, next) {
  try {
    const pool = await ensurePool();
    const userId = req.user.userId;
    const rawIds = Array.isArray(req.body?.notificationIds) ? req.body.notificationIds : [];
    const cleanIds = rawIds
      .map((id) => Number(id))
      .filter((id) => Number.isInteger(id) && id > 0)
      .slice(0, 50);

    if (cleanIds.length > 0) {
      const values = cleanIds.map((id) => [userId, id]);
      await pool.query(
        "INSERT IGNORE INTO user_notification_reads (user_id, notification_id) VALUES ?",
        [values]
      );
    } else {
      const [unread] = await pool.query(
        `SELECT n.id
         FROM user_notifications n
         LEFT JOIN user_notification_reads r
           ON r.notification_id = n.id AND r.user_id = ?
         WHERE (n.user_id = ? OR n.user_id IS NULL) AND r.notification_id IS NULL
         LIMIT 50`,
        [userId, userId]
      );
      if (unread.length > 0) {
        const values = unread.map((row) => [userId, Number(row.id)]);
        await pool.query(
          "INSERT IGNORE INTO user_notification_reads (user_id, notification_id) VALUES ?",
          [values]
        );
      }
    }

    return res.json({ ok: true });
  } catch (err) {
    return next(err);
  }
}

async function pollUnreadNotifications(req, res, next) {
  try {
    const pool = await ensurePool();
    const userId = req.user.userId;
    const [notifRows] = await pool.query(
      `SELECT n.id, n.title, n.message, n.variant, n.sent_by_admin, n.created_at
       FROM user_notifications n
       LEFT JOIN user_notification_reads r
         ON r.notification_id = n.id AND r.user_id = ?
       WHERE (n.user_id = ? OR n.user_id IS NULL)
         AND r.notification_id IS NULL
       ORDER BY n.created_at DESC, n.id DESC
       LIMIT 10`,
      [userId, userId]
    );

    return res.json({
      notifications: notifRows.map((n) => ({
        id: Number(n.id),
        title: n.title,
        message: n.message,
        variant: n.variant || "info",
        sentBy: n.sent_by_admin || "DuitKu",
        createdAt: n.created_at
      }))
    });
  } catch (err) {
    return next(err);
  }
}

function getVapidPublicKey(_req, res) {
  const { publicKey } = ensureVapidConfigured();
  return res.json({ publicKey });
}

async function subscribeDevicePush(req, res, next) {
  try {
    const pool = await ensurePool();
    await saveUserPushSubscription(
      pool,
      req.user.userId,
      req.body?.subscription || req.body,
      req.headers["user-agent"] || ""
    );
    return res.status(201).json({
      ok: true,
      message: "Perangkat berhasil dihubungkan untuk menerima notifikasi langsung."
    });
  } catch (err) {
    return next(err);
  }
}

async function unsubscribeDevicePush(req, res, next) {
  try {
    const pool = await ensurePool();
    await removeUserPushSubscription(pool, req.user.userId, req.body?.endpoint || "");
    return res.json({ ok: true });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  getState,
  clearUserData,
  markNotificationsRead,
  pollUnreadNotifications,
  getVapidPublicKey,
  subscribeDevicePush,
  unsubscribeDevicePush
};
