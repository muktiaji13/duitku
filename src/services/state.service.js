const { getEnvConfig } = require("../config/env");
const { ensureVapidConfigured } = require("./push.service");

function mapTransactionRow(row) {
  return {
    id: row.id,
    title: row.title,
    merchant: row.merchant || "",
    category: row.category,
    type: row.type === "income" ? "income" : "expense",
    amount: Number(row.amount) || 0,
    wallet: row.wallet || "Dompet Utama",
    date: row.tx_date,
    time: row.tx_time || "12:00",
    icon: row.icon || "receipt_long"
  };
}

function mapBudgetRow(row) {
  return {
    id: row.id,
    category: row.category,
    title: row.title,
    subtitle: row.subtitle || "",
    limit: Number(row.limit_amount) || 0,
    baseSpent: Number(row.base_spent) || 0,
    icon: row.icon || "pie_chart",
    ruleGroup: row.rule_group || "50% Kebutuhan Pokok",
    isSavingsGoal: Boolean(row.is_savings_goal),
    locked: Boolean(row.locked)
  };
}

async function fetchUserFullState(pool, userId) {
  const [userRows] = await pool.query(
    "SELECT id, name, short_name, email, auth_provider, email_verified, role, wallets_connected, monthly_income_target FROM users WHERE id = ? LIMIT 1",
    [userId]
  );
  if (!userRows.length) {
    return null;
  }
  const u = userRows[0];

  const [txRows] = await pool.query(
    "SELECT id, title, merchant, category, type, amount, wallet, tx_date, tx_time, icon FROM transactions WHERE user_id = ? ORDER BY tx_date DESC, tx_time DESC, created_at DESC",
    [userId]
  );

  const [budgetRows] = await pool.query(
    "SELECT id, category, title, subtitle, limit_amount, base_spent, icon, rule_group, is_savings_goal, locked FROM budgets WHERE user_id = ? ORDER BY created_at ASC",
    [userId]
  );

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

  const uniqueWallets = new Set(txRows.map((r) => r.wallet).filter(Boolean));
  const { supportEmail } = getEnvConfig();
  const { publicKey: vapidPublicKey } = ensureVapidConfigured();

  return {
    vapidPublicKey,
    user: {
      id: Number(u.id),
      name: u.name,
      shortName: u.short_name || u.name.split(/\s+/)[0] || u.name,
      email: u.email,
      authProvider: u.auth_provider || "local",
      emailVerified: Boolean(u.email_verified),
      role: u.role || "Personal",
      status: "Aktif",
      walletsConnected: uniqueWallets.size,
      monthlyIncomeTarget: Number(u.monthly_income_target) || 0,
      supportEmail
    },
    transactions: txRows.map(mapTransactionRow),
    budgets: budgetRows.map(mapBudgetRow),
    notifications: notifRows.map((n) => ({
      id: Number(n.id),
      title: n.title,
      message: n.message,
      variant: n.variant || "info",
      sentBy: n.sent_by_admin || "Admin",
      createdAt: n.created_at
    }))
  };
}

module.exports = {
  mapTransactionRow,
  mapBudgetRow,
  fetchUserFullState
};
