const { ensurePool } = require("../config/database");
const { fetchUserFullState } = require("../services/state.service");

const TX_ID_REGEX = /^tx-[a-zA-Z0-9-]{8,60}$/;
const BUDGET_ID_REGEX = /^b-[a-zA-Z0-9-]{8,60}$/;
const DATE_REGEX = /^\d{4}-\d{2}-\d{2}$/;
const TIME_REGEX = /^\d{2}:\d{2}$/;
const ICON_REGEX = /^[a-z0-9_]{1,40}$/;
const MAX_AMOUNT = 1_000_000_000_000;

function sanitizeIcon(raw, fallback = "receipt_long") {
  const clean = String(raw || "").trim();
  return ICON_REGEX.test(clean) ? clean : fallback;
}

/**
 * POST /api/sync
 * Processes an ordered batch of offline-queued operations idempotently.
 * Uses client-generated UUIDs (`tx-<uuid>`, `b-<uuid>`) + ownership checks + ON DUPLICATE KEY UPDATE
 * so retrying or re-sending an already-uploaded operation NEVER creates duplicate rows in TiDB.
 */
async function syncOfflineQueue(req, res, next) {
  try {
    const operations = req.body?.operations;
    if (!Array.isArray(operations)) {
      return res.status(422).json({
        error: "Daftar antrean sinkronisasi (operations) harus berupa array."
      });
    }
    if (operations.length > 200) {
      return res.status(422).json({
        error: "Maksimal 200 operasi per pengiriman sinkronisasi."
      });
    }

    const pool = await ensurePool();
    const userId = req.user.userId;
    const processedOpIds = [];

    for (const op of operations) {
      if (!op || typeof op !== "object") continue;
      const opId = String(op.opId || "").trim();
      const entity = String(op.entity || "").trim();
      const action = String(op.action || "").trim();
      const recordId = String(op.recordId || "").trim();
      const p = op.payload && typeof op.payload === "object" ? op.payload : {};

      if (!opId) continue;

      if (entity === "transaction") {
        if (!TX_ID_REGEX.test(recordId)) {
          processedOpIds.push(opId);
          continue;
        }

        if (action === "create") {
          const title = String(p.title || "").trim().slice(0, 255);
          const category = String(p.category || "Lainnya").trim().slice(0, 100);
          const type = p.type === "income" ? "income" : "expense";
          const amount = Math.round(Number(p.amount) || 0);
          const wallet = String(p.wallet || "Dompet Utama").trim().slice(0, 100) || "Dompet Utama";
          const merchant = String(p.merchant || wallet).trim().slice(0, 255);
          const date = DATE_REGEX.test(String(p.date || "")) ? String(p.date) : new Date().toISOString().split("T")[0];
          const time = TIME_REGEX.test(String(p.time || "")) ? String(p.time) : "12:00";
          const icon = sanitizeIcon(p.icon, type === "income" ? "payments" : "receipt_long");

          if (!title || amount <= 0 || amount > MAX_AMOUNT) {
            processedOpIds.push(opId);
            continue;
          }

          // Ownership check before idempotent upsert
          const [ownerRows] = await pool.query(
            "SELECT user_id FROM transactions WHERE id = ? LIMIT 1",
            [recordId]
          );
          if (ownerRows.length > 0 && Number(ownerRows[0].user_id) !== userId) {
            processedOpIds.push(opId);
            continue;
          }

          await pool.query(
            `INSERT INTO transactions (id, user_id, title, merchant, category, type, amount, wallet, tx_date, tx_time, icon)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE
               title = VALUES(title),
               merchant = VALUES(merchant),
               category = VALUES(category),
               type = VALUES(type),
               amount = VALUES(amount),
               wallet = VALUES(wallet),
               tx_date = VALUES(tx_date),
               tx_time = VALUES(tx_time),
               icon = VALUES(icon)`,
            [recordId, userId, title, merchant, category, type, amount, wallet, date, time, icon]
          );
          processedOpIds.push(opId);
        } else if (action === "update") {
          const [rows] = await pool.query(
            "SELECT id, title, merchant, category, type, amount, wallet, tx_date, tx_time, icon FROM transactions WHERE id = ? AND user_id = ? LIMIT 1",
            [recordId, userId]
          );
          if (rows.length > 0) {
            const cur = rows[0];
            const title = p.title !== undefined ? String(p.title).trim().slice(0, 255) || cur.title : cur.title;
            const type = p.type === "income" || p.type === "expense" ? p.type : cur.type;
            const category = p.category !== undefined ? String(p.category).trim().slice(0, 100) || cur.category : cur.category;
            const rawAmt = p.amount !== undefined ? Math.round(Number(p.amount)) : Number(cur.amount);
            const amount = rawAmt > 0 && rawAmt <= MAX_AMOUNT ? rawAmt : Number(cur.amount);
            const wallet = p.wallet !== undefined ? String(p.wallet).trim().slice(0, 100) || cur.wallet : cur.wallet;
            const merchant = p.merchant !== undefined ? String(p.merchant).trim().slice(0, 255) : cur.merchant;
            const date = p.date && DATE_REGEX.test(String(p.date)) ? String(p.date) : cur.tx_date;
            const time = p.time && TIME_REGEX.test(String(p.time)) ? String(p.time) : cur.tx_time;
            const icon = p.icon ? sanitizeIcon(p.icon, cur.icon) : cur.icon;

            await pool.query(
              `UPDATE transactions
               SET title = ?, merchant = ?, category = ?, type = ?, amount = ?, wallet = ?, tx_date = ?, tx_time = ?, icon = ?
               WHERE id = ? AND user_id = ?`,
              [title, merchant, category, type, amount, wallet, date, time, icon, recordId, userId]
            );
          }
          processedOpIds.push(opId);
        } else if (action === "delete") {
          await pool.query("DELETE FROM transactions WHERE id = ? AND user_id = ?", [recordId, userId]);
          processedOpIds.push(opId);
        }
      } else if (entity === "budget") {
        if (!BUDGET_ID_REGEX.test(recordId)) {
          processedOpIds.push(opId);
          continue;
        }

        if (action === "create") {
          const title = String(p.title || p.category || "").trim().slice(0, 150);
          const category = String(p.category || title).trim().slice(0, 100);
          const ruleGroup = String(p.ruleGroup || "50% Kebutuhan Pokok").trim().slice(0, 100);
          const subtitle = String(p.subtitle || ruleGroup).trim().slice(0, 255);
          const limit = Math.round(Number(p.limit) || 0);
          const baseSpent = Math.max(0, Math.round(Number(p.baseSpent) || 0));
          const icon = sanitizeIcon(p.icon, "pie_chart");
          const isSavingsGoal = p.isSavingsGoal !== undefined ? Boolean(p.isSavingsGoal) : ruleGroup.includes("20%");

          if (!title || limit <= 0 || limit > MAX_AMOUNT) {
            processedOpIds.push(opId);
            continue;
          }

          const [ownerRows] = await pool.query(
            "SELECT user_id FROM budgets WHERE id = ? LIMIT 1",
            [recordId]
          );
          if (ownerRows.length > 0 && Number(ownerRows[0].user_id) !== userId) {
            processedOpIds.push(opId);
            continue;
          }

          await pool.query(
            `INSERT INTO budgets (id, user_id, category, title, subtitle, limit_amount, base_spent, icon, rule_group, is_savings_goal, locked)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
             ON DUPLICATE KEY UPDATE
               category = VALUES(category),
               title = VALUES(title),
               subtitle = VALUES(subtitle),
               limit_amount = VALUES(limit_amount),
               base_spent = VALUES(base_spent),
               icon = VALUES(icon),
               rule_group = VALUES(rule_group),
               is_savings_goal = VALUES(is_savings_goal)`,
            [recordId, userId, category, title, subtitle, limit, baseSpent, icon, ruleGroup, isSavingsGoal ? 1 : 0]
          );
          processedOpIds.push(opId);
        } else if (action === "update") {
          const [rows] = await pool.query(
            "SELECT id, category, title, subtitle, limit_amount, base_spent, icon, rule_group, is_savings_goal FROM budgets WHERE id = ? AND user_id = ? LIMIT 1",
            [recordId, userId]
          );
          if (rows.length > 0) {
            const cur = rows[0];
            const title = p.title !== undefined ? String(p.title).trim().slice(0, 150) || cur.title : cur.title;
            const category = p.category !== undefined ? String(p.category).trim().slice(0, 100) || cur.category : cur.category;
            const ruleGroup = p.ruleGroup !== undefined ? String(p.ruleGroup).trim().slice(0, 100) : cur.rule_group;
            const subtitle = p.subtitle !== undefined ? String(p.subtitle).trim().slice(0, 255) : cur.subtitle;
            const rawLim = p.limit !== undefined ? Math.round(Number(p.limit)) : Number(cur.limit_amount);
            const limit = rawLim > 0 && rawLim <= MAX_AMOUNT ? rawLim : Number(cur.limit_amount);
            const rawBase = p.baseSpent !== undefined ? Math.round(Number(p.baseSpent)) : Number(cur.base_spent);
            const baseSpent = rawBase >= 0 && rawBase <= MAX_AMOUNT ? rawBase : Number(cur.base_spent);
            const icon = p.icon ? sanitizeIcon(p.icon, cur.icon) : cur.icon;
            const isSavingsGoal = p.isSavingsGoal !== undefined ? Boolean(p.isSavingsGoal) : Boolean(cur.is_savings_goal);

            await pool.query(
              `UPDATE budgets
               SET category = ?, title = ?, subtitle = ?, limit_amount = ?, base_spent = ?, icon = ?, rule_group = ?, is_savings_goal = ?
               WHERE id = ? AND user_id = ?`,
              [category, title, subtitle, limit, baseSpent, icon, ruleGroup, isSavingsGoal ? 1 : 0, recordId, userId]
            );
          }
          processedOpIds.push(opId);
        } else if (action === "delete") {
          await pool.query("DELETE FROM budgets WHERE id = ? AND user_id = ?", [recordId, userId]);
          processedOpIds.push(opId);
        }
      } else if (entity === "profile" && action === "update") {
        const name = String(p.name || "").trim().slice(0, 120);
        const role = String(p.role || "Personal").trim().slice(0, 100) || "Personal";
        const rawTarget = Math.round(Number(p.monthlyIncomeTarget) || 0);
        const monthlyIncomeTarget = rawTarget >= 0 && rawTarget <= MAX_AMOUNT ? rawTarget : 0;
        if (name.length >= 2) {
          const shortName = name.split(/\s+/)[0] || name;
          await pool.query(
            "UPDATE users SET name = ?, short_name = ?, role = ?, monthly_income_target = ? WHERE id = ?",
            [name, shortName, role, monthlyIncomeTarget, userId]
          );
        }
        processedOpIds.push(opId);
      } else {
        processedOpIds.push(opId);
      }
    }

    const state = await fetchUserFullState(pool, userId);
    return res.json({
      message: "Sinkronisasi data selesai.",
      processedOpIds,
      syncedCount: processedOpIds.length,
      state
    });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  syncOfflineQueue
};
