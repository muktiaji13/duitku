const crypto = require("crypto");
const { ensurePool } = require("../config/database");
const { fetchUserFullState, mapBudgetRow } = require("../services/state.service");

async function listBudgets(req, res, next) {
  try {
    const pool = await ensurePool();
    const [rows] = await pool.query(
      "SELECT id, category, title, subtitle, limit_amount, base_spent, icon, rule_group, is_savings_goal, locked FROM budgets WHERE user_id = ? ORDER BY created_at ASC",
      [req.user.userId]
    );
    return res.json({ budgets: rows.map(mapBudgetRow) });
  } catch (err) {
    return next(err);
  }
}

async function createBudget(req, res, next) {
  try {
    const pool = await ensurePool();
    const userId = req.user.userId;
    const { category, title, subtitle, limit, baseSpent, icon, ruleGroup, isSavingsGoal } = req.validated;

    const rawClientId = String(req.body?.id || "").trim();
    const id = /^b-[a-zA-Z0-9-]{8,60}$/.test(rawClientId)
      ? rawClientId
      : `b-${crypto.randomUUID()}`;

    const [ownerRows] = await pool.query(
      "SELECT user_id FROM budgets WHERE id = ? LIMIT 1",
      [id]
    );
    if (ownerRows.length > 0 && Number(ownerRows[0].user_id) !== userId) {
      return res.status(409).json({ error: "ID anggaran sudah digunakan." });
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
      [id, userId, category, title, subtitle, limit, baseSpent, icon, ruleGroup, isSavingsGoal ? 1 : 0]
    );

    const state = await fetchUserFullState(pool, userId);
    return res.status(201).json({
      message: "Pos anggaran berhasil ditambahkan.",
      id,
      state
    });
  } catch (err) {
    return next(err);
  }
}

async function updateBudget(req, res, next) {
  try {
    const pool = await ensurePool();
    const userId = req.user.userId;
    const budgetId = String(req.params.id || "").trim();

    const [rows] = await pool.query(
      "SELECT id, category, title, subtitle, limit_amount, base_spent, icon, rule_group, is_savings_goal FROM budgets WHERE id = ? AND user_id = ? LIMIT 1",
      [budgetId, userId]
    );
    if (!rows.length) {
      return res.status(404).json({ error: "Pos anggaran tidak ditemukan." });
    }

    const cur = rows[0];
    const v = req.validated;

    const title = v.title ?? cur.title;
    const category = v.category ?? cur.category;
    const subtitle = v.subtitle ?? cur.subtitle;
    const limit = v.limit ?? Number(cur.limit_amount);
    const baseSpent = v.baseSpent ?? Number(cur.base_spent);
    const icon = v.icon ?? cur.icon;
    const ruleGroup = v.ruleGroup ?? cur.rule_group;
    const isSavingsGoal = v.isSavingsGoal !== undefined ? v.isSavingsGoal : Boolean(cur.is_savings_goal);

    await pool.query(
      `UPDATE budgets
       SET category = ?, title = ?, subtitle = ?, limit_amount = ?, base_spent = ?, icon = ?, rule_group = ?, is_savings_goal = ?
       WHERE id = ? AND user_id = ?`,
      [category, title, subtitle, limit, baseSpent, icon, ruleGroup, isSavingsGoal ? 1 : 0, budgetId, userId]
    );

    const state = await fetchUserFullState(pool, userId);
    return res.json({
      message: "Pos anggaran berhasil diperbarui.",
      state
    });
  } catch (err) {
    return next(err);
  }
}

async function deleteBudget(req, res, next) {
  try {
    const pool = await ensurePool();
    const userId = req.user.userId;
    const budgetId = String(req.params.id || "").trim();

    const [result] = await pool.query(
      "DELETE FROM budgets WHERE id = ? AND user_id = ?",
      [budgetId, userId]
    );
    if (result.affectedRows === 0) {
      return res.status(404).json({ error: "Pos anggaran tidak ditemukan." });
    }

    const state = await fetchUserFullState(pool, userId);
    return res.json({
      message: "Pos anggaran berhasil dihapus.",
      state
    });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  listBudgets,
  createBudget,
  updateBudget,
  deleteBudget
};
