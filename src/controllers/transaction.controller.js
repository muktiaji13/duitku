const crypto = require("crypto");
const { ensurePool } = require("../config/database");
const { fetchUserFullState, mapTransactionRow } = require("../services/state.service");

async function listTransactions(req, res, next) {
  try {
    const pool = await ensurePool();
    const [rows] = await pool.query(
      "SELECT id, title, merchant, category, type, amount, wallet, tx_date, tx_time, icon FROM transactions WHERE user_id = ? ORDER BY tx_date DESC, tx_time DESC, created_at DESC",
      [req.user.userId]
    );
    return res.json({ transactions: rows.map(mapTransactionRow) });
  } catch (err) {
    return next(err);
  }
}

async function createTransaction(req, res, next) {
  try {
    const pool = await ensurePool();
    const userId = req.user.userId;
    const { title, merchant, category, type, amount, wallet, date, time, icon } = req.validated;

    const rawClientId = String(req.body?.id || "").trim();
    const id = /^tx-[a-zA-Z0-9-]{8,60}$/.test(rawClientId)
      ? rawClientId
      : `tx-${crypto.randomUUID()}`;

    const [ownerRows] = await pool.query(
      "SELECT user_id FROM transactions WHERE id = ? LIMIT 1",
      [id]
    );
    if (ownerRows.length > 0 && Number(ownerRows[0].user_id) !== userId) {
      return res.status(409).json({ error: "ID transaksi sudah digunakan." });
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
      [id, userId, title, merchant, category, type, amount, wallet, date, time, icon]
    );

    const state = await fetchUserFullState(pool, userId);
    return res.status(201).json({
      message: "Transaksi berhasil disimpan.",
      id,
      state
    });
  } catch (err) {
    return next(err);
  }
}

async function updateTransaction(req, res, next) {
  try {
    const pool = await ensurePool();
    const userId = req.user.userId;
    const txId = String(req.params.id || "").trim();

    const [existingRows] = await pool.query(
      "SELECT id, title, merchant, category, type, amount, wallet, tx_date, tx_time, icon FROM transactions WHERE id = ? AND user_id = ? LIMIT 1",
      [txId, userId]
    );
    if (!existingRows.length) {
      return res.status(404).json({ error: "Transaksi tidak ditemukan." });
    }

    const cur = existingRows[0];
    const v = req.validated;

    const title = v.title ?? cur.title;
    const merchant = v.merchant ?? cur.merchant;
    const category = v.category ?? cur.category;
    const type = v.type ?? cur.type;
    const amount = v.amount ?? Number(cur.amount);
    const wallet = v.wallet ?? cur.wallet;
    const date = v.date ?? cur.tx_date;
    const time = v.time ?? cur.tx_time;
    const icon = v.icon ?? cur.icon;

    await pool.query(
      `UPDATE transactions
       SET title = ?, merchant = ?, category = ?, type = ?, amount = ?, wallet = ?, tx_date = ?, tx_time = ?, icon = ?
       WHERE id = ? AND user_id = ?`,
      [title, merchant, category, type, amount, wallet, date, time, icon, txId, userId]
    );

    const state = await fetchUserFullState(pool, userId);
    return res.json({
      message: "Transaksi berhasil diperbarui.",
      state
    });
  } catch (err) {
    return next(err);
  }
}

async function deleteTransaction(req, res, next) {
  try {
    const pool = await ensurePool();
    const userId = req.user.userId;
    const txId = String(req.params.id || "").trim();

    const [result] = await pool.query(
      "DELETE FROM transactions WHERE id = ? AND user_id = ?",
      [txId, userId]
    );
    if (result.affectedRows === 0) {
      return res.status(404).json({ error: "Transaksi tidak ditemukan." });
    }

    const state = await fetchUserFullState(pool, userId);
    return res.json({
      message: "Transaksi berhasil dihapus.",
      state
    });
  } catch (err) {
    return next(err);
  }
}

module.exports = {
  listTransactions,
  createTransaction,
  updateTransaction,
  deleteTransaction
};
