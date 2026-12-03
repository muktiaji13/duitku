const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const DATE_REGEX = /^\d{4}-\d{2}-\d{2}$/;
const TIME_REGEX = /^\d{2}:\d{2}$/;
const ICON_REGEX = /^[a-z0-9_]{1,40}$/;
const OTP_REGEX = /^\d{6}$/;
const MAX_AMOUNT = 1_000_000_000_000;

function isValidCalendarDate(dateStr) {
  if (!DATE_REGEX.test(dateStr)) return false;
  const [y, m, d] = dateStr.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === m - 1 && dt.getUTCDate() === d;
}

function sendValidationError(res, fields, summaryMessage = "Mohon periksa kembali kolom yang ditandai merah.") {
  return res.status(422).json({
    error: summaryMessage,
    fields
  });
}

function validateRegister(req, res, next) {
  const fields = {};
  const name = String(req.body?.name || "").trim();
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const role = String(req.body?.role || "Personal").trim();

  if (!name) {
    fields.name = "Nama lengkap wajib diisi.";
  } else if (name.length < 2 || name.length > 120) {
    fields.name = "Nama harus terdiri dari 2 hingga 120 karakter.";
  }

  if (!email) {
    fields.email = "Alamat email wajib diisi.";
  } else if (email.length > 190 || !EMAIL_REGEX.test(email)) {
    fields.email = "Masukkan format email yang valid (contoh: nama@email.com).";
  }

  if (!password) {
    fields.password = "Kata sandi wajib diisi.";
  } else if (password.length < 6) {
    fields.password = "Kata sandi minimal 6 karakter.";
  } else if (password.length > 128) {
    fields.password = "Kata sandi maksimal 128 karakter.";
  }

  if (role.length > 100) {
    fields.role = "Pekerjaan/profesi maksimal 100 karakter.";
  }

  if (Object.keys(fields).length > 0) {
    return sendValidationError(res, fields);
  }

  req.validated = {
    name,
    email,
    password,
    role: role || "Personal"
  };
  return next();
}

function validateOtpVerify(req, res, next) {
  const fields = {};
  const email = String(req.body?.email || "").trim().toLowerCase();
  const otp = String(req.body?.otp || "").trim();

  if (!email || !EMAIL_REGEX.test(email)) {
    fields.email = "Alamat email tidak valid.";
  }
  if (!otp) {
    fields.otp = "Kode OTP 6 digit wajib diisi.";
  } else if (!OTP_REGEX.test(otp)) {
    fields.otp = "Kode OTP harus berupa 6 digit angka.";
  }

  if (Object.keys(fields).length > 0) {
    return sendValidationError(res, fields, "Masukkan kode OTP 6 digit yang valid.");
  }

  req.validated = { email, otp };
  return next();
}

function validateEmailOnly(req, res, next) {
  const email = String(req.body?.email || "").trim().toLowerCase();
  if (!email) {
    return sendValidationError(res, { email: "Alamat email wajib diisi." });
  }
  if (email.length > 190 || !EMAIL_REGEX.test(email)) {
    return sendValidationError(res, { email: "Format alamat email tidak valid." });
  }
  req.validated = { email };
  return next();
}

function validateResetPassword(req, res, next) {
  const fields = {};
  const email = String(req.body?.email || "").trim().toLowerCase();
  const otp = String(req.body?.otp || "").trim();
  const newPassword = String(req.body?.newPassword || "");

  if (!email || !EMAIL_REGEX.test(email)) {
    fields.email = "Alamat email tidak valid.";
  }
  if (!otp || !OTP_REGEX.test(otp)) {
    fields.otp = "Kode OTP harus berupa 6 digit angka.";
  }
  if (!newPassword) {
    fields.newPassword = "Kata sandi baru wajib diisi.";
  } else if (newPassword.length < 6) {
    fields.newPassword = "Kata sandi baru minimal 6 karakter.";
  } else if (newPassword.length > 128) {
    fields.newPassword = "Kata sandi baru maksimal 128 karakter.";
  }

  if (Object.keys(fields).length > 0) {
    return sendValidationError(res, fields);
  }

  req.validated = { email, otp, newPassword };
  return next();
}

function validateLogin(req, res, next) {
  const fields = {};
  const email = String(req.body?.email || "").trim().toLowerCase();
  const password = String(req.body?.password || "");

  if (!email) {
    fields.email = "Alamat email wajib diisi.";
  } else if (!EMAIL_REGEX.test(email)) {
    fields.email = "Format alamat email tidak valid.";
  }

  if (!password) {
    fields.password = "Kata sandi wajib diisi.";
  }

  if (Object.keys(fields).length > 0) {
    return sendValidationError(res, fields);
  }

  req.validated = { email, password };
  return next();
}

function validateTransactionCreate(req, res, next) {
  const fields = {};
  const title = String(req.body?.title || "").trim();
  const merchant = String(req.body?.merchant || "").trim();
  const category = String(req.body?.category || "").trim();
  const type = req.body?.type;
  const rawAmount = Number(req.body?.amount);
  const amount = Number.isFinite(rawAmount) ? Math.round(rawAmount) : NaN;
  const wallet = String(req.body?.wallet || "Dompet Utama").trim();
  const now = new Date();
  const defaultDate = `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, "0")}-${String(now.getDate()).padStart(2, "0")}`;
  const date = String(req.body?.date || defaultDate).trim();
  const time = String(req.body?.time || now.toTimeString().slice(0, 5)).trim();
  const rawIcon = String(req.body?.icon || "").trim();

  if (!title) {
    fields.title = "Nama atau keterangan transaksi wajib diisi.";
  } else if (title.length > 255) {
    fields.title = "Keterangan maksimal 255 karakter.";
  }

  if (type !== "income" && type !== "expense") {
    fields.type = "Tipe transaksi harus pemasukan atau pengeluaran.";
  }

  if (!category) {
    fields.category = "Kategori transaksi wajib dipilih.";
  } else if (category.length > 100) {
    fields.category = "Nama kategori terlalu panjang.";
  }

  if (!Number.isFinite(amount) || amount <= 0) {
    fields.amount = "Nominal transaksi harus lebih dari Rp 0.";
  } else if (amount > MAX_AMOUNT) {
    fields.amount = "Nominal transaksi melebihi batas maksimum.";
  }

  if (wallet.length > 100) {
    fields.wallet = "Nama dompet maksimal 100 karakter.";
  }

  if (!isValidCalendarDate(date)) {
    fields.date = "Tanggal transaksi tidak valid (YYYY-MM-DD).";
  }

  const safeTime = TIME_REGEX.test(time) ? time : "12:00";
  const safeIcon = ICON_REGEX.test(rawIcon)
    ? rawIcon
    : type === "income"
    ? "payments"
    : "receipt_long";

  if (Object.keys(fields).length > 0) {
    return sendValidationError(res, fields);
  }

  req.validated = {
    title,
    merchant: (merchant || wallet).slice(0, 255),
    category,
    type,
    amount,
    wallet: wallet || "Dompet Utama",
    date,
    time: safeTime,
    icon: safeIcon
  };
  return next();
}

function validateTransactionUpdate(req, res, next) {
  const fields = {};
  const out = {};

  if (req.body?.title !== undefined) {
    const title = String(req.body.title).trim();
    if (!title) fields.title = "Keterangan transaksi tidak boleh kosong.";
    else if (title.length > 255) fields.title = "Keterangan maksimal 255 karakter.";
    else out.title = title;
  }

  if (req.body?.merchant !== undefined) {
    out.merchant = String(req.body.merchant).trim().slice(0, 255);
  }

  if (req.body?.type !== undefined) {
    if (req.body.type !== "income" && req.body.type !== "expense") {
      fields.type = "Tipe transaksi tidak valid.";
    } else {
      out.type = req.body.type;
    }
  }

  if (req.body?.category !== undefined) {
    const category = String(req.body.category).trim();
    if (!category) fields.category = "Kategori wajib diisi.";
    else if (category.length > 100) fields.category = "Nama kategori terlalu panjang.";
    else out.category = category;
  }

  if (req.body?.amount !== undefined) {
    const rawAmount = Number(req.body.amount);
    const amount = Number.isFinite(rawAmount) ? Math.round(rawAmount) : NaN;
    if (!Number.isFinite(amount) || amount <= 0) fields.amount = "Nominal harus lebih dari Rp 0.";
    else if (amount > MAX_AMOUNT) fields.amount = "Nominal melebihi batas maksimum.";
    else out.amount = amount;
  }

  if (req.body?.wallet !== undefined) {
    const wallet = String(req.body.wallet).trim();
    if (!wallet || wallet.length > 100) fields.wallet = "Akun/dompet tidak valid.";
    else out.wallet = wallet;
  }

  if (req.body?.date !== undefined) {
    const date = String(req.body.date).trim();
    if (!isValidCalendarDate(date)) fields.date = "Tanggal tidak valid.";
    else out.date = date;
  }

  if (req.body?.time !== undefined) {
    const time = String(req.body.time).trim();
    if (TIME_REGEX.test(time)) out.time = time;
  }

  if (req.body?.icon !== undefined) {
    const icon = String(req.body.icon).trim();
    if (ICON_REGEX.test(icon)) out.icon = icon;
  }

  if (Object.keys(fields).length > 0) {
    return sendValidationError(res, fields);
  }

  req.validated = out;
  return next();
}

function validateBudgetUpsert(isUpdate = false) {
  return function budgetValidator(req, res, next) {
    const fields = {};
    const out = {};

    if (!isUpdate || req.body?.title !== undefined || req.body?.category !== undefined) {
      const title = String(req.body?.title ?? req.body?.category ?? "").trim();
      if (!title) fields.title = "Nama kategori anggaran wajib diisi.";
      else if (title.length > 150) fields.title = "Nama kategori maksimal 150 karakter.";
      else {
        out.title = title;
        out.category = String(req.body?.category || title).trim().slice(0, 100);
      }
    }

    if (!isUpdate || req.body?.limit !== undefined) {
      const rawLimit = Number(req.body?.limit);
      const limit = Number.isFinite(rawLimit) ? Math.round(rawLimit) : NaN;
      if (!Number.isFinite(limit) || limit <= 0) {
        fields.limit = "Batas anggaran harus lebih dari Rp 0.";
      } else if (limit > MAX_AMOUNT) {
        fields.limit = "Batas anggaran melebihi maksimum.";
      } else {
        out.limit = limit;
      }
    }

    if (req.body?.baseSpent !== undefined) {
      const rawBase = Number(req.body.baseSpent);
      const baseSpent = Number.isFinite(rawBase) ? Math.round(rawBase) : NaN;
      if (!Number.isFinite(baseSpent) || baseSpent < 0 || baseSpent > MAX_AMOUNT) {
        fields.baseSpent = "Nominal dana awal tidak valid.";
      } else {
        out.baseSpent = baseSpent;
      }
    } else if (!isUpdate) {
      out.baseSpent = 0;
    }

    if (req.body?.ruleGroup !== undefined || !isUpdate) {
      out.ruleGroup = String(req.body?.ruleGroup || "50% Kebutuhan Pokok").trim().slice(0, 100);
    }

    if (req.body?.subtitle !== undefined || !isUpdate) {
      out.subtitle = String(req.body?.subtitle || out.ruleGroup || "Alokasi bulanan").trim().slice(0, 255);
    }

    if (req.body?.icon !== undefined || !isUpdate) {
      const rawIcon = String(req.body?.icon || "pie_chart").trim();
      out.icon = ICON_REGEX.test(rawIcon) ? rawIcon : "pie_chart";
    }

    if (req.body?.isSavingsGoal !== undefined) {
      out.isSavingsGoal = Boolean(req.body.isSavingsGoal);
    } else if (!isUpdate) {
      out.isSavingsGoal = Boolean(out.ruleGroup && out.ruleGroup.includes("20%"));
    }

    if (Object.keys(fields).length > 0) {
      return sendValidationError(res, fields);
    }

    req.validated = out;
    return next();
  };
}

function validateProfileUpdate(req, res, next) {
  const fields = {};
  const name = String(req.body?.name || "").trim();
  const role = String(req.body?.role || "Personal").trim();
  const rawTarget = Number(req.body?.monthlyIncomeTarget ?? 0);
  const monthlyIncomeTarget = Number.isFinite(rawTarget) ? Math.round(rawTarget) : NaN;

  if (!name) {
    fields.name = "Nama tampilan wajib diisi.";
  } else if (name.length < 2 || name.length > 120) {
    fields.name = "Nama harus terdiri dari 2 hingga 120 karakter.";
  }

  if (role.length > 100) {
    fields.role = "Profesi/pekerjaan maksimal 100 karakter.";
  }

  if (!Number.isFinite(monthlyIncomeTarget) || monthlyIncomeTarget < 0 || monthlyIncomeTarget > MAX_AMOUNT) {
    fields.monthlyIncomeTarget = "Target pemasukan bulanan tidak valid.";
  }

  if (Object.keys(fields).length > 0) {
    return sendValidationError(res, fields);
  }

  req.validated = {
    name,
    role: role || "Personal",
    monthlyIncomeTarget
  };
  return next();
}

module.exports = {
  validateRegister,
  validateOtpVerify,
  validateEmailOnly,
  validateResetPassword,
  validateLogin,
  validateTransactionCreate,
  validateTransactionUpdate,
  validateBudgetUpsert,
  validateProfileUpdate
};
