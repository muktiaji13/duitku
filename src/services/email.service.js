const { Resend } = require("resend");
const { getEnvConfig } = require("../config/env");

function escapeEmailHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function buildOtpHtmlTemplate({ recipientName, kodeOtp, purpose = "register", supportEmail }) {
  const safeName = escapeEmailHtml(recipientName || "Pengguna DuitKu");
  const safeCode = escapeEmailHtml(kodeOtp);
  const safeSupport = escapeEmailHtml(supportEmail);
  const heading =
    purpose === "reset_password"
      ? "Kode Atur Ulang Kata Sandi"
      : "Verifikasi Alamat Email Kamu";
  const description =
    purpose === "reset_password"
      ? "Kami menerima permintaan untuk mengatur ulang kata sandi akun DuitKu kamu. Masukkan kode OTP berikut untuk melanjutkan:"
      : `Halo <strong>${safeName}</strong>, terima kasih telah mendaftar di <strong>DuitKu</strong>. Masukkan kode verifikasi OTP berikut untuk mengaktifkan akunmu:`;

  return `
<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
</head>
<body style="margin:0;padding:24px 12px;background-color:#e7fff5;font-family:'Plus Jakarta Sans',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#0b1f19;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;margin:0 auto;background-color:#ffffff;border-radius:18px;overflow:hidden;box-shadow:0 8px 24px rgba(22,61,50,0.08);">
    <tr>
      <td style="background-color:#163d32;padding:24px 28px;color:#ffffff;">
        <div style="font-size:20px;font-weight:700;letter-spacing:-0.01em;">DuitKu</div>
        <div style="font-size:12px;color:#b3f0ca;margin-top:2px;">Uangmu, Kendalimu</div>
      </td>
    </tr>
    <tr>
      <td style="padding:28px;">
        <h1 style="margin:0 0 12px;font-size:20px;font-weight:700;color:#00271d;">${heading}</h1>
        <p style="margin:0 0 22px;font-size:14px;line-height:1.6;color:#414845;">${description}</p>

        <div style="background-color:#e1f9ef;border:1px solid #b3f0ca;border-radius:14px;padding:20px;text-align:center;margin-bottom:22px;">
          <div style="font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:0.08em;color:#30694b;margin-bottom:6px;">Kode Verifikasi OTP</div>
          <div style="font-size:32px;font-weight:800;letter-spacing:0.28em;color:#00271d;font-family:monospace;">${safeCode}</div>
          <div style="font-size:12px;color:#414845;margin-top:8px;">Berlaku selama <strong>5 menit</strong></div>
        </div>

        <p style="margin:0 0 8px;font-size:12px;line-height:1.6;color:#717975;">
          Demi keamanan akunmu, jangan pernah membagikan kode OTP ini kepada siapa pun termasuk pihak yang mengatasnamakan DuitKu.
        </p>
      </td>
    </tr>
    <tr>
      <td style="background-color:#f4fbf8;padding:16px 28px;border-top:1px solid #dcf3e9;font-size:12px;color:#414845;">
        Butuh bantuan? Hubungi kami di <a href="mailto:${safeSupport}" style="color:#30694b;font-weight:600;text-decoration:none;">${safeSupport}</a>
      </td>
    </tr>
  </table>
</body>
</html>`;
}

async function kirimOTP(emailTujuan, kodeOtp, options = {}) {
  const { resendApiKey, emailFrom, supportEmail } = getEnvConfig();

  if (!resendApiKey) {
    const err = new Error(
      "RESEND_API_KEY belum diisi di file .env. Silakan masukkan API Key Resend kamu di file .env."
    );
    err.status = 503;
    err.code = "MISSING_RESEND_KEY";
    throw err;
  }

  const resend = new Resend(resendApiKey);
  const purpose = options.purpose || "register";
  const subject =
    purpose === "reset_password"
      ? `${kodeOtp} adalah Kode Reset Kata Sandi DuitKu Kamu`
      : `${kodeOtp} adalah Kode Verifikasi OTP DuitKu Kamu`;

  const html = buildOtpHtmlTemplate({
    recipientName: options.recipientName,
    kodeOtp,
    purpose,
    supportEmail
  });

  const { data, error } = await resend.emails.send({
    from: emailFrom,
    to: [emailTujuan],
    replyTo: supportEmail,
    subject,
    html
  });

  if (error) {
    console.error("[Resend] Gagal kirim OTP:", error);
    const sendErr = new Error(
      error.message || "Gagal mengirimkan email OTP melalui Resend. Pastikan domain pengirim sudah terverifikasi."
    );
    sendErr.status = 502;
    throw sendErr;
  }

  return { ok: true, id: data?.id || null };
}

module.exports = {
  kirimOTP
};
