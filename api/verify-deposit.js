const { ImapFlow } = require("imapflow");
const crypto = require("crypto");
const admin = require("firebase-admin");

const GMAIL_CONFIG = {
  user: "mirzausa0@gmail.com",
  pass: "mqum evtp tomq prni",
};

const ACTIVATION_FEE_PKR = 100;

const SERVICE_ACCOUNT = {
  type: "service_account",
  project_id: "rewards-hub-f185a",
  private_key_id: "96c4d85bd71ba2f997372cbed17cf66d002dca42",
  private_key:
    "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDhtPdo90/9t89V\nFuvTM/uDw2f2meGCMor8KGVbZlHrTMdJlhwFwi2Q+5+aDcCR3soFk47BaukF4v+F\nBw/q0UpFpZcB2bWGZnd18PibYwJ+89koBY8rV4m/QCCMfQ326bkK4wzymJTiMavp\nonr0QOeKg79D7SpwWhLrhoHM5SVDI3KIoHPJ+JDiBSWKOnu9VrD2xmBHwpia/4iY\ntKLxbiLSLSTIzUz1MjNc23hkuMRui3X418fOMSAWngLWdcd/46bf7ccQGjZOi0qs\nsBVurzN734Zyx6yv3AZMUtdpJaZGGlVnjQMsbJYXIMC48LnAn3kPBt1VeB7D1Sav\nW4PvItB3AgMBAAECggEABiOMaSP03oM91eQiNOPgjuRlMv1bd1WVlycoHpTJXJuB\nfhxhlbyCzcMyQ5flKXKETyOEyfj07o6OgZlAExRvLzbCRTAdMlMeI6ySrnNCcZ6D\nRQXlr3mZiwSc/gU2uIUB3exwATcqMX7FXLzpGDSdt5Q+wwOz2Ety4UoOxLpkyY8j\nq9Tse4Z5Kdzeo8UgjQNHWeLWe8e5o68il2xx6rPYBlnb6AEgrSKPk4X7nrxRcBP0\nX0QLom46duqFjctM1oHxS77QEfL/cB3ItJZ8LUBLPVI/JacHmL0j5E+RrMqY2a3Z\nTCmgTxNNs50dzDsRuY7TVO5qQmPDk6XiS39/hLzyTQKBgQD6ANIVLY/LqougBpCV\n0pSUOmh3Ai+Ku70TL1TFRxur468+zhzHcOVPPVfa0cO6A/TAY8rigDhuM3qDrJrA\nH+ri6EpnZn+1Q/sWCGXMkVv2m9dcg1u+veWls1helaM5GBc2lEj4Ee7tdjOSozvt\n+eqHVNQzCJnbx5CucuyruqW4/QKBgQDnHvNzJ96CrE23sFzM+qcPSKetlNJmyPWV\nSVehd82DU52sQ6STRDZibGnQvh+ZQojbd0LpHSkuYj42zmQ8wbxUkG7DlVfz/dI5\nU+iDpHTYioJQ3s7rLYezVDDVaIvijFdIwp3z4VCF0CGdDVLaxB1Mh3cSc6RRADj9\nB0CGc8HzgwKBgQCCts8hF5Npr6AVaZlLXLEm12srXk8xQHvZfhPamhVTyFYmhmnx\ntYuP5Mj8tlSZ+9uKhCLeTqAyrmPOWP8ImSecwEu2yJbZVdQAbx+a2B23UUBHNL9R\necSK4LzBp4eSIJByjxGf8vBz5CuO7h41jUgcvjO9AzA/A5cYPyqTl6FymQKBgE8Y\nDIBwOHnHtaETPe74KIvWdWu17ns2crTwMIkVksNKrj7xtzSet23fZCcHqZCtcGCK\n498bF6jD/j6LS0pvkp/t/bn5NexOBM+Ro5TJhyND420BkxZwsmvwd/XQnW6eUJCZ\n6aw4g3IH1DkHAj/TtaMnCNzLroP564bMIIziuJE5AoGARkksA+LluKAKFAJ9VFij\nwoYbh1/UQPazX69NW7oKZ+IBvFdgkUTmUodPvr8ny0BMXILrm/OcrJLArRSmyLoL\nHjXr+YqqgNOLFA6cq5viVPfT32Vzo2V+Fch3tvLBVFBIZ+IoR577dM4LxWooCvCA\ncZHgNgrOimlMv1Am46/66Nk=\n-----END PRIVATE KEY-----\n",
  client_email: "firebase-adminsdk-fbsvc@rewards-hub-f185a.iam.gserviceaccount.com",
  client_id: "102810098524640374958",
  auth_uri: "https://accounts.google.com/o/oauth2/auth",
  token_uri: "https://oauth2.googleapis.com/token",
  auth_provider_x509_cert_url: "https://www.googleapis.com/oauth2/v1/certs",
  client_x509_cert_url:
    "https://www.googleapis.com/robot/v1/metadata/x509/firebase-adminsdk-fbsvc%40rewards-hub-f185a.iam.gserviceaccount.com",
  universe_domain: "googleapis.com",
}; //[span_2](start_span)[span_2](end_span)

function normalizePrivateKey(key) {
  if (!key) return "";
  let cleaned = key.trim();
  if (
    (cleaned.startsWith('"') && cleaned.endsWith('"')) ||
    (cleaned.startsWith("'") && cleaned.endsWith("'"))
  ) {
    cleaned = cleaned.slice(1, -1);
  }
  return cleaned.replace(/\\n/g, "\n").trim();
}

function initFirebase() {
  if (admin.apps.length) return admin.firestore();

  const certData = {
    ...SERVICE_ACCOUNT,
    private_key: normalizePrivateKey(SERVICE_ACCOUNT.private_key),
  };

  admin.initializeApp({
    credential: admin.credential.cert(certData),
  });

  return admin.firestore();
}

function extractLast4DigitsList(text) {
  const matches = new Set();

  const maskedRegex =
    /(?:[*xX]{2,}|ending(?:\s+in|\s+with)?|last\s*4(?:\s*digits)?[:\s-]*|iban[^0-9\n]{0,20}|account[^0-9\n]{0,20}|card[^0-9\n]{0,20})([0-9]{4})\b/gi;
  let m;
  while ((m = maskedRegex.exec(text)) !== null) {
    matches.add(m[1]);
  }

  const fourDigitRegex = /\b([0-9]{4})\b/g;
  while ((m = fourDigitRegex.exec(text)) !== null) {
    const val = m[1];
    const num = Number(val);
    if (num < 2020 || num > 2035) {
      matches.add(val);
    }
  }

  return Array.from(matches);
}

function extractAmountPkr(text) {
  const regex =
    /(?:pkr|rs\.?)\s*([0-9]+(?:,[0-9]{3})*(?:\.[0-9]{1,2})?)|([0-9]+(?:,[0-9]{3})*(?:\.[0-9]{1,2})?)\s*(?:pkr|rs\.?)/gi;
  let maxAmount = 0;
  let m;
  while ((m = regex.exec(text)) !== null) {
    const raw = (m[1] || m[2] || "").replace(/,/g, "");
    const val = parseFloat(raw);
    if (!Number.isNaN(val) && val > maxAmount) {
      maxAmount = val;
    }
  }
  return maxAmount;
}

function isCreditNotification(text) {
  const lower = text.toLowerCase();
  const negativeWords = [
    "debit",
    "debited",
    "sent",
    "withdrawn",
    "failed",
    "declined",
    "reversed",
    "refund",
  ];
  if (negativeWords.some((w) => lower.includes(w))) return false;

  const positiveWords = [
    "received",
    "credited",
    "credit",
    "incoming",
    "deposited",
    "payment received",
    "qr",
  ];
  return positiveWords.some((w) => lower.includes(w));
}

async function fetchRecentBankEmails() {
  const client = new ImapFlow({
    host: "imap.gmail.com",
    port: 993,
    secure: true,
    auth: {
      user: GMAIL_CONFIG.user,
      pass: GMAIL_CONFIG.pass,
    },
    logger: false,
  });

  const alerts = [];
  await client.connect();
  const lock = await client.getMailboxLock("INBOX");

  try {
    const total = client.mailbox.exists || 0;
    if (total > 0) {
      const startSeq = Math.max(1, total - 24);
      const range = `${startSeq}:*`;

      for await (const msg of client.fetch(range, {
        envelope: true,
        source: true,
      })) {
        const rawText = msg.source ? msg.source.toString("utf8") : "";
        const cleanText = rawText
          .replace(/<[^>]+>/g, " ")
          .replace(/=\r?\n/g, "")
          .replace(/=([0-9A-Fa-f]{2})/g, (_, hex) =>
            String.fromCharCode(parseInt(hex, 16))
          )
          .replace(/\s+/g, " ");

        const subject = msg.envelope?.subject || "";
        const combined = `${subject} ${cleanText}`;
        const messageId =
          msg.envelope?.messageId ||
          crypto.createHash("sha256").update(combined.slice(0, 1500)).digest("hex");

        const emailHash = crypto
          .createHash("sha256")
          .update(`${messageId}|${combined.slice(0, 1000)}`)
          .digest("hex");

        if (!isCreditNotification(combined)) continue;

        const amount = extractAmountPkr(combined);
        const last4List = extractLast4DigitsList(combined);

        alerts.push({
          emailHash,
          messageId,
          subject,
          amount,
          last4List,
          date: msg.envelope?.date ? new Date(msg.envelope.date).getTime() : Date.now(),
        });
      }
    }
  } finally {
    lock.release();
    await client.logout();
  }

  return alerts;
}

async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") return res.status(200).end();
  if (req.method !== "POST") {
    return res.status(405).json({ success: false, error: "Method not allowed" });
  }

  try {
    const db = initFirebase();
    const body = typeof req.body === "string" ? JSON.parse(req.body) : req.body || {};
    const action = body.action;

    if (action === "create" || action === "create_qr") {
      const uid = String(body.uid || "").trim();
      const last4 = String(body.last4 || "").trim();

      if (!uid) {
        return res.status(400).json({ success: false, error: "uid is required" });
      }
      if (!/^[0-9]{4}$/.test(last4)) {
        return res.status(400).json({
          success: false,
          error: "Please provide exact last 4 digits (0-9).",
        });
      }

      const userSnap = await db.collection("users").doc(uid).get();
      if (!userSnap.exists) {
        return res.status(404).json({ success: false, error: "User not found" });
      }

      const depositId = `DEP_${uid.slice(0, 8)}_${Date.now()}`;
      const now = Date.now();

      await db.collection("deposits").doc(depositId).set({
        depositId,
        uid,
        last4,
        amount: ACTIVATION_FEE_PKR,
        method: "nayapay_qr_gmail",
        status: "pending",
        createdAt: now,
        expiresAt: now + 24 * 60 * 60 * 1000,
      });

      return res.status(200).json({
        success: true,
        deposit_id: depositId,
        last4,
        amount: ACTIVATION_FEE_PKR,
        status: "pending",
        message: "Send exact amount via NayaPay QR and verify via Gmail.",
      });
    }

    if (action === "verify" || action === "verify_gmail") {
      const uid = String(body.uid || "").trim();
      const depositId = String(body.deposit_id || "").trim();

      if (!uid && !depositId) {
        return res.status(400).json({
          success: false,
          error: "uid or deposit_id is required",
        });
      }

      let depositRef;
      if (depositId) {
        depositRef = db.collection("deposits").doc(depositId);
      } else {
        const snap = await db
          .collection("deposits")
          .where("uid", "==", uid)
          .where("status", "==", "pending")
          .orderBy("createdAt", "desc")
          .limit(1)
          .get();

        if (snap.empty) {
          return res.status(404).json({
            success: false,
            error: "No pending deposit found for this user.",
          });
        }
        depositRef = snap.docs[0].ref;
      }

      const depositSnap = await depositRef.get();
      if (!depositSnap.exists) {
        return res.status(404).json({ success: false, error: "Deposit not found" });
      }

      const depositData = depositSnap.data();
      if (depositData.status === "approved") {
        return res.status(200).json({
          success: true,
          verified: true,
          deposit_id: depositData.depositId,
          message: "Account already verified.",
        });
      }

      const targetLast4 = String(depositData.last4 || "");
      const requiredAmount = Number(depositData.amount || ACTIVATION_FEE_PKR);

      const alerts = await fetchRecentBankEmails();

      const matchingAlerts = [];
      for (const alert of alerts) {
        if (alert.amount < requiredAmount) continue;
        if (!alert.last4List.includes(targetLast4)) continue;

        const usedDoc = await db.collection("processed_emails").doc(alert.emailHash).get();
        if (usedDoc.exists) continue;

        matchingAlerts.push(alert);
      }

      if (matchingAlerts.length === 0) {
        return res.status(200).json({
          success: true,
          verified: false,
          status: "pending",
          message: "Matching payment email not found yet.",
        });
      }

      if (matchingAlerts.length > 1) {
        await depositRef.update({
          status: "needs_review",
          updatedAt: Date.now(),
        });
        return res.status(200).json({
          success: true,
          verified: false,
          status: "needs_review",
          message: "Multiple matching emails found; held for safe review.",
        });
      }

      const selectedAlert = matchingAlerts[0];
      const userRef = db.collection("users").doc(depositData.uid);
      const emailLockRef = db.collection("processed_emails").doc(selectedAlert.emailHash);

      await db.runTransaction(async (tx) => {
        const freshEmailLock = await tx.get(emailLockRef);
        if (freshEmailLock.exists) {
          throw new Error("EMAIL_ALREADY_USED");
        }

        const freshDeposit = await tx.get(depositRef);
        if (!freshDeposit.exists || freshDeposit.data().status === "approved") {
          return;
        }

        tx.set(emailLockRef, {
          emailHash: selectedAlert.emailHash,
          messageId: selectedAlert.messageId,
          depositId: depositData.depositId,
          uid: depositData.uid,
          amount: selectedAlert.amount,
          last4: targetLast4,
          usedAt: Date.now(),
        });

        tx.update(depositRef, {
          status: "approved",
          verifiedAmount: selectedAlert.amount,
          verifiedAt: Date.now(),
        });

        tx.set(
          userRef,
          {
            isVerified: true,
            verifiedAt: Date.now(),
          },
          { merge: true }
        );
      });

      return res.status(200).json({
        success: true,
        verified: true,
        status: "approved",
        deposit_id: depositData.depositId,
        uid: depositData.uid,
      });
    }

    return res.status(400).json({ success: false, error: "Invalid action" });
  } catch (err) {
    console.error("verify-deposit error:", err);
    return res.status(500).json({
      success: false,
      error: err.message || "Internal server error",
    });
  }
}

module.exports = handler;
module.exports.default = handler;
module.exports.handler = handler;
module.exports.verifyDepositHandler = handler;
    
