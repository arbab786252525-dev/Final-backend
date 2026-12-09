const crypto = require("crypto");
const admin = require("firebase-admin");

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
};

const OFFERWALL_SECRET =
  process.env.OFFERWALL_SECRET ||
  "43aad82626d217df5b0da5dbd0a04e112da2555d03f9028fe8c168b2178368fd";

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

function getAllParams(req) {
  const merged = {};

  // 1. Parse raw query string from req.url so nothing is missed
  try {
    const rawUrl = req.url || "/";
    const host = req.headers?.host || "www.indotask.site";
    const parsedUrl = new URL(rawUrl, `https://${host}`);
    for (const [k, v] of parsedUrl.searchParams.entries()) {
      merged[k] = v;
    }
  } catch (_) {}

  // 2. Merge req.query
  if (req.query && typeof req.query === "object") {
    for (const [k, v] of Object.entries(req.query)) {
      if (v !== undefined) merged[k] = v;
    }
  }

  // 3. Merge req.body (JSON, URL-encoded, or object)
  if (typeof req.body === "string" && req.body.trim()) {
    try {
      const jsonBody = JSON.parse(req.body);
      if (jsonBody && typeof jsonBody === "object") {
        Object.assign(merged, jsonBody);
      }
    } catch (_) {
      const sp = new URLSearchParams(req.body);
      for (const [k, v] of sp.entries()) {
        merged[k] = v;
      }
    }
  } else if (req.body && typeof req.body === "object") {
    Object.assign(merged, req.body);
  }

  return merged;
}

function isValidSignature(uid, txId, rawAmount, incomingSig) {
  if (!OFFERWALL_SECRET || !incomingSig) return false;
  const expected = crypto
    .createHmac("sha256", OFFERWALL_SECRET)
    .update(`${uid}:${txId}:${rawAmount}`)
    .digest("hex");

  const sigBuf = Buffer.from(String(incomingSig).trim(), "utf8");
  const expBuf = Buffer.from(expected, "utf8");
  if (sigBuf.length !== expBuf.length) return false;
  return crypto.timingSafeEqual(sigBuf, expBuf);
}

async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") return res.status(200).end();
  if (req.method !== "GET" && req.method !== "POST") {
    return res.status(405).json({ success: false, error: "Method not allowed" });
  }

  try {
    const params = getAllParams(req);

    const uid = String(
      params.user || params.userId || params.uid || params.user_id || params.subid || ""
    ).trim();
    const txId = String(
      params.tx ||
        params.transactionId ||
        params.tx_id ||
        params.transaction_id ||
        params.conversion_id ||
        params.lead_id ||
        ""
    ).trim();
    const rawAmount = String(
      params.amount ?? params.currencyAmount ?? params.payout ?? params.reward ?? ""
    ).trim();
    const offerName = String(
      params.offer || params.offerName || params.offer_name || params.campaign || "Offer"
    ).trim();
    const status = String(params.status || "credited").trim().toLowerCase();
    const isTest = String(params.test || "0").trim() === "1";
    const incomingSig = String(params.sig || params.signature || "").trim();

    if (!uid) {
      return res.status(400).json({
        success: false,
        error: "uid is required",
        handlerVersion: "offerwall-v2",
      });
    }

    if (incomingSig || OFFERWALL_SECRET) {
      if (!isValidSignature(uid, txId, rawAmount, incomingSig)) {
        return res.status(403).json({
          success: false,
          error: "invalid signature",
          handlerVersion: "offerwall-v2",
        });
      }
    }

    // Never credit test postbacks
    if (isTest) {
      return res.status(200).send("ok");
    }

    const numericAmount = Number(rawAmount);
    if (!Number.isFinite(numericAmount) || numericAmount === 0) {
      return res.status(400).json({
        success: false,
        error: "Valid non-zero amount is required",
      });
    }

    const delta =
      status === "reversed" && numericAmount > 0 ? -Math.abs(numericAmount) : numericAmount;

    const db = initFirebase();

    const dedupId =
      txId ||
      crypto
        .createHash("sha256")
        .update(`${uid}|${delta}|${offerName}|${status}|${JSON.stringify(params)}`)
        .digest("hex");

    const userRef = db.collection("users").doc(uid);
    const txRef = db.collection("postbacks").doc(dedupId);

    const result = await db.runTransaction(async (tx) => {
      const existingTx = await tx.get(txRef);
      if (existingTx.exists) {
        return { duplicate: true, txId: dedupId };
      }

      const userSnap = await tx.get(userRef);
      if (!userSnap.exists) {
        throw new Error("USER_NOT_FOUND");
      }

      const currentBalance = Number(userSnap.data().balance || 0);
      const currentPoints = Number(userSnap.data().points || 0);
      const newBalance = Number((currentBalance + delta).toFixed(4));
      const newPoints = Number((currentPoints + delta).toFixed(4));

      tx.set(txRef, {
        txId: dedupId,
        uid,
        amount: delta,
        rawAmount: numericAmount,
        offerName,
        status: delta < 0 ? "reversed" : "credited",
        rawParams: params,
        createdAt: Date.now(),
      });

      tx.set(
        userRef,
        {
          balance: newBalance,
          points: newPoints,
          lastRewardAt: Date.now(),
        },
        { merge: true }
      );

      return { duplicate: false, txId: dedupId, balance: newBalance, delta };
    });

    if (result.duplicate) {
      return res.status(200).send("ok");
    }

    return res.status(200).send("ok");
  } catch (err) {
    if (err.message === "USER_NOT_FOUND") {
      return res.status(404).json({ success: false, error: "User not found" });
    }
    console.error("postback error:", err);
    return res.status(500).json({
      success: false,
      error: err.message || "Internal server error",
    });
  }
}

module.exports = handler;
module.exports.default = handler;
module.exports.handler = handler;
module.exports.postbackHandler = handler;
  
