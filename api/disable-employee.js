import { initializeApp, cert, getApps } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { getFirestore, FieldValue } from "firebase-admin/firestore";

const MANAGER_UID = "8LTxuDl8S4gQ3uJNE9R0GQGRF1e2";

function getAdmin() {
  if (!getApps().length) {
    const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
    if (!raw) throw new Error("Firebase Admin credentials are not configured");
    initializeApp({ credential: cert(JSON.parse(raw)) });
  }
  return { auth: getAuth(), db: getFirestore() };
}

export default async function handler(req, res) {
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });
  try {
    const { auth, db } = getAdmin();
    const token = req.headers.authorization?.replace(/^Bearer\s+/i, "");
    if (!token) return res.status(401).json({ error: "Authentication required" });
    const manager = await auth.verifyIdToken(token);
    if (manager.uid !== MANAGER_UID) return res.status(403).json({ error: "Manager access required" });
    const uid = typeof req.body?.uid === "string" ? req.body.uid.trim() : "";
    if (!uid || uid === MANAGER_UID) return res.status(400).json({ error: "A valid employee UID is required" });
    const userRef = db.collection("users").doc(uid);
    const userSnap = await userRef.get();
    if (!userSnap.exists || userSnap.data()?.role !== "employee") return res.status(404).json({ error: "Employee account not found" });
    await auth.updateUser(uid, { disabled: true });
    await userRef.set({ disabled: true, status: "disabled", disabledAt: FieldValue.serverTimestamp(), disabledBy: manager.uid }, { merge: true });
    return res.status(200).json({ success: true, message: "Employee disabled; historical records preserved" });
  } catch (error) {
    console.error("Employee disable error:", error.code || error.message);
    return res.status(500).json({ error: "Unable to disable employee account" });
  }
}
