
import { initializeApp, cert, getApps } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { getFirestore } from "firebase-admin/firestore";

const MANAGER_UID = "8LTxuDl8S4gQ3uJNE9R0GQGRF1e2";

function getAdmin() {
  if (!getApps().length) {
    const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;

    if (!raw) {
      throw new Error("Firebase service account environment variable is missing");
    }

    const serviceAccount = JSON.parse(raw);

    initializeApp({
      credential: cert(serviceAccount)
    });
  }

  return {
    auth: getAuth(),
    db: getFirestore()
  };
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  let employeeUid = null;

  try {
    const { auth, db } = getAdmin();

    const token = req.headers.authorization?.match(/^Bearer\s+(.+)$/i)?.[1];

    if (!token) {
      return res.status(401).json({ error: "Authentication required" });
    }

    const manager = await auth.verifyIdToken(token);

    if (manager.uid !== MANAGER_UID) {
      return res.status(403).json({ error: "Manager access required" });
    }

    const { name, email } = req.body || {};

    if (
      typeof name !== "string" ||
      typeof email !== "string" ||
      !name.trim() ||
      !email.trim()
    ) {
      return res.status(400).json({
        error: "Enter a valid employee name and email"
      });
    }

    const cleanName = name.trim();
    const cleanEmail = email.trim().toLowerCase();

    const employee = await auth.createUser({
      email: cleanEmail,
      displayName: cleanName,
      emailVerified: false,
      disabled: false
    });

    employeeUid = employee.uid;

    await db.collection("users").doc(employee.uid).set({
      uid: employee.uid,
      name: cleanName,
      email: cleanEmail,
      role: "employee",
      disabled: false,
      status: "active",
      createdAt: new Date().toISOString(),
      createdBy: manager.uid
    });

    const resetLink = await auth.generatePasswordResetLink(cleanEmail);

    return res.status(201).json({
      success: true,
      uid: employee.uid,
      resetLink,
      message: "Employee account created successfully"
    });

  } catch (error) {
    console.error("Employee creation error:", error.code || error.message);

    if (error.code === "auth/email-already-exists") {
      return res.status(409).json({
        error: "An account already exists for this email"
      });
    }

    if (employeeUid) {
      console.error(
        "Employee account may already exist. Check Firebase Authentication and Firestore before retrying."
      );
    }

    return res.status(500).json({
      error: "Unable to create employee account. Check server logs."
    });
  }
}
