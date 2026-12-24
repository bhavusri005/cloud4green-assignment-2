
import { initializeApp, cert, getApps } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import { getFirestore } from "firebase-admin/firestore";

const MANAGER_UID = "8LTxuDl8S4gQ3uJNE9R0GQGRF1e2";

function getAdmin() {
  if (!getApps().length) {
    const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;

    if (!raw) {
      throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON is missing");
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
    return res.status(405).json({
      success: false,
      error: "Method not allowed"
    });
  }

  let auth;
  let db;
  let employeeUid = null;
  let profileCreated = false;
  let stage = "initializing Firebase Admin";

  try {
    ({ auth, db } = getAdmin());

    // 1. Verify manager token
    stage = "verifying manager token";

    const token = req.headers.authorization
      ?.match(/^Bearer\s+(.+)$/i)?.[1];

    if (!token) {
      return res.status(401).json({
        success: false,
        error: "Authentication required"
      });
    }

    const manager = await auth.verifyIdToken(token);

    if (manager.uid !== MANAGER_UID) {
      return res.status(403).json({
        success: false,
        error: "Manager access required"
      });
    }

    // 2. Validate request body
    stage = "validating employee details";

    let body = req.body || {};

    if (typeof body === "string") {
      body = JSON.parse(body);
    }

    const name = typeof body.name === "string"
      ? body.name.trim()
      : "";

    const email = typeof body.email === "string"
      ? body.email.trim().toLowerCase()
      : "";

    if (!name || !email) {
      return res.status(400).json({
        success: false,
        error: "Enter employee name and email"
      });
    }

    if (name.length > 100 || email.length > 254) {
      return res.status(400).json({
        success: false,
        error: "Employee details are too long"
      });
    }

    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!emailPattern.test(email)) {
      return res.status(400).json({
        success: false,
        error: "Enter a valid email address"
      });
    }

    // 3. Check duplicate account
    stage = "checking existing employee";

    try {
      await auth.getUserByEmail(email);

      return res.status(409).json({
        success: false,
        error: "An account already exists for this email"
      });
    } catch (error) {
      if (error.code !== "auth/user-not-found") {
        throw error;
      }
    }

    // 4. Create Firebase Authentication account
    stage = "creating Firebase Auth account";

    const employee = await auth.createUser({
      email,
      displayName: name,
      emailVerified: false,
      disabled: false
    });

    employeeUid = employee.uid;

    // 5. Create Firestore employee profile
    stage = "creating Firestore employee profile";

    await db.collection("users").doc(employeeUid).create({
      uid: employeeUid,
      name,
      email,
      role: "employee",
      disabled: false,
      status: "active",
      createdAt: new Date().toISOString(),
      createdBy: manager.uid
    });

    profileCreated = true;

    // 6. Generate password setup link
    stage = "generating password setup link";

    let resetLink = null;
    let warning = null;

    try {
      resetLink = await auth.generatePasswordResetLink(email);
    } catch (error) {
      console.error("PASSWORD LINK GENERATION FAILED:", {
        code: error.code || "unknown"
      });

      warning =
        "Employee created successfully, but password setup link generation failed. Contact the manager to arrange password setup.";
    }

    return res.status(201).json({
      success: true,
      uid: employeeUid,
      name,
      email,
      resetLink,
      warning,
      message: "Employee account created successfully"
    });

  } catch (error) {
    console.error("EMPLOYEE CREATION FAILED:", {
      stage,
      code: error.code || "unknown",
      message: error.message || "Unknown error"
    });

    // Roll back a partially created account
    if (employeeUid && !profileCreated && auth) {
      try {
        await auth.deleteUser(employeeUid);
      } catch (rollbackError) {
        console.error("EMPLOYEE ROLLBACK FAILED:", {
          code: rollbackError.code || "unknown"
        });
      }
    }

    return res.status(500).json({
      success: false,
      error: "Employee creation failed",
      stage,
      code: error.code || "unknown"
    });
  }
}
