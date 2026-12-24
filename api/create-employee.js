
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

    // Verify manager authentication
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

    // Validate employee details
    stage = "validating employee details";

    let body = req.body || {};

    if (typeof body === "string") {
      try {
        body = JSON.parse(body);
      } catch {
        return res.status(400).json({
          success: false,
          error: "Invalid request body"
        });
      }
    }

    const { name, email } = body;

    if (
      typeof name !== "string" ||
      typeof email !== "string" ||
      !name.trim() ||
      !email.trim()
    ) {
      return res.status(400).json({
        success: false,
        error: "Enter a valid employee name and email"
      });
    }

    const cleanName = name.trim();
    const cleanEmail = email.trim().toLowerCase();

    const emailPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    if (!emailPattern.test(cleanEmail)) {
      return res.status(400).json({
        success: false,
        error: "Enter a valid email address"
      });
    }

    // Check duplicate email
    stage = "checking existing employee";

    try {
      await auth.getUserByEmail(cleanEmail);

      return res.status(409).json({
        success: false,
        error: "An account already exists for this email"
      });
    } catch (error) {
      if (error.code !== "auth/user-not-found") {
        throw error;
      }
    }

    // Create Firebase Authentication account
    stage = "creating Firebase Auth account";

    const employee = await auth.createUser({
      email: cleanEmail,
      displayName: cleanName,
      emailVerified: false,
      disabled: false
    });

    employeeUid = employee.uid;

    // Create Firestore employee profile
    stage = "creating Firestore employee profile";

    await db.collection("users").doc(employeeUid).set({
      uid: employeeUid,
      name: cleanName,
      email: cleanEmail,
      role: "employee",
      disabled: false,
      status: "active",
      createdAt: new Date().toISOString(),
      createdBy: manager.uid
    });

    profileCreated = true;

    // Generate password setup link
    stage = "generating password setup link";

    let resetLink = null;
    let warning = null;

    try {
      resetLink = await auth.generatePasswordResetLink(cleanEmail);
    } catch (linkError) {
      console.error("PASSWORD LINK GENERATION FAILED:", {
        code: linkError.code || "unknown"
      });

      warning =
        "Employee account was created, but the password setup link could not be generated. Generate the link again before sharing login details.";
    }

    // Employee creation succeeded
    return res.status(201).json({
      success: true,
      uid: employeeUid,
      name: cleanName,
      email: cleanEmail,
      resetLink,
      warning,
      message: warning
        ? "Employee created successfully, but password setup link generation needs attention."
        : "Employee account created successfully."
    });

  } catch (error) {
    console.error("EMPLOYEE CREATION FAILED:", {
      stage,
      code: error.code || "unknown",
      message: error.message || "No error message"
    });

    if (error.code === "auth/email-already-exists") {
      return res.status(409).json({
        success: false,
        error: "An account already exists for this email"
      });
    }

    // Roll back if Firestore profile creation failed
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
