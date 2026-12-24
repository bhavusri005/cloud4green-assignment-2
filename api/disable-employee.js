
import { initializeApp, cert, getApps } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";
import {
  getFirestore,
  FieldValue
} from "firebase-admin/firestore";

const MANAGER_UID = "8LTxuDl8S4gQ3uJNE9R0GQGRF1e2";

function getAdmin() {
  if (!getApps().length) {
    const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;

    if (!raw) {
      throw new Error("FIREBASE_SERVICE_ACCOUNT_JSON is missing");
    }

    initializeApp({
      credential: cert(JSON.parse(raw))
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
  let authDisabled = false;

  try {
    // Initialize Firebase Admin
    ({ auth, db } = getAdmin());

    // Verify manager token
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

    // Validate request body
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

    employeeUid =
      typeof body.uid === "string" ? body.uid.trim() : "";

    if (!employeeUid) {
      return res.status(400).json({
        success: false,
        error: "A valid employee UID is required"
      });
    }

    if (employeeUid === MANAGER_UID) {
      return res.status(403).json({
        success: false,
        error: "The manager account cannot be disabled"
      });
    }

    // Verify employee Firestore profile
    const userRef = db.collection("users").doc(employeeUid);
    const userSnap = await userRef.get();

    if (!userSnap.exists || userSnap.data()?.role !== "employee") {
      return res.status(404).json({
        success: false,
        error: "Employee account not found"
      });
    }

    // Verify Firebase Authentication account
    const employee = await auth.getUser(employeeUid);

    if (employee.disabled) {
      return res.status(200).json({
        success: true,
        message: "Employee account is already disabled"
      });
    }

    // Disable Firebase Authentication account
    await auth.updateUser(employeeUid, {
      disabled: true
    });

    authDisabled = true;

    // Update Firestore employee profile
    try {
      await userRef.set({
        disabled: true,
        status: "disabled",
        disabledAt: FieldValue.serverTimestamp(),
        disabledBy: manager.uid
      }, {
        merge: true
      });
    } catch (firestoreError) {
      // Roll back Firebase Auth if Firestore update fails
      try {
        await auth.updateUser(employeeUid, {
          disabled: false
        });

        authDisabled = false;
      } catch (rollbackError) {
        console.error("EMPLOYEE DISABLE ROLLBACK FAILED:", {
          uid: employeeUid,
          code: rollbackError.code || "unknown"
        });
      }

      throw firestoreError;
    }

    return res.status(200).json({
      success: true,
      uid: employeeUid,
      message: "Employee disabled successfully. Historical records preserved."
    });

  } catch (error) {
    console.error("EMPLOYEE DISABLE FAILED:", {
      uid: employeeUid,
      code: error.code || "unknown",
      message: error.message || "No error message"
    });

    return res.status(500).json({
      success: false,
      error: "Unable to disable employee account",
      code: error.code || "unknown",
      rollbackAttempted: authDisabled
    });
  }
}
