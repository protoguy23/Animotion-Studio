
"use strict";

require("dotenv").config();

const express = require("express");
const path = require("path");
const crypto = require("crypto");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { rateLimit } = require("express-rate-limit");
const { createClient } = require("@libsql/client");

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;

const db =
  process.env.TURSO_DATABASE_URL && process.env.TURSO_AUTH_TOKEN
    ? createClient({
        url: process.env.TURSO_DATABASE_URL,
        authToken: process.env.TURSO_AUTH_TOKEN
      })
    : null;

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
      imgSrc: ["'self'", "data:", "blob:"],
      mediaSrc: ["'self'", "blob:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      upgradeInsecureRequests: null
    }
  }
}));

app.use(express.json({ limit: "12mb" }));
app.use(express.static(path.join(__dirname, "public")));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false
});

const requireDb = (req, res, next) => {
  if (!db) {
    return res.status(503).json({
      error: "Database unavailable. Check your Turso settings."
    });
  }
  next();
};

function requireJwtSecret(req, res, next) {
  if (!JWT_SECRET || JWT_SECRET.length < 32) {
    console.error("Authentication unavailable: JWT_SECRET is missing or too short.");
    return res.status(503).json({
      error: "Authentication is not configured correctly on the server."
    });
  }
  next();
}

function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");

  if (!token) {
    return res.status(401).json({ error: "Please sign in." });
  }

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (error) {
    return res.status(401).json({
      error: "Session expired. Please sign in again."
    });
  }
}

const id = () => crypto.randomUUID();

app.get("/api/health", (req, res) => {
  res.json({
    ok: true,
    app: "Animotion Studio",
    databaseConfigured: Boolean(db),
    authenticationConfigured: Boolean(JWT_SECRET && JWT_SECRET.length >= 32)
  });
});

// REGISTER

app.post(
  "/api/auth/register",
  requireDb,
  requireJwtSecret,
  authLimiter,
  async (req, res) => {
    try {
      const email = String(req.body.email || "").trim().toLowerCase();
      const password = String(req.body.password || "");

      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return res.status(400).json({ error: "Enter a valid email." });
      }

      if (password.length < 8 || password.length > 200) {
        return res.status(400).json({
          error: "Password must be between 8 and 200 characters."
        });
      }

      const userId = id();
      const hash = await bcrypt.hash(password, 12);

      await db.execute({
        sql: "INSERT INTO users(id,email,password_hash,created_at) VALUES(?,?,?,?)",
        args: [userId, email, hash, new Date().toISOString()]
      });

      const token = jwt.sign(
        { id: userId, email },
        JWT_SECRET,
        { expiresIn: "14d" }
      );

      console.log("Account created:", email);

      return res.json({
        token,
        user: { id: userId, email }
      });

    } catch (error) {
      if (String(error.message).toLowerCase().includes("unique")) {
        return res.status(409).json({
          error: "That email already has an account. Please sign in."
        });
      }

      console.error("REGISTER ERROR:", error);

      return res.status(500).json({
        error: "Could not create account. Please try again."
      });
    }
  }
);

// LOGIN

app.post(
  "/api/auth/login",
  requireDb,
  requireJwtSecret,
  authLimiter,
  async (req, res) => {
    try {
      const email = String(req.body.email || "").trim().toLowerCase();
      const password = String(req.body.password || "");

      console.log("Login request received.");

      if (!email || !password) {
        return res.status(400).json({
          error: "Enter your email and password."
        });
      }

      const result = await db.execute({
        sql: "SELECT id,email,password_hash FROM users WHERE email = ? LIMIT 1",
        args: [email]
      });

      const user = result.rows[0];

      if (!user) {
        console.log("Login rejected: account not found.");
        return res.status(401).json({
          error: "Email or password is incorrect."
        });
      }

      const validPassword = await bcrypt.compare(
        password,
        user.password_hash
      );

      if (!validPassword) {
        console.log("Login rejected: password did not match.");
        return res.status(401).json({
          error: "Email or password is incorrect."
        });
      }

      const token = jwt.sign(
        { id: user.id, email: user.email },
        JWT_SECRET,
        { expiresIn: "14d" }
      );

      console.log("Login successful.");

      return res.json({
        token,
        user: {
          id: user.id,
          email: user.email
        }
      });

    } catch (error) {
      console.error("LOGIN ERROR:", error);

      return res.status(500).json({
        error: "Could not sign in. Check the server logs."
      });
    }
  }
);

// LIST PROJECTS

app.get("/api/projects", requireDb, requireJwtSecret, auth, async (req, res) => {
  try {
    const result = await db.execute({
      sql: "SELECT id,title,updated_at FROM projects WHERE user_id=? ORDER BY updated_at DESC",
      args: [req.user.id]
    });

    res.json({ projects: result.rows });

  } catch (error) {
    console.error("PROJECT LIST ERROR:", error);
    res.status(500).json({ error: "Could not load projects." });
  }
});

// OPEN PROJECT

app.get("/api/projects/:id", requireDb, requireJwtSecret, auth, async (req, res) => {
  try {
    const result = await db.execute({
      sql: "SELECT id,title,data,updated_at FROM projects WHERE id=? AND user_id=?",
      args: [req.params.id, req.user.id]
    });

    if (!result.rows[0]) {
      return res.status(404).json({ error: "Project not found." });
    }

    const project = result.rows[0];

    res.json({
      project: {
        id: project.id,
        title: project.title,
        data: JSON.parse(project.data),
        updated_at: project.updated_at
      }
    });

  } catch (error) {
    console.error("PROJECT OPEN ERROR:", error);
    res.status(500).json({ error: "Could not open project." });
  }
});

// SAVE PROJECT

app.post("/api/projects", requireDb, requireJwtSecret, auth, async (req, res) => {
  try {
    const projectId = String(req.body.id || id()).slice(0, 80);
    const title = String(req.body.title || "Untitled animation")
      .trim()
      .slice(0, 80) || "Untitled animation";

    const data = JSON.stringify(req.body.data || {});

    if (data.length > 8_000_000) {
      return res.status(413).json({
        error: "Project is too large to save."
      });
    }

    const now = new Date().toISOString();

    const existing = await db.execute({
      sql: "SELECT id FROM projects WHERE id=? AND user_id=?",
      args: [projectId, req.user.id]
    });

    if (existing.rows.length) {
      await db.execute({
        sql: "UPDATE projects SET title=?,data=?,updated_at=? WHERE id=? AND user_id=?",
        args: [title, data, now, projectId, req.user.id]
      });
    } else {
      await db.execute({
        sql: "INSERT INTO projects(id,user_id,title,data,updated_at) VALUES(?,?,?,?,?)",
        args: [projectId, req.user.id, title, data, now]
      });
    }

    res.json({
      id: projectId,
      title,
      updatedAt: now
    });

  } catch (error) {
    console.error("PROJECT SAVE ERROR:", error);
    res.status(500).json({ error: "Could not save project." });
  }
});

// DELETE PROJECT

app.delete("/api/projects/:id", requireDb, requireJwtSecret, auth, async (req, res) => {
  try {
    await db.execute({
      sql: "DELETE FROM projects WHERE id=? AND user_id=?",
      args: [req.params.id, req.user.id]
    });

    res.json({ ok: true });

  } catch (error) {
    console.error("PROJECT DELETE ERROR:", error);
    res.status(500).json({ error: "Could not delete project." });
  }
});

// START SERVER

async function start() {
  if (!JWT_SECRET || JWT_SECRET.length < 32) {
    throw new Error("JWT_SECRET must be configured and at least 32 characters long.");
  }

  if (!db) {
    console.warn("Turso credentials are not configured.");
  } else {
    await db.batch([
      "CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,created_at TEXT NOT NULL)",
      "CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,user_id TEXT NOT NULL,title TEXT NOT NULL,data TEXT NOT NULL,updated_at TEXT NOT NULL,FOREIGN KEY(user_id) REFERENCES users(id))"
    ], "write");

    console.log("Turso database initialized.");
  }

  app.get("*", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "index.html"));
  });

  app.listen(PORT, () => {
    console.log(`Animotion Studio listening on port ${PORT}`);
  });
}

start().catch(error => {
  console.error("STARTUP FAILED:", error);
  process.exit(1);
});
