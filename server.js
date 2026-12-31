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
const db = process.env.TURSO_DATABASE_URL && process.env.TURSO_AUTH_TOKEN
  ? createClient({ url: process.env.TURSO_DATABASE_URL, authToken: process.env.TURSO_AUTH_TOKEN })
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

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const requireDb = (req, res, next) => db ? next() : res.status(503).json({ error: "Turso is not configured. Add TURSO_DATABASE_URL and TURSO_AUTH_TOKEN in Render." });
function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i, "");
  if (!token) return res.status(401).json({ error: "Please sign in." });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: "Session expired. Please sign in again." }); }
}
const id = () => crypto.randomUUID();

app.get("/api/health", (req, res) => res.json({ ok: true, app: "Animotion Studio", databaseConfigured: Boolean(db) }));

app.post("/api/auth/register", requireDb, authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "Enter a valid email." });
    if (password.length < 8 || password.length > 200) return res.status(400).json({ error: "Password must be at least 8 characters." });
    const userId = id(), hash = await bcrypt.hash(password, 12);
    await db.execute({ sql: "INSERT INTO users(id,email,password_hash,created_at) VALUES(?,?,?,?)", args: [userId,email,hash,new Date().toISOString()] });
    const token = jwt.sign({ id: userId, email }, JWT_SECRET, { expiresIn: "14d" });
    res.json({ token, user: { id: userId, email } });
  } catch (e) {
    if (String(e.message).toLowerCase().includes("unique")) return res.status(409).json({ error: "That email already has an account." });
    console.error(e); res.status(500).json({ error: "Could not create account." });
  }
});
app.post("/api/auth/login", requireDb, authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase(), password = String(req.body.password || "");
    const r = await db.execute({ sql: "SELECT id,email,password_hash FROM users WHERE email=?", args: [email] });
    const u = r.rows[0];
    if (!u || !(await bcrypt.compare(password, u.password_hash))) return res.status(401).json({ error: "Email or password is incorrect." });
    const token = jwt.sign({ id: u.id, email: u.email }, JWT_SECRET, { expiresIn: "14d" });
    res.json({ token, user: { id: u.id, email: u.email } });
  } catch (e) { console.error(e); res.status(500).json({ error: "Could not sign in." }); }
});
app.get("/api/projects", requireDb, auth, async (req,res) => {
  try {
    const r = await db.execute({ sql: "SELECT id,title,updated_at FROM projects WHERE user_id=? ORDER BY updated_at DESC", args: [req.user.id] });
    res.json({ projects: r.rows });
  } catch(e) { console.error(e); res.status(500).json({error:"Could not load projects."}); }
});
app.get("/api/projects/:id", requireDb, auth, async (req,res) => {
  try {
    const r = await db.execute({ sql:"SELECT id,title,data,updated_at FROM projects WHERE id=? AND user_id=?", args:[req.params.id,req.user.id] });
    if (!r.rows[0]) return res.status(404).json({error:"Project not found."});
    const p=r.rows[0]; res.json({project:{id:p.id,title:p.title,data:JSON.parse(p.data),updatedAt:p.updated_at}});
  } catch(e) { console.error(e); res.status(500).json({error:"Could not open project."}); }
});
app.post("/api/projects", requireDb, auth, async (req,res) => {
  try {
    const projectId = String(req.body.id || id()).slice(0,80);
    const title = String(req.body.title || "Untitled animation").trim().slice(0,80) || "Untitled animation";
    const data = JSON.stringify(req.body.data || {});
    if (data.length > 8_000_000) return res.status(413).json({error:"Project is too large to save."});
    const now = new Date().toISOString();
    const existing = await db.execute({sql:"SELECT id FROM projects WHERE id=? AND user_id=?",args:[projectId,req.user.id]});
    if (existing.rows.length) {
      await db.execute({sql:"UPDATE projects SET title=?,data=?,updated_at=? WHERE id=? AND user_id=?",args:[title,data,now,projectId,req.user.id]});
    } else {
      await db.execute({sql:"INSERT INTO projects(id,user_id,title,data,updated_at) VALUES(?,?,?,?,?)",args:[projectId,req.user.id,title,data,now]});
    }
    res.json({id:projectId,title,updatedAt:now});
  } catch(e) { console.error(e); res.status(500).json({error:"Could not save project."}); }
});
app.delete("/api/projects/:id", requireDb, auth, async (req,res) => {
  try { await db.execute({sql:"DELETE FROM projects WHERE id=? AND user_id=?",args:[req.params.id,req.user.id]}); res.json({ok:true}); }
  catch(e) { console.error(e); res.status(500).json({error:"Could not delete project."}); }
});

async function start() {
  if (db) {
    await db.batch([
      "CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,email TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,created_at TEXT NOT NULL)",
      "CREATE TABLE IF NOT EXISTS projects(id TEXT PRIMARY KEY,user_id TEXT NOT NULL,title TEXT NOT NULL,data TEXT NOT NULL,updated_at TEXT NOT NULL,FOREIGN KEY(user_id) REFERENCES users(id))"
    ], "write");
  } else console.warn("Turso not configured yet. Add its credentials in Render environment variables.");
  app.get("*", (req,res) => res.sendFile(path.join(__dirname,"public","index.html")));
  app.listen(PORT, () => console.log(`Animotion Studio listening on ${PORT}`));
}
start().catch(e => { console.error("Startup failed:",e); process.exit(1); });
