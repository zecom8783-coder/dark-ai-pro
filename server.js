// src/app.js
import express from "express";
import fs2 from "node:fs";
import path3 from "node:path";
import { fileURLToPath } from "node:url";

// src/db.js
import fs from "node:fs";
import path from "node:path";
var kind = "sqlite";
var sqlite = null;
var pool = null;
var TABLES = [
  `CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'user',
    plan TEXT NOT NULL DEFAULT 'free',
    lang TEXT NOT NULL DEFAULT 'ar',
    provider TEXT NOT NULL DEFAULT 'gemini',
    api_key_enc TEXT,
    model TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS tokens (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
  )`,
  `CREATE TABLE IF NOT EXISTS conversations (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    title TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'general',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    meta TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS files (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    conversation_id TEXT,
    filename TEXT NOT NULL,
    mime TEXT NOT NULL,
    size INTEGER NOT NULL,
    path TEXT NOT NULL,
    extracted_text TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    target TEXT NOT NULL,
    status TEXT NOT NULL,
    score INTEGER,
    summary TEXT,
    findings TEXT,
    scope_note TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    title TEXT NOT NULL,
    path TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    spec TEXT,
    path TEXT NOT NULL,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS audit (
    id TEXT PRIMARY KEY,
    user_id TEXT,
    action TEXT NOT NULL,
    detail TEXT,
    ip TEXT,
    created_at TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS subscriptions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    plan TEXT NOT NULL,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    expires_at TEXT
  )`,
  `CREATE INDEX IF NOT EXISTS idx_messages_conv ON messages (conversation_id)`,
  `CREATE INDEX IF NOT EXISTS idx_conv_user ON conversations (user_id)`,
  `CREATE INDEX IF NOT EXISTS idx_audit_created ON audit (created_at)`
];
function toPg(sql) {
  let i = 0;
  return sql.replace(/\?/g, () => `$${++i}`);
}
async function openSqlite(file) {
  try {
    const { default: Database } = await import("better-sqlite3");
    const db = new Database(file);
    db.pragma("journal_mode = WAL");
    return db;
  } catch {
    const { DatabaseSync } = await import("node:sqlite");
    const db = new DatabaseSync(file);
    return {
      exec: (sql) => db.exec(sql),
      prepare: (sql) => {
        const stmt = db.prepare(sql);
        return {
          all: (...params) => stmt.all(...params),
          run: (...params) => stmt.run(...params),
          get: (...params) => stmt.get(...params)
        };
      }
    };
  }
}
async function initDb() {
  const url = process.env.DATABASE_URL;
  if (url) {
    const pg = await import("pg");
    const ssl = process.env.PGSSL === "false" ? false : { rejectUnauthorized: false };
    pool = new pg.default.Pool({ connectionString: url, ssl, max: 5 });
    kind = "postgres";
    for (const ddl of TABLES) await pool.query(ddl);
  } else {
    const file = process.env.SQLITE_PATH || path.join(process.cwd(), "data", "dark-ai-pro.db");
    fs.mkdirSync(path.dirname(file), { recursive: true });
    sqlite = await openSqlite(file);
    kind = "sqlite";
    for (const ddl of TABLES) sqlite.exec(ddl);
  }
  return kind;
}
async function all(sql, params = []) {
  if (kind === "postgres") {
    const res = await pool.query(toPg(sql), params);
    return res.rows;
  }
  return sqlite.prepare(sql).all(...params);
}
async function one(sql, params = []) {
  const rows = await all(sql, params);
  return rows[0] || null;
}
async function run(sql, params = []) {
  if (kind === "postgres") {
    const res = await pool.query(toPg(sql), params);
    return { changes: res.rowCount };
  }
  const info = sqlite.prepare(sql).run(...params);
  return { changes: info.changes };
}

// src/ids.js
import crypto from "node:crypto";
var ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
function newId(prefix = "id") {
  const bytes = crypto.randomBytes(10);
  let out = "";
  for (const b of bytes) out += ALPHABET[b % 32];
  return `${prefix}_${out}`;
}
function now() {
  return (/* @__PURE__ */ new Date()).toISOString();
}

// src/auth.js
import crypto2 from "node:crypto";
var TOKEN_DAYS = 30;
function secret() {
  return process.env.SECRET_KEY || "dev-only-secret-change-me";
}
function hashPassword(password) {
  const salt = crypto2.randomBytes(16).toString("hex");
  const hash = crypto2.scryptSync(password, salt, 64).toString("hex");
  return `scrypt$${salt}$${hash}`;
}
function verifyPassword(password, stored) {
  if (!stored || !stored.startsWith("scrypt$")) return false;
  const [, salt, hash] = stored.split("$");
  const candidate = crypto2.scryptSync(password, salt, 64);
  const expected = Buffer.from(hash, "hex");
  if (candidate.length !== expected.length) return false;
  return crypto2.timingSafeEqual(candidate, expected);
}
function hashToken(token) {
  return crypto2.createHash("sha256").update(token).digest("hex");
}
async function issueToken(userId) {
  const token = crypto2.randomBytes(32).toString("base64url");
  const expires = new Date(Date.now() + TOKEN_DAYS * 864e5).toISOString();
  await run("INSERT INTO tokens (id, user_id, token_hash, created_at, expires_at, revoked) VALUES (?, ?, ?, ?, ?, 0)", [
    newId("tok"),
    userId,
    hashToken(token),
    now(),
    expires
  ]);
  return { token, expires_at: expires };
}
async function userForToken(token) {
  if (!token) return null;
  const row = await one("SELECT * FROM tokens WHERE token_hash = ?", [hashToken(token)]);
  if (!row || row.revoked) return null;
  if (new Date(row.expires_at).getTime() < Date.now()) return null;
  return one("SELECT * FROM users WHERE id = ?", [row.user_id]);
}
async function revokeToken(token) {
  if (!token) return;
  await run("UPDATE tokens SET revoked = 1 WHERE token_hash = ?", [hashToken(token)]);
}
function bearer(req) {
  const h = req.headers.authorization || "";
  const m = /^Bearer\s+(.+)$/i.exec(h);
  return m ? m[1].trim() : null;
}
function encryptSecret(plain) {
  if (!plain) return null;
  const key = crypto2.scryptSync(secret(), "dark-ai-pro-keys", 32);
  const iv = crypto2.randomBytes(12);
  const cipher = crypto2.createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(String(plain), "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `v1.${iv.toString("base64url")}.${tag.toString("base64url")}.${enc.toString("base64url")}`;
}
function decryptSecret(blob) {
  if (!blob) return null;
  const parts = String(blob).split(".");
  if (parts.length !== 4 || parts[0] !== "v1") return null;
  const key = crypto2.scryptSync(secret(), "dark-ai-pro-keys", 32);
  const iv = Buffer.from(parts[1], "base64url");
  const tag = Buffer.from(parts[2], "base64url");
  const data = Buffer.from(parts[3], "base64url");
  const decipher = crypto2.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
}
function publicUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    plan: user.plan,
    lang: user.lang,
    provider: user.provider,
    model: user.model || null,
    has_key: Boolean(user.api_key_enc),
    created_at: user.created_at
  };
}
async function createUser({ email, password, name, role = "user", plan = "free", lang = "ar" }) {
  const clean = String(email || "").trim().toLowerCase();
  if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(clean)) throw Object.assign(new Error("invalid_email"), { code: "invalid_email" });
  if (String(password || "").length < 8) throw Object.assign(new Error("weak_password"), { code: "weak_password" });
  const existing = await one("SELECT id FROM users WHERE email = ?", [clean]);
  if (existing) throw Object.assign(new Error("email_taken"), { code: "email_taken" });
  const id = newId("usr");
  await run(
    "INSERT INTO users (id, email, name, password_hash, role, plan, lang, provider, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    [id, clean, String(name || clean.split("@")[0]).slice(0, 80), hashPassword(password), role, plan, lang, "gemini", now()]
  );
  return one("SELECT * FROM users WHERE id = ?", [id]);
}
async function countUsers() {
  const row = await one("SELECT COUNT(*) AS c FROM users", []);
  return Number(row ? row.c : 0);
}
async function allUsers(limit = 200) {
  return all("SELECT id, email, name, role, plan, provider, api_key_enc, created_at FROM users ORDER BY created_at DESC LIMIT ?", [limit]);
}

// src/llm.js
var DEFAULTS = {
  gemini: "gemini-4-neon",
  openai: "gpt-6.2-sol"
};
var BASES = {
  openai: "https://api.openai.com/v1",
  openrouter: "https://openrouter.ai/api/v1",
  groq: "https://api.groq.com/openai/v1"
};
var LlmError = class extends Error {
  constructor(code, message, status = 400) {
    super(message);
    this.code = code;
    this.status = status;
  }
};
function defaultModel(provider) {
  return DEFAULTS[provider] || null;
}
var MODEL_RE = /^[A-Za-z0-9][A-Za-z0-9._:\/-]{0,79}$/;
function normalizeModel(provider, raw) {
  const text = String(raw ?? "").trim();
  if (!text) return { model: defaultModel(provider), fallback: true };
  if (!MODEL_RE.test(text)) {
    throw new LlmError(
      "invalid_model",
      `\u0627\u0633\u0645 \u0627\u0644\u0645\u0648\u062F\u064A\u0644 \xAB${text}\xBB \u063A\u064A\u0631 \u0635\u062D\u064A\u062D \u2014 \u0644\u0627\u0632\u0645 \u064A\u0643\u0648\u0646 \u0645\u0639\u0631\u0651\u0641 \u0632\u064A ${defaultModel(provider) || "model-id"} \u0645\u0646 \u063A\u064A\u0631 \u0645\u0633\u0627\u0641\u0627\u062A. \u0627\u0645\u0633\u062D \u0627\u0644\u062E\u0627\u0646\u0629 \u0639\u0634\u0627\u0646 \u0646\u0633\u062A\u062E\u062F\u0645 \u0627\u0644\u0645\u0648\u062F\u064A\u0644 \u0627\u0644\u0627\u0641\u062A\u0631\u0627\u0636\u064A\u060C \u0623\u0648 \u0627\u062E\u062A\u0627\u0631 \u0645\u0648\u062F\u064A\u0644 \u0645\u0646 \u0627\u0644\u0642\u0627\u0626\u0645\u0629.`,
      400
    );
  }
  return { model: text, fallback: false };
}
function clip(text, max) {
  const s = String(text || "");
  return s.length > max ? `${s.slice(0, max)}
[...]` : s;
}
async function withTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new LlmError("timeout", "\u0627\u0646\u062A\u0647\u062A \u0645\u0647\u0644\u0629 \u0627\u0644\u0627\u062A\u0635\u0627\u0644 \u0628\u0645\u0632\u0648\u062F \u0627\u0644\u0646\u0645\u0648\u0630\u062C", 504)), ms);
  });
  try {
    return await Promise.race([promise, timeout]);
  } finally {
    clearTimeout(timer);
  }
}
async function callGemini({ apiKey, model, system, messages, maxTokens, temperature, json }) {
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
  const body = {
    contents: messages.map((m) => ({ role: m.role === "assistant" ? "model" : "user", parts: [{ text: clip(m.content, 12e4) }] })),
    generationConfig: {
      maxOutputTokens: maxTokens,
      temperature,
      ...json ? { responseMimeType: "application/json" } : {}
    }
  };
  if (system) body.systemInstruction = { parts: [{ text: system }] };
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = data?.error?.message || `HTTP ${res.status}`;
    if (res.status === 400 && isModelError(res.status, msg, data)) {
      throw new LlmError("invalid_model", `\u0627\u0644\u0645\u0648\u062F\u064A\u0644 \xAB${model}\xBB \u0645\u0634 \u0645\u0648\u062C\u0648\u062F \u0639\u0646\u062F Gemini. \u0627\u0645\u0633\u062D \u062E\u0627\u0646\u0629 \u0627\u0644\u0645\u0648\u062F\u064A\u0644 \u0639\u0634\u0627\u0646 \u0646\u0633\u062A\u062E\u062F\u0645 ${defaultModel("gemini")}\u060C \u0623\u0648 \u0627\u062E\u062A\u0627\u0631 \u0645\u0648\u062F\u064A\u0644 \u0645\u0646 \u0627\u0644\u0642\u0627\u0626\u0645\u0629.`, 400);
    }
    if (res.status === 400 || res.status === 403) throw new LlmError("invalid_key", `\u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0645\u0631\u0641\u0648\u0636 \u0623\u0648 \u063A\u064A\u0631 \u0635\u0627\u0644\u062D: ${msg}`, 400);
    if (res.status === 429) throw new LlmError("quota", "\u062A\u0645 \u0627\u0633\u062A\u0647\u0644\u0627\u0643 \u062D\u0635\u0629 \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0645\u0624\u0642\u062A\u064B\u0627 (429). \u062C\u0631\u0651\u0628 \u0628\u0639\u062F \u0642\u0644\u064A\u0644 \u0623\u0648 \u0627\u0633\u062A\u062E\u062F\u0645 \u0645\u0641\u062A\u0627\u062D\u064B\u0627 \u0622\u062E\u0631", 429);
    throw new LlmError("provider_error", msg, 502);
  }
  const parts = data?.candidates?.[0]?.content?.parts || [];
  const text = parts.map((p) => p.text || "").join("").trim();
  if (!text) {
    const block = data?.promptFeedback?.blockReason;
    throw new LlmError("empty_response", block ? `\u0631\u0641\u0636 \u0627\u0644\u0645\u0632\u0648\u062F \u0627\u0644\u0631\u062F (${block})` : "\u0631\u062F \u0641\u0627\u0631\u063A \u0645\u0646 \u0627\u0644\u0645\u0632\u0648\u062F", 502);
  }
  return { text, model, usage: data?.usageMetadata || null };
}
async function callOpenAiCompatible({ provider, apiKey, model, system, messages, maxTokens, temperature, json }) {
  const base = process.env.OPENAI_BASE_URL || BASES[provider] || BASES.openai;
  const body = {
    model,
    messages: [{ role: "system", content: system || "You are a helpful assistant." }, ...messages.map((m) => ({ role: m.role === "assistant" ? "assistant" : "user", content: clip(m.content, 12e4) }))],
    max_tokens: maxTokens,
    temperature,
    ...json ? { response_format: { type: "json_object" } } : {}
  };
  const res = await fetch(`${base.replace(/\/$/, "")}/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
    body: JSON.stringify(body)
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const msg = data?.error?.message || `HTTP ${res.status}`;
    if (res.status === 401 || res.status === 403) throw new LlmError("invalid_key", `\u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0645\u0631\u0641\u0648\u0636: ${msg}`, 400);
    if (res.status === 429) throw new LlmError("quota", "\u062A\u0645 \u0627\u0633\u062A\u0647\u0644\u0627\u0643 \u062D\u0635\u0629 \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0645\u0624\u0642\u062A\u064B\u0627 (429). \u062C\u0631\u0651\u0628 \u0628\u0639\u062F \u0642\u0644\u064A\u0644 \u0623\u0648 \u0627\u0633\u062A\u062E\u062F\u0645 \u0645\u0641\u062A\u0627\u062D\u064B\u0627 \u0622\u062E\u0631", 429);
    if (isModelError(res.status, msg, data)) {
      throw new LlmError("invalid_model", `\u0627\u0644\u0645\u0648\u062F\u064A\u0644 \xAB${model}\xBB \u0645\u0634 \u0645\u0648\u062C\u0648\u062F \u0639\u0646\u062F ${provider}. \u0627\u0645\u0633\u062D \u062E\u0627\u0646\u0629 \u0627\u0644\u0645\u0648\u062F\u064A\u0644 \u0639\u0634\u0627\u0646 \u0646\u0633\u062A\u062E\u062F\u0645 ${defaultModel(provider) || "\u0627\u0644\u0627\u0641\u062A\u0631\u0627\u0636\u064A"}\u060C \u0623\u0648 \u0627\u062E\u062A\u0627\u0631 \u0645\u0648\u062F\u064A\u0644 \u0645\u0646 \u0627\u0644\u0642\u0627\u0626\u0645\u0629.`, 400);
    }
    throw new LlmError("provider_error", msg, 502);
  }
  const text = (data?.choices?.[0]?.message?.content || "").trim();
  if (!text) throw new LlmError("empty_response", "\u0631\u062F \u0641\u0627\u0631\u063A \u0645\u0646 \u0627\u0644\u0645\u0632\u0648\u062F", 502);
  return { text, model, usage: data?.usage || null };
}
async function generate({ provider = "gemini", apiKey, model, system, messages, maxTokens = 2048, temperature = 0.6, json = false, timeoutMs = 9e4 }) {
  if (!apiKey) throw new LlmError("missing_key", "\u0645\u0641\u062A\u0627\u062D \u0627\u0644\u0646\u0645\u0648\u0630\u062C \u063A\u064A\u0631 \u0645\u0636\u0628\u0648\u0637. \u0623\u0636\u0641\u0647 \u0645\u0646 \u0627\u0644\u0625\u0639\u062F\u0627\u062F\u0627\u062A", 400);
  const { model: useModel } = normalizeModel(provider, model);
  if (!useModel) {
    throw new LlmError("model_required", `\u0627\u062E\u062A\u0627\u0631 \u0645\u0648\u062F\u064A\u0644 \u0644\u0640${provider} \u0645\u0646 \u0627\u0644\u0642\u0627\u0626\u0645\u0629 \u0641\u064A \u0627\u0644\u0625\u0639\u062F\u0627\u062F\u0627\u062A (\u0632\u0631 \xAB\u062A\u062D\u062F\u064A\u062B \u0642\u0627\u0626\u0645\u0629 \u0627\u0644\u0645\u0648\u062F\u064A\u0644\u0627\u062A\xBB \u0628\u064A\u062C\u064A\u0628 \u0627\u0644\u0645\u062A\u0627\u062D \u0644\u0645\u0641\u062A\u0627\u062D\u0643).`, 400);
  }
  const args = { provider, apiKey, model: useModel, system, messages, maxTokens, temperature, json };
  const run2 = provider === "gemini" ? callGemini(args) : callOpenAiCompatible(args);
  return withTimeout(run2, timeoutMs);
}
function isModelError(status, message, data) {
  const code = String(data?.error?.code ?? data?.error?.type ?? "");
  const text = `${message || ""} ${code}`.toLowerCase();
  if (status !== 400 && status !== 404) return false;
  return /model[_ -]?not[_ -]?found|invalid model|does not exist|unknown model|unsupported model|no such model|model_not_supported|not a valid model/.test(text);
}
async function listModels({ provider, apiKey, baseUrl }) {
  if (!apiKey) throw new LlmError("missing_key", "\u0623\u0636\u0641 \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0627\u0644\u0623\u0648\u0644", 400);
  if (provider === "gemini") {
    const res2 = await fetch(`https://generativelanguage.googleapis.com/v1beta/models?key=${encodeURIComponent(apiKey)}&pageSize=200`);
    const data2 = await res2.json().catch(() => ({}));
    if (!res2.ok) throw new LlmError("invalid_key", data2?.error?.message || `HTTP ${res2.status}`, 400);
    const models2 = (data2.models || []).filter((m) => (m.supportedGenerationMethods || []).includes("generateContent")).map((m) => ({ id: String(m.name || "").replace(/^models\//, ""), label: m.displayName || "" }));
    return models2;
  }
  const base = baseUrl || process.env.OPENAI_BASE_URL || BASES[provider] || BASES.openai;
  const res = await fetch(`${base.replace(/\/$/, "")}/models`, { headers: { authorization: `Bearer ${apiKey}` } });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new LlmError(res.status === 401 ? "invalid_key" : "provider_error", data?.error?.message || `HTTP ${res.status}`, 400);
  const models = (data.data || []).map((m) => ({ id: m.id, label: m.owned_by || "" }));
  return models;
}

// src/audit.js
async function logAudit({ userId = null, action, detail = null, ip = null }) {
  try {
    await run("INSERT INTO audit (id, user_id, action, detail, ip, created_at) VALUES (?, ?, ?, ?, ?, ?)", [
      newId("aud"),
      userId,
      String(action).slice(0, 120),
      detail ? JSON.stringify(detail).slice(0, 4e3) : null,
      ip,
      now()
    ]);
  } catch {
  }
}

// src/security/scoring.js
var SEVERITY_WEIGHT = { critical: 32, high: 18, medium: 8, low: 3, info: 0 };
function scoreFindings(findings) {
  let score = 100;
  for (const f of findings) score -= SEVERITY_WEIGHT[f.severity] ?? 0;
  return Math.max(0, Math.min(100, Math.round(score)));
}
function grade(score) {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}
function finding(id, severity, title, detail, fix, extra = {}) {
  return { id, severity, title, detail, fix, ...extra };
}
function summarize(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  return counts;
}

// src/security/http.js
import tls from "node:tls";
var UA = "DarkAIPro-SecurityScanner/1.0 (authorized-owner-scan)";
async function fetchChain(url, { maxRedirects = 5, timeoutMs = 15e3, method = "GET", headers = {} } = {}) {
  const chain = [];
  let current = url;
  for (let i = 0; i <= maxRedirects; i += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res;
    try {
      res = await fetch(current, {
        method,
        redirect: "manual",
        headers: { "user-agent": UA, accept: "text/html,application/json;q=0.9,*/*;q=0.8", ...headers },
        signal: controller.signal
      });
    } finally {
      clearTimeout(timer);
    }
    const location = res.headers.get("location");
    let body = "";
    if (method === "GET" && (!location || i === maxRedirects)) {
      const reader = res.body;
      if (reader) {
        const chunks = [];
        let total = 0;
        for await (const chunk of reader) {
          chunks.push(chunk);
          total += chunk.length;
          if (total > 512 * 1024) break;
        }
        body = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString("utf8");
      }
    }
    chain.push({ url: current, status: res.status, headers: Object.fromEntries(res.headers.entries()), body });
    if (location && res.status >= 300 && res.status < 400) {
      current = new URL(location, current).toString();
      continue;
    }
    break;
  }
  return chain;
}
function tlsInfo(hostname, port2 = 443, timeoutMs = 12e3) {
  return new Promise((resolve) => {
    let done = false;
    const finish = (value) => {
      if (!done) {
        done = true;
        resolve(value);
      }
    };
    const socket = tls.connect({ host: hostname, port: port2, servername: hostname, rejectUnauthorized: false, timeout: timeoutMs }, () => {
      const cert = socket.getPeerCertificate() || {};
      const info = {
        protocol: socket.getProtocol(),
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        validTo: cert.valid_to || null,
        validFrom: cert.valid_from || null,
        issuer: cert.issuer ? cert.issuer.O || cert.issuer.CN || null : null,
        subject: cert.subject ? cert.subject.CN || null : null,
        daysLeft: cert.valid_to ? Math.round((new Date(cert.valid_to).getTime() - Date.now()) / 864e5) : null
      };
      socket.end();
      finish(info);
    });
    socket.on("error", (err) => finish({ error: err.message }));
    socket.on("timeout", () => {
      socket.destroy();
      finish({ error: "timeout" });
    });
  });
}

// src/security/website.js
var SECURITY_HEADERS = [
  {
    header: "strict-transport-security",
    severity: "medium",
    title: "\u062A\u0631\u0648\u064A\u0633\u0629 HSTS \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F\u0629",
    detail: "\u0628\u062F\u0648\u0646 Strict-Transport-Security \u064A\u0645\u0643\u0646 \u062A\u0646\u0641\u064A\u0630 \u0647\u062C\u0648\u0645 \u062A\u0646\u0632\u064A\u0644 \u0627\u0644\u0627\u062A\u0635\u0627\u0644 \u0625\u0644\u0649 HTTP.",
    fix: "\u0623\u0636\u0641: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
  },
  {
    header: "content-security-policy",
    severity: "medium",
    title: "\u0633\u064A\u0627\u0633\u0629 \u0623\u0645\u0627\u0646 \u0627\u0644\u0645\u062D\u062A\u0648\u0649 (CSP) \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F\u0629",
    detail: "\u0628\u062F\u0648\u0646 CSP \u064A\u0632\u064A\u062F \u0623\u062B\u0631 \u0623\u064A XSS: \u0627\u0644\u0645\u062A\u0635\u0641\u062D \u064A\u0646\u0641\u0651\u0630 \u0623\u064A \u0633\u0643\u0631\u0628\u062A \u0645\u062D\u0642\u0648\u0646.",
    fix: "\u0623\u0636\u0641: Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'"
  },
  {
    header: "x-content-type-options",
    severity: "low",
    title: "X-Content-Type-Options \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F\u0629",
    detail: "\u0627\u0644\u0645\u062A\u0635\u0641\u062D \u0642\u062F \u064A\u062E\u0645\u0651\u0646 \u0646\u0648\u0639 \u0627\u0644\u0645\u0644\u0641 (MIME sniffing) \u0648\u064A\u0634\u063A\u0651\u0644 \u0645\u0644\u0641\u064B\u0627 \u0643\u0633\u0643\u0631\u0628\u062A.",
    fix: "\u0623\u0636\u0641: X-Content-Type-Options: nosniff"
  },
  {
    header: "referrer-policy",
    severity: "low",
    title: "Referrer-Policy \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F\u0629",
    detail: "\u0642\u062F \u062A\u064F\u0633\u0631\u0651\u0628 \u0627\u0644\u0631\u0648\u0627\u0628\u0637 \u0627\u0644\u0643\u0627\u0645\u0644\u0629 (\u0628\u0645\u0627 \u0641\u064A\u0647\u0627 \u0645\u0639\u0631\u0651\u0641\u0627\u062A \u0627\u0644\u062C\u0644\u0633\u0629) \u0625\u0644\u0649 \u0645\u0648\u0627\u0642\u0639 \u062E\u0627\u0631\u062C\u064A\u0629.",
    fix: "\u0623\u0636\u0641: Referrer-Policy: strict-origin-when-cross-origin"
  },
  {
    header: "permissions-policy",
    severity: "low",
    title: "Permissions-Policy \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F\u0629",
    detail: "\u0628\u062F\u0648\u0646\u0647\u0627 \u062A\u0628\u0642\u0649 \u0635\u0644\u0627\u062D\u064A\u0627\u062A \u0627\u0644\u0643\u0627\u0645\u064A\u0631\u0627 \u0648\u0627\u0644\u0645\u0627\u064A\u0643 \u0648\u0627\u0644\u0645\u0648\u0642\u0639 \u0645\u062A\u0627\u062D\u0629 \u0644\u0623\u064A \u0625\u0637\u0627\u0631 \u0623\u0648 \u0633\u0643\u0631\u0628\u062A.",
    fix: "\u0623\u0636\u0641: Permissions-Policy: camera=(), microphone=(), geolocation=()"
  }
];
function parseCookies(setCookieHeaders) {
  const list = Array.isArray(setCookieHeaders) ? setCookieHeaders : setCookieHeaders ? [setCookieHeaders] : [];
  return list.map((raw) => {
    const [pair, ...attrs] = String(raw).split(";");
    const name = pair.split("=")[0].trim();
    const lower = attrs.map((a) => a.trim().toLowerCase());
    return {
      name,
      secure: lower.includes("secure"),
      httpOnly: lower.includes("httponly"),
      sameSite: lower.find((a) => a.startsWith("samesite=")) || null
    };
  });
}
async function analyzeWebsite(rawUrl, { authorizedBy = null } = {}) {
  let url;
  try {
    url = new URL(String(rawUrl).trim());
  } catch {
    throw Object.assign(new Error("invalid_url"), { code: "invalid_url" });
  }
  if (!["http:", "https:"].includes(url.protocol)) throw Object.assign(new Error("invalid_url"), { code: "invalid_url" });
  const findings = [];
  const evidence = { url: url.toString(), host: url.hostname, authorized_by: authorizedBy };
  const chain = await fetchChain(url.toString());
  const final = chain[chain.length - 1];
  const headers = final.headers;
  evidence.status = final.status;
  evidence.redirects = chain.length - 1;
  evidence.final_url = final.url;
  evidence.server = headers.server || null;
  evidence.powered_by = headers["x-powered-by"] || null;
  if (url.protocol === "http:") {
    findings.push(finding("no-tls", "critical", "\u0627\u0644\u0645\u0648\u0642\u0639 \u064A\u0639\u0645\u0644 \u0639\u0644\u0649 HTTP \u0628\u062F\u0648\u0646 \u062A\u0634\u0641\u064A\u0631", "\u0643\u0644 \u0645\u0627 \u064A\u0645\u0631 \u0628\u064A\u0646 \u0627\u0644\u0632\u0627\u0626\u0631 \u0648\u0627\u0644\u0645\u0648\u0642\u0639 \u064A\u0645\u0643\u0646 \u0642\u0631\u0627\u0621\u062A\u0647 \u0623\u0648 \u062A\u0639\u062F\u064A\u0644\u0647.", "\u0627\u0646\u0642\u0644 \u0627\u0644\u0645\u0648\u0642\u0639 \u0625\u0644\u0649 HTTPS \u0628\u0634\u0647\u0627\u062F\u0629 \u0645\u062C\u0627\u0646\u064A\u0629 \u0645\u0646 Let's Encrypt \u0648\u0623\u0639\u062F \u0627\u0644\u062A\u0648\u062C\u064A\u0647 \u0627\u0644\u062F\u0627\u0626\u0645 \u0645\u0646 HTTP \u0625\u0644\u0649 HTTPS."));
  }
  if (url.protocol === "https:") {
    const info = await tlsInfo(url.hostname, url.port ? Number(url.port) : 443);
    evidence.tls = info;
    if (info.error) {
      findings.push(finding("tls-error", "high", "\u062A\u0639\u0630\u0631 \u0627\u0644\u062A\u062D\u0642\u0642 \u0645\u0646 \u0634\u0647\u0627\u062F\u0629 TLS", `\u0645\u062D\u0627\u0648\u0644\u0629 \u0627\u0644\u0627\u062A\u0635\u0627\u0644 \u0623\u0639\u0637\u062A: ${info.error}`, "\u062A\u0623\u0643\u062F \u0645\u0646 \u0635\u062D\u0629 \u0627\u0644\u0634\u0647\u0627\u062F\u0629 \u0648\u0633\u0644\u0633\u0644\u0629 \u0627\u0644\u0648\u0633\u064A\u0637\u0629 \u0639\u0644\u0649 \u0627\u0644\u062E\u0627\u062F\u0645."));
    } else {
      if (!info.authorized) {
        findings.push(finding("tls-invalid", "critical", "\u0634\u0647\u0627\u062F\u0629 TLS \u063A\u064A\u0631 \u0645\u0648\u062B\u0648\u0642\u0629", `\u0633\u0628\u0628 \u0627\u0644\u0631\u0641\u0636: ${info.authorizationError || "\u063A\u064A\u0631 \u0645\u0639\u0631\u0648\u0641"}`, "\u062B\u0628\u0651\u062A \u0634\u0647\u0627\u062F\u0629 \u0635\u062D\u064A\u062D\u0629 \u0643\u0627\u0645\u0644\u0629 \u0627\u0644\u0633\u0644\u0633\u0644\u0629 \u0645\u0646 \u062C\u0647\u0629 \u0625\u0635\u062F\u0627\u0631 \u0645\u0648\u062B\u0648\u0642\u0629."));
      }
      if (info.daysLeft !== null && info.daysLeft < 14) {
        findings.push(finding("tls-expiry", info.daysLeft < 0 ? "critical" : "medium", "\u0634\u0647\u0627\u062F\u0629 TLS \u0642\u0627\u0631\u0628\u062A \u0639\u0644\u0649 \u0627\u0644\u0627\u0646\u062A\u0647\u0627\u0621", `\u0645\u062A\u0628\u0642\u064A ${info.daysLeft} \u064A\u0648\u0645 \u0639\u0644\u0649 \u0627\u0646\u062A\u0647\u0627\u0621 \u0627\u0644\u0634\u0647\u0627\u062F\u0629.`, "\u062C\u062F\u0651\u062F \u0627\u0644\u0634\u0647\u0627\u062F\u0629 \u062A\u0644\u0642\u0627\u0626\u064A\u064B\u0627 (certbot / \u0645\u062F\u064A\u0631 \u0627\u0644\u0634\u0647\u0627\u062F\u0627\u062A \u0641\u064A \u0627\u0644\u0627\u0633\u062A\u0636\u0627\u0641\u0629)."));
      }
      if (info.protocol && /TLSv1(\.[01])?$/.test(info.protocol)) {
        findings.push(finding("tls-old", "high", "\u0625\u0635\u062F\u0627\u0631 TLS \u0642\u062F\u064A\u0645", `\u0627\u0644\u062E\u0627\u062F\u0645 \u064A\u0633\u062A\u062E\u062F\u0645 ${info.protocol}.`, "\u0627\u0633\u0645\u062D \u0641\u0642\u0637 \u0628\u0640 TLS 1.2 \u0648 1.3."));
      }
    }
  }
  for (const rule of SECURITY_HEADERS) {
    const value = headers[rule.header];
    if (!value) {
      findings.push(finding(rule.header, rule.severity, rule.title, rule.detail, rule.fix));
    } else if (rule.header === "strict-transport-security") {
      const m = /max-age=(\d+)/i.exec(value);
      if (m && Number(m[1]) < 15552e3) {
        findings.push(finding("hsts-short", "low", "\u0645\u062F\u0629 HSTS \u0642\u0635\u064A\u0631\u0629", `max-age \u0627\u0644\u062D\u0627\u0644\u064A ${m[1]} \u062B\u0627\u0646\u064A\u0629.`, "\u0627\u0631\u0641\u0639 max-age \u0625\u0644\u0649 31536000 \u062B\u0627\u0646\u064A\u0629 \u0639\u0644\u0649 \u0627\u0644\u0623\u0642\u0644."));
      }
    } else if (rule.header === "content-security-policy" && /unsafe-inline|unsafe-eval/i.test(value)) {
      findings.push(finding("csp-weak", "low", "CSP \u062A\u0633\u0645\u062D \u0628\u0640 unsafe-inline/unsafe-eval", `\u0627\u0644\u0642\u064A\u0645\u0629 \u0627\u0644\u062D\u0627\u0644\u064A\u0629: ${value}`, "\u0623\u0632\u0644 'unsafe-inline' \u0648 'unsafe-eval' \u0648\u0627\u0633\u062A\u062E\u062F\u0645 nonce \u0623\u0648 hash \u0644\u0644\u0633\u0643\u0631\u0628\u062A\u0627\u062A."));
    }
  }
  if (!headers["x-frame-options"] && !/frame-ancestors/i.test(headers["content-security-policy"] || "")) {
    findings.push(finding("clickjacking", "medium", "\u0627\u0644\u0645\u0648\u0642\u0639 \u0645\u0639\u0631\u0651\u0636 \u0644\u062A\u062B\u0628\u064A\u062A \u0627\u0644\u0625\u0637\u0627\u0631\u0627\u062A (Clickjacking)", "\u0644\u0627 \u062A\u0648\u062C\u062F X-Frame-Options \u0648\u0644\u0627 frame-ancestors \u0641\u064A CSP.", "\u0623\u0636\u0641 X-Frame-Options: DENY \u0623\u0648 CSP: frame-ancestors 'none'."));
  }
  if (headers.server && /\d+\.\d+/.test(headers.server)) {
    findings.push(finding("server-version", "low", "\u0643\u0634\u0641 \u0625\u0635\u062F\u0627\u0631 \u0627\u0644\u062E\u0627\u062F\u0645", `\u0627\u0644\u062A\u0631\u0648\u064A\u0633\u0629 Server \u062A\u0643\u0634\u0641: ${headers.server}`, "\u0623\u062E\u0641\u0650 \u0631\u0642\u0645 \u0627\u0644\u0625\u0635\u062F\u0627\u0631 \u0645\u0646 \u062A\u0631\u0648\u064A\u0633\u0629 Server."));
  }
  if (headers["x-powered-by"]) {
    findings.push(finding("powered-by", "low", "\u0643\u0634\u0641 \u0627\u0644\u062A\u0642\u0646\u064A\u0629 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645\u0629", `X-Powered-By: ${headers["x-powered-by"]}`, "\u0623\u0632\u0644 \u062A\u0631\u0648\u064A\u0633\u0629 X-Powered-By."));
  }
  const cookies = parseCookies(headers["set-cookie"]);
  evidence.cookies = cookies;
  for (const c of cookies) {
    if (!c.secure && url.protocol === "https:") {
      findings.push(finding(`cookie-secure-${c.name}`, "medium", `\u0643\u0648\u0643\u064A \xAB${c.name}\xBB \u0628\u062F\u0648\u0646 Secure`, "\u064A\u0645\u0643\u0646 \u0625\u0631\u0633\u0627\u0644 \u0627\u0644\u0643\u0648\u0643\u064A \u0639\u0628\u0631 \u0627\u062A\u0635\u0627\u0644 \u063A\u064A\u0631 \u0645\u0634\u0641\u0651\u0631.", `\u0623\u0636\u0641 \u062E\u0627\u0635\u064A\u0629 Secure \u0625\u0644\u0649 \u0627\u0644\u0643\u0648\u0643\u064A ${c.name}.`));
    }
    if (!c.httpOnly) {
      findings.push(finding(`cookie-httponly-${c.name}`, "medium", `\u0643\u0648\u0643\u064A \xAB${c.name}\xBB \u0628\u062F\u0648\u0646 HttpOnly`, "\u0623\u064A XSS \u064A\u0633\u062A\u0637\u064A\u0639 \u0642\u0631\u0627\u0621\u0629 \u0627\u0644\u0643\u0648\u0643\u064A \u0648\u0633\u0631\u0642\u0629 \u0627\u0644\u062C\u0644\u0633\u0629.", `\u0623\u0636\u0641 HttpOnly \u0625\u0644\u0649 \u0627\u0644\u0643\u0648\u0643\u064A ${c.name}.`));
    }
    if (!c.sameSite) {
      findings.push(finding(`cookie-samesite-${c.name}`, "low", `\u0643\u0648\u0643\u064A \xAB${c.name}\xBB \u0628\u062F\u0648\u0646 SameSite`, "\u0642\u062F \u064A\u064F\u0631\u0633\u0644 \u0645\u0639 \u0637\u0644\u0628\u0627\u062A \u0645\u0646 \u0645\u0648\u0627\u0642\u0639 \u0623\u062E\u0631\u0649 (CSRF).", `\u0623\u0636\u0641 SameSite=Lax \u0623\u0648 Strict \u0625\u0644\u0649 \u0627\u0644\u0643\u0648\u0643\u064A ${c.name}.`));
    }
  }
  const html = final.body || "";
  const mixed = [...html.matchAll(/(?:src|href)=["'](http:\/\/[^"']+)["']/gi)].map((m) => m[1]).slice(0, 10);
  if (url.protocol === "https:" && mixed.length) {
    findings.push(finding("mixed-content", "medium", "\u0645\u062D\u062A\u0648\u0649 \u063A\u064A\u0631 \u0645\u0634\u0641\u0651\u0631 \u062F\u0627\u062E\u0644 \u0635\u0641\u062D\u0629 HTTPS", `\u0645\u0648\u0627\u0631\u062F \u0628\u0640 HTTP: ${mixed.join(", ")}`, "\u062D\u0648\u0651\u0644 \u0643\u0644 \u0627\u0644\u0645\u0648\u0627\u0631\u062F \u0625\u0644\u0649 HTTPS."));
    evidence.mixed_content = mixed;
  }
  const httpForms = [...html.matchAll(/<form[^>]+action=["'](http:\/\/[^"']+)["']/gi)].map((m) => m[1]).slice(0, 10);
  if (httpForms.length) {
    findings.push(finding("http-forms", "high", "\u0646\u0645\u0627\u0630\u062C \u062A\u064F\u0631\u0633\u0644 \u0627\u0644\u0628\u064A\u0627\u0646\u0627\u062A \u0639\u0628\u0631 HTTP", `\u0627\u0644\u0646\u0645\u0627\u0630\u062C: ${httpForms.join(", ")}`, "\u0627\u062C\u0639\u0644 action \u0627\u0644\u0646\u0645\u0627\u0630\u062C \u0639\u0644\u0649 HTTPS \u0641\u0642\u0637."));
  }
  const externalScripts = [...html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => m[1]).filter((s) => /^https?:\/\//i.test(s));
  evidence.external_scripts = [...new Set(externalScripts)].slice(0, 20);
  if (chain.length > 1) {
    const httpHop = chain.some((c) => c.url.startsWith("http://"));
    if (httpHop) findings.push(finding("redirect-http", "low", "\u0633\u0644\u0633\u0644\u0629 \u062A\u062D\u0648\u064A\u0644\u0627\u062A \u062A\u0645\u0631 \u0628\u0640 HTTP", "\u0623\u0648\u0644 \u062A\u062D\u0648\u064A\u0644\u0629 \u062A\u062A\u0645 \u0628\u062F\u0648\u0646 \u062A\u0634\u0641\u064A\u0631.", "\u0627\u062C\u0639\u0644 \u0627\u0644\u062A\u062D\u0648\u064A\u0644 \u0645\u0646 HTTP \u0625\u0644\u0649 HTTPS \u0639\u0644\u0649 \u0645\u0633\u062A\u0648\u0649 \u0627\u0644\u062E\u0627\u062F\u0645 \u0645\u0628\u0627\u0634\u0631\u0629."));
  }
  try {
    const sec = await fetchChain(new URL("/.well-known/security.txt", url).toString(), { maxRedirects: 1, timeoutMs: 8e3 });
    const ok = sec[0] && sec[0].status === 200 && /Contact:/i.test(sec[0].body || "");
    evidence.security_txt = Boolean(ok);
    if (!ok) findings.push(finding("no-security-txt", "info", "\u0644\u0627 \u064A\u0648\u062C\u062F \u0645\u0644\u0641 security.txt", "\u0645\u0644\u0641 \u0627\u062E\u062A\u064A\u0627\u0631\u064A \u064A\u0639\u0631\u0651\u0641 \u0637\u0631\u064A\u0642\u0629 \u0627\u0644\u0625\u0628\u0644\u0627\u063A \u0639\u0646 \u0627\u0644\u062B\u063A\u0631\u0627\u062A.", "\u0623\u0636\u0641 /.well-known/security.txt \u0628\u0639\u0646\u0648\u0627\u0646 Contact."));
  } catch {
    evidence.security_txt = false;
  }
  const score = scoreFindings(findings);
  return {
    kind: "website",
    target: url.toString(),
    score,
    grade: grade(score),
    counts: summarize(findings),
    findings,
    evidence
  };
}

// src/security/api.js
var PROBE_ORIGIN = "https://dark-ai-pro-scope-check.example";
async function analyzeApi(rawUrl, { method = "GET", authorizedBy = null, headers: extraHeaders = {} } = {}) {
  let url;
  try {
    url = new URL(String(rawUrl).trim());
  } catch {
    throw Object.assign(new Error("invalid_url"), { code: "invalid_url" });
  }
  if (!["http:", "https:"].includes(url.protocol)) throw Object.assign(new Error("invalid_url"), { code: "invalid_url" });
  const findings = [];
  const evidence = { url: url.toString(), method, authorized_by: authorizedBy };
  if (url.protocol === "http:") {
    findings.push(finding("api-no-tls", "critical", "\u0627\u0644\u0640API \u064A\u0639\u0645\u0644 \u0639\u0644\u0649 HTTP", "\u0627\u0644\u0628\u064A\u0627\u0646\u0627\u062A \u0648\u0627\u0644\u0645\u0641\u0627\u062A\u064A\u062D \u062A\u0645\u0631 \u0628\u062F\u0648\u0646 \u062A\u0634\u0641\u064A\u0631.", "\u0627\u0646\u0642\u0644 \u0627\u0644\u0640API \u0625\u0644\u0649 HTTPS \u0641\u0642\u0637 \u0648\u0623\u0639\u062F \u062A\u0648\u062C\u064A\u0647 HTTP."));
  }
  const baseHeaders = { origin: PROBE_ORIGIN, ...extraHeaders };
  let res;
  try {
    const chain = await fetchChain(url.toString(), { method, headers: baseHeaders, maxRedirects: 2 });
    res = chain[chain.length - 1];
  } catch (err) {
    return {
      kind: "api",
      target: url.toString(),
      score: 0,
      grade: "F",
      counts: summarize(findings),
      findings: [finding("api-unreachable", "high", "\u062A\u0639\u0630\u0631 \u0627\u0644\u0648\u0635\u0648\u0644 \u0625\u0644\u0649 \u0627\u0644\u0640API", `\u0627\u0644\u062E\u0637\u0623: ${err.message}`, "\u062A\u0623\u0643\u062F \u0645\u0646 \u0635\u062D\u0629 \u0627\u0644\u0631\u0627\u0628\u0637 \u0648\u0623\u0646 \u0627\u0644\u062E\u0627\u062F\u0645 \u064A\u0633\u062A\u062C\u064A\u0628.")],
      evidence
    };
  }
  const h = res.headers;
  evidence.status = res.status;
  evidence.allow = h.allow || null;
  evidence.cors = {
    "access-control-allow-origin": h["access-control-allow-origin"] || null,
    "access-control-allow-credentials": h["access-control-allow-credentials"] || null,
    "access-control-allow-methods": h["access-control-allow-methods"] || null
  };
  evidence.server = h.server || null;
  evidence.body_preview = (res.body || "").slice(0, 600);
  const acao = h["access-control-allow-origin"];
  const acac = (h["access-control-allow-credentials"] || "").toLowerCase() === "true";
  if (acao === "*" && acac) {
    findings.push(finding("cors-wildcard-credentials", "critical", "CORS \u064A\u0633\u0645\u062D \u0628\u0623\u064A \u0623\u0635\u0644 \u0645\u0639 \u0627\u0644\u0643\u0648\u0643\u064A\u0632", "\u0623\u064A \u0645\u0648\u0642\u0639 \u064A\u0633\u062A\u0637\u064A\u0639 \u0642\u0631\u0627\u0621\u0629 \u0631\u062F\u0648\u062F \u0627\u0644\u0640API \u0628\u062C\u0644\u0633\u0629 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645.", "\u0627\u0633\u062A\u062E\u062F\u0645 \u0642\u0627\u0626\u0645\u0629 \u0623\u0635\u0648\u0644 \u0645\u062D\u062F\u062F\u0629 \u0635\u0631\u064A\u062D\u0629\u060C \u0648\u0644\u0627 \u062A\u062C\u0645\u0639 \u0628\u064A\u0646 * \u0648 credentials."));
  } else if (acao && acao !== "*" && acao.includes(PROBE_ORIGIN)) {
    findings.push(finding("cors-reflect", "high", "CORS \u064A\u0639\u0643\u0633 \u0623\u064A \u0623\u0635\u0644 \u064A\u0631\u0633\u0644\u0647 \u0627\u0644\u0639\u0645\u064A\u0644", `\u0627\u0644\u062E\u0627\u062F\u0645 \u0623\u0639\u0627\u062F: ${acao}`, "\u062A\u062D\u0642\u0642 \u0645\u0646 \u0627\u0644\u0623\u0635\u0644 \u0645\u0642\u0627\u0628\u0644 \u0642\u0627\u0626\u0645\u0629 \u0645\u0633\u0645\u0648\u062D\u0629 \u062B\u0627\u0628\u062A\u0629 \u0628\u062F\u0644 \u0639\u0643\u0633\u0647."));
  } else if (acao === "*") {
    findings.push(finding("cors-wildcard", "low", "CORS \u0645\u0641\u062A\u0648\u062D \u0644\u0644\u062C\u0645\u064A\u0639 (*)", "\u0645\u0646\u0627\u0633\u0628 \u0644\u0644\u0640APIs \u0627\u0644\u0639\u0627\u0645\u0629 \u0641\u0642\u0637\u060C \u0648\u063A\u064A\u0631 \u0622\u0645\u0646 \u0644\u0623\u064A \u0628\u064A\u0627\u0646\u0627\u062A \u0645\u0633\u062A\u062E\u062F\u0645.", "\u0642\u064A\u0651\u062F \u0627\u0644\u0623\u0635\u0648\u0644 \u0627\u0644\u0645\u0633\u0645\u0648\u062D\u0629 \u0625\u0646 \u0643\u0627\u0646 \u0627\u0644\u0640API \u064A\u062E\u062F\u0645 \u0628\u064A\u0627\u0646\u0627\u062A \u0645\u0633\u062A\u062E\u062F\u0645\u064A\u0646."));
  }
  const openAuth = res.status >= 200 && res.status < 300;
  evidence.unauth_status = res.status;
  if (openAuth && method !== "OPTIONS") {
    const looksLikeData = /[{\[]/.test(res.body || "");
    if (looksLikeData) {
      findings.push(finding("no-auth", "high", "\u0627\u0644\u0640API \u064A\u0631\u062C\u0651\u0639 \u0628\u064A\u0627\u0646\u0627\u062A \u0628\u062F\u0648\u0646 \u0645\u0635\u0627\u062F\u0642\u0629", `\u0637\u0644\u0628 ${method} \u0628\u062F\u0648\u0646 \u0623\u064A \u0631\u0645\u0632 \u062F\u062E\u0648\u0644 \u0623\u0639\u0627\u062F ${res.status} \u0645\u0639 \u062C\u0633\u0645 \u0628\u064A\u0627\u0646\u0627\u062A.`, "\u0627\u0634\u062A\u0631\u0637 \u062A\u0648\u0643\u0646 (Bearer) \u0639\u0644\u0649 \u0643\u0644 \u0627\u0644\u0645\u0633\u0627\u0631\u0627\u062A \u063A\u064A\u0631 \u0627\u0644\u0639\u0627\u0645\u0629\u060C \u0648\u0623\u0631\u062C\u0639 401 \u0628\u062F\u0648\u0646 \u062A\u0648\u0643\u0646."));
    }
  }
  if (res.status === 401 || res.status === 403) {
    findings.push(finding("auth-enforced", "info", "\u0627\u0644\u0645\u0635\u0627\u062F\u0642\u0629 \u0645\u0641\u0631\u0648\u0636\u0629", `\u0627\u0644\u0637\u0644\u0628 \u0628\u062F\u0648\u0646 \u062A\u0648\u0643\u0646 \u0623\u0639\u0627\u062F ${res.status}.`, "\u0644\u0627 \u062A\u063A\u064A\u064A\u0631 \u0645\u0637\u0644\u0648\u0628."));
  }
  if (h.allow && /trace/i.test(h.allow)) {
    findings.push(finding("trace-enabled", "medium", "\u0637\u0631\u064A\u0642\u0629 TRACE \u0645\u0641\u0639\u0651\u0644\u0629", `\u0627\u0644\u0637\u0631\u0642 \u0627\u0644\u0645\u0633\u0645\u0648\u062D\u0629: ${h.allow}`, "\u0623\u0648\u0642\u0641 TRACE \u0639\u0644\u0649 \u0627\u0644\u062E\u0627\u062F\u0645."));
  }
  if (!h["content-type"]) {
    findings.push(finding("no-content-type", "low", "\u0628\u062F\u0648\u0646 \u062A\u0631\u0648\u064A\u0633\u0629 Content-Type", "\u0642\u062F \u064A\u062E\u0645\u0651\u0646 \u0627\u0644\u0639\u0645\u064A\u0644 \u0646\u0648\u0639 \u0627\u0644\u0631\u062F.", "\u0623\u0631\u062C\u0639 application/json \u062F\u0627\u0626\u0645\u064B\u0627 \u0644\u0644\u0640APIs."));
  }
  if (!h["cache-control"] && res.status < 400) {
    findings.push(finding("no-cache-control", "low", "\u0628\u062F\u0648\u0646 Cache-Control", "\u0627\u0644\u0631\u062F\u0648\u062F \u0627\u0644\u062D\u0633\u0627\u0633\u0629 \u0642\u062F \u062A\u064F\u062E\u0632\u0651\u0646 \u0641\u064A \u0648\u0633\u0637\u0627\u0621 \u0623\u0648 \u0645\u062A\u0635\u0641\u062D\u0627\u062A.", "\u0623\u0636\u0641 Cache-Control: no-store \u0644\u0644\u0631\u062F\u0648\u062F \u0627\u0644\u062D\u0633\u0627\u0633\u0629."));
  }
  for (const hdr of ["strict-transport-security", "x-content-type-options"]) {
    if (!h[hdr]) {
      findings.push(finding(`missing-${hdr}`, hdr === "strict-transport-security" ? "medium" : "low", `\u062A\u0631\u0648\u064A\u0633\u0629 ${hdr} \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F\u0629`, "\u062A\u0631\u0648\u064A\u0633\u0629 \u0623\u0645\u0627\u0646 \u0623\u0633\u0627\u0633\u064A\u0629 \u0644\u0644\u0640APIs.", hdr === "strict-transport-security" ? "\u0623\u0636\u0641 Strict-Transport-Security: max-age=31536000; includeSubDomains" : "\u0623\u0636\u0641 X-Content-Type-Options: nosniff"));
    }
  }
  const body = res.body || "";
  if (/\b(?:at\s+\w+\s*\(|stack trace|Traceback \(most recent call last\)|SQLSTATE|syntax error at or near|Exception in thread)/i.test(body)) {
    findings.push(finding("verbose-errors", "medium", "\u0627\u0644\u0640API \u064A\u0643\u0634\u0641 \u062A\u0641\u0627\u0635\u064A\u0644 \u062F\u0627\u062E\u0644\u064A\u0629 \u0641\u064A \u0627\u0644\u0623\u062E\u0637\u0627\u0621", "\u0638\u0647\u0648\u0631 stack trace \u0623\u0648 \u0623\u062E\u0637\u0627\u0621 SQL \u064A\u0633\u0627\u0639\u062F \u0627\u0644\u0645\u0647\u0627\u062C\u0645 \u0639\u0644\u0649 \u0631\u0633\u0645 \u0627\u0644\u0646\u0638\u0627\u0645.", "\u0623\u0631\u062C\u0639 \u0631\u0633\u0627\u0626\u0644 \u062E\u0637\u0623 \u0639\u0627\u0645\u0629 \u0648\u0633\u062C\u0651\u0644 \u0627\u0644\u062A\u0641\u0627\u0635\u064A\u0644 \u062F\u0627\u062E\u0644\u064A\u064B\u0627 \u0641\u0642\u0637."));
  }
  if (/["'](?:password|passwd|secret|api[_-]?key|token)["']\s*:\s*["'][^"']{4,}/i.test(body)) {
    findings.push(finding("secret-in-response", "high", "\u0627\u0644\u0631\u062F \u064A\u062D\u062A\u0648\u064A \u0645\u0627 \u064A\u0628\u062F\u0648 \u0623\u0646\u0647 \u0633\u0631", "\u0642\u062F \u064A\u0643\u0648\u0646 \u0647\u0646\u0627\u0643 \u062A\u0633\u0631\u064A\u0628 \u0644\u062D\u0642\u0648\u0644 \u062D\u0633\u0627\u0633\u0629 \u0641\u064A \u0627\u0644\u0631\u062F.", "\u0627\u0633\u062A\u0628\u0639\u062F \u0627\u0644\u062D\u0642\u0648\u0644 \u0627\u0644\u062D\u0633\u0627\u0633\u0629 \u0645\u0646 \u0643\u0644 \u0627\u0644\u0631\u062F\u0648\u062F (select \u0635\u0631\u064A\u062D)."));
  }
  if (!h["x-ratelimit-limit"] && !h["ratelimit-limit"] && !h["retry-after"]) {
    findings.push(finding("no-rate-limit-headers", "low", "\u0644\u0627 \u062A\u0648\u062C\u062F \u062A\u0631\u0648\u064A\u0633\u0627\u062A \u062D\u062F \u0644\u0644\u0645\u0639\u062F\u0644", "\u0642\u062F \u064A\u0643\u0648\u0646 \u0627\u0644\u0640API \u0628\u0644\u0627 \u062D\u062F \u0644\u0644\u0637\u0644\u0628\u0627\u062A\u060C \u0645\u0627 \u064A\u0633\u0647\u0651\u0644 \u0627\u0644\u062A\u062E\u0645\u064A\u0646 \u0648\u0627\u0644\u062A\u0639\u062F\u0627\u062F.", "\u0637\u0628\u0651\u0642 \u062D\u062F \u0645\u0639\u062F\u0644 \u0648\u0623\u0639\u0644\u0646\u0647 \u0628\u062A\u0631\u0648\u064A\u0633\u0627\u062A RateLimit \u0623\u0648 \u0639\u0644\u0649 \u0627\u0644\u0623\u0642\u0644 Retry-After."));
  }
  const score = scoreFindings(findings);
  return {
    kind: "api",
    target: url.toString(),
    score,
    grade: grade(score),
    counts: summarize(findings),
    findings,
    evidence
  };
}

// src/security/code.js
import path2 from "node:path";
var JS = ["js", "jsx", "ts", "tsx", "mjs", "cjs"];
var PY = ["py"];
var JAVA = ["java", "kt"];
var CPP = ["c", "cc", "cpp", "h", "hpp"];
function langOf(name) {
  const ext = path2.extname(name).toLowerCase().replace(".", "");
  if (JS.includes(ext)) return "js";
  if (PY.includes(ext)) return "py";
  if (JAVA.includes(ext)) return "java";
  if (CPP.includes(ext)) return "cpp";
  if (["php"].includes(ext)) return "php";
  if (["sql"].includes(ext)) return "sql";
  return null;
}
var RULES = [
  { id: "js-eval", langs: ["js"], severity: "high", re: /\beval\s*\(/g, title: "\u0627\u0633\u062A\u062E\u062F\u0627\u0645 eval", detail: "\u062A\u0646\u0641\u064A\u0630 \u0646\u0635 \u0643\u0643\u0648\u062F \u064A\u0641\u062A\u062D \u0628\u0627\u0628 \u062A\u0646\u0641\u064A\u0630 \u0623\u0648\u0627\u0645\u0631 \u0639\u0646 \u0628\u0639\u062F \u0625\u0630\u0627 \u0648\u0635\u0644 \u0627\u0644\u0646\u0635 \u0645\u0646 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645.", fix: "\u0627\u0633\u062A\u0628\u062F\u0644 eval \u0628\u0645\u062D\u0644\u0644 JSON \u0623\u0648 \u062E\u0631\u064A\u0637\u0629 \u062F\u0648\u0627\u0644 \u0645\u0633\u0645\u0648\u062D\u0629." },
  { id: "js-innerhtml", langs: ["js"], severity: "medium", re: /\.innerHTML\s*=/g, title: "\u0625\u0633\u0646\u0627\u062F \u0625\u0644\u0649 innerHTML", detail: "\u0625\u062F\u0631\u0627\u062C HTML \u063A\u064A\u0631 \u0645\u0648\u062B\u0648\u0642 \u064A\u0633\u0628\u0628 XSS.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 textContent \u0623\u0648 sanitize \u0628DOMPurify \u0642\u0628\u0644 \u0627\u0644\u0625\u062F\u0631\u0627\u062C." },
  { id: "js-child-process", langs: ["js"], severity: "high", re: /\b(?:exec|execSync|spawnSync)\s*\(/g, title: "\u062A\u0646\u0641\u064A\u0630 \u0623\u0648\u0627\u0645\u0631 \u0646\u0638\u0627\u0645", detail: "\u062A\u0645\u0631\u064A\u0631 \u0645\u062F\u062E\u0644\u0627\u062A \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645 \u0625\u0644\u0649 exec \u064A\u0633\u0628\u0628 Command Injection.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 execFile \u0645\u0639 \u0642\u0627\u0626\u0645\u0629 \u0648\u0633\u0627\u0626\u0637 \u062B\u0627\u0628\u062A\u0629\u060C \u0648\u0644\u0627 \u062A\u0645\u0631\u0651\u0631 \u0646\u0635 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645 \u0625\u0644\u0649 \u0627\u0644\u0635\u062F\u0641\u0629." },
  { id: "js-sql-concat", langs: ["js"], severity: "high", re: /(?:query|execute)\s*\(\s*[`'"][^`'"]*(?:\+|\$\{)/g, title: "\u0627\u0633\u062A\u0639\u0644\u0627\u0645 SQL \u0645\u0628\u0646\u064A \u0628\u0627\u0644\u062F\u0645\u062C", detail: "\u062F\u0645\u062C \u0645\u062F\u062E\u0644\u0627\u062A \u0641\u064A \u0646\u0635 \u0627\u0644\u0627\u0633\u062A\u0639\u0644\u0627\u0645 \u064A\u0633\u0628\u0628 SQL Injection.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 \u0627\u0633\u062A\u0639\u0644\u0627\u0645\u0627\u062A \u0645\u064F\u0639\u0627\u0645\u0644\u0629 (placeholders: ?, $1)." },
  { id: "js-jwt-none", langs: ["js"], severity: "high", re: /algorithms?\s*:\s*\[\s*['"]none['"]/gi, title: "\u062E\u0648\u0627\u0631\u0632\u0645\u064A\u0629 JWT = none", detail: "\u0627\u0644\u0633\u0645\u0627\u062D \u0628\u062E\u0648\u0627\u0631\u0632\u0645\u064A\u0629 none \u064A\u0644\u063A\u064A \u0627\u0644\u062A\u0648\u0642\u064A\u0639.", fix: "\u0627\u0642\u0635\u0631 \u0627\u0644\u062E\u0648\u0627\u0631\u0632\u0645\u064A\u0627\u062A \u0639\u0644\u0649 HS256/RS256 \u0641\u0642\u0637." },
  { id: "js-disable-tls", langs: ["js"], severity: "high", re: /rejectUnauthorized\s*:\s*false/g, title: "\u062A\u0639\u0637\u064A\u0644 \u0627\u0644\u062A\u062D\u0642\u0642 \u0645\u0646 \u0634\u0647\u0627\u062F\u0629 TLS", detail: "\u064A\u0642\u0628\u0644 \u0634\u0647\u0627\u062F\u0627\u062A \u0645\u0632\u0648\u0651\u0631\u0629 \u0648\u064A\u0641\u062A\u062D \u0628\u0627\u0628 \u0647\u062C\u0648\u0645 \u0627\u0644\u0648\u0633\u064A\u0637.", fix: "\u0623\u0632\u0644 rejectUnauthorized:false\u060C \u0648\u062B\u0628\u0651\u062A \u0633\u0644\u0633\u0644\u0629 \u0627\u0644\u0634\u0647\u0627\u062F\u0627\u062A \u0627\u0644\u0635\u062D\u064A\u062D\u0629." },
  { id: "js-cors-all", langs: ["js"], severity: "medium", re: /origin\s*:\s*['"]\*['"]/g, title: "CORS \u0645\u0641\u062A\u0648\u062D \u0644\u0644\u062C\u0645\u064A\u0639", detail: "\u0623\u064A \u0645\u0648\u0642\u0639 \u064A\u0633\u062A\u0637\u064A\u0639 \u0627\u0633\u062A\u062F\u0639\u0627\u0621 \u0627\u0644\u0640API.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 \u0642\u0627\u0626\u0645\u0629 \u0623\u0635\u0648\u0644 \u0645\u062D\u062F\u062F\u0629." },
  { id: "js-localstorage-token", langs: ["js"], severity: "low", re: /localStorage\.setItem\(\s*['"][^'"]*(?:token|jwt|auth)/gi, title: "\u062A\u062E\u0632\u064A\u0646 \u062A\u0648\u0643\u0646 \u0641\u064A localStorage", detail: "\u0623\u064A XSS \u064A\u0633\u062A\u0637\u064A\u0639 \u0642\u0631\u0627\u0621\u062A\u0647.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 \u0643\u0648\u0643\u064A HttpOnly + SameSite \u0628\u062F\u0644 localStorage \u0644\u0644\u062A\u0648\u0643\u0646\u0627\u062A." },
  { id: "js-md5", langs: ["js", "py", "java", "php"], severity: "medium", re: /\b(?:md5|sha1)\b\s*\(/gi, title: "\u062F\u0627\u0644\u0629 \u062A\u062C\u0632\u0626\u0629 \u0636\u0639\u064A\u0641\u0629 (MD5/SHA1)", detail: "\u063A\u064A\u0631 \u0635\u0627\u0644\u062D\u0629 \u0644\u0643\u0644\u0645\u0627\u062A \u0627\u0644\u0645\u0631\u0648\u0631 \u0623\u0648 \u0627\u0644\u062A\u0648\u0642\u064A\u0639\u0627\u062A.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 bcrypt/argon2 \u0644\u0643\u0644\u0645\u0627\u062A \u0627\u0644\u0645\u0631\u0648\u0631 \u0648 SHA-256+ \u0644\u0644\u062A\u0648\u0642\u064A\u0639." },
  { id: "py-eval", langs: ["py"], severity: "high", re: /\b(?:eval|exec)\s*\(/g, title: "eval/exec \u0641\u064A \u0628\u0627\u064A\u062B\u0648\u0646", detail: "\u062A\u0646\u0641\u064A\u0630 \u0643\u0648\u062F \u0645\u0646 \u0646\u0635\u060C \u062E\u0637\u064A\u0631 \u0645\u0639 \u0623\u064A \u0645\u062F\u062E\u0644 \u062E\u0627\u0631\u062C\u064A.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 ast.literal_eval \u0623\u0648 \u0645\u0646\u0637\u0642 \u0635\u0631\u064A\u062D." },
  { id: "py-pickle", langs: ["py"], severity: "high", re: /\bpickle\.loads?\s*\(/g, title: "\u062A\u062D\u0645\u064A\u0644 pickle \u063A\u064A\u0631 \u0645\u0648\u062B\u0648\u0642", detail: "pickle \u064A\u0646\u0641\u0651\u0630 \u0643\u0648\u062F\u064B\u0627 \u0639\u0646\u062F \u0627\u0644\u062A\u062D\u0645\u064A\u0644.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 JSON \u0623\u0648 \u062A\u0646\u0633\u064A\u0642\u064B\u0627 \u0622\u0645\u0646\u064B\u0627 \u0644\u0644\u0628\u064A\u0627\u0646\u0627\u062A \u0627\u0644\u062E\u0627\u0631\u062C\u064A\u0629." },
  { id: "py-os-system", langs: ["py"], severity: "high", re: /\bos\.(?:system|popen)\s*\(/g, title: "\u062A\u0646\u0641\u064A\u0630 \u0623\u0648\u0627\u0645\u0631 \u0639\u0628\u0631 os.system", detail: "\u0642\u0627\u0628\u0644 \u0644\u0640Command Injection.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 subprocess.run \u0645\u0639 \u0642\u0627\u0626\u0645\u0629 \u0648\u0633\u0627\u0626\u0637 \u0648 shell=False." },
  { id: "py-subprocess-shell", langs: ["py"], severity: "high", re: /subprocess\.\w+\([^)]*shell\s*=\s*True/g, title: "subprocess \u0645\u0639 shell=True", detail: "\u062A\u0645\u0631\u064A\u0631 \u0646\u0635 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645 \u0625\u0644\u0649 \u0627\u0644\u0635\u062F\u0641\u0629.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 shell=False \u0648\u0642\u0627\u0626\u0645\u0629 \u0648\u0633\u0627\u0626\u0637." },
  { id: "py-sql-fstring", langs: ["py"], severity: "high", re: /(?:execute|executemany)\s*\(\s*f?["'][^"']*(?:\{|\+)/g, title: "SQL \u0645\u0628\u0646\u064A \u0628\u0640f-string", detail: "SQL Injection \u0645\u0628\u0627\u0634\u0631.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 \u0645\u0639\u0627\u0645\u0644\u0627\u062A \u0627\u0644\u0627\u0633\u062A\u0639\u0644\u0627\u0645 (%s / :name)." },
  { id: "py-debug", langs: ["py"], severity: "medium", re: /\bdebug\s*=\s*True\b/g, title: "\u0648\u0636\u0639 \u0627\u0644\u062A\u0635\u062D\u064A\u062D \u0645\u0641\u0639\u0651\u0644", detail: "\u0641\u064A Flask/Django \u064A\u0641\u062A\u062D \u062A\u0639\u0631\u0651\u0636\u064B\u0627 \u0644\u062A\u0646\u0641\u064A\u0630 \u0643\u0648\u062F \u0648\u062A\u0633\u0631\u064A\u0628 \u062A\u0641\u0627\u0635\u064A\u0644.", fix: "\u0627\u062C\u0639\u0644 debug=False \u0641\u064A \u0627\u0644\u0625\u0646\u062A\u0627\u062C." },
  { id: "py-yaml-load", langs: ["py"], severity: "medium", re: /yaml\.load\s*\((?![^)]*Loader)/g, title: "yaml.load \u0628\u062F\u0648\u0646 Loader \u0622\u0645\u0646", detail: "\u064A\u0645\u0643\u0646 \u0623\u0646 \u064A\u0646\u0641\u0651\u0630 \u0643\u0627\u0626\u0646\u0627\u062A.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 yaml.safe_load." },
  { id: "java-sql-concat", langs: ["java"], severity: "high", re: /createStatement\s*\(\s*\)|executeQuery\s*\(\s*"[^"]*"\s*\+/g, title: "Statement \u0645\u0639 \u062F\u0645\u062C \u0646\u0635", detail: "SQL Injection.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 PreparedStatement \u0645\u0639 ?." },
  { id: "java-random", langs: ["java"], severity: "low", re: /new\s+Random\s*\(/g, title: "Random \u063A\u064A\u0631 \u0622\u0645\u0646 \u0644\u0644\u062A\u0634\u0641\u064A\u0631", detail: "\u0642\u0627\u0628\u0644 \u0644\u0644\u062A\u0646\u0628\u0624.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 SecureRandom \u0644\u0644\u062A\u0648\u0643\u0646\u0627\u062A \u0648\u0627\u0644\u0623\u0633\u0631\u0627\u0631." },
  { id: "java-runtime-exec", langs: ["java"], severity: "high", re: /Runtime\.getRuntime\(\)\.exec\s*\(/g, title: "Runtime.exec", detail: "\u062A\u0646\u0641\u064A\u0630 \u0623\u0648\u0627\u0645\u0631 \u0646\u0638\u0627\u0645 \u0642\u0627\u0628\u0644 \u0644\u0644\u062D\u0642\u0646.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 ProcessBuilder \u0628\u0642\u0627\u0626\u0645\u0629 \u0648\u0633\u0627\u0626\u0637 \u062B\u0627\u0628\u062A\u0629." },
  { id: "java-trust-all", langs: ["java"], severity: "high", re: /TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER/g, title: "\u0642\u0628\u0648\u0644 \u0643\u0644 \u0627\u0644\u0634\u0647\u0627\u062F\u0627\u062A", detail: "\u064A\u0644\u063A\u064A \u062D\u0645\u0627\u064A\u0629 TLS.", fix: "\u0627\u062D\u0630\u0641 \u0623\u064A TrustManager \u0645\u062E\u0635\u0635 \u064A\u0642\u0628\u0644 \u0627\u0644\u0643\u0644." },
  { id: "cpp-gets", langs: ["cpp"], severity: "high", re: /\bgets\s*\(/g, title: "\u0627\u0633\u062A\u062E\u062F\u0627\u0645 gets()", detail: "\u062A\u062C\u0627\u0648\u0632 \u0645\u062E\u0632\u0646 \u0645\u0624\u0643\u062F (buffer overflow).", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 fgets \u0623\u0648 std::getline \u0628\u062D\u062F\u0648\u062F \u0648\u0627\u0636\u062D\u0629." },
  { id: "cpp-strcpy", langs: ["cpp"], severity: "medium", re: /\bstrcpy\s*\(/g, title: "strcpy \u0628\u062F\u0648\u0646 \u062D\u062F\u0648\u062F", detail: "\u0642\u062F \u064A\u0633\u0628\u0628 \u062A\u062C\u0627\u0648\u0632 \u0645\u062E\u0632\u0646.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 strncpy \u0623\u0648 std::string." },
  { id: "cpp-sprintf", langs: ["cpp"], severity: "medium", re: /\bsprintf\s*\(/g, title: "sprintf \u0628\u062F\u0648\u0646 \u062D\u062F\u0648\u062F", detail: "\u0642\u062F \u064A\u0633\u0628\u0628 \u062A\u062C\u0627\u0648\u0632 \u0645\u062E\u0632\u0646.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 snprintf \u0628\u062D\u062C\u0645 \u0645\u062D\u062F\u062F." },
  { id: "cpp-system", langs: ["cpp"], severity: "high", re: /\bsystem\s*\(/g, title: "system() \u0644\u062A\u0646\u0641\u064A\u0630 \u0623\u0648\u0627\u0645\u0631", detail: "Command Injection.", fix: "\u0627\u0633\u062A\u062E\u062F\u0645 execve \u0628\u0642\u0627\u0626\u0645\u0629 \u0648\u0633\u0627\u0626\u0637 \u062B\u0627\u0628\u062A\u0629." },
  { id: "php-eval", langs: ["php"], severity: "high", re: /\b(?:eval|system|shell_exec|passthru)\s*\(/g, title: "\u062A\u0646\u0641\u064A\u0630 \u0643\u0648\u062F/\u0623\u0648\u0627\u0645\u0631 \u0641\u064A PHP", detail: "\u062E\u0637\u0631 \u062A\u0646\u0641\u064A\u0630 \u0639\u0646 \u0628\u0639\u062F.", fix: "\u062A\u062C\u0646\u0651\u0628 \u0647\u0630\u0647 \u0627\u0644\u062F\u0648\u0627\u0644 \u062A\u0645\u0627\u0645\u064B\u0627 \u0641\u064A \u0645\u0633\u0627\u0631\u0627\u062A \u0627\u0644\u0625\u062F\u062E\u0627\u0644." },
  { id: "sql-grant-all", langs: ["sql"], severity: "medium", re: /GRANT\s+ALL\s+PRIVILEGES/gi, title: "\u0645\u0646\u062D \u0643\u0644 \u0627\u0644\u0635\u0644\u0627\u062D\u064A\u0627\u062A", detail: "\u0645\u0628\u062F\u0623 \u0623\u0642\u0644 \u0635\u0644\u0627\u062D\u064A\u0629 \u0645\u0643\u0633\u0648\u0631.", fix: "\u0627\u0645\u0646\u062D \u0627\u0644\u0635\u0644\u0627\u062D\u064A\u0627\u062A \u0627\u0644\u0644\u0627\u0632\u0645\u0629 \u0641\u0642\u0637." },
  { id: "sql-drop", langs: ["sql"], severity: "low", re: /\bDROP\s+TABLE\b/gi, title: "\u0623\u0645\u0631 DROP TABLE", detail: "\u062D\u0630\u0641 \u0643\u0627\u0645\u0644 \u0644\u0644\u0628\u064A\u0627\u0646\u0627\u062A \u0625\u0646 \u0646\u064F\u0641\u0651\u0630 \u0628\u0627\u0644\u062E\u0637\u0623.", fix: "\u0627\u062D\u062A\u0641\u0638 \u0628\u0646\u0633\u062E \u0627\u062D\u062A\u064A\u0627\u0637\u064A\u0629 \u0648\u0631\u0627\u062C\u0639 \u0627\u0644\u0633\u0643\u0631\u0628\u062A \u0642\u0628\u0644 \u0627\u0644\u062A\u0634\u063A\u064A\u0644." }
];
var SECRET_PATTERNS = [
  { id: "secret-aws", severity: "critical", re: /AKIA[0-9A-Z]{16}/g, title: "\u0645\u0641\u062A\u0627\u062D AWS \u0638\u0627\u0647\u0631 \u0641\u064A \u0627\u0644\u0643\u0648\u062F" },
  { id: "secret-google", severity: "critical", re: /AIza[0-9A-Za-z\-_]{35}/g, title: "\u0645\u0641\u062A\u0627\u062D Google API \u0638\u0627\u0647\u0631 \u0641\u064A \u0627\u0644\u0643\u0648\u062F" },
  { id: "secret-openai", severity: "critical", re: /sk-[A-Za-z0-9]{20,}/g, title: "\u0645\u0641\u062A\u0627\u062D OpenAI/Groq \u0638\u0627\u0647\u0631 \u0641\u064A \u0627\u0644\u0643\u0648\u062F" },
  { id: "secret-private-key", severity: "critical", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, title: "\u0645\u0641\u062A\u0627\u062D \u062E\u0627\u0635 \u0645\u0636\u0645\u0651\u0646" },
  { id: "secret-github", severity: "critical", re: /gh[pousr]_[A-Za-z0-9]{30,}/g, title: "\u062A\u0648\u0643\u0646 GitHub \u0638\u0627\u0647\u0631" },
  { id: "secret-slack", severity: "critical", re: /xox[baprs]-[A-Za-z0-9-]{10,}/g, title: "\u062A\u0648\u0643\u0646 Slack \u0638\u0627\u0647\u0631" },
  { id: "secret-jwt", severity: "high", re: /eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/g, title: "JWT \u0645\u0636\u0645\u0651\u0646 \u0641\u064A \u0627\u0644\u0643\u0648\u062F" },
  { id: "secret-generic", severity: "high", re: /(?:api[_-]?key|apikey|secret|password|passwd|token)\s*[:=]\s*['"][^'"\s]{12,}['"]/gi, title: "\u0642\u064A\u0645\u0629 \u0633\u0631\u064A\u0629 \u0645\u0643\u062A\u0648\u0628\u0629 \u0641\u064A \u0627\u0644\u0643\u0648\u062F" }
];
function lineOf(content, index) {
  return content.slice(0, index).split("\n").length;
}
function scanCode(files) {
  const findings = [];
  const evidence = { files: [], total_bytes: 0 };
  for (const file of files) {
    const name = file.name;
    const content = String(file.content || "");
    evidence.total_bytes += Buffer.byteLength(content);
    evidence.files.push({ name, bytes: Buffer.byteLength(content), lang: langOf(name) });
    const lang = langOf(name);
    if (!lang) continue;
    for (const rule of RULES) {
      if (!rule.langs.includes(lang)) continue;
      rule.re.lastIndex = 0;
      let m;
      let hits = 0;
      while ((m = rule.re.exec(content)) && hits < 5) {
        hits += 1;
        const line = lineOf(content, m.index);
        findings.push(finding(rule.id, rule.severity, rule.title, rule.detail, rule.fix, {
          file: name,
          line,
          snippet: content.split("\n")[line - 1]?.trim().slice(0, 160) || ""
        }));
      }
    }
    for (const sp of SECRET_PATTERNS) {
      sp.re.lastIndex = 0;
      let m;
      let hits = 0;
      while ((m = sp.re.exec(content)) && hits < 3) {
        hits += 1;
        const line = lineOf(content, m.index);
        findings.push(finding(sp.id, sp.severity, sp.title, "\u0627\u0644\u0623\u0633\u0631\u0627\u0631 \u062F\u0627\u062E\u0644 \u0627\u0644\u0643\u0648\u062F \u062A\u0646\u062A\u0642\u0644 \u0645\u0639 \u0627\u0644\u0645\u0633\u062A\u0648\u062F\u0639 \u0648\u0627\u0644\u0646\u0633\u062E \u0627\u0644\u0627\u062D\u062A\u064A\u0627\u0637\u064A\u0629.", "\u0627\u0646\u0642\u0644 \u0627\u0644\u0633\u0631 \u0625\u0644\u0649 \u0645\u062A\u063A\u064A\u0631\u0627\u062A \u0628\u064A\u0626\u0629 \u0623\u0648 \u062E\u062F\u0645\u0629 \u0623\u0633\u0631\u0627\u0631\u060C \u0648\u0623\u0628\u0637\u0644 \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0627\u0644\u0645\u0633\u0631\u0651\u0628 \u0641\u0648\u0631\u064B\u0627.", {
          file: name,
          line,
          snippet: content.split("\n")[line - 1]?.trim().slice(0, 120).replace(m[0], "[REDACTED]") || ""
        }));
      }
    }
  }
  const score = scoreFindings(findings);
  return { kind: "code", target: `${files.length} file(s)`, score, grade: grade(score), counts: summarize(findings), findings, evidence };
}

// src/security/apk.js
import JSZip from "jszip";
var ANDROID_NS = "http://schemas.android.com/apk/res/android";
var ATTR_RES_NAMES = {
  16842755: "name",
  16842758: "permission",
  16842768: "exported",
  16842767: "debuggable",
  16842764: "enabled",
  16843276: "minSdkVersion",
  16843291: "versionCode",
  16843292: "versionName",
  16843376: "targetSdkVersion",
  16843392: "allowBackup",
  16844012: "usesCleartextTraffic",
  16844071: "networkSecurityConfig",
  16842763: "protectionLevel",
  16842783: "grantUriPermissions",
  16843294: "launchMode",
  16842782: "authorities"
};
var DANGEROUS_PERMISSIONS = [
  "android.permission.SEND_SMS",
  "android.permission.READ_SMS",
  "android.permission.RECEIVE_SMS",
  "android.permission.READ_CONTACTS",
  "android.permission.WRITE_CONTACTS",
  "android.permission.CALL_PHONE",
  "android.permission.READ_CALL_LOG",
  "android.permission.RECORD_AUDIO",
  "android.permission.CAMERA",
  "android.permission.ACCESS_FINE_LOCATION",
  "android.permission.ACCESS_BACKGROUND_LOCATION",
  "android.permission.READ_EXTERNAL_STORAGE",
  "android.permission.WRITE_EXTERNAL_STORAGE",
  "android.permission.MANAGE_EXTERNAL_STORAGE",
  "android.permission.SYSTEM_ALERT_WINDOW",
  "android.permission.BIND_ACCESSIBILITY_SERVICE",
  "android.permission.REQUEST_INSTALL_PACKAGES",
  "android.permission.QUERY_ALL_PACKAGES",
  "android.permission.READ_PHONE_STATE"
];
function readStringPool(buf, start, chunkSize) {
  const stringCount = buf.readUInt32LE(start + 8);
  const flags = buf.readUInt32LE(start + 16);
  const stringsStart = buf.readUInt32LE(start + 20);
  const utf8 = (flags & 256) !== 0;
  const offsets = [];
  for (let i = 0; i < stringCount; i += 1) offsets.push(buf.readUInt32LE(start + 28 + i * 4));
  const strings = [];
  for (const off of offsets) {
    const p = start + stringsStart + off;
    try {
      if (utf8) {
        let q = p;
        let len = buf[q];
        q += 1;
        if (len & 128) {
          len = (len & 127) << 8 | buf[q];
          q += 1;
        }
        let len2 = buf[q];
        q += 1;
        if (len2 & 128) {
          len2 = (len2 & 127) << 8 | buf[q];
          q += 1;
        }
        strings.push(buf.slice(q, q + len2).toString("utf8"));
      } else {
        let q = p;
        let len = buf.readUInt16LE(q);
        q += 2;
        if (len & 32768) {
          len = (len & 32767) << 16 | buf.readUInt16LE(q);
          q += 2;
        }
        strings.push(buf.slice(q, q + len * 2).toString("utf16le"));
      }
    } catch {
      strings.push("");
    }
  }
  return strings;
}
function parseAxml(buf) {
  if (buf.length < 8 || buf.readUInt16LE(0) !== 3) throw new Error("not-axml");
  const total = buf.readUInt32LE(4);
  let offset = buf.readUInt16LE(2);
  let strings = [];
  let resMap = [];
  const stack = [];
  const root = { name: "#root", attrs: {}, children: [] };
  stack.push(root);
  while (offset + 8 <= Math.min(total, buf.length)) {
    const type = buf.readUInt16LE(offset);
    const headerSize = buf.readUInt16LE(offset + 2);
    const size = buf.readUInt32LE(offset + 4);
    if (size <= 0) break;
    if (type === 1) {
      strings = readStringPool(buf, offset, size);
    } else if (type === 384) {
      const count = (size - headerSize) / 4;
      resMap = [];
      for (let i = 0; i < count; i += 1) resMap.push(buf.readUInt32LE(offset + headerSize + i * 4));
    } else if (type === 258) {
      const nameIdx = buf.readUInt32LE(offset + 20);
      const attrStart = buf.readUInt16LE(offset + 24);
      const attrSize = buf.readUInt16LE(offset + 26);
      const attrCount = buf.readUInt16LE(offset + 28);
      const el = { name: strings[nameIdx] || "unknown", attrs: {}, children: [] };
      for (let i = 0; i < attrCount; i += 1) {
        const aOff = offset + headerSize + attrStart + i * attrSize;
        if (aOff + 20 > buf.length) break;
        const nsIdx = buf.readUInt32LE(aOff);
        const nameIdxA = buf.readUInt32LE(aOff + 4);
        const rawIdx = buf.readInt32LE(aOff + 8);
        const dataType = buf[aOff + 15];
        const data = buf.readUInt32LE(aOff + 16);
        let attrName = strings[nameIdxA] || "";
        if (!attrName && nameIdxA > 0 && resMap[nameIdxA - 1]) attrName = ATTR_RES_NAMES[resMap[nameIdxA - 1]] || `0x${resMap[nameIdxA - 1].toString(16)}`;
        const ns = strings[nsIdx] || "";
        let value;
        if (rawIdx >= 0 && strings[rawIdx] !== void 0) value = strings[rawIdx];
        else if (dataType === 3) value = strings[data] ?? "";
        else if (dataType === 18) value = data !== 0;
        else if (dataType === 17) value = `0x${data.toString(16)}`;
        else if (dataType === 1) value = `@0x${data.toString(16)}`;
        else if (dataType === 16) value = data;
        else if (dataType === 0) value = null;
        else value = data;
        const key = ns === ANDROID_NS ? `android:${attrName}` : attrName;
        el.attrs[key] = value;
      }
      stack[stack.length - 1].children.push(el);
      stack.push(el);
    } else if (type === 259) {
      if (stack.length > 1) stack.pop();
    }
    offset += size;
  }
  return root;
}
function collect(node, name, out = []) {
  if (node.name === name) out.push(node);
  for (const child of node.children) collect(child, name, out);
  return out;
}
function extractStrings(buf) {
  const text = buf.toString("latin1");
  const out = /* @__PURE__ */ new Set();
  const re = /[\x20-\x7e]{8,200}/g;
  let m;
  while (m = re.exec(text)) {
    const s = m[0];
    if (/^(https?:\/\/|wss?:\/\/)/i.test(s) || /(?:api[_-]?key|secret|password|token|bearer )/i.test(s)) out.add(s);
    if (out.size > 400) break;
  }
  return [...out];
}
async function analyzeApk(buffer, { authorizedBy = null, filename = "app.apk" } = {}) {
  let zip;
  try {
    zip = await JSZip.loadAsync(buffer);
  } catch {
    throw Object.assign(new Error("invalid_apk"), { code: "invalid_apk" });
  }
  const findings = [];
  const evidence = { filename, size: buffer.length, authorized_by: authorizedBy };
  const manifestFile = zip.file("AndroidManifest.xml");
  if (!manifestFile) throw Object.assign(new Error("invalid_apk"), { code: "invalid_apk" });
  const manifestBuf = Buffer.from(await manifestFile.async("uint8array"));
  const tree = parseAxml(manifestBuf);
  const manifest = collect(tree, "manifest")[0];
  if (!manifest) throw Object.assign(new Error("invalid_apk"), { code: "invalid_apk" });
  const app = collect(tree, "application")[0] || { attrs: {}, children: [] };
  const permissions = collect(tree, "uses-permission").map((p) => p.attrs["android:name"]).filter(Boolean);
  const components = ["activity", "service", "receiver", "provider"].flatMap(
    (tag) => collect(tree, tag).map((c) => ({ tag, name: c.attrs["android:name"] || "", exported: c.attrs["android:exported"], permission: c.attrs["android:permission"] || null, authorities: c.attrs["android:authorities"] || null, node: c }))
  );
  evidence.package = manifest.attrs["package"] || null;
  evidence.versionName = manifest.attrs["android:versionName"] ?? null;
  evidence.versionCode = manifest.attrs["android:versionCode"] ?? null;
  evidence.minSdk = manifest.attrs["android:minSdkVersion"] ?? null;
  evidence.targetSdk = manifest.attrs["android:targetSdkVersion"] ?? null;
  evidence.permissions = permissions;
  evidence.components = components.map((c) => ({ tag: c.tag, name: c.name, exported: c.exported, permission: c.permission }));
  evidence.dex_files = Object.keys(zip.files).filter((n) => /^classes\d*\.dex$/.test(n));
  evidence.native_libs = Object.keys(zip.files).filter((n) => n.startsWith("lib/")).slice(0, 20);
  evidence.has_network_security_config = Boolean(app.attrs["android:networkSecurityConfig"]);
  if (String(app.attrs["android:debuggable"]) === "true") {
    findings.push(finding("apk-debuggable", "critical", "\u0627\u0644\u062A\u0637\u0628\u064A\u0642 \u0642\u0627\u0628\u0644 \u0644\u0644\u062A\u0635\u062D\u064A\u062D (debuggable=true)", "\u064A\u0645\u0643\u0646 \u0631\u0628\u0637 \u0645\u0635\u062D\u062D \u0648\u062A\u0646\u0641\u064A\u0630 \u0643\u0648\u062F \u062F\u0627\u062E\u0644 \u0627\u0644\u0639\u0645\u0644\u064A\u0629 \u0639\u0644\u0649 \u0623\u064A \u062C\u0647\u0627\u0632.", "\u0623\u0632\u0644 debuggable \u0645\u0646 \u0625\u0635\u062F\u0627\u0631 \u0627\u0644\u0625\u0646\u062A\u0627\u062C (release build)."));
  }
  if (String(app.attrs["android:allowBackup"]) !== "false") {
    findings.push(finding("apk-allow-backup", "medium", "\u0627\u0644\u0646\u0633\u062E \u0627\u0644\u0627\u062D\u062A\u064A\u0627\u0637\u064A \u0645\u0633\u0645\u0648\u062D (allowBackup)", "\u064A\u0645\u0643\u0646 \u0633\u062D\u0628 \u0628\u064A\u0627\u0646\u0627\u062A \u0627\u0644\u062A\u0637\u0628\u064A\u0642 \u0639\u0628\u0631 adb backup \u0639\u0644\u0649 \u0623\u062C\u0647\u0632\u0629 \u0642\u062F\u064A\u0645\u0629 \u0623\u0648 \u0646\u0633\u062E \u0627\u062D\u062A\u064A\u0627\u0637\u064A \u0633\u062D\u0627\u0628\u064A.", '\u0627\u062C\u0639\u0644 android:allowBackup="false" \u0623\u0648 \u0642\u064A\u0651\u062F \u0627\u0644\u0642\u0648\u0627\u0639\u062F \u0641\u064A backup rules.'));
  }
  const cleartext = app.attrs["android:usesCleartextTraffic"];
  if (String(cleartext) === "true") {
    findings.push(finding("apk-cleartext", "high", "\u0627\u0644\u0633\u0645\u0627\u062D \u0628\u062A\u0631\u0627\u0641\u064A\u0643 \u063A\u064A\u0631 \u0645\u0634\u0641\u0651\u0631 (usesCleartextTraffic=true)", "\u0623\u064A \u0627\u062A\u0635\u0627\u0644 HTTP \u064A\u0639\u0645\u0644 \u0648\u064A\u0645\u0643\u0646 \u0627\u0639\u062A\u0631\u0627\u0636\u0647.", "\u0627\u062C\u0639\u0644\u0647\u0627 false \u0648\u0627\u0633\u062A\u062E\u062F\u0645 HTTPS \u0641\u0642\u0637 \u0645\u0639 networkSecurityConfig."));
  }
  const targetSdk = Number(manifest.attrs["android:targetSdkVersion"] || 0);
  if (targetSdk && targetSdk < 31) {
    findings.push(finding("apk-target-sdk", "medium", "targetSdk \u0645\u0646\u062E\u0641\u0636", `targetSdkVersion = ${targetSdk}. \u0627\u0644\u0645\u062A\u0627\u062C\u0631 \u062A\u0631\u0641\u0636 \u0623\u0642\u0644 \u0645\u0646 34 \u062D\u0627\u0644\u064A\u064B\u0627\u060C \u0648\u0627\u0644\u062D\u0645\u0627\u064A\u0629 \u0627\u0644\u062D\u062F\u064A\u062B\u0629 \u0644\u0627 \u062A\u064F\u0637\u0628\u0651\u0642.`, "\u0627\u0631\u0641\u0639 targetSdkVersion \u0625\u0644\u0649 34 \u0623\u0648 \u0623\u062D\u062F\u062B."));
  }
  if (!app.attrs["android:networkSecurityConfig"]) {
    findings.push(finding("apk-no-nsc", "low", "\u0644\u0627 \u064A\u0648\u062C\u062F networkSecurityConfig", "\u0628\u062F\u0648\u0646 \u0633\u064A\u0627\u0633\u0629 \u0634\u0628\u0643\u0629 \u0635\u0631\u064A\u062D\u0629 \u064A\u0633\u0647\u0644 \u0627\u0644\u0633\u0645\u0627\u062D \u0628\u0640HTTP \u0628\u0627\u0644\u062E\u0637\u0623.", "\u0623\u0636\u0641 res/xml/network_security_config.xml \u064A\u0645\u0646\u0639 cleartext."));
  }
  for (const comp of components) {
    const exported = String(comp.exported) === "true";
    const hasIntentFilter = collect(comp.node, "intent-filter").length > 0;
    if (exported && !comp.permission) {
      findings.push(finding(`apk-exported-${comp.name}`, comp.tag === "provider" ? "high" : "medium", `\u0645\u0643\u0648\u0651\u0646 \u0645\u064F\u0635\u062F\u064E\u0651\u0631 \u0628\u062F\u0648\u0646 \u0635\u0644\u0627\u062D\u064A\u0629: ${comp.name}`, `${comp.tag} \u0645\u0641\u062A\u0648\u062D \u0644\u0623\u064A \u062A\u0637\u0628\u064A\u0642 \u0622\u062E\u0631 \u0639\u0644\u0649 \u0627\u0644\u062C\u0647\u0627\u0632.`, '\u0627\u062C\u0639\u0644 android:exported="false" \u0623\u0648 \u0627\u062D\u0645\u0647 \u0628\u0635\u0644\u0627\u062D\u064A\u0629 \u0645\u062E\u0635\u0635\u0629 signature.'));
    }
    if (comp.tag === "provider" && comp.authorities && /^(?!.*\$\{applicationId\})/.test(String(comp.authorities))) {
      findings.push(finding(`apk-authority-${comp.name}`, "low", "\u0645\u0632\u0648\u0651\u062F \u0645\u062D\u062A\u0648\u0649 \u0628\u0633\u0644\u0637\u0629 \u062B\u0627\u0628\u062A\u0629", `authorities = ${comp.authorities} \u0642\u062F \u064A\u062A\u0639\u0627\u0631\u0636 \u0628\u064A\u0646 \u0627\u0644\u062A\u0637\u0628\u064A\u0642\u0627\u062A.`, "\u0627\u0633\u062A\u062E\u062F\u0645 ${applicationId} \u062F\u0627\u062E\u0644 authorities."));
    }
    if (comp.tag === "activity" && hasIntentFilter && comp.exported === void 0) {
      findings.push(finding(`apk-exported-implicit-${comp.name}`, "low", "\u0646\u0634\u0627\u0637 \u0628\u0641\u0644\u062A\u0631 Intent \u0628\u062F\u0648\u0646 \u062A\u062D\u062F\u064A\u062F exported", "\u0623\u0646\u062F\u0631\u0648\u064A\u062F 12+ \u064A\u0634\u062A\u0631\u0637 \u062A\u062D\u062F\u064A\u062F android:exported \u0635\u0631\u0627\u062D\u0629\u064B.", '\u062D\u062F\u062F android:exported="true" \u0623\u0648 "false" \u0628\u0648\u0636\u0648\u062D.'));
    }
  }
  const dangerous = permissions.filter((p) => DANGEROUS_PERMISSIONS.includes(p));
  if (dangerous.length) {
    findings.push(finding("apk-dangerous-perms", dangerous.some((p) => /SMS|CONTACTS|CALL_LOG|ACCESSIBILITY|SYSTEM_ALERT/.test(p)) ? "high" : "medium", "\u0635\u0644\u0627\u062D\u064A\u0627\u062A \u062E\u0637\u0631\u0629 \u0645\u0637\u0644\u0648\u0628\u0629", `\u0627\u0644\u0635\u0644\u0627\u062D\u064A\u0627\u062A: ${dangerous.join(", ")}`, "\u0627\u062D\u0630\u0641 \u0643\u0644 \u0635\u0644\u0627\u062D\u064A\u0629 \u0644\u0627 \u064A\u062D\u062A\u0627\u062C\u0647\u0627 \u0627\u0644\u062A\u0637\u0628\u064A\u0642 \u0641\u0639\u0644\u064A\u064B\u0627\u060C \u0648\u0627\u0637\u0644\u0628\u0647\u0627 \u0648\u0642\u062A \u0627\u0644\u062D\u0627\u062C\u0629 \u0641\u0642\u0637."));
  }
  if (permissions.includes("android.permission.QUERY_ALL_PACKAGES")) {
    findings.push(finding("apk-query-all", "medium", "\u0635\u0644\u0627\u062D\u064A\u0629 QUERY_ALL_PACKAGES", "\u0627\u0644\u0627\u0637\u0644\u0627\u0639 \u0639\u0644\u0649 \u0643\u0644 \u0627\u0644\u062A\u0637\u0628\u064A\u0642\u0627\u062A \u0627\u0644\u0645\u062B\u0628\u062A\u0629 \u064A\u0643\u0634\u0641 \u0633\u0644\u0648\u0643 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645.", "\u0627\u0633\u062A\u062E\u062F\u0645 <queries> \u0628\u0639\u0646\u0627\u0635\u0631 \u0645\u062D\u062F\u062F\u0629 \u0628\u062F\u0644\u064B\u0627 \u0645\u0646\u0647\u0627."));
  }
  const dexStrings = [];
  for (const name of evidence.dex_files.slice(0, 6)) {
    const buf = Buffer.from(await zip.file(name).async("uint8array"));
    dexStrings.push(...extractStrings(buf));
  }
  evidence.dex_strings_sample = dexStrings.slice(0, 60);
  const secrets = dexStrings.filter((s) => /(?:AIza[0-9A-Za-z\-_]{35}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)/.test(s)).slice(0, 5);
  if (secrets.length) {
    findings.push(finding("apk-hardcoded-secret", "critical", "\u0645\u0641\u062A\u0627\u062D/\u0633\u0631 \u0645\u0636\u0645\u0651\u0646 \u062F\u0627\u062E\u0644 \u0627\u0644\u062A\u0637\u0628\u064A\u0642", `${secrets.length} \u0642\u064A\u0645\u0629 \u062A\u0628\u062F\u0648 \u0633\u0631\u064B\u0627 \u062F\u0627\u062E\u0644 classes.dex.`, "\u0627\u0646\u0642\u0644 \u0627\u0644\u0623\u0633\u0631\u0627\u0631 \u0625\u0644\u0649 \u0627\u0644\u062E\u0627\u062F\u0645\u060C \u0648\u0623\u0628\u0637\u0644 \u0623\u064A \u0645\u0641\u062A\u0627\u062D \u0645\u0636\u0645\u0651\u0646. \u0623\u064A APK \u064A\u0645\u0643\u0646 \u0641\u0643\u0651\u0647."));
  }
  const httpEndpoints = dexStrings.filter((s) => /^http:\/\//i.test(s) && !/^http:\/\/(?:schemas\.android\.com|www\.w3\.org|xmlpull\.org|apache\.org|json\.org)/i.test(s)).slice(0, 8);
  if (httpEndpoints.length) {
    findings.push(finding("apk-http-endpoint", "high", "\u0639\u0646\u0627\u0648\u064A\u0646 HTTP \u063A\u064A\u0631 \u0645\u0634\u0641\u0651\u0631\u0629 \u062F\u0627\u062E\u0644 \u0627\u0644\u062A\u0637\u0628\u064A\u0642", httpEndpoints.join(", "), "\u0627\u0633\u062A\u0628\u062F\u0644\u0647\u0627 \u0628\u0640HTTPS."));
  }
  const score = scoreFindings(findings);
  return {
    kind: "apk",
    target: `${evidence.package || filename} ${evidence.versionName || ""}`.trim(),
    score,
    grade: grade(score),
    counts: summarize(findings),
    findings,
    evidence
  };
}

// src/security/report.js
var SEV_LABEL = { critical: "\u062D\u0631\u062C", high: "\u0639\u0627\u0644\u064A", medium: "\u0645\u062A\u0648\u0633\u0637", low: "\u0645\u0646\u062E\u0641\u0636", info: "\u0645\u0639\u0644\u0648\u0645\u0629" };
var SEV_COLOR = { critical: "#ff2d55", high: "#ff6b35", medium: "#ffb020", low: "#3ba7ff", info: "#8a8f98" };
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
}
function buildHtmlReport(scan, user) {
  const findings = JSON.parse(scan.findings || "[]");
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const rows = findings.map(
    (f, i) => `<tr>
      <td>${i + 1}</td>
      <td><span class="sev" style="background:${SEV_COLOR[f.severity]}22;color:${SEV_COLOR[f.severity]};border-color:${SEV_COLOR[f.severity]}55">${SEV_LABEL[f.severity] || f.severity}</span></td>
      <td><strong>${esc(f.title)}</strong><div class="muted">${esc(f.detail)}</div>${f.file ? `<div class="muted">${esc(f.file)}${f.line ? `:${f.line}` : ""}</div>` : ""}${f.snippet ? `<pre>${esc(f.snippet)}</pre>` : ""}</td>
      <td>${esc(f.fix)}</td>
    </tr>`
  ).join("");
  return `<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>\u062A\u0642\u0631\u064A\u0631 \u0623\u0645\u0646\u064A \u2014 ${esc(scan.target)}</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin:0; background:#07080b; color:#e8eaed; font-family: "Segoe UI", Tahoma, system-ui, sans-serif; padding:28px; }
  .wrap { max-width: 1000px; margin: 0 auto; }
  header { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; border-bottom:1px solid #1c1f26; padding-bottom:16px; margin-bottom:20px; }
  h1 { font-size:22px; margin:0 0 6px; }
  .muted { color:#8a8f98; font-size:12.5px; line-height:1.6; }
  .score { text-align:center; background:#0e1015; border:1px solid #1c1f26; border-radius:14px; padding:14px 20px; min-width:130px; }
  .score b { display:block; font-size:34px; color:${scan.score >= 75 ? "#28d17c" : scan.score >= 50 ? "#ffb020" : "#ff2d55"}; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:10px; margin-bottom:18px; }
  .card { background:#0e1015; border:1px solid #1c1f26; border-radius:12px; padding:12px; }
  .card span { display:block; color:#8a8f98; font-size:12px; margin-bottom:6px; }
  .card b { font-size:18px; }
  table { width:100%; border-collapse:collapse; background:#0e1015; border:1px solid #1c1f26; border-radius:12px; overflow:hidden; }
  th, td { text-align:right; padding:12px; border-bottom:1px solid #1a1d24; vertical-align:top; font-size:13px; }
  th { background:#12141a; color:#aab0ba; font-weight:600; }
  .sev { border:1px solid; border-radius:999px; padding:2px 10px; font-size:12px; white-space:nowrap; }
  pre { background:#070809; border:1px solid #1c1f26; border-radius:8px; padding:8px; overflow:auto; font-size:12px; margin:8px 0 0; }
  footer { margin-top:22px; border-top:1px solid #1c1f26; padding-top:12px; }
  @media print { body { background:#fff; color:#000; } table, .card, .score { background:#fff; border-color:#ccc; } th { background:#f2f2f2; color:#000; } .muted { color:#555; } }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>DARK AI PRO \u2014 \u062A\u0642\u0631\u064A\u0631 \u0641\u062D\u0635 \u0623\u0645\u0646\u064A</h1>
      <div class="muted">\u0627\u0644\u0646\u0648\u0639: ${esc(scan.kind)} \xB7 \u0627\u0644\u0647\u062F\u0641: ${esc(scan.target)}</div>
      <div class="muted">\u0627\u0644\u062A\u0627\u0631\u064A\u062E: ${esc(scan.created_at)} \xB7 \u0635\u0627\u062D\u0628 \u0627\u0644\u062D\u0633\u0627\u0628: ${esc(user?.email || "")}</div>
      <div class="muted">\u0646\u0637\u0627\u0642 \u0627\u0644\u062A\u0635\u0631\u064A\u062D: ${esc(scan.scope_note || "\u063A\u064A\u0631 \u0645\u0633\u062C\u0644")}</div>
    </div>
    <div class="score"><span class="muted">\u0627\u0644\u062A\u0642\u064A\u064A\u0645</span><b>${scan.score ?? "-"}</b><span class="muted">\u0645\u0646 100</span></div>
  </header>
  <div class="cards">
    <div class="card"><span>\u062D\u0631\u062C</span><b style="color:#ff2d55">${counts.critical}</b></div>
    <div class="card"><span>\u0639\u0627\u0644\u064A</span><b style="color:#ff6b35">${counts.high}</b></div>
    <div class="card"><span>\u0645\u062A\u0648\u0633\u0637</span><b style="color:#ffb020">${counts.medium}</b></div>
    <div class="card"><span>\u0645\u0646\u062E\u0641\u0636</span><b style="color:#3ba7ff">${counts.low}</b></div>
    <div class="card"><span>\u0645\u0639\u0644\u0648\u0645\u0629</span><b>${counts.info}</b></div>
  </div>
  <table>
    <thead><tr><th>#</th><th>\u0627\u0644\u062E\u0637\u0648\u0631\u0629</th><th>\u0627\u0644\u0645\u0644\u0627\u062D\u0638\u0629</th><th>\u0627\u0644\u0625\u0635\u0644\u0627\u062D \u0627\u0644\u0645\u0642\u062A\u0631\u062D</th></tr></thead>
    <tbody>${rows || '<tr><td colspan="4" class="muted">\u0644\u0627 \u062A\u0648\u062C\u062F \u0645\u0644\u0627\u062D\u0638\u0627\u062A</td></tr>'}</tbody>
  </table>
  <footer class="muted">
    \u0641\u062D\u0635 \u0633\u0644\u0628\u064A (\u0628\u062F\u0648\u0646 \u0627\u0633\u062A\u063A\u0644\u0627\u0644 \u062B\u063A\u0631\u0627\u062A) \u0639\u0644\u0649 \u0623\u0635\u0648\u0644 \u064A\u0635\u0631\u0651\u062D \u0628\u0647\u0627 \u0635\u0627\u062D\u0628 \u0627\u0644\u062D\u0633\u0627\u0628. \u0627\u0644\u0646\u062A\u0627\u0626\u062C \u0627\u0633\u062A\u0631\u0634\u0627\u062F\u064A\u0629 \u0648\u0644\u0627 \u062A\u063A\u0646\u064A \u0639\u0646 \u0645\u0631\u0627\u062C\u0639\u0629 \u0628\u0634\u0631\u064A\u0629.
    <br>\u062A\u0645 \u0625\u0646\u0634\u0627\u0621 \u0647\u0630\u0627 \u0627\u0644\u062A\u0642\u0631\u064A\u0631 \u0628\u0648\u0627\u0633\u0637\u0629 DARK AI PRO.
  </footer>
</div>
</body>
</html>`;
}
function buildMarkdownReport(scan) {
  const findings = JSON.parse(scan.findings || "[]");
  const lines = [
    `# DARK AI PRO \u2014 \u062A\u0642\u0631\u064A\u0631 \u0641\u062D\u0635 (${scan.kind})`,
    "",
    `- \u0627\u0644\u0647\u062F\u0641: ${scan.target}`,
    `- \u0627\u0644\u062A\u0627\u0631\u064A\u062E: ${scan.created_at}`,
    `- \u0627\u0644\u062A\u0642\u064A\u064A\u0645: ${scan.score}/100`,
    `- \u0646\u0637\u0627\u0642 \u0627\u0644\u062A\u0635\u0631\u064A\u062D: ${scan.scope_note || "\u063A\u064A\u0631 \u0645\u0633\u062C\u0644"}`,
    "",
    "## \u0627\u0644\u0645\u0644\u0627\u062D\u0638\u0627\u062A",
    ""
  ];
  if (!findings.length) lines.push("\u0644\u0627 \u062A\u0648\u062C\u062F \u0645\u0644\u0627\u062D\u0638\u0627\u062A.");
  findings.forEach((f, i) => {
    lines.push(`### ${i + 1}. [${f.severity}] ${f.title}`);
    lines.push(`${f.detail}`);
    if (f.file) lines.push(`- \u0627\u0644\u0645\u0644\u0641: ${f.file}${f.line ? `:${f.line}` : ""}`);
    if (f.snippet) lines.push("```\n" + f.snippet + "\n```");
    lines.push(`- \u0627\u0644\u0625\u0635\u0644\u0627\u062D: ${f.fix}`);
    lines.push("");
  });
  return lines.join("\n");
}

// src/programming/generators.js
import JSZip2 from "jszip";
var slug = (name) => String(name || "project").trim().toLowerCase().replace(/[^a-z0-9\u0600-\u06FF]+/g, "-").replace(/^-|-$/g, "") || "project";
var safeName = (name) => String(name || "Project").trim().slice(0, 60) || "Project";
function pkgName(name) {
  return `com.example.${slug(name).replace(/[^a-z0-9]/g, "") || "app"}`;
}
function websiteFiles(spec) {
  const name = safeName(spec.name);
  const desc = spec.description || "\u0645\u0648\u0642\u0639 \u0627\u062D\u062A\u0631\u0627\u0641\u064A \u0633\u0631\u064A\u0639 \u0648\u0645\u062A\u062C\u0627\u0648\u0628";
  const features = (spec.features || []).filter(Boolean);
  return {
    "index.html": `<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${name}</title>
<meta name="description" content="${desc}">
<link rel="stylesheet" href="styles.css">
</head>
<body>
<header class="nav">
  <strong class="brand">${name}</strong>
  <nav>
    <a href="#features">\u0627\u0644\u0645\u0632\u0627\u064A\u0627</a>
    <a href="#contact">\u062A\u0648\u0627\u0635\u0644</a>
  </nav>
</header>
<main>
  <section class="hero">
    <h1>${name}</h1>
    <p>${desc}</p>
    <a class="cta" href="#contact">\u0627\u0628\u062F\u0623 \u0627\u0644\u0622\u0646</a>
  </section>
  <section id="features" class="features">
    ${features.length ? features.map((f) => `<article class="card"><h3>${f}</h3><p>\u062A\u0641\u0627\u0635\u064A\u0644 ${f} \u062A\u0638\u0647\u0631 \u0647\u0646\u0627.</p></article>`).join("\n    ") : '<article class="card"><h3>\u0633\u0631\u064A\u0639</h3><p>\u0635\u0641\u062D\u0629 \u062E\u0641\u064A\u0641\u0629 \u062A\u0639\u0645\u0644 \u0639\u0644\u0649 \u0623\u064A \u062C\u0647\u0627\u0632.</p></article>'}
  </section>
  <section id="contact" class="contact">
    <h2>\u062A\u0648\u0627\u0635\u0644 \u0645\u0639\u0646\u0627</h2>
    <form onsubmit="event.preventDefault(); alert('\u062A\u0645 \u0627\u0644\u0625\u0631\u0633\u0627\u0644 (\u0627\u0631\u0628\u0637\u0647 \u0628\u062E\u0627\u062F\u0645\u0643)');">
      <input placeholder="\u0627\u0644\u0627\u0633\u0645" required>
      <input type="email" placeholder="\u0627\u0644\u0628\u0631\u064A\u062F" required>
      <textarea placeholder="\u0631\u0633\u0627\u0644\u062A\u0643" rows="4"></textarea>
      <button type="submit">\u0625\u0631\u0633\u0627\u0644</button>
    </form>
  </section>
</main>
<footer>\xA9 ${(/* @__PURE__ */ new Date()).getFullYear()} ${name}</footer>
<script src="script.js"></script>
</body>
</html>`,
    "styles.css": `:root{color-scheme:dark;--bg:#07080b;--card:#0e1015;--line:#1c1f26;--text:#e8eaed;--muted:#8a8f98;--accent:#ff2d55}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:"Segoe UI",Tahoma,system-ui,sans-serif;line-height:1.7}
.nav{display:flex;justify-content:space-between;align-items:center;padding:18px 24px;border-bottom:1px solid var(--line)}
.brand{color:var(--accent);letter-spacing:.5px}
.nav a{color:var(--muted);margin-inline-start:16px;text-decoration:none;font-size:14px}
.hero{padding:80px 24px;text-align:center;background:radial-gradient(circle at 50% -20%,#ff2d5522,transparent 60%)}
.hero h1{font-size:40px;margin:0 0 12px}.hero p{color:var(--muted);max-width:620px;margin:0 auto 26px}
.cta{display:inline-block;background:var(--accent);color:#fff;padding:12px 26px;border-radius:10px;text-decoration:none;font-weight:600}
.features{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;padding:24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px}
.card h3{margin:0 0 8px;font-size:17px}.card p{color:var(--muted);margin:0;font-size:14px}
.contact{padding:24px;max-width:640px;margin:0 auto}
.contact form{display:grid;gap:10px}
input,textarea{background:#0b0d12;border:1px solid var(--line);border-radius:10px;padding:12px;color:var(--text);font:inherit}
button{background:var(--accent);color:#fff;border:0;border-radius:10px;padding:12px;font:inherit;font-weight:600;cursor:pointer}
footer{text-align:center;color:var(--muted);padding:30px;font-size:13px;border-top:1px solid var(--line);margin-top:30px}`,
    "script.js": `// \u062A\u0646\u0642\u0651\u0644 \u0633\u0644\u0633 \u0628\u064A\u0646 \u0627\u0644\u0623\u0642\u0633\u0627\u0645
document.querySelectorAll('a[href^="#"]').forEach((a) => {
  a.addEventListener('click', (e) => {
    const target = document.querySelector(a.getAttribute('href'));
    if (target) {
      e.preventDefault();
      target.scrollIntoView({ behavior: 'smooth' });
    }
  });
});`,
    "README.md": `# ${name}

${desc}

## \u0627\u0644\u062A\u0634\u063A\u064A\u0644
\u0627\u0641\u062A\u062D index.html \u0641\u064A \u0627\u0644\u0645\u062A\u0635\u0641\u062D \u0645\u0628\u0627\u0634\u0631\u0629\u060C \u0623\u0648:
\`\`\`bash
python3 -m http.server 8080
\`\`\`

## \u0627\u0644\u0646\u0634\u0631
\u0627\u0631\u0641\u0639 \u0627\u0644\u0645\u0644\u0641\u0627\u062A \u0625\u0644\u0649 \u0623\u064A \u0627\u0633\u062A\u0636\u0627\u0641\u0629 \u062B\u0627\u0628\u062A\u0629 (GitHub Pages, Netlify, Render static site, Cloudflare Pages).
`
  };
}
function reactFiles(spec) {
  const name = safeName(spec.name);
  return {
    "package.json": JSON.stringify({
      name: slug(name),
      private: true,
      version: "1.0.0",
      type: "module",
      scripts: { dev: "vite", build: "tsc -b && vite build", preview: "vite preview" },
      dependencies: { react: "^18.3.1", "react-dom": "^18.3.1" },
      devDependencies: { "@types/react": "^18.3.12", "@types/react-dom": "^18.3.1", "@vitejs/plugin-react": "^4.3.4", typescript: "^5.6.3", vite: "^5.4.11" }
    }, null, 2),
    "vite.config.ts": `import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({ plugins: [react()], base: './' });`,
    "tsconfig.json": JSON.stringify({
      compilerOptions: {
        target: "ES2020",
        lib: ["ES2020", "DOM", "DOM.Iterable"],
        module: "ESNext",
        moduleResolution: "bundler",
        jsx: "react-jsx",
        strict: true,
        noEmit: true,
        skipLibCheck: true,
        isolatedModules: true
      },
      include: ["src"]
    }, null, 2),
    "index.html": `<!doctype html>
<html lang="ar" dir="rtl">
  <head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>${name}</title></head>
  <body><div id="root"></div><script type="module" src="/src/main.tsx"></script></body>
</html>`,
    "src/main.tsx": `import React from 'react';
import ReactDOM from 'react-dom/client';
import App from './App';
import './styles.css';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode><App /></React.StrictMode>
);`,
    "src/App.tsx": `import { useState } from 'react';

export default function App() {
  const [count, setCount] = useState(0);
  return (
    <main className="app">
      <h1>${name}</h1>
      <p>${spec.description || "\u0645\u0634\u0631\u0648\u0639 React + TypeScript \u062C\u0627\u0647\u0632 \u0644\u0644\u062A\u0637\u0648\u064A\u0631"}</p>
      <button onClick={() => setCount((c) => c + 1)}>\u0639\u062F\u062F \u0627\u0644\u0646\u0642\u0631\u0627\u062A: {count}</button>
    </main>
  );
}`,
    "src/styles.css": `:root{color-scheme:dark}body{margin:0;background:#07080b;color:#e8eaed;font-family:"Segoe UI",Tahoma,system-ui,sans-serif}
.app{min-height:100vh;display:grid;place-content:center;text-align:center;gap:14px}
button{background:#ff2d55;color:#fff;border:0;border-radius:10px;padding:12px 22px;font:inherit;cursor:pointer}`,
    "README.md": `# ${name}

## \u0627\u0644\u062A\u0634\u063A\u064A\u0644
\`\`\`bash
npm install
npm run dev
\`\`\`

## \u0627\u0644\u0628\u0646\u0627\u0621
\`\`\`bash
npm run build
\`\`\`
\u0627\u0644\u0646\u0627\u062A\u062C \u0641\u064A dist/ \u0648\u064A\u0645\u0643\u0646 \u0631\u0641\u0639\u0647 \u0639\u0644\u0649 \u0623\u064A \u0627\u0633\u062A\u0636\u0627\u0641\u0629 \u062B\u0627\u0628\u062A\u0629.
`
  };
}
function apiFiles(spec) {
  const name = safeName(spec.name);
  const entities = (spec.entities && spec.entities.length ? spec.entities : ["item"]).map((e) => slug(e).replace(/-/g, "_"));
  return {
    "package.json": JSON.stringify({
      name: slug(name),
      version: "1.0.0",
      private: true,
      type: "module",
      scripts: { start: "node src/index.js", dev: "node --watch src/index.js" },
      dependencies: { express: "^4.21.2", pg: "^8.13.1" }
    }, null, 2),
    ".env.example": `PORT=3000
DATABASE_URL=postgres://user:password@host:5432/dbname
API_TOKEN=change-me`,
    "src/db.js": `import pg from 'pg';

export const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === 'false' ? false : { rejectUnauthorized: false } });

export async function all(sql, params = []) {
  const res = await pool.query(sql, params);
  return res.rows;
}`,
    "src/index.js": `import express from 'express';
import { all } from './db.js';

const app = express();
app.use(express.json({ limit: '1mb' }));

function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\\s+/i, '');
  if (!token || token !== process.env.API_TOKEN) return res.status(401).json({ error: 'unauthorized' });
  next();
}

app.get('/health', (_req, res) => res.json({ ok: true }));

${entities.map((e) => `app.get('/api/${e}s', auth, async (_req, res, next) => {
  try { res.json(await all('SELECT * FROM ${e}s ORDER BY created_at DESC LIMIT 100')); } catch (err) { next(err); }
});`).join("\n\n")}

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: 'internal_error' });
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log('API on ' + port));`,
    "db/schema.sql": entities.map((e) => `CREATE TABLE IF NOT EXISTS ${e}s (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  data JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);`).join("\n\n"),
    "README.md": `# ${name} \u2014 API

## \u0627\u0644\u062A\u0634\u063A\u064A\u0644
\`\`\`bash
cp .env.example .env   # \u0639\u062F\u0651\u0644 DATABASE_URL \u0648 API_TOKEN
npm install
psql "$DATABASE_URL" -f db/schema.sql
npm start
\`\`\`

## \u0627\u0644\u0645\u0633\u0627\u0631\u0627\u062A
- GET /health
${entities.map((e) => `- GET /api/${e}s (Bearer token)`).join("\n")}
`
  };
}
function androidFiles(spec) {
  const name = safeName(spec.name);
  const pkg = pkgName(spec.name);
  const url = spec.url || "https://example.com";
  return {
    "settings.gradle": `rootProject.name = "${name}"
include ':app'`,
    "build.gradle": `buildscript {
  repositories { google(); mavenCentral() }
  dependencies { classpath 'com.android.tools.build:gradle:8.5.0' }
}
allprojects { repositories { google(); mavenCentral() } }`,
    "app/build.gradle": `plugins { id 'com.android.application' }

android {
  namespace '${pkg}'
  compileSdk 34
  defaultConfig {
    applicationId '${pkg}'
    minSdk 24
    targetSdk 34
    versionCode 1
    versionName '1.0.0'
  }
  buildTypes { release { minifyEnabled false } }
  compileOptions { sourceCompatibility JavaVersion.VERSION_17; targetCompatibility JavaVersion.VERSION_17 }
}`,
    "app/src/main/AndroidManifest.xml": `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <uses-permission android:name="android.permission.INTERNET" />
  <application
    android:allowBackup="false"
    android:usesCleartextTraffic="false"
    android:label="${name}"
    android:theme="@android:style/Theme.Material.NoActionBar">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
    </activity>
  </application>
</manifest>`,
    [`app/src/main/java/${pkg.replace(/\./g, "/")}/MainActivity.java`]: `package ${pkg};

import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

public class MainActivity extends Activity {
  private WebView web;

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    web = new WebView(this);
    WebSettings s = web.getSettings();
    s.setJavaScriptEnabled(true);
    s.setDomStorageEnabled(true);
    s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
    web.setWebViewClient(new WebViewClient());
    setContentView(web);
    web.loadUrl("${url}");
  }

  @Override
  public void onBackPressed() {
    if (web.canGoBack()) web.goBack(); else super.onBackPressed();
  }
}`,
    "README.md": `# ${name} \u2014 \u062A\u0637\u0628\u064A\u0642 \u0623\u0646\u062F\u0631\u0648\u064A\u062F

\u0645\u0634\u0631\u0648\u0639 Gradle \u062C\u0627\u0647\u0632. \u0639\u062F\u0651\u0644 \u0627\u0644\u0631\u0627\u0628\u0637 \u0641\u064A MainActivity \u062B\u0645:
\`\`\`bash
./gradlew assembleRelease
\`\`\`
\u0644\u0644\u062A\u0648\u0642\u064A\u0639: \u0623\u0646\u0634\u0626 keystore \u0648\u0648\u0642\u0651\u0639 \u0627\u0644\u0623\u0645\u0631 \u0641\u064A Gradle \u0623\u0648 apksigner.
`
  };
}
function databaseFiles(spec) {
  const name = safeName(spec.name);
  const entities = (spec.entities && spec.entities.length ? spec.entities : ["user", "item"]).map((e) => slug(e).replace(/-/g, "_"));
  return {
    "schema.sql": entities.map(
      (e) => `CREATE TABLE IF NOT EXISTS ${e}s (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  data JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_${e}s_created ON ${e}s (created_at DESC);`
    ).join("\n\n"),
    "seed.sql": entities.map((e) => `INSERT INTO ${e}s (name, data) VALUES ('${e} \u062A\u062C\u0631\u064A\u0628\u064A', '{"status":"active"}');`).join("\n"),
    "README.md": `# ${name} \u2014 \u0642\u0627\u0639\u062F\u0629 \u0628\u064A\u0627\u0646\u0627\u062A PostgreSQL

\`\`\`bash
psql "$DATABASE_URL" -f schema.sql
psql "$DATABASE_URL" -f seed.sql
\`\`\`

\u0627\u0644\u062C\u062F\u0627\u0648\u0644: ${entities.join(", ")}
`
  };
}
var GENERATORS = {
  website: { label: "\u0645\u0648\u0642\u0639 \u0625\u0644\u0643\u062A\u0631\u0648\u0646\u064A", files: websiteFiles },
  react: { label: "\u062A\u0637\u0628\u064A\u0642 React + TypeScript", files: reactFiles },
  api: { label: "\u062E\u0627\u062F\u0645 API (Node + PostgreSQL)", files: apiFiles },
  android: { label: "\u062A\u0637\u0628\u064A\u0642 \u0623\u0646\u062F\u0631\u0648\u064A\u062F", files: androidFiles },
  database: { label: "\u0642\u0627\u0639\u062F\u0629 \u0628\u064A\u0627\u0646\u0627\u062A PostgreSQL", files: databaseFiles }
};
async function generateProject(kind2, spec) {
  const gen = GENERATORS[kind2];
  if (!gen) throw Object.assign(new Error("unknown_kind"), { code: "unknown_kind" });
  const files = gen.files(spec || {});
  const zip = new JSZip2();
  const root = slug(spec?.name || kind2);
  for (const [filePath, content] of Object.entries(files)) zip.file(`${root}/${filePath}`, content);
  const buffer = await zip.generateAsync({ type: "nodebuffer", compression: "DEFLATE" });
  return { buffer, files: Object.keys(files), root, label: gen.label };
}

// src/app.js
import JSZip3 from "jszip";

// src/webassets.js
var WEB_ASSETS = {
  "/assets/index-D3YrVFCs.css": { type: "text/css; charset=utf-8", b64: "OnJvb3R7Y29sb3Itc2NoZW1lOmRhcms7LS1iZzogIzA2MDcwOTstLWJnMjogIzBiMGQxMTstLXBhbmVsOiAjMGUxMDE1Oy0tcGFuZWwyOiAjMTIxNTFiOy0tbGluZTogIzFiMWYyNzstLWxpbmUyOiAjMjYyYjM1Oy0tdGV4dDogI2U5ZWNmMTstLW11dGVkOiAjOGI5MjllOy0tYWNjZW50OiAjZmYyZDU1Oy0tYWNjZW50MjogIzAwZTBmZjstLW9rOiAjMjhkMTdjOy0tcmFkaXVzOiAxNHB4Oy0tbW9ubzogdWktbW9ub3NwYWNlLCAiU0YgTW9ubyIsICJKZXRCcmFpbnMgTW9ubyIsIE1lbmxvLCBtb25vc3BhY2V9Kntib3gtc2l6aW5nOmJvcmRlci1ib3h9aHRtbCxib2R5LCNyb290e2hlaWdodDoxMDAlfWJvZHl7bWFyZ2luOjA7YmFja2dyb3VuZDpyYWRpYWwtZ3JhZGllbnQoMTIwMHB4IDYwMHB4IGF0IDgwJSAtMTAlLCNmZjJkNTUxNCx0cmFuc3BhcmVudCA2MCUpLHJhZGlhbC1ncmFkaWVudCg5MDBweCA1MDBweCBhdCAwJSAxMDAlLCMwMGUwZmYxMCx0cmFuc3BhcmVudCA2MCUpLHZhcigtLWJnKTtjb2xvcjp2YXIoLS10ZXh0KTtmb250LWZhbWlseTpTZWdvZSBVSSxUYWhvbWEsc3lzdGVtLXVpLC1hcHBsZS1zeXN0ZW0sc2Fucy1zZXJpZjtmb250LXNpemU6MTVweDtsaW5lLWhlaWdodDoxLjY1Oy13ZWJraXQtZm9udC1zbW9vdGhpbmc6YW50aWFsaWFzZWR9YnV0dG9uLGlucHV0LHNlbGVjdCx0ZXh0YXJlYXtmb250OmluaGVyaXQ7Y29sb3I6aW5oZXJpdH1he2NvbG9yOnZhcigtLWFjY2VudDIpfWgxe2ZvbnQtc2l6ZToyMnB4O21hcmdpbjowIDAgNHB4O2xldHRlci1zcGFjaW5nOi4ycHh9aDJ7Zm9udC1zaXplOjIwcHg7bWFyZ2luOjB9aDN7Zm9udC1zaXplOjE2cHg7bWFyZ2luOjAgMCAxMnB4fXB7bWFyZ2luOjB9Lm11dGVke2NvbG9yOnZhcigtLW11dGVkKX0uc21hbGx7Zm9udC1zaXplOjEzcHh9LnJvd3tkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyfS5yb3cuYmV0d2VlbntqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2Vlbn0ucm93LmdhcHtnYXA6MTBweH0ucm93LndyYXB7ZmxleC13cmFwOndyYXB9Lmdyb3d7ZmxleDoxfS5zdGFja3tkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMHB4fS5ib290e2hlaWdodDoxMDAlO2Rpc3BsYXk6Z3JpZDtwbGFjZS1jb250ZW50OmNlbnRlcjtnYXA6MjBweDt0ZXh0LWFsaWduOmNlbnRlcn0uYm9vdC1iYXJ7d2lkdGg6MTgwcHg7aGVpZ2h0OjNweDtiYWNrZ3JvdW5kOnZhcigtLWxpbmUpO2JvcmRlci1yYWRpdXM6M3B4O292ZXJmbG93OmhpZGRlbjttYXJnaW46MCBhdXRvfS5ib290LWJhciBzcGFue2Rpc3BsYXk6YmxvY2s7aGVpZ2h0OjEwMCU7d2lkdGg6NDAlO2JhY2tncm91bmQ6dmFyKC0tYWNjZW50KTthbmltYXRpb246c2xpZGUgMS4xcyBpbmZpbml0ZSBlYXNlLWluLW91dH1Aa2V5ZnJhbWVzIHNsaWRlezAle3RyYW5zZm9ybTp0cmFuc2xhdGUoLTEwMCUpfXRve3RyYW5zZm9ybTp0cmFuc2xhdGUoMjUwJSl9fS5sb2dve2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtd2VpZ2h0OjcwMDtsZXR0ZXItc3BhY2luZzoxcHh9LmxvZ28gc3Bhbntjb2xvcjp2YXIoLS1hY2NlbnQpfS5sb2dvLmJpZ3tmb250LXNpemU6MzRweH0uYXV0aC13cmFwe21pbi1oZWlnaHQ6MTAwJTtkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjEuMWZyIC45ZnJ9LmF1dGgtc2lkZXtwYWRkaW5nOjU2cHg7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO2dhcDoxOHB4O2JvcmRlci1pbmxpbmUtZW5kOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwb3NpdGlvbjpyZWxhdGl2ZTtvdmVyZmxvdzpoaWRkZW59LmF1dGgtbGlzdHtsaXN0LXN0eWxlOm5vbmU7cGFkZGluZzowO21hcmdpbjoxMHB4IDAgMDtkaXNwbGF5OmdyaWQ7Z2FwOjEwcHg7Y29sb3I6dmFyKC0tbXV0ZWQpO2ZvbnQtc2l6ZToxNHB4fS5hdXRoLWxpc3QgbGk6YmVmb3Jle2NvbnRlbnQ6IuKWuCAiO2NvbG9yOnZhcigtLWFjY2VudCl9LnNjYW5saW5le3Bvc2l0aW9uOmFic29sdXRlO3RvcDowO3JpZ2h0OjA7Ym90dG9tOjA7bGVmdDowO2JhY2tncm91bmQ6cmVwZWF0aW5nLWxpbmVhci1ncmFkaWVudCgwZGVnLCNmZmZmZmYwNSAwIDFweCx0cmFuc3BhcmVudCAxcHggM3B4KTtwb2ludGVyLWV2ZW50czpub25lO29wYWNpdHk6LjV9LmF1dGgtY2FyZHtwYWRkaW5nOjU2cHggNDRweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxNHB4O2p1c3RpZnktY29udGVudDpjZW50ZXI7bWF4LXdpZHRoOjQ2MHB4O3dpZHRoOjEwMCU7bWFyZ2luOjAgYXV0b31sYWJlbHtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDo2cHg7Zm9udC1zaXplOjEzLjVweDtjb2xvcjp2YXIoLS1tdXRlZCl9aW5wdXQsc2VsZWN0LHRleHRhcmVhe2JhY2tncm91bmQ6IzBhMGMxMDtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUyKTtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGluZzoxMXB4IDEzcHg7Y29sb3I6dmFyKC0tdGV4dCk7b3V0bGluZTpub25lO3RyYW5zaXRpb246Ym9yZGVyLWNvbG9yIC4xNXMsYm94LXNoYWRvdyAuMTVzfWlucHV0OmZvY3VzLHNlbGVjdDpmb2N1cyx0ZXh0YXJlYTpmb2N1c3tib3JkZXItY29sb3I6dmFyKC0tYWNjZW50KTtib3gtc2hhZG93OjAgMCAwIDNweCAjZmYyZDU1MjJ9dGV4dGFyZWF7cmVzaXplOnZlcnRpY2FsfWJ1dHRvbntjdXJzb3I6cG9pbnRlcjtib3JkZXI6MDtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGluZzoxMXB4IDE4cHg7YmFja2dyb3VuZDp0cmFuc3BhcmVudH0ucHJpbWFyeXtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxODBkZWcsI2ZmM2I2MSwjZTAxZTQ1KTtjb2xvcjojZmZmO2ZvbnQtd2VpZ2h0OjcwMDtsZXR0ZXItc3BhY2luZzouMnB4O2JveC1zaGFkb3c6MCA4cHggMjRweCAtMTJweCAjZmYyZDU1fS5wcmltYXJ5OmhvdmVye2ZpbHRlcjpicmlnaHRuZXNzKDEuMDcpfS5wcmltYXJ5OmRpc2FibGVke29wYWNpdHk6LjU1O2N1cnNvcjpub3QtYWxsb3dlZH0ucHJpbWFyeS5zbXtwYWRkaW5nOjlweCAxMnB4O2ZvbnQtc2l6ZToxMy41cHh9LnByaW1hcnkuZnVsbHt3aWR0aDoxMDAlfS5naG9zdHtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUyKTtiYWNrZ3JvdW5kOiMwZDEwMTU7Y29sb3I6dmFyKC0tdGV4dCl9Lmdob3N0OmhvdmVye2JvcmRlci1jb2xvcjp2YXIoLS1hY2NlbnQpO2NvbG9yOiNmZmZ9Lmdob3N0LnNte3BhZGRpbmc6NnB4IDEwcHg7Zm9udC1zaXplOjEzcHh9Lmxpbmt7YmFja2dyb3VuZDpub25lO2NvbG9yOnZhcigtLWFjY2VudDIpO3BhZGRpbmc6MDt0ZXh0LWFsaWduOnN0YXJ0O2ZvbnQtc2l6ZToxMy41cHh9LmFsZXJ0e2JhY2tncm91bmQ6I2ZmMmQ1NTE1O2JvcmRlcjoxcHggc29saWQgI2ZmMmQ1NTQ0O2NvbG9yOiNmZjlkYjA7cGFkZGluZzoxMHB4IDEycHg7Ym9yZGVyLXJhZGl1czoxMHB4O2ZvbnQtc2l6ZToxMy41cHh9LmFsZXJ0LmlubGluZXttYXJnaW46MCAxNnB4IDhweH0ub2t7YmFja2dyb3VuZDojMjhkMTdjMTg7Ym9yZGVyOjFweCBzb2xpZCAjMjhkMTdjNDQ7Y29sb3I6IzdmZjBiNTtwYWRkaW5nOjEwcHggMTJweDtib3JkZXItcmFkaXVzOjEwcHg7Zm9udC1zaXplOjEzLjVweH0uc2hlbGx7ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczoyNjRweCAxZnI7aGVpZ2h0OjEwMCV9LnJhaWx7Ym9yZGVyLWlubGluZS1lbmQ6MXB4IHNvbGlkIHZhcigtLWxpbmUpO2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDE4MGRlZywjMGEwYzEwLCMwNjA3MDkpO2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47cGFkZGluZzoxOHB4IDE0cHg7Z2FwOjE4cHh9LmJyYW5ke2Rpc3BsYXk6ZmxleDtnYXA6MTBweDthbGlnbi1pdGVtczpjZW50ZXI7cGFkZGluZzo0cHggNnB4IDEycHg7Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tbGluZSl9LmJyYW5kIC5kb3R7d2lkdGg6MTBweDtoZWlnaHQ6MTBweDtib3JkZXItcmFkaXVzOjUwJTtiYWNrZ3JvdW5kOnZhcigtLWFjY2VudCk7Ym94LXNoYWRvdzowIDAgMTRweCB2YXIoLS1hY2NlbnQpfS5icmFuZCBzdHJvbmd7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjE1cHg7bGV0dGVyLXNwYWNpbmc6LjZweDtkaXNwbGF5OmJsb2NrfS5icmFuZCBzdHJvbmcgc3Bhbntjb2xvcjp2YXIoLS1hY2NlbnQpfS5icmFuZCBzbWFsbHtjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOjExcHh9bmF2e2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47Z2FwOjRweDtmbGV4OjF9Lm5hdi1pdGVte2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjEwcHg7cGFkZGluZzoxMXB4IDEycHg7Ym9yZGVyLXJhZGl1czoxMHB4O2NvbG9yOnZhcigtLW11dGVkKTt0ZXh0LWFsaWduOnN0YXJ0fS5uYXYtaXRlbSAuaWNve3dpZHRoOjE4cHg7dGV4dC1hbGlnbjpjZW50ZXI7Y29sb3I6dmFyKC0tbGluZTIpfS5uYXYtaXRlbTpob3ZlcntiYWNrZ3JvdW5kOiMxMDEzMWE7Y29sb3I6dmFyKC0tdGV4dCl9Lm5hdi1pdGVtLmFjdGl2ZXtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCg5MGRlZywjZmYyZDU1MTgsdHJhbnNwYXJlbnQpO2NvbG9yOiNmZmY7Ym94LXNoYWRvdzppbnNldCAycHggMCAwIHZhcigtLWFjY2VudCl9Lm5hdi1pdGVtLmFjdGl2ZSAuaWNve2NvbG9yOnZhcigtLWFjY2VudCl9LnJhaWwtZm9vdHtib3JkZXItdG9wOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwYWRkaW5nLXRvcDoxMnB4O2Rpc3BsYXk6Z3JpZDtnYXA6MTBweH0ud2hve2Rpc3BsYXk6ZmxleDtnYXA6MTBweDthbGlnbi1pdGVtczpjZW50ZXJ9LndobyBzbWFsbHtkaXNwbGF5OmJsb2NrO2NvbG9yOnZhcigtLW11dGVkKTtmb250LXNpemU6MTFweDttYXgtd2lkdGg6MTUwcHg7b3ZlcmZsb3c6aGlkZGVuO3RleHQtb3ZlcmZsb3c6ZWxsaXBzaXN9LmF2YXRhcnt3aWR0aDozNHB4O2hlaWdodDozNHB4O2JvcmRlci1yYWRpdXM6MTBweDtiYWNrZ3JvdW5kOiNmZjJkNTUyMjtib3JkZXI6MXB4IHNvbGlkICNmZjJkNTU0NDtkaXNwbGF5OmdyaWQ7cGxhY2UtaXRlbXM6Y2VudGVyO2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjojZmY3ZDk3fS5tYWlue292ZXJmbG93OmF1dG87bWluLXdpZHRoOjB9LnBhZ2V7cGFkZGluZzoyNnB4IDMwcHggNjBweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxOHB4O21heC13aWR0aDoxMDgwcHh9LnBhZ2UubmFycm93e21heC13aWR0aDo2MjBweH0ucGFnZS1oZWFke2Rpc3BsYXk6ZmxleDtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjthbGlnbi1pdGVtczpmbGV4LXN0YXJ0O2dhcDoxMnB4fS5wYW5lbHtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxODBkZWcsdmFyKC0tcGFuZWwpLCMwYTBjMTApO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Ym9yZGVyLXJhZGl1czp2YXIoLS1yYWRpdXMpO3BhZGRpbmc6MThweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMnB4fS50YWJze2Rpc3BsYXk6ZmxleDtnYXA6NnB4O2ZsZXgtd3JhcDp3cmFwfS50YWJ7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtiYWNrZ3JvdW5kOiMwYTBjMTA7Y29sb3I6dmFyKC0tbXV0ZWQpO3BhZGRpbmc6OXB4IDE2cHg7Ym9yZGVyLXJhZGl1czo5OTlweDtmb250LXNpemU6MTMuNXB4fS50YWIuYWN0aXZle2NvbG9yOiNmZmY7Ym9yZGVyLWNvbG9yOiNmZjJkNTU2NjtiYWNrZ3JvdW5kOiNmZjJkNTUxNH0uc2NvcGV7Ym9yZGVyOjFweCBkYXNoZWQgdmFyKC0tbGluZTIpO2JvcmRlci1yYWRpdXM6MTJweDtwYWRkaW5nOjEycHg7ZGlzcGxheTpncmlkO2dhcDoxMHB4fS5jaGVja3tmbGV4LWRpcmVjdGlvbjpyb3c7YWxpZ24taXRlbXM6ZmxleC1zdGFydDtnYXA6MTBweDtjb2xvcjp2YXIoLS10ZXh0KTtmb250LXNpemU6MTMuNXB4fS5jaGVjayBpbnB1dHt3aWR0aDoxOHB4O2hlaWdodDoxOHB4O2FjY2VudC1jb2xvcjp2YXIoLS1hY2NlbnQpO21hcmdpbi10b3A6M3B4fS5jb2RlLWlucHV0e2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxMi41cHg7ZGlyZWN0aW9uOmx0cjt0ZXh0LWFsaWduOmxlZnR9LnJlc3VsdHtnYXA6MTZweH0uc2NvcmUtbGluZXtkaXNwbGF5OmZsZXg7Z2FwOjE4cHg7YWxpZ24taXRlbXM6Y2VudGVyfS5zY29yZS1iYWRnZXtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6NDBweDtmb250LXdlaWdodDo3MDA7bGluZS1oZWlnaHQ6MX0uc2NvcmUtYmFkZ2Ugc21hbGx7Zm9udC1zaXplOjEzcHg7Y29sb3I6dmFyKC0tbXV0ZWQpO21hcmdpbi1pbmxpbmUtc3RhcnQ6NHB4fS5zZXYtcm93e2Rpc3BsYXk6ZmxleDtnYXA6NnB4O2ZsZXgtd3JhcDp3cmFwO21hcmdpbi10b3A6OHB4fS5zZXZ7Ym9yZGVyOjFweCBzb2xpZDtib3JkZXItcmFkaXVzOjk5OXB4O3BhZGRpbmc6MnB4IDEwcHg7Zm9udC1zaXplOjEycHg7d2hpdGUtc3BhY2U6bm93cmFwfS5maW5kaW5nc3tkaXNwbGF5OmdyaWQ7Z2FwOjEwcHh9LmZpbmRpbmd7YmFja2dyb3VuZDojMGEwYzEwO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Ym9yZGVyLWlubGluZS1zdGFydDozcHggc29saWQgdmFyKC0tYWNjZW50KTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzoxNHB4O2Rpc3BsYXk6Z3JpZDtnYXA6NnB4fS5maW5kaW5nIHB7Zm9udC1zaXplOjEzLjVweH0ucGF0aHtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6MTJweDtjb2xvcjp2YXIoLS1hY2NlbnQyKX0uZml4e2NvbG9yOiNiOWY1ZDN9cHJlLmNvZGV7YmFja2dyb3VuZDojMDcwODA5O2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Ym9yZGVyLXJhZGl1czoxMHB4O3BhZGRpbmc6MTJweDtvdmVyZmxvdzphdXRvO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxMi41cHg7ZGlyZWN0aW9uOmx0cjt0ZXh0LWFsaWduOmxlZnQ7d2hpdGUtc3BhY2U6cHJlLXdyYXA7d29yZC1icmVhazpicmVhay13b3JkO3Bvc2l0aW9uOnJlbGF0aXZlfXByZS5yZXZpZXd7Ym9yZGVyLWNvbG9yOiMwMGUwZmYzM30uY29weXtwb3NpdGlvbjphYnNvbHV0ZTtpbnNldC1pbmxpbmUtZW5kOjhweDt0b3A6OHB4O2ZvbnQtc2l6ZToxMXB4O2NvbG9yOnZhcigtLW11dGVkKTtiYWNrZ3JvdW5kOiMwZTEwMTU7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwYWRkaW5nOjJweCA4cHg7Ym9yZGVyLXJhZGl1czo2cHh9LnRhYmxle3dpZHRoOjEwMCU7Ym9yZGVyLWNvbGxhcHNlOmNvbGxhcHNlO2ZvbnQtc2l6ZToxMy41cHh9LnRhYmxlIHRoe3RleHQtYWxpZ246c3RhcnQ7Y29sb3I6dmFyKC0tbXV0ZWQpO2ZvbnQtd2VpZ2h0OjYwMDtwYWRkaW5nOjhweCAxMHB4O2JvcmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWxpbmUpfS50YWJsZSB0ZHtwYWRkaW5nOjlweCAxMHB4O2JvcmRlci1ib3R0b206MXB4IHNvbGlkICMxNDE3MWR9LmVsbGlwc2lze21heC13aWR0aDozMjBweDtvdmVyZmxvdzpoaWRkZW47dGV4dC1vdmVyZmxvdzplbGxpcHNpczt3aGl0ZS1zcGFjZTpub3dyYXB9LmNhcmRze2Rpc3BsYXk6Z3JpZDtncmlkLXRlbXBsYXRlLWNvbHVtbnM6cmVwZWF0KGF1dG8tZml0LG1pbm1heCgxNDBweCwxZnIpKTtnYXA6MTBweH0uY2FyZHtiYWNrZ3JvdW5kOiMwYTBjMTA7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzoxNHB4fS5jYXJkIHNwYW57ZGlzcGxheTpibG9jaztjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOjEycHg7bWFyZ2luLWJvdHRvbTo0cHh9LmNhcmQgYntmb250LXNpemU6MjBweDtmb250LWZhbWlseTp2YXIoLS1tb25vKX0uZ3JpZDJ7ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnIgMWZyO2dhcDoxMnB4fS5rdntkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47cGFkZGluZzo4cHggMDtib3JkZXItYm90dG9tOjFweCBzb2xpZCAjMTQxNzFkO2ZvbnQtc2l6ZToxNHB4fS5rdiBzcGFue2NvbG9yOnZhcigtLW11dGVkKX0ubWFkZXtkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47YWxpZ24taXRlbXM6Y2VudGVyO2dhcDoxMHB4O2JhY2tncm91bmQ6IzBhMGMxMDtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUyKTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzoxMnB4fS5zZWxlY3R7YmFja2dyb3VuZDojMGEwYzEwfS5zZWxlY3Quc217cGFkZGluZzo1cHggOHB4O2ZvbnQtc2l6ZToxM3B4fS5jaGF0LWxheW91dHtkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjI4MHB4IDFmcjtoZWlnaHQ6MTAwJX0uY29udi1saXN0e2JvcmRlci1pbmxpbmUtZW5kOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwYWRkaW5nOjE2cHggMTJweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMHB4O21pbi1oZWlnaHQ6MH0uY29udi1zY3JvbGx7b3ZlcmZsb3c6YXV0bztkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDo0cHh9LmNvbnZ7ZGlzcGxheTpmbGV4O2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuO2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6NnB4O3BhZGRpbmc6MTBweDtib3JkZXItcmFkaXVzOjEwcHg7Y3Vyc29yOnBvaW50ZXI7Ym9yZGVyOjFweCBzb2xpZCB0cmFuc3BhcmVudH0uY29udjpob3ZlcntiYWNrZ3JvdW5kOiMxMDEzMWF9LmNvbnYuYWN0aXZle2JhY2tncm91bmQ6I2ZmMmQ1NTEwO2JvcmRlci1jb2xvcjojZmYyZDU1MzN9LmNvbnYgc3Ryb25ne2Rpc3BsYXk6YmxvY2s7Zm9udC1zaXplOjEzLjVweDtmb250LXdlaWdodDo2MDA7bWF4LXdpZHRoOjE5MHB4O292ZXJmbG93OmhpZGRlbjt0ZXh0LW92ZXJmbG93OmVsbGlwc2lzO3doaXRlLXNwYWNlOm5vd3JhcH0uY29udiBzbWFsbHtjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOjExcHh9LmNvbnYgLnh7Y29sb3I6dmFyKC0tbXV0ZWQpO3BhZGRpbmc6MnB4IDZweH0uY29udiAueDpob3Zlcntjb2xvcjp2YXIoLS1hY2NlbnQpfS5jaGF0LW1haW57ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtcm93czphdXRvIDFmciBhdXRvO21pbi1oZWlnaHQ6MH0uY2hhdC1oZWFke2Rpc3BsYXk6ZmxleDtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjthbGlnbi1pdGVtczpjZW50ZXI7cGFkZGluZzoxNHB4IDIwcHg7Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tbGluZSk7Z2FwOjEwcHh9LmNoYXQtaGVhZCBzbWFsbHtkaXNwbGF5OmJsb2NrO2ZvbnQtc2l6ZToxMS41cHh9Lm1lc3NhZ2Vze292ZXJmbG93OmF1dG87cGFkZGluZzoyMnB4O2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47Z2FwOjE0cHh9LmVtcHR5e21hcmdpbjphdXRvO3RleHQtYWxpZ246Y2VudGVyO2Rpc3BsYXk6Z3JpZDtnYXA6OHB4O29wYWNpdHk6Ljl9Lm1zZ3tkaXNwbGF5OmZsZXh9Lm1zZy51c2Vye2p1c3RpZnktY29udGVudDpmbGV4LXN0YXJ0fS5tc2cuYXNzaXN0YW50e2p1c3RpZnktY29udGVudDpmbGV4LWVuZH0uYnViYmxle21heC13aWR0aDo3NiU7cGFkZGluZzoxM3B4IDE2cHg7Ym9yZGVyLXJhZGl1czoxNnB4O2JhY2tncm91bmQ6dmFyKC0tcGFuZWwpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSl9Lm1zZy51c2VyIC5idWJibGV7YmFja2dyb3VuZDojMTIxNjFkO2JvcmRlci1jb2xvcjojMjAyNDJkO2JvcmRlci1zdGFydC1zdGFydC1yYWRpdXM6NnB4fS5tc2cuYXNzaXN0YW50IC5idWJibGV7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTgwZGVnLCMxYTBkMTMsIzEyMGEwZSk7Ym9yZGVyLWNvbG9yOiMzYTE2MjI7Ym9yZGVyLXN0YXJ0LWVuZC1yYWRpdXM6NnB4fS5idWJibGUgLnRleHR7d2hpdGUtc3BhY2U6cHJlLXdyYXA7Zm9udC1zaXplOjE0LjVweH0uYnViYmxlIC50ZXh0Ky50ZXh0e21hcmdpbi10b3A6OHB4fS50eXBpbmd7ZGlzcGxheTpmbGV4O2dhcDo1cHg7cGFkZGluZzoxNnB4fS50eXBpbmcgc3Bhbnt3aWR0aDo3cHg7aGVpZ2h0OjdweDtib3JkZXItcmFkaXVzOjUwJTtiYWNrZ3JvdW5kOnZhcigtLWFjY2VudCk7YW5pbWF0aW9uOmJsaW5rIDEuMnMgaW5maW5pdGV9LnR5cGluZyBzcGFuOm50aC1jaGlsZCgyKXthbmltYXRpb24tZGVsYXk6LjJzfS50eXBpbmcgc3BhbjpudGgtY2hpbGQoMyl7YW5pbWF0aW9uLWRlbGF5Oi40c31Aa2V5ZnJhbWVzIGJsaW5rezAlLDYwJSx0b3tvcGFjaXR5Oi4yNX0zMCV7b3BhY2l0eToxfX0uY29tcG9zZXJ7ZGlzcGxheTpmbGV4O2dhcDoxMHB4O2FsaWduLWl0ZW1zOmZsZXgtZW5kO3BhZGRpbmc6MTRweCAxOHB4IDIwcHg7Ym9yZGVyLXRvcDoxcHggc29saWQgdmFyKC0tbGluZSl9LmNvbXBvc2VyIHRleHRhcmVhe2ZsZXg6MTttYXgtaGVpZ2h0OjE2MHB4fS5hdHRhY2h7Y3Vyc29yOnBvaW50ZXI7cGFkZGluZzoxMXB4O2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZTIpO2JvcmRlci1yYWRpdXM6MTBweDtiYWNrZ3JvdW5kOiMwYTBjMTB9LmNoaXBze2Rpc3BsYXk6ZmxleDtnYXA6NnB4O3BhZGRpbmc6MCAxOHB4IDhweDtmbGV4LXdyYXA6d3JhcH0uY2hpcHtiYWNrZ3JvdW5kOiMwZTEwMTU7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lMik7Ym9yZGVyLXJhZGl1czo5OTlweDtwYWRkaW5nOjNweCAxMHB4O2ZvbnQtc2l6ZToxMnB4O2Rpc3BsYXk6ZmxleDtnYXA6NnB4O2FsaWduLWl0ZW1zOmNlbnRlcn0uY2hpcCBidXR0b257cGFkZGluZzowO2NvbG9yOnZhcigtLW11dGVkKX1AbWVkaWEgKG1heC13aWR0aDogOTAwcHgpey5zaGVsbHtncmlkLXRlbXBsYXRlLWNvbHVtbnM6MWZyO2dyaWQtdGVtcGxhdGUtcm93czphdXRvIDFmcn0ucmFpbHtmbGV4LWRpcmVjdGlvbjpyb3c7YWxpZ24taXRlbXM6Y2VudGVyO292ZXJmbG93LXg6YXV0bztwYWRkaW5nOjEwcHg7Z2FwOjEwcHg7Ym9yZGVyLWlubGluZS1lbmQ6MDtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1saW5lKX0uYnJhbmR7Ym9yZGVyOjA7cGFkZGluZzowfS5icmFuZCBzbWFsbHtkaXNwbGF5Om5vbmV9bmF2e2ZsZXgtZGlyZWN0aW9uOnJvdztmbGV4OjAgMCBhdXRvfS5uYXYtaXRlbXt3aGl0ZS1zcGFjZTpub3dyYXA7cGFkZGluZzo4cHggMTBweH0ucmFpbC1mb290e2JvcmRlcjowO3BhZGRpbmc6MDtkaXNwbGF5OmZsZXh9Lndob3tkaXNwbGF5Om5vbmV9LmNoYXQtbGF5b3V0e2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnI7Z3JpZC10ZW1wbGF0ZS1yb3dzOmF1dG8gMWZyfS5jb252LWxpc3R7Ym9yZGVyLWlubGluZS1lbmQ6MDtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1saW5lKTttYXgtaGVpZ2h0OjE2OHB4fS5jb252LXNjcm9sbHtmbGV4LWRpcmVjdGlvbjpyb3d9LmNvbnZ7bWluLXdpZHRoOjE4MHB4fS5hdXRoLXdyYXB7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjFmcn0uYXV0aC1zaWRle2Rpc3BsYXk6bm9uZX0uYXV0aC1jYXJke3BhZGRpbmc6MzJweCAyMHB4fS5wYWdle3BhZGRpbmc6MThweCAxNnB4IDUwcHh9LmdyaWQye2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnJ9LmJ1YmJsZXttYXgtd2lkdGg6OTIlfX0K" },
  "/assets/index-DgkaNjE8.js": { type: "text/javascript; charset=utf-8", b64: "KGZ1bmN0aW9uKCl7Y29uc3QgdD1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCJsaW5rIikucmVsTGlzdDtpZih0JiZ0LnN1cHBvcnRzJiZ0LnN1cHBvcnRzKCJtb2R1bGVwcmVsb2FkIikpcmV0dXJuO2Zvcihjb25zdCBsIG9mIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ2xpbmtbcmVsPSJtb2R1bGVwcmVsb2FkIl0nKSlyKGwpO25ldyBNdXRhdGlvbk9ic2VydmVyKGw9Pntmb3IoY29uc3QgaSBvZiBsKWlmKGkudHlwZT09PSJjaGlsZExpc3QiKWZvcihjb25zdCBvIG9mIGkuYWRkZWROb2RlcylvLnRhZ05hbWU9PT0iTElOSyImJm8ucmVsPT09Im1vZHVsZXByZWxvYWQiJiZyKG8pfSkub2JzZXJ2ZShkb2N1bWVudCx7Y2hpbGRMaXN0OiEwLHN1YnRyZWU6ITB9KTtmdW5jdGlvbiBuKGwpe2NvbnN0IGk9e307cmV0dXJuIGwuaW50ZWdyaXR5JiYoaS5pbnRlZ3JpdHk9bC5pbnRlZ3JpdHkpLGwucmVmZXJyZXJQb2xpY3kmJihpLnJlZmVycmVyUG9saWN5PWwucmVmZXJyZXJQb2xpY3kpLGwuY3Jvc3NPcmlnaW49PT0idXNlLWNyZWRlbnRpYWxzIj9pLmNyZWRlbnRpYWxzPSJpbmNsdWRlIjpsLmNyb3NzT3JpZ2luPT09ImFub255bW91cyI/aS5jcmVkZW50aWFscz0ib21pdCI6aS5jcmVkZW50aWFscz0ic2FtZS1vcmlnaW4iLGl9ZnVuY3Rpb24gcihsKXtpZihsLmVwKXJldHVybjtsLmVwPSEwO2NvbnN0IGk9bihsKTtmZXRjaChsLmhyZWYsaSl9fSkoKTtmdW5jdGlvbiBmYyhlKXtyZXR1cm4gZSYmZS5fX2VzTW9kdWxlJiZPYmplY3QucHJvdG90eXBlLmhhc093blByb3BlcnR5LmNhbGwoZSwiZGVmYXVsdCIpP2UuZGVmYXVsdDplfXZhciBicz17ZXhwb3J0czp7fX0sc2w9e30sZXU9e2V4cG9ydHM6e319LEQ9e307LyoqCiAqIEBsaWNlbnNlIFJlYWN0CiAqIHJlYWN0LnByb2R1Y3Rpb24ubWluLmpzCiAqCiAqIENvcHlyaWdodCAoYykgRmFjZWJvb2ssIEluYy4gYW5kIGl0cyBhZmZpbGlhdGVzLgogKgogKiBUaGlzIHNvdXJjZSBjb2RlIGlzIGxpY2Vuc2VkIHVuZGVyIHRoZSBNSVQgbGljZW5zZSBmb3VuZCBpbiB0aGUKICogTElDRU5TRSBmaWxlIGluIHRoZSByb290IGRpcmVjdG9yeSBvZiB0aGlzIHNvdXJjZSB0cmVlLgogKi92YXIgdHI9U3ltYm9sLmZvcigicmVhY3QuZWxlbWVudCIpLHBjPVN5bWJvbC5mb3IoInJlYWN0LnBvcnRhbCIpLGhjPVN5bWJvbC5mb3IoInJlYWN0LmZyYWdtZW50IiksbWM9U3ltYm9sLmZvcigicmVhY3Quc3RyaWN0X21vZGUiKSx2Yz1TeW1ib2wuZm9yKCJyZWFjdC5wcm9maWxlciIpLHljPVN5bWJvbC5mb3IoInJlYWN0LnByb3ZpZGVyIiksZ2M9U3ltYm9sLmZvcigicmVhY3QuY29udGV4dCIpLHdjPVN5bWJvbC5mb3IoInJlYWN0LmZvcndhcmRfcmVmIikseGM9U3ltYm9sLmZvcigicmVhY3Quc3VzcGVuc2UiKSxTYz1TeW1ib2wuZm9yKCJyZWFjdC5tZW1vIiksa2M9U3ltYm9sLmZvcigicmVhY3QubGF6eSIpLEhvPVN5bWJvbC5pdGVyYXRvcjtmdW5jdGlvbiBqYyhlKXtyZXR1cm4gZT09PW51bGx8fHR5cGVvZiBlIT0ib2JqZWN0Ij9udWxsOihlPUhvJiZlW0hvXXx8ZVsiQEBpdGVyYXRvciJdLHR5cGVvZiBlPT0iZnVuY3Rpb24iP2U6bnVsbCl9dmFyIHR1PXtpc01vdW50ZWQ6ZnVuY3Rpb24oKXtyZXR1cm4hMX0sZW5xdWV1ZUZvcmNlVXBkYXRlOmZ1bmN0aW9uKCl7fSxlbnF1ZXVlUmVwbGFjZVN0YXRlOmZ1bmN0aW9uKCl7fSxlbnF1ZXVlU2V0U3RhdGU6ZnVuY3Rpb24oKXt9fSxudT1PYmplY3QuYXNzaWduLHJ1PXt9O2Z1bmN0aW9uIHBuKGUsdCxuKXt0aGlzLnByb3BzPWUsdGhpcy5jb250ZXh0PXQsdGhpcy5yZWZzPXJ1LHRoaXMudXBkYXRlcj1ufHx0dX1wbi5wcm90b3R5cGUuaXNSZWFjdENvbXBvbmVudD17fTtwbi5wcm90b3R5cGUuc2V0U3RhdGU9ZnVuY3Rpb24oZSx0KXtpZih0eXBlb2YgZSE9Im9iamVjdCImJnR5cGVvZiBlIT0iZnVuY3Rpb24iJiZlIT1udWxsKXRocm93IEVycm9yKCJzZXRTdGF0ZSguLi4pOiB0YWtlcyBhbiBvYmplY3Qgb2Ygc3RhdGUgdmFyaWFibGVzIHRvIHVwZGF0ZSBvciBhIGZ1bmN0aW9uIHdoaWNoIHJldHVybnMgYW4gb2JqZWN0IG9mIHN0YXRlIHZhcmlhYmxlcy4iKTt0aGlzLnVwZGF0ZXIuZW5xdWV1ZVNldFN0YXRlKHRoaXMsZSx0LCJzZXRTdGF0ZSIpfTtwbi5wcm90b3R5cGUuZm9yY2VVcGRhdGU9ZnVuY3Rpb24oZSl7dGhpcy51cGRhdGVyLmVucXVldWVGb3JjZVVwZGF0ZSh0aGlzLGUsImZvcmNlVXBkYXRlIil9O2Z1bmN0aW9uIGx1KCl7fWx1LnByb3RvdHlwZT1wbi5wcm90b3R5cGU7ZnVuY3Rpb24gR2koZSx0LG4pe3RoaXMucHJvcHM9ZSx0aGlzLmNvbnRleHQ9dCx0aGlzLnJlZnM9cnUsdGhpcy51cGRhdGVyPW58fHR1fXZhciBZaT1HaS5wcm90b3R5cGU9bmV3IGx1O1lpLmNvbnN0cnVjdG9yPUdpO251KFlpLHBuLnByb3RvdHlwZSk7WWkuaXNQdXJlUmVhY3RDb21wb25lbnQ9ITA7dmFyIFdvPUFycmF5LmlzQXJyYXksaXU9T2JqZWN0LnByb3RvdHlwZS5oYXNPd25Qcm9wZXJ0eSxYaT17Y3VycmVudDpudWxsfSxvdT17a2V5OiEwLHJlZjohMCxfX3NlbGY6ITAsX19zb3VyY2U6ITB9O2Z1bmN0aW9uIHN1KGUsdCxuKXt2YXIgcixsPXt9LGk9bnVsbCxvPW51bGw7aWYodCE9bnVsbClmb3IociBpbiB0LnJlZiE9PXZvaWQgMCYmKG89dC5yZWYpLHQua2V5IT09dm9pZCAwJiYoaT0iIit0LmtleSksdClpdS5jYWxsKHQscikmJiFvdS5oYXNPd25Qcm9wZXJ0eShyKSYmKGxbcl09dFtyXSk7dmFyIHM9YXJndW1lbnRzLmxlbmd0aC0yO2lmKHM9PT0xKWwuY2hpbGRyZW49bjtlbHNlIGlmKDE8cyl7Zm9yKHZhciBhPUFycmF5KHMpLGY9MDtmPHM7ZisrKWFbZl09YXJndW1lbnRzW2YrMl07bC5jaGlsZHJlbj1hfWlmKGUmJmUuZGVmYXVsdFByb3BzKWZvcihyIGluIHM9ZS5kZWZhdWx0UHJvcHMscylsW3JdPT09dm9pZCAwJiYobFtyXT1zW3JdKTtyZXR1cm57JCR0eXBlb2Y6dHIsdHlwZTplLGtleTppLHJlZjpvLHByb3BzOmwsX293bmVyOlhpLmN1cnJlbnR9fWZ1bmN0aW9uIE5jKGUsdCl7cmV0dXJueyQkdHlwZW9mOnRyLHR5cGU6ZS50eXBlLGtleTp0LHJlZjplLnJlZixwcm9wczplLnByb3BzLF9vd25lcjplLl9vd25lcn19ZnVuY3Rpb24gWmkoZSl7cmV0dXJuIHR5cGVvZiBlPT0ib2JqZWN0IiYmZSE9PW51bGwmJmUuJCR0eXBlb2Y9PT10cn1mdW5jdGlvbiBFYyhlKXt2YXIgdD17Ij0iOiI9MCIsIjoiOiI9MiJ9O3JldHVybiIkIitlLnJlcGxhY2UoL1s9Ol0vZyxmdW5jdGlvbihuKXtyZXR1cm4gdFtuXX0pfXZhciBLbz0vXC8rL2c7ZnVuY3Rpb24gQ2woZSx0KXtyZXR1cm4gdHlwZW9mIGU9PSJvYmplY3QiJiZlIT09bnVsbCYmZS5rZXkhPW51bGw/RWMoIiIrZS5rZXkpOnQudG9TdHJpbmcoMzYpfWZ1bmN0aW9uIEVyKGUsdCxuLHIsbCl7dmFyIGk9dHlwZW9mIGU7KGk9PT0idW5kZWZpbmVkInx8aT09PSJib29sZWFuIikmJihlPW51bGwpO3ZhciBvPSExO2lmKGU9PT1udWxsKW89ITA7ZWxzZSBzd2l0Y2goaSl7Y2FzZSJzdHJpbmciOmNhc2UibnVtYmVyIjpvPSEwO2JyZWFrO2Nhc2Uib2JqZWN0Ijpzd2l0Y2goZS4kJHR5cGVvZil7Y2FzZSB0cjpjYXNlIHBjOm89ITB9fWlmKG8pcmV0dXJuIG89ZSxsPWwobyksZT1yPT09IiI/Ii4iK0NsKG8sMCk6cixXbyhsKT8obj0iIixlIT1udWxsJiYobj1lLnJlcGxhY2UoS28sIiQmLyIpKyIvIiksRXIobCx0LG4sIiIsZnVuY3Rpb24oZil7cmV0dXJuIGZ9KSk6bCE9bnVsbCYmKFppKGwpJiYobD1OYyhsLG4rKCFsLmtleXx8byYmby5rZXk9PT1sLmtleT8iIjooIiIrbC5rZXkpLnJlcGxhY2UoS28sIiQmLyIpKyIvIikrZSkpLHQucHVzaChsKSksMTtpZihvPTAscj1yPT09IiI/Ii4iOnIrIjoiLFdvKGUpKWZvcih2YXIgcz0wO3M8ZS5sZW5ndGg7cysrKXtpPWVbc107dmFyIGE9citDbChpLHMpO28rPUVyKGksdCxuLGEsbCl9ZWxzZSBpZihhPWpjKGUpLHR5cGVvZiBhPT0iZnVuY3Rpb24iKWZvcihlPWEuY2FsbChlKSxzPTA7IShpPWUubmV4dCgpKS5kb25lOylpPWkudmFsdWUsYT1yK0NsKGkscysrKSxvKz1FcihpLHQsbixhLGwpO2Vsc2UgaWYoaT09PSJvYmplY3QiKXRocm93IHQ9U3RyaW5nKGUpLEVycm9yKCJPYmplY3RzIGFyZSBub3QgdmFsaWQgYXMgYSBSZWFjdCBjaGlsZCAoZm91bmQ6ICIrKHQ9PT0iW29iamVjdCBPYmplY3RdIj8ib2JqZWN0IHdpdGgga2V5cyB7IitPYmplY3Qua2V5cyhlKS5qb2luKCIsICIpKyJ9Ijp0KSsiKS4gSWYgeW91IG1lYW50IHRvIHJlbmRlciBhIGNvbGxlY3Rpb24gb2YgY2hpbGRyZW4sIHVzZSBhbiBhcnJheSBpbnN0ZWFkLiIpO3JldHVybiBvfWZ1bmN0aW9uIHVyKGUsdCxuKXtpZihlPT1udWxsKXJldHVybiBlO3ZhciByPVtdLGw9MDtyZXR1cm4gRXIoZSxyLCIiLCIiLGZ1bmN0aW9uKGkpe3JldHVybiB0LmNhbGwobixpLGwrKyl9KSxyfWZ1bmN0aW9uIENjKGUpe2lmKGUuX3N0YXR1cz09PS0xKXt2YXIgdD1lLl9yZXN1bHQ7dD10KCksdC50aGVuKGZ1bmN0aW9uKG4peyhlLl9zdGF0dXM9PT0wfHxlLl9zdGF0dXM9PT0tMSkmJihlLl9zdGF0dXM9MSxlLl9yZXN1bHQ9bil9LGZ1bmN0aW9uKG4peyhlLl9zdGF0dXM9PT0wfHxlLl9zdGF0dXM9PT0tMSkmJihlLl9zdGF0dXM9MixlLl9yZXN1bHQ9bil9KSxlLl9zdGF0dXM9PT0tMSYmKGUuX3N0YXR1cz0wLGUuX3Jlc3VsdD10KX1pZihlLl9zdGF0dXM9PT0xKXJldHVybiBlLl9yZXN1bHQuZGVmYXVsdDt0aHJvdyBlLl9yZXN1bHR9dmFyIGhlPXtjdXJyZW50Om51bGx9LENyPXt0cmFuc2l0aW9uOm51bGx9LF9jPXtSZWFjdEN1cnJlbnREaXNwYXRjaGVyOmhlLFJlYWN0Q3VycmVudEJhdGNoQ29uZmlnOkNyLFJlYWN0Q3VycmVudE93bmVyOlhpfTtmdW5jdGlvbiB1dSgpe3Rocm93IEVycm9yKCJhY3QoLi4uKSBpcyBub3Qgc3VwcG9ydGVkIGluIHByb2R1Y3Rpb24gYnVpbGRzIG9mIFJlYWN0LiIpfUQuQ2hpbGRyZW49e21hcDp1cixmb3JFYWNoOmZ1bmN0aW9uKGUsdCxuKXt1cihlLGZ1bmN0aW9uKCl7dC5hcHBseSh0aGlzLGFyZ3VtZW50cyl9LG4pfSxjb3VudDpmdW5jdGlvbihlKXt2YXIgdD0wO3JldHVybiB1cihlLGZ1bmN0aW9uKCl7dCsrfSksdH0sdG9BcnJheTpmdW5jdGlvbihlKXtyZXR1cm4gdXIoZSxmdW5jdGlvbih0KXtyZXR1cm4gdH0pfHxbXX0sb25seTpmdW5jdGlvbihlKXtpZighWmkoZSkpdGhyb3cgRXJyb3IoIlJlYWN0LkNoaWxkcmVuLm9ubHkgZXhwZWN0ZWQgdG8gcmVjZWl2ZSBhIHNpbmdsZSBSZWFjdCBlbGVtZW50IGNoaWxkLiIpO3JldHVybiBlfX07RC5Db21wb25lbnQ9cG47RC5GcmFnbWVudD1oYztELlByb2ZpbGVyPXZjO0QuUHVyZUNvbXBvbmVudD1HaTtELlN0cmljdE1vZGU9bWM7RC5TdXNwZW5zZT14YztELl9fU0VDUkVUX0lOVEVSTkFMU19ET19OT1RfVVNFX09SX1lPVV9XSUxMX0JFX0ZJUkVEPV9jO0QuYWN0PXV1O0QuY2xvbmVFbGVtZW50PWZ1bmN0aW9uKGUsdCxuKXtpZihlPT1udWxsKXRocm93IEVycm9yKCJSZWFjdC5jbG9uZUVsZW1lbnQoLi4uKTogVGhlIGFyZ3VtZW50IG11c3QgYmUgYSBSZWFjdCBlbGVtZW50LCBidXQgeW91IHBhc3NlZCAiK2UrIi4iKTt2YXIgcj1udSh7fSxlLnByb3BzKSxsPWUua2V5LGk9ZS5yZWYsbz1lLl9vd25lcjtpZih0IT1udWxsKXtpZih0LnJlZiE9PXZvaWQgMCYmKGk9dC5yZWYsbz1YaS5jdXJyZW50KSx0LmtleSE9PXZvaWQgMCYmKGw9IiIrdC5rZXkpLGUudHlwZSYmZS50eXBlLmRlZmF1bHRQcm9wcyl2YXIgcz1lLnR5cGUuZGVmYXVsdFByb3BzO2ZvcihhIGluIHQpaXUuY2FsbCh0LGEpJiYhb3UuaGFzT3duUHJvcGVydHkoYSkmJihyW2FdPXRbYV09PT12b2lkIDAmJnMhPT12b2lkIDA/c1thXTp0W2FdKX12YXIgYT1hcmd1bWVudHMubGVuZ3RoLTI7aWYoYT09PTEpci5jaGlsZHJlbj1uO2Vsc2UgaWYoMTxhKXtzPUFycmF5KGEpO2Zvcih2YXIgZj0wO2Y8YTtmKyspc1tmXT1hcmd1bWVudHNbZisyXTtyLmNoaWxkcmVuPXN9cmV0dXJueyQkdHlwZW9mOnRyLHR5cGU6ZS50eXBlLGtleTpsLHJlZjppLHByb3BzOnIsX293bmVyOm99fTtELmNyZWF0ZUNvbnRleHQ9ZnVuY3Rpb24oZSl7cmV0dXJuIGU9eyQkdHlwZW9mOmdjLF9jdXJyZW50VmFsdWU6ZSxfY3VycmVudFZhbHVlMjplLF90aHJlYWRDb3VudDowLFByb3ZpZGVyOm51bGwsQ29uc3VtZXI6bnVsbCxfZGVmYXVsdFZhbHVlOm51bGwsX2dsb2JhbE5hbWU6bnVsbH0sZS5Qcm92aWRlcj17JCR0eXBlb2Y6eWMsX2NvbnRleHQ6ZX0sZS5Db25zdW1lcj1lfTtELmNyZWF0ZUVsZW1lbnQ9c3U7RC5jcmVhdGVGYWN0b3J5PWZ1bmN0aW9uKGUpe3ZhciB0PXN1LmJpbmQobnVsbCxlKTtyZXR1cm4gdC50eXBlPWUsdH07RC5jcmVhdGVSZWY9ZnVuY3Rpb24oKXtyZXR1cm57Y3VycmVudDpudWxsfX07RC5mb3J3YXJkUmVmPWZ1bmN0aW9uKGUpe3JldHVybnskJHR5cGVvZjp3YyxyZW5kZXI6ZX19O0QuaXNWYWxpZEVsZW1lbnQ9Wmk7RC5sYXp5PWZ1bmN0aW9uKGUpe3JldHVybnskJHR5cGVvZjprYyxfcGF5bG9hZDp7X3N0YXR1czotMSxfcmVzdWx0OmV9LF9pbml0OkNjfX07RC5tZW1vPWZ1bmN0aW9uKGUsdCl7cmV0dXJueyQkdHlwZW9mOlNjLHR5cGU6ZSxjb21wYXJlOnQ9PT12b2lkIDA/bnVsbDp0fX07RC5zdGFydFRyYW5zaXRpb249ZnVuY3Rpb24oZSl7dmFyIHQ9Q3IudHJhbnNpdGlvbjtDci50cmFuc2l0aW9uPXt9O3RyeXtlKCl9ZmluYWxseXtDci50cmFuc2l0aW9uPXR9fTtELnVuc3RhYmxlX2FjdD11dTtELnVzZUNhbGxiYWNrPWZ1bmN0aW9uKGUsdCl7cmV0dXJuIGhlLmN1cnJlbnQudXNlQ2FsbGJhY2soZSx0KX07RC51c2VDb250ZXh0PWZ1bmN0aW9uKGUpe3JldHVybiBoZS5jdXJyZW50LnVzZUNvbnRleHQoZSl9O0QudXNlRGVidWdWYWx1ZT1mdW5jdGlvbigpe307RC51c2VEZWZlcnJlZFZhbHVlPWZ1bmN0aW9uKGUpe3JldHVybiBoZS5jdXJyZW50LnVzZURlZmVycmVkVmFsdWUoZSl9O0QudXNlRWZmZWN0PWZ1bmN0aW9uKGUsdCl7cmV0dXJuIGhlLmN1cnJlbnQudXNlRWZmZWN0KGUsdCl9O0QudXNlSWQ9ZnVuY3Rpb24oKXtyZXR1cm4gaGUuY3VycmVudC51c2VJZCgpfTtELnVzZUltcGVyYXRpdmVIYW5kbGU9ZnVuY3Rpb24oZSx0LG4pe3JldHVybiBoZS5jdXJyZW50LnVzZUltcGVyYXRpdmVIYW5kbGUoZSx0LG4pfTtELnVzZUluc2VydGlvbkVmZmVjdD1mdW5jdGlvbihlLHQpe3JldHVybiBoZS5jdXJyZW50LnVzZUluc2VydGlvbkVmZmVjdChlLHQpfTtELnVzZUxheW91dEVmZmVjdD1mdW5jdGlvbihlLHQpe3JldHVybiBoZS5jdXJyZW50LnVzZUxheW91dEVmZmVjdChlLHQpfTtELnVzZU1lbW89ZnVuY3Rpb24oZSx0KXtyZXR1cm4gaGUuY3VycmVudC51c2VNZW1vKGUsdCl9O0QudXNlUmVkdWNlcj1mdW5jdGlvbihlLHQsbil7cmV0dXJuIGhlLmN1cnJlbnQudXNlUmVkdWNlcihlLHQsbil9O0QudXNlUmVmPWZ1bmN0aW9uKGUpe3JldHVybiBoZS5jdXJyZW50LnVzZVJlZihlKX07RC51c2VTdGF0ZT1mdW5jdGlvbihlKXtyZXR1cm4gaGUuY3VycmVudC51c2VTdGF0ZShlKX07RC51c2VTeW5jRXh0ZXJuYWxTdG9yZT1mdW5jdGlvbihlLHQsbil7cmV0dXJuIGhlLmN1cnJlbnQudXNlU3luY0V4dGVybmFsU3RvcmUoZSx0LG4pfTtELnVzZVRyYW5zaXRpb249ZnVuY3Rpb24oKXtyZXR1cm4gaGUuY3VycmVudC51c2VUcmFuc2l0aW9uKCl9O0QudmVyc2lvbj0iMTguMy4xIjtldS5leHBvcnRzPUQ7dmFyIHo9ZXUuZXhwb3J0cztjb25zdCBQYz1mYyh6KTsvKioKICogQGxpY2Vuc2UgUmVhY3QKICogcmVhY3QtanN4LXJ1bnRpbWUucHJvZHVjdGlvbi5taW4uanMKICoKICogQ29weXJpZ2h0IChjKSBGYWNlYm9vaywgSW5jLiBhbmQgaXRzIGFmZmlsaWF0ZXMuCiAqCiAqIFRoaXMgc291cmNlIGNvZGUgaXMgbGljZW5zZWQgdW5kZXIgdGhlIE1JVCBsaWNlbnNlIGZvdW5kIGluIHRoZQogKiBMSUNFTlNFIGZpbGUgaW4gdGhlIHJvb3QgZGlyZWN0b3J5IG9mIHRoaXMgc291cmNlIHRyZWUuCiAqL3ZhciB6Yz16LFRjPVN5bWJvbC5mb3IoInJlYWN0LmVsZW1lbnQiKSxMYz1TeW1ib2wuZm9yKCJyZWFjdC5mcmFnbWVudCIpLFJjPU9iamVjdC5wcm90b3R5cGUuaGFzT3duUHJvcGVydHksT2M9emMuX19TRUNSRVRfSU5URVJOQUxTX0RPX05PVF9VU0VfT1JfWU9VX1dJTExfQkVfRklSRUQuUmVhY3RDdXJyZW50T3duZXIsSWM9e2tleTohMCxyZWY6ITAsX19zZWxmOiEwLF9fc291cmNlOiEwfTtmdW5jdGlvbiBhdShlLHQsbil7dmFyIHIsbD17fSxpPW51bGwsbz1udWxsO24hPT12b2lkIDAmJihpPSIiK24pLHQua2V5IT09dm9pZCAwJiYoaT0iIit0LmtleSksdC5yZWYhPT12b2lkIDAmJihvPXQucmVmKTtmb3IociBpbiB0KVJjLmNhbGwodCxyKSYmIUljLmhhc093blByb3BlcnR5KHIpJiYobFtyXT10W3JdKTtpZihlJiZlLmRlZmF1bHRQcm9wcylmb3IociBpbiB0PWUuZGVmYXVsdFByb3BzLHQpbFtyXT09PXZvaWQgMCYmKGxbcl09dFtyXSk7cmV0dXJueyQkdHlwZW9mOlRjLHR5cGU6ZSxrZXk6aSxyZWY6byxwcm9wczpsLF9vd25lcjpPYy5jdXJyZW50fX1zbC5GcmFnbWVudD1MYztzbC5qc3g9YXU7c2wuanN4cz1hdTticy5leHBvcnRzPXNsO3ZhciB1PWJzLmV4cG9ydHMscWw9e30sY3U9e2V4cG9ydHM6e319LEVlPXt9LGR1PXtleHBvcnRzOnt9fSxmdT17fTsvKioKICogQGxpY2Vuc2UgUmVhY3QKICogc2NoZWR1bGVyLnByb2R1Y3Rpb24ubWluLmpzCiAqCiAqIENvcHlyaWdodCAoYykgRmFjZWJvb2ssIEluYy4gYW5kIGl0cyBhZmZpbGlhdGVzLgogKgogKiBUaGlzIHNvdXJjZSBjb2RlIGlzIGxpY2Vuc2VkIHVuZGVyIHRoZSBNSVQgbGljZW5zZSBmb3VuZCBpbiB0aGUKICogTElDRU5TRSBmaWxlIGluIHRoZSByb290IGRpcmVjdG9yeSBvZiB0aGlzIHNvdXJjZSB0cmVlLgogKi8oZnVuY3Rpb24oZSl7ZnVuY3Rpb24gdChDLEkpe3ZhciBNPUMubGVuZ3RoO0MucHVzaChJKTtlOmZvcig7MDxNOyl7dmFyIFY9TS0xPj4+MSxYPUNbVl07aWYoMDxsKFgsSSkpQ1tWXT1JLENbTV09WCxNPVY7ZWxzZSBicmVhayBlfX1mdW5jdGlvbiBuKEMpe3JldHVybiBDLmxlbmd0aD09PTA/bnVsbDpDWzBdfWZ1bmN0aW9uIHIoQyl7aWYoQy5sZW5ndGg9PT0wKXJldHVybiBudWxsO3ZhciBJPUNbMF0sTT1DLnBvcCgpO2lmKE0hPT1JKXtDWzBdPU07ZTpmb3IodmFyIFY9MCxYPUMubGVuZ3RoLG9yPVg+Pj4xO1Y8b3I7KXt2YXIganQ9MiooVisxKS0xLEVsPUNbanRdLE50PWp0KzEsc3I9Q1tOdF07aWYoMD5sKEVsLE0pKU50PFgmJjA+bChzcixFbCk/KENbVl09c3IsQ1tOdF09TSxWPU50KTooQ1tWXT1FbCxDW2p0XT1NLFY9anQpO2Vsc2UgaWYoTnQ8WCYmMD5sKHNyLE0pKUNbVl09c3IsQ1tOdF09TSxWPU50O2Vsc2UgYnJlYWsgZX19cmV0dXJuIEl9ZnVuY3Rpb24gbChDLEkpe3ZhciBNPUMuc29ydEluZGV4LUkuc29ydEluZGV4O3JldHVybiBNIT09MD9NOkMuaWQtSS5pZH1pZih0eXBlb2YgcGVyZm9ybWFuY2U9PSJvYmplY3QiJiZ0eXBlb2YgcGVyZm9ybWFuY2Uubm93PT0iZnVuY3Rpb24iKXt2YXIgaT1wZXJmb3JtYW5jZTtlLnVuc3RhYmxlX25vdz1mdW5jdGlvbigpe3JldHVybiBpLm5vdygpfX1lbHNle3ZhciBvPURhdGUscz1vLm5vdygpO2UudW5zdGFibGVfbm93PWZ1bmN0aW9uKCl7cmV0dXJuIG8ubm93KCktc319dmFyIGE9W10sZj1bXSxoPTEseT1udWxsLHY9Myx3PSExLFM9ITEsaz0hMSxSPXR5cGVvZiBzZXRUaW1lb3V0PT0iZnVuY3Rpb24iP3NldFRpbWVvdXQ6bnVsbCxkPXR5cGVvZiBjbGVhclRpbWVvdXQ9PSJmdW5jdGlvbiI/Y2xlYXJUaW1lb3V0Om51bGwsYz10eXBlb2Ygc2V0SW1tZWRpYXRlPCJ1Ij9zZXRJbW1lZGlhdGU6bnVsbDt0eXBlb2YgbmF2aWdhdG9yPCJ1IiYmbmF2aWdhdG9yLnNjaGVkdWxpbmchPT12b2lkIDAmJm5hdmlnYXRvci5zY2hlZHVsaW5nLmlzSW5wdXRQZW5kaW5nIT09dm9pZCAwJiZuYXZpZ2F0b3Iuc2NoZWR1bGluZy5pc0lucHV0UGVuZGluZy5iaW5kKG5hdmlnYXRvci5zY2hlZHVsaW5nKTtmdW5jdGlvbiBwKEMpe2Zvcih2YXIgST1uKGYpO0khPT1udWxsOyl7aWYoSS5jYWxsYmFjaz09PW51bGwpcihmKTtlbHNlIGlmKEkuc3RhcnRUaW1lPD1DKXIoZiksSS5zb3J0SW5kZXg9SS5leHBpcmF0aW9uVGltZSx0KGEsSSk7ZWxzZSBicmVhaztJPW4oZil9fWZ1bmN0aW9uIGcoQyl7aWYoaz0hMSxwKEMpLCFTKWlmKG4oYSkhPT1udWxsKVM9ITAsTihFKTtlbHNle3ZhciBJPW4oZik7SSE9PW51bGwmJmxlKGcsSS5zdGFydFRpbWUtQyl9fWZ1bmN0aW9uIEUoQyxJKXtTPSExLGsmJihrPSExLGQoTCksTD0tMSksdz0hMDt2YXIgTT12O3RyeXtmb3IocChJKSx5PW4oYSk7eSE9PW51bGwmJighKHkuZXhwaXJhdGlvblRpbWU+SSl8fEMmJiFPKCkpOyl7dmFyIFY9eS5jYWxsYmFjaztpZih0eXBlb2YgVj09ImZ1bmN0aW9uIil7eS5jYWxsYmFjaz1udWxsLHY9eS5wcmlvcml0eUxldmVsO3ZhciBYPVYoeS5leHBpcmF0aW9uVGltZTw9SSk7ST1lLnVuc3RhYmxlX25vdygpLHR5cGVvZiBYPT0iZnVuY3Rpb24iP3kuY2FsbGJhY2s9WDp5PT09bihhKSYmcihhKSxwKEkpfWVsc2UgcihhKTt5PW4oYSl9aWYoeSE9PW51bGwpdmFyIG9yPSEwO2Vsc2V7dmFyIGp0PW4oZik7anQhPT1udWxsJiZsZShnLGp0LnN0YXJ0VGltZS1JKSxvcj0hMX1yZXR1cm4gb3J9ZmluYWxseXt5PW51bGwsdj1NLHc9ITF9fXZhciBfPSExLFA9bnVsbCxMPS0xLCQ9NSxtPS0xO2Z1bmN0aW9uIE8oKXtyZXR1cm4hKGUudW5zdGFibGVfbm93KCktbTwkKX1mdW5jdGlvbiB0ZSgpe2lmKFAhPT1udWxsKXt2YXIgQz1lLnVuc3RhYmxlX25vdygpO209Qzt2YXIgST0hMDt0cnl7ST1QKCEwLEMpfWZpbmFsbHl7ST9LZSgpOihfPSExLFA9bnVsbCl9fWVsc2UgXz0hMX12YXIgS2U7aWYodHlwZW9mIGM9PSJmdW5jdGlvbiIpS2U9ZnVuY3Rpb24oKXtjKHRlKX07ZWxzZSBpZih0eXBlb2YgTWVzc2FnZUNoYW5uZWw8InUiKXt2YXIgUWU9bmV3IE1lc3NhZ2VDaGFubmVsLE5sPVFlLnBvcnQyO1FlLnBvcnQxLm9ubWVzc2FnZT10ZSxLZT1mdW5jdGlvbigpe05sLnBvc3RNZXNzYWdlKG51bGwpfX1lbHNlIEtlPWZ1bmN0aW9uKCl7Uih0ZSwwKX07ZnVuY3Rpb24gTihDKXtQPUMsX3x8KF89ITAsS2UoKSl9ZnVuY3Rpb24gbGUoQyxJKXtMPVIoZnVuY3Rpb24oKXtDKGUudW5zdGFibGVfbm93KCkpfSxJKX1lLnVuc3RhYmxlX0lkbGVQcmlvcml0eT01LGUudW5zdGFibGVfSW1tZWRpYXRlUHJpb3JpdHk9MSxlLnVuc3RhYmxlX0xvd1ByaW9yaXR5PTQsZS51bnN0YWJsZV9Ob3JtYWxQcmlvcml0eT0zLGUudW5zdGFibGVfUHJvZmlsaW5nPW51bGwsZS51bnN0YWJsZV9Vc2VyQmxvY2tpbmdQcmlvcml0eT0yLGUudW5zdGFibGVfY2FuY2VsQ2FsbGJhY2s9ZnVuY3Rpb24oQyl7Qy5jYWxsYmFjaz1udWxsfSxlLnVuc3RhYmxlX2NvbnRpbnVlRXhlY3V0aW9uPWZ1bmN0aW9uKCl7U3x8d3x8KFM9ITAsTihFKSl9LGUudW5zdGFibGVfZm9yY2VGcmFtZVJhdGU9ZnVuY3Rpb24oQyl7MD5DfHwxMjU8Qz9jb25zb2xlLmVycm9yKCJmb3JjZUZyYW1lUmF0ZSB0YWtlcyBhIHBvc2l0aXZlIGludCBiZXR3ZWVuIDAgYW5kIDEyNSwgZm9yY2luZyBmcmFtZSByYXRlcyBoaWdoZXIgdGhhbiAxMjUgZnBzIGlzIG5vdCBzdXBwb3J0ZWQiKTokPTA8Qz9NYXRoLmZsb29yKDFlMy9DKTo1fSxlLnVuc3RhYmxlX2dldEN1cnJlbnRQcmlvcml0eUxldmVsPWZ1bmN0aW9uKCl7cmV0dXJuIHZ9LGUudW5zdGFibGVfZ2V0Rmlyc3RDYWxsYmFja05vZGU9ZnVuY3Rpb24oKXtyZXR1cm4gbihhKX0sZS51bnN0YWJsZV9uZXh0PWZ1bmN0aW9uKEMpe3N3aXRjaCh2KXtjYXNlIDE6Y2FzZSAyOmNhc2UgMzp2YXIgST0zO2JyZWFrO2RlZmF1bHQ6ST12fXZhciBNPXY7dj1JO3RyeXtyZXR1cm4gQygpfWZpbmFsbHl7dj1NfX0sZS51bnN0YWJsZV9wYXVzZUV4ZWN1dGlvbj1mdW5jdGlvbigpe30sZS51bnN0YWJsZV9yZXF1ZXN0UGFpbnQ9ZnVuY3Rpb24oKXt9LGUudW5zdGFibGVfcnVuV2l0aFByaW9yaXR5PWZ1bmN0aW9uKEMsSSl7c3dpdGNoKEMpe2Nhc2UgMTpjYXNlIDI6Y2FzZSAzOmNhc2UgNDpjYXNlIDU6YnJlYWs7ZGVmYXVsdDpDPTN9dmFyIE09djt2PUM7dHJ5e3JldHVybiBJKCl9ZmluYWxseXt2PU19fSxlLnVuc3RhYmxlX3NjaGVkdWxlQ2FsbGJhY2s9ZnVuY3Rpb24oQyxJLE0pe3ZhciBWPWUudW5zdGFibGVfbm93KCk7c3dpdGNoKHR5cGVvZiBNPT0ib2JqZWN0IiYmTSE9PW51bGw/KE09TS5kZWxheSxNPXR5cGVvZiBNPT0ibnVtYmVyIiYmMDxNP1YrTTpWKTpNPVYsQyl7Y2FzZSAxOnZhciBYPS0xO2JyZWFrO2Nhc2UgMjpYPTI1MDticmVhaztjYXNlIDU6WD0xMDczNzQxODIzO2JyZWFrO2Nhc2UgNDpYPTFlNDticmVhaztkZWZhdWx0Olg9NWUzfXJldHVybiBYPU0rWCxDPXtpZDpoKyssY2FsbGJhY2s6SSxwcmlvcml0eUxldmVsOkMsc3RhcnRUaW1lOk0sZXhwaXJhdGlvblRpbWU6WCxzb3J0SW5kZXg6LTF9LE0+Vj8oQy5zb3J0SW5kZXg9TSx0KGYsQyksbihhKT09PW51bGwmJkM9PT1uKGYpJiYoaz8oZChMKSxMPS0xKTprPSEwLGxlKGcsTS1WKSkpOihDLnNvcnRJbmRleD1YLHQoYSxDKSxTfHx3fHwoUz0hMCxOKEUpKSksQ30sZS51bnN0YWJsZV9zaG91bGRZaWVsZD1PLGUudW5zdGFibGVfd3JhcENhbGxiYWNrPWZ1bmN0aW9uKEMpe3ZhciBJPXY7cmV0dXJuIGZ1bmN0aW9uKCl7dmFyIE09djt2PUk7dHJ5e3JldHVybiBDLmFwcGx5KHRoaXMsYXJndW1lbnRzKX1maW5hbGx5e3Y9TX19fX0pKGZ1KTtkdS5leHBvcnRzPWZ1O3ZhciBNYz1kdS5leHBvcnRzOy8qKgogKiBAbGljZW5zZSBSZWFjdAogKiByZWFjdC1kb20ucHJvZHVjdGlvbi5taW4uanMKICoKICogQ29weXJpZ2h0IChjKSBGYWNlYm9vaywgSW5jLiBhbmQgaXRzIGFmZmlsaWF0ZXMuCiAqCiAqIFRoaXMgc291cmNlIGNvZGUgaXMgbGljZW5zZWQgdW5kZXIgdGhlIE1JVCBsaWNlbnNlIGZvdW5kIGluIHRoZQogKiBMSUNFTlNFIGZpbGUgaW4gdGhlIHJvb3QgZGlyZWN0b3J5IG9mIHRoaXMgc291cmNlIHRyZWUuCiAqL3ZhciBEYz16LE5lPU1jO2Z1bmN0aW9uIHgoZSl7Zm9yKHZhciB0PSJodHRwczovL3JlYWN0anMub3JnL2RvY3MvZXJyb3ItZGVjb2Rlci5odG1sP2ludmFyaWFudD0iK2Usbj0xO248YXJndW1lbnRzLmxlbmd0aDtuKyspdCs9IiZhcmdzW109IitlbmNvZGVVUklDb21wb25lbnQoYXJndW1lbnRzW25dKTtyZXR1cm4iTWluaWZpZWQgUmVhY3QgZXJyb3IgIyIrZSsiOyB2aXNpdCAiK3QrIiBmb3IgdGhlIGZ1bGwgbWVzc2FnZSBvciB1c2UgdGhlIG5vbi1taW5pZmllZCBkZXYgZW52aXJvbm1lbnQgZm9yIGZ1bGwgZXJyb3JzIGFuZCBhZGRpdGlvbmFsIGhlbHBmdWwgd2FybmluZ3MuIn12YXIgcHU9bmV3IFNldCwkbj17fTtmdW5jdGlvbiAkdChlLHQpe29uKGUsdCksb24oZSsiQ2FwdHVyZSIsdCl9ZnVuY3Rpb24gb24oZSx0KXtmb3IoJG5bZV09dCxlPTA7ZTx0Lmxlbmd0aDtlKyspcHUuYWRkKHRbZV0pfXZhciBxZT0hKHR5cGVvZiB3aW5kb3c+InUifHx0eXBlb2Ygd2luZG93LmRvY3VtZW50PiJ1Inx8dHlwZW9mIHdpbmRvdy5kb2N1bWVudC5jcmVhdGVFbGVtZW50PiJ1IiksYmw9T2JqZWN0LnByb3RvdHlwZS5oYXNPd25Qcm9wZXJ0eSxGYz0vXls6QS1aX2Etelx1MDBDMC1cdTAwRDZcdTAwRDgtXHUwMEY2XHUwMEY4LVx1MDJGRlx1MDM3MC1cdTAzN0RcdTAzN0YtXHUxRkZGXHUyMDBDLVx1MjAwRFx1MjA3MC1cdTIxOEZcdTJDMDAtXHUyRkVGXHUzMDAxLVx1RDdGRlx1RjkwMC1cdUZEQ0ZcdUZERjAtXHVGRkZEXVs6QS1aX2Etelx1MDBDMC1cdTAwRDZcdTAwRDgtXHUwMEY2XHUwMEY4LVx1MDJGRlx1MDM3MC1cdTAzN0RcdTAzN0YtXHUxRkZGXHUyMDBDLVx1MjAwRFx1MjA3MC1cdTIxOEZcdTJDMDAtXHUyRkVGXHUzMDAxLVx1RDdGRlx1RjkwMC1cdUZEQ0ZcdUZERjAtXHVGRkZEXC0uMC05XHUwMEI3XHUwMzAwLVx1MDM2Rlx1MjAzRi1cdTIwNDBdKiQvLFFvPXt9LEdvPXt9O2Z1bmN0aW9uICRjKGUpe3JldHVybiBibC5jYWxsKEdvLGUpPyEwOmJsLmNhbGwoUW8sZSk/ITE6RmMudGVzdChlKT9Hb1tlXT0hMDooUW9bZV09ITAsITEpfWZ1bmN0aW9uIEFjKGUsdCxuLHIpe2lmKG4hPT1udWxsJiZuLnR5cGU9PT0wKXJldHVybiExO3N3aXRjaCh0eXBlb2YgdCl7Y2FzZSJmdW5jdGlvbiI6Y2FzZSJzeW1ib2wiOnJldHVybiEwO2Nhc2UiYm9vbGVhbiI6cmV0dXJuIHI/ITE6biE9PW51bGw/IW4uYWNjZXB0c0Jvb2xlYW5zOihlPWUudG9Mb3dlckNhc2UoKS5zbGljZSgwLDUpLGUhPT0iZGF0YS0iJiZlIT09ImFyaWEtIik7ZGVmYXVsdDpyZXR1cm4hMX19ZnVuY3Rpb24gVWMoZSx0LG4scil7aWYodD09PW51bGx8fHR5cGVvZiB0PiJ1Inx8QWMoZSx0LG4scikpcmV0dXJuITA7aWYocilyZXR1cm4hMTtpZihuIT09bnVsbClzd2l0Y2gobi50eXBlKXtjYXNlIDM6cmV0dXJuIXQ7Y2FzZSA0OnJldHVybiB0PT09ITE7Y2FzZSA1OnJldHVybiBpc05hTih0KTtjYXNlIDY6cmV0dXJuIGlzTmFOKHQpfHwxPnR9cmV0dXJuITF9ZnVuY3Rpb24gbWUoZSx0LG4scixsLGksbyl7dGhpcy5hY2NlcHRzQm9vbGVhbnM9dD09PTJ8fHQ9PT0zfHx0PT09NCx0aGlzLmF0dHJpYnV0ZU5hbWU9cix0aGlzLmF0dHJpYnV0ZU5hbWVzcGFjZT1sLHRoaXMubXVzdFVzZVByb3BlcnR5PW4sdGhpcy5wcm9wZXJ0eU5hbWU9ZSx0aGlzLnR5cGU9dCx0aGlzLnNhbml0aXplVVJMPWksdGhpcy5yZW1vdmVFbXB0eVN0cmluZz1vfXZhciBzZT17fTsiY2hpbGRyZW4gZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwgZGVmYXVsdFZhbHVlIGRlZmF1bHRDaGVja2VkIGlubmVySFRNTCBzdXBwcmVzc0NvbnRlbnRFZGl0YWJsZVdhcm5pbmcgc3VwcHJlc3NIeWRyYXRpb25XYXJuaW5nIHN0eWxlIi5zcGxpdCgiICIpLmZvckVhY2goZnVuY3Rpb24oZSl7c2VbZV09bmV3IG1lKGUsMCwhMSxlLG51bGwsITEsITEpfSk7W1siYWNjZXB0Q2hhcnNldCIsImFjY2VwdC1jaGFyc2V0Il0sWyJjbGFzc05hbWUiLCJjbGFzcyJdLFsiaHRtbEZvciIsImZvciJdLFsiaHR0cEVxdWl2IiwiaHR0cC1lcXVpdiJdXS5mb3JFYWNoKGZ1bmN0aW9uKGUpe3ZhciB0PWVbMF07c2VbdF09bmV3IG1lKHQsMSwhMSxlWzFdLG51bGwsITEsITEpfSk7WyJjb250ZW50RWRpdGFibGUiLCJkcmFnZ2FibGUiLCJzcGVsbENoZWNrIiwidmFsdWUiXS5mb3JFYWNoKGZ1bmN0aW9uKGUpe3NlW2VdPW5ldyBtZShlLDIsITEsZS50b0xvd2VyQ2FzZSgpLG51bGwsITEsITEpfSk7WyJhdXRvUmV2ZXJzZSIsImV4dGVybmFsUmVzb3VyY2VzUmVxdWlyZWQiLCJmb2N1c2FibGUiLCJwcmVzZXJ2ZUFscGhhIl0uZm9yRWFjaChmdW5jdGlvbihlKXtzZVtlXT1uZXcgbWUoZSwyLCExLGUsbnVsbCwhMSwhMSl9KTsiYWxsb3dGdWxsU2NyZWVuIGFzeW5jIGF1dG9Gb2N1cyBhdXRvUGxheSBjb250cm9scyBkZWZhdWx0IGRlZmVyIGRpc2FibGVkIGRpc2FibGVQaWN0dXJlSW5QaWN0dXJlIGRpc2FibGVSZW1vdGVQbGF5YmFjayBmb3JtTm9WYWxpZGF0ZSBoaWRkZW4gbG9vcCBub01vZHVsZSBub1ZhbGlkYXRlIG9wZW4gcGxheXNJbmxpbmUgcmVhZE9ubHkgcmVxdWlyZWQgcmV2ZXJzZWQgc2NvcGVkIHNlYW1sZXNzIGl0ZW1TY29wZSIuc3BsaXQoIiAiKS5mb3JFYWNoKGZ1bmN0aW9uKGUpe3NlW2VdPW5ldyBtZShlLDMsITEsZS50b0xvd2VyQ2FzZSgpLG51bGwsITEsITEpfSk7WyJjaGVja2VkIiwibXVsdGlwbGUiLCJtdXRlZCIsInNlbGVjdGVkIl0uZm9yRWFjaChmdW5jdGlvbihlKXtzZVtlXT1uZXcgbWUoZSwzLCEwLGUsbnVsbCwhMSwhMSl9KTtbImNhcHR1cmUiLCJkb3dubG9hZCJdLmZvckVhY2goZnVuY3Rpb24oZSl7c2VbZV09bmV3IG1lKGUsNCwhMSxlLG51bGwsITEsITEpfSk7WyJjb2xzIiwicm93cyIsInNpemUiLCJzcGFuIl0uZm9yRWFjaChmdW5jdGlvbihlKXtzZVtlXT1uZXcgbWUoZSw2LCExLGUsbnVsbCwhMSwhMSl9KTtbInJvd1NwYW4iLCJzdGFydCJdLmZvckVhY2goZnVuY3Rpb24oZSl7c2VbZV09bmV3IG1lKGUsNSwhMSxlLnRvTG93ZXJDYXNlKCksbnVsbCwhMSwhMSl9KTt2YXIgSmk9L1tcLTpdKFthLXpdKS9nO2Z1bmN0aW9uIHFpKGUpe3JldHVybiBlWzFdLnRvVXBwZXJDYXNlKCl9ImFjY2VudC1oZWlnaHQgYWxpZ25tZW50LWJhc2VsaW5lIGFyYWJpYy1mb3JtIGJhc2VsaW5lLXNoaWZ0IGNhcC1oZWlnaHQgY2xpcC1wYXRoIGNsaXAtcnVsZSBjb2xvci1pbnRlcnBvbGF0aW9uIGNvbG9yLWludGVycG9sYXRpb24tZmlsdGVycyBjb2xvci1wcm9maWxlIGNvbG9yLXJlbmRlcmluZyBkb21pbmFudC1iYXNlbGluZSBlbmFibGUtYmFja2dyb3VuZCBmaWxsLW9wYWNpdHkgZmlsbC1ydWxlIGZsb29kLWNvbG9yIGZsb29kLW9wYWNpdHkgZm9udC1mYW1pbHkgZm9udC1zaXplIGZvbnQtc2l6ZS1hZGp1c3QgZm9udC1zdHJldGNoIGZvbnQtc3R5bGUgZm9udC12YXJpYW50IGZvbnQtd2VpZ2h0IGdseXBoLW5hbWUgZ2x5cGgtb3JpZW50YXRpb24taG9yaXpvbnRhbCBnbHlwaC1vcmllbnRhdGlvbi12ZXJ0aWNhbCBob3Jpei1hZHYteCBob3Jpei1vcmlnaW4teCBpbWFnZS1yZW5kZXJpbmcgbGV0dGVyLXNwYWNpbmcgbGlnaHRpbmctY29sb3IgbWFya2VyLWVuZCBtYXJrZXItbWlkIG1hcmtlci1zdGFydCBvdmVybGluZS1wb3NpdGlvbiBvdmVybGluZS10aGlja25lc3MgcGFpbnQtb3JkZXIgcGFub3NlLTEgcG9pbnRlci1ldmVudHMgcmVuZGVyaW5nLWludGVudCBzaGFwZS1yZW5kZXJpbmcgc3RvcC1jb2xvciBzdG9wLW9wYWNpdHkgc3RyaWtldGhyb3VnaC1wb3NpdGlvbiBzdHJpa2V0aHJvdWdoLXRoaWNrbmVzcyBzdHJva2UtZGFzaGFycmF5IHN0cm9rZS1kYXNob2Zmc2V0IHN0cm9rZS1saW5lY2FwIHN0cm9rZS1saW5lam9pbiBzdHJva2UtbWl0ZXJsaW1pdCBzdHJva2Utb3BhY2l0eSBzdHJva2Utd2lkdGggdGV4dC1hbmNob3IgdGV4dC1kZWNvcmF0aW9uIHRleHQtcmVuZGVyaW5nIHVuZGVybGluZS1wb3NpdGlvbiB1bmRlcmxpbmUtdGhpY2tuZXNzIHVuaWNvZGUtYmlkaSB1bmljb2RlLXJhbmdlIHVuaXRzLXBlci1lbSB2LWFscGhhYmV0aWMgdi1oYW5naW5nIHYtaWRlb2dyYXBoaWMgdi1tYXRoZW1hdGljYWwgdmVjdG9yLWVmZmVjdCB2ZXJ0LWFkdi15IHZlcnQtb3JpZ2luLXggdmVydC1vcmlnaW4teSB3b3JkLXNwYWNpbmcgd3JpdGluZy1tb2RlIHhtbG5zOnhsaW5rIHgtaGVpZ2h0Ii5zcGxpdCgiICIpLmZvckVhY2goZnVuY3Rpb24oZSl7dmFyIHQ9ZS5yZXBsYWNlKEppLHFpKTtzZVt0XT1uZXcgbWUodCwxLCExLGUsbnVsbCwhMSwhMSl9KTsieGxpbms6YWN0dWF0ZSB4bGluazphcmNyb2xlIHhsaW5rOnJvbGUgeGxpbms6c2hvdyB4bGluazp0aXRsZSB4bGluazp0eXBlIi5zcGxpdCgiICIpLmZvckVhY2goZnVuY3Rpb24oZSl7dmFyIHQ9ZS5yZXBsYWNlKEppLHFpKTtzZVt0XT1uZXcgbWUodCwxLCExLGUsImh0dHA6Ly93d3cudzMub3JnLzE5OTkveGxpbmsiLCExLCExKX0pO1sieG1sOmJhc2UiLCJ4bWw6bGFuZyIsInhtbDpzcGFjZSJdLmZvckVhY2goZnVuY3Rpb24oZSl7dmFyIHQ9ZS5yZXBsYWNlKEppLHFpKTtzZVt0XT1uZXcgbWUodCwxLCExLGUsImh0dHA6Ly93d3cudzMub3JnL1hNTC8xOTk4L25hbWVzcGFjZSIsITEsITEpfSk7WyJ0YWJJbmRleCIsImNyb3NzT3JpZ2luIl0uZm9yRWFjaChmdW5jdGlvbihlKXtzZVtlXT1uZXcgbWUoZSwxLCExLGUudG9Mb3dlckNhc2UoKSxudWxsLCExLCExKX0pO3NlLnhsaW5rSHJlZj1uZXcgbWUoInhsaW5rSHJlZiIsMSwhMSwieGxpbms6aHJlZiIsImh0dHA6Ly93d3cudzMub3JnLzE5OTkveGxpbmsiLCEwLCExKTtbInNyYyIsImhyZWYiLCJhY3Rpb24iLCJmb3JtQWN0aW9uIl0uZm9yRWFjaChmdW5jdGlvbihlKXtzZVtlXT1uZXcgbWUoZSwxLCExLGUudG9Mb3dlckNhc2UoKSxudWxsLCEwLCEwKX0pO2Z1bmN0aW9uIGJpKGUsdCxuLHIpe3ZhciBsPXNlLmhhc093blByb3BlcnR5KHQpP3NlW3RdOm51bGw7KGwhPT1udWxsP2wudHlwZSE9PTA6cnx8ISgyPHQubGVuZ3RoKXx8dFswXSE9PSJvIiYmdFswXSE9PSJPInx8dFsxXSE9PSJuIiYmdFsxXSE9PSJOIikmJihVYyh0LG4sbCxyKSYmKG49bnVsbCkscnx8bD09PW51bGw/JGModCkmJihuPT09bnVsbD9lLnJlbW92ZUF0dHJpYnV0ZSh0KTplLnNldEF0dHJpYnV0ZSh0LCIiK24pKTpsLm11c3RVc2VQcm9wZXJ0eT9lW2wucHJvcGVydHlOYW1lXT1uPT09bnVsbD9sLnR5cGU9PT0zPyExOiIiOm46KHQ9bC5hdHRyaWJ1dGVOYW1lLHI9bC5hdHRyaWJ1dGVOYW1lc3BhY2Usbj09PW51bGw/ZS5yZW1vdmVBdHRyaWJ1dGUodCk6KGw9bC50eXBlLG49bD09PTN8fGw9PT00JiZuPT09ITA/IiI6IiIrbixyP2Uuc2V0QXR0cmlidXRlTlMocix0LG4pOmUuc2V0QXR0cmlidXRlKHQsbikpKSl9dmFyIG50PURjLl9fU0VDUkVUX0lOVEVSTkFMU19ET19OT1RfVVNFX09SX1lPVV9XSUxMX0JFX0ZJUkVELGFyPVN5bWJvbC5mb3IoInJlYWN0LmVsZW1lbnQiKSxCdD1TeW1ib2wuZm9yKCJyZWFjdC5wb3J0YWwiKSxWdD1TeW1ib2wuZm9yKCJyZWFjdC5mcmFnbWVudCIpLGVvPVN5bWJvbC5mb3IoInJlYWN0LnN0cmljdF9tb2RlIiksZWk9U3ltYm9sLmZvcigicmVhY3QucHJvZmlsZXIiKSxodT1TeW1ib2wuZm9yKCJyZWFjdC5wcm92aWRlciIpLG11PVN5bWJvbC5mb3IoInJlYWN0LmNvbnRleHQiKSx0bz1TeW1ib2wuZm9yKCJyZWFjdC5mb3J3YXJkX3JlZiIpLHRpPVN5bWJvbC5mb3IoInJlYWN0LnN1c3BlbnNlIiksbmk9U3ltYm9sLmZvcigicmVhY3Quc3VzcGVuc2VfbGlzdCIpLG5vPVN5bWJvbC5mb3IoInJlYWN0Lm1lbW8iKSxsdD1TeW1ib2wuZm9yKCJyZWFjdC5sYXp5IiksdnU9U3ltYm9sLmZvcigicmVhY3Qub2Zmc2NyZWVuIiksWW89U3ltYm9sLml0ZXJhdG9yO2Z1bmN0aW9uIHZuKGUpe3JldHVybiBlPT09bnVsbHx8dHlwZW9mIGUhPSJvYmplY3QiP251bGw6KGU9WW8mJmVbWW9dfHxlWyJAQGl0ZXJhdG9yIl0sdHlwZW9mIGU9PSJmdW5jdGlvbiI/ZTpudWxsKX12YXIgWT1PYmplY3QuYXNzaWduLF9sO2Z1bmN0aW9uIEVuKGUpe2lmKF9sPT09dm9pZCAwKXRyeXt0aHJvdyBFcnJvcigpfWNhdGNoKG4pe3ZhciB0PW4uc3RhY2sudHJpbSgpLm1hdGNoKC9cbiggKihhdCApPykvKTtfbD10JiZ0WzFdfHwiIn1yZXR1cm5gCmArX2wrZX12YXIgUGw9ITE7ZnVuY3Rpb24gemwoZSx0KXtpZighZXx8UGwpcmV0dXJuIiI7UGw9ITA7dmFyIG49RXJyb3IucHJlcGFyZVN0YWNrVHJhY2U7RXJyb3IucHJlcGFyZVN0YWNrVHJhY2U9dm9pZCAwO3RyeXtpZih0KWlmKHQ9ZnVuY3Rpb24oKXt0aHJvdyBFcnJvcigpfSxPYmplY3QuZGVmaW5lUHJvcGVydHkodC5wcm90b3R5cGUsInByb3BzIix7c2V0OmZ1bmN0aW9uKCl7dGhyb3cgRXJyb3IoKX19KSx0eXBlb2YgUmVmbGVjdD09Im9iamVjdCImJlJlZmxlY3QuY29uc3RydWN0KXt0cnl7UmVmbGVjdC5jb25zdHJ1Y3QodCxbXSl9Y2F0Y2goZil7dmFyIHI9Zn1SZWZsZWN0LmNvbnN0cnVjdChlLFtdLHQpfWVsc2V7dHJ5e3QuY2FsbCgpfWNhdGNoKGYpe3I9Zn1lLmNhbGwodC5wcm90b3R5cGUpfWVsc2V7dHJ5e3Rocm93IEVycm9yKCl9Y2F0Y2goZil7cj1mfWUoKX19Y2F0Y2goZil7aWYoZiYmciYmdHlwZW9mIGYuc3RhY2s9PSJzdHJpbmciKXtmb3IodmFyIGw9Zi5zdGFjay5zcGxpdChgCmApLGk9ci5zdGFjay5zcGxpdChgCmApLG89bC5sZW5ndGgtMSxzPWkubGVuZ3RoLTE7MTw9byYmMDw9cyYmbFtvXSE9PWlbc107KXMtLTtmb3IoOzE8PW8mJjA8PXM7by0tLHMtLSlpZihsW29dIT09aVtzXSl7aWYobyE9PTF8fHMhPT0xKWRvIGlmKG8tLSxzLS0sMD5zfHxsW29dIT09aVtzXSl7dmFyIGE9YApgK2xbb10ucmVwbGFjZSgiIGF0IG5ldyAiLCIgYXQgIik7cmV0dXJuIGUuZGlzcGxheU5hbWUmJmEuaW5jbHVkZXMoIjxhbm9ueW1vdXM+IikmJihhPWEucmVwbGFjZSgiPGFub255bW91cz4iLGUuZGlzcGxheU5hbWUpKSxhfXdoaWxlKDE8PW8mJjA8PXMpO2JyZWFrfX19ZmluYWxseXtQbD0hMSxFcnJvci5wcmVwYXJlU3RhY2tUcmFjZT1ufXJldHVybihlPWU/ZS5kaXNwbGF5TmFtZXx8ZS5uYW1lOiIiKT9FbihlKToiIn1mdW5jdGlvbiBCYyhlKXtzd2l0Y2goZS50YWcpe2Nhc2UgNTpyZXR1cm4gRW4oZS50eXBlKTtjYXNlIDE2OnJldHVybiBFbigiTGF6eSIpO2Nhc2UgMTM6cmV0dXJuIEVuKCJTdXNwZW5zZSIpO2Nhc2UgMTk6cmV0dXJuIEVuKCJTdXNwZW5zZUxpc3QiKTtjYXNlIDA6Y2FzZSAyOmNhc2UgMTU6cmV0dXJuIGU9emwoZS50eXBlLCExKSxlO2Nhc2UgMTE6cmV0dXJuIGU9emwoZS50eXBlLnJlbmRlciwhMSksZTtjYXNlIDE6cmV0dXJuIGU9emwoZS50eXBlLCEwKSxlO2RlZmF1bHQ6cmV0dXJuIiJ9fWZ1bmN0aW9uIHJpKGUpe2lmKGU9PW51bGwpcmV0dXJuIG51bGw7aWYodHlwZW9mIGU9PSJmdW5jdGlvbiIpcmV0dXJuIGUuZGlzcGxheU5hbWV8fGUubmFtZXx8bnVsbDtpZih0eXBlb2YgZT09InN0cmluZyIpcmV0dXJuIGU7c3dpdGNoKGUpe2Nhc2UgVnQ6cmV0dXJuIkZyYWdtZW50IjtjYXNlIEJ0OnJldHVybiJQb3J0YWwiO2Nhc2UgZWk6cmV0dXJuIlByb2ZpbGVyIjtjYXNlIGVvOnJldHVybiJTdHJpY3RNb2RlIjtjYXNlIHRpOnJldHVybiJTdXNwZW5zZSI7Y2FzZSBuaTpyZXR1cm4iU3VzcGVuc2VMaXN0In1pZih0eXBlb2YgZT09Im9iamVjdCIpc3dpdGNoKGUuJCR0eXBlb2Ype2Nhc2UgbXU6cmV0dXJuKGUuZGlzcGxheU5hbWV8fCJDb250ZXh0IikrIi5Db25zdW1lciI7Y2FzZSBodTpyZXR1cm4oZS5fY29udGV4dC5kaXNwbGF5TmFtZXx8IkNvbnRleHQiKSsiLlByb3ZpZGVyIjtjYXNlIHRvOnZhciB0PWUucmVuZGVyO3JldHVybiBlPWUuZGlzcGxheU5hbWUsZXx8KGU9dC5kaXNwbGF5TmFtZXx8dC5uYW1lfHwiIixlPWUhPT0iIj8iRm9yd2FyZFJlZigiK2UrIikiOiJGb3J3YXJkUmVmIiksZTtjYXNlIG5vOnJldHVybiB0PWUuZGlzcGxheU5hbWV8fG51bGwsdCE9PW51bGw/dDpyaShlLnR5cGUpfHwiTWVtbyI7Y2FzZSBsdDp0PWUuX3BheWxvYWQsZT1lLl9pbml0O3RyeXtyZXR1cm4gcmkoZSh0KSl9Y2F0Y2h7fX1yZXR1cm4gbnVsbH1mdW5jdGlvbiBWYyhlKXt2YXIgdD1lLnR5cGU7c3dpdGNoKGUudGFnKXtjYXNlIDI0OnJldHVybiJDYWNoZSI7Y2FzZSA5OnJldHVybih0LmRpc3BsYXlOYW1lfHwiQ29udGV4dCIpKyIuQ29uc3VtZXIiO2Nhc2UgMTA6cmV0dXJuKHQuX2NvbnRleHQuZGlzcGxheU5hbWV8fCJDb250ZXh0IikrIi5Qcm92aWRlciI7Y2FzZSAxODpyZXR1cm4iRGVoeWRyYXRlZEZyYWdtZW50IjtjYXNlIDExOnJldHVybiBlPXQucmVuZGVyLGU9ZS5kaXNwbGF5TmFtZXx8ZS5uYW1lfHwiIix0LmRpc3BsYXlOYW1lfHwoZSE9PSIiPyJGb3J3YXJkUmVmKCIrZSsiKSI6IkZvcndhcmRSZWYiKTtjYXNlIDc6cmV0dXJuIkZyYWdtZW50IjtjYXNlIDU6cmV0dXJuIHQ7Y2FzZSA0OnJldHVybiJQb3J0YWwiO2Nhc2UgMzpyZXR1cm4iUm9vdCI7Y2FzZSA2OnJldHVybiJUZXh0IjtjYXNlIDE2OnJldHVybiByaSh0KTtjYXNlIDg6cmV0dXJuIHQ9PT1lbz8iU3RyaWN0TW9kZSI6Ik1vZGUiO2Nhc2UgMjI6cmV0dXJuIk9mZnNjcmVlbiI7Y2FzZSAxMjpyZXR1cm4iUHJvZmlsZXIiO2Nhc2UgMjE6cmV0dXJuIlNjb3BlIjtjYXNlIDEzOnJldHVybiJTdXNwZW5zZSI7Y2FzZSAxOTpyZXR1cm4iU3VzcGVuc2VMaXN0IjtjYXNlIDI1OnJldHVybiJUcmFjaW5nTWFya2VyIjtjYXNlIDE6Y2FzZSAwOmNhc2UgMTc6Y2FzZSAyOmNhc2UgMTQ6Y2FzZSAxNTppZih0eXBlb2YgdD09ImZ1bmN0aW9uIilyZXR1cm4gdC5kaXNwbGF5TmFtZXx8dC5uYW1lfHxudWxsO2lmKHR5cGVvZiB0PT0ic3RyaW5nIilyZXR1cm4gdH1yZXR1cm4gbnVsbH1mdW5jdGlvbiBndChlKXtzd2l0Y2godHlwZW9mIGUpe2Nhc2UiYm9vbGVhbiI6Y2FzZSJudW1iZXIiOmNhc2Uic3RyaW5nIjpjYXNlInVuZGVmaW5lZCI6cmV0dXJuIGU7Y2FzZSJvYmplY3QiOnJldHVybiBlO2RlZmF1bHQ6cmV0dXJuIiJ9fWZ1bmN0aW9uIHl1KGUpe3ZhciB0PWUudHlwZTtyZXR1cm4oZT1lLm5vZGVOYW1lKSYmZS50b0xvd2VyQ2FzZSgpPT09ImlucHV0IiYmKHQ9PT0iY2hlY2tib3gifHx0PT09InJhZGlvIil9ZnVuY3Rpb24gSGMoZSl7dmFyIHQ9eXUoZSk/ImNoZWNrZWQiOiJ2YWx1ZSIsbj1PYmplY3QuZ2V0T3duUHJvcGVydHlEZXNjcmlwdG9yKGUuY29uc3RydWN0b3IucHJvdG90eXBlLHQpLHI9IiIrZVt0XTtpZighZS5oYXNPd25Qcm9wZXJ0eSh0KSYmdHlwZW9mIG48InUiJiZ0eXBlb2Ygbi5nZXQ9PSJmdW5jdGlvbiImJnR5cGVvZiBuLnNldD09ImZ1bmN0aW9uIil7dmFyIGw9bi5nZXQsaT1uLnNldDtyZXR1cm4gT2JqZWN0LmRlZmluZVByb3BlcnR5KGUsdCx7Y29uZmlndXJhYmxlOiEwLGdldDpmdW5jdGlvbigpe3JldHVybiBsLmNhbGwodGhpcyl9LHNldDpmdW5jdGlvbihvKXtyPSIiK28saS5jYWxsKHRoaXMsbyl9fSksT2JqZWN0LmRlZmluZVByb3BlcnR5KGUsdCx7ZW51bWVyYWJsZTpuLmVudW1lcmFibGV9KSx7Z2V0VmFsdWU6ZnVuY3Rpb24oKXtyZXR1cm4gcn0sc2V0VmFsdWU6ZnVuY3Rpb24obyl7cj0iIitvfSxzdG9wVHJhY2tpbmc6ZnVuY3Rpb24oKXtlLl92YWx1ZVRyYWNrZXI9bnVsbCxkZWxldGUgZVt0XX19fX1mdW5jdGlvbiBjcihlKXtlLl92YWx1ZVRyYWNrZXJ8fChlLl92YWx1ZVRyYWNrZXI9SGMoZSkpfWZ1bmN0aW9uIGd1KGUpe2lmKCFlKXJldHVybiExO3ZhciB0PWUuX3ZhbHVlVHJhY2tlcjtpZighdClyZXR1cm4hMDt2YXIgbj10LmdldFZhbHVlKCkscj0iIjtyZXR1cm4gZSYmKHI9eXUoZSk/ZS5jaGVja2VkPyJ0cnVlIjoiZmFsc2UiOmUudmFsdWUpLGU9cixlIT09bj8odC5zZXRWYWx1ZShlKSwhMCk6ITF9ZnVuY3Rpb24gRnIoZSl7aWYoZT1lfHwodHlwZW9mIGRvY3VtZW50PCJ1Ij9kb2N1bWVudDp2b2lkIDApLHR5cGVvZiBlPiJ1IilyZXR1cm4gbnVsbDt0cnl7cmV0dXJuIGUuYWN0aXZlRWxlbWVudHx8ZS5ib2R5fWNhdGNoe3JldHVybiBlLmJvZHl9fWZ1bmN0aW9uIGxpKGUsdCl7dmFyIG49dC5jaGVja2VkO3JldHVybiBZKHt9LHQse2RlZmF1bHRDaGVja2VkOnZvaWQgMCxkZWZhdWx0VmFsdWU6dm9pZCAwLHZhbHVlOnZvaWQgMCxjaGVja2VkOm4/P2UuX3dyYXBwZXJTdGF0ZS5pbml0aWFsQ2hlY2tlZH0pfWZ1bmN0aW9uIFhvKGUsdCl7dmFyIG49dC5kZWZhdWx0VmFsdWU9PW51bGw/IiI6dC5kZWZhdWx0VmFsdWUscj10LmNoZWNrZWQhPW51bGw/dC5jaGVja2VkOnQuZGVmYXVsdENoZWNrZWQ7bj1ndCh0LnZhbHVlIT1udWxsP3QudmFsdWU6biksZS5fd3JhcHBlclN0YXRlPXtpbml0aWFsQ2hlY2tlZDpyLGluaXRpYWxWYWx1ZTpuLGNvbnRyb2xsZWQ6dC50eXBlPT09ImNoZWNrYm94Inx8dC50eXBlPT09InJhZGlvIj90LmNoZWNrZWQhPW51bGw6dC52YWx1ZSE9bnVsbH19ZnVuY3Rpb24gd3UoZSx0KXt0PXQuY2hlY2tlZCx0IT1udWxsJiZiaShlLCJjaGVja2VkIix0LCExKX1mdW5jdGlvbiBpaShlLHQpe3d1KGUsdCk7dmFyIG49Z3QodC52YWx1ZSkscj10LnR5cGU7aWYobiE9bnVsbClyPT09Im51bWJlciI/KG49PT0wJiZlLnZhbHVlPT09IiJ8fGUudmFsdWUhPW4pJiYoZS52YWx1ZT0iIituKTplLnZhbHVlIT09IiIrbiYmKGUudmFsdWU9IiIrbik7ZWxzZSBpZihyPT09InN1Ym1pdCJ8fHI9PT0icmVzZXQiKXtlLnJlbW92ZUF0dHJpYnV0ZSgidmFsdWUiKTtyZXR1cm59dC5oYXNPd25Qcm9wZXJ0eSgidmFsdWUiKT9vaShlLHQudHlwZSxuKTp0Lmhhc093blByb3BlcnR5KCJkZWZhdWx0VmFsdWUiKSYmb2koZSx0LnR5cGUsZ3QodC5kZWZhdWx0VmFsdWUpKSx0LmNoZWNrZWQ9PW51bGwmJnQuZGVmYXVsdENoZWNrZWQhPW51bGwmJihlLmRlZmF1bHRDaGVja2VkPSEhdC5kZWZhdWx0Q2hlY2tlZCl9ZnVuY3Rpb24gWm8oZSx0LG4pe2lmKHQuaGFzT3duUHJvcGVydHkoInZhbHVlIil8fHQuaGFzT3duUHJvcGVydHkoImRlZmF1bHRWYWx1ZSIpKXt2YXIgcj10LnR5cGU7aWYoIShyIT09InN1Ym1pdCImJnIhPT0icmVzZXQifHx0LnZhbHVlIT09dm9pZCAwJiZ0LnZhbHVlIT09bnVsbCkpcmV0dXJuO3Q9IiIrZS5fd3JhcHBlclN0YXRlLmluaXRpYWxWYWx1ZSxufHx0PT09ZS52YWx1ZXx8KGUudmFsdWU9dCksZS5kZWZhdWx0VmFsdWU9dH1uPWUubmFtZSxuIT09IiImJihlLm5hbWU9IiIpLGUuZGVmYXVsdENoZWNrZWQ9ISFlLl93cmFwcGVyU3RhdGUuaW5pdGlhbENoZWNrZWQsbiE9PSIiJiYoZS5uYW1lPW4pfWZ1bmN0aW9uIG9pKGUsdCxuKXsodCE9PSJudW1iZXIifHxGcihlLm93bmVyRG9jdW1lbnQpIT09ZSkmJihuPT1udWxsP2UuZGVmYXVsdFZhbHVlPSIiK2UuX3dyYXBwZXJTdGF0ZS5pbml0aWFsVmFsdWU6ZS5kZWZhdWx0VmFsdWUhPT0iIituJiYoZS5kZWZhdWx0VmFsdWU9IiIrbikpfXZhciBDbj1BcnJheS5pc0FycmF5O2Z1bmN0aW9uIGJ0KGUsdCxuLHIpe2lmKGU9ZS5vcHRpb25zLHQpe3Q9e307Zm9yKHZhciBsPTA7bDxuLmxlbmd0aDtsKyspdFsiJCIrbltsXV09ITA7Zm9yKG49MDtuPGUubGVuZ3RoO24rKylsPXQuaGFzT3duUHJvcGVydHkoIiQiK2Vbbl0udmFsdWUpLGVbbl0uc2VsZWN0ZWQhPT1sJiYoZVtuXS5zZWxlY3RlZD1sKSxsJiZyJiYoZVtuXS5kZWZhdWx0U2VsZWN0ZWQ9ITApfWVsc2V7Zm9yKG49IiIrZ3QobiksdD1udWxsLGw9MDtsPGUubGVuZ3RoO2wrKyl7aWYoZVtsXS52YWx1ZT09PW4pe2VbbF0uc2VsZWN0ZWQ9ITAsciYmKGVbbF0uZGVmYXVsdFNlbGVjdGVkPSEwKTtyZXR1cm59dCE9PW51bGx8fGVbbF0uZGlzYWJsZWR8fCh0PWVbbF0pfXQhPT1udWxsJiYodC5zZWxlY3RlZD0hMCl9fWZ1bmN0aW9uIHNpKGUsdCl7aWYodC5kYW5nZXJvdXNseVNldElubmVySFRNTCE9bnVsbCl0aHJvdyBFcnJvcih4KDkxKSk7cmV0dXJuIFkoe30sdCx7dmFsdWU6dm9pZCAwLGRlZmF1bHRWYWx1ZTp2b2lkIDAsY2hpbGRyZW46IiIrZS5fd3JhcHBlclN0YXRlLmluaXRpYWxWYWx1ZX0pfWZ1bmN0aW9uIEpvKGUsdCl7dmFyIG49dC52YWx1ZTtpZihuPT1udWxsKXtpZihuPXQuY2hpbGRyZW4sdD10LmRlZmF1bHRWYWx1ZSxuIT1udWxsKXtpZih0IT1udWxsKXRocm93IEVycm9yKHgoOTIpKTtpZihDbihuKSl7aWYoMTxuLmxlbmd0aCl0aHJvdyBFcnJvcih4KDkzKSk7bj1uWzBdfXQ9bn10PT1udWxsJiYodD0iIiksbj10fWUuX3dyYXBwZXJTdGF0ZT17aW5pdGlhbFZhbHVlOmd0KG4pfX1mdW5jdGlvbiB4dShlLHQpe3ZhciBuPWd0KHQudmFsdWUpLHI9Z3QodC5kZWZhdWx0VmFsdWUpO24hPW51bGwmJihuPSIiK24sbiE9PWUudmFsdWUmJihlLnZhbHVlPW4pLHQuZGVmYXVsdFZhbHVlPT1udWxsJiZlLmRlZmF1bHRWYWx1ZSE9PW4mJihlLmRlZmF1bHRWYWx1ZT1uKSksciE9bnVsbCYmKGUuZGVmYXVsdFZhbHVlPSIiK3IpfWZ1bmN0aW9uIHFvKGUpe3ZhciB0PWUudGV4dENvbnRlbnQ7dD09PWUuX3dyYXBwZXJTdGF0ZS5pbml0aWFsVmFsdWUmJnQhPT0iIiYmdCE9PW51bGwmJihlLnZhbHVlPXQpfWZ1bmN0aW9uIFN1KGUpe3N3aXRjaChlKXtjYXNlInN2ZyI6cmV0dXJuImh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIjtjYXNlIm1hdGgiOnJldHVybiJodHRwOi8vd3d3LnczLm9yZy8xOTk4L01hdGgvTWF0aE1MIjtkZWZhdWx0OnJldHVybiJodHRwOi8vd3d3LnczLm9yZy8xOTk5L3hodG1sIn19ZnVuY3Rpb24gdWkoZSx0KXtyZXR1cm4gZT09bnVsbHx8ZT09PSJodHRwOi8vd3d3LnczLm9yZy8xOTk5L3hodG1sIj9TdSh0KTplPT09Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiYmdD09PSJmb3JlaWduT2JqZWN0Ij8iaHR0cDovL3d3dy53My5vcmcvMTk5OS94aHRtbCI6ZX12YXIgZHIsa3U9ZnVuY3Rpb24oZSl7cmV0dXJuIHR5cGVvZiBNU0FwcDwidSImJk1TQXBwLmV4ZWNVbnNhZmVMb2NhbEZ1bmN0aW9uP2Z1bmN0aW9uKHQsbixyLGwpe01TQXBwLmV4ZWNVbnNhZmVMb2NhbEZ1bmN0aW9uKGZ1bmN0aW9uKCl7cmV0dXJuIGUodCxuLHIsbCl9KX06ZX0oZnVuY3Rpb24oZSx0KXtpZihlLm5hbWVzcGFjZVVSSSE9PSJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyJ8fCJpbm5lckhUTUwiaW4gZSllLmlubmVySFRNTD10O2Vsc2V7Zm9yKGRyPWRyfHxkb2N1bWVudC5jcmVhdGVFbGVtZW50KCJkaXYiKSxkci5pbm5lckhUTUw9Ijxzdmc+Iit0LnZhbHVlT2YoKS50b1N0cmluZygpKyI8L3N2Zz4iLHQ9ZHIuZmlyc3RDaGlsZDtlLmZpcnN0Q2hpbGQ7KWUucmVtb3ZlQ2hpbGQoZS5maXJzdENoaWxkKTtmb3IoO3QuZmlyc3RDaGlsZDspZS5hcHBlbmRDaGlsZCh0LmZpcnN0Q2hpbGQpfX0pO2Z1bmN0aW9uIEFuKGUsdCl7aWYodCl7dmFyIG49ZS5maXJzdENoaWxkO2lmKG4mJm49PT1lLmxhc3RDaGlsZCYmbi5ub2RlVHlwZT09PTMpe24ubm9kZVZhbHVlPXQ7cmV0dXJufX1lLnRleHRDb250ZW50PXR9dmFyIHpuPXthbmltYXRpb25JdGVyYXRpb25Db3VudDohMCxhc3BlY3RSYXRpbzohMCxib3JkZXJJbWFnZU91dHNldDohMCxib3JkZXJJbWFnZVNsaWNlOiEwLGJvcmRlckltYWdlV2lkdGg6ITAsYm94RmxleDohMCxib3hGbGV4R3JvdXA6ITAsYm94T3JkaW5hbEdyb3VwOiEwLGNvbHVtbkNvdW50OiEwLGNvbHVtbnM6ITAsZmxleDohMCxmbGV4R3JvdzohMCxmbGV4UG9zaXRpdmU6ITAsZmxleFNocmluazohMCxmbGV4TmVnYXRpdmU6ITAsZmxleE9yZGVyOiEwLGdyaWRBcmVhOiEwLGdyaWRSb3c6ITAsZ3JpZFJvd0VuZDohMCxncmlkUm93U3BhbjohMCxncmlkUm93U3RhcnQ6ITAsZ3JpZENvbHVtbjohMCxncmlkQ29sdW1uRW5kOiEwLGdyaWRDb2x1bW5TcGFuOiEwLGdyaWRDb2x1bW5TdGFydDohMCxmb250V2VpZ2h0OiEwLGxpbmVDbGFtcDohMCxsaW5lSGVpZ2h0OiEwLG9wYWNpdHk6ITAsb3JkZXI6ITAsb3JwaGFuczohMCx0YWJTaXplOiEwLHdpZG93czohMCx6SW5kZXg6ITAsem9vbTohMCxmaWxsT3BhY2l0eTohMCxmbG9vZE9wYWNpdHk6ITAsc3RvcE9wYWNpdHk6ITAsc3Ryb2tlRGFzaGFycmF5OiEwLHN0cm9rZURhc2hvZmZzZXQ6ITAsc3Ryb2tlTWl0ZXJsaW1pdDohMCxzdHJva2VPcGFjaXR5OiEwLHN0cm9rZVdpZHRoOiEwfSxXYz1bIldlYmtpdCIsIm1zIiwiTW96IiwiTyJdO09iamVjdC5rZXlzKHpuKS5mb3JFYWNoKGZ1bmN0aW9uKGUpe1djLmZvckVhY2goZnVuY3Rpb24odCl7dD10K2UuY2hhckF0KDApLnRvVXBwZXJDYXNlKCkrZS5zdWJzdHJpbmcoMSksem5bdF09em5bZV19KX0pO2Z1bmN0aW9uIGp1KGUsdCxuKXtyZXR1cm4gdD09bnVsbHx8dHlwZW9mIHQ9PSJib29sZWFuInx8dD09PSIiPyIiOm58fHR5cGVvZiB0IT0ibnVtYmVyInx8dD09PTB8fHpuLmhhc093blByb3BlcnR5KGUpJiZ6bltlXT8oIiIrdCkudHJpbSgpOnQrInB4In1mdW5jdGlvbiBOdShlLHQpe2U9ZS5zdHlsZTtmb3IodmFyIG4gaW4gdClpZih0Lmhhc093blByb3BlcnR5KG4pKXt2YXIgcj1uLmluZGV4T2YoIi0tIik9PT0wLGw9anUobix0W25dLHIpO249PT0iZmxvYXQiJiYobj0iY3NzRmxvYXQiKSxyP2Uuc2V0UHJvcGVydHkobixsKTplW25dPWx9fXZhciBLYz1ZKHttZW51aXRlbTohMH0se2FyZWE6ITAsYmFzZTohMCxicjohMCxjb2w6ITAsZW1iZWQ6ITAsaHI6ITAsaW1nOiEwLGlucHV0OiEwLGtleWdlbjohMCxsaW5rOiEwLG1ldGE6ITAscGFyYW06ITAsc291cmNlOiEwLHRyYWNrOiEwLHdicjohMH0pO2Z1bmN0aW9uIGFpKGUsdCl7aWYodCl7aWYoS2NbZV0mJih0LmNoaWxkcmVuIT1udWxsfHx0LmRhbmdlcm91c2x5U2V0SW5uZXJIVE1MIT1udWxsKSl0aHJvdyBFcnJvcih4KDEzNyxlKSk7aWYodC5kYW5nZXJvdXNseVNldElubmVySFRNTCE9bnVsbCl7aWYodC5jaGlsZHJlbiE9bnVsbCl0aHJvdyBFcnJvcih4KDYwKSk7aWYodHlwZW9mIHQuZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwhPSJvYmplY3QifHwhKCJfX2h0bWwiaW4gdC5kYW5nZXJvdXNseVNldElubmVySFRNTCkpdGhyb3cgRXJyb3IoeCg2MSkpfWlmKHQuc3R5bGUhPW51bGwmJnR5cGVvZiB0LnN0eWxlIT0ib2JqZWN0Iil0aHJvdyBFcnJvcih4KDYyKSl9fWZ1bmN0aW9uIGNpKGUsdCl7aWYoZS5pbmRleE9mKCItIik9PT0tMSlyZXR1cm4gdHlwZW9mIHQuaXM9PSJzdHJpbmciO3N3aXRjaChlKXtjYXNlImFubm90YXRpb24teG1sIjpjYXNlImNvbG9yLXByb2ZpbGUiOmNhc2UiZm9udC1mYWNlIjpjYXNlImZvbnQtZmFjZS1zcmMiOmNhc2UiZm9udC1mYWNlLXVyaSI6Y2FzZSJmb250LWZhY2UtZm9ybWF0IjpjYXNlImZvbnQtZmFjZS1uYW1lIjpjYXNlIm1pc3NpbmctZ2x5cGgiOnJldHVybiExO2RlZmF1bHQ6cmV0dXJuITB9fXZhciBkaT1udWxsO2Z1bmN0aW9uIHJvKGUpe3JldHVybiBlPWUudGFyZ2V0fHxlLnNyY0VsZW1lbnR8fHdpbmRvdyxlLmNvcnJlc3BvbmRpbmdVc2VFbGVtZW50JiYoZT1lLmNvcnJlc3BvbmRpbmdVc2VFbGVtZW50KSxlLm5vZGVUeXBlPT09Mz9lLnBhcmVudE5vZGU6ZX12YXIgZmk9bnVsbCxlbj1udWxsLHRuPW51bGw7ZnVuY3Rpb24gYm8oZSl7aWYoZT1scihlKSl7aWYodHlwZW9mIGZpIT0iZnVuY3Rpb24iKXRocm93IEVycm9yKHgoMjgwKSk7dmFyIHQ9ZS5zdGF0ZU5vZGU7dCYmKHQ9ZmwodCksZmkoZS5zdGF0ZU5vZGUsZS50eXBlLHQpKX19ZnVuY3Rpb24gRXUoZSl7ZW4/dG4/dG4ucHVzaChlKTp0bj1bZV06ZW49ZX1mdW5jdGlvbiBDdSgpe2lmKGVuKXt2YXIgZT1lbix0PXRuO2lmKHRuPWVuPW51bGwsYm8oZSksdClmb3IoZT0wO2U8dC5sZW5ndGg7ZSsrKWJvKHRbZV0pfX1mdW5jdGlvbiBfdShlLHQpe3JldHVybiBlKHQpfWZ1bmN0aW9uIFB1KCl7fXZhciBUbD0hMTtmdW5jdGlvbiB6dShlLHQsbil7aWYoVGwpcmV0dXJuIGUodCxuKTtUbD0hMDt0cnl7cmV0dXJuIF91KGUsdCxuKX1maW5hbGx5e1RsPSExLChlbiE9PW51bGx8fHRuIT09bnVsbCkmJihQdSgpLEN1KCkpfX1mdW5jdGlvbiBVbihlLHQpe3ZhciBuPWUuc3RhdGVOb2RlO2lmKG49PT1udWxsKXJldHVybiBudWxsO3ZhciByPWZsKG4pO2lmKHI9PT1udWxsKXJldHVybiBudWxsO249clt0XTtlOnN3aXRjaCh0KXtjYXNlIm9uQ2xpY2siOmNhc2Uib25DbGlja0NhcHR1cmUiOmNhc2Uib25Eb3VibGVDbGljayI6Y2FzZSJvbkRvdWJsZUNsaWNrQ2FwdHVyZSI6Y2FzZSJvbk1vdXNlRG93biI6Y2FzZSJvbk1vdXNlRG93bkNhcHR1cmUiOmNhc2Uib25Nb3VzZU1vdmUiOmNhc2Uib25Nb3VzZU1vdmVDYXB0dXJlIjpjYXNlIm9uTW91c2VVcCI6Y2FzZSJvbk1vdXNlVXBDYXB0dXJlIjpjYXNlIm9uTW91c2VFbnRlciI6KHI9IXIuZGlzYWJsZWQpfHwoZT1lLnR5cGUscj0hKGU9PT0iYnV0dG9uInx8ZT09PSJpbnB1dCJ8fGU9PT0ic2VsZWN0Inx8ZT09PSJ0ZXh0YXJlYSIpKSxlPSFyO2JyZWFrIGU7ZGVmYXVsdDplPSExfWlmKGUpcmV0dXJuIG51bGw7aWYobiYmdHlwZW9mIG4hPSJmdW5jdGlvbiIpdGhyb3cgRXJyb3IoeCgyMzEsdCx0eXBlb2YgbikpO3JldHVybiBufXZhciBwaT0hMTtpZihxZSl0cnl7dmFyIHluPXt9O09iamVjdC5kZWZpbmVQcm9wZXJ0eSh5biwicGFzc2l2ZSIse2dldDpmdW5jdGlvbigpe3BpPSEwfX0pLHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCJ0ZXN0Iix5bix5biksd2luZG93LnJlbW92ZUV2ZW50TGlzdGVuZXIoInRlc3QiLHluLHluKX1jYXRjaHtwaT0hMX1mdW5jdGlvbiBRYyhlLHQsbixyLGwsaSxvLHMsYSl7dmFyIGY9QXJyYXkucHJvdG90eXBlLnNsaWNlLmNhbGwoYXJndW1lbnRzLDMpO3RyeXt0LmFwcGx5KG4sZil9Y2F0Y2goaCl7dGhpcy5vbkVycm9yKGgpfX12YXIgVG49ITEsJHI9bnVsbCxBcj0hMSxoaT1udWxsLEdjPXtvbkVycm9yOmZ1bmN0aW9uKGUpe1RuPSEwLCRyPWV9fTtmdW5jdGlvbiBZYyhlLHQsbixyLGwsaSxvLHMsYSl7VG49ITEsJHI9bnVsbCxRYy5hcHBseShHYyxhcmd1bWVudHMpfWZ1bmN0aW9uIFhjKGUsdCxuLHIsbCxpLG8scyxhKXtpZihZYy5hcHBseSh0aGlzLGFyZ3VtZW50cyksVG4pe2lmKFRuKXt2YXIgZj0kcjtUbj0hMSwkcj1udWxsfWVsc2UgdGhyb3cgRXJyb3IoeCgxOTgpKTtBcnx8KEFyPSEwLGhpPWYpfX1mdW5jdGlvbiBBdChlKXt2YXIgdD1lLG49ZTtpZihlLmFsdGVybmF0ZSlmb3IoO3QucmV0dXJuOyl0PXQucmV0dXJuO2Vsc2V7ZT10O2RvIHQ9ZSx0LmZsYWdzJjQwOTgmJihuPXQucmV0dXJuKSxlPXQucmV0dXJuO3doaWxlKGUpfXJldHVybiB0LnRhZz09PTM/bjpudWxsfWZ1bmN0aW9uIFR1KGUpe2lmKGUudGFnPT09MTMpe3ZhciB0PWUubWVtb2l6ZWRTdGF0ZTtpZih0PT09bnVsbCYmKGU9ZS5hbHRlcm5hdGUsZSE9PW51bGwmJih0PWUubWVtb2l6ZWRTdGF0ZSkpLHQhPT1udWxsKXJldHVybiB0LmRlaHlkcmF0ZWR9cmV0dXJuIG51bGx9ZnVuY3Rpb24gZXMoZSl7aWYoQXQoZSkhPT1lKXRocm93IEVycm9yKHgoMTg4KSl9ZnVuY3Rpb24gWmMoZSl7dmFyIHQ9ZS5hbHRlcm5hdGU7aWYoIXQpe2lmKHQ9QXQoZSksdD09PW51bGwpdGhyb3cgRXJyb3IoeCgxODgpKTtyZXR1cm4gdCE9PWU/bnVsbDplfWZvcih2YXIgbj1lLHI9dDs7KXt2YXIgbD1uLnJldHVybjtpZihsPT09bnVsbClicmVhazt2YXIgaT1sLmFsdGVybmF0ZTtpZihpPT09bnVsbCl7aWYocj1sLnJldHVybixyIT09bnVsbCl7bj1yO2NvbnRpbnVlfWJyZWFrfWlmKGwuY2hpbGQ9PT1pLmNoaWxkKXtmb3IoaT1sLmNoaWxkO2k7KXtpZihpPT09bilyZXR1cm4gZXMobCksZTtpZihpPT09cilyZXR1cm4gZXMobCksdDtpPWkuc2libGluZ310aHJvdyBFcnJvcih4KDE4OCkpfWlmKG4ucmV0dXJuIT09ci5yZXR1cm4pbj1sLHI9aTtlbHNle2Zvcih2YXIgbz0hMSxzPWwuY2hpbGQ7czspe2lmKHM9PT1uKXtvPSEwLG49bCxyPWk7YnJlYWt9aWYocz09PXIpe289ITAscj1sLG49aTticmVha31zPXMuc2libGluZ31pZighbyl7Zm9yKHM9aS5jaGlsZDtzOyl7aWYocz09PW4pe289ITAsbj1pLHI9bDticmVha31pZihzPT09cil7bz0hMCxyPWksbj1sO2JyZWFrfXM9cy5zaWJsaW5nfWlmKCFvKXRocm93IEVycm9yKHgoMTg5KSl9fWlmKG4uYWx0ZXJuYXRlIT09cil0aHJvdyBFcnJvcih4KDE5MCkpfWlmKG4udGFnIT09Myl0aHJvdyBFcnJvcih4KDE4OCkpO3JldHVybiBuLnN0YXRlTm9kZS5jdXJyZW50PT09bj9lOnR9ZnVuY3Rpb24gTHUoZSl7cmV0dXJuIGU9WmMoZSksZSE9PW51bGw/UnUoZSk6bnVsbH1mdW5jdGlvbiBSdShlKXtpZihlLnRhZz09PTV8fGUudGFnPT09NilyZXR1cm4gZTtmb3IoZT1lLmNoaWxkO2UhPT1udWxsOyl7dmFyIHQ9UnUoZSk7aWYodCE9PW51bGwpcmV0dXJuIHQ7ZT1lLnNpYmxpbmd9cmV0dXJuIG51bGx9dmFyIE91PU5lLnVuc3RhYmxlX3NjaGVkdWxlQ2FsbGJhY2ssdHM9TmUudW5zdGFibGVfY2FuY2VsQ2FsbGJhY2ssSmM9TmUudW5zdGFibGVfc2hvdWxkWWllbGQscWM9TmUudW5zdGFibGVfcmVxdWVzdFBhaW50LEo9TmUudW5zdGFibGVfbm93LGJjPU5lLnVuc3RhYmxlX2dldEN1cnJlbnRQcmlvcml0eUxldmVsLGxvPU5lLnVuc3RhYmxlX0ltbWVkaWF0ZVByaW9yaXR5LEl1PU5lLnVuc3RhYmxlX1VzZXJCbG9ja2luZ1ByaW9yaXR5LFVyPU5lLnVuc3RhYmxlX05vcm1hbFByaW9yaXR5LGVkPU5lLnVuc3RhYmxlX0xvd1ByaW9yaXR5LE11PU5lLnVuc3RhYmxlX0lkbGVQcmlvcml0eSx1bD1udWxsLEhlPW51bGw7ZnVuY3Rpb24gdGQoZSl7aWYoSGUmJnR5cGVvZiBIZS5vbkNvbW1pdEZpYmVyUm9vdD09ImZ1bmN0aW9uIil0cnl7SGUub25Db21taXRGaWJlclJvb3QodWwsZSx2b2lkIDAsKGUuY3VycmVudC5mbGFncyYxMjgpPT09MTI4KX1jYXRjaHt9fXZhciBGZT1NYXRoLmNsejMyP01hdGguY2x6MzI6bGQsbmQ9TWF0aC5sb2cscmQ9TWF0aC5MTjI7ZnVuY3Rpb24gbGQoZSl7cmV0dXJuIGU+Pj49MCxlPT09MD8zMjozMS0obmQoZSkvcmR8MCl8MH12YXIgZnI9NjQscHI9NDE5NDMwNDtmdW5jdGlvbiBfbihlKXtzd2l0Y2goZSYtZSl7Y2FzZSAxOnJldHVybiAxO2Nhc2UgMjpyZXR1cm4gMjtjYXNlIDQ6cmV0dXJuIDQ7Y2FzZSA4OnJldHVybiA4O2Nhc2UgMTY6cmV0dXJuIDE2O2Nhc2UgMzI6cmV0dXJuIDMyO2Nhc2UgNjQ6Y2FzZSAxMjg6Y2FzZSAyNTY6Y2FzZSA1MTI6Y2FzZSAxMDI0OmNhc2UgMjA0ODpjYXNlIDQwOTY6Y2FzZSA4MTkyOmNhc2UgMTYzODQ6Y2FzZSAzMjc2ODpjYXNlIDY1NTM2OmNhc2UgMTMxMDcyOmNhc2UgMjYyMTQ0OmNhc2UgNTI0Mjg4OmNhc2UgMTA0ODU3NjpjYXNlIDIwOTcxNTI6cmV0dXJuIGUmNDE5NDI0MDtjYXNlIDQxOTQzMDQ6Y2FzZSA4Mzg4NjA4OmNhc2UgMTY3NzcyMTY6Y2FzZSAzMzU1NDQzMjpjYXNlIDY3MTA4ODY0OnJldHVybiBlJjEzMDAyMzQyNDtjYXNlIDEzNDIxNzcyODpyZXR1cm4gMTM0MjE3NzI4O2Nhc2UgMjY4NDM1NDU2OnJldHVybiAyNjg0MzU0NTY7Y2FzZSA1MzY4NzA5MTI6cmV0dXJuIDUzNjg3MDkxMjtjYXNlIDEwNzM3NDE4MjQ6cmV0dXJuIDEwNzM3NDE4MjQ7ZGVmYXVsdDpyZXR1cm4gZX19ZnVuY3Rpb24gQnIoZSx0KXt2YXIgbj1lLnBlbmRpbmdMYW5lcztpZihuPT09MClyZXR1cm4gMDt2YXIgcj0wLGw9ZS5zdXNwZW5kZWRMYW5lcyxpPWUucGluZ2VkTGFuZXMsbz1uJjI2ODQzNTQ1NTtpZihvIT09MCl7dmFyIHM9byZ+bDtzIT09MD9yPV9uKHMpOihpJj1vLGkhPT0wJiYocj1fbihpKSkpfWVsc2Ugbz1uJn5sLG8hPT0wP3I9X24obyk6aSE9PTAmJihyPV9uKGkpKTtpZihyPT09MClyZXR1cm4gMDtpZih0IT09MCYmdCE9PXImJiEodCZsKSYmKGw9ciYtcixpPXQmLXQsbD49aXx8bD09PTE2JiYoaSY0MTk0MjQwKSE9PTApKXJldHVybiB0O2lmKHImNCYmKHJ8PW4mMTYpLHQ9ZS5lbnRhbmdsZWRMYW5lcyx0IT09MClmb3IoZT1lLmVudGFuZ2xlbWVudHMsdCY9cjswPHQ7KW49MzEtRmUodCksbD0xPDxuLHJ8PWVbbl0sdCY9fmw7cmV0dXJuIHJ9ZnVuY3Rpb24gaWQoZSx0KXtzd2l0Y2goZSl7Y2FzZSAxOmNhc2UgMjpjYXNlIDQ6cmV0dXJuIHQrMjUwO2Nhc2UgODpjYXNlIDE2OmNhc2UgMzI6Y2FzZSA2NDpjYXNlIDEyODpjYXNlIDI1NjpjYXNlIDUxMjpjYXNlIDEwMjQ6Y2FzZSAyMDQ4OmNhc2UgNDA5NjpjYXNlIDgxOTI6Y2FzZSAxNjM4NDpjYXNlIDMyNzY4OmNhc2UgNjU1MzY6Y2FzZSAxMzEwNzI6Y2FzZSAyNjIxNDQ6Y2FzZSA1MjQyODg6Y2FzZSAxMDQ4NTc2OmNhc2UgMjA5NzE1MjpyZXR1cm4gdCs1ZTM7Y2FzZSA0MTk0MzA0OmNhc2UgODM4ODYwODpjYXNlIDE2Nzc3MjE2OmNhc2UgMzM1NTQ0MzI6Y2FzZSA2NzEwODg2NDpyZXR1cm4tMTtjYXNlIDEzNDIxNzcyODpjYXNlIDI2ODQzNTQ1NjpjYXNlIDUzNjg3MDkxMjpjYXNlIDEwNzM3NDE4MjQ6cmV0dXJuLTE7ZGVmYXVsdDpyZXR1cm4tMX19ZnVuY3Rpb24gb2QoZSx0KXtmb3IodmFyIG49ZS5zdXNwZW5kZWRMYW5lcyxyPWUucGluZ2VkTGFuZXMsbD1lLmV4cGlyYXRpb25UaW1lcyxpPWUucGVuZGluZ0xhbmVzOzA8aTspe3ZhciBvPTMxLUZlKGkpLHM9MTw8byxhPWxbb107YT09PS0xPyghKHMmbil8fHMmcikmJihsW29dPWlkKHMsdCkpOmE8PXQmJihlLmV4cGlyZWRMYW5lc3w9cyksaSY9fnN9fWZ1bmN0aW9uIG1pKGUpe3JldHVybiBlPWUucGVuZGluZ0xhbmVzJi0xMDczNzQxODI1LGUhPT0wP2U6ZSYxMDczNzQxODI0PzEwNzM3NDE4MjQ6MH1mdW5jdGlvbiBEdSgpe3ZhciBlPWZyO3JldHVybiBmcjw8PTEsIShmciY0MTk0MjQwKSYmKGZyPTY0KSxlfWZ1bmN0aW9uIExsKGUpe2Zvcih2YXIgdD1bXSxuPTA7MzE+bjtuKyspdC5wdXNoKGUpO3JldHVybiB0fWZ1bmN0aW9uIG5yKGUsdCxuKXtlLnBlbmRpbmdMYW5lc3w9dCx0IT09NTM2ODcwOTEyJiYoZS5zdXNwZW5kZWRMYW5lcz0wLGUucGluZ2VkTGFuZXM9MCksZT1lLmV2ZW50VGltZXMsdD0zMS1GZSh0KSxlW3RdPW59ZnVuY3Rpb24gc2QoZSx0KXt2YXIgbj1lLnBlbmRpbmdMYW5lcyZ+dDtlLnBlbmRpbmdMYW5lcz10LGUuc3VzcGVuZGVkTGFuZXM9MCxlLnBpbmdlZExhbmVzPTAsZS5leHBpcmVkTGFuZXMmPXQsZS5tdXRhYmxlUmVhZExhbmVzJj10LGUuZW50YW5nbGVkTGFuZXMmPXQsdD1lLmVudGFuZ2xlbWVudHM7dmFyIHI9ZS5ldmVudFRpbWVzO2ZvcihlPWUuZXhwaXJhdGlvblRpbWVzOzA8bjspe3ZhciBsPTMxLUZlKG4pLGk9MTw8bDt0W2xdPTAscltsXT0tMSxlW2xdPS0xLG4mPX5pfX1mdW5jdGlvbiBpbyhlLHQpe3ZhciBuPWUuZW50YW5nbGVkTGFuZXN8PXQ7Zm9yKGU9ZS5lbnRhbmdsZW1lbnRzO247KXt2YXIgcj0zMS1GZShuKSxsPTE8PHI7bCZ0fGVbcl0mdCYmKGVbcl18PXQpLG4mPX5sfX12YXIgQT0wO2Z1bmN0aW9uIEZ1KGUpe3JldHVybiBlJj0tZSwxPGU/NDxlP2UmMjY4NDM1NDU1PzE2OjUzNjg3MDkxMjo0OjF9dmFyICR1LG9vLEF1LFV1LEJ1LHZpPSExLGhyPVtdLGN0PW51bGwsZHQ9bnVsbCxmdD1udWxsLEJuPW5ldyBNYXAsVm49bmV3IE1hcCxvdD1bXSx1ZD0ibW91c2Vkb3duIG1vdXNldXAgdG91Y2hjYW5jZWwgdG91Y2hlbmQgdG91Y2hzdGFydCBhdXhjbGljayBkYmxjbGljayBwb2ludGVyY2FuY2VsIHBvaW50ZXJkb3duIHBvaW50ZXJ1cCBkcmFnZW5kIGRyYWdzdGFydCBkcm9wIGNvbXBvc2l0aW9uZW5kIGNvbXBvc2l0aW9uc3RhcnQga2V5ZG93biBrZXlwcmVzcyBrZXl1cCBpbnB1dCB0ZXh0SW5wdXQgY29weSBjdXQgcGFzdGUgY2xpY2sgY2hhbmdlIGNvbnRleHRtZW51IHJlc2V0IHN1Ym1pdCIuc3BsaXQoIiAiKTtmdW5jdGlvbiBucyhlLHQpe3N3aXRjaChlKXtjYXNlImZvY3VzaW4iOmNhc2UiZm9jdXNvdXQiOmN0PW51bGw7YnJlYWs7Y2FzZSJkcmFnZW50ZXIiOmNhc2UiZHJhZ2xlYXZlIjpkdD1udWxsO2JyZWFrO2Nhc2UibW91c2VvdmVyIjpjYXNlIm1vdXNlb3V0IjpmdD1udWxsO2JyZWFrO2Nhc2UicG9pbnRlcm92ZXIiOmNhc2UicG9pbnRlcm91dCI6Qm4uZGVsZXRlKHQucG9pbnRlcklkKTticmVhaztjYXNlImdvdHBvaW50ZXJjYXB0dXJlIjpjYXNlImxvc3Rwb2ludGVyY2FwdHVyZSI6Vm4uZGVsZXRlKHQucG9pbnRlcklkKX19ZnVuY3Rpb24gZ24oZSx0LG4scixsLGkpe3JldHVybiBlPT09bnVsbHx8ZS5uYXRpdmVFdmVudCE9PWk/KGU9e2Jsb2NrZWRPbjp0LGRvbUV2ZW50TmFtZTpuLGV2ZW50U3lzdGVtRmxhZ3M6cixuYXRpdmVFdmVudDppLHRhcmdldENvbnRhaW5lcnM6W2xdfSx0IT09bnVsbCYmKHQ9bHIodCksdCE9PW51bGwmJm9vKHQpKSxlKTooZS5ldmVudFN5c3RlbUZsYWdzfD1yLHQ9ZS50YXJnZXRDb250YWluZXJzLGwhPT1udWxsJiZ0LmluZGV4T2YobCk9PT0tMSYmdC5wdXNoKGwpLGUpfWZ1bmN0aW9uIGFkKGUsdCxuLHIsbCl7c3dpdGNoKHQpe2Nhc2UiZm9jdXNpbiI6cmV0dXJuIGN0PWduKGN0LGUsdCxuLHIsbCksITA7Y2FzZSJkcmFnZW50ZXIiOnJldHVybiBkdD1nbihkdCxlLHQsbixyLGwpLCEwO2Nhc2UibW91c2VvdmVyIjpyZXR1cm4gZnQ9Z24oZnQsZSx0LG4scixsKSwhMDtjYXNlInBvaW50ZXJvdmVyIjp2YXIgaT1sLnBvaW50ZXJJZDtyZXR1cm4gQm4uc2V0KGksZ24oQm4uZ2V0KGkpfHxudWxsLGUsdCxuLHIsbCkpLCEwO2Nhc2UiZ290cG9pbnRlcmNhcHR1cmUiOnJldHVybiBpPWwucG9pbnRlcklkLFZuLnNldChpLGduKFZuLmdldChpKXx8bnVsbCxlLHQsbixyLGwpKSwhMH1yZXR1cm4hMX1mdW5jdGlvbiBWdShlKXt2YXIgdD1QdChlLnRhcmdldCk7aWYodCE9PW51bGwpe3ZhciBuPUF0KHQpO2lmKG4hPT1udWxsKXtpZih0PW4udGFnLHQ9PT0xMyl7aWYodD1UdShuKSx0IT09bnVsbCl7ZS5ibG9ja2VkT249dCxCdShlLnByaW9yaXR5LGZ1bmN0aW9uKCl7QXUobil9KTtyZXR1cm59fWVsc2UgaWYodD09PTMmJm4uc3RhdGVOb2RlLmN1cnJlbnQubWVtb2l6ZWRTdGF0ZS5pc0RlaHlkcmF0ZWQpe2UuYmxvY2tlZE9uPW4udGFnPT09Mz9uLnN0YXRlTm9kZS5jb250YWluZXJJbmZvOm51bGw7cmV0dXJufX19ZS5ibG9ja2VkT249bnVsbH1mdW5jdGlvbiBfcihlKXtpZihlLmJsb2NrZWRPbiE9PW51bGwpcmV0dXJuITE7Zm9yKHZhciB0PWUudGFyZ2V0Q29udGFpbmVyczswPHQubGVuZ3RoOyl7dmFyIG49eWkoZS5kb21FdmVudE5hbWUsZS5ldmVudFN5c3RlbUZsYWdzLHRbMF0sZS5uYXRpdmVFdmVudCk7aWYobj09PW51bGwpe249ZS5uYXRpdmVFdmVudDt2YXIgcj1uZXcgbi5jb25zdHJ1Y3RvcihuLnR5cGUsbik7ZGk9cixuLnRhcmdldC5kaXNwYXRjaEV2ZW50KHIpLGRpPW51bGx9ZWxzZSByZXR1cm4gdD1scihuKSx0IT09bnVsbCYmb28odCksZS5ibG9ja2VkT249biwhMTt0LnNoaWZ0KCl9cmV0dXJuITB9ZnVuY3Rpb24gcnMoZSx0LG4pe19yKGUpJiZuLmRlbGV0ZSh0KX1mdW5jdGlvbiBjZCgpe3ZpPSExLGN0IT09bnVsbCYmX3IoY3QpJiYoY3Q9bnVsbCksZHQhPT1udWxsJiZfcihkdCkmJihkdD1udWxsKSxmdCE9PW51bGwmJl9yKGZ0KSYmKGZ0PW51bGwpLEJuLmZvckVhY2gocnMpLFZuLmZvckVhY2gocnMpfWZ1bmN0aW9uIHduKGUsdCl7ZS5ibG9ja2VkT249PT10JiYoZS5ibG9ja2VkT249bnVsbCx2aXx8KHZpPSEwLE5lLnVuc3RhYmxlX3NjaGVkdWxlQ2FsbGJhY2soTmUudW5zdGFibGVfTm9ybWFsUHJpb3JpdHksY2QpKSl9ZnVuY3Rpb24gSG4oZSl7ZnVuY3Rpb24gdChsKXtyZXR1cm4gd24obCxlKX1pZigwPGhyLmxlbmd0aCl7d24oaHJbMF0sZSk7Zm9yKHZhciBuPTE7bjxoci5sZW5ndGg7bisrKXt2YXIgcj1ocltuXTtyLmJsb2NrZWRPbj09PWUmJihyLmJsb2NrZWRPbj1udWxsKX19Zm9yKGN0IT09bnVsbCYmd24oY3QsZSksZHQhPT1udWxsJiZ3bihkdCxlKSxmdCE9PW51bGwmJnduKGZ0LGUpLEJuLmZvckVhY2godCksVm4uZm9yRWFjaCh0KSxuPTA7bjxvdC5sZW5ndGg7bisrKXI9b3Rbbl0sci5ibG9ja2VkT249PT1lJiYoci5ibG9ja2VkT249bnVsbCk7Zm9yKDswPG90Lmxlbmd0aCYmKG49b3RbMF0sbi5ibG9ja2VkT249PT1udWxsKTspVnUobiksbi5ibG9ja2VkT249PT1udWxsJiZvdC5zaGlmdCgpfXZhciBubj1udC5SZWFjdEN1cnJlbnRCYXRjaENvbmZpZyxWcj0hMDtmdW5jdGlvbiBkZChlLHQsbixyKXt2YXIgbD1BLGk9bm4udHJhbnNpdGlvbjtubi50cmFuc2l0aW9uPW51bGw7dHJ5e0E9MSxzbyhlLHQsbixyKX1maW5hbGx5e0E9bCxubi50cmFuc2l0aW9uPWl9fWZ1bmN0aW9uIGZkKGUsdCxuLHIpe3ZhciBsPUEsaT1ubi50cmFuc2l0aW9uO25uLnRyYW5zaXRpb249bnVsbDt0cnl7QT00LHNvKGUsdCxuLHIpfWZpbmFsbHl7QT1sLG5uLnRyYW5zaXRpb249aX19ZnVuY3Rpb24gc28oZSx0LG4scil7aWYoVnIpe3ZhciBsPXlpKGUsdCxuLHIpO2lmKGw9PT1udWxsKUJsKGUsdCxyLEhyLG4pLG5zKGUscik7ZWxzZSBpZihhZChsLGUsdCxuLHIpKXIuc3RvcFByb3BhZ2F0aW9uKCk7ZWxzZSBpZihucyhlLHIpLHQmNCYmLTE8dWQuaW5kZXhPZihlKSl7Zm9yKDtsIT09bnVsbDspe3ZhciBpPWxyKGwpO2lmKGkhPT1udWxsJiYkdShpKSxpPXlpKGUsdCxuLHIpLGk9PT1udWxsJiZCbChlLHQscixIcixuKSxpPT09bClicmVhaztsPWl9bCE9PW51bGwmJnIuc3RvcFByb3BhZ2F0aW9uKCl9ZWxzZSBCbChlLHQscixudWxsLG4pfX12YXIgSHI9bnVsbDtmdW5jdGlvbiB5aShlLHQsbixyKXtpZihIcj1udWxsLGU9cm8ociksZT1QdChlKSxlIT09bnVsbClpZih0PUF0KGUpLHQ9PT1udWxsKWU9bnVsbDtlbHNlIGlmKG49dC50YWcsbj09PTEzKXtpZihlPVR1KHQpLGUhPT1udWxsKXJldHVybiBlO2U9bnVsbH1lbHNlIGlmKG49PT0zKXtpZih0LnN0YXRlTm9kZS5jdXJyZW50Lm1lbW9pemVkU3RhdGUuaXNEZWh5ZHJhdGVkKXJldHVybiB0LnRhZz09PTM/dC5zdGF0ZU5vZGUuY29udGFpbmVySW5mbzpudWxsO2U9bnVsbH1lbHNlIHQhPT1lJiYoZT1udWxsKTtyZXR1cm4gSHI9ZSxudWxsfWZ1bmN0aW9uIEh1KGUpe3N3aXRjaChlKXtjYXNlImNhbmNlbCI6Y2FzZSJjbGljayI6Y2FzZSJjbG9zZSI6Y2FzZSJjb250ZXh0bWVudSI6Y2FzZSJjb3B5IjpjYXNlImN1dCI6Y2FzZSJhdXhjbGljayI6Y2FzZSJkYmxjbGljayI6Y2FzZSJkcmFnZW5kIjpjYXNlImRyYWdzdGFydCI6Y2FzZSJkcm9wIjpjYXNlImZvY3VzaW4iOmNhc2UiZm9jdXNvdXQiOmNhc2UiaW5wdXQiOmNhc2UiaW52YWxpZCI6Y2FzZSJrZXlkb3duIjpjYXNlImtleXByZXNzIjpjYXNlImtleXVwIjpjYXNlIm1vdXNlZG93biI6Y2FzZSJtb3VzZXVwIjpjYXNlInBhc3RlIjpjYXNlInBhdXNlIjpjYXNlInBsYXkiOmNhc2UicG9pbnRlcmNhbmNlbCI6Y2FzZSJwb2ludGVyZG93biI6Y2FzZSJwb2ludGVydXAiOmNhc2UicmF0ZWNoYW5nZSI6Y2FzZSJyZXNldCI6Y2FzZSJyZXNpemUiOmNhc2Uic2Vla2VkIjpjYXNlInN1Ym1pdCI6Y2FzZSJ0b3VjaGNhbmNlbCI6Y2FzZSJ0b3VjaGVuZCI6Y2FzZSJ0b3VjaHN0YXJ0IjpjYXNlInZvbHVtZWNoYW5nZSI6Y2FzZSJjaGFuZ2UiOmNhc2Uic2VsZWN0aW9uY2hhbmdlIjpjYXNlInRleHRJbnB1dCI6Y2FzZSJjb21wb3NpdGlvbnN0YXJ0IjpjYXNlImNvbXBvc2l0aW9uZW5kIjpjYXNlImNvbXBvc2l0aW9udXBkYXRlIjpjYXNlImJlZm9yZWJsdXIiOmNhc2UiYWZ0ZXJibHVyIjpjYXNlImJlZm9yZWlucHV0IjpjYXNlImJsdXIiOmNhc2UiZnVsbHNjcmVlbmNoYW5nZSI6Y2FzZSJmb2N1cyI6Y2FzZSJoYXNoY2hhbmdlIjpjYXNlInBvcHN0YXRlIjpjYXNlInNlbGVjdCI6Y2FzZSJzZWxlY3RzdGFydCI6cmV0dXJuIDE7Y2FzZSJkcmFnIjpjYXNlImRyYWdlbnRlciI6Y2FzZSJkcmFnZXhpdCI6Y2FzZSJkcmFnbGVhdmUiOmNhc2UiZHJhZ292ZXIiOmNhc2UibW91c2Vtb3ZlIjpjYXNlIm1vdXNlb3V0IjpjYXNlIm1vdXNlb3ZlciI6Y2FzZSJwb2ludGVybW92ZSI6Y2FzZSJwb2ludGVyb3V0IjpjYXNlInBvaW50ZXJvdmVyIjpjYXNlInNjcm9sbCI6Y2FzZSJ0b2dnbGUiOmNhc2UidG91Y2htb3ZlIjpjYXNlIndoZWVsIjpjYXNlIm1vdXNlZW50ZXIiOmNhc2UibW91c2VsZWF2ZSI6Y2FzZSJwb2ludGVyZW50ZXIiOmNhc2UicG9pbnRlcmxlYXZlIjpyZXR1cm4gNDtjYXNlIm1lc3NhZ2UiOnN3aXRjaChiYygpKXtjYXNlIGxvOnJldHVybiAxO2Nhc2UgSXU6cmV0dXJuIDQ7Y2FzZSBVcjpjYXNlIGVkOnJldHVybiAxNjtjYXNlIE11OnJldHVybiA1MzY4NzA5MTI7ZGVmYXVsdDpyZXR1cm4gMTZ9ZGVmYXVsdDpyZXR1cm4gMTZ9fXZhciB1dD1udWxsLHVvPW51bGwsUHI9bnVsbDtmdW5jdGlvbiBXdSgpe2lmKFByKXJldHVybiBQcjt2YXIgZSx0PXVvLG49dC5sZW5ndGgscixsPSJ2YWx1ZSJpbiB1dD91dC52YWx1ZTp1dC50ZXh0Q29udGVudCxpPWwubGVuZ3RoO2ZvcihlPTA7ZTxuJiZ0W2VdPT09bFtlXTtlKyspO3ZhciBvPW4tZTtmb3Iocj0xO3I8PW8mJnRbbi1yXT09PWxbaS1yXTtyKyspO3JldHVybiBQcj1sLnNsaWNlKGUsMTxyPzEtcjp2b2lkIDApfWZ1bmN0aW9uIHpyKGUpe3ZhciB0PWUua2V5Q29kZTtyZXR1cm4iY2hhckNvZGUiaW4gZT8oZT1lLmNoYXJDb2RlLGU9PT0wJiZ0PT09MTMmJihlPTEzKSk6ZT10LGU9PT0xMCYmKGU9MTMpLDMyPD1lfHxlPT09MTM/ZTowfWZ1bmN0aW9uIG1yKCl7cmV0dXJuITB9ZnVuY3Rpb24gbHMoKXtyZXR1cm4hMX1mdW5jdGlvbiBDZShlKXtmdW5jdGlvbiB0KG4scixsLGksbyl7dGhpcy5fcmVhY3ROYW1lPW4sdGhpcy5fdGFyZ2V0SW5zdD1sLHRoaXMudHlwZT1yLHRoaXMubmF0aXZlRXZlbnQ9aSx0aGlzLnRhcmdldD1vLHRoaXMuY3VycmVudFRhcmdldD1udWxsO2Zvcih2YXIgcyBpbiBlKWUuaGFzT3duUHJvcGVydHkocykmJihuPWVbc10sdGhpc1tzXT1uP24oaSk6aVtzXSk7cmV0dXJuIHRoaXMuaXNEZWZhdWx0UHJldmVudGVkPShpLmRlZmF1bHRQcmV2ZW50ZWQhPW51bGw/aS5kZWZhdWx0UHJldmVudGVkOmkucmV0dXJuVmFsdWU9PT0hMSk/bXI6bHMsdGhpcy5pc1Byb3BhZ2F0aW9uU3RvcHBlZD1scyx0aGlzfXJldHVybiBZKHQucHJvdG90eXBlLHtwcmV2ZW50RGVmYXVsdDpmdW5jdGlvbigpe3RoaXMuZGVmYXVsdFByZXZlbnRlZD0hMDt2YXIgbj10aGlzLm5hdGl2ZUV2ZW50O24mJihuLnByZXZlbnREZWZhdWx0P24ucHJldmVudERlZmF1bHQoKTp0eXBlb2Ygbi5yZXR1cm5WYWx1ZSE9InVua25vd24iJiYobi5yZXR1cm5WYWx1ZT0hMSksdGhpcy5pc0RlZmF1bHRQcmV2ZW50ZWQ9bXIpfSxzdG9wUHJvcGFnYXRpb246ZnVuY3Rpb24oKXt2YXIgbj10aGlzLm5hdGl2ZUV2ZW50O24mJihuLnN0b3BQcm9wYWdhdGlvbj9uLnN0b3BQcm9wYWdhdGlvbigpOnR5cGVvZiBuLmNhbmNlbEJ1YmJsZSE9InVua25vd24iJiYobi5jYW5jZWxCdWJibGU9ITApLHRoaXMuaXNQcm9wYWdhdGlvblN0b3BwZWQ9bXIpfSxwZXJzaXN0OmZ1bmN0aW9uKCl7fSxpc1BlcnNpc3RlbnQ6bXJ9KSx0fXZhciBobj17ZXZlbnRQaGFzZTowLGJ1YmJsZXM6MCxjYW5jZWxhYmxlOjAsdGltZVN0YW1wOmZ1bmN0aW9uKGUpe3JldHVybiBlLnRpbWVTdGFtcHx8RGF0ZS5ub3coKX0sZGVmYXVsdFByZXZlbnRlZDowLGlzVHJ1c3RlZDowfSxhbz1DZShobikscnI9WSh7fSxobix7dmlldzowLGRldGFpbDowfSkscGQ9Q2UocnIpLFJsLE9sLHhuLGFsPVkoe30scnIse3NjcmVlblg6MCxzY3JlZW5ZOjAsY2xpZW50WDowLGNsaWVudFk6MCxwYWdlWDowLHBhZ2VZOjAsY3RybEtleTowLHNoaWZ0S2V5OjAsYWx0S2V5OjAsbWV0YUtleTowLGdldE1vZGlmaWVyU3RhdGU6Y28sYnV0dG9uOjAsYnV0dG9uczowLHJlbGF0ZWRUYXJnZXQ6ZnVuY3Rpb24oZSl7cmV0dXJuIGUucmVsYXRlZFRhcmdldD09PXZvaWQgMD9lLmZyb21FbGVtZW50PT09ZS5zcmNFbGVtZW50P2UudG9FbGVtZW50OmUuZnJvbUVsZW1lbnQ6ZS5yZWxhdGVkVGFyZ2V0fSxtb3ZlbWVudFg6ZnVuY3Rpb24oZSl7cmV0dXJuIm1vdmVtZW50WCJpbiBlP2UubW92ZW1lbnRYOihlIT09eG4mJih4biYmZS50eXBlPT09Im1vdXNlbW92ZSI/KFJsPWUuc2NyZWVuWC14bi5zY3JlZW5YLE9sPWUuc2NyZWVuWS14bi5zY3JlZW5ZKTpPbD1SbD0wLHhuPWUpLFJsKX0sbW92ZW1lbnRZOmZ1bmN0aW9uKGUpe3JldHVybiJtb3ZlbWVudFkiaW4gZT9lLm1vdmVtZW50WTpPbH19KSxpcz1DZShhbCksaGQ9WSh7fSxhbCx7ZGF0YVRyYW5zZmVyOjB9KSxtZD1DZShoZCksdmQ9WSh7fSxycix7cmVsYXRlZFRhcmdldDowfSksSWw9Q2UodmQpLHlkPVkoe30saG4se2FuaW1hdGlvbk5hbWU6MCxlbGFwc2VkVGltZTowLHBzZXVkb0VsZW1lbnQ6MH0pLGdkPUNlKHlkKSx3ZD1ZKHt9LGhuLHtjbGlwYm9hcmREYXRhOmZ1bmN0aW9uKGUpe3JldHVybiJjbGlwYm9hcmREYXRhImluIGU/ZS5jbGlwYm9hcmREYXRhOndpbmRvdy5jbGlwYm9hcmREYXRhfX0pLHhkPUNlKHdkKSxTZD1ZKHt9LGhuLHtkYXRhOjB9KSxvcz1DZShTZCksa2Q9e0VzYzoiRXNjYXBlIixTcGFjZWJhcjoiICIsTGVmdDoiQXJyb3dMZWZ0IixVcDoiQXJyb3dVcCIsUmlnaHQ6IkFycm93UmlnaHQiLERvd246IkFycm93RG93biIsRGVsOiJEZWxldGUiLFdpbjoiT1MiLE1lbnU6IkNvbnRleHRNZW51IixBcHBzOiJDb250ZXh0TWVudSIsU2Nyb2xsOiJTY3JvbGxMb2NrIixNb3pQcmludGFibGVLZXk6IlVuaWRlbnRpZmllZCJ9LGpkPXs4OiJCYWNrc3BhY2UiLDk6IlRhYiIsMTI6IkNsZWFyIiwxMzoiRW50ZXIiLDE2OiJTaGlmdCIsMTc6IkNvbnRyb2wiLDE4OiJBbHQiLDE5OiJQYXVzZSIsMjA6IkNhcHNMb2NrIiwyNzoiRXNjYXBlIiwzMjoiICIsMzM6IlBhZ2VVcCIsMzQ6IlBhZ2VEb3duIiwzNToiRW5kIiwzNjoiSG9tZSIsMzc6IkFycm93TGVmdCIsMzg6IkFycm93VXAiLDM5OiJBcnJvd1JpZ2h0Iiw0MDoiQXJyb3dEb3duIiw0NToiSW5zZXJ0Iiw0NjoiRGVsZXRlIiwxMTI6IkYxIiwxMTM6IkYyIiwxMTQ6IkYzIiwxMTU6IkY0IiwxMTY6IkY1IiwxMTc6IkY2IiwxMTg6IkY3IiwxMTk6IkY4IiwxMjA6IkY5IiwxMjE6IkYxMCIsMTIyOiJGMTEiLDEyMzoiRjEyIiwxNDQ6Ik51bUxvY2siLDE0NToiU2Nyb2xsTG9jayIsMjI0OiJNZXRhIn0sTmQ9e0FsdDoiYWx0S2V5IixDb250cm9sOiJjdHJsS2V5IixNZXRhOiJtZXRhS2V5IixTaGlmdDoic2hpZnRLZXkifTtmdW5jdGlvbiBFZChlKXt2YXIgdD10aGlzLm5hdGl2ZUV2ZW50O3JldHVybiB0LmdldE1vZGlmaWVyU3RhdGU/dC5nZXRNb2RpZmllclN0YXRlKGUpOihlPU5kW2VdKT8hIXRbZV06ITF9ZnVuY3Rpb24gY28oKXtyZXR1cm4gRWR9dmFyIENkPVkoe30scnIse2tleTpmdW5jdGlvbihlKXtpZihlLmtleSl7dmFyIHQ9a2RbZS5rZXldfHxlLmtleTtpZih0IT09IlVuaWRlbnRpZmllZCIpcmV0dXJuIHR9cmV0dXJuIGUudHlwZT09PSJrZXlwcmVzcyI/KGU9enIoZSksZT09PTEzPyJFbnRlciI6U3RyaW5nLmZyb21DaGFyQ29kZShlKSk6ZS50eXBlPT09ImtleWRvd24ifHxlLnR5cGU9PT0ia2V5dXAiP2pkW2Uua2V5Q29kZV18fCJVbmlkZW50aWZpZWQiOiIifSxjb2RlOjAsbG9jYXRpb246MCxjdHJsS2V5OjAsc2hpZnRLZXk6MCxhbHRLZXk6MCxtZXRhS2V5OjAscmVwZWF0OjAsbG9jYWxlOjAsZ2V0TW9kaWZpZXJTdGF0ZTpjbyxjaGFyQ29kZTpmdW5jdGlvbihlKXtyZXR1cm4gZS50eXBlPT09ImtleXByZXNzIj96cihlKTowfSxrZXlDb2RlOmZ1bmN0aW9uKGUpe3JldHVybiBlLnR5cGU9PT0ia2V5ZG93biJ8fGUudHlwZT09PSJrZXl1cCI/ZS5rZXlDb2RlOjB9LHdoaWNoOmZ1bmN0aW9uKGUpe3JldHVybiBlLnR5cGU9PT0ia2V5cHJlc3MiP3pyKGUpOmUudHlwZT09PSJrZXlkb3duInx8ZS50eXBlPT09ImtleXVwIj9lLmtleUNvZGU6MH19KSxfZD1DZShDZCksUGQ9WSh7fSxhbCx7cG9pbnRlcklkOjAsd2lkdGg6MCxoZWlnaHQ6MCxwcmVzc3VyZTowLHRhbmdlbnRpYWxQcmVzc3VyZTowLHRpbHRYOjAsdGlsdFk6MCx0d2lzdDowLHBvaW50ZXJUeXBlOjAsaXNQcmltYXJ5OjB9KSxzcz1DZShQZCksemQ9WSh7fSxycix7dG91Y2hlczowLHRhcmdldFRvdWNoZXM6MCxjaGFuZ2VkVG91Y2hlczowLGFsdEtleTowLG1ldGFLZXk6MCxjdHJsS2V5OjAsc2hpZnRLZXk6MCxnZXRNb2RpZmllclN0YXRlOmNvfSksVGQ9Q2UoemQpLExkPVkoe30saG4se3Byb3BlcnR5TmFtZTowLGVsYXBzZWRUaW1lOjAscHNldWRvRWxlbWVudDowfSksUmQ9Q2UoTGQpLE9kPVkoe30sYWwse2RlbHRhWDpmdW5jdGlvbihlKXtyZXR1cm4iZGVsdGFYImluIGU/ZS5kZWx0YVg6IndoZWVsRGVsdGFYImluIGU/LWUud2hlZWxEZWx0YVg6MH0sZGVsdGFZOmZ1bmN0aW9uKGUpe3JldHVybiJkZWx0YVkiaW4gZT9lLmRlbHRhWToid2hlZWxEZWx0YVkiaW4gZT8tZS53aGVlbERlbHRhWToid2hlZWxEZWx0YSJpbiBlPy1lLndoZWVsRGVsdGE6MH0sZGVsdGFaOjAsZGVsdGFNb2RlOjB9KSxJZD1DZShPZCksTWQ9WzksMTMsMjcsMzJdLGZvPXFlJiYiQ29tcG9zaXRpb25FdmVudCJpbiB3aW5kb3csTG49bnVsbDtxZSYmImRvY3VtZW50TW9kZSJpbiBkb2N1bWVudCYmKExuPWRvY3VtZW50LmRvY3VtZW50TW9kZSk7dmFyIERkPXFlJiYiVGV4dEV2ZW50ImluIHdpbmRvdyYmIUxuLEt1PXFlJiYoIWZvfHxMbiYmODxMbiYmMTE+PUxuKSx1cz0iICIsYXM9ITE7ZnVuY3Rpb24gUXUoZSx0KXtzd2l0Y2goZSl7Y2FzZSJrZXl1cCI6cmV0dXJuIE1kLmluZGV4T2YodC5rZXlDb2RlKSE9PS0xO2Nhc2Uia2V5ZG93biI6cmV0dXJuIHQua2V5Q29kZSE9PTIyOTtjYXNlImtleXByZXNzIjpjYXNlIm1vdXNlZG93biI6Y2FzZSJmb2N1c291dCI6cmV0dXJuITA7ZGVmYXVsdDpyZXR1cm4hMX19ZnVuY3Rpb24gR3UoZSl7cmV0dXJuIGU9ZS5kZXRhaWwsdHlwZW9mIGU9PSJvYmplY3QiJiYiZGF0YSJpbiBlP2UuZGF0YTpudWxsfXZhciBIdD0hMTtmdW5jdGlvbiBGZChlLHQpe3N3aXRjaChlKXtjYXNlImNvbXBvc2l0aW9uZW5kIjpyZXR1cm4gR3UodCk7Y2FzZSJrZXlwcmVzcyI6cmV0dXJuIHQud2hpY2ghPT0zMj9udWxsOihhcz0hMCx1cyk7Y2FzZSJ0ZXh0SW5wdXQiOnJldHVybiBlPXQuZGF0YSxlPT09dXMmJmFzP251bGw6ZTtkZWZhdWx0OnJldHVybiBudWxsfX1mdW5jdGlvbiAkZChlLHQpe2lmKEh0KXJldHVybiBlPT09ImNvbXBvc2l0aW9uZW5kInx8IWZvJiZRdShlLHQpPyhlPVd1KCksUHI9dW89dXQ9bnVsbCxIdD0hMSxlKTpudWxsO3N3aXRjaChlKXtjYXNlInBhc3RlIjpyZXR1cm4gbnVsbDtjYXNlImtleXByZXNzIjppZighKHQuY3RybEtleXx8dC5hbHRLZXl8fHQubWV0YUtleSl8fHQuY3RybEtleSYmdC5hbHRLZXkpe2lmKHQuY2hhciYmMTx0LmNoYXIubGVuZ3RoKXJldHVybiB0LmNoYXI7aWYodC53aGljaClyZXR1cm4gU3RyaW5nLmZyb21DaGFyQ29kZSh0LndoaWNoKX1yZXR1cm4gbnVsbDtjYXNlImNvbXBvc2l0aW9uZW5kIjpyZXR1cm4gS3UmJnQubG9jYWxlIT09ImtvIj9udWxsOnQuZGF0YTtkZWZhdWx0OnJldHVybiBudWxsfX12YXIgQWQ9e2NvbG9yOiEwLGRhdGU6ITAsZGF0ZXRpbWU6ITAsImRhdGV0aW1lLWxvY2FsIjohMCxlbWFpbDohMCxtb250aDohMCxudW1iZXI6ITAscGFzc3dvcmQ6ITAscmFuZ2U6ITAsc2VhcmNoOiEwLHRlbDohMCx0ZXh0OiEwLHRpbWU6ITAsdXJsOiEwLHdlZWs6ITB9O2Z1bmN0aW9uIGNzKGUpe3ZhciB0PWUmJmUubm9kZU5hbWUmJmUubm9kZU5hbWUudG9Mb3dlckNhc2UoKTtyZXR1cm4gdD09PSJpbnB1dCI/ISFBZFtlLnR5cGVdOnQ9PT0idGV4dGFyZWEifWZ1bmN0aW9uIFl1KGUsdCxuLHIpe0V1KHIpLHQ9V3IodCwib25DaGFuZ2UiKSwwPHQubGVuZ3RoJiYobj1uZXcgYW8oIm9uQ2hhbmdlIiwiY2hhbmdlIixudWxsLG4sciksZS5wdXNoKHtldmVudDpuLGxpc3RlbmVyczp0fSkpfXZhciBSbj1udWxsLFduPW51bGw7ZnVuY3Rpb24gVWQoZSl7aWEoZSwwKX1mdW5jdGlvbiBjbChlKXt2YXIgdD1RdChlKTtpZihndSh0KSlyZXR1cm4gZX1mdW5jdGlvbiBCZChlLHQpe2lmKGU9PT0iY2hhbmdlIilyZXR1cm4gdH12YXIgWHU9ITE7aWYocWUpe3ZhciBNbDtpZihxZSl7dmFyIERsPSJvbmlucHV0ImluIGRvY3VtZW50O2lmKCFEbCl7dmFyIGRzPWRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoImRpdiIpO2RzLnNldEF0dHJpYnV0ZSgib25pbnB1dCIsInJldHVybjsiKSxEbD10eXBlb2YgZHMub25pbnB1dD09ImZ1bmN0aW9uIn1NbD1EbH1lbHNlIE1sPSExO1h1PU1sJiYoIWRvY3VtZW50LmRvY3VtZW50TW9kZXx8OTxkb2N1bWVudC5kb2N1bWVudE1vZGUpfWZ1bmN0aW9uIGZzKCl7Um4mJihSbi5kZXRhY2hFdmVudCgib25wcm9wZXJ0eWNoYW5nZSIsWnUpLFduPVJuPW51bGwpfWZ1bmN0aW9uIFp1KGUpe2lmKGUucHJvcGVydHlOYW1lPT09InZhbHVlIiYmY2woV24pKXt2YXIgdD1bXTtZdSh0LFduLGUscm8oZSkpLHp1KFVkLHQpfX1mdW5jdGlvbiBWZChlLHQsbil7ZT09PSJmb2N1c2luIj8oZnMoKSxSbj10LFduPW4sUm4uYXR0YWNoRXZlbnQoIm9ucHJvcGVydHljaGFuZ2UiLFp1KSk6ZT09PSJmb2N1c291dCImJmZzKCl9ZnVuY3Rpb24gSGQoZSl7aWYoZT09PSJzZWxlY3Rpb25jaGFuZ2UifHxlPT09ImtleXVwInx8ZT09PSJrZXlkb3duIilyZXR1cm4gY2woV24pfWZ1bmN0aW9uIFdkKGUsdCl7aWYoZT09PSJjbGljayIpcmV0dXJuIGNsKHQpfWZ1bmN0aW9uIEtkKGUsdCl7aWYoZT09PSJpbnB1dCJ8fGU9PT0iY2hhbmdlIilyZXR1cm4gY2wodCl9ZnVuY3Rpb24gUWQoZSx0KXtyZXR1cm4gZT09PXQmJihlIT09MHx8MS9lPT09MS90KXx8ZSE9PWUmJnQhPT10fXZhciBBZT10eXBlb2YgT2JqZWN0LmlzPT0iZnVuY3Rpb24iP09iamVjdC5pczpRZDtmdW5jdGlvbiBLbihlLHQpe2lmKEFlKGUsdCkpcmV0dXJuITA7aWYodHlwZW9mIGUhPSJvYmplY3QifHxlPT09bnVsbHx8dHlwZW9mIHQhPSJvYmplY3QifHx0PT09bnVsbClyZXR1cm4hMTt2YXIgbj1PYmplY3Qua2V5cyhlKSxyPU9iamVjdC5rZXlzKHQpO2lmKG4ubGVuZ3RoIT09ci5sZW5ndGgpcmV0dXJuITE7Zm9yKHI9MDtyPG4ubGVuZ3RoO3IrKyl7dmFyIGw9bltyXTtpZighYmwuY2FsbCh0LGwpfHwhQWUoZVtsXSx0W2xdKSlyZXR1cm4hMX1yZXR1cm4hMH1mdW5jdGlvbiBwcyhlKXtmb3IoO2UmJmUuZmlyc3RDaGlsZDspZT1lLmZpcnN0Q2hpbGQ7cmV0dXJuIGV9ZnVuY3Rpb24gaHMoZSx0KXt2YXIgbj1wcyhlKTtlPTA7Zm9yKHZhciByO247KXtpZihuLm5vZGVUeXBlPT09Myl7aWYocj1lK24udGV4dENvbnRlbnQubGVuZ3RoLGU8PXQmJnI+PXQpcmV0dXJue25vZGU6bixvZmZzZXQ6dC1lfTtlPXJ9ZTp7Zm9yKDtuOyl7aWYobi5uZXh0U2libGluZyl7bj1uLm5leHRTaWJsaW5nO2JyZWFrIGV9bj1uLnBhcmVudE5vZGV9bj12b2lkIDB9bj1wcyhuKX19ZnVuY3Rpb24gSnUoZSx0KXtyZXR1cm4gZSYmdD9lPT09dD8hMDplJiZlLm5vZGVUeXBlPT09Mz8hMTp0JiZ0Lm5vZGVUeXBlPT09Mz9KdShlLHQucGFyZW50Tm9kZSk6ImNvbnRhaW5zImluIGU/ZS5jb250YWlucyh0KTplLmNvbXBhcmVEb2N1bWVudFBvc2l0aW9uPyEhKGUuY29tcGFyZURvY3VtZW50UG9zaXRpb24odCkmMTYpOiExOiExfWZ1bmN0aW9uIHF1KCl7Zm9yKHZhciBlPXdpbmRvdyx0PUZyKCk7dCBpbnN0YW5jZW9mIGUuSFRNTElGcmFtZUVsZW1lbnQ7KXt0cnl7dmFyIG49dHlwZW9mIHQuY29udGVudFdpbmRvdy5sb2NhdGlvbi5ocmVmPT0ic3RyaW5nIn1jYXRjaHtuPSExfWlmKG4pZT10LmNvbnRlbnRXaW5kb3c7ZWxzZSBicmVhazt0PUZyKGUuZG9jdW1lbnQpfXJldHVybiB0fWZ1bmN0aW9uIHBvKGUpe3ZhciB0PWUmJmUubm9kZU5hbWUmJmUubm9kZU5hbWUudG9Mb3dlckNhc2UoKTtyZXR1cm4gdCYmKHQ9PT0iaW5wdXQiJiYoZS50eXBlPT09InRleHQifHxlLnR5cGU9PT0ic2VhcmNoInx8ZS50eXBlPT09InRlbCJ8fGUudHlwZT09PSJ1cmwifHxlLnR5cGU9PT0icGFzc3dvcmQiKXx8dD09PSJ0ZXh0YXJlYSJ8fGUuY29udGVudEVkaXRhYmxlPT09InRydWUiKX1mdW5jdGlvbiBHZChlKXt2YXIgdD1xdSgpLG49ZS5mb2N1c2VkRWxlbSxyPWUuc2VsZWN0aW9uUmFuZ2U7aWYodCE9PW4mJm4mJm4ub3duZXJEb2N1bWVudCYmSnUobi5vd25lckRvY3VtZW50LmRvY3VtZW50RWxlbWVudCxuKSl7aWYociE9PW51bGwmJnBvKG4pKXtpZih0PXIuc3RhcnQsZT1yLmVuZCxlPT09dm9pZCAwJiYoZT10KSwic2VsZWN0aW9uU3RhcnQiaW4gbiluLnNlbGVjdGlvblN0YXJ0PXQsbi5zZWxlY3Rpb25FbmQ9TWF0aC5taW4oZSxuLnZhbHVlLmxlbmd0aCk7ZWxzZSBpZihlPSh0PW4ub3duZXJEb2N1bWVudHx8ZG9jdW1lbnQpJiZ0LmRlZmF1bHRWaWV3fHx3aW5kb3csZS5nZXRTZWxlY3Rpb24pe2U9ZS5nZXRTZWxlY3Rpb24oKTt2YXIgbD1uLnRleHRDb250ZW50Lmxlbmd0aCxpPU1hdGgubWluKHIuc3RhcnQsbCk7cj1yLmVuZD09PXZvaWQgMD9pOk1hdGgubWluKHIuZW5kLGwpLCFlLmV4dGVuZCYmaT5yJiYobD1yLHI9aSxpPWwpLGw9aHMobixpKTt2YXIgbz1ocyhuLHIpO2wmJm8mJihlLnJhbmdlQ291bnQhPT0xfHxlLmFuY2hvck5vZGUhPT1sLm5vZGV8fGUuYW5jaG9yT2Zmc2V0IT09bC5vZmZzZXR8fGUuZm9jdXNOb2RlIT09by5ub2RlfHxlLmZvY3VzT2Zmc2V0IT09by5vZmZzZXQpJiYodD10LmNyZWF0ZVJhbmdlKCksdC5zZXRTdGFydChsLm5vZGUsbC5vZmZzZXQpLGUucmVtb3ZlQWxsUmFuZ2VzKCksaT5yPyhlLmFkZFJhbmdlKHQpLGUuZXh0ZW5kKG8ubm9kZSxvLm9mZnNldCkpOih0LnNldEVuZChvLm5vZGUsby5vZmZzZXQpLGUuYWRkUmFuZ2UodCkpKX19Zm9yKHQ9W10sZT1uO2U9ZS5wYXJlbnROb2RlOyllLm5vZGVUeXBlPT09MSYmdC5wdXNoKHtlbGVtZW50OmUsbGVmdDplLnNjcm9sbExlZnQsdG9wOmUuc2Nyb2xsVG9wfSk7Zm9yKHR5cGVvZiBuLmZvY3VzPT0iZnVuY3Rpb24iJiZuLmZvY3VzKCksbj0wO248dC5sZW5ndGg7bisrKWU9dFtuXSxlLmVsZW1lbnQuc2Nyb2xsTGVmdD1lLmxlZnQsZS5lbGVtZW50LnNjcm9sbFRvcD1lLnRvcH19dmFyIFlkPXFlJiYiZG9jdW1lbnRNb2RlImluIGRvY3VtZW50JiYxMT49ZG9jdW1lbnQuZG9jdW1lbnRNb2RlLFd0PW51bGwsZ2k9bnVsbCxPbj1udWxsLHdpPSExO2Z1bmN0aW9uIG1zKGUsdCxuKXt2YXIgcj1uLndpbmRvdz09PW4/bi5kb2N1bWVudDpuLm5vZGVUeXBlPT09OT9uOm4ub3duZXJEb2N1bWVudDt3aXx8V3Q9PW51bGx8fFd0IT09RnIocil8fChyPVd0LCJzZWxlY3Rpb25TdGFydCJpbiByJiZwbyhyKT9yPXtzdGFydDpyLnNlbGVjdGlvblN0YXJ0LGVuZDpyLnNlbGVjdGlvbkVuZH06KHI9KHIub3duZXJEb2N1bWVudCYmci5vd25lckRvY3VtZW50LmRlZmF1bHRWaWV3fHx3aW5kb3cpLmdldFNlbGVjdGlvbigpLHI9e2FuY2hvck5vZGU6ci5hbmNob3JOb2RlLGFuY2hvck9mZnNldDpyLmFuY2hvck9mZnNldCxmb2N1c05vZGU6ci5mb2N1c05vZGUsZm9jdXNPZmZzZXQ6ci5mb2N1c09mZnNldH0pLE9uJiZLbihPbixyKXx8KE9uPXIscj1XcihnaSwib25TZWxlY3QiKSwwPHIubGVuZ3RoJiYodD1uZXcgYW8oIm9uU2VsZWN0Iiwic2VsZWN0IixudWxsLHQsbiksZS5wdXNoKHtldmVudDp0LGxpc3RlbmVyczpyfSksdC50YXJnZXQ9V3QpKSl9ZnVuY3Rpb24gdnIoZSx0KXt2YXIgbj17fTtyZXR1cm4gbltlLnRvTG93ZXJDYXNlKCldPXQudG9Mb3dlckNhc2UoKSxuWyJXZWJraXQiK2VdPSJ3ZWJraXQiK3QsblsiTW96IitlXT0ibW96Iit0LG59dmFyIEt0PXthbmltYXRpb25lbmQ6dnIoIkFuaW1hdGlvbiIsIkFuaW1hdGlvbkVuZCIpLGFuaW1hdGlvbml0ZXJhdGlvbjp2cigiQW5pbWF0aW9uIiwiQW5pbWF0aW9uSXRlcmF0aW9uIiksYW5pbWF0aW9uc3RhcnQ6dnIoIkFuaW1hdGlvbiIsIkFuaW1hdGlvblN0YXJ0IiksdHJhbnNpdGlvbmVuZDp2cigiVHJhbnNpdGlvbiIsIlRyYW5zaXRpb25FbmQiKX0sRmw9e30sYnU9e307cWUmJihidT1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCJkaXYiKS5zdHlsZSwiQW5pbWF0aW9uRXZlbnQiaW4gd2luZG93fHwoZGVsZXRlIEt0LmFuaW1hdGlvbmVuZC5hbmltYXRpb24sZGVsZXRlIEt0LmFuaW1hdGlvbml0ZXJhdGlvbi5hbmltYXRpb24sZGVsZXRlIEt0LmFuaW1hdGlvbnN0YXJ0LmFuaW1hdGlvbiksIlRyYW5zaXRpb25FdmVudCJpbiB3aW5kb3d8fGRlbGV0ZSBLdC50cmFuc2l0aW9uZW5kLnRyYW5zaXRpb24pO2Z1bmN0aW9uIGRsKGUpe2lmKEZsW2VdKXJldHVybiBGbFtlXTtpZighS3RbZV0pcmV0dXJuIGU7dmFyIHQ9S3RbZV0sbjtmb3IobiBpbiB0KWlmKHQuaGFzT3duUHJvcGVydHkobikmJm4gaW4gYnUpcmV0dXJuIEZsW2VdPXRbbl07cmV0dXJuIGV9dmFyIGVhPWRsKCJhbmltYXRpb25lbmQiKSx0YT1kbCgiYW5pbWF0aW9uaXRlcmF0aW9uIiksbmE9ZGwoImFuaW1hdGlvbnN0YXJ0IikscmE9ZGwoInRyYW5zaXRpb25lbmQiKSxsYT1uZXcgTWFwLHZzPSJhYm9ydCBhdXhDbGljayBjYW5jZWwgY2FuUGxheSBjYW5QbGF5VGhyb3VnaCBjbGljayBjbG9zZSBjb250ZXh0TWVudSBjb3B5IGN1dCBkcmFnIGRyYWdFbmQgZHJhZ0VudGVyIGRyYWdFeGl0IGRyYWdMZWF2ZSBkcmFnT3ZlciBkcmFnU3RhcnQgZHJvcCBkdXJhdGlvbkNoYW5nZSBlbXB0aWVkIGVuY3J5cHRlZCBlbmRlZCBlcnJvciBnb3RQb2ludGVyQ2FwdHVyZSBpbnB1dCBpbnZhbGlkIGtleURvd24ga2V5UHJlc3Mga2V5VXAgbG9hZCBsb2FkZWREYXRhIGxvYWRlZE1ldGFkYXRhIGxvYWRTdGFydCBsb3N0UG9pbnRlckNhcHR1cmUgbW91c2VEb3duIG1vdXNlTW92ZSBtb3VzZU91dCBtb3VzZU92ZXIgbW91c2VVcCBwYXN0ZSBwYXVzZSBwbGF5IHBsYXlpbmcgcG9pbnRlckNhbmNlbCBwb2ludGVyRG93biBwb2ludGVyTW92ZSBwb2ludGVyT3V0IHBvaW50ZXJPdmVyIHBvaW50ZXJVcCBwcm9ncmVzcyByYXRlQ2hhbmdlIHJlc2V0IHJlc2l6ZSBzZWVrZWQgc2Vla2luZyBzdGFsbGVkIHN1Ym1pdCBzdXNwZW5kIHRpbWVVcGRhdGUgdG91Y2hDYW5jZWwgdG91Y2hFbmQgdG91Y2hTdGFydCB2b2x1bWVDaGFuZ2Ugc2Nyb2xsIHRvZ2dsZSB0b3VjaE1vdmUgd2FpdGluZyB3aGVlbCIuc3BsaXQoIiAiKTtmdW5jdGlvbiB4dChlLHQpe2xhLnNldChlLHQpLCR0KHQsW2VdKX1mb3IodmFyICRsPTA7JGw8dnMubGVuZ3RoOyRsKyspe3ZhciBBbD12c1skbF0sWGQ9QWwudG9Mb3dlckNhc2UoKSxaZD1BbFswXS50b1VwcGVyQ2FzZSgpK0FsLnNsaWNlKDEpO3h0KFhkLCJvbiIrWmQpfXh0KGVhLCJvbkFuaW1hdGlvbkVuZCIpO3h0KHRhLCJvbkFuaW1hdGlvbkl0ZXJhdGlvbiIpO3h0KG5hLCJvbkFuaW1hdGlvblN0YXJ0Iik7eHQoImRibGNsaWNrIiwib25Eb3VibGVDbGljayIpO3h0KCJmb2N1c2luIiwib25Gb2N1cyIpO3h0KCJmb2N1c291dCIsIm9uQmx1ciIpO3h0KHJhLCJvblRyYW5zaXRpb25FbmQiKTtvbigib25Nb3VzZUVudGVyIixbIm1vdXNlb3V0IiwibW91c2VvdmVyIl0pO29uKCJvbk1vdXNlTGVhdmUiLFsibW91c2VvdXQiLCJtb3VzZW92ZXIiXSk7b24oIm9uUG9pbnRlckVudGVyIixbInBvaW50ZXJvdXQiLCJwb2ludGVyb3ZlciJdKTtvbigib25Qb2ludGVyTGVhdmUiLFsicG9pbnRlcm91dCIsInBvaW50ZXJvdmVyIl0pOyR0KCJvbkNoYW5nZSIsImNoYW5nZSBjbGljayBmb2N1c2luIGZvY3Vzb3V0IGlucHV0IGtleWRvd24ga2V5dXAgc2VsZWN0aW9uY2hhbmdlIi5zcGxpdCgiICIpKTskdCgib25TZWxlY3QiLCJmb2N1c291dCBjb250ZXh0bWVudSBkcmFnZW5kIGZvY3VzaW4ga2V5ZG93biBrZXl1cCBtb3VzZWRvd24gbW91c2V1cCBzZWxlY3Rpb25jaGFuZ2UiLnNwbGl0KCIgIikpOyR0KCJvbkJlZm9yZUlucHV0IixbImNvbXBvc2l0aW9uZW5kIiwia2V5cHJlc3MiLCJ0ZXh0SW5wdXQiLCJwYXN0ZSJdKTskdCgib25Db21wb3NpdGlvbkVuZCIsImNvbXBvc2l0aW9uZW5kIGZvY3Vzb3V0IGtleWRvd24ga2V5cHJlc3Mga2V5dXAgbW91c2Vkb3duIi5zcGxpdCgiICIpKTskdCgib25Db21wb3NpdGlvblN0YXJ0IiwiY29tcG9zaXRpb25zdGFydCBmb2N1c291dCBrZXlkb3duIGtleXByZXNzIGtleXVwIG1vdXNlZG93biIuc3BsaXQoIiAiKSk7JHQoIm9uQ29tcG9zaXRpb25VcGRhdGUiLCJjb21wb3NpdGlvbnVwZGF0ZSBmb2N1c291dCBrZXlkb3duIGtleXByZXNzIGtleXVwIG1vdXNlZG93biIuc3BsaXQoIiAiKSk7dmFyIFBuPSJhYm9ydCBjYW5wbGF5IGNhbnBsYXl0aHJvdWdoIGR1cmF0aW9uY2hhbmdlIGVtcHRpZWQgZW5jcnlwdGVkIGVuZGVkIGVycm9yIGxvYWRlZGRhdGEgbG9hZGVkbWV0YWRhdGEgbG9hZHN0YXJ0IHBhdXNlIHBsYXkgcGxheWluZyBwcm9ncmVzcyByYXRlY2hhbmdlIHJlc2l6ZSBzZWVrZWQgc2Vla2luZyBzdGFsbGVkIHN1c3BlbmQgdGltZXVwZGF0ZSB2b2x1bWVjaGFuZ2Ugd2FpdGluZyIuc3BsaXQoIiAiKSxKZD1uZXcgU2V0KCJjYW5jZWwgY2xvc2UgaW52YWxpZCBsb2FkIHNjcm9sbCB0b2dnbGUiLnNwbGl0KCIgIikuY29uY2F0KFBuKSk7ZnVuY3Rpb24geXMoZSx0LG4pe3ZhciByPWUudHlwZXx8InVua25vd24tZXZlbnQiO2UuY3VycmVudFRhcmdldD1uLFhjKHIsdCx2b2lkIDAsZSksZS5jdXJyZW50VGFyZ2V0PW51bGx9ZnVuY3Rpb24gaWEoZSx0KXt0PSh0JjQpIT09MDtmb3IodmFyIG49MDtuPGUubGVuZ3RoO24rKyl7dmFyIHI9ZVtuXSxsPXIuZXZlbnQ7cj1yLmxpc3RlbmVycztlOnt2YXIgaT12b2lkIDA7aWYodClmb3IodmFyIG89ci5sZW5ndGgtMTswPD1vO28tLSl7dmFyIHM9cltvXSxhPXMuaW5zdGFuY2UsZj1zLmN1cnJlbnRUYXJnZXQ7aWYocz1zLmxpc3RlbmVyLGEhPT1pJiZsLmlzUHJvcGFnYXRpb25TdG9wcGVkKCkpYnJlYWsgZTt5cyhsLHMsZiksaT1hfWVsc2UgZm9yKG89MDtvPHIubGVuZ3RoO28rKyl7aWYocz1yW29dLGE9cy5pbnN0YW5jZSxmPXMuY3VycmVudFRhcmdldCxzPXMubGlzdGVuZXIsYSE9PWkmJmwuaXNQcm9wYWdhdGlvblN0b3BwZWQoKSlicmVhayBlO3lzKGwscyxmKSxpPWF9fX1pZihBcil0aHJvdyBlPWhpLEFyPSExLGhpPW51bGwsZX1mdW5jdGlvbiBIKGUsdCl7dmFyIG49dFtOaV07bj09PXZvaWQgMCYmKG49dFtOaV09bmV3IFNldCk7dmFyIHI9ZSsiX19idWJibGUiO24uaGFzKHIpfHwob2EodCxlLDIsITEpLG4uYWRkKHIpKX1mdW5jdGlvbiBVbChlLHQsbil7dmFyIHI9MDt0JiYocnw9NCksb2EobixlLHIsdCl9dmFyIHlyPSJfcmVhY3RMaXN0ZW5pbmciK01hdGgucmFuZG9tKCkudG9TdHJpbmcoMzYpLnNsaWNlKDIpO2Z1bmN0aW9uIFFuKGUpe2lmKCFlW3lyXSl7ZVt5cl09ITAscHUuZm9yRWFjaChmdW5jdGlvbihuKXtuIT09InNlbGVjdGlvbmNoYW5nZSImJihKZC5oYXMobil8fFVsKG4sITEsZSksVWwobiwhMCxlKSl9KTt2YXIgdD1lLm5vZGVUeXBlPT09OT9lOmUub3duZXJEb2N1bWVudDt0PT09bnVsbHx8dFt5cl18fCh0W3lyXT0hMCxVbCgic2VsZWN0aW9uY2hhbmdlIiwhMSx0KSl9fWZ1bmN0aW9uIG9hKGUsdCxuLHIpe3N3aXRjaChIdSh0KSl7Y2FzZSAxOnZhciBsPWRkO2JyZWFrO2Nhc2UgNDpsPWZkO2JyZWFrO2RlZmF1bHQ6bD1zb31uPWwuYmluZChudWxsLHQsbixlKSxsPXZvaWQgMCwhcGl8fHQhPT0idG91Y2hzdGFydCImJnQhPT0idG91Y2htb3ZlIiYmdCE9PSJ3aGVlbCJ8fChsPSEwKSxyP2whPT12b2lkIDA/ZS5hZGRFdmVudExpc3RlbmVyKHQsbix7Y2FwdHVyZTohMCxwYXNzaXZlOmx9KTplLmFkZEV2ZW50TGlzdGVuZXIodCxuLCEwKTpsIT09dm9pZCAwP2UuYWRkRXZlbnRMaXN0ZW5lcih0LG4se3Bhc3NpdmU6bH0pOmUuYWRkRXZlbnRMaXN0ZW5lcih0LG4sITEpfWZ1bmN0aW9uIEJsKGUsdCxuLHIsbCl7dmFyIGk9cjtpZighKHQmMSkmJiEodCYyKSYmciE9PW51bGwpZTpmb3IoOzspe2lmKHI9PT1udWxsKXJldHVybjt2YXIgbz1yLnRhZztpZihvPT09M3x8bz09PTQpe3ZhciBzPXIuc3RhdGVOb2RlLmNvbnRhaW5lckluZm87aWYocz09PWx8fHMubm9kZVR5cGU9PT04JiZzLnBhcmVudE5vZGU9PT1sKWJyZWFrO2lmKG89PT00KWZvcihvPXIucmV0dXJuO28hPT1udWxsOyl7dmFyIGE9by50YWc7aWYoKGE9PT0zfHxhPT09NCkmJihhPW8uc3RhdGVOb2RlLmNvbnRhaW5lckluZm8sYT09PWx8fGEubm9kZVR5cGU9PT04JiZhLnBhcmVudE5vZGU9PT1sKSlyZXR1cm47bz1vLnJldHVybn1mb3IoO3MhPT1udWxsOyl7aWYobz1QdChzKSxvPT09bnVsbClyZXR1cm47aWYoYT1vLnRhZyxhPT09NXx8YT09PTYpe3I9aT1vO2NvbnRpbnVlIGV9cz1zLnBhcmVudE5vZGV9fXI9ci5yZXR1cm59enUoZnVuY3Rpb24oKXt2YXIgZj1pLGg9cm8obikseT1bXTtlOnt2YXIgdj1sYS5nZXQoZSk7aWYodiE9PXZvaWQgMCl7dmFyIHc9YW8sUz1lO3N3aXRjaChlKXtjYXNlImtleXByZXNzIjppZih6cihuKT09PTApYnJlYWsgZTtjYXNlImtleWRvd24iOmNhc2Uia2V5dXAiOnc9X2Q7YnJlYWs7Y2FzZSJmb2N1c2luIjpTPSJmb2N1cyIsdz1JbDticmVhaztjYXNlImZvY3Vzb3V0IjpTPSJibHVyIix3PUlsO2JyZWFrO2Nhc2UiYmVmb3JlYmx1ciI6Y2FzZSJhZnRlcmJsdXIiOnc9SWw7YnJlYWs7Y2FzZSJjbGljayI6aWYobi5idXR0b249PT0yKWJyZWFrIGU7Y2FzZSJhdXhjbGljayI6Y2FzZSJkYmxjbGljayI6Y2FzZSJtb3VzZWRvd24iOmNhc2UibW91c2Vtb3ZlIjpjYXNlIm1vdXNldXAiOmNhc2UibW91c2VvdXQiOmNhc2UibW91c2VvdmVyIjpjYXNlImNvbnRleHRtZW51Ijp3PWlzO2JyZWFrO2Nhc2UiZHJhZyI6Y2FzZSJkcmFnZW5kIjpjYXNlImRyYWdlbnRlciI6Y2FzZSJkcmFnZXhpdCI6Y2FzZSJkcmFnbGVhdmUiOmNhc2UiZHJhZ292ZXIiOmNhc2UiZHJhZ3N0YXJ0IjpjYXNlImRyb3AiOnc9bWQ7YnJlYWs7Y2FzZSJ0b3VjaGNhbmNlbCI6Y2FzZSJ0b3VjaGVuZCI6Y2FzZSJ0b3VjaG1vdmUiOmNhc2UidG91Y2hzdGFydCI6dz1UZDticmVhaztjYXNlIGVhOmNhc2UgdGE6Y2FzZSBuYTp3PWdkO2JyZWFrO2Nhc2UgcmE6dz1SZDticmVhaztjYXNlInNjcm9sbCI6dz1wZDticmVhaztjYXNlIndoZWVsIjp3PUlkO2JyZWFrO2Nhc2UiY29weSI6Y2FzZSJjdXQiOmNhc2UicGFzdGUiOnc9eGQ7YnJlYWs7Y2FzZSJnb3Rwb2ludGVyY2FwdHVyZSI6Y2FzZSJsb3N0cG9pbnRlcmNhcHR1cmUiOmNhc2UicG9pbnRlcmNhbmNlbCI6Y2FzZSJwb2ludGVyZG93biI6Y2FzZSJwb2ludGVybW92ZSI6Y2FzZSJwb2ludGVyb3V0IjpjYXNlInBvaW50ZXJvdmVyIjpjYXNlInBvaW50ZXJ1cCI6dz1zc312YXIgaz0odCY0KSE9PTAsUj0hayYmZT09PSJzY3JvbGwiLGQ9az92IT09bnVsbD92KyJDYXB0dXJlIjpudWxsOnY7az1bXTtmb3IodmFyIGM9ZixwO2MhPT1udWxsOyl7cD1jO3ZhciBnPXAuc3RhdGVOb2RlO2lmKHAudGFnPT09NSYmZyE9PW51bGwmJihwPWcsZCE9PW51bGwmJihnPVVuKGMsZCksZyE9bnVsbCYmay5wdXNoKEduKGMsZyxwKSkpKSxSKWJyZWFrO2M9Yy5yZXR1cm59MDxrLmxlbmd0aCYmKHY9bmV3IHcodixTLG51bGwsbixoKSx5LnB1c2goe2V2ZW50OnYsbGlzdGVuZXJzOmt9KSl9fWlmKCEodCY3KSl7ZTp7aWYodj1lPT09Im1vdXNlb3ZlciJ8fGU9PT0icG9pbnRlcm92ZXIiLHc9ZT09PSJtb3VzZW91dCJ8fGU9PT0icG9pbnRlcm91dCIsdiYmbiE9PWRpJiYoUz1uLnJlbGF0ZWRUYXJnZXR8fG4uZnJvbUVsZW1lbnQpJiYoUHQoUyl8fFNbYmVdKSlicmVhayBlO2lmKCh3fHx2KSYmKHY9aC53aW5kb3c9PT1oP2g6KHY9aC5vd25lckRvY3VtZW50KT92LmRlZmF1bHRWaWV3fHx2LnBhcmVudFdpbmRvdzp3aW5kb3csdz8oUz1uLnJlbGF0ZWRUYXJnZXR8fG4udG9FbGVtZW50LHc9ZixTPVM/UHQoUyk6bnVsbCxTIT09bnVsbCYmKFI9QXQoUyksUyE9PVJ8fFMudGFnIT09NSYmUy50YWchPT02KSYmKFM9bnVsbCkpOih3PW51bGwsUz1mKSx3IT09Uykpe2lmKGs9aXMsZz0ib25Nb3VzZUxlYXZlIixkPSJvbk1vdXNlRW50ZXIiLGM9Im1vdXNlIiwoZT09PSJwb2ludGVyb3V0Inx8ZT09PSJwb2ludGVyb3ZlciIpJiYoaz1zcyxnPSJvblBvaW50ZXJMZWF2ZSIsZD0ib25Qb2ludGVyRW50ZXIiLGM9InBvaW50ZXIiKSxSPXc9PW51bGw/djpRdCh3KSxwPVM9PW51bGw/djpRdChTKSx2PW5ldyBrKGcsYysibGVhdmUiLHcsbixoKSx2LnRhcmdldD1SLHYucmVsYXRlZFRhcmdldD1wLGc9bnVsbCxQdChoKT09PWYmJihrPW5ldyBrKGQsYysiZW50ZXIiLFMsbixoKSxrLnRhcmdldD1wLGsucmVsYXRlZFRhcmdldD1SLGc9ayksUj1nLHcmJlMpdDp7Zm9yKGs9dyxkPVMsYz0wLHA9aztwO3A9VXQocCkpYysrO2ZvcihwPTAsZz1kO2c7Zz1VdChnKSlwKys7Zm9yKDswPGMtcDspaz1VdChrKSxjLS07Zm9yKDswPHAtYzspZD1VdChkKSxwLS07Zm9yKDtjLS07KXtpZihrPT09ZHx8ZCE9PW51bGwmJms9PT1kLmFsdGVybmF0ZSlicmVhayB0O2s9VXQoayksZD1VdChkKX1rPW51bGx9ZWxzZSBrPW51bGw7dyE9PW51bGwmJmdzKHksdix3LGssITEpLFMhPT1udWxsJiZSIT09bnVsbCYmZ3MoeSxSLFMsaywhMCl9fWU6e2lmKHY9Zj9RdChmKTp3aW5kb3csdz12Lm5vZGVOYW1lJiZ2Lm5vZGVOYW1lLnRvTG93ZXJDYXNlKCksdz09PSJzZWxlY3QifHx3PT09ImlucHV0IiYmdi50eXBlPT09ImZpbGUiKXZhciBFPUJkO2Vsc2UgaWYoY3ModikpaWYoWHUpRT1LZDtlbHNle0U9SGQ7dmFyIF89VmR9ZWxzZSh3PXYubm9kZU5hbWUpJiZ3LnRvTG93ZXJDYXNlKCk9PT0iaW5wdXQiJiYodi50eXBlPT09ImNoZWNrYm94Inx8di50eXBlPT09InJhZGlvIikmJihFPVdkKTtpZihFJiYoRT1FKGUsZikpKXtZdSh5LEUsbixoKTticmVhayBlfV8mJl8oZSx2LGYpLGU9PT0iZm9jdXNvdXQiJiYoXz12Ll93cmFwcGVyU3RhdGUpJiZfLmNvbnRyb2xsZWQmJnYudHlwZT09PSJudW1iZXIiJiZvaSh2LCJudW1iZXIiLHYudmFsdWUpfXN3aXRjaChfPWY/UXQoZik6d2luZG93LGUpe2Nhc2UiZm9jdXNpbiI6KGNzKF8pfHxfLmNvbnRlbnRFZGl0YWJsZT09PSJ0cnVlIikmJihXdD1fLGdpPWYsT249bnVsbCk7YnJlYWs7Y2FzZSJmb2N1c291dCI6T249Z2k9V3Q9bnVsbDticmVhaztjYXNlIm1vdXNlZG93biI6d2k9ITA7YnJlYWs7Y2FzZSJjb250ZXh0bWVudSI6Y2FzZSJtb3VzZXVwIjpjYXNlImRyYWdlbmQiOndpPSExLG1zKHksbixoKTticmVhaztjYXNlInNlbGVjdGlvbmNoYW5nZSI6aWYoWWQpYnJlYWs7Y2FzZSJrZXlkb3duIjpjYXNlImtleXVwIjptcyh5LG4saCl9dmFyIFA7aWYoZm8pZTp7c3dpdGNoKGUpe2Nhc2UiY29tcG9zaXRpb25zdGFydCI6dmFyIEw9Im9uQ29tcG9zaXRpb25TdGFydCI7YnJlYWsgZTtjYXNlImNvbXBvc2l0aW9uZW5kIjpMPSJvbkNvbXBvc2l0aW9uRW5kIjticmVhayBlO2Nhc2UiY29tcG9zaXRpb251cGRhdGUiOkw9Im9uQ29tcG9zaXRpb25VcGRhdGUiO2JyZWFrIGV9TD12b2lkIDB9ZWxzZSBIdD9RdShlLG4pJiYoTD0ib25Db21wb3NpdGlvbkVuZCIpOmU9PT0ia2V5ZG93biImJm4ua2V5Q29kZT09PTIyOSYmKEw9Im9uQ29tcG9zaXRpb25TdGFydCIpO0wmJihLdSYmbi5sb2NhbGUhPT0ia28iJiYoSHR8fEwhPT0ib25Db21wb3NpdGlvblN0YXJ0Ij9MPT09Im9uQ29tcG9zaXRpb25FbmQiJiZIdCYmKFA9V3UoKSk6KHV0PWgsdW89InZhbHVlImluIHV0P3V0LnZhbHVlOnV0LnRleHRDb250ZW50LEh0PSEwKSksXz1XcihmLEwpLDA8Xy5sZW5ndGgmJihMPW5ldyBvcyhMLGUsbnVsbCxuLGgpLHkucHVzaCh7ZXZlbnQ6TCxsaXN0ZW5lcnM6X30pLFA/TC5kYXRhPVA6KFA9R3UobiksUCE9PW51bGwmJihMLmRhdGE9UCkpKSksKFA9RGQ/RmQoZSxuKTokZChlLG4pKSYmKGY9V3IoZiwib25CZWZvcmVJbnB1dCIpLDA8Zi5sZW5ndGgmJihoPW5ldyBvcygib25CZWZvcmVJbnB1dCIsImJlZm9yZWlucHV0IixudWxsLG4saCkseS5wdXNoKHtldmVudDpoLGxpc3RlbmVyczpmfSksaC5kYXRhPVApKX1pYSh5LHQpfSl9ZnVuY3Rpb24gR24oZSx0LG4pe3JldHVybntpbnN0YW5jZTplLGxpc3RlbmVyOnQsY3VycmVudFRhcmdldDpufX1mdW5jdGlvbiBXcihlLHQpe2Zvcih2YXIgbj10KyJDYXB0dXJlIixyPVtdO2UhPT1udWxsOyl7dmFyIGw9ZSxpPWwuc3RhdGVOb2RlO2wudGFnPT09NSYmaSE9PW51bGwmJihsPWksaT1VbihlLG4pLGkhPW51bGwmJnIudW5zaGlmdChHbihlLGksbCkpLGk9VW4oZSx0KSxpIT1udWxsJiZyLnB1c2goR24oZSxpLGwpKSksZT1lLnJldHVybn1yZXR1cm4gcn1mdW5jdGlvbiBVdChlKXtpZihlPT09bnVsbClyZXR1cm4gbnVsbDtkbyBlPWUucmV0dXJuO3doaWxlKGUmJmUudGFnIT09NSk7cmV0dXJuIGV8fG51bGx9ZnVuY3Rpb24gZ3MoZSx0LG4scixsKXtmb3IodmFyIGk9dC5fcmVhY3ROYW1lLG89W107biE9PW51bGwmJm4hPT1yOyl7dmFyIHM9bixhPXMuYWx0ZXJuYXRlLGY9cy5zdGF0ZU5vZGU7aWYoYSE9PW51bGwmJmE9PT1yKWJyZWFrO3MudGFnPT09NSYmZiE9PW51bGwmJihzPWYsbD8oYT1VbihuLGkpLGEhPW51bGwmJm8udW5zaGlmdChHbihuLGEscykpKTpsfHwoYT1VbihuLGkpLGEhPW51bGwmJm8ucHVzaChHbihuLGEscykpKSksbj1uLnJldHVybn1vLmxlbmd0aCE9PTAmJmUucHVzaCh7ZXZlbnQ6dCxsaXN0ZW5lcnM6b30pfXZhciBxZD0vXHJcbj8vZyxiZD0vXHUwMDAwfFx1RkZGRC9nO2Z1bmN0aW9uIHdzKGUpe3JldHVybih0eXBlb2YgZT09InN0cmluZyI/ZToiIitlKS5yZXBsYWNlKHFkLGAKYCkucmVwbGFjZShiZCwiIil9ZnVuY3Rpb24gZ3IoZSx0LG4pe2lmKHQ9d3ModCksd3MoZSkhPT10JiZuKXRocm93IEVycm9yKHgoNDI1KSl9ZnVuY3Rpb24gS3IoKXt9dmFyIHhpPW51bGwsU2k9bnVsbDtmdW5jdGlvbiBraShlLHQpe3JldHVybiBlPT09InRleHRhcmVhInx8ZT09PSJub3NjcmlwdCJ8fHR5cGVvZiB0LmNoaWxkcmVuPT0ic3RyaW5nInx8dHlwZW9mIHQuY2hpbGRyZW49PSJudW1iZXIifHx0eXBlb2YgdC5kYW5nZXJvdXNseVNldElubmVySFRNTD09Im9iamVjdCImJnQuZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwhPT1udWxsJiZ0LmRhbmdlcm91c2x5U2V0SW5uZXJIVE1MLl9faHRtbCE9bnVsbH12YXIgamk9dHlwZW9mIHNldFRpbWVvdXQ9PSJmdW5jdGlvbiI/c2V0VGltZW91dDp2b2lkIDAsZWY9dHlwZW9mIGNsZWFyVGltZW91dD09ImZ1bmN0aW9uIj9jbGVhclRpbWVvdXQ6dm9pZCAwLHhzPXR5cGVvZiBQcm9taXNlPT0iZnVuY3Rpb24iP1Byb21pc2U6dm9pZCAwLHRmPXR5cGVvZiBxdWV1ZU1pY3JvdGFzaz09ImZ1bmN0aW9uIj9xdWV1ZU1pY3JvdGFzazp0eXBlb2YgeHM8InUiP2Z1bmN0aW9uKGUpe3JldHVybiB4cy5yZXNvbHZlKG51bGwpLnRoZW4oZSkuY2F0Y2gobmYpfTpqaTtmdW5jdGlvbiBuZihlKXtzZXRUaW1lb3V0KGZ1bmN0aW9uKCl7dGhyb3cgZX0pfWZ1bmN0aW9uIFZsKGUsdCl7dmFyIG49dCxyPTA7ZG97dmFyIGw9bi5uZXh0U2libGluZztpZihlLnJlbW92ZUNoaWxkKG4pLGwmJmwubm9kZVR5cGU9PT04KWlmKG49bC5kYXRhLG49PT0iLyQiKXtpZihyPT09MCl7ZS5yZW1vdmVDaGlsZChsKSxIbih0KTtyZXR1cm59ci0tfWVsc2UgbiE9PSIkIiYmbiE9PSIkPyImJm4hPT0iJCEifHxyKys7bj1sfXdoaWxlKG4pO0huKHQpfWZ1bmN0aW9uIHB0KGUpe2Zvcig7ZSE9bnVsbDtlPWUubmV4dFNpYmxpbmcpe3ZhciB0PWUubm9kZVR5cGU7aWYodD09PTF8fHQ9PT0zKWJyZWFrO2lmKHQ9PT04KXtpZih0PWUuZGF0YSx0PT09IiQifHx0PT09IiQhInx8dD09PSIkPyIpYnJlYWs7aWYodD09PSIvJCIpcmV0dXJuIG51bGx9fXJldHVybiBlfWZ1bmN0aW9uIFNzKGUpe2U9ZS5wcmV2aW91c1NpYmxpbmc7Zm9yKHZhciB0PTA7ZTspe2lmKGUubm9kZVR5cGU9PT04KXt2YXIgbj1lLmRhdGE7aWYobj09PSIkInx8bj09PSIkISJ8fG49PT0iJD8iKXtpZih0PT09MClyZXR1cm4gZTt0LS19ZWxzZSBuPT09Ii8kIiYmdCsrfWU9ZS5wcmV2aW91c1NpYmxpbmd9cmV0dXJuIG51bGx9dmFyIG1uPU1hdGgucmFuZG9tKCkudG9TdHJpbmcoMzYpLnNsaWNlKDIpLFZlPSJfX3JlYWN0RmliZXIkIittbixZbj0iX19yZWFjdFByb3BzJCIrbW4sYmU9Il9fcmVhY3RDb250YWluZXIkIittbixOaT0iX19yZWFjdEV2ZW50cyQiK21uLHJmPSJfX3JlYWN0TGlzdGVuZXJzJCIrbW4sbGY9Il9fcmVhY3RIYW5kbGVzJCIrbW47ZnVuY3Rpb24gUHQoZSl7dmFyIHQ9ZVtWZV07aWYodClyZXR1cm4gdDtmb3IodmFyIG49ZS5wYXJlbnROb2RlO247KXtpZih0PW5bYmVdfHxuW1ZlXSl7aWYobj10LmFsdGVybmF0ZSx0LmNoaWxkIT09bnVsbHx8biE9PW51bGwmJm4uY2hpbGQhPT1udWxsKWZvcihlPVNzKGUpO2UhPT1udWxsOyl7aWYobj1lW1ZlXSlyZXR1cm4gbjtlPVNzKGUpfXJldHVybiB0fWU9bixuPWUucGFyZW50Tm9kZX1yZXR1cm4gbnVsbH1mdW5jdGlvbiBscihlKXtyZXR1cm4gZT1lW1ZlXXx8ZVtiZV0sIWV8fGUudGFnIT09NSYmZS50YWchPT02JiZlLnRhZyE9PTEzJiZlLnRhZyE9PTM/bnVsbDplfWZ1bmN0aW9uIFF0KGUpe2lmKGUudGFnPT09NXx8ZS50YWc9PT02KXJldHVybiBlLnN0YXRlTm9kZTt0aHJvdyBFcnJvcih4KDMzKSl9ZnVuY3Rpb24gZmwoZSl7cmV0dXJuIGVbWW5dfHxudWxsfXZhciBFaT1bXSxHdD0tMTtmdW5jdGlvbiBTdChlKXtyZXR1cm57Y3VycmVudDplfX1mdW5jdGlvbiBXKGUpezA+R3R8fChlLmN1cnJlbnQ9RWlbR3RdLEVpW0d0XT1udWxsLEd0LS0pfWZ1bmN0aW9uIEIoZSx0KXtHdCsrLEVpW0d0XT1lLmN1cnJlbnQsZS5jdXJyZW50PXR9dmFyIHd0PXt9LGRlPVN0KHd0KSxnZT1TdCghMSksT3Q9d3Q7ZnVuY3Rpb24gc24oZSx0KXt2YXIgbj1lLnR5cGUuY29udGV4dFR5cGVzO2lmKCFuKXJldHVybiB3dDt2YXIgcj1lLnN0YXRlTm9kZTtpZihyJiZyLl9fcmVhY3RJbnRlcm5hbE1lbW9pemVkVW5tYXNrZWRDaGlsZENvbnRleHQ9PT10KXJldHVybiByLl9fcmVhY3RJbnRlcm5hbE1lbW9pemVkTWFza2VkQ2hpbGRDb250ZXh0O3ZhciBsPXt9LGk7Zm9yKGkgaW4gbilsW2ldPXRbaV07cmV0dXJuIHImJihlPWUuc3RhdGVOb2RlLGUuX19yZWFjdEludGVybmFsTWVtb2l6ZWRVbm1hc2tlZENoaWxkQ29udGV4dD10LGUuX19yZWFjdEludGVybmFsTWVtb2l6ZWRNYXNrZWRDaGlsZENvbnRleHQ9bCksbH1mdW5jdGlvbiB3ZShlKXtyZXR1cm4gZT1lLmNoaWxkQ29udGV4dFR5cGVzLGUhPW51bGx9ZnVuY3Rpb24gUXIoKXtXKGdlKSxXKGRlKX1mdW5jdGlvbiBrcyhlLHQsbil7aWYoZGUuY3VycmVudCE9PXd0KXRocm93IEVycm9yKHgoMTY4KSk7QihkZSx0KSxCKGdlLG4pfWZ1bmN0aW9uIHNhKGUsdCxuKXt2YXIgcj1lLnN0YXRlTm9kZTtpZih0PXQuY2hpbGRDb250ZXh0VHlwZXMsdHlwZW9mIHIuZ2V0Q2hpbGRDb250ZXh0IT0iZnVuY3Rpb24iKXJldHVybiBuO3I9ci5nZXRDaGlsZENvbnRleHQoKTtmb3IodmFyIGwgaW4gcilpZighKGwgaW4gdCkpdGhyb3cgRXJyb3IoeCgxMDgsVmMoZSl8fCJVbmtub3duIixsKSk7cmV0dXJuIFkoe30sbixyKX1mdW5jdGlvbiBHcihlKXtyZXR1cm4gZT0oZT1lLnN0YXRlTm9kZSkmJmUuX19yZWFjdEludGVybmFsTWVtb2l6ZWRNZXJnZWRDaGlsZENvbnRleHR8fHd0LE90PWRlLmN1cnJlbnQsQihkZSxlKSxCKGdlLGdlLmN1cnJlbnQpLCEwfWZ1bmN0aW9uIGpzKGUsdCxuKXt2YXIgcj1lLnN0YXRlTm9kZTtpZighcil0aHJvdyBFcnJvcih4KDE2OSkpO24/KGU9c2EoZSx0LE90KSxyLl9fcmVhY3RJbnRlcm5hbE1lbW9pemVkTWVyZ2VkQ2hpbGRDb250ZXh0PWUsVyhnZSksVyhkZSksQihkZSxlKSk6VyhnZSksQihnZSxuKX12YXIgWWU9bnVsbCxwbD0hMSxIbD0hMTtmdW5jdGlvbiB1YShlKXtZZT09PW51bGw/WWU9W2VdOlllLnB1c2goZSl9ZnVuY3Rpb24gb2YoZSl7cGw9ITAsdWEoZSl9ZnVuY3Rpb24ga3QoKXtpZighSGwmJlllIT09bnVsbCl7SGw9ITA7dmFyIGU9MCx0PUE7dHJ5e3ZhciBuPVllO2ZvcihBPTE7ZTxuLmxlbmd0aDtlKyspe3ZhciByPW5bZV07ZG8gcj1yKCEwKTt3aGlsZShyIT09bnVsbCl9WWU9bnVsbCxwbD0hMX1jYXRjaChsKXt0aHJvdyBZZSE9PW51bGwmJihZZT1ZZS5zbGljZShlKzEpKSxPdShsbyxrdCksbH1maW5hbGx5e0E9dCxIbD0hMX19cmV0dXJuIG51bGx9dmFyIFl0PVtdLFh0PTAsWXI9bnVsbCxYcj0wLF9lPVtdLFBlPTAsSXQ9bnVsbCxYZT0xLFplPSIiO2Z1bmN0aW9uIEN0KGUsdCl7WXRbWHQrK109WHIsWXRbWHQrK109WXIsWXI9ZSxYcj10fWZ1bmN0aW9uIGFhKGUsdCxuKXtfZVtQZSsrXT1YZSxfZVtQZSsrXT1aZSxfZVtQZSsrXT1JdCxJdD1lO3ZhciByPVhlO2U9WmU7dmFyIGw9MzItRmUociktMTtyJj1+KDE8PGwpLG4rPTE7dmFyIGk9MzItRmUodCkrbDtpZigzMDxpKXt2YXIgbz1sLWwlNTtpPShyJigxPDxvKS0xKS50b1N0cmluZygzMikscj4+PW8sbC09byxYZT0xPDwzMi1GZSh0KStsfG48PGx8cixaZT1pK2V9ZWxzZSBYZT0xPDxpfG48PGx8cixaZT1lfWZ1bmN0aW9uIGhvKGUpe2UucmV0dXJuIT09bnVsbCYmKEN0KGUsMSksYWEoZSwxLDApKX1mdW5jdGlvbiBtbyhlKXtmb3IoO2U9PT1ZcjspWXI9WXRbLS1YdF0sWXRbWHRdPW51bGwsWHI9WXRbLS1YdF0sWXRbWHRdPW51bGw7Zm9yKDtlPT09SXQ7KUl0PV9lWy0tUGVdLF9lW1BlXT1udWxsLFplPV9lWy0tUGVdLF9lW1BlXT1udWxsLFhlPV9lWy0tUGVdLF9lW1BlXT1udWxsfXZhciBqZT1udWxsLGtlPW51bGwsSz0hMSxEZT1udWxsO2Z1bmN0aW9uIGNhKGUsdCl7dmFyIG49emUoNSxudWxsLG51bGwsMCk7bi5lbGVtZW50VHlwZT0iREVMRVRFRCIsbi5zdGF0ZU5vZGU9dCxuLnJldHVybj1lLHQ9ZS5kZWxldGlvbnMsdD09PW51bGw/KGUuZGVsZXRpb25zPVtuXSxlLmZsYWdzfD0xNik6dC5wdXNoKG4pfWZ1bmN0aW9uIE5zKGUsdCl7c3dpdGNoKGUudGFnKXtjYXNlIDU6dmFyIG49ZS50eXBlO3JldHVybiB0PXQubm9kZVR5cGUhPT0xfHxuLnRvTG93ZXJDYXNlKCkhPT10Lm5vZGVOYW1lLnRvTG93ZXJDYXNlKCk/bnVsbDp0LHQhPT1udWxsPyhlLnN0YXRlTm9kZT10LGplPWUsa2U9cHQodC5maXJzdENoaWxkKSwhMCk6ITE7Y2FzZSA2OnJldHVybiB0PWUucGVuZGluZ1Byb3BzPT09IiJ8fHQubm9kZVR5cGUhPT0zP251bGw6dCx0IT09bnVsbD8oZS5zdGF0ZU5vZGU9dCxqZT1lLGtlPW51bGwsITApOiExO2Nhc2UgMTM6cmV0dXJuIHQ9dC5ub2RlVHlwZSE9PTg/bnVsbDp0LHQhPT1udWxsPyhuPUl0IT09bnVsbD97aWQ6WGUsb3ZlcmZsb3c6WmV9Om51bGwsZS5tZW1vaXplZFN0YXRlPXtkZWh5ZHJhdGVkOnQsdHJlZUNvbnRleHQ6bixyZXRyeUxhbmU6MTA3Mzc0MTgyNH0sbj16ZSgxOCxudWxsLG51bGwsMCksbi5zdGF0ZU5vZGU9dCxuLnJldHVybj1lLGUuY2hpbGQ9bixqZT1lLGtlPW51bGwsITApOiExO2RlZmF1bHQ6cmV0dXJuITF9fWZ1bmN0aW9uIENpKGUpe3JldHVybihlLm1vZGUmMSkhPT0wJiYoZS5mbGFncyYxMjgpPT09MH1mdW5jdGlvbiBfaShlKXtpZihLKXt2YXIgdD1rZTtpZih0KXt2YXIgbj10O2lmKCFOcyhlLHQpKXtpZihDaShlKSl0aHJvdyBFcnJvcih4KDQxOCkpO3Q9cHQobi5uZXh0U2libGluZyk7dmFyIHI9amU7dCYmTnMoZSx0KT9jYShyLG4pOihlLmZsYWdzPWUuZmxhZ3MmLTQwOTd8MixLPSExLGplPWUpfX1lbHNle2lmKENpKGUpKXRocm93IEVycm9yKHgoNDE4KSk7ZS5mbGFncz1lLmZsYWdzJi00MDk3fDIsSz0hMSxqZT1lfX19ZnVuY3Rpb24gRXMoZSl7Zm9yKGU9ZS5yZXR1cm47ZSE9PW51bGwmJmUudGFnIT09NSYmZS50YWchPT0zJiZlLnRhZyE9PTEzOyllPWUucmV0dXJuO2plPWV9ZnVuY3Rpb24gd3IoZSl7aWYoZSE9PWplKXJldHVybiExO2lmKCFLKXJldHVybiBFcyhlKSxLPSEwLCExO3ZhciB0O2lmKCh0PWUudGFnIT09MykmJiEodD1lLnRhZyE9PTUpJiYodD1lLnR5cGUsdD10IT09ImhlYWQiJiZ0IT09ImJvZHkiJiYha2koZS50eXBlLGUubWVtb2l6ZWRQcm9wcykpLHQmJih0PWtlKSl7aWYoQ2koZSkpdGhyb3cgZGEoKSxFcnJvcih4KDQxOCkpO2Zvcig7dDspY2EoZSx0KSx0PXB0KHQubmV4dFNpYmxpbmcpfWlmKEVzKGUpLGUudGFnPT09MTMpe2lmKGU9ZS5tZW1vaXplZFN0YXRlLGU9ZSE9PW51bGw/ZS5kZWh5ZHJhdGVkOm51bGwsIWUpdGhyb3cgRXJyb3IoeCgzMTcpKTtlOntmb3IoZT1lLm5leHRTaWJsaW5nLHQ9MDtlOyl7aWYoZS5ub2RlVHlwZT09PTgpe3ZhciBuPWUuZGF0YTtpZihuPT09Ii8kIil7aWYodD09PTApe2tlPXB0KGUubmV4dFNpYmxpbmcpO2JyZWFrIGV9dC0tfWVsc2UgbiE9PSIkIiYmbiE9PSIkISImJm4hPT0iJD8ifHx0Kyt9ZT1lLm5leHRTaWJsaW5nfWtlPW51bGx9fWVsc2Uga2U9amU/cHQoZS5zdGF0ZU5vZGUubmV4dFNpYmxpbmcpOm51bGw7cmV0dXJuITB9ZnVuY3Rpb24gZGEoKXtmb3IodmFyIGU9a2U7ZTspZT1wdChlLm5leHRTaWJsaW5nKX1mdW5jdGlvbiB1bigpe2tlPWplPW51bGwsSz0hMX1mdW5jdGlvbiB2byhlKXtEZT09PW51bGw/RGU9W2VdOkRlLnB1c2goZSl9dmFyIHNmPW50LlJlYWN0Q3VycmVudEJhdGNoQ29uZmlnO2Z1bmN0aW9uIFNuKGUsdCxuKXtpZihlPW4ucmVmLGUhPT1udWxsJiZ0eXBlb2YgZSE9ImZ1bmN0aW9uIiYmdHlwZW9mIGUhPSJvYmplY3QiKXtpZihuLl9vd25lcil7aWYobj1uLl9vd25lcixuKXtpZihuLnRhZyE9PTEpdGhyb3cgRXJyb3IoeCgzMDkpKTt2YXIgcj1uLnN0YXRlTm9kZX1pZighcil0aHJvdyBFcnJvcih4KDE0NyxlKSk7dmFyIGw9cixpPSIiK2U7cmV0dXJuIHQhPT1udWxsJiZ0LnJlZiE9PW51bGwmJnR5cGVvZiB0LnJlZj09ImZ1bmN0aW9uIiYmdC5yZWYuX3N0cmluZ1JlZj09PWk/dC5yZWY6KHQ9ZnVuY3Rpb24obyl7dmFyIHM9bC5yZWZzO289PT1udWxsP2RlbGV0ZSBzW2ldOnNbaV09b30sdC5fc3RyaW5nUmVmPWksdCl9aWYodHlwZW9mIGUhPSJzdHJpbmciKXRocm93IEVycm9yKHgoMjg0KSk7aWYoIW4uX293bmVyKXRocm93IEVycm9yKHgoMjkwLGUpKX1yZXR1cm4gZX1mdW5jdGlvbiB4cihlLHQpe3Rocm93IGU9T2JqZWN0LnByb3RvdHlwZS50b1N0cmluZy5jYWxsKHQpLEVycm9yKHgoMzEsZT09PSJbb2JqZWN0IE9iamVjdF0iPyJvYmplY3Qgd2l0aCBrZXlzIHsiK09iamVjdC5rZXlzKHQpLmpvaW4oIiwgIikrIn0iOmUpKX1mdW5jdGlvbiBDcyhlKXt2YXIgdD1lLl9pbml0O3JldHVybiB0KGUuX3BheWxvYWQpfWZ1bmN0aW9uIGZhKGUpe2Z1bmN0aW9uIHQoZCxjKXtpZihlKXt2YXIgcD1kLmRlbGV0aW9ucztwPT09bnVsbD8oZC5kZWxldGlvbnM9W2NdLGQuZmxhZ3N8PTE2KTpwLnB1c2goYyl9fWZ1bmN0aW9uIG4oZCxjKXtpZighZSlyZXR1cm4gbnVsbDtmb3IoO2MhPT1udWxsOyl0KGQsYyksYz1jLnNpYmxpbmc7cmV0dXJuIG51bGx9ZnVuY3Rpb24gcihkLGMpe2ZvcihkPW5ldyBNYXA7YyE9PW51bGw7KWMua2V5IT09bnVsbD9kLnNldChjLmtleSxjKTpkLnNldChjLmluZGV4LGMpLGM9Yy5zaWJsaW5nO3JldHVybiBkfWZ1bmN0aW9uIGwoZCxjKXtyZXR1cm4gZD15dChkLGMpLGQuaW5kZXg9MCxkLnNpYmxpbmc9bnVsbCxkfWZ1bmN0aW9uIGkoZCxjLHApe3JldHVybiBkLmluZGV4PXAsZT8ocD1kLmFsdGVybmF0ZSxwIT09bnVsbD8ocD1wLmluZGV4LHA8Yz8oZC5mbGFnc3w9MixjKTpwKTooZC5mbGFnc3w9MixjKSk6KGQuZmxhZ3N8PTEwNDg1NzYsYyl9ZnVuY3Rpb24gbyhkKXtyZXR1cm4gZSYmZC5hbHRlcm5hdGU9PT1udWxsJiYoZC5mbGFnc3w9MiksZH1mdW5jdGlvbiBzKGQsYyxwLGcpe3JldHVybiBjPT09bnVsbHx8Yy50YWchPT02PyhjPVpsKHAsZC5tb2RlLGcpLGMucmV0dXJuPWQsYyk6KGM9bChjLHApLGMucmV0dXJuPWQsYyl9ZnVuY3Rpb24gYShkLGMscCxnKXt2YXIgRT1wLnR5cGU7cmV0dXJuIEU9PT1WdD9oKGQsYyxwLnByb3BzLmNoaWxkcmVuLGcscC5rZXkpOmMhPT1udWxsJiYoYy5lbGVtZW50VHlwZT09PUV8fHR5cGVvZiBFPT0ib2JqZWN0IiYmRSE9PW51bGwmJkUuJCR0eXBlb2Y9PT1sdCYmQ3MoRSk9PT1jLnR5cGUpPyhnPWwoYyxwLnByb3BzKSxnLnJlZj1TbihkLGMscCksZy5yZXR1cm49ZCxnKTooZz1EcihwLnR5cGUscC5rZXkscC5wcm9wcyxudWxsLGQubW9kZSxnKSxnLnJlZj1TbihkLGMscCksZy5yZXR1cm49ZCxnKX1mdW5jdGlvbiBmKGQsYyxwLGcpe3JldHVybiBjPT09bnVsbHx8Yy50YWchPT00fHxjLnN0YXRlTm9kZS5jb250YWluZXJJbmZvIT09cC5jb250YWluZXJJbmZvfHxjLnN0YXRlTm9kZS5pbXBsZW1lbnRhdGlvbiE9PXAuaW1wbGVtZW50YXRpb24/KGM9SmwocCxkLm1vZGUsZyksYy5yZXR1cm49ZCxjKTooYz1sKGMscC5jaGlsZHJlbnx8W10pLGMucmV0dXJuPWQsYyl9ZnVuY3Rpb24gaChkLGMscCxnLEUpe3JldHVybiBjPT09bnVsbHx8Yy50YWchPT03PyhjPVJ0KHAsZC5tb2RlLGcsRSksYy5yZXR1cm49ZCxjKTooYz1sKGMscCksYy5yZXR1cm49ZCxjKX1mdW5jdGlvbiB5KGQsYyxwKXtpZih0eXBlb2YgYz09InN0cmluZyImJmMhPT0iInx8dHlwZW9mIGM9PSJudW1iZXIiKXJldHVybiBjPVpsKCIiK2MsZC5tb2RlLHApLGMucmV0dXJuPWQsYztpZih0eXBlb2YgYz09Im9iamVjdCImJmMhPT1udWxsKXtzd2l0Y2goYy4kJHR5cGVvZil7Y2FzZSBhcjpyZXR1cm4gcD1EcihjLnR5cGUsYy5rZXksYy5wcm9wcyxudWxsLGQubW9kZSxwKSxwLnJlZj1TbihkLG51bGwsYykscC5yZXR1cm49ZCxwO2Nhc2UgQnQ6cmV0dXJuIGM9SmwoYyxkLm1vZGUscCksYy5yZXR1cm49ZCxjO2Nhc2UgbHQ6dmFyIGc9Yy5faW5pdDtyZXR1cm4geShkLGcoYy5fcGF5bG9hZCkscCl9aWYoQ24oYyl8fHZuKGMpKXJldHVybiBjPVJ0KGMsZC5tb2RlLHAsbnVsbCksYy5yZXR1cm49ZCxjO3hyKGQsYyl9cmV0dXJuIG51bGx9ZnVuY3Rpb24gdihkLGMscCxnKXt2YXIgRT1jIT09bnVsbD9jLmtleTpudWxsO2lmKHR5cGVvZiBwPT0ic3RyaW5nIiYmcCE9PSIifHx0eXBlb2YgcD09Im51bWJlciIpcmV0dXJuIEUhPT1udWxsP251bGw6cyhkLGMsIiIrcCxnKTtpZih0eXBlb2YgcD09Im9iamVjdCImJnAhPT1udWxsKXtzd2l0Y2gocC4kJHR5cGVvZil7Y2FzZSBhcjpyZXR1cm4gcC5rZXk9PT1FP2EoZCxjLHAsZyk6bnVsbDtjYXNlIEJ0OnJldHVybiBwLmtleT09PUU/ZihkLGMscCxnKTpudWxsO2Nhc2UgbHQ6cmV0dXJuIEU9cC5faW5pdCx2KGQsYyxFKHAuX3BheWxvYWQpLGcpfWlmKENuKHApfHx2bihwKSlyZXR1cm4gRSE9PW51bGw/bnVsbDpoKGQsYyxwLGcsbnVsbCk7eHIoZCxwKX1yZXR1cm4gbnVsbH1mdW5jdGlvbiB3KGQsYyxwLGcsRSl7aWYodHlwZW9mIGc9PSJzdHJpbmciJiZnIT09IiJ8fHR5cGVvZiBnPT0ibnVtYmVyIilyZXR1cm4gZD1kLmdldChwKXx8bnVsbCxzKGMsZCwiIitnLEUpO2lmKHR5cGVvZiBnPT0ib2JqZWN0IiYmZyE9PW51bGwpe3N3aXRjaChnLiQkdHlwZW9mKXtjYXNlIGFyOnJldHVybiBkPWQuZ2V0KGcua2V5PT09bnVsbD9wOmcua2V5KXx8bnVsbCxhKGMsZCxnLEUpO2Nhc2UgQnQ6cmV0dXJuIGQ9ZC5nZXQoZy5rZXk9PT1udWxsP3A6Zy5rZXkpfHxudWxsLGYoYyxkLGcsRSk7Y2FzZSBsdDp2YXIgXz1nLl9pbml0O3JldHVybiB3KGQsYyxwLF8oZy5fcGF5bG9hZCksRSl9aWYoQ24oZyl8fHZuKGcpKXJldHVybiBkPWQuZ2V0KHApfHxudWxsLGgoYyxkLGcsRSxudWxsKTt4cihjLGcpfXJldHVybiBudWxsfWZ1bmN0aW9uIFMoZCxjLHAsZyl7Zm9yKHZhciBFPW51bGwsXz1udWxsLFA9YyxMPWM9MCwkPW51bGw7UCE9PW51bGwmJkw8cC5sZW5ndGg7TCsrKXtQLmluZGV4Pkw/KCQ9UCxQPW51bGwpOiQ9UC5zaWJsaW5nO3ZhciBtPXYoZCxQLHBbTF0sZyk7aWYobT09PW51bGwpe1A9PT1udWxsJiYoUD0kKTticmVha31lJiZQJiZtLmFsdGVybmF0ZT09PW51bGwmJnQoZCxQKSxjPWkobSxjLEwpLF89PT1udWxsP0U9bTpfLnNpYmxpbmc9bSxfPW0sUD0kfWlmKEw9PT1wLmxlbmd0aClyZXR1cm4gbihkLFApLEsmJkN0KGQsTCksRTtpZihQPT09bnVsbCl7Zm9yKDtMPHAubGVuZ3RoO0wrKylQPXkoZCxwW0xdLGcpLFAhPT1udWxsJiYoYz1pKFAsYyxMKSxfPT09bnVsbD9FPVA6Xy5zaWJsaW5nPVAsXz1QKTtyZXR1cm4gSyYmQ3QoZCxMKSxFfWZvcihQPXIoZCxQKTtMPHAubGVuZ3RoO0wrKykkPXcoUCxkLEwscFtMXSxnKSwkIT09bnVsbCYmKGUmJiQuYWx0ZXJuYXRlIT09bnVsbCYmUC5kZWxldGUoJC5rZXk9PT1udWxsP0w6JC5rZXkpLGM9aSgkLGMsTCksXz09PW51bGw/RT0kOl8uc2libGluZz0kLF89JCk7cmV0dXJuIGUmJlAuZm9yRWFjaChmdW5jdGlvbihPKXtyZXR1cm4gdChkLE8pfSksSyYmQ3QoZCxMKSxFfWZ1bmN0aW9uIGsoZCxjLHAsZyl7dmFyIEU9dm4ocCk7aWYodHlwZW9mIEUhPSJmdW5jdGlvbiIpdGhyb3cgRXJyb3IoeCgxNTApKTtpZihwPUUuY2FsbChwKSxwPT1udWxsKXRocm93IEVycm9yKHgoMTUxKSk7Zm9yKHZhciBfPUU9bnVsbCxQPWMsTD1jPTAsJD1udWxsLG09cC5uZXh0KCk7UCE9PW51bGwmJiFtLmRvbmU7TCsrLG09cC5uZXh0KCkpe1AuaW5kZXg+TD8oJD1QLFA9bnVsbCk6JD1QLnNpYmxpbmc7dmFyIE89dihkLFAsbS52YWx1ZSxnKTtpZihPPT09bnVsbCl7UD09PW51bGwmJihQPSQpO2JyZWFrfWUmJlAmJk8uYWx0ZXJuYXRlPT09bnVsbCYmdChkLFApLGM9aShPLGMsTCksXz09PW51bGw/RT1POl8uc2libGluZz1PLF89TyxQPSR9aWYobS5kb25lKXJldHVybiBuKGQsUCksSyYmQ3QoZCxMKSxFO2lmKFA9PT1udWxsKXtmb3IoOyFtLmRvbmU7TCsrLG09cC5uZXh0KCkpbT15KGQsbS52YWx1ZSxnKSxtIT09bnVsbCYmKGM9aShtLGMsTCksXz09PW51bGw/RT1tOl8uc2libGluZz1tLF89bSk7cmV0dXJuIEsmJkN0KGQsTCksRX1mb3IoUD1yKGQsUCk7IW0uZG9uZTtMKyssbT1wLm5leHQoKSltPXcoUCxkLEwsbS52YWx1ZSxnKSxtIT09bnVsbCYmKGUmJm0uYWx0ZXJuYXRlIT09bnVsbCYmUC5kZWxldGUobS5rZXk9PT1udWxsP0w6bS5rZXkpLGM9aShtLGMsTCksXz09PW51bGw/RT1tOl8uc2libGluZz1tLF89bSk7cmV0dXJuIGUmJlAuZm9yRWFjaChmdW5jdGlvbih0ZSl7cmV0dXJuIHQoZCx0ZSl9KSxLJiZDdChkLEwpLEV9ZnVuY3Rpb24gUihkLGMscCxnKXtpZih0eXBlb2YgcD09Im9iamVjdCImJnAhPT1udWxsJiZwLnR5cGU9PT1WdCYmcC5rZXk9PT1udWxsJiYocD1wLnByb3BzLmNoaWxkcmVuKSx0eXBlb2YgcD09Im9iamVjdCImJnAhPT1udWxsKXtzd2l0Y2gocC4kJHR5cGVvZil7Y2FzZSBhcjplOntmb3IodmFyIEU9cC5rZXksXz1jO18hPT1udWxsOyl7aWYoXy5rZXk9PT1FKXtpZihFPXAudHlwZSxFPT09VnQpe2lmKF8udGFnPT09Nyl7bihkLF8uc2libGluZyksYz1sKF8scC5wcm9wcy5jaGlsZHJlbiksYy5yZXR1cm49ZCxkPWM7YnJlYWsgZX19ZWxzZSBpZihfLmVsZW1lbnRUeXBlPT09RXx8dHlwZW9mIEU9PSJvYmplY3QiJiZFIT09bnVsbCYmRS4kJHR5cGVvZj09PWx0JiZDcyhFKT09PV8udHlwZSl7bihkLF8uc2libGluZyksYz1sKF8scC5wcm9wcyksYy5yZWY9U24oZCxfLHApLGMucmV0dXJuPWQsZD1jO2JyZWFrIGV9bihkLF8pO2JyZWFrfWVsc2UgdChkLF8pO189Xy5zaWJsaW5nfXAudHlwZT09PVZ0PyhjPVJ0KHAucHJvcHMuY2hpbGRyZW4sZC5tb2RlLGcscC5rZXkpLGMucmV0dXJuPWQsZD1jKTooZz1EcihwLnR5cGUscC5rZXkscC5wcm9wcyxudWxsLGQubW9kZSxnKSxnLnJlZj1TbihkLGMscCksZy5yZXR1cm49ZCxkPWcpfXJldHVybiBvKGQpO2Nhc2UgQnQ6ZTp7Zm9yKF89cC5rZXk7YyE9PW51bGw7KXtpZihjLmtleT09PV8paWYoYy50YWc9PT00JiZjLnN0YXRlTm9kZS5jb250YWluZXJJbmZvPT09cC5jb250YWluZXJJbmZvJiZjLnN0YXRlTm9kZS5pbXBsZW1lbnRhdGlvbj09PXAuaW1wbGVtZW50YXRpb24pe24oZCxjLnNpYmxpbmcpLGM9bChjLHAuY2hpbGRyZW58fFtdKSxjLnJldHVybj1kLGQ9YzticmVhayBlfWVsc2V7bihkLGMpO2JyZWFrfWVsc2UgdChkLGMpO2M9Yy5zaWJsaW5nfWM9SmwocCxkLm1vZGUsZyksYy5yZXR1cm49ZCxkPWN9cmV0dXJuIG8oZCk7Y2FzZSBsdDpyZXR1cm4gXz1wLl9pbml0LFIoZCxjLF8ocC5fcGF5bG9hZCksZyl9aWYoQ24ocCkpcmV0dXJuIFMoZCxjLHAsZyk7aWYodm4ocCkpcmV0dXJuIGsoZCxjLHAsZyk7eHIoZCxwKX1yZXR1cm4gdHlwZW9mIHA9PSJzdHJpbmciJiZwIT09IiJ8fHR5cGVvZiBwPT0ibnVtYmVyIj8ocD0iIitwLGMhPT1udWxsJiZjLnRhZz09PTY/KG4oZCxjLnNpYmxpbmcpLGM9bChjLHApLGMucmV0dXJuPWQsZD1jKToobihkLGMpLGM9WmwocCxkLm1vZGUsZyksYy5yZXR1cm49ZCxkPWMpLG8oZCkpOm4oZCxjKX1yZXR1cm4gUn12YXIgYW49ZmEoITApLHBhPWZhKCExKSxacj1TdChudWxsKSxKcj1udWxsLFp0PW51bGwseW89bnVsbDtmdW5jdGlvbiBnbygpe3lvPVp0PUpyPW51bGx9ZnVuY3Rpb24gd28oZSl7dmFyIHQ9WnIuY3VycmVudDtXKFpyKSxlLl9jdXJyZW50VmFsdWU9dH1mdW5jdGlvbiBQaShlLHQsbil7Zm9yKDtlIT09bnVsbDspe3ZhciByPWUuYWx0ZXJuYXRlO2lmKChlLmNoaWxkTGFuZXMmdCkhPT10PyhlLmNoaWxkTGFuZXN8PXQsciE9PW51bGwmJihyLmNoaWxkTGFuZXN8PXQpKTpyIT09bnVsbCYmKHIuY2hpbGRMYW5lcyZ0KSE9PXQmJihyLmNoaWxkTGFuZXN8PXQpLGU9PT1uKWJyZWFrO2U9ZS5yZXR1cm59fWZ1bmN0aW9uIHJuKGUsdCl7SnI9ZSx5bz1adD1udWxsLGU9ZS5kZXBlbmRlbmNpZXMsZSE9PW51bGwmJmUuZmlyc3RDb250ZXh0IT09bnVsbCYmKGUubGFuZXMmdCYmKHllPSEwKSxlLmZpcnN0Q29udGV4dD1udWxsKX1mdW5jdGlvbiBMZShlKXt2YXIgdD1lLl9jdXJyZW50VmFsdWU7aWYoeW8hPT1lKWlmKGU9e2NvbnRleHQ6ZSxtZW1vaXplZFZhbHVlOnQsbmV4dDpudWxsfSxadD09PW51bGwpe2lmKEpyPT09bnVsbCl0aHJvdyBFcnJvcih4KDMwOCkpO1p0PWUsSnIuZGVwZW5kZW5jaWVzPXtsYW5lczowLGZpcnN0Q29udGV4dDplfX1lbHNlIFp0PVp0Lm5leHQ9ZTtyZXR1cm4gdH12YXIgenQ9bnVsbDtmdW5jdGlvbiB4byhlKXt6dD09PW51bGw/enQ9W2VdOnp0LnB1c2goZSl9ZnVuY3Rpb24gaGEoZSx0LG4scil7dmFyIGw9dC5pbnRlcmxlYXZlZDtyZXR1cm4gbD09PW51bGw/KG4ubmV4dD1uLHhvKHQpKToobi5uZXh0PWwubmV4dCxsLm5leHQ9biksdC5pbnRlcmxlYXZlZD1uLGV0KGUscil9ZnVuY3Rpb24gZXQoZSx0KXtlLmxhbmVzfD10O3ZhciBuPWUuYWx0ZXJuYXRlO2ZvcihuIT09bnVsbCYmKG4ubGFuZXN8PXQpLG49ZSxlPWUucmV0dXJuO2UhPT1udWxsOyllLmNoaWxkTGFuZXN8PXQsbj1lLmFsdGVybmF0ZSxuIT09bnVsbCYmKG4uY2hpbGRMYW5lc3w9dCksbj1lLGU9ZS5yZXR1cm47cmV0dXJuIG4udGFnPT09Mz9uLnN0YXRlTm9kZTpudWxsfXZhciBpdD0hMTtmdW5jdGlvbiBTbyhlKXtlLnVwZGF0ZVF1ZXVlPXtiYXNlU3RhdGU6ZS5tZW1vaXplZFN0YXRlLGZpcnN0QmFzZVVwZGF0ZTpudWxsLGxhc3RCYXNlVXBkYXRlOm51bGwsc2hhcmVkOntwZW5kaW5nOm51bGwsaW50ZXJsZWF2ZWQ6bnVsbCxsYW5lczowfSxlZmZlY3RzOm51bGx9fWZ1bmN0aW9uIG1hKGUsdCl7ZT1lLnVwZGF0ZVF1ZXVlLHQudXBkYXRlUXVldWU9PT1lJiYodC51cGRhdGVRdWV1ZT17YmFzZVN0YXRlOmUuYmFzZVN0YXRlLGZpcnN0QmFzZVVwZGF0ZTplLmZpcnN0QmFzZVVwZGF0ZSxsYXN0QmFzZVVwZGF0ZTplLmxhc3RCYXNlVXBkYXRlLHNoYXJlZDplLnNoYXJlZCxlZmZlY3RzOmUuZWZmZWN0c30pfWZ1bmN0aW9uIEplKGUsdCl7cmV0dXJue2V2ZW50VGltZTplLGxhbmU6dCx0YWc6MCxwYXlsb2FkOm51bGwsY2FsbGJhY2s6bnVsbCxuZXh0Om51bGx9fWZ1bmN0aW9uIGh0KGUsdCxuKXt2YXIgcj1lLnVwZGF0ZVF1ZXVlO2lmKHI9PT1udWxsKXJldHVybiBudWxsO2lmKHI9ci5zaGFyZWQsRiYyKXt2YXIgbD1yLnBlbmRpbmc7cmV0dXJuIGw9PT1udWxsP3QubmV4dD10Oih0Lm5leHQ9bC5uZXh0LGwubmV4dD10KSxyLnBlbmRpbmc9dCxldChlLG4pfXJldHVybiBsPXIuaW50ZXJsZWF2ZWQsbD09PW51bGw/KHQubmV4dD10LHhvKHIpKToodC5uZXh0PWwubmV4dCxsLm5leHQ9dCksci5pbnRlcmxlYXZlZD10LGV0KGUsbil9ZnVuY3Rpb24gVHIoZSx0LG4pe2lmKHQ9dC51cGRhdGVRdWV1ZSx0IT09bnVsbCYmKHQ9dC5zaGFyZWQsKG4mNDE5NDI0MCkhPT0wKSl7dmFyIHI9dC5sYW5lcztyJj1lLnBlbmRpbmdMYW5lcyxufD1yLHQubGFuZXM9bixpbyhlLG4pfX1mdW5jdGlvbiBfcyhlLHQpe3ZhciBuPWUudXBkYXRlUXVldWUscj1lLmFsdGVybmF0ZTtpZihyIT09bnVsbCYmKHI9ci51cGRhdGVRdWV1ZSxuPT09cikpe3ZhciBsPW51bGwsaT1udWxsO2lmKG49bi5maXJzdEJhc2VVcGRhdGUsbiE9PW51bGwpe2Rve3ZhciBvPXtldmVudFRpbWU6bi5ldmVudFRpbWUsbGFuZTpuLmxhbmUsdGFnOm4udGFnLHBheWxvYWQ6bi5wYXlsb2FkLGNhbGxiYWNrOm4uY2FsbGJhY2ssbmV4dDpudWxsfTtpPT09bnVsbD9sPWk9bzppPWkubmV4dD1vLG49bi5uZXh0fXdoaWxlKG4hPT1udWxsKTtpPT09bnVsbD9sPWk9dDppPWkubmV4dD10fWVsc2UgbD1pPXQ7bj17YmFzZVN0YXRlOnIuYmFzZVN0YXRlLGZpcnN0QmFzZVVwZGF0ZTpsLGxhc3RCYXNlVXBkYXRlOmksc2hhcmVkOnIuc2hhcmVkLGVmZmVjdHM6ci5lZmZlY3RzfSxlLnVwZGF0ZVF1ZXVlPW47cmV0dXJufWU9bi5sYXN0QmFzZVVwZGF0ZSxlPT09bnVsbD9uLmZpcnN0QmFzZVVwZGF0ZT10OmUubmV4dD10LG4ubGFzdEJhc2VVcGRhdGU9dH1mdW5jdGlvbiBxcihlLHQsbixyKXt2YXIgbD1lLnVwZGF0ZVF1ZXVlO2l0PSExO3ZhciBpPWwuZmlyc3RCYXNlVXBkYXRlLG89bC5sYXN0QmFzZVVwZGF0ZSxzPWwuc2hhcmVkLnBlbmRpbmc7aWYocyE9PW51bGwpe2wuc2hhcmVkLnBlbmRpbmc9bnVsbDt2YXIgYT1zLGY9YS5uZXh0O2EubmV4dD1udWxsLG89PT1udWxsP2k9ZjpvLm5leHQ9ZixvPWE7dmFyIGg9ZS5hbHRlcm5hdGU7aCE9PW51bGwmJihoPWgudXBkYXRlUXVldWUscz1oLmxhc3RCYXNlVXBkYXRlLHMhPT1vJiYocz09PW51bGw/aC5maXJzdEJhc2VVcGRhdGU9ZjpzLm5leHQ9ZixoLmxhc3RCYXNlVXBkYXRlPWEpKX1pZihpIT09bnVsbCl7dmFyIHk9bC5iYXNlU3RhdGU7bz0wLGg9Zj1hPW51bGwscz1pO2Rve3ZhciB2PXMubGFuZSx3PXMuZXZlbnRUaW1lO2lmKChyJnYpPT09dil7aCE9PW51bGwmJihoPWgubmV4dD17ZXZlbnRUaW1lOncsbGFuZTowLHRhZzpzLnRhZyxwYXlsb2FkOnMucGF5bG9hZCxjYWxsYmFjazpzLmNhbGxiYWNrLG5leHQ6bnVsbH0pO2U6e3ZhciBTPWUsaz1zO3N3aXRjaCh2PXQsdz1uLGsudGFnKXtjYXNlIDE6aWYoUz1rLnBheWxvYWQsdHlwZW9mIFM9PSJmdW5jdGlvbiIpe3k9Uy5jYWxsKHcseSx2KTticmVhayBlfXk9UzticmVhayBlO2Nhc2UgMzpTLmZsYWdzPVMuZmxhZ3MmLTY1NTM3fDEyODtjYXNlIDA6aWYoUz1rLnBheWxvYWQsdj10eXBlb2YgUz09ImZ1bmN0aW9uIj9TLmNhbGwodyx5LHYpOlMsdj09bnVsbClicmVhayBlO3k9WSh7fSx5LHYpO2JyZWFrIGU7Y2FzZSAyOml0PSEwfX1zLmNhbGxiYWNrIT09bnVsbCYmcy5sYW5lIT09MCYmKGUuZmxhZ3N8PTY0LHY9bC5lZmZlY3RzLHY9PT1udWxsP2wuZWZmZWN0cz1bc106di5wdXNoKHMpKX1lbHNlIHc9e2V2ZW50VGltZTp3LGxhbmU6dix0YWc6cy50YWcscGF5bG9hZDpzLnBheWxvYWQsY2FsbGJhY2s6cy5jYWxsYmFjayxuZXh0Om51bGx9LGg9PT1udWxsPyhmPWg9dyxhPXkpOmg9aC5uZXh0PXcsb3w9djtpZihzPXMubmV4dCxzPT09bnVsbCl7aWYocz1sLnNoYXJlZC5wZW5kaW5nLHM9PT1udWxsKWJyZWFrO3Y9cyxzPXYubmV4dCx2Lm5leHQ9bnVsbCxsLmxhc3RCYXNlVXBkYXRlPXYsbC5zaGFyZWQucGVuZGluZz1udWxsfX13aGlsZSghMCk7aWYoaD09PW51bGwmJihhPXkpLGwuYmFzZVN0YXRlPWEsbC5maXJzdEJhc2VVcGRhdGU9ZixsLmxhc3RCYXNlVXBkYXRlPWgsdD1sLnNoYXJlZC5pbnRlcmxlYXZlZCx0IT09bnVsbCl7bD10O2RvIG98PWwubGFuZSxsPWwubmV4dDt3aGlsZShsIT09dCl9ZWxzZSBpPT09bnVsbCYmKGwuc2hhcmVkLmxhbmVzPTApO0R0fD1vLGUubGFuZXM9byxlLm1lbW9pemVkU3RhdGU9eX19ZnVuY3Rpb24gUHMoZSx0LG4pe2lmKGU9dC5lZmZlY3RzLHQuZWZmZWN0cz1udWxsLGUhPT1udWxsKWZvcih0PTA7dDxlLmxlbmd0aDt0Kyspe3ZhciByPWVbdF0sbD1yLmNhbGxiYWNrO2lmKGwhPT1udWxsKXtpZihyLmNhbGxiYWNrPW51bGwscj1uLHR5cGVvZiBsIT0iZnVuY3Rpb24iKXRocm93IEVycm9yKHgoMTkxLGwpKTtsLmNhbGwocil9fX12YXIgaXI9e30sV2U9U3QoaXIpLFhuPVN0KGlyKSxabj1TdChpcik7ZnVuY3Rpb24gVHQoZSl7aWYoZT09PWlyKXRocm93IEVycm9yKHgoMTc0KSk7cmV0dXJuIGV9ZnVuY3Rpb24ga28oZSx0KXtzd2l0Y2goQihabix0KSxCKFhuLGUpLEIoV2UsaXIpLGU9dC5ub2RlVHlwZSxlKXtjYXNlIDk6Y2FzZSAxMTp0PSh0PXQuZG9jdW1lbnRFbGVtZW50KT90Lm5hbWVzcGFjZVVSSTp1aShudWxsLCIiKTticmVhaztkZWZhdWx0OmU9ZT09PTg/dC5wYXJlbnROb2RlOnQsdD1lLm5hbWVzcGFjZVVSSXx8bnVsbCxlPWUudGFnTmFtZSx0PXVpKHQsZSl9VyhXZSksQihXZSx0KX1mdW5jdGlvbiBjbigpe1coV2UpLFcoWG4pLFcoWm4pfWZ1bmN0aW9uIHZhKGUpe1R0KFpuLmN1cnJlbnQpO3ZhciB0PVR0KFdlLmN1cnJlbnQpLG49dWkodCxlLnR5cGUpO3QhPT1uJiYoQihYbixlKSxCKFdlLG4pKX1mdW5jdGlvbiBqbyhlKXtYbi5jdXJyZW50PT09ZSYmKFcoV2UpLFcoWG4pKX12YXIgUT1TdCgwKTtmdW5jdGlvbiBicihlKXtmb3IodmFyIHQ9ZTt0IT09bnVsbDspe2lmKHQudGFnPT09MTMpe3ZhciBuPXQubWVtb2l6ZWRTdGF0ZTtpZihuIT09bnVsbCYmKG49bi5kZWh5ZHJhdGVkLG49PT1udWxsfHxuLmRhdGE9PT0iJD8ifHxuLmRhdGE9PT0iJCEiKSlyZXR1cm4gdH1lbHNlIGlmKHQudGFnPT09MTkmJnQubWVtb2l6ZWRQcm9wcy5yZXZlYWxPcmRlciE9PXZvaWQgMCl7aWYodC5mbGFncyYxMjgpcmV0dXJuIHR9ZWxzZSBpZih0LmNoaWxkIT09bnVsbCl7dC5jaGlsZC5yZXR1cm49dCx0PXQuY2hpbGQ7Y29udGludWV9aWYodD09PWUpYnJlYWs7Zm9yKDt0LnNpYmxpbmc9PT1udWxsOyl7aWYodC5yZXR1cm49PT1udWxsfHx0LnJldHVybj09PWUpcmV0dXJuIG51bGw7dD10LnJldHVybn10LnNpYmxpbmcucmV0dXJuPXQucmV0dXJuLHQ9dC5zaWJsaW5nfXJldHVybiBudWxsfXZhciBXbD1bXTtmdW5jdGlvbiBObygpe2Zvcih2YXIgZT0wO2U8V2wubGVuZ3RoO2UrKylXbFtlXS5fd29ya0luUHJvZ3Jlc3NWZXJzaW9uUHJpbWFyeT1udWxsO1dsLmxlbmd0aD0wfXZhciBMcj1udC5SZWFjdEN1cnJlbnREaXNwYXRjaGVyLEtsPW50LlJlYWN0Q3VycmVudEJhdGNoQ29uZmlnLE10PTAsRz1udWxsLGI9bnVsbCxuZT1udWxsLGVsPSExLEluPSExLEpuPTAsdWY9MDtmdW5jdGlvbiB1ZSgpe3Rocm93IEVycm9yKHgoMzIxKSl9ZnVuY3Rpb24gRW8oZSx0KXtpZih0PT09bnVsbClyZXR1cm4hMTtmb3IodmFyIG49MDtuPHQubGVuZ3RoJiZuPGUubGVuZ3RoO24rKylpZighQWUoZVtuXSx0W25dKSlyZXR1cm4hMTtyZXR1cm4hMH1mdW5jdGlvbiBDbyhlLHQsbixyLGwsaSl7aWYoTXQ9aSxHPXQsdC5tZW1vaXplZFN0YXRlPW51bGwsdC51cGRhdGVRdWV1ZT1udWxsLHQubGFuZXM9MCxMci5jdXJyZW50PWU9PT1udWxsfHxlLm1lbW9pemVkU3RhdGU9PT1udWxsP2ZmOnBmLGU9bihyLGwpLEluKXtpPTA7ZG97aWYoSW49ITEsSm49MCwyNTw9aSl0aHJvdyBFcnJvcih4KDMwMSkpO2krPTEsbmU9Yj1udWxsLHQudXBkYXRlUXVldWU9bnVsbCxMci5jdXJyZW50PWhmLGU9bihyLGwpfXdoaWxlKEluKX1pZihMci5jdXJyZW50PXRsLHQ9YiE9PW51bGwmJmIubmV4dCE9PW51bGwsTXQ9MCxuZT1iPUc9bnVsbCxlbD0hMSx0KXRocm93IEVycm9yKHgoMzAwKSk7cmV0dXJuIGV9ZnVuY3Rpb24gX28oKXt2YXIgZT1KbiE9PTA7cmV0dXJuIEpuPTAsZX1mdW5jdGlvbiBCZSgpe3ZhciBlPXttZW1vaXplZFN0YXRlOm51bGwsYmFzZVN0YXRlOm51bGwsYmFzZVF1ZXVlOm51bGwscXVldWU6bnVsbCxuZXh0Om51bGx9O3JldHVybiBuZT09PW51bGw/Ry5tZW1vaXplZFN0YXRlPW5lPWU6bmU9bmUubmV4dD1lLG5lfWZ1bmN0aW9uIFJlKCl7aWYoYj09PW51bGwpe3ZhciBlPUcuYWx0ZXJuYXRlO2U9ZSE9PW51bGw/ZS5tZW1vaXplZFN0YXRlOm51bGx9ZWxzZSBlPWIubmV4dDt2YXIgdD1uZT09PW51bGw/Ry5tZW1vaXplZFN0YXRlOm5lLm5leHQ7aWYodCE9PW51bGwpbmU9dCxiPWU7ZWxzZXtpZihlPT09bnVsbCl0aHJvdyBFcnJvcih4KDMxMCkpO2I9ZSxlPXttZW1vaXplZFN0YXRlOmIubWVtb2l6ZWRTdGF0ZSxiYXNlU3RhdGU6Yi5iYXNlU3RhdGUsYmFzZVF1ZXVlOmIuYmFzZVF1ZXVlLHF1ZXVlOmIucXVldWUsbmV4dDpudWxsfSxuZT09PW51bGw/Ry5tZW1vaXplZFN0YXRlPW5lPWU6bmU9bmUubmV4dD1lfXJldHVybiBuZX1mdW5jdGlvbiBxbihlLHQpe3JldHVybiB0eXBlb2YgdD09ImZ1bmN0aW9uIj90KGUpOnR9ZnVuY3Rpb24gUWwoZSl7dmFyIHQ9UmUoKSxuPXQucXVldWU7aWYobj09PW51bGwpdGhyb3cgRXJyb3IoeCgzMTEpKTtuLmxhc3RSZW5kZXJlZFJlZHVjZXI9ZTt2YXIgcj1iLGw9ci5iYXNlUXVldWUsaT1uLnBlbmRpbmc7aWYoaSE9PW51bGwpe2lmKGwhPT1udWxsKXt2YXIgbz1sLm5leHQ7bC5uZXh0PWkubmV4dCxpLm5leHQ9b31yLmJhc2VRdWV1ZT1sPWksbi5wZW5kaW5nPW51bGx9aWYobCE9PW51bGwpe2k9bC5uZXh0LHI9ci5iYXNlU3RhdGU7dmFyIHM9bz1udWxsLGE9bnVsbCxmPWk7ZG97dmFyIGg9Zi5sYW5lO2lmKChNdCZoKT09PWgpYSE9PW51bGwmJihhPWEubmV4dD17bGFuZTowLGFjdGlvbjpmLmFjdGlvbixoYXNFYWdlclN0YXRlOmYuaGFzRWFnZXJTdGF0ZSxlYWdlclN0YXRlOmYuZWFnZXJTdGF0ZSxuZXh0Om51bGx9KSxyPWYuaGFzRWFnZXJTdGF0ZT9mLmVhZ2VyU3RhdGU6ZShyLGYuYWN0aW9uKTtlbHNle3ZhciB5PXtsYW5lOmgsYWN0aW9uOmYuYWN0aW9uLGhhc0VhZ2VyU3RhdGU6Zi5oYXNFYWdlclN0YXRlLGVhZ2VyU3RhdGU6Zi5lYWdlclN0YXRlLG5leHQ6bnVsbH07YT09PW51bGw/KHM9YT15LG89cik6YT1hLm5leHQ9eSxHLmxhbmVzfD1oLER0fD1ofWY9Zi5uZXh0fXdoaWxlKGYhPT1udWxsJiZmIT09aSk7YT09PW51bGw/bz1yOmEubmV4dD1zLEFlKHIsdC5tZW1vaXplZFN0YXRlKXx8KHllPSEwKSx0Lm1lbW9pemVkU3RhdGU9cix0LmJhc2VTdGF0ZT1vLHQuYmFzZVF1ZXVlPWEsbi5sYXN0UmVuZGVyZWRTdGF0ZT1yfWlmKGU9bi5pbnRlcmxlYXZlZCxlIT09bnVsbCl7bD1lO2RvIGk9bC5sYW5lLEcubGFuZXN8PWksRHR8PWksbD1sLm5leHQ7d2hpbGUobCE9PWUpfWVsc2UgbD09PW51bGwmJihuLmxhbmVzPTApO3JldHVyblt0Lm1lbW9pemVkU3RhdGUsbi5kaXNwYXRjaF19ZnVuY3Rpb24gR2woZSl7dmFyIHQ9UmUoKSxuPXQucXVldWU7aWYobj09PW51bGwpdGhyb3cgRXJyb3IoeCgzMTEpKTtuLmxhc3RSZW5kZXJlZFJlZHVjZXI9ZTt2YXIgcj1uLmRpc3BhdGNoLGw9bi5wZW5kaW5nLGk9dC5tZW1vaXplZFN0YXRlO2lmKGwhPT1udWxsKXtuLnBlbmRpbmc9bnVsbDt2YXIgbz1sPWwubmV4dDtkbyBpPWUoaSxvLmFjdGlvbiksbz1vLm5leHQ7d2hpbGUobyE9PWwpO0FlKGksdC5tZW1vaXplZFN0YXRlKXx8KHllPSEwKSx0Lm1lbW9pemVkU3RhdGU9aSx0LmJhc2VRdWV1ZT09PW51bGwmJih0LmJhc2VTdGF0ZT1pKSxuLmxhc3RSZW5kZXJlZFN0YXRlPWl9cmV0dXJuW2kscl19ZnVuY3Rpb24geWEoKXt9ZnVuY3Rpb24gZ2EoZSx0KXt2YXIgbj1HLHI9UmUoKSxsPXQoKSxpPSFBZShyLm1lbW9pemVkU3RhdGUsbCk7aWYoaSYmKHIubWVtb2l6ZWRTdGF0ZT1sLHllPSEwKSxyPXIucXVldWUsUG8oU2EuYmluZChudWxsLG4scixlKSxbZV0pLHIuZ2V0U25hcHNob3QhPT10fHxpfHxuZSE9PW51bGwmJm5lLm1lbW9pemVkU3RhdGUudGFnJjEpe2lmKG4uZmxhZ3N8PTIwNDgsYm4oOSx4YS5iaW5kKG51bGwsbixyLGwsdCksdm9pZCAwLG51bGwpLHJlPT09bnVsbCl0aHJvdyBFcnJvcih4KDM0OSkpO010JjMwfHx3YShuLHQsbCl9cmV0dXJuIGx9ZnVuY3Rpb24gd2EoZSx0LG4pe2UuZmxhZ3N8PTE2Mzg0LGU9e2dldFNuYXBzaG90OnQsdmFsdWU6bn0sdD1HLnVwZGF0ZVF1ZXVlLHQ9PT1udWxsPyh0PXtsYXN0RWZmZWN0Om51bGwsc3RvcmVzOm51bGx9LEcudXBkYXRlUXVldWU9dCx0LnN0b3Jlcz1bZV0pOihuPXQuc3RvcmVzLG49PT1udWxsP3Quc3RvcmVzPVtlXTpuLnB1c2goZSkpfWZ1bmN0aW9uIHhhKGUsdCxuLHIpe3QudmFsdWU9bix0LmdldFNuYXBzaG90PXIsa2EodCkmJmphKGUpfWZ1bmN0aW9uIFNhKGUsdCxuKXtyZXR1cm4gbihmdW5jdGlvbigpe2thKHQpJiZqYShlKX0pfWZ1bmN0aW9uIGthKGUpe3ZhciB0PWUuZ2V0U25hcHNob3Q7ZT1lLnZhbHVlO3RyeXt2YXIgbj10KCk7cmV0dXJuIUFlKGUsbil9Y2F0Y2h7cmV0dXJuITB9fWZ1bmN0aW9uIGphKGUpe3ZhciB0PWV0KGUsMSk7dCE9PW51bGwmJiRlKHQsZSwxLC0xKX1mdW5jdGlvbiB6cyhlKXt2YXIgdD1CZSgpO3JldHVybiB0eXBlb2YgZT09ImZ1bmN0aW9uIiYmKGU9ZSgpKSx0Lm1lbW9pemVkU3RhdGU9dC5iYXNlU3RhdGU9ZSxlPXtwZW5kaW5nOm51bGwsaW50ZXJsZWF2ZWQ6bnVsbCxsYW5lczowLGRpc3BhdGNoOm51bGwsbGFzdFJlbmRlcmVkUmVkdWNlcjpxbixsYXN0UmVuZGVyZWRTdGF0ZTplfSx0LnF1ZXVlPWUsZT1lLmRpc3BhdGNoPWRmLmJpbmQobnVsbCxHLGUpLFt0Lm1lbW9pemVkU3RhdGUsZV19ZnVuY3Rpb24gYm4oZSx0LG4scil7cmV0dXJuIGU9e3RhZzplLGNyZWF0ZTp0LGRlc3Ryb3k6bixkZXBzOnIsbmV4dDpudWxsfSx0PUcudXBkYXRlUXVldWUsdD09PW51bGw/KHQ9e2xhc3RFZmZlY3Q6bnVsbCxzdG9yZXM6bnVsbH0sRy51cGRhdGVRdWV1ZT10LHQubGFzdEVmZmVjdD1lLm5leHQ9ZSk6KG49dC5sYXN0RWZmZWN0LG49PT1udWxsP3QubGFzdEVmZmVjdD1lLm5leHQ9ZToocj1uLm5leHQsbi5uZXh0PWUsZS5uZXh0PXIsdC5sYXN0RWZmZWN0PWUpKSxlfWZ1bmN0aW9uIE5hKCl7cmV0dXJuIFJlKCkubWVtb2l6ZWRTdGF0ZX1mdW5jdGlvbiBScihlLHQsbixyKXt2YXIgbD1CZSgpO0cuZmxhZ3N8PWUsbC5tZW1vaXplZFN0YXRlPWJuKDF8dCxuLHZvaWQgMCxyPT09dm9pZCAwP251bGw6cil9ZnVuY3Rpb24gaGwoZSx0LG4scil7dmFyIGw9UmUoKTtyPXI9PT12b2lkIDA/bnVsbDpyO3ZhciBpPXZvaWQgMDtpZihiIT09bnVsbCl7dmFyIG89Yi5tZW1vaXplZFN0YXRlO2lmKGk9by5kZXN0cm95LHIhPT1udWxsJiZFbyhyLG8uZGVwcykpe2wubWVtb2l6ZWRTdGF0ZT1ibih0LG4saSxyKTtyZXR1cm59fUcuZmxhZ3N8PWUsbC5tZW1vaXplZFN0YXRlPWJuKDF8dCxuLGkscil9ZnVuY3Rpb24gVHMoZSx0KXtyZXR1cm4gUnIoODM5MDY1Niw4LGUsdCl9ZnVuY3Rpb24gUG8oZSx0KXtyZXR1cm4gaGwoMjA0OCw4LGUsdCl9ZnVuY3Rpb24gRWEoZSx0KXtyZXR1cm4gaGwoNCwyLGUsdCl9ZnVuY3Rpb24gQ2EoZSx0KXtyZXR1cm4gaGwoNCw0LGUsdCl9ZnVuY3Rpb24gX2EoZSx0KXtpZih0eXBlb2YgdD09ImZ1bmN0aW9uIilyZXR1cm4gZT1lKCksdChlKSxmdW5jdGlvbigpe3QobnVsbCl9O2lmKHQhPW51bGwpcmV0dXJuIGU9ZSgpLHQuY3VycmVudD1lLGZ1bmN0aW9uKCl7dC5jdXJyZW50PW51bGx9fWZ1bmN0aW9uIFBhKGUsdCxuKXtyZXR1cm4gbj1uIT1udWxsP24uY29uY2F0KFtlXSk6bnVsbCxobCg0LDQsX2EuYmluZChudWxsLHQsZSksbil9ZnVuY3Rpb24gem8oKXt9ZnVuY3Rpb24gemEoZSx0KXt2YXIgbj1SZSgpO3Q9dD09PXZvaWQgMD9udWxsOnQ7dmFyIHI9bi5tZW1vaXplZFN0YXRlO3JldHVybiByIT09bnVsbCYmdCE9PW51bGwmJkVvKHQsclsxXSk/clswXToobi5tZW1vaXplZFN0YXRlPVtlLHRdLGUpfWZ1bmN0aW9uIFRhKGUsdCl7dmFyIG49UmUoKTt0PXQ9PT12b2lkIDA/bnVsbDp0O3ZhciByPW4ubWVtb2l6ZWRTdGF0ZTtyZXR1cm4gciE9PW51bGwmJnQhPT1udWxsJiZFbyh0LHJbMV0pP3JbMF06KGU9ZSgpLG4ubWVtb2l6ZWRTdGF0ZT1bZSx0XSxlKX1mdW5jdGlvbiBMYShlLHQsbil7cmV0dXJuIE10JjIxPyhBZShuLHQpfHwobj1EdSgpLEcubGFuZXN8PW4sRHR8PW4sZS5iYXNlU3RhdGU9ITApLHQpOihlLmJhc2VTdGF0ZSYmKGUuYmFzZVN0YXRlPSExLHllPSEwKSxlLm1lbW9pemVkU3RhdGU9bil9ZnVuY3Rpb24gYWYoZSx0KXt2YXIgbj1BO0E9biE9PTAmJjQ+bj9uOjQsZSghMCk7dmFyIHI9S2wudHJhbnNpdGlvbjtLbC50cmFuc2l0aW9uPXt9O3RyeXtlKCExKSx0KCl9ZmluYWxseXtBPW4sS2wudHJhbnNpdGlvbj1yfX1mdW5jdGlvbiBSYSgpe3JldHVybiBSZSgpLm1lbW9pemVkU3RhdGV9ZnVuY3Rpb24gY2YoZSx0LG4pe3ZhciByPXZ0KGUpO2lmKG49e2xhbmU6cixhY3Rpb246bixoYXNFYWdlclN0YXRlOiExLGVhZ2VyU3RhdGU6bnVsbCxuZXh0Om51bGx9LE9hKGUpKUlhKHQsbik7ZWxzZSBpZihuPWhhKGUsdCxuLHIpLG4hPT1udWxsKXt2YXIgbD1wZSgpOyRlKG4sZSxyLGwpLE1hKG4sdCxyKX19ZnVuY3Rpb24gZGYoZSx0LG4pe3ZhciByPXZ0KGUpLGw9e2xhbmU6cixhY3Rpb246bixoYXNFYWdlclN0YXRlOiExLGVhZ2VyU3RhdGU6bnVsbCxuZXh0Om51bGx9O2lmKE9hKGUpKUlhKHQsbCk7ZWxzZXt2YXIgaT1lLmFsdGVybmF0ZTtpZihlLmxhbmVzPT09MCYmKGk9PT1udWxsfHxpLmxhbmVzPT09MCkmJihpPXQubGFzdFJlbmRlcmVkUmVkdWNlcixpIT09bnVsbCkpdHJ5e3ZhciBvPXQubGFzdFJlbmRlcmVkU3RhdGUscz1pKG8sbik7aWYobC5oYXNFYWdlclN0YXRlPSEwLGwuZWFnZXJTdGF0ZT1zLEFlKHMsbykpe3ZhciBhPXQuaW50ZXJsZWF2ZWQ7YT09PW51bGw/KGwubmV4dD1sLHhvKHQpKToobC5uZXh0PWEubmV4dCxhLm5leHQ9bCksdC5pbnRlcmxlYXZlZD1sO3JldHVybn19Y2F0Y2h7fWZpbmFsbHl7fW49aGEoZSx0LGwsciksbiE9PW51bGwmJihsPXBlKCksJGUobixlLHIsbCksTWEobix0LHIpKX19ZnVuY3Rpb24gT2EoZSl7dmFyIHQ9ZS5hbHRlcm5hdGU7cmV0dXJuIGU9PT1HfHx0IT09bnVsbCYmdD09PUd9ZnVuY3Rpb24gSWEoZSx0KXtJbj1lbD0hMDt2YXIgbj1lLnBlbmRpbmc7bj09PW51bGw/dC5uZXh0PXQ6KHQubmV4dD1uLm5leHQsbi5uZXh0PXQpLGUucGVuZGluZz10fWZ1bmN0aW9uIE1hKGUsdCxuKXtpZihuJjQxOTQyNDApe3ZhciByPXQubGFuZXM7ciY9ZS5wZW5kaW5nTGFuZXMsbnw9cix0LmxhbmVzPW4saW8oZSxuKX19dmFyIHRsPXtyZWFkQ29udGV4dDpMZSx1c2VDYWxsYmFjazp1ZSx1c2VDb250ZXh0OnVlLHVzZUVmZmVjdDp1ZSx1c2VJbXBlcmF0aXZlSGFuZGxlOnVlLHVzZUluc2VydGlvbkVmZmVjdDp1ZSx1c2VMYXlvdXRFZmZlY3Q6dWUsdXNlTWVtbzp1ZSx1c2VSZWR1Y2VyOnVlLHVzZVJlZjp1ZSx1c2VTdGF0ZTp1ZSx1c2VEZWJ1Z1ZhbHVlOnVlLHVzZURlZmVycmVkVmFsdWU6dWUsdXNlVHJhbnNpdGlvbjp1ZSx1c2VNdXRhYmxlU291cmNlOnVlLHVzZVN5bmNFeHRlcm5hbFN0b3JlOnVlLHVzZUlkOnVlLHVuc3RhYmxlX2lzTmV3UmVjb25jaWxlcjohMX0sZmY9e3JlYWRDb250ZXh0OkxlLHVzZUNhbGxiYWNrOmZ1bmN0aW9uKGUsdCl7cmV0dXJuIEJlKCkubWVtb2l6ZWRTdGF0ZT1bZSx0PT09dm9pZCAwP251bGw6dF0sZX0sdXNlQ29udGV4dDpMZSx1c2VFZmZlY3Q6VHMsdXNlSW1wZXJhdGl2ZUhhbmRsZTpmdW5jdGlvbihlLHQsbil7cmV0dXJuIG49biE9bnVsbD9uLmNvbmNhdChbZV0pOm51bGwsUnIoNDE5NDMwOCw0LF9hLmJpbmQobnVsbCx0LGUpLG4pfSx1c2VMYXlvdXRFZmZlY3Q6ZnVuY3Rpb24oZSx0KXtyZXR1cm4gUnIoNDE5NDMwOCw0LGUsdCl9LHVzZUluc2VydGlvbkVmZmVjdDpmdW5jdGlvbihlLHQpe3JldHVybiBScig0LDIsZSx0KX0sdXNlTWVtbzpmdW5jdGlvbihlLHQpe3ZhciBuPUJlKCk7cmV0dXJuIHQ9dD09PXZvaWQgMD9udWxsOnQsZT1lKCksbi5tZW1vaXplZFN0YXRlPVtlLHRdLGV9LHVzZVJlZHVjZXI6ZnVuY3Rpb24oZSx0LG4pe3ZhciByPUJlKCk7cmV0dXJuIHQ9biE9PXZvaWQgMD9uKHQpOnQsci5tZW1vaXplZFN0YXRlPXIuYmFzZVN0YXRlPXQsZT17cGVuZGluZzpudWxsLGludGVybGVhdmVkOm51bGwsbGFuZXM6MCxkaXNwYXRjaDpudWxsLGxhc3RSZW5kZXJlZFJlZHVjZXI6ZSxsYXN0UmVuZGVyZWRTdGF0ZTp0fSxyLnF1ZXVlPWUsZT1lLmRpc3BhdGNoPWNmLmJpbmQobnVsbCxHLGUpLFtyLm1lbW9pemVkU3RhdGUsZV19LHVzZVJlZjpmdW5jdGlvbihlKXt2YXIgdD1CZSgpO3JldHVybiBlPXtjdXJyZW50OmV9LHQubWVtb2l6ZWRTdGF0ZT1lfSx1c2VTdGF0ZTp6cyx1c2VEZWJ1Z1ZhbHVlOnpvLHVzZURlZmVycmVkVmFsdWU6ZnVuY3Rpb24oZSl7cmV0dXJuIEJlKCkubWVtb2l6ZWRTdGF0ZT1lfSx1c2VUcmFuc2l0aW9uOmZ1bmN0aW9uKCl7dmFyIGU9enMoITEpLHQ9ZVswXTtyZXR1cm4gZT1hZi5iaW5kKG51bGwsZVsxXSksQmUoKS5tZW1vaXplZFN0YXRlPWUsW3QsZV19LHVzZU11dGFibGVTb3VyY2U6ZnVuY3Rpb24oKXt9LHVzZVN5bmNFeHRlcm5hbFN0b3JlOmZ1bmN0aW9uKGUsdCxuKXt2YXIgcj1HLGw9QmUoKTtpZihLKXtpZihuPT09dm9pZCAwKXRocm93IEVycm9yKHgoNDA3KSk7bj1uKCl9ZWxzZXtpZihuPXQoKSxyZT09PW51bGwpdGhyb3cgRXJyb3IoeCgzNDkpKTtNdCYzMHx8d2Eocix0LG4pfWwubWVtb2l6ZWRTdGF0ZT1uO3ZhciBpPXt2YWx1ZTpuLGdldFNuYXBzaG90OnR9O3JldHVybiBsLnF1ZXVlPWksVHMoU2EuYmluZChudWxsLHIsaSxlKSxbZV0pLHIuZmxhZ3N8PTIwNDgsYm4oOSx4YS5iaW5kKG51bGwscixpLG4sdCksdm9pZCAwLG51bGwpLG59LHVzZUlkOmZ1bmN0aW9uKCl7dmFyIGU9QmUoKSx0PXJlLmlkZW50aWZpZXJQcmVmaXg7aWYoSyl7dmFyIG49WmUscj1YZTtuPShyJn4oMTw8MzItRmUociktMSkpLnRvU3RyaW5nKDMyKStuLHQ9IjoiK3QrIlIiK24sbj1KbisrLDA8biYmKHQrPSJIIituLnRvU3RyaW5nKDMyKSksdCs9IjoifWVsc2Ugbj11ZisrLHQ9IjoiK3QrInIiK24udG9TdHJpbmcoMzIpKyI6IjtyZXR1cm4gZS5tZW1vaXplZFN0YXRlPXR9LHVuc3RhYmxlX2lzTmV3UmVjb25jaWxlcjohMX0scGY9e3JlYWRDb250ZXh0OkxlLHVzZUNhbGxiYWNrOnphLHVzZUNvbnRleHQ6TGUsdXNlRWZmZWN0OlBvLHVzZUltcGVyYXRpdmVIYW5kbGU6UGEsdXNlSW5zZXJ0aW9uRWZmZWN0OkVhLHVzZUxheW91dEVmZmVjdDpDYSx1c2VNZW1vOlRhLHVzZVJlZHVjZXI6UWwsdXNlUmVmOk5hLHVzZVN0YXRlOmZ1bmN0aW9uKCl7cmV0dXJuIFFsKHFuKX0sdXNlRGVidWdWYWx1ZTp6byx1c2VEZWZlcnJlZFZhbHVlOmZ1bmN0aW9uKGUpe3ZhciB0PVJlKCk7cmV0dXJuIExhKHQsYi5tZW1vaXplZFN0YXRlLGUpfSx1c2VUcmFuc2l0aW9uOmZ1bmN0aW9uKCl7dmFyIGU9UWwocW4pWzBdLHQ9UmUoKS5tZW1vaXplZFN0YXRlO3JldHVybltlLHRdfSx1c2VNdXRhYmxlU291cmNlOnlhLHVzZVN5bmNFeHRlcm5hbFN0b3JlOmdhLHVzZUlkOlJhLHVuc3RhYmxlX2lzTmV3UmVjb25jaWxlcjohMX0saGY9e3JlYWRDb250ZXh0OkxlLHVzZUNhbGxiYWNrOnphLHVzZUNvbnRleHQ6TGUsdXNlRWZmZWN0OlBvLHVzZUltcGVyYXRpdmVIYW5kbGU6UGEsdXNlSW5zZXJ0aW9uRWZmZWN0OkVhLHVzZUxheW91dEVmZmVjdDpDYSx1c2VNZW1vOlRhLHVzZVJlZHVjZXI6R2wsdXNlUmVmOk5hLHVzZVN0YXRlOmZ1bmN0aW9uKCl7cmV0dXJuIEdsKHFuKX0sdXNlRGVidWdWYWx1ZTp6byx1c2VEZWZlcnJlZFZhbHVlOmZ1bmN0aW9uKGUpe3ZhciB0PVJlKCk7cmV0dXJuIGI9PT1udWxsP3QubWVtb2l6ZWRTdGF0ZT1lOkxhKHQsYi5tZW1vaXplZFN0YXRlLGUpfSx1c2VUcmFuc2l0aW9uOmZ1bmN0aW9uKCl7dmFyIGU9R2wocW4pWzBdLHQ9UmUoKS5tZW1vaXplZFN0YXRlO3JldHVybltlLHRdfSx1c2VNdXRhYmxlU291cmNlOnlhLHVzZVN5bmNFeHRlcm5hbFN0b3JlOmdhLHVzZUlkOlJhLHVuc3RhYmxlX2lzTmV3UmVjb25jaWxlcjohMX07ZnVuY3Rpb24gSWUoZSx0KXtpZihlJiZlLmRlZmF1bHRQcm9wcyl7dD1ZKHt9LHQpLGU9ZS5kZWZhdWx0UHJvcHM7Zm9yKHZhciBuIGluIGUpdFtuXT09PXZvaWQgMCYmKHRbbl09ZVtuXSk7cmV0dXJuIHR9cmV0dXJuIHR9ZnVuY3Rpb24gemkoZSx0LG4scil7dD1lLm1lbW9pemVkU3RhdGUsbj1uKHIsdCksbj1uPT1udWxsP3Q6WSh7fSx0LG4pLGUubWVtb2l6ZWRTdGF0ZT1uLGUubGFuZXM9PT0wJiYoZS51cGRhdGVRdWV1ZS5iYXNlU3RhdGU9bil9dmFyIG1sPXtpc01vdW50ZWQ6ZnVuY3Rpb24oZSl7cmV0dXJuKGU9ZS5fcmVhY3RJbnRlcm5hbHMpP0F0KGUpPT09ZTohMX0sZW5xdWV1ZVNldFN0YXRlOmZ1bmN0aW9uKGUsdCxuKXtlPWUuX3JlYWN0SW50ZXJuYWxzO3ZhciByPXBlKCksbD12dChlKSxpPUplKHIsbCk7aS5wYXlsb2FkPXQsbiE9bnVsbCYmKGkuY2FsbGJhY2s9biksdD1odChlLGksbCksdCE9PW51bGwmJigkZSh0LGUsbCxyKSxUcih0LGUsbCkpfSxlbnF1ZXVlUmVwbGFjZVN0YXRlOmZ1bmN0aW9uKGUsdCxuKXtlPWUuX3JlYWN0SW50ZXJuYWxzO3ZhciByPXBlKCksbD12dChlKSxpPUplKHIsbCk7aS50YWc9MSxpLnBheWxvYWQ9dCxuIT1udWxsJiYoaS5jYWxsYmFjaz1uKSx0PWh0KGUsaSxsKSx0IT09bnVsbCYmKCRlKHQsZSxsLHIpLFRyKHQsZSxsKSl9LGVucXVldWVGb3JjZVVwZGF0ZTpmdW5jdGlvbihlLHQpe2U9ZS5fcmVhY3RJbnRlcm5hbHM7dmFyIG49cGUoKSxyPXZ0KGUpLGw9SmUobixyKTtsLnRhZz0yLHQhPW51bGwmJihsLmNhbGxiYWNrPXQpLHQ9aHQoZSxsLHIpLHQhPT1udWxsJiYoJGUodCxlLHIsbiksVHIodCxlLHIpKX19O2Z1bmN0aW9uIExzKGUsdCxuLHIsbCxpLG8pe3JldHVybiBlPWUuc3RhdGVOb2RlLHR5cGVvZiBlLnNob3VsZENvbXBvbmVudFVwZGF0ZT09ImZ1bmN0aW9uIj9lLnNob3VsZENvbXBvbmVudFVwZGF0ZShyLGksbyk6dC5wcm90b3R5cGUmJnQucHJvdG90eXBlLmlzUHVyZVJlYWN0Q29tcG9uZW50PyFLbihuLHIpfHwhS24obCxpKTohMH1mdW5jdGlvbiBEYShlLHQsbil7dmFyIHI9ITEsbD13dCxpPXQuY29udGV4dFR5cGU7cmV0dXJuIHR5cGVvZiBpPT0ib2JqZWN0IiYmaSE9PW51bGw/aT1MZShpKToobD13ZSh0KT9PdDpkZS5jdXJyZW50LHI9dC5jb250ZXh0VHlwZXMsaT0ocj1yIT1udWxsKT9zbihlLGwpOnd0KSx0PW5ldyB0KG4saSksZS5tZW1vaXplZFN0YXRlPXQuc3RhdGUhPT1udWxsJiZ0LnN0YXRlIT09dm9pZCAwP3Quc3RhdGU6bnVsbCx0LnVwZGF0ZXI9bWwsZS5zdGF0ZU5vZGU9dCx0Ll9yZWFjdEludGVybmFscz1lLHImJihlPWUuc3RhdGVOb2RlLGUuX19yZWFjdEludGVybmFsTWVtb2l6ZWRVbm1hc2tlZENoaWxkQ29udGV4dD1sLGUuX19yZWFjdEludGVybmFsTWVtb2l6ZWRNYXNrZWRDaGlsZENvbnRleHQ9aSksdH1mdW5jdGlvbiBScyhlLHQsbixyKXtlPXQuc3RhdGUsdHlwZW9mIHQuY29tcG9uZW50V2lsbFJlY2VpdmVQcm9wcz09ImZ1bmN0aW9uIiYmdC5jb21wb25lbnRXaWxsUmVjZWl2ZVByb3BzKG4sciksdHlwZW9mIHQuVU5TQUZFX2NvbXBvbmVudFdpbGxSZWNlaXZlUHJvcHM9PSJmdW5jdGlvbiImJnQuVU5TQUZFX2NvbXBvbmVudFdpbGxSZWNlaXZlUHJvcHMobixyKSx0LnN0YXRlIT09ZSYmbWwuZW5xdWV1ZVJlcGxhY2VTdGF0ZSh0LHQuc3RhdGUsbnVsbCl9ZnVuY3Rpb24gVGkoZSx0LG4scil7dmFyIGw9ZS5zdGF0ZU5vZGU7bC5wcm9wcz1uLGwuc3RhdGU9ZS5tZW1vaXplZFN0YXRlLGwucmVmcz17fSxTbyhlKTt2YXIgaT10LmNvbnRleHRUeXBlO3R5cGVvZiBpPT0ib2JqZWN0IiYmaSE9PW51bGw/bC5jb250ZXh0PUxlKGkpOihpPXdlKHQpP090OmRlLmN1cnJlbnQsbC5jb250ZXh0PXNuKGUsaSkpLGwuc3RhdGU9ZS5tZW1vaXplZFN0YXRlLGk9dC5nZXREZXJpdmVkU3RhdGVGcm9tUHJvcHMsdHlwZW9mIGk9PSJmdW5jdGlvbiImJih6aShlLHQsaSxuKSxsLnN0YXRlPWUubWVtb2l6ZWRTdGF0ZSksdHlwZW9mIHQuZ2V0RGVyaXZlZFN0YXRlRnJvbVByb3BzPT0iZnVuY3Rpb24ifHx0eXBlb2YgbC5nZXRTbmFwc2hvdEJlZm9yZVVwZGF0ZT09ImZ1bmN0aW9uInx8dHlwZW9mIGwuVU5TQUZFX2NvbXBvbmVudFdpbGxNb3VudCE9ImZ1bmN0aW9uIiYmdHlwZW9mIGwuY29tcG9uZW50V2lsbE1vdW50IT0iZnVuY3Rpb24ifHwodD1sLnN0YXRlLHR5cGVvZiBsLmNvbXBvbmVudFdpbGxNb3VudD09ImZ1bmN0aW9uIiYmbC5jb21wb25lbnRXaWxsTW91bnQoKSx0eXBlb2YgbC5VTlNBRkVfY29tcG9uZW50V2lsbE1vdW50PT0iZnVuY3Rpb24iJiZsLlVOU0FGRV9jb21wb25lbnRXaWxsTW91bnQoKSx0IT09bC5zdGF0ZSYmbWwuZW5xdWV1ZVJlcGxhY2VTdGF0ZShsLGwuc3RhdGUsbnVsbCkscXIoZSxuLGwsciksbC5zdGF0ZT1lLm1lbW9pemVkU3RhdGUpLHR5cGVvZiBsLmNvbXBvbmVudERpZE1vdW50PT0iZnVuY3Rpb24iJiYoZS5mbGFnc3w9NDE5NDMwOCl9ZnVuY3Rpb24gZG4oZSx0KXt0cnl7dmFyIG49IiIscj10O2RvIG4rPUJjKHIpLHI9ci5yZXR1cm47d2hpbGUocik7dmFyIGw9bn1jYXRjaChpKXtsPWAKRXJyb3IgZ2VuZXJhdGluZyBzdGFjazogYCtpLm1lc3NhZ2UrYApgK2kuc3RhY2t9cmV0dXJue3ZhbHVlOmUsc291cmNlOnQsc3RhY2s6bCxkaWdlc3Q6bnVsbH19ZnVuY3Rpb24gWWwoZSx0LG4pe3JldHVybnt2YWx1ZTplLHNvdXJjZTpudWxsLHN0YWNrOm4/P251bGwsZGlnZXN0OnQ/P251bGx9fWZ1bmN0aW9uIExpKGUsdCl7dHJ5e2NvbnNvbGUuZXJyb3IodC52YWx1ZSl9Y2F0Y2gobil7c2V0VGltZW91dChmdW5jdGlvbigpe3Rocm93IG59KX19dmFyIG1mPXR5cGVvZiBXZWFrTWFwPT0iZnVuY3Rpb24iP1dlYWtNYXA6TWFwO2Z1bmN0aW9uIEZhKGUsdCxuKXtuPUplKC0xLG4pLG4udGFnPTMsbi5wYXlsb2FkPXtlbGVtZW50Om51bGx9O3ZhciByPXQudmFsdWU7cmV0dXJuIG4uY2FsbGJhY2s9ZnVuY3Rpb24oKXtybHx8KHJsPSEwLEJpPXIpLExpKGUsdCl9LG59ZnVuY3Rpb24gJGEoZSx0LG4pe249SmUoLTEsbiksbi50YWc9Mzt2YXIgcj1lLnR5cGUuZ2V0RGVyaXZlZFN0YXRlRnJvbUVycm9yO2lmKHR5cGVvZiByPT0iZnVuY3Rpb24iKXt2YXIgbD10LnZhbHVlO24ucGF5bG9hZD1mdW5jdGlvbigpe3JldHVybiByKGwpfSxuLmNhbGxiYWNrPWZ1bmN0aW9uKCl7TGkoZSx0KX19dmFyIGk9ZS5zdGF0ZU5vZGU7cmV0dXJuIGkhPT1udWxsJiZ0eXBlb2YgaS5jb21wb25lbnREaWRDYXRjaD09ImZ1bmN0aW9uIiYmKG4uY2FsbGJhY2s9ZnVuY3Rpb24oKXtMaShlLHQpLHR5cGVvZiByIT0iZnVuY3Rpb24iJiYobXQ9PT1udWxsP210PW5ldyBTZXQoW3RoaXNdKTptdC5hZGQodGhpcykpO3ZhciBvPXQuc3RhY2s7dGhpcy5jb21wb25lbnREaWRDYXRjaCh0LnZhbHVlLHtjb21wb25lbnRTdGFjazpvIT09bnVsbD9vOiIifSl9KSxufWZ1bmN0aW9uIE9zKGUsdCxuKXt2YXIgcj1lLnBpbmdDYWNoZTtpZihyPT09bnVsbCl7cj1lLnBpbmdDYWNoZT1uZXcgbWY7dmFyIGw9bmV3IFNldDtyLnNldCh0LGwpfWVsc2UgbD1yLmdldCh0KSxsPT09dm9pZCAwJiYobD1uZXcgU2V0LHIuc2V0KHQsbCkpO2wuaGFzKG4pfHwobC5hZGQobiksZT16Zi5iaW5kKG51bGwsZSx0LG4pLHQudGhlbihlLGUpKX1mdW5jdGlvbiBJcyhlKXtkb3t2YXIgdDtpZigodD1lLnRhZz09PTEzKSYmKHQ9ZS5tZW1vaXplZFN0YXRlLHQ9dCE9PW51bGw/dC5kZWh5ZHJhdGVkIT09bnVsbDohMCksdClyZXR1cm4gZTtlPWUucmV0dXJufXdoaWxlKGUhPT1udWxsKTtyZXR1cm4gbnVsbH1mdW5jdGlvbiBNcyhlLHQsbixyLGwpe3JldHVybiBlLm1vZGUmMT8oZS5mbGFnc3w9NjU1MzYsZS5sYW5lcz1sLGUpOihlPT09dD9lLmZsYWdzfD02NTUzNjooZS5mbGFnc3w9MTI4LG4uZmxhZ3N8PTEzMTA3MixuLmZsYWdzJj0tNTI4MDUsbi50YWc9PT0xJiYobi5hbHRlcm5hdGU9PT1udWxsP24udGFnPTE3Oih0PUplKC0xLDEpLHQudGFnPTIsaHQobix0LDEpKSksbi5sYW5lc3w9MSksZSl9dmFyIHZmPW50LlJlYWN0Q3VycmVudE93bmVyLHllPSExO2Z1bmN0aW9uIGZlKGUsdCxuLHIpe3QuY2hpbGQ9ZT09PW51bGw/cGEodCxudWxsLG4scik6YW4odCxlLmNoaWxkLG4scil9ZnVuY3Rpb24gRHMoZSx0LG4scixsKXtuPW4ucmVuZGVyO3ZhciBpPXQucmVmO3JldHVybiBybih0LGwpLHI9Q28oZSx0LG4scixpLGwpLG49X28oKSxlIT09bnVsbCYmIXllPyh0LnVwZGF0ZVF1ZXVlPWUudXBkYXRlUXVldWUsdC5mbGFncyY9LTIwNTMsZS5sYW5lcyY9fmwsdHQoZSx0LGwpKTooSyYmbiYmaG8odCksdC5mbGFnc3w9MSxmZShlLHQscixsKSx0LmNoaWxkKX1mdW5jdGlvbiBGcyhlLHQsbixyLGwpe2lmKGU9PT1udWxsKXt2YXIgaT1uLnR5cGU7cmV0dXJuIHR5cGVvZiBpPT0iZnVuY3Rpb24iJiYhRm8oaSkmJmkuZGVmYXVsdFByb3BzPT09dm9pZCAwJiZuLmNvbXBhcmU9PT1udWxsJiZuLmRlZmF1bHRQcm9wcz09PXZvaWQgMD8odC50YWc9MTUsdC50eXBlPWksQWEoZSx0LGkscixsKSk6KGU9RHIobi50eXBlLG51bGwscix0LHQubW9kZSxsKSxlLnJlZj10LnJlZixlLnJldHVybj10LHQuY2hpbGQ9ZSl9aWYoaT1lLmNoaWxkLCEoZS5sYW5lcyZsKSl7dmFyIG89aS5tZW1vaXplZFByb3BzO2lmKG49bi5jb21wYXJlLG49biE9PW51bGw/bjpLbixuKG8scikmJmUucmVmPT09dC5yZWYpcmV0dXJuIHR0KGUsdCxsKX1yZXR1cm4gdC5mbGFnc3w9MSxlPXl0KGksciksZS5yZWY9dC5yZWYsZS5yZXR1cm49dCx0LmNoaWxkPWV9ZnVuY3Rpb24gQWEoZSx0LG4scixsKXtpZihlIT09bnVsbCl7dmFyIGk9ZS5tZW1vaXplZFByb3BzO2lmKEtuKGkscikmJmUucmVmPT09dC5yZWYpaWYoeWU9ITEsdC5wZW5kaW5nUHJvcHM9cj1pLChlLmxhbmVzJmwpIT09MCllLmZsYWdzJjEzMTA3MiYmKHllPSEwKTtlbHNlIHJldHVybiB0LmxhbmVzPWUubGFuZXMsdHQoZSx0LGwpfXJldHVybiBSaShlLHQsbixyLGwpfWZ1bmN0aW9uIFVhKGUsdCxuKXt2YXIgcj10LnBlbmRpbmdQcm9wcyxsPXIuY2hpbGRyZW4saT1lIT09bnVsbD9lLm1lbW9pemVkU3RhdGU6bnVsbDtpZihyLm1vZGU9PT0iaGlkZGVuIilpZighKHQubW9kZSYxKSl0Lm1lbW9pemVkU3RhdGU9e2Jhc2VMYW5lczowLGNhY2hlUG9vbDpudWxsLHRyYW5zaXRpb25zOm51bGx9LEIocXQsU2UpLFNlfD1uO2Vsc2V7aWYoIShuJjEwNzM3NDE4MjQpKXJldHVybiBlPWkhPT1udWxsP2kuYmFzZUxhbmVzfG46bix0LmxhbmVzPXQuY2hpbGRMYW5lcz0xMDczNzQxODI0LHQubWVtb2l6ZWRTdGF0ZT17YmFzZUxhbmVzOmUsY2FjaGVQb29sOm51bGwsdHJhbnNpdGlvbnM6bnVsbH0sdC51cGRhdGVRdWV1ZT1udWxsLEIocXQsU2UpLFNlfD1lLG51bGw7dC5tZW1vaXplZFN0YXRlPXtiYXNlTGFuZXM6MCxjYWNoZVBvb2w6bnVsbCx0cmFuc2l0aW9uczpudWxsfSxyPWkhPT1udWxsP2kuYmFzZUxhbmVzOm4sQihxdCxTZSksU2V8PXJ9ZWxzZSBpIT09bnVsbD8ocj1pLmJhc2VMYW5lc3xuLHQubWVtb2l6ZWRTdGF0ZT1udWxsKTpyPW4sQihxdCxTZSksU2V8PXI7cmV0dXJuIGZlKGUsdCxsLG4pLHQuY2hpbGR9ZnVuY3Rpb24gQmEoZSx0KXt2YXIgbj10LnJlZjsoZT09PW51bGwmJm4hPT1udWxsfHxlIT09bnVsbCYmZS5yZWYhPT1uKSYmKHQuZmxhZ3N8PTUxMix0LmZsYWdzfD0yMDk3MTUyKX1mdW5jdGlvbiBSaShlLHQsbixyLGwpe3ZhciBpPXdlKG4pP090OmRlLmN1cnJlbnQ7cmV0dXJuIGk9c24odCxpKSxybih0LGwpLG49Q28oZSx0LG4scixpLGwpLHI9X28oKSxlIT09bnVsbCYmIXllPyh0LnVwZGF0ZVF1ZXVlPWUudXBkYXRlUXVldWUsdC5mbGFncyY9LTIwNTMsZS5sYW5lcyY9fmwsdHQoZSx0LGwpKTooSyYmciYmaG8odCksdC5mbGFnc3w9MSxmZShlLHQsbixsKSx0LmNoaWxkKX1mdW5jdGlvbiAkcyhlLHQsbixyLGwpe2lmKHdlKG4pKXt2YXIgaT0hMDtHcih0KX1lbHNlIGk9ITE7aWYocm4odCxsKSx0LnN0YXRlTm9kZT09PW51bGwpT3IoZSx0KSxEYSh0LG4sciksVGkodCxuLHIsbCkscj0hMDtlbHNlIGlmKGU9PT1udWxsKXt2YXIgbz10LnN0YXRlTm9kZSxzPXQubWVtb2l6ZWRQcm9wcztvLnByb3BzPXM7dmFyIGE9by5jb250ZXh0LGY9bi5jb250ZXh0VHlwZTt0eXBlb2YgZj09Im9iamVjdCImJmYhPT1udWxsP2Y9TGUoZik6KGY9d2Uobik/T3Q6ZGUuY3VycmVudCxmPXNuKHQsZikpO3ZhciBoPW4uZ2V0RGVyaXZlZFN0YXRlRnJvbVByb3BzLHk9dHlwZW9mIGg9PSJmdW5jdGlvbiJ8fHR5cGVvZiBvLmdldFNuYXBzaG90QmVmb3JlVXBkYXRlPT0iZnVuY3Rpb24iO3l8fHR5cGVvZiBvLlVOU0FGRV9jb21wb25lbnRXaWxsUmVjZWl2ZVByb3BzIT0iZnVuY3Rpb24iJiZ0eXBlb2Ygby5jb21wb25lbnRXaWxsUmVjZWl2ZVByb3BzIT0iZnVuY3Rpb24ifHwocyE9PXJ8fGEhPT1mKSYmUnModCxvLHIsZiksaXQ9ITE7dmFyIHY9dC5tZW1vaXplZFN0YXRlO28uc3RhdGU9dixxcih0LHIsbyxsKSxhPXQubWVtb2l6ZWRTdGF0ZSxzIT09cnx8diE9PWF8fGdlLmN1cnJlbnR8fGl0Pyh0eXBlb2YgaD09ImZ1bmN0aW9uIiYmKHppKHQsbixoLHIpLGE9dC5tZW1vaXplZFN0YXRlKSwocz1pdHx8THModCxuLHMscix2LGEsZikpPyh5fHx0eXBlb2Ygby5VTlNBRkVfY29tcG9uZW50V2lsbE1vdW50IT0iZnVuY3Rpb24iJiZ0eXBlb2Ygby5jb21wb25lbnRXaWxsTW91bnQhPSJmdW5jdGlvbiJ8fCh0eXBlb2Ygby5jb21wb25lbnRXaWxsTW91bnQ9PSJmdW5jdGlvbiImJm8uY29tcG9uZW50V2lsbE1vdW50KCksdHlwZW9mIG8uVU5TQUZFX2NvbXBvbmVudFdpbGxNb3VudD09ImZ1bmN0aW9uIiYmby5VTlNBRkVfY29tcG9uZW50V2lsbE1vdW50KCkpLHR5cGVvZiBvLmNvbXBvbmVudERpZE1vdW50PT0iZnVuY3Rpb24iJiYodC5mbGFnc3w9NDE5NDMwOCkpOih0eXBlb2Ygby5jb21wb25lbnREaWRNb3VudD09ImZ1bmN0aW9uIiYmKHQuZmxhZ3N8PTQxOTQzMDgpLHQubWVtb2l6ZWRQcm9wcz1yLHQubWVtb2l6ZWRTdGF0ZT1hKSxvLnByb3BzPXIsby5zdGF0ZT1hLG8uY29udGV4dD1mLHI9cyk6KHR5cGVvZiBvLmNvbXBvbmVudERpZE1vdW50PT0iZnVuY3Rpb24iJiYodC5mbGFnc3w9NDE5NDMwOCkscj0hMSl9ZWxzZXtvPXQuc3RhdGVOb2RlLG1hKGUsdCkscz10Lm1lbW9pemVkUHJvcHMsZj10LnR5cGU9PT10LmVsZW1lbnRUeXBlP3M6SWUodC50eXBlLHMpLG8ucHJvcHM9Zix5PXQucGVuZGluZ1Byb3BzLHY9by5jb250ZXh0LGE9bi5jb250ZXh0VHlwZSx0eXBlb2YgYT09Im9iamVjdCImJmEhPT1udWxsP2E9TGUoYSk6KGE9d2Uobik/T3Q6ZGUuY3VycmVudCxhPXNuKHQsYSkpO3ZhciB3PW4uZ2V0RGVyaXZlZFN0YXRlRnJvbVByb3BzOyhoPXR5cGVvZiB3PT0iZnVuY3Rpb24ifHx0eXBlb2Ygby5nZXRTbmFwc2hvdEJlZm9yZVVwZGF0ZT09ImZ1bmN0aW9uIil8fHR5cGVvZiBvLlVOU0FGRV9jb21wb25lbnRXaWxsUmVjZWl2ZVByb3BzIT0iZnVuY3Rpb24iJiZ0eXBlb2Ygby5jb21wb25lbnRXaWxsUmVjZWl2ZVByb3BzIT0iZnVuY3Rpb24ifHwocyE9PXl8fHYhPT1hKSYmUnModCxvLHIsYSksaXQ9ITEsdj10Lm1lbW9pemVkU3RhdGUsby5zdGF0ZT12LHFyKHQscixvLGwpO3ZhciBTPXQubWVtb2l6ZWRTdGF0ZTtzIT09eXx8diE9PVN8fGdlLmN1cnJlbnR8fGl0Pyh0eXBlb2Ygdz09ImZ1bmN0aW9uIiYmKHppKHQsbix3LHIpLFM9dC5tZW1vaXplZFN0YXRlKSwoZj1pdHx8THModCxuLGYscix2LFMsYSl8fCExKT8oaHx8dHlwZW9mIG8uVU5TQUZFX2NvbXBvbmVudFdpbGxVcGRhdGUhPSJmdW5jdGlvbiImJnR5cGVvZiBvLmNvbXBvbmVudFdpbGxVcGRhdGUhPSJmdW5jdGlvbiJ8fCh0eXBlb2Ygby5jb21wb25lbnRXaWxsVXBkYXRlPT0iZnVuY3Rpb24iJiZvLmNvbXBvbmVudFdpbGxVcGRhdGUocixTLGEpLHR5cGVvZiBvLlVOU0FGRV9jb21wb25lbnRXaWxsVXBkYXRlPT0iZnVuY3Rpb24iJiZvLlVOU0FGRV9jb21wb25lbnRXaWxsVXBkYXRlKHIsUyxhKSksdHlwZW9mIG8uY29tcG9uZW50RGlkVXBkYXRlPT0iZnVuY3Rpb24iJiYodC5mbGFnc3w9NCksdHlwZW9mIG8uZ2V0U25hcHNob3RCZWZvcmVVcGRhdGU9PSJmdW5jdGlvbiImJih0LmZsYWdzfD0xMDI0KSk6KHR5cGVvZiBvLmNvbXBvbmVudERpZFVwZGF0ZSE9ImZ1bmN0aW9uInx8cz09PWUubWVtb2l6ZWRQcm9wcyYmdj09PWUubWVtb2l6ZWRTdGF0ZXx8KHQuZmxhZ3N8PTQpLHR5cGVvZiBvLmdldFNuYXBzaG90QmVmb3JlVXBkYXRlIT0iZnVuY3Rpb24ifHxzPT09ZS5tZW1vaXplZFByb3BzJiZ2PT09ZS5tZW1vaXplZFN0YXRlfHwodC5mbGFnc3w9MTAyNCksdC5tZW1vaXplZFByb3BzPXIsdC5tZW1vaXplZFN0YXRlPVMpLG8ucHJvcHM9cixvLnN0YXRlPVMsby5jb250ZXh0PWEscj1mKToodHlwZW9mIG8uY29tcG9uZW50RGlkVXBkYXRlIT0iZnVuY3Rpb24ifHxzPT09ZS5tZW1vaXplZFByb3BzJiZ2PT09ZS5tZW1vaXplZFN0YXRlfHwodC5mbGFnc3w9NCksdHlwZW9mIG8uZ2V0U25hcHNob3RCZWZvcmVVcGRhdGUhPSJmdW5jdGlvbiJ8fHM9PT1lLm1lbW9pemVkUHJvcHMmJnY9PT1lLm1lbW9pemVkU3RhdGV8fCh0LmZsYWdzfD0xMDI0KSxyPSExKX1yZXR1cm4gT2koZSx0LG4scixpLGwpfWZ1bmN0aW9uIE9pKGUsdCxuLHIsbCxpKXtCYShlLHQpO3ZhciBvPSh0LmZsYWdzJjEyOCkhPT0wO2lmKCFyJiYhbylyZXR1cm4gbCYmanModCxuLCExKSx0dChlLHQsaSk7cj10LnN0YXRlTm9kZSx2Zi5jdXJyZW50PXQ7dmFyIHM9byYmdHlwZW9mIG4uZ2V0RGVyaXZlZFN0YXRlRnJvbUVycm9yIT0iZnVuY3Rpb24iP251bGw6ci5yZW5kZXIoKTtyZXR1cm4gdC5mbGFnc3w9MSxlIT09bnVsbCYmbz8odC5jaGlsZD1hbih0LGUuY2hpbGQsbnVsbCxpKSx0LmNoaWxkPWFuKHQsbnVsbCxzLGkpKTpmZShlLHQscyxpKSx0Lm1lbW9pemVkU3RhdGU9ci5zdGF0ZSxsJiZqcyh0LG4sITApLHQuY2hpbGR9ZnVuY3Rpb24gVmEoZSl7dmFyIHQ9ZS5zdGF0ZU5vZGU7dC5wZW5kaW5nQ29udGV4dD9rcyhlLHQucGVuZGluZ0NvbnRleHQsdC5wZW5kaW5nQ29udGV4dCE9PXQuY29udGV4dCk6dC5jb250ZXh0JiZrcyhlLHQuY29udGV4dCwhMSksa28oZSx0LmNvbnRhaW5lckluZm8pfWZ1bmN0aW9uIEFzKGUsdCxuLHIsbCl7cmV0dXJuIHVuKCksdm8obCksdC5mbGFnc3w9MjU2LGZlKGUsdCxuLHIpLHQuY2hpbGR9dmFyIElpPXtkZWh5ZHJhdGVkOm51bGwsdHJlZUNvbnRleHQ6bnVsbCxyZXRyeUxhbmU6MH07ZnVuY3Rpb24gTWkoZSl7cmV0dXJue2Jhc2VMYW5lczplLGNhY2hlUG9vbDpudWxsLHRyYW5zaXRpb25zOm51bGx9fWZ1bmN0aW9uIEhhKGUsdCxuKXt2YXIgcj10LnBlbmRpbmdQcm9wcyxsPVEuY3VycmVudCxpPSExLG89KHQuZmxhZ3MmMTI4KSE9PTAscztpZigocz1vKXx8KHM9ZSE9PW51bGwmJmUubWVtb2l6ZWRTdGF0ZT09PW51bGw/ITE6KGwmMikhPT0wKSxzPyhpPSEwLHQuZmxhZ3MmPS0xMjkpOihlPT09bnVsbHx8ZS5tZW1vaXplZFN0YXRlIT09bnVsbCkmJihsfD0xKSxCKFEsbCYxKSxlPT09bnVsbClyZXR1cm4gX2kodCksZT10Lm1lbW9pemVkU3RhdGUsZSE9PW51bGwmJihlPWUuZGVoeWRyYXRlZCxlIT09bnVsbCk/KHQubW9kZSYxP2UuZGF0YT09PSIkISI/dC5sYW5lcz04OnQubGFuZXM9MTA3Mzc0MTgyNDp0LmxhbmVzPTEsbnVsbCk6KG89ci5jaGlsZHJlbixlPXIuZmFsbGJhY2ssaT8ocj10Lm1vZGUsaT10LmNoaWxkLG89e21vZGU6ImhpZGRlbiIsY2hpbGRyZW46b30sIShyJjEpJiZpIT09bnVsbD8oaS5jaGlsZExhbmVzPTAsaS5wZW5kaW5nUHJvcHM9byk6aT1nbChvLHIsMCxudWxsKSxlPVJ0KGUscixuLG51bGwpLGkucmV0dXJuPXQsZS5yZXR1cm49dCxpLnNpYmxpbmc9ZSx0LmNoaWxkPWksdC5jaGlsZC5tZW1vaXplZFN0YXRlPU1pKG4pLHQubWVtb2l6ZWRTdGF0ZT1JaSxlKTpUbyh0LG8pKTtpZihsPWUubWVtb2l6ZWRTdGF0ZSxsIT09bnVsbCYmKHM9bC5kZWh5ZHJhdGVkLHMhPT1udWxsKSlyZXR1cm4geWYoZSx0LG8scixzLGwsbik7aWYoaSl7aT1yLmZhbGxiYWNrLG89dC5tb2RlLGw9ZS5jaGlsZCxzPWwuc2libGluZzt2YXIgYT17bW9kZToiaGlkZGVuIixjaGlsZHJlbjpyLmNoaWxkcmVufTtyZXR1cm4hKG8mMSkmJnQuY2hpbGQhPT1sPyhyPXQuY2hpbGQsci5jaGlsZExhbmVzPTAsci5wZW5kaW5nUHJvcHM9YSx0LmRlbGV0aW9ucz1udWxsKToocj15dChsLGEpLHIuc3VidHJlZUZsYWdzPWwuc3VidHJlZUZsYWdzJjE0NjgwMDY0KSxzIT09bnVsbD9pPXl0KHMsaSk6KGk9UnQoaSxvLG4sbnVsbCksaS5mbGFnc3w9MiksaS5yZXR1cm49dCxyLnJldHVybj10LHIuc2libGluZz1pLHQuY2hpbGQ9cixyPWksaT10LmNoaWxkLG89ZS5jaGlsZC5tZW1vaXplZFN0YXRlLG89bz09PW51bGw/TWkobik6e2Jhc2VMYW5lczpvLmJhc2VMYW5lc3xuLGNhY2hlUG9vbDpudWxsLHRyYW5zaXRpb25zOm8udHJhbnNpdGlvbnN9LGkubWVtb2l6ZWRTdGF0ZT1vLGkuY2hpbGRMYW5lcz1lLmNoaWxkTGFuZXMmfm4sdC5tZW1vaXplZFN0YXRlPUlpLHJ9cmV0dXJuIGk9ZS5jaGlsZCxlPWkuc2libGluZyxyPXl0KGkse21vZGU6InZpc2libGUiLGNoaWxkcmVuOnIuY2hpbGRyZW59KSwhKHQubW9kZSYxKSYmKHIubGFuZXM9biksci5yZXR1cm49dCxyLnNpYmxpbmc9bnVsbCxlIT09bnVsbCYmKG49dC5kZWxldGlvbnMsbj09PW51bGw/KHQuZGVsZXRpb25zPVtlXSx0LmZsYWdzfD0xNik6bi5wdXNoKGUpKSx0LmNoaWxkPXIsdC5tZW1vaXplZFN0YXRlPW51bGwscn1mdW5jdGlvbiBUbyhlLHQpe3JldHVybiB0PWdsKHttb2RlOiJ2aXNpYmxlIixjaGlsZHJlbjp0fSxlLm1vZGUsMCxudWxsKSx0LnJldHVybj1lLGUuY2hpbGQ9dH1mdW5jdGlvbiBTcihlLHQsbixyKXtyZXR1cm4gciE9PW51bGwmJnZvKHIpLGFuKHQsZS5jaGlsZCxudWxsLG4pLGU9VG8odCx0LnBlbmRpbmdQcm9wcy5jaGlsZHJlbiksZS5mbGFnc3w9Mix0Lm1lbW9pemVkU3RhdGU9bnVsbCxlfWZ1bmN0aW9uIHlmKGUsdCxuLHIsbCxpLG8pe2lmKG4pcmV0dXJuIHQuZmxhZ3MmMjU2Pyh0LmZsYWdzJj0tMjU3LHI9WWwoRXJyb3IoeCg0MjIpKSksU3IoZSx0LG8scikpOnQubWVtb2l6ZWRTdGF0ZSE9PW51bGw/KHQuY2hpbGQ9ZS5jaGlsZCx0LmZsYWdzfD0xMjgsbnVsbCk6KGk9ci5mYWxsYmFjayxsPXQubW9kZSxyPWdsKHttb2RlOiJ2aXNpYmxlIixjaGlsZHJlbjpyLmNoaWxkcmVufSxsLDAsbnVsbCksaT1SdChpLGwsbyxudWxsKSxpLmZsYWdzfD0yLHIucmV0dXJuPXQsaS5yZXR1cm49dCxyLnNpYmxpbmc9aSx0LmNoaWxkPXIsdC5tb2RlJjEmJmFuKHQsZS5jaGlsZCxudWxsLG8pLHQuY2hpbGQubWVtb2l6ZWRTdGF0ZT1NaShvKSx0Lm1lbW9pemVkU3RhdGU9SWksaSk7aWYoISh0Lm1vZGUmMSkpcmV0dXJuIFNyKGUsdCxvLG51bGwpO2lmKGwuZGF0YT09PSIkISIpe2lmKHI9bC5uZXh0U2libGluZyYmbC5uZXh0U2libGluZy5kYXRhc2V0LHIpdmFyIHM9ci5kZ3N0O3JldHVybiByPXMsaT1FcnJvcih4KDQxOSkpLHI9WWwoaSxyLHZvaWQgMCksU3IoZSx0LG8scil9aWYocz0obyZlLmNoaWxkTGFuZXMpIT09MCx5ZXx8cyl7aWYocj1yZSxyIT09bnVsbCl7c3dpdGNoKG8mLW8pe2Nhc2UgNDpsPTI7YnJlYWs7Y2FzZSAxNjpsPTg7YnJlYWs7Y2FzZSA2NDpjYXNlIDEyODpjYXNlIDI1NjpjYXNlIDUxMjpjYXNlIDEwMjQ6Y2FzZSAyMDQ4OmNhc2UgNDA5NjpjYXNlIDgxOTI6Y2FzZSAxNjM4NDpjYXNlIDMyNzY4OmNhc2UgNjU1MzY6Y2FzZSAxMzEwNzI6Y2FzZSAyNjIxNDQ6Y2FzZSA1MjQyODg6Y2FzZSAxMDQ4NTc2OmNhc2UgMjA5NzE1MjpjYXNlIDQxOTQzMDQ6Y2FzZSA4Mzg4NjA4OmNhc2UgMTY3NzcyMTY6Y2FzZSAzMzU1NDQzMjpjYXNlIDY3MTA4ODY0Omw9MzI7YnJlYWs7Y2FzZSA1MzY4NzA5MTI6bD0yNjg0MzU0NTY7YnJlYWs7ZGVmYXVsdDpsPTB9bD1sJihyLnN1c3BlbmRlZExhbmVzfG8pPzA6bCxsIT09MCYmbCE9PWkucmV0cnlMYW5lJiYoaS5yZXRyeUxhbmU9bCxldChlLGwpLCRlKHIsZSxsLC0xKSl9cmV0dXJuIERvKCkscj1ZbChFcnJvcih4KDQyMSkpKSxTcihlLHQsbyxyKX1yZXR1cm4gbC5kYXRhPT09IiQ/Ij8odC5mbGFnc3w9MTI4LHQuY2hpbGQ9ZS5jaGlsZCx0PVRmLmJpbmQobnVsbCxlKSxsLl9yZWFjdFJldHJ5PXQsbnVsbCk6KGU9aS50cmVlQ29udGV4dCxrZT1wdChsLm5leHRTaWJsaW5nKSxqZT10LEs9ITAsRGU9bnVsbCxlIT09bnVsbCYmKF9lW1BlKytdPVhlLF9lW1BlKytdPVplLF9lW1BlKytdPUl0LFhlPWUuaWQsWmU9ZS5vdmVyZmxvdyxJdD10KSx0PVRvKHQsci5jaGlsZHJlbiksdC5mbGFnc3w9NDA5Nix0KX1mdW5jdGlvbiBVcyhlLHQsbil7ZS5sYW5lc3w9dDt2YXIgcj1lLmFsdGVybmF0ZTtyIT09bnVsbCYmKHIubGFuZXN8PXQpLFBpKGUucmV0dXJuLHQsbil9ZnVuY3Rpb24gWGwoZSx0LG4scixsKXt2YXIgaT1lLm1lbW9pemVkU3RhdGU7aT09PW51bGw/ZS5tZW1vaXplZFN0YXRlPXtpc0JhY2t3YXJkczp0LHJlbmRlcmluZzpudWxsLHJlbmRlcmluZ1N0YXJ0VGltZTowLGxhc3Q6cix0YWlsOm4sdGFpbE1vZGU6bH06KGkuaXNCYWNrd2FyZHM9dCxpLnJlbmRlcmluZz1udWxsLGkucmVuZGVyaW5nU3RhcnRUaW1lPTAsaS5sYXN0PXIsaS50YWlsPW4saS50YWlsTW9kZT1sKX1mdW5jdGlvbiBXYShlLHQsbil7dmFyIHI9dC5wZW5kaW5nUHJvcHMsbD1yLnJldmVhbE9yZGVyLGk9ci50YWlsO2lmKGZlKGUsdCxyLmNoaWxkcmVuLG4pLHI9US5jdXJyZW50LHImMilyPXImMXwyLHQuZmxhZ3N8PTEyODtlbHNle2lmKGUhPT1udWxsJiZlLmZsYWdzJjEyOCllOmZvcihlPXQuY2hpbGQ7ZSE9PW51bGw7KXtpZihlLnRhZz09PTEzKWUubWVtb2l6ZWRTdGF0ZSE9PW51bGwmJlVzKGUsbix0KTtlbHNlIGlmKGUudGFnPT09MTkpVXMoZSxuLHQpO2Vsc2UgaWYoZS5jaGlsZCE9PW51bGwpe2UuY2hpbGQucmV0dXJuPWUsZT1lLmNoaWxkO2NvbnRpbnVlfWlmKGU9PT10KWJyZWFrIGU7Zm9yKDtlLnNpYmxpbmc9PT1udWxsOyl7aWYoZS5yZXR1cm49PT1udWxsfHxlLnJldHVybj09PXQpYnJlYWsgZTtlPWUucmV0dXJufWUuc2libGluZy5yZXR1cm49ZS5yZXR1cm4sZT1lLnNpYmxpbmd9ciY9MX1pZihCKFEsciksISh0Lm1vZGUmMSkpdC5tZW1vaXplZFN0YXRlPW51bGw7ZWxzZSBzd2l0Y2gobCl7Y2FzZSJmb3J3YXJkcyI6Zm9yKG49dC5jaGlsZCxsPW51bGw7biE9PW51bGw7KWU9bi5hbHRlcm5hdGUsZSE9PW51bGwmJmJyKGUpPT09bnVsbCYmKGw9biksbj1uLnNpYmxpbmc7bj1sLG49PT1udWxsPyhsPXQuY2hpbGQsdC5jaGlsZD1udWxsKToobD1uLnNpYmxpbmcsbi5zaWJsaW5nPW51bGwpLFhsKHQsITEsbCxuLGkpO2JyZWFrO2Nhc2UiYmFja3dhcmRzIjpmb3Iobj1udWxsLGw9dC5jaGlsZCx0LmNoaWxkPW51bGw7bCE9PW51bGw7KXtpZihlPWwuYWx0ZXJuYXRlLGUhPT1udWxsJiZicihlKT09PW51bGwpe3QuY2hpbGQ9bDticmVha31lPWwuc2libGluZyxsLnNpYmxpbmc9bixuPWwsbD1lfVhsKHQsITAsbixudWxsLGkpO2JyZWFrO2Nhc2UidG9nZXRoZXIiOlhsKHQsITEsbnVsbCxudWxsLHZvaWQgMCk7YnJlYWs7ZGVmYXVsdDp0Lm1lbW9pemVkU3RhdGU9bnVsbH1yZXR1cm4gdC5jaGlsZH1mdW5jdGlvbiBPcihlLHQpeyEodC5tb2RlJjEpJiZlIT09bnVsbCYmKGUuYWx0ZXJuYXRlPW51bGwsdC5hbHRlcm5hdGU9bnVsbCx0LmZsYWdzfD0yKX1mdW5jdGlvbiB0dChlLHQsbil7aWYoZSE9PW51bGwmJih0LmRlcGVuZGVuY2llcz1lLmRlcGVuZGVuY2llcyksRHR8PXQubGFuZXMsIShuJnQuY2hpbGRMYW5lcykpcmV0dXJuIG51bGw7aWYoZSE9PW51bGwmJnQuY2hpbGQhPT1lLmNoaWxkKXRocm93IEVycm9yKHgoMTUzKSk7aWYodC5jaGlsZCE9PW51bGwpe2ZvcihlPXQuY2hpbGQsbj15dChlLGUucGVuZGluZ1Byb3BzKSx0LmNoaWxkPW4sbi5yZXR1cm49dDtlLnNpYmxpbmchPT1udWxsOyllPWUuc2libGluZyxuPW4uc2libGluZz15dChlLGUucGVuZGluZ1Byb3BzKSxuLnJldHVybj10O24uc2libGluZz1udWxsfXJldHVybiB0LmNoaWxkfWZ1bmN0aW9uIGdmKGUsdCxuKXtzd2l0Y2godC50YWcpe2Nhc2UgMzpWYSh0KSx1bigpO2JyZWFrO2Nhc2UgNTp2YSh0KTticmVhaztjYXNlIDE6d2UodC50eXBlKSYmR3IodCk7YnJlYWs7Y2FzZSA0OmtvKHQsdC5zdGF0ZU5vZGUuY29udGFpbmVySW5mbyk7YnJlYWs7Y2FzZSAxMDp2YXIgcj10LnR5cGUuX2NvbnRleHQsbD10Lm1lbW9pemVkUHJvcHMudmFsdWU7QihacixyLl9jdXJyZW50VmFsdWUpLHIuX2N1cnJlbnRWYWx1ZT1sO2JyZWFrO2Nhc2UgMTM6aWYocj10Lm1lbW9pemVkU3RhdGUsciE9PW51bGwpcmV0dXJuIHIuZGVoeWRyYXRlZCE9PW51bGw/KEIoUSxRLmN1cnJlbnQmMSksdC5mbGFnc3w9MTI4LG51bGwpOm4mdC5jaGlsZC5jaGlsZExhbmVzP0hhKGUsdCxuKTooQihRLFEuY3VycmVudCYxKSxlPXR0KGUsdCxuKSxlIT09bnVsbD9lLnNpYmxpbmc6bnVsbCk7QihRLFEuY3VycmVudCYxKTticmVhaztjYXNlIDE5OmlmKHI9KG4mdC5jaGlsZExhbmVzKSE9PTAsZS5mbGFncyYxMjgpe2lmKHIpcmV0dXJuIFdhKGUsdCxuKTt0LmZsYWdzfD0xMjh9aWYobD10Lm1lbW9pemVkU3RhdGUsbCE9PW51bGwmJihsLnJlbmRlcmluZz1udWxsLGwudGFpbD1udWxsLGwubGFzdEVmZmVjdD1udWxsKSxCKFEsUS5jdXJyZW50KSxyKWJyZWFrO3JldHVybiBudWxsO2Nhc2UgMjI6Y2FzZSAyMzpyZXR1cm4gdC5sYW5lcz0wLFVhKGUsdCxuKX1yZXR1cm4gdHQoZSx0LG4pfXZhciBLYSxEaSxRYSxHYTtLYT1mdW5jdGlvbihlLHQpe2Zvcih2YXIgbj10LmNoaWxkO24hPT1udWxsOyl7aWYobi50YWc9PT01fHxuLnRhZz09PTYpZS5hcHBlbmRDaGlsZChuLnN0YXRlTm9kZSk7ZWxzZSBpZihuLnRhZyE9PTQmJm4uY2hpbGQhPT1udWxsKXtuLmNoaWxkLnJldHVybj1uLG49bi5jaGlsZDtjb250aW51ZX1pZihuPT09dClicmVhaztmb3IoO24uc2libGluZz09PW51bGw7KXtpZihuLnJldHVybj09PW51bGx8fG4ucmV0dXJuPT09dClyZXR1cm47bj1uLnJldHVybn1uLnNpYmxpbmcucmV0dXJuPW4ucmV0dXJuLG49bi5zaWJsaW5nfX07RGk9ZnVuY3Rpb24oKXt9O1FhPWZ1bmN0aW9uKGUsdCxuLHIpe3ZhciBsPWUubWVtb2l6ZWRQcm9wcztpZihsIT09cil7ZT10LnN0YXRlTm9kZSxUdChXZS5jdXJyZW50KTt2YXIgaT1udWxsO3N3aXRjaChuKXtjYXNlImlucHV0IjpsPWxpKGUsbCkscj1saShlLHIpLGk9W107YnJlYWs7Y2FzZSJzZWxlY3QiOmw9WSh7fSxsLHt2YWx1ZTp2b2lkIDB9KSxyPVkoe30scix7dmFsdWU6dm9pZCAwfSksaT1bXTticmVhaztjYXNlInRleHRhcmVhIjpsPXNpKGUsbCkscj1zaShlLHIpLGk9W107YnJlYWs7ZGVmYXVsdDp0eXBlb2YgbC5vbkNsaWNrIT0iZnVuY3Rpb24iJiZ0eXBlb2Ygci5vbkNsaWNrPT0iZnVuY3Rpb24iJiYoZS5vbmNsaWNrPUtyKX1haShuLHIpO3ZhciBvO249bnVsbDtmb3IoZiBpbiBsKWlmKCFyLmhhc093blByb3BlcnR5KGYpJiZsLmhhc093blByb3BlcnR5KGYpJiZsW2ZdIT1udWxsKWlmKGY9PT0ic3R5bGUiKXt2YXIgcz1sW2ZdO2ZvcihvIGluIHMpcy5oYXNPd25Qcm9wZXJ0eShvKSYmKG58fChuPXt9KSxuW29dPSIiKX1lbHNlIGYhPT0iZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwiJiZmIT09ImNoaWxkcmVuIiYmZiE9PSJzdXBwcmVzc0NvbnRlbnRFZGl0YWJsZVdhcm5pbmciJiZmIT09InN1cHByZXNzSHlkcmF0aW9uV2FybmluZyImJmYhPT0iYXV0b0ZvY3VzIiYmKCRuLmhhc093blByb3BlcnR5KGYpP2l8fChpPVtdKTooaT1pfHxbXSkucHVzaChmLG51bGwpKTtmb3IoZiBpbiByKXt2YXIgYT1yW2ZdO2lmKHM9bCE9bnVsbD9sW2ZdOnZvaWQgMCxyLmhhc093blByb3BlcnR5KGYpJiZhIT09cyYmKGEhPW51bGx8fHMhPW51bGwpKWlmKGY9PT0ic3R5bGUiKWlmKHMpe2ZvcihvIGluIHMpIXMuaGFzT3duUHJvcGVydHkobyl8fGEmJmEuaGFzT3duUHJvcGVydHkobyl8fChufHwobj17fSksbltvXT0iIik7Zm9yKG8gaW4gYSlhLmhhc093blByb3BlcnR5KG8pJiZzW29dIT09YVtvXSYmKG58fChuPXt9KSxuW29dPWFbb10pfWVsc2Ugbnx8KGl8fChpPVtdKSxpLnB1c2goZixuKSksbj1hO2Vsc2UgZj09PSJkYW5nZXJvdXNseVNldElubmVySFRNTCI/KGE9YT9hLl9faHRtbDp2b2lkIDAscz1zP3MuX19odG1sOnZvaWQgMCxhIT1udWxsJiZzIT09YSYmKGk9aXx8W10pLnB1c2goZixhKSk6Zj09PSJjaGlsZHJlbiI/dHlwZW9mIGEhPSJzdHJpbmciJiZ0eXBlb2YgYSE9Im51bWJlciJ8fChpPWl8fFtdKS5wdXNoKGYsIiIrYSk6ZiE9PSJzdXBwcmVzc0NvbnRlbnRFZGl0YWJsZVdhcm5pbmciJiZmIT09InN1cHByZXNzSHlkcmF0aW9uV2FybmluZyImJigkbi5oYXNPd25Qcm9wZXJ0eShmKT8oYSE9bnVsbCYmZj09PSJvblNjcm9sbCImJkgoInNjcm9sbCIsZSksaXx8cz09PWF8fChpPVtdKSk6KGk9aXx8W10pLnB1c2goZixhKSl9biYmKGk9aXx8W10pLnB1c2goInN0eWxlIixuKTt2YXIgZj1pOyh0LnVwZGF0ZVF1ZXVlPWYpJiYodC5mbGFnc3w9NCl9fTtHYT1mdW5jdGlvbihlLHQsbixyKXtuIT09ciYmKHQuZmxhZ3N8PTQpfTtmdW5jdGlvbiBrbihlLHQpe2lmKCFLKXN3aXRjaChlLnRhaWxNb2RlKXtjYXNlImhpZGRlbiI6dD1lLnRhaWw7Zm9yKHZhciBuPW51bGw7dCE9PW51bGw7KXQuYWx0ZXJuYXRlIT09bnVsbCYmKG49dCksdD10LnNpYmxpbmc7bj09PW51bGw/ZS50YWlsPW51bGw6bi5zaWJsaW5nPW51bGw7YnJlYWs7Y2FzZSJjb2xsYXBzZWQiOm49ZS50YWlsO2Zvcih2YXIgcj1udWxsO24hPT1udWxsOyluLmFsdGVybmF0ZSE9PW51bGwmJihyPW4pLG49bi5zaWJsaW5nO3I9PT1udWxsP3R8fGUudGFpbD09PW51bGw/ZS50YWlsPW51bGw6ZS50YWlsLnNpYmxpbmc9bnVsbDpyLnNpYmxpbmc9bnVsbH19ZnVuY3Rpb24gYWUoZSl7dmFyIHQ9ZS5hbHRlcm5hdGUhPT1udWxsJiZlLmFsdGVybmF0ZS5jaGlsZD09PWUuY2hpbGQsbj0wLHI9MDtpZih0KWZvcih2YXIgbD1lLmNoaWxkO2whPT1udWxsOylufD1sLmxhbmVzfGwuY2hpbGRMYW5lcyxyfD1sLnN1YnRyZWVGbGFncyYxNDY4MDA2NCxyfD1sLmZsYWdzJjE0NjgwMDY0LGwucmV0dXJuPWUsbD1sLnNpYmxpbmc7ZWxzZSBmb3IobD1lLmNoaWxkO2whPT1udWxsOylufD1sLmxhbmVzfGwuY2hpbGRMYW5lcyxyfD1sLnN1YnRyZWVGbGFncyxyfD1sLmZsYWdzLGwucmV0dXJuPWUsbD1sLnNpYmxpbmc7cmV0dXJuIGUuc3VidHJlZUZsYWdzfD1yLGUuY2hpbGRMYW5lcz1uLHR9ZnVuY3Rpb24gd2YoZSx0LG4pe3ZhciByPXQucGVuZGluZ1Byb3BzO3N3aXRjaChtbyh0KSx0LnRhZyl7Y2FzZSAyOmNhc2UgMTY6Y2FzZSAxNTpjYXNlIDA6Y2FzZSAxMTpjYXNlIDc6Y2FzZSA4OmNhc2UgMTI6Y2FzZSA5OmNhc2UgMTQ6cmV0dXJuIGFlKHQpLG51bGw7Y2FzZSAxOnJldHVybiB3ZSh0LnR5cGUpJiZRcigpLGFlKHQpLG51bGw7Y2FzZSAzOnJldHVybiByPXQuc3RhdGVOb2RlLGNuKCksVyhnZSksVyhkZSksTm8oKSxyLnBlbmRpbmdDb250ZXh0JiYoci5jb250ZXh0PXIucGVuZGluZ0NvbnRleHQsci5wZW5kaW5nQ29udGV4dD1udWxsKSwoZT09PW51bGx8fGUuY2hpbGQ9PT1udWxsKSYmKHdyKHQpP3QuZmxhZ3N8PTQ6ZT09PW51bGx8fGUubWVtb2l6ZWRTdGF0ZS5pc0RlaHlkcmF0ZWQmJiEodC5mbGFncyYyNTYpfHwodC5mbGFnc3w9MTAyNCxEZSE9PW51bGwmJihXaShEZSksRGU9bnVsbCkpKSxEaShlLHQpLGFlKHQpLG51bGw7Y2FzZSA1OmpvKHQpO3ZhciBsPVR0KFpuLmN1cnJlbnQpO2lmKG49dC50eXBlLGUhPT1udWxsJiZ0LnN0YXRlTm9kZSE9bnVsbClRYShlLHQsbixyLGwpLGUucmVmIT09dC5yZWYmJih0LmZsYWdzfD01MTIsdC5mbGFnc3w9MjA5NzE1Mik7ZWxzZXtpZighcil7aWYodC5zdGF0ZU5vZGU9PT1udWxsKXRocm93IEVycm9yKHgoMTY2KSk7cmV0dXJuIGFlKHQpLG51bGx9aWYoZT1UdChXZS5jdXJyZW50KSx3cih0KSl7cj10LnN0YXRlTm9kZSxuPXQudHlwZTt2YXIgaT10Lm1lbW9pemVkUHJvcHM7c3dpdGNoKHJbVmVdPXQscltZbl09aSxlPSh0Lm1vZGUmMSkhPT0wLG4pe2Nhc2UiZGlhbG9nIjpIKCJjYW5jZWwiLHIpLEgoImNsb3NlIixyKTticmVhaztjYXNlImlmcmFtZSI6Y2FzZSJvYmplY3QiOmNhc2UiZW1iZWQiOkgoImxvYWQiLHIpO2JyZWFrO2Nhc2UidmlkZW8iOmNhc2UiYXVkaW8iOmZvcihsPTA7bDxQbi5sZW5ndGg7bCsrKUgoUG5bbF0scik7YnJlYWs7Y2FzZSJzb3VyY2UiOkgoImVycm9yIixyKTticmVhaztjYXNlImltZyI6Y2FzZSJpbWFnZSI6Y2FzZSJsaW5rIjpIKCJlcnJvciIsciksSCgibG9hZCIscik7YnJlYWs7Y2FzZSJkZXRhaWxzIjpIKCJ0b2dnbGUiLHIpO2JyZWFrO2Nhc2UiaW5wdXQiOlhvKHIsaSksSCgiaW52YWxpZCIscik7YnJlYWs7Y2FzZSJzZWxlY3QiOnIuX3dyYXBwZXJTdGF0ZT17d2FzTXVsdGlwbGU6ISFpLm11bHRpcGxlfSxIKCJpbnZhbGlkIixyKTticmVhaztjYXNlInRleHRhcmVhIjpKbyhyLGkpLEgoImludmFsaWQiLHIpfWFpKG4saSksbD1udWxsO2Zvcih2YXIgbyBpbiBpKWlmKGkuaGFzT3duUHJvcGVydHkobykpe3ZhciBzPWlbb107bz09PSJjaGlsZHJlbiI/dHlwZW9mIHM9PSJzdHJpbmciP3IudGV4dENvbnRlbnQhPT1zJiYoaS5zdXBwcmVzc0h5ZHJhdGlvbldhcm5pbmchPT0hMCYmZ3Ioci50ZXh0Q29udGVudCxzLGUpLGw9WyJjaGlsZHJlbiIsc10pOnR5cGVvZiBzPT0ibnVtYmVyIiYmci50ZXh0Q29udGVudCE9PSIiK3MmJihpLnN1cHByZXNzSHlkcmF0aW9uV2FybmluZyE9PSEwJiZncihyLnRleHRDb250ZW50LHMsZSksbD1bImNoaWxkcmVuIiwiIitzXSk6JG4uaGFzT3duUHJvcGVydHkobykmJnMhPW51bGwmJm89PT0ib25TY3JvbGwiJiZIKCJzY3JvbGwiLHIpfXN3aXRjaChuKXtjYXNlImlucHV0IjpjcihyKSxabyhyLGksITApO2JyZWFrO2Nhc2UidGV4dGFyZWEiOmNyKHIpLHFvKHIpO2JyZWFrO2Nhc2Uic2VsZWN0IjpjYXNlIm9wdGlvbiI6YnJlYWs7ZGVmYXVsdDp0eXBlb2YgaS5vbkNsaWNrPT0iZnVuY3Rpb24iJiYoci5vbmNsaWNrPUtyKX1yPWwsdC51cGRhdGVRdWV1ZT1yLHIhPT1udWxsJiYodC5mbGFnc3w9NCl9ZWxzZXtvPWwubm9kZVR5cGU9PT05P2w6bC5vd25lckRvY3VtZW50LGU9PT0iaHR0cDovL3d3dy53My5vcmcvMTk5OS94aHRtbCImJihlPVN1KG4pKSxlPT09Imh0dHA6Ly93d3cudzMub3JnLzE5OTkveGh0bWwiP249PT0ic2NyaXB0Ij8oZT1vLmNyZWF0ZUVsZW1lbnQoImRpdiIpLGUuaW5uZXJIVE1MPSI8c2NyaXB0PjxcL3NjcmlwdD4iLGU9ZS5yZW1vdmVDaGlsZChlLmZpcnN0Q2hpbGQpKTp0eXBlb2Ygci5pcz09InN0cmluZyI/ZT1vLmNyZWF0ZUVsZW1lbnQobix7aXM6ci5pc30pOihlPW8uY3JlYXRlRWxlbWVudChuKSxuPT09InNlbGVjdCImJihvPWUsci5tdWx0aXBsZT9vLm11bHRpcGxlPSEwOnIuc2l6ZSYmKG8uc2l6ZT1yLnNpemUpKSk6ZT1vLmNyZWF0ZUVsZW1lbnROUyhlLG4pLGVbVmVdPXQsZVtZbl09cixLYShlLHQsITEsITEpLHQuc3RhdGVOb2RlPWU7ZTp7c3dpdGNoKG89Y2kobixyKSxuKXtjYXNlImRpYWxvZyI6SCgiY2FuY2VsIixlKSxIKCJjbG9zZSIsZSksbD1yO2JyZWFrO2Nhc2UiaWZyYW1lIjpjYXNlIm9iamVjdCI6Y2FzZSJlbWJlZCI6SCgibG9hZCIsZSksbD1yO2JyZWFrO2Nhc2UidmlkZW8iOmNhc2UiYXVkaW8iOmZvcihsPTA7bDxQbi5sZW5ndGg7bCsrKUgoUG5bbF0sZSk7bD1yO2JyZWFrO2Nhc2Uic291cmNlIjpIKCJlcnJvciIsZSksbD1yO2JyZWFrO2Nhc2UiaW1nIjpjYXNlImltYWdlIjpjYXNlImxpbmsiOkgoImVycm9yIixlKSxIKCJsb2FkIixlKSxsPXI7YnJlYWs7Y2FzZSJkZXRhaWxzIjpIKCJ0b2dnbGUiLGUpLGw9cjticmVhaztjYXNlImlucHV0IjpYbyhlLHIpLGw9bGkoZSxyKSxIKCJpbnZhbGlkIixlKTticmVhaztjYXNlIm9wdGlvbiI6bD1yO2JyZWFrO2Nhc2Uic2VsZWN0IjplLl93cmFwcGVyU3RhdGU9e3dhc011bHRpcGxlOiEhci5tdWx0aXBsZX0sbD1ZKHt9LHIse3ZhbHVlOnZvaWQgMH0pLEgoImludmFsaWQiLGUpO2JyZWFrO2Nhc2UidGV4dGFyZWEiOkpvKGUsciksbD1zaShlLHIpLEgoImludmFsaWQiLGUpO2JyZWFrO2RlZmF1bHQ6bD1yfWFpKG4sbCkscz1sO2ZvcihpIGluIHMpaWYocy5oYXNPd25Qcm9wZXJ0eShpKSl7dmFyIGE9c1tpXTtpPT09InN0eWxlIj9OdShlLGEpOmk9PT0iZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwiPyhhPWE/YS5fX2h0bWw6dm9pZCAwLGEhPW51bGwmJmt1KGUsYSkpOmk9PT0iY2hpbGRyZW4iP3R5cGVvZiBhPT0ic3RyaW5nIj8obiE9PSJ0ZXh0YXJlYSJ8fGEhPT0iIikmJkFuKGUsYSk6dHlwZW9mIGE9PSJudW1iZXIiJiZBbihlLCIiK2EpOmkhPT0ic3VwcHJlc3NDb250ZW50RWRpdGFibGVXYXJuaW5nIiYmaSE9PSJzdXBwcmVzc0h5ZHJhdGlvbldhcm5pbmciJiZpIT09ImF1dG9Gb2N1cyImJigkbi5oYXNPd25Qcm9wZXJ0eShpKT9hIT1udWxsJiZpPT09Im9uU2Nyb2xsIiYmSCgic2Nyb2xsIixlKTphIT1udWxsJiZiaShlLGksYSxvKSl9c3dpdGNoKG4pe2Nhc2UiaW5wdXQiOmNyKGUpLFpvKGUsciwhMSk7YnJlYWs7Y2FzZSJ0ZXh0YXJlYSI6Y3IoZSkscW8oZSk7YnJlYWs7Y2FzZSJvcHRpb24iOnIudmFsdWUhPW51bGwmJmUuc2V0QXR0cmlidXRlKCJ2YWx1ZSIsIiIrZ3Qoci52YWx1ZSkpO2JyZWFrO2Nhc2Uic2VsZWN0IjplLm11bHRpcGxlPSEhci5tdWx0aXBsZSxpPXIudmFsdWUsaSE9bnVsbD9idChlLCEhci5tdWx0aXBsZSxpLCExKTpyLmRlZmF1bHRWYWx1ZSE9bnVsbCYmYnQoZSwhIXIubXVsdGlwbGUsci5kZWZhdWx0VmFsdWUsITApO2JyZWFrO2RlZmF1bHQ6dHlwZW9mIGwub25DbGljaz09ImZ1bmN0aW9uIiYmKGUub25jbGljaz1Lcil9c3dpdGNoKG4pe2Nhc2UiYnV0dG9uIjpjYXNlImlucHV0IjpjYXNlInNlbGVjdCI6Y2FzZSJ0ZXh0YXJlYSI6cj0hIXIuYXV0b0ZvY3VzO2JyZWFrIGU7Y2FzZSJpbWciOnI9ITA7YnJlYWsgZTtkZWZhdWx0OnI9ITF9fXImJih0LmZsYWdzfD00KX10LnJlZiE9PW51bGwmJih0LmZsYWdzfD01MTIsdC5mbGFnc3w9MjA5NzE1Mil9cmV0dXJuIGFlKHQpLG51bGw7Y2FzZSA2OmlmKGUmJnQuc3RhdGVOb2RlIT1udWxsKUdhKGUsdCxlLm1lbW9pemVkUHJvcHMscik7ZWxzZXtpZih0eXBlb2YgciE9InN0cmluZyImJnQuc3RhdGVOb2RlPT09bnVsbCl0aHJvdyBFcnJvcih4KDE2NikpO2lmKG49VHQoWm4uY3VycmVudCksVHQoV2UuY3VycmVudCksd3IodCkpe2lmKHI9dC5zdGF0ZU5vZGUsbj10Lm1lbW9pemVkUHJvcHMscltWZV09dCwoaT1yLm5vZGVWYWx1ZSE9PW4pJiYoZT1qZSxlIT09bnVsbCkpc3dpdGNoKGUudGFnKXtjYXNlIDM6Z3Ioci5ub2RlVmFsdWUsbiwoZS5tb2RlJjEpIT09MCk7YnJlYWs7Y2FzZSA1OmUubWVtb2l6ZWRQcm9wcy5zdXBwcmVzc0h5ZHJhdGlvbldhcm5pbmchPT0hMCYmZ3Ioci5ub2RlVmFsdWUsbiwoZS5tb2RlJjEpIT09MCl9aSYmKHQuZmxhZ3N8PTQpfWVsc2Ugcj0obi5ub2RlVHlwZT09PTk/bjpuLm93bmVyRG9jdW1lbnQpLmNyZWF0ZVRleHROb2RlKHIpLHJbVmVdPXQsdC5zdGF0ZU5vZGU9cn1yZXR1cm4gYWUodCksbnVsbDtjYXNlIDEzOmlmKFcoUSkscj10Lm1lbW9pemVkU3RhdGUsZT09PW51bGx8fGUubWVtb2l6ZWRTdGF0ZSE9PW51bGwmJmUubWVtb2l6ZWRTdGF0ZS5kZWh5ZHJhdGVkIT09bnVsbCl7aWYoSyYma2UhPT1udWxsJiZ0Lm1vZGUmMSYmISh0LmZsYWdzJjEyOCkpZGEoKSx1bigpLHQuZmxhZ3N8PTk4NTYwLGk9ITE7ZWxzZSBpZihpPXdyKHQpLHIhPT1udWxsJiZyLmRlaHlkcmF0ZWQhPT1udWxsKXtpZihlPT09bnVsbCl7aWYoIWkpdGhyb3cgRXJyb3IoeCgzMTgpKTtpZihpPXQubWVtb2l6ZWRTdGF0ZSxpPWkhPT1udWxsP2kuZGVoeWRyYXRlZDpudWxsLCFpKXRocm93IEVycm9yKHgoMzE3KSk7aVtWZV09dH1lbHNlIHVuKCksISh0LmZsYWdzJjEyOCkmJih0Lm1lbW9pemVkU3RhdGU9bnVsbCksdC5mbGFnc3w9NDthZSh0KSxpPSExfWVsc2UgRGUhPT1udWxsJiYoV2koRGUpLERlPW51bGwpLGk9ITA7aWYoIWkpcmV0dXJuIHQuZmxhZ3MmNjU1MzY/dDpudWxsfXJldHVybiB0LmZsYWdzJjEyOD8odC5sYW5lcz1uLHQpOihyPXIhPT1udWxsLHIhPT0oZSE9PW51bGwmJmUubWVtb2l6ZWRTdGF0ZSE9PW51bGwpJiZyJiYodC5jaGlsZC5mbGFnc3w9ODE5Mix0Lm1vZGUmMSYmKGU9PT1udWxsfHxRLmN1cnJlbnQmMT9lZT09PTAmJihlZT0zKTpEbygpKSksdC51cGRhdGVRdWV1ZSE9PW51bGwmJih0LmZsYWdzfD00KSxhZSh0KSxudWxsKTtjYXNlIDQ6cmV0dXJuIGNuKCksRGkoZSx0KSxlPT09bnVsbCYmUW4odC5zdGF0ZU5vZGUuY29udGFpbmVySW5mbyksYWUodCksbnVsbDtjYXNlIDEwOnJldHVybiB3byh0LnR5cGUuX2NvbnRleHQpLGFlKHQpLG51bGw7Y2FzZSAxNzpyZXR1cm4gd2UodC50eXBlKSYmUXIoKSxhZSh0KSxudWxsO2Nhc2UgMTk6aWYoVyhRKSxpPXQubWVtb2l6ZWRTdGF0ZSxpPT09bnVsbClyZXR1cm4gYWUodCksbnVsbDtpZihyPSh0LmZsYWdzJjEyOCkhPT0wLG89aS5yZW5kZXJpbmcsbz09PW51bGwpaWYocilrbihpLCExKTtlbHNle2lmKGVlIT09MHx8ZSE9PW51bGwmJmUuZmxhZ3MmMTI4KWZvcihlPXQuY2hpbGQ7ZSE9PW51bGw7KXtpZihvPWJyKGUpLG8hPT1udWxsKXtmb3IodC5mbGFnc3w9MTI4LGtuKGksITEpLHI9by51cGRhdGVRdWV1ZSxyIT09bnVsbCYmKHQudXBkYXRlUXVldWU9cix0LmZsYWdzfD00KSx0LnN1YnRyZWVGbGFncz0wLHI9bixuPXQuY2hpbGQ7biE9PW51bGw7KWk9bixlPXIsaS5mbGFncyY9MTQ2ODAwNjYsbz1pLmFsdGVybmF0ZSxvPT09bnVsbD8oaS5jaGlsZExhbmVzPTAsaS5sYW5lcz1lLGkuY2hpbGQ9bnVsbCxpLnN1YnRyZWVGbGFncz0wLGkubWVtb2l6ZWRQcm9wcz1udWxsLGkubWVtb2l6ZWRTdGF0ZT1udWxsLGkudXBkYXRlUXVldWU9bnVsbCxpLmRlcGVuZGVuY2llcz1udWxsLGkuc3RhdGVOb2RlPW51bGwpOihpLmNoaWxkTGFuZXM9by5jaGlsZExhbmVzLGkubGFuZXM9by5sYW5lcyxpLmNoaWxkPW8uY2hpbGQsaS5zdWJ0cmVlRmxhZ3M9MCxpLmRlbGV0aW9ucz1udWxsLGkubWVtb2l6ZWRQcm9wcz1vLm1lbW9pemVkUHJvcHMsaS5tZW1vaXplZFN0YXRlPW8ubWVtb2l6ZWRTdGF0ZSxpLnVwZGF0ZVF1ZXVlPW8udXBkYXRlUXVldWUsaS50eXBlPW8udHlwZSxlPW8uZGVwZW5kZW5jaWVzLGkuZGVwZW5kZW5jaWVzPWU9PT1udWxsP251bGw6e2xhbmVzOmUubGFuZXMsZmlyc3RDb250ZXh0OmUuZmlyc3RDb250ZXh0fSksbj1uLnNpYmxpbmc7cmV0dXJuIEIoUSxRLmN1cnJlbnQmMXwyKSx0LmNoaWxkfWU9ZS5zaWJsaW5nfWkudGFpbCE9PW51bGwmJkooKT5mbiYmKHQuZmxhZ3N8PTEyOCxyPSEwLGtuKGksITEpLHQubGFuZXM9NDE5NDMwNCl9ZWxzZXtpZighcilpZihlPWJyKG8pLGUhPT1udWxsKXtpZih0LmZsYWdzfD0xMjgscj0hMCxuPWUudXBkYXRlUXVldWUsbiE9PW51bGwmJih0LnVwZGF0ZVF1ZXVlPW4sdC5mbGFnc3w9NCksa24oaSwhMCksaS50YWlsPT09bnVsbCYmaS50YWlsTW9kZT09PSJoaWRkZW4iJiYhby5hbHRlcm5hdGUmJiFLKXJldHVybiBhZSh0KSxudWxsfWVsc2UgMipKKCktaS5yZW5kZXJpbmdTdGFydFRpbWU+Zm4mJm4hPT0xMDczNzQxODI0JiYodC5mbGFnc3w9MTI4LHI9ITAsa24oaSwhMSksdC5sYW5lcz00MTk0MzA0KTtpLmlzQmFja3dhcmRzPyhvLnNpYmxpbmc9dC5jaGlsZCx0LmNoaWxkPW8pOihuPWkubGFzdCxuIT09bnVsbD9uLnNpYmxpbmc9bzp0LmNoaWxkPW8saS5sYXN0PW8pfXJldHVybiBpLnRhaWwhPT1udWxsPyh0PWkudGFpbCxpLnJlbmRlcmluZz10LGkudGFpbD10LnNpYmxpbmcsaS5yZW5kZXJpbmdTdGFydFRpbWU9SigpLHQuc2libGluZz1udWxsLG49US5jdXJyZW50LEIoUSxyP24mMXwyOm4mMSksdCk6KGFlKHQpLG51bGwpO2Nhc2UgMjI6Y2FzZSAyMzpyZXR1cm4gTW8oKSxyPXQubWVtb2l6ZWRTdGF0ZSE9PW51bGwsZSE9PW51bGwmJmUubWVtb2l6ZWRTdGF0ZSE9PW51bGwhPT1yJiYodC5mbGFnc3w9ODE5MiksciYmdC5tb2RlJjE/U2UmMTA3Mzc0MTgyNCYmKGFlKHQpLHQuc3VidHJlZUZsYWdzJjYmJih0LmZsYWdzfD04MTkyKSk6YWUodCksbnVsbDtjYXNlIDI0OnJldHVybiBudWxsO2Nhc2UgMjU6cmV0dXJuIG51bGx9dGhyb3cgRXJyb3IoeCgxNTYsdC50YWcpKX1mdW5jdGlvbiB4ZihlLHQpe3N3aXRjaChtbyh0KSx0LnRhZyl7Y2FzZSAxOnJldHVybiB3ZSh0LnR5cGUpJiZRcigpLGU9dC5mbGFncyxlJjY1NTM2Pyh0LmZsYWdzPWUmLTY1NTM3fDEyOCx0KTpudWxsO2Nhc2UgMzpyZXR1cm4gY24oKSxXKGdlKSxXKGRlKSxObygpLGU9dC5mbGFncyxlJjY1NTM2JiYhKGUmMTI4KT8odC5mbGFncz1lJi02NTUzN3wxMjgsdCk6bnVsbDtjYXNlIDU6cmV0dXJuIGpvKHQpLG51bGw7Y2FzZSAxMzppZihXKFEpLGU9dC5tZW1vaXplZFN0YXRlLGUhPT1udWxsJiZlLmRlaHlkcmF0ZWQhPT1udWxsKXtpZih0LmFsdGVybmF0ZT09PW51bGwpdGhyb3cgRXJyb3IoeCgzNDApKTt1bigpfXJldHVybiBlPXQuZmxhZ3MsZSY2NTUzNj8odC5mbGFncz1lJi02NTUzN3wxMjgsdCk6bnVsbDtjYXNlIDE5OnJldHVybiBXKFEpLG51bGw7Y2FzZSA0OnJldHVybiBjbigpLG51bGw7Y2FzZSAxMDpyZXR1cm4gd28odC50eXBlLl9jb250ZXh0KSxudWxsO2Nhc2UgMjI6Y2FzZSAyMzpyZXR1cm4gTW8oKSxudWxsO2Nhc2UgMjQ6cmV0dXJuIG51bGw7ZGVmYXVsdDpyZXR1cm4gbnVsbH19dmFyIGtyPSExLGNlPSExLFNmPXR5cGVvZiBXZWFrU2V0PT0iZnVuY3Rpb24iP1dlYWtTZXQ6U2V0LFQ9bnVsbDtmdW5jdGlvbiBKdChlLHQpe3ZhciBuPWUucmVmO2lmKG4hPT1udWxsKWlmKHR5cGVvZiBuPT0iZnVuY3Rpb24iKXRyeXtuKG51bGwpfWNhdGNoKHIpe1ooZSx0LHIpfWVsc2Ugbi5jdXJyZW50PW51bGx9ZnVuY3Rpb24gRmkoZSx0LG4pe3RyeXtuKCl9Y2F0Y2gocil7WihlLHQscil9fXZhciBCcz0hMTtmdW5jdGlvbiBrZihlLHQpe2lmKHhpPVZyLGU9cXUoKSxwbyhlKSl7aWYoInNlbGVjdGlvblN0YXJ0ImluIGUpdmFyIG49e3N0YXJ0OmUuc2VsZWN0aW9uU3RhcnQsZW5kOmUuc2VsZWN0aW9uRW5kfTtlbHNlIGU6e249KG49ZS5vd25lckRvY3VtZW50KSYmbi5kZWZhdWx0Vmlld3x8d2luZG93O3ZhciByPW4uZ2V0U2VsZWN0aW9uJiZuLmdldFNlbGVjdGlvbigpO2lmKHImJnIucmFuZ2VDb3VudCE9PTApe249ci5hbmNob3JOb2RlO3ZhciBsPXIuYW5jaG9yT2Zmc2V0LGk9ci5mb2N1c05vZGU7cj1yLmZvY3VzT2Zmc2V0O3RyeXtuLm5vZGVUeXBlLGkubm9kZVR5cGV9Y2F0Y2h7bj1udWxsO2JyZWFrIGV9dmFyIG89MCxzPS0xLGE9LTEsZj0wLGg9MCx5PWUsdj1udWxsO3Q6Zm9yKDs7KXtmb3IodmFyIHc7eSE9PW58fGwhPT0wJiZ5Lm5vZGVUeXBlIT09M3x8KHM9bytsKSx5IT09aXx8ciE9PTAmJnkubm9kZVR5cGUhPT0zfHwoYT1vK3IpLHkubm9kZVR5cGU9PT0zJiYobys9eS5ub2RlVmFsdWUubGVuZ3RoKSwodz15LmZpcnN0Q2hpbGQpIT09bnVsbDspdj15LHk9dztmb3IoOzspe2lmKHk9PT1lKWJyZWFrIHQ7aWYodj09PW4mJisrZj09PWwmJihzPW8pLHY9PT1pJiYrK2g9PT1yJiYoYT1vKSwodz15Lm5leHRTaWJsaW5nKSE9PW51bGwpYnJlYWs7eT12LHY9eS5wYXJlbnROb2RlfXk9d31uPXM9PT0tMXx8YT09PS0xP251bGw6e3N0YXJ0OnMsZW5kOmF9fWVsc2Ugbj1udWxsfW49bnx8e3N0YXJ0OjAsZW5kOjB9fWVsc2Ugbj1udWxsO2ZvcihTaT17Zm9jdXNlZEVsZW06ZSxzZWxlY3Rpb25SYW5nZTpufSxWcj0hMSxUPXQ7VCE9PW51bGw7KWlmKHQ9VCxlPXQuY2hpbGQsKHQuc3VidHJlZUZsYWdzJjEwMjgpIT09MCYmZSE9PW51bGwpZS5yZXR1cm49dCxUPWU7ZWxzZSBmb3IoO1QhPT1udWxsOyl7dD1UO3RyeXt2YXIgUz10LmFsdGVybmF0ZTtpZih0LmZsYWdzJjEwMjQpc3dpdGNoKHQudGFnKXtjYXNlIDA6Y2FzZSAxMTpjYXNlIDE1OmJyZWFrO2Nhc2UgMTppZihTIT09bnVsbCl7dmFyIGs9Uy5tZW1vaXplZFByb3BzLFI9Uy5tZW1vaXplZFN0YXRlLGQ9dC5zdGF0ZU5vZGUsYz1kLmdldFNuYXBzaG90QmVmb3JlVXBkYXRlKHQuZWxlbWVudFR5cGU9PT10LnR5cGU/azpJZSh0LnR5cGUsayksUik7ZC5fX3JlYWN0SW50ZXJuYWxTbmFwc2hvdEJlZm9yZVVwZGF0ZT1jfWJyZWFrO2Nhc2UgMzp2YXIgcD10LnN0YXRlTm9kZS5jb250YWluZXJJbmZvO3Aubm9kZVR5cGU9PT0xP3AudGV4dENvbnRlbnQ9IiI6cC5ub2RlVHlwZT09PTkmJnAuZG9jdW1lbnRFbGVtZW50JiZwLnJlbW92ZUNoaWxkKHAuZG9jdW1lbnRFbGVtZW50KTticmVhaztjYXNlIDU6Y2FzZSA2OmNhc2UgNDpjYXNlIDE3OmJyZWFrO2RlZmF1bHQ6dGhyb3cgRXJyb3IoeCgxNjMpKX19Y2F0Y2goZyl7Wih0LHQucmV0dXJuLGcpfWlmKGU9dC5zaWJsaW5nLGUhPT1udWxsKXtlLnJldHVybj10LnJldHVybixUPWU7YnJlYWt9VD10LnJldHVybn1yZXR1cm4gUz1CcyxCcz0hMSxTfWZ1bmN0aW9uIE1uKGUsdCxuKXt2YXIgcj10LnVwZGF0ZVF1ZXVlO2lmKHI9ciE9PW51bGw/ci5sYXN0RWZmZWN0Om51bGwsciE9PW51bGwpe3ZhciBsPXI9ci5uZXh0O2Rve2lmKChsLnRhZyZlKT09PWUpe3ZhciBpPWwuZGVzdHJveTtsLmRlc3Ryb3k9dm9pZCAwLGkhPT12b2lkIDAmJkZpKHQsbixpKX1sPWwubmV4dH13aGlsZShsIT09cil9fWZ1bmN0aW9uIHZsKGUsdCl7aWYodD10LnVwZGF0ZVF1ZXVlLHQ9dCE9PW51bGw/dC5sYXN0RWZmZWN0Om51bGwsdCE9PW51bGwpe3ZhciBuPXQ9dC5uZXh0O2Rve2lmKChuLnRhZyZlKT09PWUpe3ZhciByPW4uY3JlYXRlO24uZGVzdHJveT1yKCl9bj1uLm5leHR9d2hpbGUobiE9PXQpfX1mdW5jdGlvbiAkaShlKXt2YXIgdD1lLnJlZjtpZih0IT09bnVsbCl7dmFyIG49ZS5zdGF0ZU5vZGU7c3dpdGNoKGUudGFnKXtjYXNlIDU6ZT1uO2JyZWFrO2RlZmF1bHQ6ZT1ufXR5cGVvZiB0PT0iZnVuY3Rpb24iP3QoZSk6dC5jdXJyZW50PWV9fWZ1bmN0aW9uIFlhKGUpe3ZhciB0PWUuYWx0ZXJuYXRlO3QhPT1udWxsJiYoZS5hbHRlcm5hdGU9bnVsbCxZYSh0KSksZS5jaGlsZD1udWxsLGUuZGVsZXRpb25zPW51bGwsZS5zaWJsaW5nPW51bGwsZS50YWc9PT01JiYodD1lLnN0YXRlTm9kZSx0IT09bnVsbCYmKGRlbGV0ZSB0W1ZlXSxkZWxldGUgdFtZbl0sZGVsZXRlIHRbTmldLGRlbGV0ZSB0W3JmXSxkZWxldGUgdFtsZl0pKSxlLnN0YXRlTm9kZT1udWxsLGUucmV0dXJuPW51bGwsZS5kZXBlbmRlbmNpZXM9bnVsbCxlLm1lbW9pemVkUHJvcHM9bnVsbCxlLm1lbW9pemVkU3RhdGU9bnVsbCxlLnBlbmRpbmdQcm9wcz1udWxsLGUuc3RhdGVOb2RlPW51bGwsZS51cGRhdGVRdWV1ZT1udWxsfWZ1bmN0aW9uIFhhKGUpe3JldHVybiBlLnRhZz09PTV8fGUudGFnPT09M3x8ZS50YWc9PT00fWZ1bmN0aW9uIFZzKGUpe2U6Zm9yKDs7KXtmb3IoO2Uuc2libGluZz09PW51bGw7KXtpZihlLnJldHVybj09PW51bGx8fFhhKGUucmV0dXJuKSlyZXR1cm4gbnVsbDtlPWUucmV0dXJufWZvcihlLnNpYmxpbmcucmV0dXJuPWUucmV0dXJuLGU9ZS5zaWJsaW5nO2UudGFnIT09NSYmZS50YWchPT02JiZlLnRhZyE9PTE4Oyl7aWYoZS5mbGFncyYyfHxlLmNoaWxkPT09bnVsbHx8ZS50YWc9PT00KWNvbnRpbnVlIGU7ZS5jaGlsZC5yZXR1cm49ZSxlPWUuY2hpbGR9aWYoIShlLmZsYWdzJjIpKXJldHVybiBlLnN0YXRlTm9kZX19ZnVuY3Rpb24gQWkoZSx0LG4pe3ZhciByPWUudGFnO2lmKHI9PT01fHxyPT09NillPWUuc3RhdGVOb2RlLHQ/bi5ub2RlVHlwZT09PTg/bi5wYXJlbnROb2RlLmluc2VydEJlZm9yZShlLHQpOm4uaW5zZXJ0QmVmb3JlKGUsdCk6KG4ubm9kZVR5cGU9PT04Pyh0PW4ucGFyZW50Tm9kZSx0Lmluc2VydEJlZm9yZShlLG4pKToodD1uLHQuYXBwZW5kQ2hpbGQoZSkpLG49bi5fcmVhY3RSb290Q29udGFpbmVyLG4hPW51bGx8fHQub25jbGljayE9PW51bGx8fCh0Lm9uY2xpY2s9S3IpKTtlbHNlIGlmKHIhPT00JiYoZT1lLmNoaWxkLGUhPT1udWxsKSlmb3IoQWkoZSx0LG4pLGU9ZS5zaWJsaW5nO2UhPT1udWxsOylBaShlLHQsbiksZT1lLnNpYmxpbmd9ZnVuY3Rpb24gVWkoZSx0LG4pe3ZhciByPWUudGFnO2lmKHI9PT01fHxyPT09NillPWUuc3RhdGVOb2RlLHQ/bi5pbnNlcnRCZWZvcmUoZSx0KTpuLmFwcGVuZENoaWxkKGUpO2Vsc2UgaWYociE9PTQmJihlPWUuY2hpbGQsZSE9PW51bGwpKWZvcihVaShlLHQsbiksZT1lLnNpYmxpbmc7ZSE9PW51bGw7KVVpKGUsdCxuKSxlPWUuc2libGluZ312YXIgaWU9bnVsbCxNZT0hMTtmdW5jdGlvbiBydChlLHQsbil7Zm9yKG49bi5jaGlsZDtuIT09bnVsbDspWmEoZSx0LG4pLG49bi5zaWJsaW5nfWZ1bmN0aW9uIFphKGUsdCxuKXtpZihIZSYmdHlwZW9mIEhlLm9uQ29tbWl0RmliZXJVbm1vdW50PT0iZnVuY3Rpb24iKXRyeXtIZS5vbkNvbW1pdEZpYmVyVW5tb3VudCh1bCxuKX1jYXRjaHt9c3dpdGNoKG4udGFnKXtjYXNlIDU6Y2V8fEp0KG4sdCk7Y2FzZSA2OnZhciByPWllLGw9TWU7aWU9bnVsbCxydChlLHQsbiksaWU9cixNZT1sLGllIT09bnVsbCYmKE1lPyhlPWllLG49bi5zdGF0ZU5vZGUsZS5ub2RlVHlwZT09PTg/ZS5wYXJlbnROb2RlLnJlbW92ZUNoaWxkKG4pOmUucmVtb3ZlQ2hpbGQobikpOmllLnJlbW92ZUNoaWxkKG4uc3RhdGVOb2RlKSk7YnJlYWs7Y2FzZSAxODppZSE9PW51bGwmJihNZT8oZT1pZSxuPW4uc3RhdGVOb2RlLGUubm9kZVR5cGU9PT04P1ZsKGUucGFyZW50Tm9kZSxuKTplLm5vZGVUeXBlPT09MSYmVmwoZSxuKSxIbihlKSk6VmwoaWUsbi5zdGF0ZU5vZGUpKTticmVhaztjYXNlIDQ6cj1pZSxsPU1lLGllPW4uc3RhdGVOb2RlLmNvbnRhaW5lckluZm8sTWU9ITAscnQoZSx0LG4pLGllPXIsTWU9bDticmVhaztjYXNlIDA6Y2FzZSAxMTpjYXNlIDE0OmNhc2UgMTU6aWYoIWNlJiYocj1uLnVwZGF0ZVF1ZXVlLHIhPT1udWxsJiYocj1yLmxhc3RFZmZlY3QsciE9PW51bGwpKSl7bD1yPXIubmV4dDtkb3t2YXIgaT1sLG89aS5kZXN0cm95O2k9aS50YWcsbyE9PXZvaWQgMCYmKGkmMnx8aSY0KSYmRmkobix0LG8pLGw9bC5uZXh0fXdoaWxlKGwhPT1yKX1ydChlLHQsbik7YnJlYWs7Y2FzZSAxOmlmKCFjZSYmKEp0KG4sdCkscj1uLnN0YXRlTm9kZSx0eXBlb2Ygci5jb21wb25lbnRXaWxsVW5tb3VudD09ImZ1bmN0aW9uIikpdHJ5e3IucHJvcHM9bi5tZW1vaXplZFByb3BzLHIuc3RhdGU9bi5tZW1vaXplZFN0YXRlLHIuY29tcG9uZW50V2lsbFVubW91bnQoKX1jYXRjaChzKXtaKG4sdCxzKX1ydChlLHQsbik7YnJlYWs7Y2FzZSAyMTpydChlLHQsbik7YnJlYWs7Y2FzZSAyMjpuLm1vZGUmMT8oY2U9KHI9Y2UpfHxuLm1lbW9pemVkU3RhdGUhPT1udWxsLHJ0KGUsdCxuKSxjZT1yKTpydChlLHQsbik7YnJlYWs7ZGVmYXVsdDpydChlLHQsbil9fWZ1bmN0aW9uIEhzKGUpe3ZhciB0PWUudXBkYXRlUXVldWU7aWYodCE9PW51bGwpe2UudXBkYXRlUXVldWU9bnVsbDt2YXIgbj1lLnN0YXRlTm9kZTtuPT09bnVsbCYmKG49ZS5zdGF0ZU5vZGU9bmV3IFNmKSx0LmZvckVhY2goZnVuY3Rpb24ocil7dmFyIGw9TGYuYmluZChudWxsLGUscik7bi5oYXMocil8fChuLmFkZChyKSxyLnRoZW4obCxsKSl9KX19ZnVuY3Rpb24gT2UoZSx0KXt2YXIgbj10LmRlbGV0aW9ucztpZihuIT09bnVsbClmb3IodmFyIHI9MDtyPG4ubGVuZ3RoO3IrKyl7dmFyIGw9bltyXTt0cnl7dmFyIGk9ZSxvPXQscz1vO2U6Zm9yKDtzIT09bnVsbDspe3N3aXRjaChzLnRhZyl7Y2FzZSA1OmllPXMuc3RhdGVOb2RlLE1lPSExO2JyZWFrIGU7Y2FzZSAzOmllPXMuc3RhdGVOb2RlLmNvbnRhaW5lckluZm8sTWU9ITA7YnJlYWsgZTtjYXNlIDQ6aWU9cy5zdGF0ZU5vZGUuY29udGFpbmVySW5mbyxNZT0hMDticmVhayBlfXM9cy5yZXR1cm59aWYoaWU9PT1udWxsKXRocm93IEVycm9yKHgoMTYwKSk7WmEoaSxvLGwpLGllPW51bGwsTWU9ITE7dmFyIGE9bC5hbHRlcm5hdGU7YSE9PW51bGwmJihhLnJldHVybj1udWxsKSxsLnJldHVybj1udWxsfWNhdGNoKGYpe1oobCx0LGYpfX1pZih0LnN1YnRyZWVGbGFncyYxMjg1NClmb3IodD10LmNoaWxkO3QhPT1udWxsOylKYSh0LGUpLHQ9dC5zaWJsaW5nfWZ1bmN0aW9uIEphKGUsdCl7dmFyIG49ZS5hbHRlcm5hdGUscj1lLmZsYWdzO3N3aXRjaChlLnRhZyl7Y2FzZSAwOmNhc2UgMTE6Y2FzZSAxNDpjYXNlIDE1OmlmKE9lKHQsZSksVWUoZSksciY0KXt0cnl7TW4oMyxlLGUucmV0dXJuKSx2bCgzLGUpfWNhdGNoKGspe1ooZSxlLnJldHVybixrKX10cnl7TW4oNSxlLGUucmV0dXJuKX1jYXRjaChrKXtaKGUsZS5yZXR1cm4sayl9fWJyZWFrO2Nhc2UgMTpPZSh0LGUpLFVlKGUpLHImNTEyJiZuIT09bnVsbCYmSnQobixuLnJldHVybik7YnJlYWs7Y2FzZSA1OmlmKE9lKHQsZSksVWUoZSksciY1MTImJm4hPT1udWxsJiZKdChuLG4ucmV0dXJuKSxlLmZsYWdzJjMyKXt2YXIgbD1lLnN0YXRlTm9kZTt0cnl7QW4obCwiIil9Y2F0Y2goayl7WihlLGUucmV0dXJuLGspfX1pZihyJjQmJihsPWUuc3RhdGVOb2RlLGwhPW51bGwpKXt2YXIgaT1lLm1lbW9pemVkUHJvcHMsbz1uIT09bnVsbD9uLm1lbW9pemVkUHJvcHM6aSxzPWUudHlwZSxhPWUudXBkYXRlUXVldWU7aWYoZS51cGRhdGVRdWV1ZT1udWxsLGEhPT1udWxsKXRyeXtzPT09ImlucHV0IiYmaS50eXBlPT09InJhZGlvIiYmaS5uYW1lIT1udWxsJiZ3dShsLGkpLGNpKHMsbyk7dmFyIGY9Y2kocyxpKTtmb3Iobz0wO288YS5sZW5ndGg7bys9Mil7dmFyIGg9YVtvXSx5PWFbbysxXTtoPT09InN0eWxlIj9OdShsLHkpOmg9PT0iZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwiP2t1KGwseSk6aD09PSJjaGlsZHJlbiI/QW4obCx5KTpiaShsLGgseSxmKX1zd2l0Y2gocyl7Y2FzZSJpbnB1dCI6aWkobCxpKTticmVhaztjYXNlInRleHRhcmVhIjp4dShsLGkpO2JyZWFrO2Nhc2Uic2VsZWN0Ijp2YXIgdj1sLl93cmFwcGVyU3RhdGUud2FzTXVsdGlwbGU7bC5fd3JhcHBlclN0YXRlLndhc011bHRpcGxlPSEhaS5tdWx0aXBsZTt2YXIgdz1pLnZhbHVlO3chPW51bGw/YnQobCwhIWkubXVsdGlwbGUsdywhMSk6diE9PSEhaS5tdWx0aXBsZSYmKGkuZGVmYXVsdFZhbHVlIT1udWxsP2J0KGwsISFpLm11bHRpcGxlLGkuZGVmYXVsdFZhbHVlLCEwKTpidChsLCEhaS5tdWx0aXBsZSxpLm11bHRpcGxlP1tdOiIiLCExKSl9bFtZbl09aX1jYXRjaChrKXtaKGUsZS5yZXR1cm4sayl9fWJyZWFrO2Nhc2UgNjppZihPZSh0LGUpLFVlKGUpLHImNCl7aWYoZS5zdGF0ZU5vZGU9PT1udWxsKXRocm93IEVycm9yKHgoMTYyKSk7bD1lLnN0YXRlTm9kZSxpPWUubWVtb2l6ZWRQcm9wczt0cnl7bC5ub2RlVmFsdWU9aX1jYXRjaChrKXtaKGUsZS5yZXR1cm4sayl9fWJyZWFrO2Nhc2UgMzppZihPZSh0LGUpLFVlKGUpLHImNCYmbiE9PW51bGwmJm4ubWVtb2l6ZWRTdGF0ZS5pc0RlaHlkcmF0ZWQpdHJ5e0huKHQuY29udGFpbmVySW5mbyl9Y2F0Y2goayl7WihlLGUucmV0dXJuLGspfWJyZWFrO2Nhc2UgNDpPZSh0LGUpLFVlKGUpO2JyZWFrO2Nhc2UgMTM6T2UodCxlKSxVZShlKSxsPWUuY2hpbGQsbC5mbGFncyY4MTkyJiYoaT1sLm1lbW9pemVkU3RhdGUhPT1udWxsLGwuc3RhdGVOb2RlLmlzSGlkZGVuPWksIWl8fGwuYWx0ZXJuYXRlIT09bnVsbCYmbC5hbHRlcm5hdGUubWVtb2l6ZWRTdGF0ZSE9PW51bGx8fChPbz1KKCkpKSxyJjQmJkhzKGUpO2JyZWFrO2Nhc2UgMjI6aWYoaD1uIT09bnVsbCYmbi5tZW1vaXplZFN0YXRlIT09bnVsbCxlLm1vZGUmMT8oY2U9KGY9Y2UpfHxoLE9lKHQsZSksY2U9Zik6T2UodCxlKSxVZShlKSxyJjgxOTIpe2lmKGY9ZS5tZW1vaXplZFN0YXRlIT09bnVsbCwoZS5zdGF0ZU5vZGUuaXNIaWRkZW49ZikmJiFoJiZlLm1vZGUmMSlmb3IoVD1lLGg9ZS5jaGlsZDtoIT09bnVsbDspe2Zvcih5PVQ9aDtUIT09bnVsbDspe3N3aXRjaCh2PVQsdz12LmNoaWxkLHYudGFnKXtjYXNlIDA6Y2FzZSAxMTpjYXNlIDE0OmNhc2UgMTU6TW4oNCx2LHYucmV0dXJuKTticmVhaztjYXNlIDE6SnQodix2LnJldHVybik7dmFyIFM9di5zdGF0ZU5vZGU7aWYodHlwZW9mIFMuY29tcG9uZW50V2lsbFVubW91bnQ9PSJmdW5jdGlvbiIpe3I9dixuPXYucmV0dXJuO3RyeXt0PXIsUy5wcm9wcz10Lm1lbW9pemVkUHJvcHMsUy5zdGF0ZT10Lm1lbW9pemVkU3RhdGUsUy5jb21wb25lbnRXaWxsVW5tb3VudCgpfWNhdGNoKGspe1oocixuLGspfX1icmVhaztjYXNlIDU6SnQodix2LnJldHVybik7YnJlYWs7Y2FzZSAyMjppZih2Lm1lbW9pemVkU3RhdGUhPT1udWxsKXtLcyh5KTtjb250aW51ZX19dyE9PW51bGw/KHcucmV0dXJuPXYsVD13KTpLcyh5KX1oPWguc2libGluZ31lOmZvcihoPW51bGwseT1lOzspe2lmKHkudGFnPT09NSl7aWYoaD09PW51bGwpe2g9eTt0cnl7bD15LnN0YXRlTm9kZSxmPyhpPWwuc3R5bGUsdHlwZW9mIGkuc2V0UHJvcGVydHk9PSJmdW5jdGlvbiI/aS5zZXRQcm9wZXJ0eSgiZGlzcGxheSIsIm5vbmUiLCJpbXBvcnRhbnQiKTppLmRpc3BsYXk9Im5vbmUiKToocz15LnN0YXRlTm9kZSxhPXkubWVtb2l6ZWRQcm9wcy5zdHlsZSxvPWEhPW51bGwmJmEuaGFzT3duUHJvcGVydHkoImRpc3BsYXkiKT9hLmRpc3BsYXk6bnVsbCxzLnN0eWxlLmRpc3BsYXk9anUoImRpc3BsYXkiLG8pKX1jYXRjaChrKXtaKGUsZS5yZXR1cm4sayl9fX1lbHNlIGlmKHkudGFnPT09Nil7aWYoaD09PW51bGwpdHJ5e3kuc3RhdGVOb2RlLm5vZGVWYWx1ZT1mPyIiOnkubWVtb2l6ZWRQcm9wc31jYXRjaChrKXtaKGUsZS5yZXR1cm4sayl9fWVsc2UgaWYoKHkudGFnIT09MjImJnkudGFnIT09MjN8fHkubWVtb2l6ZWRTdGF0ZT09PW51bGx8fHk9PT1lKSYmeS5jaGlsZCE9PW51bGwpe3kuY2hpbGQucmV0dXJuPXkseT15LmNoaWxkO2NvbnRpbnVlfWlmKHk9PT1lKWJyZWFrIGU7Zm9yKDt5LnNpYmxpbmc9PT1udWxsOyl7aWYoeS5yZXR1cm49PT1udWxsfHx5LnJldHVybj09PWUpYnJlYWsgZTtoPT09eSYmKGg9bnVsbCkseT15LnJldHVybn1oPT09eSYmKGg9bnVsbCkseS5zaWJsaW5nLnJldHVybj15LnJldHVybix5PXkuc2libGluZ319YnJlYWs7Y2FzZSAxOTpPZSh0LGUpLFVlKGUpLHImNCYmSHMoZSk7YnJlYWs7Y2FzZSAyMTpicmVhaztkZWZhdWx0Ok9lKHQsZSksVWUoZSl9fWZ1bmN0aW9uIFVlKGUpe3ZhciB0PWUuZmxhZ3M7aWYodCYyKXt0cnl7ZTp7Zm9yKHZhciBuPWUucmV0dXJuO24hPT1udWxsOyl7aWYoWGEobikpe3ZhciByPW47YnJlYWsgZX1uPW4ucmV0dXJufXRocm93IEVycm9yKHgoMTYwKSl9c3dpdGNoKHIudGFnKXtjYXNlIDU6dmFyIGw9ci5zdGF0ZU5vZGU7ci5mbGFncyYzMiYmKEFuKGwsIiIpLHIuZmxhZ3MmPS0zMyk7dmFyIGk9VnMoZSk7VWkoZSxpLGwpO2JyZWFrO2Nhc2UgMzpjYXNlIDQ6dmFyIG89ci5zdGF0ZU5vZGUuY29udGFpbmVySW5mbyxzPVZzKGUpO0FpKGUscyxvKTticmVhaztkZWZhdWx0OnRocm93IEVycm9yKHgoMTYxKSl9fWNhdGNoKGEpe1ooZSxlLnJldHVybixhKX1lLmZsYWdzJj0tM310JjQwOTYmJihlLmZsYWdzJj0tNDA5Nyl9ZnVuY3Rpb24gamYoZSx0LG4pe1Q9ZSxxYShlKX1mdW5jdGlvbiBxYShlLHQsbil7Zm9yKHZhciByPShlLm1vZGUmMSkhPT0wO1QhPT1udWxsOyl7dmFyIGw9VCxpPWwuY2hpbGQ7aWYobC50YWc9PT0yMiYmcil7dmFyIG89bC5tZW1vaXplZFN0YXRlIT09bnVsbHx8a3I7aWYoIW8pe3ZhciBzPWwuYWx0ZXJuYXRlLGE9cyE9PW51bGwmJnMubWVtb2l6ZWRTdGF0ZSE9PW51bGx8fGNlO3M9a3I7dmFyIGY9Y2U7aWYoa3I9bywoY2U9YSkmJiFmKWZvcihUPWw7VCE9PW51bGw7KW89VCxhPW8uY2hpbGQsby50YWc9PT0yMiYmby5tZW1vaXplZFN0YXRlIT09bnVsbD9RcyhsKTphIT09bnVsbD8oYS5yZXR1cm49byxUPWEpOlFzKGwpO2Zvcig7aSE9PW51bGw7KVQ9aSxxYShpKSxpPWkuc2libGluZztUPWwsa3I9cyxjZT1mfVdzKGUpfWVsc2UgbC5zdWJ0cmVlRmxhZ3MmODc3MiYmaSE9PW51bGw/KGkucmV0dXJuPWwsVD1pKTpXcyhlKX19ZnVuY3Rpb24gV3MoZSl7Zm9yKDtUIT09bnVsbDspe3ZhciB0PVQ7aWYodC5mbGFncyY4NzcyKXt2YXIgbj10LmFsdGVybmF0ZTt0cnl7aWYodC5mbGFncyY4NzcyKXN3aXRjaCh0LnRhZyl7Y2FzZSAwOmNhc2UgMTE6Y2FzZSAxNTpjZXx8dmwoNSx0KTticmVhaztjYXNlIDE6dmFyIHI9dC5zdGF0ZU5vZGU7aWYodC5mbGFncyY0JiYhY2UpaWYobj09PW51bGwpci5jb21wb25lbnREaWRNb3VudCgpO2Vsc2V7dmFyIGw9dC5lbGVtZW50VHlwZT09PXQudHlwZT9uLm1lbW9pemVkUHJvcHM6SWUodC50eXBlLG4ubWVtb2l6ZWRQcm9wcyk7ci5jb21wb25lbnREaWRVcGRhdGUobCxuLm1lbW9pemVkU3RhdGUsci5fX3JlYWN0SW50ZXJuYWxTbmFwc2hvdEJlZm9yZVVwZGF0ZSl9dmFyIGk9dC51cGRhdGVRdWV1ZTtpIT09bnVsbCYmUHModCxpLHIpO2JyZWFrO2Nhc2UgMzp2YXIgbz10LnVwZGF0ZVF1ZXVlO2lmKG8hPT1udWxsKXtpZihuPW51bGwsdC5jaGlsZCE9PW51bGwpc3dpdGNoKHQuY2hpbGQudGFnKXtjYXNlIDU6bj10LmNoaWxkLnN0YXRlTm9kZTticmVhaztjYXNlIDE6bj10LmNoaWxkLnN0YXRlTm9kZX1Qcyh0LG8sbil9YnJlYWs7Y2FzZSA1OnZhciBzPXQuc3RhdGVOb2RlO2lmKG49PT1udWxsJiZ0LmZsYWdzJjQpe249czt2YXIgYT10Lm1lbW9pemVkUHJvcHM7c3dpdGNoKHQudHlwZSl7Y2FzZSJidXR0b24iOmNhc2UiaW5wdXQiOmNhc2Uic2VsZWN0IjpjYXNlInRleHRhcmVhIjphLmF1dG9Gb2N1cyYmbi5mb2N1cygpO2JyZWFrO2Nhc2UiaW1nIjphLnNyYyYmKG4uc3JjPWEuc3JjKX19YnJlYWs7Y2FzZSA2OmJyZWFrO2Nhc2UgNDpicmVhaztjYXNlIDEyOmJyZWFrO2Nhc2UgMTM6aWYodC5tZW1vaXplZFN0YXRlPT09bnVsbCl7dmFyIGY9dC5hbHRlcm5hdGU7aWYoZiE9PW51bGwpe3ZhciBoPWYubWVtb2l6ZWRTdGF0ZTtpZihoIT09bnVsbCl7dmFyIHk9aC5kZWh5ZHJhdGVkO3khPT1udWxsJiZIbih5KX19fWJyZWFrO2Nhc2UgMTk6Y2FzZSAxNzpjYXNlIDIxOmNhc2UgMjI6Y2FzZSAyMzpjYXNlIDI1OmJyZWFrO2RlZmF1bHQ6dGhyb3cgRXJyb3IoeCgxNjMpKX1jZXx8dC5mbGFncyY1MTImJiRpKHQpfWNhdGNoKHYpe1oodCx0LnJldHVybix2KX19aWYodD09PWUpe1Q9bnVsbDticmVha31pZihuPXQuc2libGluZyxuIT09bnVsbCl7bi5yZXR1cm49dC5yZXR1cm4sVD1uO2JyZWFrfVQ9dC5yZXR1cm59fWZ1bmN0aW9uIEtzKGUpe2Zvcig7VCE9PW51bGw7KXt2YXIgdD1UO2lmKHQ9PT1lKXtUPW51bGw7YnJlYWt9dmFyIG49dC5zaWJsaW5nO2lmKG4hPT1udWxsKXtuLnJldHVybj10LnJldHVybixUPW47YnJlYWt9VD10LnJldHVybn19ZnVuY3Rpb24gUXMoZSl7Zm9yKDtUIT09bnVsbDspe3ZhciB0PVQ7dHJ5e3N3aXRjaCh0LnRhZyl7Y2FzZSAwOmNhc2UgMTE6Y2FzZSAxNTp2YXIgbj10LnJldHVybjt0cnl7dmwoNCx0KX1jYXRjaChhKXtaKHQsbixhKX1icmVhaztjYXNlIDE6dmFyIHI9dC5zdGF0ZU5vZGU7aWYodHlwZW9mIHIuY29tcG9uZW50RGlkTW91bnQ9PSJmdW5jdGlvbiIpe3ZhciBsPXQucmV0dXJuO3RyeXtyLmNvbXBvbmVudERpZE1vdW50KCl9Y2F0Y2goYSl7Wih0LGwsYSl9fXZhciBpPXQucmV0dXJuO3RyeXskaSh0KX1jYXRjaChhKXtaKHQsaSxhKX1icmVhaztjYXNlIDU6dmFyIG89dC5yZXR1cm47dHJ5eyRpKHQpfWNhdGNoKGEpe1oodCxvLGEpfX19Y2F0Y2goYSl7Wih0LHQucmV0dXJuLGEpfWlmKHQ9PT1lKXtUPW51bGw7YnJlYWt9dmFyIHM9dC5zaWJsaW5nO2lmKHMhPT1udWxsKXtzLnJldHVybj10LnJldHVybixUPXM7YnJlYWt9VD10LnJldHVybn19dmFyIE5mPU1hdGguY2VpbCxubD1udC5SZWFjdEN1cnJlbnREaXNwYXRjaGVyLExvPW50LlJlYWN0Q3VycmVudE93bmVyLFRlPW50LlJlYWN0Q3VycmVudEJhdGNoQ29uZmlnLEY9MCxyZT1udWxsLHE9bnVsbCxvZT0wLFNlPTAscXQ9U3QoMCksZWU9MCxlcj1udWxsLER0PTAseWw9MCxSbz0wLERuPW51bGwsdmU9bnVsbCxPbz0wLGZuPTEvMCxHZT1udWxsLHJsPSExLEJpPW51bGwsbXQ9bnVsbCxqcj0hMSxhdD1udWxsLGxsPTAsRm49MCxWaT1udWxsLElyPS0xLE1yPTA7ZnVuY3Rpb24gcGUoKXtyZXR1cm4gRiY2P0ooKTpJciE9PS0xP0lyOklyPUooKX1mdW5jdGlvbiB2dChlKXtyZXR1cm4gZS5tb2RlJjE/RiYyJiZvZSE9PTA/b2UmLW9lOnNmLnRyYW5zaXRpb24hPT1udWxsPyhNcj09PTAmJihNcj1EdSgpKSxNcik6KGU9QSxlIT09MHx8KGU9d2luZG93LmV2ZW50LGU9ZT09PXZvaWQgMD8xNjpIdShlLnR5cGUpKSxlKToxfWZ1bmN0aW9uICRlKGUsdCxuLHIpe2lmKDUwPEZuKXRocm93IEZuPTAsVmk9bnVsbCxFcnJvcih4KDE4NSkpO25yKGUsbixyKSwoIShGJjIpfHxlIT09cmUpJiYoZT09PXJlJiYoIShGJjIpJiYoeWx8PW4pLGVlPT09NCYmc3QoZSxvZSkpLHhlKGUsciksbj09PTEmJkY9PT0wJiYhKHQubW9kZSYxKSYmKGZuPUooKSs1MDAscGwmJmt0KCkpKX1mdW5jdGlvbiB4ZShlLHQpe3ZhciBuPWUuY2FsbGJhY2tOb2RlO29kKGUsdCk7dmFyIHI9QnIoZSxlPT09cmU/b2U6MCk7aWYocj09PTApbiE9PW51bGwmJnRzKG4pLGUuY2FsbGJhY2tOb2RlPW51bGwsZS5jYWxsYmFja1ByaW9yaXR5PTA7ZWxzZSBpZih0PXImLXIsZS5jYWxsYmFja1ByaW9yaXR5IT09dCl7aWYobiE9bnVsbCYmdHMobiksdD09PTEpZS50YWc9PT0wP29mKEdzLmJpbmQobnVsbCxlKSk6dWEoR3MuYmluZChudWxsLGUpKSx0ZihmdW5jdGlvbigpeyEoRiY2KSYma3QoKX0pLG49bnVsbDtlbHNle3N3aXRjaChGdShyKSl7Y2FzZSAxOm49bG87YnJlYWs7Y2FzZSA0Om49SXU7YnJlYWs7Y2FzZSAxNjpuPVVyO2JyZWFrO2Nhc2UgNTM2ODcwOTEyOm49TXU7YnJlYWs7ZGVmYXVsdDpuPVVyfW49b2MobixiYS5iaW5kKG51bGwsZSkpfWUuY2FsbGJhY2tQcmlvcml0eT10LGUuY2FsbGJhY2tOb2RlPW59fWZ1bmN0aW9uIGJhKGUsdCl7aWYoSXI9LTEsTXI9MCxGJjYpdGhyb3cgRXJyb3IoeCgzMjcpKTt2YXIgbj1lLmNhbGxiYWNrTm9kZTtpZihsbigpJiZlLmNhbGxiYWNrTm9kZSE9PW4pcmV0dXJuIG51bGw7dmFyIHI9QnIoZSxlPT09cmU/b2U6MCk7aWYocj09PTApcmV0dXJuIG51bGw7aWYociYzMHx8ciZlLmV4cGlyZWRMYW5lc3x8dCl0PWlsKGUscik7ZWxzZXt0PXI7dmFyIGw9RjtGfD0yO3ZhciBpPXRjKCk7KHJlIT09ZXx8b2UhPT10KSYmKEdlPW51bGwsZm49SigpKzUwMCxMdChlLHQpKTtkbyB0cnl7X2YoKTticmVha31jYXRjaChzKXtlYyhlLHMpfXdoaWxlKCEwKTtnbygpLG5sLmN1cnJlbnQ9aSxGPWwscSE9PW51bGw/dD0wOihyZT1udWxsLG9lPTAsdD1lZSl9aWYodCE9PTApe2lmKHQ9PT0yJiYobD1taShlKSxsIT09MCYmKHI9bCx0PUhpKGUsbCkpKSx0PT09MSl0aHJvdyBuPWVyLEx0KGUsMCksc3QoZSxyKSx4ZShlLEooKSksbjtpZih0PT09NilzdChlLHIpO2Vsc2V7aWYobD1lLmN1cnJlbnQuYWx0ZXJuYXRlLCEociYzMCkmJiFFZihsKSYmKHQ9aWwoZSxyKSx0PT09MiYmKGk9bWkoZSksaSE9PTAmJihyPWksdD1IaShlLGkpKSksdD09PTEpKXRocm93IG49ZXIsTHQoZSwwKSxzdChlLHIpLHhlKGUsSigpKSxuO3N3aXRjaChlLmZpbmlzaGVkV29yaz1sLGUuZmluaXNoZWRMYW5lcz1yLHQpe2Nhc2UgMDpjYXNlIDE6dGhyb3cgRXJyb3IoeCgzNDUpKTtjYXNlIDI6X3QoZSx2ZSxHZSk7YnJlYWs7Y2FzZSAzOmlmKHN0KGUsciksKHImMTMwMDIzNDI0KT09PXImJih0PU9vKzUwMC1KKCksMTA8dCkpe2lmKEJyKGUsMCkhPT0wKWJyZWFrO2lmKGw9ZS5zdXNwZW5kZWRMYW5lcywobCZyKSE9PXIpe3BlKCksZS5waW5nZWRMYW5lc3w9ZS5zdXNwZW5kZWRMYW5lcyZsO2JyZWFrfWUudGltZW91dEhhbmRsZT1qaShfdC5iaW5kKG51bGwsZSx2ZSxHZSksdCk7YnJlYWt9X3QoZSx2ZSxHZSk7YnJlYWs7Y2FzZSA0OmlmKHN0KGUsciksKHImNDE5NDI0MCk9PT1yKWJyZWFrO2Zvcih0PWUuZXZlbnRUaW1lcyxsPS0xOzA8cjspe3ZhciBvPTMxLUZlKHIpO2k9MTw8byxvPXRbb10sbz5sJiYobD1vKSxyJj1+aX1pZihyPWwscj1KKCktcixyPSgxMjA+cj8xMjA6NDgwPnI/NDgwOjEwODA+cj8xMDgwOjE5MjA+cj8xOTIwOjNlMz5yPzNlMzo0MzIwPnI/NDMyMDoxOTYwKk5mKHIvMTk2MCkpLXIsMTA8cil7ZS50aW1lb3V0SGFuZGxlPWppKF90LmJpbmQobnVsbCxlLHZlLEdlKSxyKTticmVha31fdChlLHZlLEdlKTticmVhaztjYXNlIDU6X3QoZSx2ZSxHZSk7YnJlYWs7ZGVmYXVsdDp0aHJvdyBFcnJvcih4KDMyOSkpfX19cmV0dXJuIHhlKGUsSigpKSxlLmNhbGxiYWNrTm9kZT09PW4/YmEuYmluZChudWxsLGUpOm51bGx9ZnVuY3Rpb24gSGkoZSx0KXt2YXIgbj1EbjtyZXR1cm4gZS5jdXJyZW50Lm1lbW9pemVkU3RhdGUuaXNEZWh5ZHJhdGVkJiYoTHQoZSx0KS5mbGFnc3w9MjU2KSxlPWlsKGUsdCksZSE9PTImJih0PXZlLHZlPW4sdCE9PW51bGwmJldpKHQpKSxlfWZ1bmN0aW9uIFdpKGUpe3ZlPT09bnVsbD92ZT1lOnZlLnB1c2guYXBwbHkodmUsZSl9ZnVuY3Rpb24gRWYoZSl7Zm9yKHZhciB0PWU7Oyl7aWYodC5mbGFncyYxNjM4NCl7dmFyIG49dC51cGRhdGVRdWV1ZTtpZihuIT09bnVsbCYmKG49bi5zdG9yZXMsbiE9PW51bGwpKWZvcih2YXIgcj0wO3I8bi5sZW5ndGg7cisrKXt2YXIgbD1uW3JdLGk9bC5nZXRTbmFwc2hvdDtsPWwudmFsdWU7dHJ5e2lmKCFBZShpKCksbCkpcmV0dXJuITF9Y2F0Y2h7cmV0dXJuITF9fX1pZihuPXQuY2hpbGQsdC5zdWJ0cmVlRmxhZ3MmMTYzODQmJm4hPT1udWxsKW4ucmV0dXJuPXQsdD1uO2Vsc2V7aWYodD09PWUpYnJlYWs7Zm9yKDt0LnNpYmxpbmc9PT1udWxsOyl7aWYodC5yZXR1cm49PT1udWxsfHx0LnJldHVybj09PWUpcmV0dXJuITA7dD10LnJldHVybn10LnNpYmxpbmcucmV0dXJuPXQucmV0dXJuLHQ9dC5zaWJsaW5nfX1yZXR1cm4hMH1mdW5jdGlvbiBzdChlLHQpe2Zvcih0Jj1+Um8sdCY9fnlsLGUuc3VzcGVuZGVkTGFuZXN8PXQsZS5waW5nZWRMYW5lcyY9fnQsZT1lLmV4cGlyYXRpb25UaW1lczswPHQ7KXt2YXIgbj0zMS1GZSh0KSxyPTE8PG47ZVtuXT0tMSx0Jj1+cn19ZnVuY3Rpb24gR3MoZSl7aWYoRiY2KXRocm93IEVycm9yKHgoMzI3KSk7bG4oKTt2YXIgdD1CcihlLDApO2lmKCEodCYxKSlyZXR1cm4geGUoZSxKKCkpLG51bGw7dmFyIG49aWwoZSx0KTtpZihlLnRhZyE9PTAmJm49PT0yKXt2YXIgcj1taShlKTtyIT09MCYmKHQ9cixuPUhpKGUscikpfWlmKG49PT0xKXRocm93IG49ZXIsTHQoZSwwKSxzdChlLHQpLHhlKGUsSigpKSxuO2lmKG49PT02KXRocm93IEVycm9yKHgoMzQ1KSk7cmV0dXJuIGUuZmluaXNoZWRXb3JrPWUuY3VycmVudC5hbHRlcm5hdGUsZS5maW5pc2hlZExhbmVzPXQsX3QoZSx2ZSxHZSkseGUoZSxKKCkpLG51bGx9ZnVuY3Rpb24gSW8oZSx0KXt2YXIgbj1GO0Z8PTE7dHJ5e3JldHVybiBlKHQpfWZpbmFsbHl7Rj1uLEY9PT0wJiYoZm49SigpKzUwMCxwbCYma3QoKSl9fWZ1bmN0aW9uIEZ0KGUpe2F0IT09bnVsbCYmYXQudGFnPT09MCYmIShGJjYpJiZsbigpO3ZhciB0PUY7Rnw9MTt2YXIgbj1UZS50cmFuc2l0aW9uLHI9QTt0cnl7aWYoVGUudHJhbnNpdGlvbj1udWxsLEE9MSxlKXJldHVybiBlKCl9ZmluYWxseXtBPXIsVGUudHJhbnNpdGlvbj1uLEY9dCwhKEYmNikmJmt0KCl9fWZ1bmN0aW9uIE1vKCl7U2U9cXQuY3VycmVudCxXKHF0KX1mdW5jdGlvbiBMdChlLHQpe2UuZmluaXNoZWRXb3JrPW51bGwsZS5maW5pc2hlZExhbmVzPTA7dmFyIG49ZS50aW1lb3V0SGFuZGxlO2lmKG4hPT0tMSYmKGUudGltZW91dEhhbmRsZT0tMSxlZihuKSkscSE9PW51bGwpZm9yKG49cS5yZXR1cm47biE9PW51bGw7KXt2YXIgcj1uO3N3aXRjaChtbyhyKSxyLnRhZyl7Y2FzZSAxOnI9ci50eXBlLmNoaWxkQ29udGV4dFR5cGVzLHIhPW51bGwmJlFyKCk7YnJlYWs7Y2FzZSAzOmNuKCksVyhnZSksVyhkZSksTm8oKTticmVhaztjYXNlIDU6am8ocik7YnJlYWs7Y2FzZSA0OmNuKCk7YnJlYWs7Y2FzZSAxMzpXKFEpO2JyZWFrO2Nhc2UgMTk6VyhRKTticmVhaztjYXNlIDEwOndvKHIudHlwZS5fY29udGV4dCk7YnJlYWs7Y2FzZSAyMjpjYXNlIDIzOk1vKCl9bj1uLnJldHVybn1pZihyZT1lLHE9ZT15dChlLmN1cnJlbnQsbnVsbCksb2U9U2U9dCxlZT0wLGVyPW51bGwsUm89eWw9RHQ9MCx2ZT1Ebj1udWxsLHp0IT09bnVsbCl7Zm9yKHQ9MDt0PHp0Lmxlbmd0aDt0KyspaWYobj16dFt0XSxyPW4uaW50ZXJsZWF2ZWQsciE9PW51bGwpe24uaW50ZXJsZWF2ZWQ9bnVsbDt2YXIgbD1yLm5leHQsaT1uLnBlbmRpbmc7aWYoaSE9PW51bGwpe3ZhciBvPWkubmV4dDtpLm5leHQ9bCxyLm5leHQ9b31uLnBlbmRpbmc9cn16dD1udWxsfXJldHVybiBlfWZ1bmN0aW9uIGVjKGUsdCl7ZG97dmFyIG49cTt0cnl7aWYoZ28oKSxMci5jdXJyZW50PXRsLGVsKXtmb3IodmFyIHI9Ry5tZW1vaXplZFN0YXRlO3IhPT1udWxsOyl7dmFyIGw9ci5xdWV1ZTtsIT09bnVsbCYmKGwucGVuZGluZz1udWxsKSxyPXIubmV4dH1lbD0hMX1pZihNdD0wLG5lPWI9Rz1udWxsLEluPSExLEpuPTAsTG8uY3VycmVudD1udWxsLG49PT1udWxsfHxuLnJldHVybj09PW51bGwpe2VlPTEsZXI9dCxxPW51bGw7YnJlYWt9ZTp7dmFyIGk9ZSxvPW4ucmV0dXJuLHM9bixhPXQ7aWYodD1vZSxzLmZsYWdzfD0zMjc2OCxhIT09bnVsbCYmdHlwZW9mIGE9PSJvYmplY3QiJiZ0eXBlb2YgYS50aGVuPT0iZnVuY3Rpb24iKXt2YXIgZj1hLGg9cyx5PWgudGFnO2lmKCEoaC5tb2RlJjEpJiYoeT09PTB8fHk9PT0xMXx8eT09PTE1KSl7dmFyIHY9aC5hbHRlcm5hdGU7dj8oaC51cGRhdGVRdWV1ZT12LnVwZGF0ZVF1ZXVlLGgubWVtb2l6ZWRTdGF0ZT12Lm1lbW9pemVkU3RhdGUsaC5sYW5lcz12LmxhbmVzKTooaC51cGRhdGVRdWV1ZT1udWxsLGgubWVtb2l6ZWRTdGF0ZT1udWxsKX12YXIgdz1JcyhvKTtpZih3IT09bnVsbCl7dy5mbGFncyY9LTI1NyxNcyh3LG8scyxpLHQpLHcubW9kZSYxJiZPcyhpLGYsdCksdD13LGE9Zjt2YXIgUz10LnVwZGF0ZVF1ZXVlO2lmKFM9PT1udWxsKXt2YXIgaz1uZXcgU2V0O2suYWRkKGEpLHQudXBkYXRlUXVldWU9a31lbHNlIFMuYWRkKGEpO2JyZWFrIGV9ZWxzZXtpZighKHQmMSkpe09zKGksZix0KSxEbygpO2JyZWFrIGV9YT1FcnJvcih4KDQyNikpfX1lbHNlIGlmKEsmJnMubW9kZSYxKXt2YXIgUj1JcyhvKTtpZihSIT09bnVsbCl7IShSLmZsYWdzJjY1NTM2KSYmKFIuZmxhZ3N8PTI1NiksTXMoUixvLHMsaSx0KSx2byhkbihhLHMpKTticmVhayBlfX1pPWE9ZG4oYSxzKSxlZSE9PTQmJihlZT0yKSxEbj09PW51bGw/RG49W2ldOkRuLnB1c2goaSksaT1vO2Rve3N3aXRjaChpLnRhZyl7Y2FzZSAzOmkuZmxhZ3N8PTY1NTM2LHQmPS10LGkubGFuZXN8PXQ7dmFyIGQ9RmEoaSxhLHQpO19zKGksZCk7YnJlYWsgZTtjYXNlIDE6cz1hO3ZhciBjPWkudHlwZSxwPWkuc3RhdGVOb2RlO2lmKCEoaS5mbGFncyYxMjgpJiYodHlwZW9mIGMuZ2V0RGVyaXZlZFN0YXRlRnJvbUVycm9yPT0iZnVuY3Rpb24ifHxwIT09bnVsbCYmdHlwZW9mIHAuY29tcG9uZW50RGlkQ2F0Y2g9PSJmdW5jdGlvbiImJihtdD09PW51bGx8fCFtdC5oYXMocCkpKSl7aS5mbGFnc3w9NjU1MzYsdCY9LXQsaS5sYW5lc3w9dDt2YXIgZz0kYShpLHMsdCk7X3MoaSxnKTticmVhayBlfX1pPWkucmV0dXJufXdoaWxlKGkhPT1udWxsKX1yYyhuKX1jYXRjaChFKXt0PUUscT09PW4mJm4hPT1udWxsJiYocT1uPW4ucmV0dXJuKTtjb250aW51ZX1icmVha313aGlsZSghMCl9ZnVuY3Rpb24gdGMoKXt2YXIgZT1ubC5jdXJyZW50O3JldHVybiBubC5jdXJyZW50PXRsLGU9PT1udWxsP3RsOmV9ZnVuY3Rpb24gRG8oKXsoZWU9PT0wfHxlZT09PTN8fGVlPT09MikmJihlZT00KSxyZT09PW51bGx8fCEoRHQmMjY4NDM1NDU1KSYmISh5bCYyNjg0MzU0NTUpfHxzdChyZSxvZSl9ZnVuY3Rpb24gaWwoZSx0KXt2YXIgbj1GO0Z8PTI7dmFyIHI9dGMoKTsocmUhPT1lfHxvZSE9PXQpJiYoR2U9bnVsbCxMdChlLHQpKTtkbyB0cnl7Q2YoKTticmVha31jYXRjaChsKXtlYyhlLGwpfXdoaWxlKCEwKTtpZihnbygpLEY9bixubC5jdXJyZW50PXIscSE9PW51bGwpdGhyb3cgRXJyb3IoeCgyNjEpKTtyZXR1cm4gcmU9bnVsbCxvZT0wLGVlfWZ1bmN0aW9uIENmKCl7Zm9yKDtxIT09bnVsbDspbmMocSl9ZnVuY3Rpb24gX2YoKXtmb3IoO3EhPT1udWxsJiYhSmMoKTspbmMocSl9ZnVuY3Rpb24gbmMoZSl7dmFyIHQ9aWMoZS5hbHRlcm5hdGUsZSxTZSk7ZS5tZW1vaXplZFByb3BzPWUucGVuZGluZ1Byb3BzLHQ9PT1udWxsP3JjKGUpOnE9dCxMby5jdXJyZW50PW51bGx9ZnVuY3Rpb24gcmMoZSl7dmFyIHQ9ZTtkb3t2YXIgbj10LmFsdGVybmF0ZTtpZihlPXQucmV0dXJuLHQuZmxhZ3MmMzI3Njgpe2lmKG49eGYobix0KSxuIT09bnVsbCl7bi5mbGFncyY9MzI3NjcscT1uO3JldHVybn1pZihlIT09bnVsbCllLmZsYWdzfD0zMjc2OCxlLnN1YnRyZWVGbGFncz0wLGUuZGVsZXRpb25zPW51bGw7ZWxzZXtlZT02LHE9bnVsbDtyZXR1cm59fWVsc2UgaWYobj13ZihuLHQsU2UpLG4hPT1udWxsKXtxPW47cmV0dXJufWlmKHQ9dC5zaWJsaW5nLHQhPT1udWxsKXtxPXQ7cmV0dXJufXE9dD1lfXdoaWxlKHQhPT1udWxsKTtlZT09PTAmJihlZT01KX1mdW5jdGlvbiBfdChlLHQsbil7dmFyIHI9QSxsPVRlLnRyYW5zaXRpb247dHJ5e1RlLnRyYW5zaXRpb249bnVsbCxBPTEsUGYoZSx0LG4scil9ZmluYWxseXtUZS50cmFuc2l0aW9uPWwsQT1yfXJldHVybiBudWxsfWZ1bmN0aW9uIFBmKGUsdCxuLHIpe2RvIGxuKCk7d2hpbGUoYXQhPT1udWxsKTtpZihGJjYpdGhyb3cgRXJyb3IoeCgzMjcpKTtuPWUuZmluaXNoZWRXb3JrO3ZhciBsPWUuZmluaXNoZWRMYW5lcztpZihuPT09bnVsbClyZXR1cm4gbnVsbDtpZihlLmZpbmlzaGVkV29yaz1udWxsLGUuZmluaXNoZWRMYW5lcz0wLG49PT1lLmN1cnJlbnQpdGhyb3cgRXJyb3IoeCgxNzcpKTtlLmNhbGxiYWNrTm9kZT1udWxsLGUuY2FsbGJhY2tQcmlvcml0eT0wO3ZhciBpPW4ubGFuZXN8bi5jaGlsZExhbmVzO2lmKHNkKGUsaSksZT09PXJlJiYocT1yZT1udWxsLG9lPTApLCEobi5zdWJ0cmVlRmxhZ3MmMjA2NCkmJiEobi5mbGFncyYyMDY0KXx8anJ8fChqcj0hMCxvYyhVcixmdW5jdGlvbigpe3JldHVybiBsbigpLG51bGx9KSksaT0obi5mbGFncyYxNTk5MCkhPT0wLG4uc3VidHJlZUZsYWdzJjE1OTkwfHxpKXtpPVRlLnRyYW5zaXRpb24sVGUudHJhbnNpdGlvbj1udWxsO3ZhciBvPUE7QT0xO3ZhciBzPUY7Rnw9NCxMby5jdXJyZW50PW51bGwsa2YoZSxuKSxKYShuLGUpLEdkKFNpKSxWcj0hIXhpLFNpPXhpPW51bGwsZS5jdXJyZW50PW4samYobikscWMoKSxGPXMsQT1vLFRlLnRyYW5zaXRpb249aX1lbHNlIGUuY3VycmVudD1uO2lmKGpyJiYoanI9ITEsYXQ9ZSxsbD1sKSxpPWUucGVuZGluZ0xhbmVzLGk9PT0wJiYobXQ9bnVsbCksdGQobi5zdGF0ZU5vZGUpLHhlKGUsSigpKSx0IT09bnVsbClmb3Iocj1lLm9uUmVjb3ZlcmFibGVFcnJvcixuPTA7bjx0Lmxlbmd0aDtuKyspbD10W25dLHIobC52YWx1ZSx7Y29tcG9uZW50U3RhY2s6bC5zdGFjayxkaWdlc3Q6bC5kaWdlc3R9KTtpZihybCl0aHJvdyBybD0hMSxlPUJpLEJpPW51bGwsZTtyZXR1cm4gbGwmMSYmZS50YWchPT0wJiZsbigpLGk9ZS5wZW5kaW5nTGFuZXMsaSYxP2U9PT1WaT9GbisrOihGbj0wLFZpPWUpOkZuPTAsa3QoKSxudWxsfWZ1bmN0aW9uIGxuKCl7aWYoYXQhPT1udWxsKXt2YXIgZT1GdShsbCksdD1UZS50cmFuc2l0aW9uLG49QTt0cnl7aWYoVGUudHJhbnNpdGlvbj1udWxsLEE9MTY+ZT8xNjplLGF0PT09bnVsbCl2YXIgcj0hMTtlbHNle2lmKGU9YXQsYXQ9bnVsbCxsbD0wLEYmNil0aHJvdyBFcnJvcih4KDMzMSkpO3ZhciBsPUY7Zm9yKEZ8PTQsVD1lLmN1cnJlbnQ7VCE9PW51bGw7KXt2YXIgaT1ULG89aS5jaGlsZDtpZihULmZsYWdzJjE2KXt2YXIgcz1pLmRlbGV0aW9ucztpZihzIT09bnVsbCl7Zm9yKHZhciBhPTA7YTxzLmxlbmd0aDthKyspe3ZhciBmPXNbYV07Zm9yKFQ9ZjtUIT09bnVsbDspe3ZhciBoPVQ7c3dpdGNoKGgudGFnKXtjYXNlIDA6Y2FzZSAxMTpjYXNlIDE1Ok1uKDgsaCxpKX12YXIgeT1oLmNoaWxkO2lmKHkhPT1udWxsKXkucmV0dXJuPWgsVD15O2Vsc2UgZm9yKDtUIT09bnVsbDspe2g9VDt2YXIgdj1oLnNpYmxpbmcsdz1oLnJldHVybjtpZihZYShoKSxoPT09Zil7VD1udWxsO2JyZWFrfWlmKHYhPT1udWxsKXt2LnJldHVybj13LFQ9djticmVha31UPXd9fX12YXIgUz1pLmFsdGVybmF0ZTtpZihTIT09bnVsbCl7dmFyIGs9Uy5jaGlsZDtpZihrIT09bnVsbCl7Uy5jaGlsZD1udWxsO2Rve3ZhciBSPWsuc2libGluZztrLnNpYmxpbmc9bnVsbCxrPVJ9d2hpbGUoayE9PW51bGwpfX1UPWl9fWlmKGkuc3VidHJlZUZsYWdzJjIwNjQmJm8hPT1udWxsKW8ucmV0dXJuPWksVD1vO2Vsc2UgZTpmb3IoO1QhPT1udWxsOyl7aWYoaT1ULGkuZmxhZ3MmMjA0OClzd2l0Y2goaS50YWcpe2Nhc2UgMDpjYXNlIDExOmNhc2UgMTU6TW4oOSxpLGkucmV0dXJuKX12YXIgZD1pLnNpYmxpbmc7aWYoZCE9PW51bGwpe2QucmV0dXJuPWkucmV0dXJuLFQ9ZDticmVhayBlfVQ9aS5yZXR1cm59fXZhciBjPWUuY3VycmVudDtmb3IoVD1jO1QhPT1udWxsOyl7bz1UO3ZhciBwPW8uY2hpbGQ7aWYoby5zdWJ0cmVlRmxhZ3MmMjA2NCYmcCE9PW51bGwpcC5yZXR1cm49byxUPXA7ZWxzZSBlOmZvcihvPWM7VCE9PW51bGw7KXtpZihzPVQscy5mbGFncyYyMDQ4KXRyeXtzd2l0Y2gocy50YWcpe2Nhc2UgMDpjYXNlIDExOmNhc2UgMTU6dmwoOSxzKX19Y2F0Y2goRSl7WihzLHMucmV0dXJuLEUpfWlmKHM9PT1vKXtUPW51bGw7YnJlYWsgZX12YXIgZz1zLnNpYmxpbmc7aWYoZyE9PW51bGwpe2cucmV0dXJuPXMucmV0dXJuLFQ9ZzticmVhayBlfVQ9cy5yZXR1cm59fWlmKEY9bCxrdCgpLEhlJiZ0eXBlb2YgSGUub25Qb3N0Q29tbWl0RmliZXJSb290PT0iZnVuY3Rpb24iKXRyeXtIZS5vblBvc3RDb21taXRGaWJlclJvb3QodWwsZSl9Y2F0Y2h7fXI9ITB9cmV0dXJuIHJ9ZmluYWxseXtBPW4sVGUudHJhbnNpdGlvbj10fX1yZXR1cm4hMX1mdW5jdGlvbiBZcyhlLHQsbil7dD1kbihuLHQpLHQ9RmEoZSx0LDEpLGU9aHQoZSx0LDEpLHQ9cGUoKSxlIT09bnVsbCYmKG5yKGUsMSx0KSx4ZShlLHQpKX1mdW5jdGlvbiBaKGUsdCxuKXtpZihlLnRhZz09PTMpWXMoZSxlLG4pO2Vsc2UgZm9yKDt0IT09bnVsbDspe2lmKHQudGFnPT09Myl7WXModCxlLG4pO2JyZWFrfWVsc2UgaWYodC50YWc9PT0xKXt2YXIgcj10LnN0YXRlTm9kZTtpZih0eXBlb2YgdC50eXBlLmdldERlcml2ZWRTdGF0ZUZyb21FcnJvcj09ImZ1bmN0aW9uInx8dHlwZW9mIHIuY29tcG9uZW50RGlkQ2F0Y2g9PSJmdW5jdGlvbiImJihtdD09PW51bGx8fCFtdC5oYXMocikpKXtlPWRuKG4sZSksZT0kYSh0LGUsMSksdD1odCh0LGUsMSksZT1wZSgpLHQhPT1udWxsJiYobnIodCwxLGUpLHhlKHQsZSkpO2JyZWFrfX10PXQucmV0dXJufX1mdW5jdGlvbiB6ZihlLHQsbil7dmFyIHI9ZS5waW5nQ2FjaGU7ciE9PW51bGwmJnIuZGVsZXRlKHQpLHQ9cGUoKSxlLnBpbmdlZExhbmVzfD1lLnN1c3BlbmRlZExhbmVzJm4scmU9PT1lJiYob2Umbik9PT1uJiYoZWU9PT00fHxlZT09PTMmJihvZSYxMzAwMjM0MjQpPT09b2UmJjUwMD5KKCktT28/THQoZSwwKTpSb3w9bikseGUoZSx0KX1mdW5jdGlvbiBsYyhlLHQpe3Q9PT0wJiYoZS5tb2RlJjE/KHQ9cHIscHI8PD0xLCEocHImMTMwMDIzNDI0KSYmKHByPTQxOTQzMDQpKTp0PTEpO3ZhciBuPXBlKCk7ZT1ldChlLHQpLGUhPT1udWxsJiYobnIoZSx0LG4pLHhlKGUsbikpfWZ1bmN0aW9uIFRmKGUpe3ZhciB0PWUubWVtb2l6ZWRTdGF0ZSxuPTA7dCE9PW51bGwmJihuPXQucmV0cnlMYW5lKSxsYyhlLG4pfWZ1bmN0aW9uIExmKGUsdCl7dmFyIG49MDtzd2l0Y2goZS50YWcpe2Nhc2UgMTM6dmFyIHI9ZS5zdGF0ZU5vZGUsbD1lLm1lbW9pemVkU3RhdGU7bCE9PW51bGwmJihuPWwucmV0cnlMYW5lKTticmVhaztjYXNlIDE5OnI9ZS5zdGF0ZU5vZGU7YnJlYWs7ZGVmYXVsdDp0aHJvdyBFcnJvcih4KDMxNCkpfXIhPT1udWxsJiZyLmRlbGV0ZSh0KSxsYyhlLG4pfXZhciBpYztpYz1mdW5jdGlvbihlLHQsbil7aWYoZSE9PW51bGwpaWYoZS5tZW1vaXplZFByb3BzIT09dC5wZW5kaW5nUHJvcHN8fGdlLmN1cnJlbnQpeWU9ITA7ZWxzZXtpZighKGUubGFuZXMmbikmJiEodC5mbGFncyYxMjgpKXJldHVybiB5ZT0hMSxnZihlLHQsbik7eWU9ISEoZS5mbGFncyYxMzEwNzIpfWVsc2UgeWU9ITEsSyYmdC5mbGFncyYxMDQ4NTc2JiZhYSh0LFhyLHQuaW5kZXgpO3N3aXRjaCh0LmxhbmVzPTAsdC50YWcpe2Nhc2UgMjp2YXIgcj10LnR5cGU7T3IoZSx0KSxlPXQucGVuZGluZ1Byb3BzO3ZhciBsPXNuKHQsZGUuY3VycmVudCk7cm4odCxuKSxsPUNvKG51bGwsdCxyLGUsbCxuKTt2YXIgaT1fbygpO3JldHVybiB0LmZsYWdzfD0xLHR5cGVvZiBsPT0ib2JqZWN0IiYmbCE9PW51bGwmJnR5cGVvZiBsLnJlbmRlcj09ImZ1bmN0aW9uIiYmbC4kJHR5cGVvZj09PXZvaWQgMD8odC50YWc9MSx0Lm1lbW9pemVkU3RhdGU9bnVsbCx0LnVwZGF0ZVF1ZXVlPW51bGwsd2Uocik/KGk9ITAsR3IodCkpOmk9ITEsdC5tZW1vaXplZFN0YXRlPWwuc3RhdGUhPT1udWxsJiZsLnN0YXRlIT09dm9pZCAwP2wuc3RhdGU6bnVsbCxTbyh0KSxsLnVwZGF0ZXI9bWwsdC5zdGF0ZU5vZGU9bCxsLl9yZWFjdEludGVybmFscz10LFRpKHQscixlLG4pLHQ9T2kobnVsbCx0LHIsITAsaSxuKSk6KHQudGFnPTAsSyYmaSYmaG8odCksZmUobnVsbCx0LGwsbiksdD10LmNoaWxkKSx0O2Nhc2UgMTY6cj10LmVsZW1lbnRUeXBlO2U6e3N3aXRjaChPcihlLHQpLGU9dC5wZW5kaW5nUHJvcHMsbD1yLl9pbml0LHI9bChyLl9wYXlsb2FkKSx0LnR5cGU9cixsPXQudGFnPU9mKHIpLGU9SWUocixlKSxsKXtjYXNlIDA6dD1SaShudWxsLHQscixlLG4pO2JyZWFrIGU7Y2FzZSAxOnQ9JHMobnVsbCx0LHIsZSxuKTticmVhayBlO2Nhc2UgMTE6dD1EcyhudWxsLHQscixlLG4pO2JyZWFrIGU7Y2FzZSAxNDp0PUZzKG51bGwsdCxyLEllKHIudHlwZSxlKSxuKTticmVhayBlfXRocm93IEVycm9yKHgoMzA2LHIsIiIpKX1yZXR1cm4gdDtjYXNlIDA6cmV0dXJuIHI9dC50eXBlLGw9dC5wZW5kaW5nUHJvcHMsbD10LmVsZW1lbnRUeXBlPT09cj9sOkllKHIsbCksUmkoZSx0LHIsbCxuKTtjYXNlIDE6cmV0dXJuIHI9dC50eXBlLGw9dC5wZW5kaW5nUHJvcHMsbD10LmVsZW1lbnRUeXBlPT09cj9sOkllKHIsbCksJHMoZSx0LHIsbCxuKTtjYXNlIDM6ZTp7aWYoVmEodCksZT09PW51bGwpdGhyb3cgRXJyb3IoeCgzODcpKTtyPXQucGVuZGluZ1Byb3BzLGk9dC5tZW1vaXplZFN0YXRlLGw9aS5lbGVtZW50LG1hKGUsdCkscXIodCxyLG51bGwsbik7dmFyIG89dC5tZW1vaXplZFN0YXRlO2lmKHI9by5lbGVtZW50LGkuaXNEZWh5ZHJhdGVkKWlmKGk9e2VsZW1lbnQ6cixpc0RlaHlkcmF0ZWQ6ITEsY2FjaGU6by5jYWNoZSxwZW5kaW5nU3VzcGVuc2VCb3VuZGFyaWVzOm8ucGVuZGluZ1N1c3BlbnNlQm91bmRhcmllcyx0cmFuc2l0aW9uczpvLnRyYW5zaXRpb25zfSx0LnVwZGF0ZVF1ZXVlLmJhc2VTdGF0ZT1pLHQubWVtb2l6ZWRTdGF0ZT1pLHQuZmxhZ3MmMjU2KXtsPWRuKEVycm9yKHgoNDIzKSksdCksdD1BcyhlLHQscixuLGwpO2JyZWFrIGV9ZWxzZSBpZihyIT09bCl7bD1kbihFcnJvcih4KDQyNCkpLHQpLHQ9QXMoZSx0LHIsbixsKTticmVhayBlfWVsc2UgZm9yKGtlPXB0KHQuc3RhdGVOb2RlLmNvbnRhaW5lckluZm8uZmlyc3RDaGlsZCksamU9dCxLPSEwLERlPW51bGwsbj1wYSh0LG51bGwscixuKSx0LmNoaWxkPW47bjspbi5mbGFncz1uLmZsYWdzJi0zfDQwOTYsbj1uLnNpYmxpbmc7ZWxzZXtpZih1bigpLHI9PT1sKXt0PXR0KGUsdCxuKTticmVhayBlfWZlKGUsdCxyLG4pfXQ9dC5jaGlsZH1yZXR1cm4gdDtjYXNlIDU6cmV0dXJuIHZhKHQpLGU9PT1udWxsJiZfaSh0KSxyPXQudHlwZSxsPXQucGVuZGluZ1Byb3BzLGk9ZSE9PW51bGw/ZS5tZW1vaXplZFByb3BzOm51bGwsbz1sLmNoaWxkcmVuLGtpKHIsbCk/bz1udWxsOmkhPT1udWxsJiZraShyLGkpJiYodC5mbGFnc3w9MzIpLEJhKGUsdCksZmUoZSx0LG8sbiksdC5jaGlsZDtjYXNlIDY6cmV0dXJuIGU9PT1udWxsJiZfaSh0KSxudWxsO2Nhc2UgMTM6cmV0dXJuIEhhKGUsdCxuKTtjYXNlIDQ6cmV0dXJuIGtvKHQsdC5zdGF0ZU5vZGUuY29udGFpbmVySW5mbykscj10LnBlbmRpbmdQcm9wcyxlPT09bnVsbD90LmNoaWxkPWFuKHQsbnVsbCxyLG4pOmZlKGUsdCxyLG4pLHQuY2hpbGQ7Y2FzZSAxMTpyZXR1cm4gcj10LnR5cGUsbD10LnBlbmRpbmdQcm9wcyxsPXQuZWxlbWVudFR5cGU9PT1yP2w6SWUocixsKSxEcyhlLHQscixsLG4pO2Nhc2UgNzpyZXR1cm4gZmUoZSx0LHQucGVuZGluZ1Byb3BzLG4pLHQuY2hpbGQ7Y2FzZSA4OnJldHVybiBmZShlLHQsdC5wZW5kaW5nUHJvcHMuY2hpbGRyZW4sbiksdC5jaGlsZDtjYXNlIDEyOnJldHVybiBmZShlLHQsdC5wZW5kaW5nUHJvcHMuY2hpbGRyZW4sbiksdC5jaGlsZDtjYXNlIDEwOmU6e2lmKHI9dC50eXBlLl9jb250ZXh0LGw9dC5wZW5kaW5nUHJvcHMsaT10Lm1lbW9pemVkUHJvcHMsbz1sLnZhbHVlLEIoWnIsci5fY3VycmVudFZhbHVlKSxyLl9jdXJyZW50VmFsdWU9byxpIT09bnVsbClpZihBZShpLnZhbHVlLG8pKXtpZihpLmNoaWxkcmVuPT09bC5jaGlsZHJlbiYmIWdlLmN1cnJlbnQpe3Q9dHQoZSx0LG4pO2JyZWFrIGV9fWVsc2UgZm9yKGk9dC5jaGlsZCxpIT09bnVsbCYmKGkucmV0dXJuPXQpO2khPT1udWxsOyl7dmFyIHM9aS5kZXBlbmRlbmNpZXM7aWYocyE9PW51bGwpe289aS5jaGlsZDtmb3IodmFyIGE9cy5maXJzdENvbnRleHQ7YSE9PW51bGw7KXtpZihhLmNvbnRleHQ9PT1yKXtpZihpLnRhZz09PTEpe2E9SmUoLTEsbiYtbiksYS50YWc9Mjt2YXIgZj1pLnVwZGF0ZVF1ZXVlO2lmKGYhPT1udWxsKXtmPWYuc2hhcmVkO3ZhciBoPWYucGVuZGluZztoPT09bnVsbD9hLm5leHQ9YTooYS5uZXh0PWgubmV4dCxoLm5leHQ9YSksZi5wZW5kaW5nPWF9fWkubGFuZXN8PW4sYT1pLmFsdGVybmF0ZSxhIT09bnVsbCYmKGEubGFuZXN8PW4pLFBpKGkucmV0dXJuLG4sdCkscy5sYW5lc3w9bjticmVha31hPWEubmV4dH19ZWxzZSBpZihpLnRhZz09PTEwKW89aS50eXBlPT09dC50eXBlP251bGw6aS5jaGlsZDtlbHNlIGlmKGkudGFnPT09MTgpe2lmKG89aS5yZXR1cm4sbz09PW51bGwpdGhyb3cgRXJyb3IoeCgzNDEpKTtvLmxhbmVzfD1uLHM9by5hbHRlcm5hdGUscyE9PW51bGwmJihzLmxhbmVzfD1uKSxQaShvLG4sdCksbz1pLnNpYmxpbmd9ZWxzZSBvPWkuY2hpbGQ7aWYobyE9PW51bGwpby5yZXR1cm49aTtlbHNlIGZvcihvPWk7byE9PW51bGw7KXtpZihvPT09dCl7bz1udWxsO2JyZWFrfWlmKGk9by5zaWJsaW5nLGkhPT1udWxsKXtpLnJldHVybj1vLnJldHVybixvPWk7YnJlYWt9bz1vLnJldHVybn1pPW99ZmUoZSx0LGwuY2hpbGRyZW4sbiksdD10LmNoaWxkfXJldHVybiB0O2Nhc2UgOTpyZXR1cm4gbD10LnR5cGUscj10LnBlbmRpbmdQcm9wcy5jaGlsZHJlbixybih0LG4pLGw9TGUobCkscj1yKGwpLHQuZmxhZ3N8PTEsZmUoZSx0LHIsbiksdC5jaGlsZDtjYXNlIDE0OnJldHVybiByPXQudHlwZSxsPUllKHIsdC5wZW5kaW5nUHJvcHMpLGw9SWUoci50eXBlLGwpLEZzKGUsdCxyLGwsbik7Y2FzZSAxNTpyZXR1cm4gQWEoZSx0LHQudHlwZSx0LnBlbmRpbmdQcm9wcyxuKTtjYXNlIDE3OnJldHVybiByPXQudHlwZSxsPXQucGVuZGluZ1Byb3BzLGw9dC5lbGVtZW50VHlwZT09PXI/bDpJZShyLGwpLE9yKGUsdCksdC50YWc9MSx3ZShyKT8oZT0hMCxHcih0KSk6ZT0hMSxybih0LG4pLERhKHQscixsKSxUaSh0LHIsbCxuKSxPaShudWxsLHQsciwhMCxlLG4pO2Nhc2UgMTk6cmV0dXJuIFdhKGUsdCxuKTtjYXNlIDIyOnJldHVybiBVYShlLHQsbil9dGhyb3cgRXJyb3IoeCgxNTYsdC50YWcpKX07ZnVuY3Rpb24gb2MoZSx0KXtyZXR1cm4gT3UoZSx0KX1mdW5jdGlvbiBSZihlLHQsbixyKXt0aGlzLnRhZz1lLHRoaXMua2V5PW4sdGhpcy5zaWJsaW5nPXRoaXMuY2hpbGQ9dGhpcy5yZXR1cm49dGhpcy5zdGF0ZU5vZGU9dGhpcy50eXBlPXRoaXMuZWxlbWVudFR5cGU9bnVsbCx0aGlzLmluZGV4PTAsdGhpcy5yZWY9bnVsbCx0aGlzLnBlbmRpbmdQcm9wcz10LHRoaXMuZGVwZW5kZW5jaWVzPXRoaXMubWVtb2l6ZWRTdGF0ZT10aGlzLnVwZGF0ZVF1ZXVlPXRoaXMubWVtb2l6ZWRQcm9wcz1udWxsLHRoaXMubW9kZT1yLHRoaXMuc3VidHJlZUZsYWdzPXRoaXMuZmxhZ3M9MCx0aGlzLmRlbGV0aW9ucz1udWxsLHRoaXMuY2hpbGRMYW5lcz10aGlzLmxhbmVzPTAsdGhpcy5hbHRlcm5hdGU9bnVsbH1mdW5jdGlvbiB6ZShlLHQsbixyKXtyZXR1cm4gbmV3IFJmKGUsdCxuLHIpfWZ1bmN0aW9uIEZvKGUpe3JldHVybiBlPWUucHJvdG90eXBlLCEoIWV8fCFlLmlzUmVhY3RDb21wb25lbnQpfWZ1bmN0aW9uIE9mKGUpe2lmKHR5cGVvZiBlPT0iZnVuY3Rpb24iKXJldHVybiBGbyhlKT8xOjA7aWYoZSE9bnVsbCl7aWYoZT1lLiQkdHlwZW9mLGU9PT10bylyZXR1cm4gMTE7aWYoZT09PW5vKXJldHVybiAxNH1yZXR1cm4gMn1mdW5jdGlvbiB5dChlLHQpe3ZhciBuPWUuYWx0ZXJuYXRlO3JldHVybiBuPT09bnVsbD8obj16ZShlLnRhZyx0LGUua2V5LGUubW9kZSksbi5lbGVtZW50VHlwZT1lLmVsZW1lbnRUeXBlLG4udHlwZT1lLnR5cGUsbi5zdGF0ZU5vZGU9ZS5zdGF0ZU5vZGUsbi5hbHRlcm5hdGU9ZSxlLmFsdGVybmF0ZT1uKToobi5wZW5kaW5nUHJvcHM9dCxuLnR5cGU9ZS50eXBlLG4uZmxhZ3M9MCxuLnN1YnRyZWVGbGFncz0wLG4uZGVsZXRpb25zPW51bGwpLG4uZmxhZ3M9ZS5mbGFncyYxNDY4MDA2NCxuLmNoaWxkTGFuZXM9ZS5jaGlsZExhbmVzLG4ubGFuZXM9ZS5sYW5lcyxuLmNoaWxkPWUuY2hpbGQsbi5tZW1vaXplZFByb3BzPWUubWVtb2l6ZWRQcm9wcyxuLm1lbW9pemVkU3RhdGU9ZS5tZW1vaXplZFN0YXRlLG4udXBkYXRlUXVldWU9ZS51cGRhdGVRdWV1ZSx0PWUuZGVwZW5kZW5jaWVzLG4uZGVwZW5kZW5jaWVzPXQ9PT1udWxsP251bGw6e2xhbmVzOnQubGFuZXMsZmlyc3RDb250ZXh0OnQuZmlyc3RDb250ZXh0fSxuLnNpYmxpbmc9ZS5zaWJsaW5nLG4uaW5kZXg9ZS5pbmRleCxuLnJlZj1lLnJlZixufWZ1bmN0aW9uIERyKGUsdCxuLHIsbCxpKXt2YXIgbz0yO2lmKHI9ZSx0eXBlb2YgZT09ImZ1bmN0aW9uIilGbyhlKSYmKG89MSk7ZWxzZSBpZih0eXBlb2YgZT09InN0cmluZyIpbz01O2Vsc2UgZTpzd2l0Y2goZSl7Y2FzZSBWdDpyZXR1cm4gUnQobi5jaGlsZHJlbixsLGksdCk7Y2FzZSBlbzpvPTgsbHw9ODticmVhaztjYXNlIGVpOnJldHVybiBlPXplKDEyLG4sdCxsfDIpLGUuZWxlbWVudFR5cGU9ZWksZS5sYW5lcz1pLGU7Y2FzZSB0aTpyZXR1cm4gZT16ZSgxMyxuLHQsbCksZS5lbGVtZW50VHlwZT10aSxlLmxhbmVzPWksZTtjYXNlIG5pOnJldHVybiBlPXplKDE5LG4sdCxsKSxlLmVsZW1lbnRUeXBlPW5pLGUubGFuZXM9aSxlO2Nhc2UgdnU6cmV0dXJuIGdsKG4sbCxpLHQpO2RlZmF1bHQ6aWYodHlwZW9mIGU9PSJvYmplY3QiJiZlIT09bnVsbClzd2l0Y2goZS4kJHR5cGVvZil7Y2FzZSBodTpvPTEwO2JyZWFrIGU7Y2FzZSBtdTpvPTk7YnJlYWsgZTtjYXNlIHRvOm89MTE7YnJlYWsgZTtjYXNlIG5vOm89MTQ7YnJlYWsgZTtjYXNlIGx0Om89MTYscj1udWxsO2JyZWFrIGV9dGhyb3cgRXJyb3IoeCgxMzAsZT09bnVsbD9lOnR5cGVvZiBlLCIiKSl9cmV0dXJuIHQ9emUobyxuLHQsbCksdC5lbGVtZW50VHlwZT1lLHQudHlwZT1yLHQubGFuZXM9aSx0fWZ1bmN0aW9uIFJ0KGUsdCxuLHIpe3JldHVybiBlPXplKDcsZSxyLHQpLGUubGFuZXM9bixlfWZ1bmN0aW9uIGdsKGUsdCxuLHIpe3JldHVybiBlPXplKDIyLGUscix0KSxlLmVsZW1lbnRUeXBlPXZ1LGUubGFuZXM9bixlLnN0YXRlTm9kZT17aXNIaWRkZW46ITF9LGV9ZnVuY3Rpb24gWmwoZSx0LG4pe3JldHVybiBlPXplKDYsZSxudWxsLHQpLGUubGFuZXM9bixlfWZ1bmN0aW9uIEpsKGUsdCxuKXtyZXR1cm4gdD16ZSg0LGUuY2hpbGRyZW4hPT1udWxsP2UuY2hpbGRyZW46W10sZS5rZXksdCksdC5sYW5lcz1uLHQuc3RhdGVOb2RlPXtjb250YWluZXJJbmZvOmUuY29udGFpbmVySW5mbyxwZW5kaW5nQ2hpbGRyZW46bnVsbCxpbXBsZW1lbnRhdGlvbjplLmltcGxlbWVudGF0aW9ufSx0fWZ1bmN0aW9uIElmKGUsdCxuLHIsbCl7dGhpcy50YWc9dCx0aGlzLmNvbnRhaW5lckluZm89ZSx0aGlzLmZpbmlzaGVkV29yaz10aGlzLnBpbmdDYWNoZT10aGlzLmN1cnJlbnQ9dGhpcy5wZW5kaW5nQ2hpbGRyZW49bnVsbCx0aGlzLnRpbWVvdXRIYW5kbGU9LTEsdGhpcy5jYWxsYmFja05vZGU9dGhpcy5wZW5kaW5nQ29udGV4dD10aGlzLmNvbnRleHQ9bnVsbCx0aGlzLmNhbGxiYWNrUHJpb3JpdHk9MCx0aGlzLmV2ZW50VGltZXM9TGwoMCksdGhpcy5leHBpcmF0aW9uVGltZXM9TGwoLTEpLHRoaXMuZW50YW5nbGVkTGFuZXM9dGhpcy5maW5pc2hlZExhbmVzPXRoaXMubXV0YWJsZVJlYWRMYW5lcz10aGlzLmV4cGlyZWRMYW5lcz10aGlzLnBpbmdlZExhbmVzPXRoaXMuc3VzcGVuZGVkTGFuZXM9dGhpcy5wZW5kaW5nTGFuZXM9MCx0aGlzLmVudGFuZ2xlbWVudHM9TGwoMCksdGhpcy5pZGVudGlmaWVyUHJlZml4PXIsdGhpcy5vblJlY292ZXJhYmxlRXJyb3I9bCx0aGlzLm11dGFibGVTb3VyY2VFYWdlckh5ZHJhdGlvbkRhdGE9bnVsbH1mdW5jdGlvbiAkbyhlLHQsbixyLGwsaSxvLHMsYSl7cmV0dXJuIGU9bmV3IElmKGUsdCxuLHMsYSksdD09PTE/KHQ9MSxpPT09ITAmJih0fD04KSk6dD0wLGk9emUoMyxudWxsLG51bGwsdCksZS5jdXJyZW50PWksaS5zdGF0ZU5vZGU9ZSxpLm1lbW9pemVkU3RhdGU9e2VsZW1lbnQ6cixpc0RlaHlkcmF0ZWQ6bixjYWNoZTpudWxsLHRyYW5zaXRpb25zOm51bGwscGVuZGluZ1N1c3BlbnNlQm91bmRhcmllczpudWxsfSxTbyhpKSxlfWZ1bmN0aW9uIE1mKGUsdCxuKXt2YXIgcj0zPGFyZ3VtZW50cy5sZW5ndGgmJmFyZ3VtZW50c1szXSE9PXZvaWQgMD9hcmd1bWVudHNbM106bnVsbDtyZXR1cm57JCR0eXBlb2Y6QnQsa2V5OnI9PW51bGw/bnVsbDoiIityLGNoaWxkcmVuOmUsY29udGFpbmVySW5mbzp0LGltcGxlbWVudGF0aW9uOm59fWZ1bmN0aW9uIHNjKGUpe2lmKCFlKXJldHVybiB3dDtlPWUuX3JlYWN0SW50ZXJuYWxzO2U6e2lmKEF0KGUpIT09ZXx8ZS50YWchPT0xKXRocm93IEVycm9yKHgoMTcwKSk7dmFyIHQ9ZTtkb3tzd2l0Y2godC50YWcpe2Nhc2UgMzp0PXQuc3RhdGVOb2RlLmNvbnRleHQ7YnJlYWsgZTtjYXNlIDE6aWYod2UodC50eXBlKSl7dD10LnN0YXRlTm9kZS5fX3JlYWN0SW50ZXJuYWxNZW1vaXplZE1lcmdlZENoaWxkQ29udGV4dDticmVhayBlfX10PXQucmV0dXJufXdoaWxlKHQhPT1udWxsKTt0aHJvdyBFcnJvcih4KDE3MSkpfWlmKGUudGFnPT09MSl7dmFyIG49ZS50eXBlO2lmKHdlKG4pKXJldHVybiBzYShlLG4sdCl9cmV0dXJuIHR9ZnVuY3Rpb24gdWMoZSx0LG4scixsLGksbyxzLGEpe3JldHVybiBlPSRvKG4sciwhMCxlLGwsaSxvLHMsYSksZS5jb250ZXh0PXNjKG51bGwpLG49ZS5jdXJyZW50LHI9cGUoKSxsPXZ0KG4pLGk9SmUocixsKSxpLmNhbGxiYWNrPXQ/P251bGwsaHQobixpLGwpLGUuY3VycmVudC5sYW5lcz1sLG5yKGUsbCxyKSx4ZShlLHIpLGV9ZnVuY3Rpb24gd2woZSx0LG4scil7dmFyIGw9dC5jdXJyZW50LGk9cGUoKSxvPXZ0KGwpO3JldHVybiBuPXNjKG4pLHQuY29udGV4dD09PW51bGw/dC5jb250ZXh0PW46dC5wZW5kaW5nQ29udGV4dD1uLHQ9SmUoaSxvKSx0LnBheWxvYWQ9e2VsZW1lbnQ6ZX0scj1yPT09dm9pZCAwP251bGw6cixyIT09bnVsbCYmKHQuY2FsbGJhY2s9ciksZT1odChsLHQsbyksZSE9PW51bGwmJigkZShlLGwsbyxpKSxUcihlLGwsbykpLG99ZnVuY3Rpb24gb2woZSl7aWYoZT1lLmN1cnJlbnQsIWUuY2hpbGQpcmV0dXJuIG51bGw7c3dpdGNoKGUuY2hpbGQudGFnKXtjYXNlIDU6cmV0dXJuIGUuY2hpbGQuc3RhdGVOb2RlO2RlZmF1bHQ6cmV0dXJuIGUuY2hpbGQuc3RhdGVOb2RlfX1mdW5jdGlvbiBYcyhlLHQpe2lmKGU9ZS5tZW1vaXplZFN0YXRlLGUhPT1udWxsJiZlLmRlaHlkcmF0ZWQhPT1udWxsKXt2YXIgbj1lLnJldHJ5TGFuZTtlLnJldHJ5TGFuZT1uIT09MCYmbjx0P246dH19ZnVuY3Rpb24gQW8oZSx0KXtYcyhlLHQpLChlPWUuYWx0ZXJuYXRlKSYmWHMoZSx0KX1mdW5jdGlvbiBEZigpe3JldHVybiBudWxsfXZhciBhYz10eXBlb2YgcmVwb3J0RXJyb3I9PSJmdW5jdGlvbiI/cmVwb3J0RXJyb3I6ZnVuY3Rpb24oZSl7Y29uc29sZS5lcnJvcihlKX07ZnVuY3Rpb24gVW8oZSl7dGhpcy5faW50ZXJuYWxSb290PWV9eGwucHJvdG90eXBlLnJlbmRlcj1Vby5wcm90b3R5cGUucmVuZGVyPWZ1bmN0aW9uKGUpe3ZhciB0PXRoaXMuX2ludGVybmFsUm9vdDtpZih0PT09bnVsbCl0aHJvdyBFcnJvcih4KDQwOSkpO3dsKGUsdCxudWxsLG51bGwpfTt4bC5wcm90b3R5cGUudW5tb3VudD1Vby5wcm90b3R5cGUudW5tb3VudD1mdW5jdGlvbigpe3ZhciBlPXRoaXMuX2ludGVybmFsUm9vdDtpZihlIT09bnVsbCl7dGhpcy5faW50ZXJuYWxSb290PW51bGw7dmFyIHQ9ZS5jb250YWluZXJJbmZvO0Z0KGZ1bmN0aW9uKCl7d2wobnVsbCxlLG51bGwsbnVsbCl9KSx0W2JlXT1udWxsfX07ZnVuY3Rpb24geGwoZSl7dGhpcy5faW50ZXJuYWxSb290PWV9eGwucHJvdG90eXBlLnVuc3RhYmxlX3NjaGVkdWxlSHlkcmF0aW9uPWZ1bmN0aW9uKGUpe2lmKGUpe3ZhciB0PVV1KCk7ZT17YmxvY2tlZE9uOm51bGwsdGFyZ2V0OmUscHJpb3JpdHk6dH07Zm9yKHZhciBuPTA7bjxvdC5sZW5ndGgmJnQhPT0wJiZ0PG90W25dLnByaW9yaXR5O24rKyk7b3Quc3BsaWNlKG4sMCxlKSxuPT09MCYmVnUoZSl9fTtmdW5jdGlvbiBCbyhlKXtyZXR1cm4hKCFlfHxlLm5vZGVUeXBlIT09MSYmZS5ub2RlVHlwZSE9PTkmJmUubm9kZVR5cGUhPT0xMSl9ZnVuY3Rpb24gU2woZSl7cmV0dXJuISghZXx8ZS5ub2RlVHlwZSE9PTEmJmUubm9kZVR5cGUhPT05JiZlLm5vZGVUeXBlIT09MTEmJihlLm5vZGVUeXBlIT09OHx8ZS5ub2RlVmFsdWUhPT0iIHJlYWN0LW1vdW50LXBvaW50LXVuc3RhYmxlICIpKX1mdW5jdGlvbiBacygpe31mdW5jdGlvbiBGZihlLHQsbixyLGwpe2lmKGwpe2lmKHR5cGVvZiByPT0iZnVuY3Rpb24iKXt2YXIgaT1yO3I9ZnVuY3Rpb24oKXt2YXIgZj1vbChvKTtpLmNhbGwoZil9fXZhciBvPXVjKHQscixlLDAsbnVsbCwhMSwhMSwiIixacyk7cmV0dXJuIGUuX3JlYWN0Um9vdENvbnRhaW5lcj1vLGVbYmVdPW8uY3VycmVudCxRbihlLm5vZGVUeXBlPT09OD9lLnBhcmVudE5vZGU6ZSksRnQoKSxvfWZvcig7bD1lLmxhc3RDaGlsZDspZS5yZW1vdmVDaGlsZChsKTtpZih0eXBlb2Ygcj09ImZ1bmN0aW9uIil7dmFyIHM9cjtyPWZ1bmN0aW9uKCl7dmFyIGY9b2woYSk7cy5jYWxsKGYpfX12YXIgYT0kbyhlLDAsITEsbnVsbCxudWxsLCExLCExLCIiLFpzKTtyZXR1cm4gZS5fcmVhY3RSb290Q29udGFpbmVyPWEsZVtiZV09YS5jdXJyZW50LFFuKGUubm9kZVR5cGU9PT04P2UucGFyZW50Tm9kZTplKSxGdChmdW5jdGlvbigpe3dsKHQsYSxuLHIpfSksYX1mdW5jdGlvbiBrbChlLHQsbixyLGwpe3ZhciBpPW4uX3JlYWN0Um9vdENvbnRhaW5lcjtpZihpKXt2YXIgbz1pO2lmKHR5cGVvZiBsPT0iZnVuY3Rpb24iKXt2YXIgcz1sO2w9ZnVuY3Rpb24oKXt2YXIgYT1vbChvKTtzLmNhbGwoYSl9fXdsKHQsbyxlLGwpfWVsc2Ugbz1GZihuLHQsZSxsLHIpO3JldHVybiBvbChvKX0kdT1mdW5jdGlvbihlKXtzd2l0Y2goZS50YWcpe2Nhc2UgMzp2YXIgdD1lLnN0YXRlTm9kZTtpZih0LmN1cnJlbnQubWVtb2l6ZWRTdGF0ZS5pc0RlaHlkcmF0ZWQpe3ZhciBuPV9uKHQucGVuZGluZ0xhbmVzKTtuIT09MCYmKGlvKHQsbnwxKSx4ZSh0LEooKSksIShGJjYpJiYoZm49SigpKzUwMCxrdCgpKSl9YnJlYWs7Y2FzZSAxMzpGdChmdW5jdGlvbigpe3ZhciByPWV0KGUsMSk7aWYociE9PW51bGwpe3ZhciBsPXBlKCk7JGUocixlLDEsbCl9fSksQW8oZSwxKX19O29vPWZ1bmN0aW9uKGUpe2lmKGUudGFnPT09MTMpe3ZhciB0PWV0KGUsMTM0MjE3NzI4KTtpZih0IT09bnVsbCl7dmFyIG49cGUoKTskZSh0LGUsMTM0MjE3NzI4LG4pfUFvKGUsMTM0MjE3NzI4KX19O0F1PWZ1bmN0aW9uKGUpe2lmKGUudGFnPT09MTMpe3ZhciB0PXZ0KGUpLG49ZXQoZSx0KTtpZihuIT09bnVsbCl7dmFyIHI9cGUoKTskZShuLGUsdCxyKX1BbyhlLHQpfX07VXU9ZnVuY3Rpb24oKXtyZXR1cm4gQX07QnU9ZnVuY3Rpb24oZSx0KXt2YXIgbj1BO3RyeXtyZXR1cm4gQT1lLHQoKX1maW5hbGx5e0E9bn19O2ZpPWZ1bmN0aW9uKGUsdCxuKXtzd2l0Y2godCl7Y2FzZSJpbnB1dCI6aWYoaWkoZSxuKSx0PW4ubmFtZSxuLnR5cGU9PT0icmFkaW8iJiZ0IT1udWxsKXtmb3Iobj1lO24ucGFyZW50Tm9kZTspbj1uLnBhcmVudE5vZGU7Zm9yKG49bi5xdWVyeVNlbGVjdG9yQWxsKCJpbnB1dFtuYW1lPSIrSlNPTi5zdHJpbmdpZnkoIiIrdCkrJ11bdHlwZT0icmFkaW8iXScpLHQ9MDt0PG4ubGVuZ3RoO3QrKyl7dmFyIHI9blt0XTtpZihyIT09ZSYmci5mb3JtPT09ZS5mb3JtKXt2YXIgbD1mbChyKTtpZighbCl0aHJvdyBFcnJvcih4KDkwKSk7Z3UociksaWkocixsKX19fWJyZWFrO2Nhc2UidGV4dGFyZWEiOnh1KGUsbik7YnJlYWs7Y2FzZSJzZWxlY3QiOnQ9bi52YWx1ZSx0IT1udWxsJiZidChlLCEhbi5tdWx0aXBsZSx0LCExKX19O191PUlvO1B1PUZ0O3ZhciAkZj17dXNpbmdDbGllbnRFbnRyeVBvaW50OiExLEV2ZW50czpbbHIsUXQsZmwsRXUsQ3UsSW9dfSxqbj17ZmluZEZpYmVyQnlIb3N0SW5zdGFuY2U6UHQsYnVuZGxlVHlwZTowLHZlcnNpb246IjE4LjMuMSIscmVuZGVyZXJQYWNrYWdlTmFtZToicmVhY3QtZG9tIn0sQWY9e2J1bmRsZVR5cGU6am4uYnVuZGxlVHlwZSx2ZXJzaW9uOmpuLnZlcnNpb24scmVuZGVyZXJQYWNrYWdlTmFtZTpqbi5yZW5kZXJlclBhY2thZ2VOYW1lLHJlbmRlcmVyQ29uZmlnOmpuLnJlbmRlcmVyQ29uZmlnLG92ZXJyaWRlSG9va1N0YXRlOm51bGwsb3ZlcnJpZGVIb29rU3RhdGVEZWxldGVQYXRoOm51bGwsb3ZlcnJpZGVIb29rU3RhdGVSZW5hbWVQYXRoOm51bGwsb3ZlcnJpZGVQcm9wczpudWxsLG92ZXJyaWRlUHJvcHNEZWxldGVQYXRoOm51bGwsb3ZlcnJpZGVQcm9wc1JlbmFtZVBhdGg6bnVsbCxzZXRFcnJvckhhbmRsZXI6bnVsbCxzZXRTdXNwZW5zZUhhbmRsZXI6bnVsbCxzY2hlZHVsZVVwZGF0ZTpudWxsLGN1cnJlbnREaXNwYXRjaGVyUmVmOm50LlJlYWN0Q3VycmVudERpc3BhdGNoZXIsZmluZEhvc3RJbnN0YW5jZUJ5RmliZXI6ZnVuY3Rpb24oZSl7cmV0dXJuIGU9THUoZSksZT09PW51bGw/bnVsbDplLnN0YXRlTm9kZX0sZmluZEZpYmVyQnlIb3N0SW5zdGFuY2U6am4uZmluZEZpYmVyQnlIb3N0SW5zdGFuY2V8fERmLGZpbmRIb3N0SW5zdGFuY2VzRm9yUmVmcmVzaDpudWxsLHNjaGVkdWxlUmVmcmVzaDpudWxsLHNjaGVkdWxlUm9vdDpudWxsLHNldFJlZnJlc2hIYW5kbGVyOm51bGwsZ2V0Q3VycmVudEZpYmVyOm51bGwscmVjb25jaWxlclZlcnNpb246IjE4LjMuMS1uZXh0LWYxMzM4ZjgwODAtMjAyNDA0MjYifTtpZih0eXBlb2YgX19SRUFDVF9ERVZUT09MU19HTE9CQUxfSE9PS19fPCJ1Iil7dmFyIE5yPV9fUkVBQ1RfREVWVE9PTFNfR0xPQkFMX0hPT0tfXztpZighTnIuaXNEaXNhYmxlZCYmTnIuc3VwcG9ydHNGaWJlcil0cnl7dWw9TnIuaW5qZWN0KEFmKSxIZT1Ocn1jYXRjaHt9fUVlLl9fU0VDUkVUX0lOVEVSTkFMU19ET19OT1RfVVNFX09SX1lPVV9XSUxMX0JFX0ZJUkVEPSRmO0VlLmNyZWF0ZVBvcnRhbD1mdW5jdGlvbihlLHQpe3ZhciBuPTI8YXJndW1lbnRzLmxlbmd0aCYmYXJndW1lbnRzWzJdIT09dm9pZCAwP2FyZ3VtZW50c1syXTpudWxsO2lmKCFCbyh0KSl0aHJvdyBFcnJvcih4KDIwMCkpO3JldHVybiBNZihlLHQsbnVsbCxuKX07RWUuY3JlYXRlUm9vdD1mdW5jdGlvbihlLHQpe2lmKCFCbyhlKSl0aHJvdyBFcnJvcih4KDI5OSkpO3ZhciBuPSExLHI9IiIsbD1hYztyZXR1cm4gdCE9bnVsbCYmKHQudW5zdGFibGVfc3RyaWN0TW9kZT09PSEwJiYobj0hMCksdC5pZGVudGlmaWVyUHJlZml4IT09dm9pZCAwJiYocj10LmlkZW50aWZpZXJQcmVmaXgpLHQub25SZWNvdmVyYWJsZUVycm9yIT09dm9pZCAwJiYobD10Lm9uUmVjb3ZlcmFibGVFcnJvcikpLHQ9JG8oZSwxLCExLG51bGwsbnVsbCxuLCExLHIsbCksZVtiZV09dC5jdXJyZW50LFFuKGUubm9kZVR5cGU9PT04P2UucGFyZW50Tm9kZTplKSxuZXcgVW8odCl9O0VlLmZpbmRET01Ob2RlPWZ1bmN0aW9uKGUpe2lmKGU9PW51bGwpcmV0dXJuIG51bGw7aWYoZS5ub2RlVHlwZT09PTEpcmV0dXJuIGU7dmFyIHQ9ZS5fcmVhY3RJbnRlcm5hbHM7aWYodD09PXZvaWQgMCl0aHJvdyB0eXBlb2YgZS5yZW5kZXI9PSJmdW5jdGlvbiI/RXJyb3IoeCgxODgpKTooZT1PYmplY3Qua2V5cyhlKS5qb2luKCIsIiksRXJyb3IoeCgyNjgsZSkpKTtyZXR1cm4gZT1MdSh0KSxlPWU9PT1udWxsP251bGw6ZS5zdGF0ZU5vZGUsZX07RWUuZmx1c2hTeW5jPWZ1bmN0aW9uKGUpe3JldHVybiBGdChlKX07RWUuaHlkcmF0ZT1mdW5jdGlvbihlLHQsbil7aWYoIVNsKHQpKXRocm93IEVycm9yKHgoMjAwKSk7cmV0dXJuIGtsKG51bGwsZSx0LCEwLG4pfTtFZS5oeWRyYXRlUm9vdD1mdW5jdGlvbihlLHQsbil7aWYoIUJvKGUpKXRocm93IEVycm9yKHgoNDA1KSk7dmFyIHI9biE9bnVsbCYmbi5oeWRyYXRlZFNvdXJjZXN8fG51bGwsbD0hMSxpPSIiLG89YWM7aWYobiE9bnVsbCYmKG4udW5zdGFibGVfc3RyaWN0TW9kZT09PSEwJiYobD0hMCksbi5pZGVudGlmaWVyUHJlZml4IT09dm9pZCAwJiYoaT1uLmlkZW50aWZpZXJQcmVmaXgpLG4ub25SZWNvdmVyYWJsZUVycm9yIT09dm9pZCAwJiYobz1uLm9uUmVjb3ZlcmFibGVFcnJvcikpLHQ9dWModCxudWxsLGUsMSxuPz9udWxsLGwsITEsaSxvKSxlW2JlXT10LmN1cnJlbnQsUW4oZSkscilmb3IoZT0wO2U8ci5sZW5ndGg7ZSsrKW49cltlXSxsPW4uX2dldFZlcnNpb24sbD1sKG4uX3NvdXJjZSksdC5tdXRhYmxlU291cmNlRWFnZXJIeWRyYXRpb25EYXRhPT1udWxsP3QubXV0YWJsZVNvdXJjZUVhZ2VySHlkcmF0aW9uRGF0YT1bbixsXTp0Lm11dGFibGVTb3VyY2VFYWdlckh5ZHJhdGlvbkRhdGEucHVzaChuLGwpO3JldHVybiBuZXcgeGwodCl9O0VlLnJlbmRlcj1mdW5jdGlvbihlLHQsbil7aWYoIVNsKHQpKXRocm93IEVycm9yKHgoMjAwKSk7cmV0dXJuIGtsKG51bGwsZSx0LCExLG4pfTtFZS51bm1vdW50Q29tcG9uZW50QXROb2RlPWZ1bmN0aW9uKGUpe2lmKCFTbChlKSl0aHJvdyBFcnJvcih4KDQwKSk7cmV0dXJuIGUuX3JlYWN0Um9vdENvbnRhaW5lcj8oRnQoZnVuY3Rpb24oKXtrbChudWxsLG51bGwsZSwhMSxmdW5jdGlvbigpe2UuX3JlYWN0Um9vdENvbnRhaW5lcj1udWxsLGVbYmVdPW51bGx9KX0pLCEwKTohMX07RWUudW5zdGFibGVfYmF0Y2hlZFVwZGF0ZXM9SW87RWUudW5zdGFibGVfcmVuZGVyU3VidHJlZUludG9Db250YWluZXI9ZnVuY3Rpb24oZSx0LG4scil7aWYoIVNsKG4pKXRocm93IEVycm9yKHgoMjAwKSk7aWYoZT09bnVsbHx8ZS5fcmVhY3RJbnRlcm5hbHM9PT12b2lkIDApdGhyb3cgRXJyb3IoeCgzOCkpO3JldHVybiBrbChlLHQsbiwhMSxyKX07RWUudmVyc2lvbj0iMTguMy4xLW5leHQtZjEzMzhmODA4MC0yMDI0MDQyNiI7ZnVuY3Rpb24gY2MoKXtpZighKHR5cGVvZiBfX1JFQUNUX0RFVlRPT0xTX0dMT0JBTF9IT09LX18+InUifHx0eXBlb2YgX19SRUFDVF9ERVZUT09MU19HTE9CQUxfSE9PS19fLmNoZWNrRENFIT0iZnVuY3Rpb24iKSl0cnl7X19SRUFDVF9ERVZUT09MU19HTE9CQUxfSE9PS19fLmNoZWNrRENFKGNjKX1jYXRjaChlKXtjb25zb2xlLmVycm9yKGUpfX1jYygpLGN1LmV4cG9ydHM9RWU7dmFyIFVmPWN1LmV4cG9ydHMsSnM9VWY7cWwuY3JlYXRlUm9vdD1Kcy5jcmVhdGVSb290LHFsLmh5ZHJhdGVSb290PUpzLmh5ZHJhdGVSb290O2NvbnN0IEtpPSJkYXBfdG9rZW4iLGRjPSJkYXBfbGFuZyI7ZnVuY3Rpb24gamwoKXtyZXR1cm4gbG9jYWxTdG9yYWdlLmdldEl0ZW0oS2kpfWZ1bmN0aW9uIFFpKGUpe2U/bG9jYWxTdG9yYWdlLnNldEl0ZW0oS2ksZSk6bG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0oS2kpfWZ1bmN0aW9uIEJmKCl7cmV0dXJuIGxvY2FsU3RvcmFnZS5nZXRJdGVtKGRjKXx8ImFyIn1mdW5jdGlvbiBWZihlKXtsb2NhbFN0b3JhZ2Uuc2V0SXRlbShkYyxlKSxkb2N1bWVudC5kb2N1bWVudEVsZW1lbnQubGFuZz1lLGRvY3VtZW50LmRvY3VtZW50RWxlbWVudC5kaXI9ZT09PSJhciI/InJ0bCI6Imx0ciJ9Y29uc3QgVm89IiI7Y2xhc3MgSGYgZXh0ZW5kcyBFcnJvcntjb25zdHJ1Y3Rvcih0LG4scil7c3VwZXIobiksdGhpcy5jb2RlPXQsdGhpcy5zdGF0dXM9cn19YXN5bmMgZnVuY3Rpb24gTm4oZSx0PXt9KXtjb25zdCBuPWpsKCkscj17Li4udC5oZWFkZXJzfHx7fX07biYmKHIuYXV0aG9yaXphdGlvbj1gQmVhcmVyICR7bn1gKTtsZXQgbDt0LnJhdz9sPXQucmF3OnQuYm9keSE9PXZvaWQgMCYmKHJbImNvbnRlbnQtdHlwZSJdPSJhcHBsaWNhdGlvbi9qc29uIixsPUpTT04uc3RyaW5naWZ5KHQuYm9keSkpO2NvbnN0IGk9YXdhaXQgZmV0Y2goYCR7Vm99JHtlfWAse21ldGhvZDp0Lm1ldGhvZHx8IkdFVCIsaGVhZGVyczpyLGJvZHk6bH0pLG89YXdhaXQgaS50ZXh0KCk7bGV0IHM9bnVsbDt0cnl7cz1vP0pTT04ucGFyc2Uobyk6bnVsbH1jYXRjaHtzPW51bGx9aWYoIWkub2spdGhyb3cgbmV3IEhmKChzPT1udWxsP3ZvaWQgMDpzLmVycm9yKXx8Imh0dHBfZXJyb3IiLChzPT1udWxsP3ZvaWQgMDpzLm1lc3NhZ2UpfHxgSFRUUCAke2kuc3RhdHVzfWAsaS5zdGF0dXMpO3JldHVybiBzfWNvbnN0IFU9e2dldDplPT5ObihlKSxwb3N0OihlLHQpPT5ObihlLHttZXRob2Q6IlBPU1QiLGJvZHk6dH0pLHBhdGNoOihlLHQpPT5ObihlLHttZXRob2Q6IlBBVENIIixib2R5OnR9KSxkZWw6ZT0+Tm4oZSx7bWV0aG9kOiJERUxFVEUifSkscmF3OihlLHQsbik9Pk5uKGUse21ldGhvZDoiUE9TVCIscmF3OnQsaGVhZGVyczpufSl9O2Z1bmN0aW9uIHFzKGUsdCl7Y29uc3Qgbj1qbCgpO2ZldGNoKGAke1ZvfSR7ZX1gLHtoZWFkZXJzOm4/e2F1dGhvcml6YXRpb246YEJlYXJlciAke259YH06e319KS50aGVuKHI9PnIuYmxvYigpKS50aGVuKHI9Pntjb25zdCBsPVVSTC5jcmVhdGVPYmplY3RVUkwociksaT1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCJhIik7aS5ocmVmPWwsaS5kb3dubG9hZD10LGkuY2xpY2soKSxVUkwucmV2b2tlT2JqZWN0VVJMKGwpfSl9Y29uc3QgV2Y9e2FyOnthcHBOYW1lOiJEQVJLIEFJIFBSTyIsdGFnbGluZToi2YXZhti12Kkg2LDZg9in2KEg2KfYtdi32YbYp9i52Yog2YjZhdix2YPYsiDYo9mF2YYg2LPZitio2LHYp9mG2YoiLGxvZ2luOiLYr9iu2YjZhCIscmVnaXN0ZXI6Itit2LPYp9ioINis2K/ZitivIixlbWFpbDoi2KfZhNio2LHZitivINin2YTYpdmE2YPYqtix2YjZhtmKIixwYXNzd29yZDoi2YPZhNmF2Kkg2KfZhNmF2LHZiNixIixuYW1lOiLYp9mE2KfYs9mFIixzaWduSW46Itiq2LPYrNmK2YQg2KfZhNiv2K7ZiNmEIixzaWduVXA6Itil2YbYtNin2KEg2KfZhNit2LPYp9ioIixzaWduT3V0OiLYrtix2YjYrCIsbmVlZEFjY291bnQ6ItmE2YrYsyDYudmG2K/ZgyDYrdiz2KfYqNifINij2YbYtNimINmI2KfYrdivIixoYXZlQWNjb3VudDoi2LnZhtiv2YMg2K3Ys9in2KjYnyDYs9is2ZHZhCDYp9mE2K/YrtmI2YQiLGNoYXQ6Itin2YTZhdit2KfYr9ir2KkiLHNlY3VyaXR5OiLZhdix2YPYsiDYp9mE2KPZhdmGIixwcm9ncmFtbWluZzoi2YXYsdmD2LIg2KfZhNio2LHZhdis2KkiLGFkbWluOiLZhNmI2K3YqSDYp9mE2KrYrdmD2YUiLHNldHRpbmdzOiLYp9mE2KXYudiv2KfYr9in2KoiLG5ld0NoYXQ6ItmF2K3Yp9iv2KvYqSDYrNiv2YrYr9ipIixjb252ZXJzYXRpb25zOiLYp9mE2YXYrdin2K/Yq9in2KoiLHR5cGVNZXNzYWdlOiLYp9mD2KrYqCDYsdiz2KfZhNiq2YPigKYiLHNlbmQ6Itil2LHYs9in2YQiLGF0dGFjaDoi2KXYsdmB2KfZgiDZhdmE2YEiLG1vZGU6Itin2YTZiNi22LkiLGdlbmVyYWw6Iti52KfZhSIsY29kZU1vZGU6Itio2LHZhdis2KkiLHNlY3VyaXR5TW9kZToi2KPZhdmGIixlbXB0eUNoYXQ6Itin2KjYr9ijINmF2K3Yp9iv2KvYqSDYrNiv2YrYr9ipIix0aGlua2luZzoi2YrZgdmD2LHigKYiLHdlYnNpdGU6ItmB2K3YtSDZhdmI2YLYuSIsYXBpU2Nhbjoi2YHYrdi1IEFQSSIsY29kZVNjYW46ItmB2K3YtSDZg9mI2K8iLGFwa1NjYW46ItmB2K3YtSBBUEsiLHRhcmdldDoi2KfZhNmH2K/ZgSIsc2NvcGVUaXRsZToi2KrYo9mD2YrYryDZhti32KfZgiDYp9mE2YHYrdi1IixzY29wZVRleHQ6Itij2KTZg9ivINij2YbZhtmKINmF2KfZhNmDINmH2LDYpyDYp9mE2YfYr9mBINij2Ygg2K3Yp9i12YQg2LnZhNmJINiq2LXYsdmK2K0g2YPYqtin2KjZiiDYqNmB2K3YtdmHLiDYp9mE2YHYrdi1INiz2YTYqNmKINmI2YTYpyDZitiz2KrYutmEINin2YTYq9i62LHYp9iqLiIsc2NvcGVOb3RlOiLZiNi12YEg2KfZhNmG2LfYp9mCICjZhdir2KfZhDog2YXZiNmC2LnZiiBjb21wYW55LmNvbSkiLHJ1blNjYW46Itin2KjYr9ijINin2YTZgdit2LUiLHNjb3JlOiLYp9mE2KrZgtmK2YrZhSIsZmluZGluZ3M6Itin2YTZhdmE2KfYrdi42KfYqiIsZml4OiLYp9mE2KXYtdmE2KfYrSDYp9mE2YXZgtiq2LHYrSIsaGlzdG9yeToi2KfZhNmB2K3ZiNi12KfYqiDYp9mE2LPYp9io2YLYqSIscmVwb3J0OiLYp9mE2KrZgtix2YrYsSIsYWlSZXZpZXc6ItmF2LHYp9is2LnYqSDYqNin2YTYsNmD2KfYoSDYp9mE2KfYtdi32YbYp9i52YoiLGdlbmVyYXRlOiLYqtmI2YTZitivINin2YTZhdi02LHZiNi5Iixwcm9qZWN0S2luZDoi2YbZiNi5INin2YTZhdi02LHZiNi5Iixwcm9qZWN0TmFtZToi2KfYs9mFINin2YTZhdi02LHZiNi5IixkZXNjcmlwdGlvbjoi2KfZhNmI2LXZgSIsZmVhdHVyZXM6Itin2YTZhdiy2KfZitinICjYs9i32LEg2YTZg9mEINmF2YrYstipKSIsZW50aXRpZXM6Itin2YTZg9mK2KfZhtin2Kov2KfZhNis2K/Yp9mI2YQgKNiz2LfYsSDZhNmD2YQg2YjYp9it2K8pIixwcm9qZWN0czoi2YXYtNin2LHZiti52YMiLGRvd25sb2FkOiLYqtit2YXZitmEIix1c2Vyczoi2KfZhNmF2LPYqtiu2K/ZhdmI2YYiLHN0YXRzOiLYpdit2LXYp9im2YrYp9iqIixhdWRpdExvZzoi2LPYrNmEINin2YTYudmF2YTZitin2KoiLGFwaUtleToi2YXZgdiq2KfYrSDYp9mE2YbZhdmI2LDYrCIscHJvdmlkZXI6Itin2YTZhdiy2YjYryIsbW9kZWw6Itin2YTZhdmI2K/ZitmEICjYp9iu2KrZitin2LHZiikiLHRlc3RLZXk6Itin2K7Yqtio2KfYsSDYp9mE2YXZgdiq2KfYrSIsc2F2ZToi2K3Zgdi4IixrZXlTYXZlZDoi2KrZhSDYp9mE2K3Zgdi4IixrZXlIaW50OiLYp9mE2YXZgdiq2KfYrSDZitmP2K7YstmO2ZHZhiDZhdi02YHZkdix2YvYpyDYudmE2Ykg2KfZhNiu2KfYr9mFINmI2YTYpyDZiti42YfYsSDYo9io2K/Zi9inINio2LnYryDYp9mE2K3Zgdi4LiIscGxhbjoi2KfZhNiu2LfYqSIscm9sZToi2KfZhNiv2YjYsSIsc2F2ZUNoYW5nZXM6Itit2YHYuCDYp9mE2KrYutmK2YrYsdin2KoiLG5vRGF0YToi2YTYpyDZitmI2KzYryDYtNmK2KEg2KjYudivIixlcnJvcjoi2K7Yt9ijIixjb3BpZWQ6Itiq2YUg2KfZhNmG2LPYriIsY29weToi2YbYs9iuIixsYW5ndWFnZToi2KfZhNmE2LrYqSIsc3RhdHVzOiLYp9mE2K3Yp9mE2KkiLGNyaXRpY2FsOiLYrdix2KwiLGhpZ2g6Iti52KfZhNmKIixtZWRpdW06ItmF2KrZiNiz2LciLGxvdzoi2YXZhtiu2YHYtiIsaW5mbzoi2YXYudmE2YjZhdipIix1cGxvYWRBcGs6Itin2K7YqtixINmF2YTZgSBBUEsiLHVwbG9hZENvZGU6Itin2K7YqtixINmF2YTZgdin2Kog2KfZhNmD2YjYryAo2KPZiCDYp9mE2LXZgiDZgdmKINin2YTYtdmG2K/ZiNmCKSIscGFzdGVDb2RlOiLYp9mE2LXZgiDYp9mE2YPZiNivINmH2YbYpyAo2YXZhNmBINmI2KfYrdivKSIsb3JQYXN0ZToi2KPZiCDYp9mE2LXZgiIsc2Nhbm5pbmc6Itis2KfYsdmNINin2YTZgdit2LXigKYiLG9wZW5SZXBvcnQ6ItmB2KrYrSDYp9mE2KrZgtix2YrYsSIsbmVlZEtleToi2KPYttmBINmF2YHYqtin2K0g2KfZhNmG2YXZiNiw2Kwg2YXZhiDYp9mE2KXYudiv2KfYr9in2Kog2YTYqti02LrZitmEINin2YTZhdit2KfYr9ir2KkuIn0sZW46e2FwcE5hbWU6IkRBUksgQUkgUFJPIix0YWdsaW5lOiJBSSBwbGF0Zm9ybSBhbmQgY3liZXItc2VjdXJpdHkgY2VudGVyIixsb2dpbjoiU2lnbiBpbiIscmVnaXN0ZXI6IkNyZWF0ZSBhY2NvdW50IixlbWFpbDoiRW1haWwiLHBhc3N3b3JkOiJQYXNzd29yZCIsbmFtZToiTmFtZSIsc2lnbkluOiJTaWduIGluIixzaWduVXA6IkNyZWF0ZSBhY2NvdW50IixzaWduT3V0OiJTaWduIG91dCIsbmVlZEFjY291bnQ6Ik5vIGFjY291bnQ/IENyZWF0ZSBvbmUiLGhhdmVBY2NvdW50OiJIYXZlIGFuIGFjY291bnQ/IFNpZ24gaW4iLGNoYXQ6IkNoYXQiLHNlY3VyaXR5OiJTZWN1cml0eSBjZW50ZXIiLHByb2dyYW1taW5nOiJQcm9ncmFtbWluZyBjZW50ZXIiLGFkbWluOiJBZG1pbiIsc2V0dGluZ3M6IlNldHRpbmdzIixuZXdDaGF0OiJOZXcgY2hhdCIsY29udmVyc2F0aW9uczoiQ29udmVyc2F0aW9ucyIsdHlwZU1lc3NhZ2U6IlR5cGUgeW91ciBtZXNzYWdl4oCmIixzZW5kOiJTZW5kIixhdHRhY2g6IkF0dGFjaCBmaWxlIixtb2RlOiJNb2RlIixnZW5lcmFsOiJHZW5lcmFsIixjb2RlTW9kZToiQ29kZSIsc2VjdXJpdHlNb2RlOiJTZWN1cml0eSIsZW1wdHlDaGF0OiJTdGFydCBhIG5ldyBjb252ZXJzYXRpb24iLHRoaW5raW5nOiJUaGlua2luZ+KApiIsd2Vic2l0ZToiV2Vic2l0ZSBzY2FuIixhcGlTY2FuOiJBUEkgc2NhbiIsY29kZVNjYW46IkNvZGUgc2NhbiIsYXBrU2NhbjoiQVBLIHNjYW4iLHRhcmdldDoiVGFyZ2V0IixzY29wZVRpdGxlOiJTY2FuIHNjb3BlIGNvbmZpcm1hdGlvbiIsc2NvcGVUZXh0OiJJIGNvbmZpcm0gSSBvd24gdGhpcyB0YXJnZXQgb3IgaGF2ZSB3cml0dGVuIGF1dGhvcmlzYXRpb24gdG8gdGVzdCBpdC4gVGhlIHNjYW4gaXMgcGFzc2l2ZSBhbmQgZG9lcyBub3QgZXhwbG9pdCB2dWxuZXJhYmlsaXRpZXMuIixzY29wZU5vdGU6IlNjb3BlIG5vdGUgKGUuZy4gbXkgc2l0ZSBjb21wYW55LmNvbSkiLHJ1blNjYW46IlJ1biBzY2FuIixzY29yZToiU2NvcmUiLGZpbmRpbmdzOiJGaW5kaW5ncyIsZml4OiJSZWNvbW1lbmRlZCBmaXgiLGhpc3Rvcnk6IlByZXZpb3VzIHNjYW5zIixyZXBvcnQ6IlJlcG9ydCIsYWlSZXZpZXc6IkFJIHJldmlldyIsZ2VuZXJhdGU6IkdlbmVyYXRlIHByb2plY3QiLHByb2plY3RLaW5kOiJQcm9qZWN0IGtpbmQiLHByb2plY3ROYW1lOiJQcm9qZWN0IG5hbWUiLGRlc2NyaXB0aW9uOiJEZXNjcmlwdGlvbiIsZmVhdHVyZXM6IkZlYXR1cmVzIChvbmUgcGVyIGxpbmUpIixlbnRpdGllczoiRW50aXRpZXMvdGFibGVzIChvbmUgcGVyIGxpbmUpIixwcm9qZWN0czoiWW91ciBwcm9qZWN0cyIsZG93bmxvYWQ6IkRvd25sb2FkIix1c2VyczoiVXNlcnMiLHN0YXRzOiJTdGF0cyIsYXVkaXRMb2c6IkF1ZGl0IGxvZyIsYXBpS2V5OiJNb2RlbCBBUEkga2V5Iixwcm92aWRlcjoiUHJvdmlkZXIiLG1vZGVsOiJNb2RlbCAob3B0aW9uYWwpIix0ZXN0S2V5OiJUZXN0IGtleSIsc2F2ZToiU2F2ZSIsa2V5U2F2ZWQ6IlNhdmVkIixrZXlIaW50OiJUaGUga2V5IGlzIGVuY3J5cHRlZCBvbiB0aGUgc2VydmVyIGFuZCBuZXZlciBzaG93biBhZ2FpbiBhZnRlciBzYXZpbmcuIixwbGFuOiJQbGFuIixyb2xlOiJSb2xlIixzYXZlQ2hhbmdlczoiU2F2ZSBjaGFuZ2VzIixub0RhdGE6Ik5vdGhpbmcgeWV0IixlcnJvcjoiRXJyb3IiLGNvcGllZDoiQ29waWVkIixjb3B5OiJDb3B5IixsYW5ndWFnZToiTGFuZ3VhZ2UiLHN0YXR1czoiU3RhdHVzIixjcml0aWNhbDoiQ3JpdGljYWwiLGhpZ2g6IkhpZ2giLG1lZGl1bToiTWVkaXVtIixsb3c6IkxvdyIsaW5mbzoiSW5mbyIsdXBsb2FkQXBrOiJDaG9vc2UgQVBLIGZpbGUiLHVwbG9hZENvZGU6IkNob29zZSBjb2RlIGZpbGVzIChvciBwYXN0ZSBiZWxvdykiLHBhc3RlQ29kZToiUGFzdGUgY29kZSBoZXJlIChzaW5nbGUgZmlsZSkiLG9yUGFzdGU6Im9yIHBhc3RlIixzY2FubmluZzoiU2Nhbm5pbmfigKYiLG9wZW5SZXBvcnQ6Ik9wZW4gcmVwb3J0IixuZWVkS2V5OiJBZGQgeW91ciBtb2RlbCBBUEkga2V5IGluIFNldHRpbmdzIHRvIHVzZSBjaGF0LiJ9fTtmdW5jdGlvbiBqKGUsdCl7cmV0dXJuIFdmW2VdW3RdfHxTdHJpbmcodCl9ZnVuY3Rpb24gS2Yoe2xhbmc6ZSxvbkxhbmc6dCxvbkF1dGg6bn0pe2NvbnN0W3IsbF09ei51c2VTdGF0ZSgibG9naW4iKSxbaSxvXT16LnVzZVN0YXRlKCIiKSxbcyxhXT16LnVzZVN0YXRlKCIiKSxbZixoXT16LnVzZVN0YXRlKCIiKSxbeSx2XT16LnVzZVN0YXRlKCIiKSxbdyxTXT16LnVzZVN0YXRlKCExKTthc3luYyBmdW5jdGlvbiBrKFIpe1IucHJldmVudERlZmF1bHQoKSxTKCEwKSx2KCIiKTt0cnl7Y29uc3QgZD1yPT09ImxvZ2luIj8iL2FwaS9hdXRoL2xvZ2luIjoiL2FwaS9hdXRoL3JlZ2lzdGVyIixjPXI9PT0ibG9naW4iP3tlbWFpbDppLHBhc3N3b3JkOnN9OntlbWFpbDppLHBhc3N3b3JkOnMsbmFtZTpmLGxhbmc6ZX0scD1hd2FpdCBVLnBvc3QoZCxjKTtRaShwLnRva2VuKSxuKHAudXNlcil9Y2F0Y2goZCl7dihkLm1lc3NhZ2V8fCJlcnJvciIpfWZpbmFsbHl7UyghMSl9fXJldHVybiB1LmpzeHMoImRpdiIse2NsYXNzTmFtZToiYXV0aC13cmFwIixjaGlsZHJlbjpbdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImF1dGgtc2lkZSIsY2hpbGRyZW46W3UuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJsb2dvIGJpZyIsY2hpbGRyZW46WyJEQVJLIix1LmpzeCgic3BhbiIse2NoaWxkcmVuOiJBSSJ9KSwiUFJPIl19KSx1LmpzeCgicCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOmooZSwidGFnbGluZSIpfSksdS5qc3hzKCJ1bCIse2NsYXNzTmFtZToiYXV0aC1saXN0IixjaGlsZHJlbjpbdS5qc3goImxpIix7Y2hpbGRyZW46ItmF2K3Yp9iv2KvYqSDYsNmD2KfYoSDYp9i12LfZhtin2LnZiiDYqNmF2YHYqtin2K3ZgyDYp9mE2K7Yp9i1In0pLHUuanN4KCJsaSIse2NoaWxkcmVuOiLZgdit2LUg2KPZhdmG2Yog2LPZhNio2Yog2YTZhdmI2KfZgti52YMg2YhBUElz2YMg2YjYo9mD2YjYp9iv2YMg2YjYqti32KjZitmC2KfYqtmDIn0pLHUuanN4KCJsaSIse2NoaWxkcmVuOiLYqtmI2YTZitivINmF2LTYp9ix2YrYuSDZg9in2YXZhNipOiDZhdmI2KfZgti52IwgQVBJc9iMINmC2YjYp9i52K8g2KjZitin2YbYp9iq2Iwg2KrYt9io2YrZgtin2Kog2KPZhtiv2LHZiNmK2K8ifSldfSksdS5qc3goImRpdiIse2NsYXNzTmFtZToic2NhbmxpbmUifSldfSksdS5qc3hzKCJmb3JtIix7Y2xhc3NOYW1lOiJhdXRoLWNhcmQiLG9uU3VibWl0OmssY2hpbGRyZW46W3UuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJyb3cgYmV0d2VlbiIsY2hpbGRyZW46W3UuanN4KCJoMiIse2NoaWxkcmVuOnI9PT0ibG9naW4iP2ooZSwic2lnbkluIik6aihlLCJzaWduVXAiKX0pLHUuanN4KCJidXR0b24iLHt0eXBlOiJidXR0b24iLGNsYXNzTmFtZToiZ2hvc3Qgc20iLG9uQ2xpY2s6KCk9PnQoZT09PSJhciI/ImVuIjoiYXIiKSxjaGlsZHJlbjplPT09ImFyIj8iRU4iOiLYuSJ9KV19KSxyPT09InJlZ2lzdGVyIiYmdS5qc3hzKCJsYWJlbCIse2NoaWxkcmVuOltqKGUsIm5hbWUiKSx1LmpzeCgiaW5wdXQiLHt2YWx1ZTpmLG9uQ2hhbmdlOlI9PmgoUi50YXJnZXQudmFsdWUpLHBsYWNlaG9sZGVyOiLZhdit2YXYryIsYXV0b0NvbXBsZXRlOiJuYW1lIn0pXX0pLHUuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJlbWFpbCIpLHUuanN4KCJpbnB1dCIse3R5cGU6ImVtYWlsIixyZXF1aXJlZDohMCx2YWx1ZTppLG9uQ2hhbmdlOlI9Pm8oUi50YXJnZXQudmFsdWUpLHBsYWNlaG9sZGVyOiJ5b3VAZXhhbXBsZS5jb20iLGF1dG9Db21wbGV0ZToiZW1haWwifSldfSksdS5qc3hzKCJsYWJlbCIse2NoaWxkcmVuOltqKGUsInBhc3N3b3JkIiksdS5qc3goImlucHV0Iix7dHlwZToicGFzc3dvcmQiLHJlcXVpcmVkOiEwLG1pbkxlbmd0aDo4LHZhbHVlOnMsb25DaGFuZ2U6Uj0+YShSLnRhcmdldC52YWx1ZSkscGxhY2Vob2xkZXI6IuKAouKAouKAouKAouKAouKAouKAouKAoiIsYXV0b0NvbXBsZXRlOnI9PT0ibG9naW4iPyJjdXJyZW50LXBhc3N3b3JkIjoibmV3LXBhc3N3b3JkIn0pXX0pLHkmJnUuanN4KCJkaXYiLHtjbGFzc05hbWU6ImFsZXJ0IixjaGlsZHJlbjp5fSksdS5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToicHJpbWFyeSIsZGlzYWJsZWQ6dyxjaGlsZHJlbjp3PyLigKYiOnI9PT0ibG9naW4iP2ooZSwic2lnbkluIik6aihlLCJzaWduVXAiKX0pLHUuanN4KCJidXR0b24iLHt0eXBlOiJidXR0b24iLGNsYXNzTmFtZToibGluayIsb25DbGljazooKT0+bChyPT09ImxvZ2luIj8icmVnaXN0ZXIiOiJsb2dpbiIpLGNoaWxkcmVuOnI9PT0ibG9naW4iP2ooZSwibmVlZEFjY291bnQiKTpqKGUsImhhdmVBY2NvdW50Iil9KV19KV19KX1mdW5jdGlvbiBRZihlKXtyZXR1cm4gZS5zcGxpdCgvYGBgLykubWFwKChuLHIpPT57aWYociUyPT09MSl7Y29uc3QgbD1uLnJlcGxhY2UoL15bYS16QS1aMC05KyMuLV0qXG4vLCIiKTtyZXR1cm4gdS5qc3hzKCJwcmUiLHtjbGFzc05hbWU6ImNvZGUiLGNoaWxkcmVuOlt1LmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJjb3B5IixvbkNsaWNrOigpPT5uYXZpZ2F0b3IuY2xpcGJvYXJkLndyaXRlVGV4dChsKSxjaGlsZHJlbjoiY29weSJ9KSxsXX0scil9cmV0dXJuIHUuanN4KCJwIix7Y2xhc3NOYW1lOiJ0ZXh0IixjaGlsZHJlbjpufSxyKX0pfWZ1bmN0aW9uIEdmKHtsYW5nOmUsdXNlcjp0fSl7dmFyICQ7Y29uc3RbbixyXT16LnVzZVN0YXRlKFtdKSxbbCxpXT16LnVzZVN0YXRlKG51bGwpLFtvLHNdPXoudXNlU3RhdGUoW10pLFthLGZdPXoudXNlU3RhdGUoIiIpLFtoLHldPXoudXNlU3RhdGUoImdlbmVyYWwiKSxbdix3XT16LnVzZVN0YXRlKCExKSxbUyxrXT16LnVzZVN0YXRlKCIiKSxbUixkXT16LnVzZVN0YXRlKFtdKSxjPXoudXNlUmVmKG51bGwpO3oudXNlRWZmZWN0KCgpPT57cCgpfSxbXSksei51c2VFZmZlY3QoKCk9Pnt2YXIgbTsobT1jLmN1cnJlbnQpPT1udWxsfHxtLnNjcm9sbEludG9WaWV3KHtiZWhhdmlvcjoic21vb3RoIn0pfSxbbyx2XSk7YXN5bmMgZnVuY3Rpb24gcCgpe2NvbnN0IG09YXdhaXQgVS5nZXQoIi9hcGkvY29udmVyc2F0aW9ucyIpLmNhdGNoKCgpPT4oe2NvbnZlcnNhdGlvbnM6W119KSk7cihtLmNvbnZlcnNhdGlvbnMpLG0uY29udmVyc2F0aW9uc1swXSYmIWwmJmcobS5jb252ZXJzYXRpb25zWzBdLmlkKX1hc3luYyBmdW5jdGlvbiBnKG0pe2kobSksaygiIik7Y29uc3QgTz1hd2FpdCBVLmdldChgL2FwaS9jb252ZXJzYXRpb25zLyR7bX1gKS5jYXRjaCgoKT0+bnVsbCk7TyYmKHMoTy5tZXNzYWdlcykseShPLmNvbnZlcnNhdGlvbi5tb2RlKSl9YXN5bmMgZnVuY3Rpb24gRSgpe2NvbnN0IG09YXdhaXQgVS5wb3N0KCIvYXBpL2NvbnZlcnNhdGlvbnMiLHt0aXRsZToi2YXYrdin2K/Yq9ipINis2K/Zitiv2KkiLG1vZGU6aH0pO3IoW20uY29udmVyc2F0aW9uLC4uLm5dKSxpKG0uY29udmVyc2F0aW9uLmlkKSxzKFtdKSxkKFtdKX1hc3luYyBmdW5jdGlvbiBfKG0pe2F3YWl0IFUuZGVsKGAvYXBpL2NvbnZlcnNhdGlvbnMvJHttfWApLmNhdGNoKCgpPT5udWxsKSxyKG4uZmlsdGVyKE89Pk8uaWQhPT1tKSksbD09PW0mJihpKG51bGwpLHMoW10pKX1hc3luYyBmdW5jdGlvbiBQKG0pe3RyeXtjb25zdCBPPWF3YWl0IFUucmF3KGAvYXBpL2ZpbGVzP2ZpbGVuYW1lPSR7ZW5jb2RlVVJJQ29tcG9uZW50KG0ubmFtZSl9YCxtLHsiY29udGVudC10eXBlIjptLnR5cGV8fCJhcHBsaWNhdGlvbi9vY3RldC1zdHJlYW0ifSk7ZCh0ZT0+Wy4uLnRlLE8uZmlsZV0pLE8uZmlsZS5leHRyYWN0ZWR8fGsoItiq2YUg2LHZgdi5INin2YTZhdmE2YEg2YTZg9mGINmE2Kcg2YrZhdmD2YYg2KfYs9iq2K7Ysdin2Kwg2YbYtSDZhdmG2YcgKNmG2YjYuSDYutmK2LEg2YXYr9i52YjZhSkuIil9Y2F0Y2goTyl7ayhPLm1lc3NhZ2UpfX1hc3luYyBmdW5jdGlvbiBMKCl7Y29uc3QgbT1hLnRyaW0oKTtpZighbXx8dilyZXR1cm47bGV0IE89bDtpZighTyl7Y29uc3QgdGU9YXdhaXQgVS5wb3N0KCIvYXBpL2NvbnZlcnNhdGlvbnMiLHt0aXRsZTptLnNsaWNlKDAsNTApLG1vZGU6aH0pO089dGUuY29udmVyc2F0aW9uLmlkLHIoW3RlLmNvbnZlcnNhdGlvbiwuLi5uXSksaShPKX13KCEwKSxrKCIiKSxmKCIiKSxzKHRlPT5bLi4udGUse2lkOmB0bXAtJHtEYXRlLm5vdygpfWAscm9sZToidXNlciIsY29udGVudDptLGNyZWF0ZWRfYXQ6bmV3IERhdGUoKS50b0lTT1N0cmluZygpfV0pO3RyeXtjb25zdCB0ZT1hd2FpdCBVLnBvc3QoYC9hcGkvY29udmVyc2F0aW9ucy8ke099L21lc3NhZ2VzYCx7Y29udGVudDptLGZpbGVJZHM6Ui5tYXAoUWU9PlFlLmlkKSxtb2RlOmh9KTtzKFFlPT5bLi4uUWUsdGUubWVzc2FnZV0pLGQoW10pO2NvbnN0IEtlPWF3YWl0IFUuZ2V0KCIvYXBpL2NvbnZlcnNhdGlvbnMiKTtyKEtlLmNvbnZlcnNhdGlvbnMpfWNhdGNoKHRlKXtrKHRlLm1lc3NhZ2UpLGYobSl9ZmluYWxseXt3KCExKX19cmV0dXJuIHUuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJjaGF0LWxheW91dCIsY2hpbGRyZW46W3UuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJjb252LWxpc3QiLGNoaWxkcmVuOlt1LmpzeHMoImJ1dHRvbiIse2NsYXNzTmFtZToicHJpbWFyeSBzbSBmdWxsIixvbkNsaWNrOkUsY2hpbGRyZW46WyIrICIsaihlLCJuZXdDaGF0IildfSksdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImNvbnYtc2Nyb2xsIixjaGlsZHJlbjpbbi5tYXAobT0+dS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6bS5pZD09PWw/ImNvbnYgYWN0aXZlIjoiY29udiIsb25DbGljazooKT0+ZyhtLmlkKSxjaGlsZHJlbjpbdS5qc3hzKCJkaXYiLHtjaGlsZHJlbjpbdS5qc3goInN0cm9uZyIse2NoaWxkcmVuOm0udGl0bGV9KSx1LmpzeCgic21hbGwiLHtjaGlsZHJlbjpuZXcgRGF0ZShtLnVwZGF0ZWRfYXQpLnRvTG9jYWxlU3RyaW5nKGU9PT0iYXIiPyJhci1FRyI6ImVuLUdCIil9KV19KSx1LmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJ4IixvbkNsaWNrOk89PntPLnN0b3BQcm9wYWdhdGlvbigpLF8obS5pZCl9LGNoaWxkcmVuOiLDlyJ9KV19LG0uaWQpKSwhbi5sZW5ndGgmJnUuanN4KCJwIix7Y2xhc3NOYW1lOiJtdXRlZCBzbWFsbCIsY2hpbGRyZW46aihlLCJub0RhdGEiKX0pXX0pXX0pLHUuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJjaGF0LW1haW4iLGNoaWxkcmVuOlt1LmpzeHMoImhlYWRlciIse2NsYXNzTmFtZToiY2hhdC1oZWFkIixjaGlsZHJlbjpbdS5qc3hzKCJkaXYiLHtjaGlsZHJlbjpbdS5qc3goInN0cm9uZyIse2NoaWxkcmVuOigoJD1uLmZpbmQobT0+bS5pZD09PWwpKT09bnVsbD92b2lkIDA6JC50aXRsZSl8fGooZSwiY2hhdCIpfSksdS5qc3goInNtYWxsIix7Y2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46dC5oYXNfa2V5P2Ake3QucHJvdmlkZXJ9JHt0Lm1vZGVsPyIgwrcgIit0Lm1vZGVsOiIifWA6aihlLCJuZWVkS2V5Iil9KV19KSx1LmpzeHMoInNlbGVjdCIse3ZhbHVlOmgsb25DaGFuZ2U6bT0+eShtLnRhcmdldC52YWx1ZSksY2xhc3NOYW1lOiJzZWxlY3QiLGNoaWxkcmVuOlt1LmpzeCgib3B0aW9uIix7dmFsdWU6ImdlbmVyYWwiLGNoaWxkcmVuOmooZSwiZ2VuZXJhbCIpfSksdS5qc3goIm9wdGlvbiIse3ZhbHVlOiJjb2RlIixjaGlsZHJlbjpqKGUsImNvZGVNb2RlIil9KSx1LmpzeCgib3B0aW9uIix7dmFsdWU6InNlY3VyaXR5IixjaGlsZHJlbjpqKGUsInNlY3VyaXR5TW9kZSIpfSldfSldfSksdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6Im1lc3NhZ2VzIixjaGlsZHJlbjpbIW8ubGVuZ3RoJiZ1LmpzeHMoImRpdiIse2NsYXNzTmFtZToiZW1wdHkiLGNoaWxkcmVuOlt1LmpzeHMoImRpdiIse2NsYXNzTmFtZToibG9nbyIsY2hpbGRyZW46WyJEQVJLIix1LmpzeCgic3BhbiIse2NoaWxkcmVuOiJBSSJ9KSwiUFJPIl19KSx1LmpzeCgicCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOmooZSwiZW1wdHlDaGF0Iil9KV19KSxvLm1hcChtPT51LmpzeCgiZGl2Iix7Y2xhc3NOYW1lOmBtc2cgJHttLnJvbGV9YCxjaGlsZHJlbjp1LmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJidWJibGUiLGNoaWxkcmVuOlFmKG0uY29udGVudCl9KX0sbS5pZCkpLHYmJnUuanN4KCJkaXYiLHtjbGFzc05hbWU6Im1zZyBhc3Npc3RhbnQiLGNoaWxkcmVuOnUuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJidWJibGUgdHlwaW5nIixjaGlsZHJlbjpbdS5qc3goInNwYW4iLHt9KSx1LmpzeCgic3BhbiIse30pLHUuanN4KCJzcGFuIix7fSldfSl9KSx1LmpzeCgiZGl2Iix7cmVmOmN9KV19KSxTJiZ1LmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJhbGVydCBpbmxpbmUiLGNoaWxkcmVuOlN9KSxSLmxlbmd0aD4wJiZ1LmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJjaGlwcyIsY2hpbGRyZW46Ui5tYXAobT0+dS5qc3hzKCJzcGFuIix7Y2xhc3NOYW1lOiJjaGlwIixjaGlsZHJlbjpbbS5maWxlbmFtZSx1LmpzeCgiYnV0dG9uIix7b25DbGljazooKT0+ZChSLmZpbHRlcihPPT5PLmlkIT09bS5pZCkpLGNoaWxkcmVuOiLDlyJ9KV19LG0uaWQpKX0pLHUuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJjb21wb3NlciIsY2hpbGRyZW46W3UuanN4cygibGFiZWwiLHtjbGFzc05hbWU6ImF0dGFjaCIsdGl0bGU6aihlLCJhdHRhY2giKSxjaGlsZHJlbjpbIvCfk44iLHUuanN4KCJpbnB1dCIse3R5cGU6ImZpbGUiLGhpZGRlbjohMCxvbkNoYW5nZTptPT57dmFyIE87cmV0dXJuKChPPW0udGFyZ2V0LmZpbGVzKT09bnVsbD92b2lkIDA6T1swXSkmJlAobS50YXJnZXQuZmlsZXNbMF0pfX0pXX0pLHUuanN4KCJ0ZXh0YXJlYSIse3ZhbHVlOmEscGxhY2Vob2xkZXI6aihlLCJ0eXBlTWVzc2FnZSIpLG9uQ2hhbmdlOm09PmYobS50YXJnZXQudmFsdWUpLG9uS2V5RG93bjptPT57bS5rZXk9PT0iRW50ZXIiJiYhbS5zaGlmdEtleSYmKG0ucHJldmVudERlZmF1bHQoKSxMKCkpfSxyb3dzOjF9KSx1LmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJwcmltYXJ5IixvbkNsaWNrOkwsZGlzYWJsZWQ6dnx8IWEudHJpbSgpLGNoaWxkcmVuOmooZSwic2VuZCIpfSldfSldfSldfSl9Y29uc3QgRXQ9e2NyaXRpY2FsOiIjZmYyZDU1IixoaWdoOiIjZmY2YjM1IixtZWRpdW06IiNmZmIwMjAiLGxvdzoiIzNiYTdmZiIsaW5mbzoiIzhhOGY5OCJ9O2Z1bmN0aW9uIFlmKHtsYW5nOmV9KXtjb25zdFt0LG5dPXoudXNlU3RhdGUoIndlYnNpdGUiKSxbcixsXT16LnVzZVN0YXRlKCIiKSxbaSxvXT16LnVzZVN0YXRlKCJHRVQiKSxbcyxhXT16LnVzZVN0YXRlKCExKSxbZixoXT16LnVzZVN0YXRlKCIiKSxbeSx2XT16LnVzZVN0YXRlKFtdKSxbdyxTXT16LnVzZVN0YXRlKCIiKSxbayxSXT16LnVzZVN0YXRlKG51bGwpLFtkLGNdPXoudXNlU3RhdGUobnVsbCksW3AsZ109ei51c2VTdGF0ZShbXSksW0UsX109ei51c2VTdGF0ZSghMSksW1AsTF09ei51c2VTdGF0ZSgiIiksWyQsbV09ei51c2VTdGF0ZSgiIik7ei51c2VFZmZlY3QoKCk9PntPKCl9LFtdKTthc3luYyBmdW5jdGlvbiBPKCl7Y29uc3QgTj1hd2FpdCBVLmdldCgiL2FwaS9zZWN1cml0eS9zY2FucyIpLmNhdGNoKCgpPT4oe3NjYW5zOltdfSkpO2coTi5zY2Fucyl9YXN5bmMgZnVuY3Rpb24gdGUoTil7aWYoIU4pcmV0dXJuO2NvbnN0IGxlPVtdO2Zvcihjb25zdCBDIG9mIEFycmF5LmZyb20oTikuc2xpY2UoMCw0MCkpQy5zaXplPjRlNXx8bGUucHVzaCh7bmFtZTpDLm5hbWUsY29udGVudDphd2FpdCBDLnRleHQoKX0pO3YobGUpfWFzeW5jIGZ1bmN0aW9uIEtlKCl7XyghMCksTCgiIiksbSgiIiksYyhudWxsKTt0cnl7bGV0IE47aWYodD09PSJ3ZWJzaXRlIilOPWF3YWl0IFUucG9zdCgiL2FwaS9zZWN1cml0eS93ZWJzaXRlIix7dXJsOnIsYXV0aG9yaXplZDpzLHNjb3BlX25vdGU6Zn0pO2Vsc2UgaWYodD09PSJhcGkiKU49YXdhaXQgVS5wb3N0KCIvYXBpL3NlY3VyaXR5L2FwaSIse3VybDpyLG1ldGhvZDppLGF1dGhvcml6ZWQ6cyxzY29wZV9ub3RlOmZ9KTtlbHNlIGlmKHQ9PT0iY29kZSIpe2NvbnN0IGxlPXkubGVuZ3RoP3k6dy50cmltKCk/W3tuYW1lOiJwYXN0ZWQudHh0Iixjb250ZW50Ond9XTpbXTtpZighbGUubGVuZ3RoKXRocm93IG5ldyBFcnJvcigi2KfYsdmB2Lkg2YXZhNmB2KfYqiDYo9mIINin2YTYtdmCINmD2YjYr9mL2KciKTtOPWF3YWl0IFUucG9zdCgiL2FwaS9zZWN1cml0eS9jb2RlIix7ZmlsZXM6bGUsYXV0aG9yaXplZDpzLHNjb3BlX25vdGU6Zn0pfWVsc2V7aWYoIWspdGhyb3cgbmV3IEVycm9yKCLYp9iu2KrYsSDZhdmE2YEgQVBLIik7Tj1hd2FpdCBVLnJhdyhgL2FwaS9zZWN1cml0eS9hcGs/YXV0aG9yaXplZD0ke3N9JnNjb3BlX25vdGU9JHtlbmNvZGVVUklDb21wb25lbnQoZil9JmZpbGVuYW1lPSR7ZW5jb2RlVVJJQ29tcG9uZW50KGsubmFtZSl9YCxrLHsiY29udGVudC10eXBlIjoiYXBwbGljYXRpb24vb2N0ZXQtc3RyZWFtIn0pfWMoTi5zY2FuKSxPKCl9Y2F0Y2goTil7TChOLm1lc3NhZ2UpfWZpbmFsbHl7XyghMSl9fWFzeW5jIGZ1bmN0aW9uIFFlKE4sbGU9ITEpe2NvbnN0IEM9amwoKSxNPWF3YWl0KGF3YWl0IGZldGNoKGAke1ZvfS9hcGkvc2VjdXJpdHkvc2NhbnMvJHtOfS9yZXBvcnQke2xlPyI/Zm9ybWF0PW1kIjoiIn1gLHtoZWFkZXJzOkM/e2F1dGhvcml6YXRpb246YEJlYXJlciAke0N9YH06e319KSkuYmxvYigpLFY9VVJMLmNyZWF0ZU9iamVjdFVSTChNKTtpZihsZSl7Y29uc3QgWD1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCJhIik7WC5ocmVmPVYsWC5kb3dubG9hZD1gZGFyay1haS1wcm8tcmVwb3J0LSR7Tn0ubWRgLFguY2xpY2soKX1lbHNlIHdpbmRvdy5vcGVuKFYsIl9ibGFuayIpO3NldFRpbWVvdXQoKCk9PlVSTC5yZXZva2VPYmplY3RVUkwoViksNmU0KX1hc3luYyBmdW5jdGlvbiBObCgpe2lmKGQhPW51bGwmJmQuaWQpe20oIuKApiIpO3RyeXtjb25zdCBOPWF3YWl0IFUucG9zdChgL2FwaS9zZWN1cml0eS9zY2Fucy8ke2QuaWR9L2FpLXJldmlld2Ase30pO20oTi5yZXZpZXcpfWNhdGNoKE4pe20oYOKaoCAke04ubWVzc2FnZX1gKX19fXJldHVybiB1LmpzeHMoImRpdiIse2NsYXNzTmFtZToicGFnZSIsY2hpbGRyZW46W3UuanN4KCJoZWFkZXIiLHtjbGFzc05hbWU6InBhZ2UtaGVhZCIsY2hpbGRyZW46dS5qc3hzKCJkaXYiLHtjaGlsZHJlbjpbdS5qc3goImgxIix7Y2hpbGRyZW46aihlLCJzZWN1cml0eSIpfSksdS5qc3goInAiLHtjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjoi2YHYrdi1INiz2YTYqNmKINi52YTZiSDYo9i12YjZhCDYqtmF2YTZg9mH2Kcg2KPZiCDZhdi12LHZkditINmE2YMg2KjZgdit2LXZh9inIOKAlCDYqNiv2YjZhiDYp9iz2KrYutmE2KfZhCDYq9i62LHYp9iqLiJ9KV19KX0pLHUuanN4KCJkaXYiLHtjbGFzc05hbWU6InRhYnMiLGNoaWxkcmVuOlsid2Vic2l0ZSIsImFwaSIsImNvZGUiLCJhcGsiXS5tYXAoTj0+dS5qc3goImJ1dHRvbiIse2NsYXNzTmFtZTp0PT09Tj8idGFiIGFjdGl2ZSI6InRhYiIsb25DbGljazooKT0+e24oTiksYyhudWxsKX0sY2hpbGRyZW46Tj09PSJ3ZWJzaXRlIj9qKGUsIndlYnNpdGUiKTpOPT09ImFwaSI/aihlLCJhcGlTY2FuIik6Tj09PSJjb2RlIj9qKGUsImNvZGVTY2FuIik6aihlLCJhcGtTY2FuIil9LE4pKX0pLHUuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCIsY2hpbGRyZW46Wyh0PT09IndlYnNpdGUifHx0PT09ImFwaSIpJiZ1LmpzeHMoImRpdiIse2NsYXNzTmFtZToicm93IGdhcCB3cmFwIixjaGlsZHJlbjpbdS5qc3goImlucHV0Iix7Y2xhc3NOYW1lOiJncm93IixwbGFjZWhvbGRlcjoiaHR0cHM6Ly9leGFtcGxlLmNvbSIsdmFsdWU6cixvbkNoYW5nZTpOPT5sKE4udGFyZ2V0LnZhbHVlKX0pLHQ9PT0iYXBpIiYmdS5qc3goInNlbGVjdCIse2NsYXNzTmFtZToic2VsZWN0Iix2YWx1ZTppLG9uQ2hhbmdlOk49Pm8oTi50YXJnZXQudmFsdWUpLGNoaWxkcmVuOlsiR0VUIiwiUE9TVCIsIlBVVCIsIlBBVENIIiwiREVMRVRFIiwiT1BUSU9OUyJdLm1hcChOPT51LmpzeCgib3B0aW9uIix7Y2hpbGRyZW46Tn0sTikpfSldfSksdD09PSJjb2RlIiYmdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InN0YWNrIixjaGlsZHJlbjpbdS5qc3goImlucHV0Iix7dHlwZToiZmlsZSIsbXVsdGlwbGU6ITAsb25DaGFuZ2U6Tj0+dGUoTi50YXJnZXQuZmlsZXMpLGFjY2VwdDoiLmpzLC5qc3gsLnRzLC50c3gsLnB5LC5qYXZhLC5rdCwuYywuY3BwLC5oLC5waHAsLnNxbCwuanNvbiwuZW52LC50eHQifSksdS5qc3goInRleHRhcmVhIix7Y2xhc3NOYW1lOiJjb2RlLWlucHV0Iixyb3dzOjYscGxhY2Vob2xkZXI6aihlLCJwYXN0ZUNvZGUiKSx2YWx1ZTp3LG9uQ2hhbmdlOk49PlMoTi50YXJnZXQudmFsdWUpfSkseS5sZW5ndGg+MCYmdS5qc3hzKCJzbWFsbCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOlt5Lmxlbmd0aCwiINmF2YTZgTogIix5Lm1hcChOPT5OLm5hbWUpLmpvaW4oIiwgIildfSldfSksdD09PSJhcGsiJiZ1LmpzeCgiaW5wdXQiLHt0eXBlOiJmaWxlIixhY2NlcHQ6Ii5hcGsiLG9uQ2hhbmdlOk49Pnt2YXIgbGU7cmV0dXJuIFIoKChsZT1OLnRhcmdldC5maWxlcyk9PW51bGw/dm9pZCAwOmxlWzBdKXx8bnVsbCl9fSksdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InNjb3BlIixjaGlsZHJlbjpbdS5qc3hzKCJsYWJlbCIse2NsYXNzTmFtZToiY2hlY2siLGNoaWxkcmVuOlt1LmpzeCgiaW5wdXQiLHt0eXBlOiJjaGVja2JveCIsY2hlY2tlZDpzLG9uQ2hhbmdlOk49PmEoTi50YXJnZXQuY2hlY2tlZCl9KSx1LmpzeCgic3BhbiIse2NoaWxkcmVuOmooZSwic2NvcGVUZXh0Iil9KV19KSx1LmpzeCgiaW5wdXQiLHtwbGFjZWhvbGRlcjpqKGUsInNjb3BlTm90ZSIpLHZhbHVlOmYsb25DaGFuZ2U6Tj0+aChOLnRhcmdldC52YWx1ZSl9KV19KSx1LmpzeHMoImRpdiIse2NsYXNzTmFtZToicm93IGdhcCIsY2hpbGRyZW46W3UuanN4KCJidXR0b24iLHtjbGFzc05hbWU6InByaW1hcnkiLG9uQ2xpY2s6S2UsZGlzYWJsZWQ6RXx8IXN8fGYudHJpbSgpLmxlbmd0aDw4LGNoaWxkcmVuOkU/aihlLCJzY2FubmluZyIpOmooZSwicnVuU2NhbiIpfSksKGQ9PW51bGw/dm9pZCAwOmQuaWQpJiZ1LmpzeHModS5GcmFnbWVudCx7Y2hpbGRyZW46W3UuanN4KCJidXR0b24iLHtjbGFzc05hbWU6Imdob3N0IixvbkNsaWNrOigpPT5RZShkLmlkKSxjaGlsZHJlbjpqKGUsIm9wZW5SZXBvcnQiKX0pLHUuanN4KCJidXR0b24iLHtjbGFzc05hbWU6Imdob3N0IixvbkNsaWNrOk5sLGNoaWxkcmVuOmooZSwiYWlSZXZpZXciKX0pXX0pXX0pLFAmJnUuanN4KCJkaXYiLHtjbGFzc05hbWU6ImFsZXJ0IixjaGlsZHJlbjpQfSldfSksZCYmdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhbmVsIHJlc3VsdCIsY2hpbGRyZW46W3UuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJzY29yZS1saW5lIixjaGlsZHJlbjpbdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InNjb3JlLWJhZGdlIixzdHlsZTp7Y29sb3I6ZC5zY29yZT49NzU/IiMyOGQxN2MiOmQuc2NvcmU+PTUwPyIjZmZiMDIwIjoiI2ZmMmQ1NSJ9LGNoaWxkcmVuOltkLnNjb3JlLHUuanN4KCJzbWFsbCIse2NoaWxkcmVuOiIvMTAwIn0pXX0pLHUuanN4cygiZGl2Iix7Y2hpbGRyZW46W3UuanN4KCJzdHJvbmciLHtjaGlsZHJlbjpkLnRhcmdldH0pLHUuanN4KCJkaXYiLHtjbGFzc05hbWU6InNldi1yb3ciLGNoaWxkcmVuOk9iamVjdC5lbnRyaWVzKGQuY291bnRzfHx7fSkubWFwKChbTixsZV0pPT51LmpzeHMoInNwYW4iLHtjbGFzc05hbWU6InNldiIsc3R5bGU6e2NvbG9yOkV0W05dLGJvcmRlckNvbG9yOmAke0V0W05dfTU1YCxiYWNrZ3JvdW5kOmAke0V0W05dfTE4YH0sY2hpbGRyZW46W2ooZSxOKSwiOiAiLGxlXX0sTikpfSldfSldfSksdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImZpbmRpbmdzIixjaGlsZHJlbjpbZC5maW5kaW5ncy5tYXAoTj0+dS5qc3hzKCJhcnRpY2xlIix7Y2xhc3NOYW1lOiJmaW5kaW5nIixzdHlsZTp7Ym9yZGVySW5saW5lU3RhcnRDb2xvcjpFdFtOLnNldmVyaXR5XX0sY2hpbGRyZW46W3UuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJyb3cgYmV0d2VlbiIsY2hpbGRyZW46W3UuanN4KCJzdHJvbmciLHtjaGlsZHJlbjpOLnRpdGxlfSksdS5qc3goInNwYW4iLHtjbGFzc05hbWU6InNldiIsc3R5bGU6e2NvbG9yOkV0W04uc2V2ZXJpdHldLGJvcmRlckNvbG9yOmAke0V0W04uc2V2ZXJpdHldfTU1YCxiYWNrZ3JvdW5kOmAke0V0W04uc2V2ZXJpdHldfTE4YH0sY2hpbGRyZW46aihlLE4uc2V2ZXJpdHkpfSldfSksdS5qc3goInAiLHtjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjpOLmRldGFpbH0pLE4uZmlsZSYmdS5qc3hzKCJjb2RlIix7Y2xhc3NOYW1lOiJwYXRoIixjaGlsZHJlbjpbTi5maWxlLE4ubGluZT9gOiR7Ti5saW5lfWA6IiJdfSksTi5zbmlwcGV0JiZ1LmpzeCgicHJlIix7Y2xhc3NOYW1lOiJjb2RlIixjaGlsZHJlbjpOLnNuaXBwZXR9KSx1LmpzeHMoInAiLHtjbGFzc05hbWU6ImZpeCIsY2hpbGRyZW46W3UuanN4cygic3Ryb25nIix7Y2hpbGRyZW46W2ooZSwiZml4IiksIjogIl19KSxOLmZpeF19KV19LGAke04uaWR9LSR7Ti5saW5lfHwiIn1gKSksIWQuZmluZGluZ3MubGVuZ3RoJiZ1LmpzeCgicCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOmooZSwibm9EYXRhIil9KV19KSwkJiZ1LmpzeCgicHJlIix7Y2xhc3NOYW1lOiJjb2RlIHJldmlldyIsY2hpbGRyZW46JH0pXX0pLHUuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCIsY2hpbGRyZW46W3UuanN4KCJoMyIse2NoaWxkcmVuOmooZSwiaGlzdG9yeSIpfSksdS5qc3hzKCJ0YWJsZSIse2NsYXNzTmFtZToidGFibGUiLGNoaWxkcmVuOlt1LmpzeCgidGhlYWQiLHtjaGlsZHJlbjp1LmpzeHMoInRyIix7Y2hpbGRyZW46W3UuanN4KCJ0aCIse2NoaWxkcmVuOiLYp9mE2YbZiNi5In0pLHUuanN4KCJ0aCIse2NoaWxkcmVuOiLYp9mE2YfYr9mBIn0pLHUuanN4KCJ0aCIse2NoaWxkcmVuOmooZSwic2NvcmUiKX0pLHUuanN4KCJ0aCIse2NoaWxkcmVuOiLYp9mE2KrYp9ix2YrYriJ9KSx1LmpzeCgidGgiLHt9KV19KX0pLHUuanN4cygidGJvZHkiLHtjaGlsZHJlbjpbcC5tYXAoTj0+dS5qc3hzKCJ0ciIse2NoaWxkcmVuOlt1LmpzeCgidGQiLHtjaGlsZHJlbjpOLmtpbmR9KSx1LmpzeCgidGQiLHtjbGFzc05hbWU6ImVsbGlwc2lzIixjaGlsZHJlbjpOLnRhcmdldH0pLHUuanN4KCJ0ZCIse2NoaWxkcmVuOk4uc2NvcmV9KSx1LmpzeCgidGQiLHtjaGlsZHJlbjpuZXcgRGF0ZShOLmNyZWF0ZWRfYXQpLnRvTG9jYWxlU3RyaW5nKGU9PT0iYXIiPyJhci1FRyI6ImVuLUdCIil9KSx1LmpzeCgidGQiLHtjaGlsZHJlbjp1LmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJsaW5rIixvbkNsaWNrOigpPT5RZShOLmlkKSxjaGlsZHJlbjpqKGUsInJlcG9ydCIpfSl9KV19LE4uaWQpKSwhcC5sZW5ndGgmJnUuanN4KCJ0ciIse2NoaWxkcmVuOnUuanN4KCJ0ZCIse2NvbFNwYW46NSxjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjpqKGUsIm5vRGF0YSIpfSl9KV19KV19KV19KV19KX1mdW5jdGlvbiBYZih7bGFuZzplfSl7dmFyICQ7Y29uc3RbdCxuXT16LnVzZVN0YXRlKFtdKSxbcixsXT16LnVzZVN0YXRlKCJ3ZWJzaXRlIiksW2ksb109ei51c2VTdGF0ZSgiIiksW3MsYV09ei51c2VTdGF0ZSgiIiksW2YsaF09ei51c2VTdGF0ZSgiIiksW3ksdl09ei51c2VTdGF0ZSgiIiksW3csU109ei51c2VTdGF0ZSgiIiksW2ssUl09ei51c2VTdGF0ZShbXSksW2QsY109ei51c2VTdGF0ZSghMSksW3AsZ109ei51c2VTdGF0ZSgiIiksW0UsX109ei51c2VTdGF0ZShudWxsKTt6LnVzZUVmZmVjdCgoKT0+e1UuZ2V0KCIvYXBpL3Byb2dyYW1taW5nL2tpbmRzIikudGhlbihtPT5uKG0ua2luZHMpKS5jYXRjaCgoKT0+e30pLFAoKX0sW10pO2FzeW5jIGZ1bmN0aW9uIFAoKXtjb25zdCBtPWF3YWl0IFUuZ2V0KCIvYXBpL3Byb2dyYW1taW5nL3Byb2plY3RzIikuY2F0Y2goKCk9Pih7cHJvamVjdHM6W119KSk7UihtLnByb2plY3RzKX1hc3luYyBmdW5jdGlvbiBMKCl7YyghMCksZygiIiksXyhudWxsKTt0cnl7Y29uc3QgbT1hd2FpdCBVLnBvc3QoIi9hcGkvcHJvZ3JhbW1pbmcvZ2VuZXJhdGUiLHtraW5kOnIsbmFtZTppfHwi2YXYtNix2YjYudmKIixkZXNjcmlwdGlvbjpzLGZlYXR1cmVzOmYuc3BsaXQoYApgKS5tYXAoTz0+Ty50cmltKCkpLmZpbHRlcihCb29sZWFuKSxlbnRpdGllczp5LnNwbGl0KGAKYCkubWFwKE89Pk8udHJpbSgpKS5maWx0ZXIoQm9vbGVhbiksdXJsOnd8fHZvaWQgMH0pO18obS5wcm9qZWN0KSxQKCl9Y2F0Y2gobSl7ZyhtLm1lc3NhZ2UpfWZpbmFsbHl7YyghMSl9fXJldHVybiB1LmpzeHMoImRpdiIse2NsYXNzTmFtZToicGFnZSIsY2hpbGRyZW46W3UuanN4KCJoZWFkZXIiLHtjbGFzc05hbWU6InBhZ2UtaGVhZCIsY2hpbGRyZW46dS5qc3hzKCJkaXYiLHtjaGlsZHJlbjpbdS5qc3goImgxIix7Y2hpbGRyZW46aihlLCJwcm9ncmFtbWluZyIpfSksdS5qc3goInAiLHtjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjoi2YjZhNmR2K8g2YXYtNix2YjYudmL2Kcg2YPYp9mF2YTZi9inINio2YXZhNmB2KfYqiDYrdmC2YrZgtmK2Kkg2KzYp9mH2LLYqSDZhNmE2KrYtNi62YrZhCDZiNin2YTYqtit2YXZitmEINmD2YBaSVAuIn0pXX0pfSksdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhbmVsIixjaGlsZHJlbjpbdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImdyaWQyIixjaGlsZHJlbjpbdS5qc3hzKCJsYWJlbCIse2NoaWxkcmVuOltqKGUsInByb2plY3RLaW5kIiksdS5qc3goInNlbGVjdCIse2NsYXNzTmFtZToic2VsZWN0Iix2YWx1ZTpyLG9uQ2hhbmdlOm09PmwobS50YXJnZXQudmFsdWUpLGNoaWxkcmVuOih0Lmxlbmd0aD90Olt7aWQ6IndlYnNpdGUiLGxhYmVsOiLZhdmI2YLYuSJ9XSkubWFwKG09PnUuanN4KCJvcHRpb24iLHt2YWx1ZTptLmlkLGNoaWxkcmVuOm0ubGFiZWx9LG0uaWQpKX0pXX0pLHUuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJwcm9qZWN0TmFtZSIpLHUuanN4KCJpbnB1dCIse3ZhbHVlOmksb25DaGFuZ2U6bT0+byhtLnRhcmdldC52YWx1ZSkscGxhY2Vob2xkZXI6ItmF2KrYrNix2YoifSldfSldfSksdS5qc3hzKCJsYWJlbCIse2NoaWxkcmVuOltqKGUsImRlc2NyaXB0aW9uIiksdS5qc3goImlucHV0Iix7dmFsdWU6cyxvbkNoYW5nZTptPT5hKG0udGFyZ2V0LnZhbHVlKSxwbGFjZWhvbGRlcjoi2YXYqtis2LEg2KXZhNmD2KrYsdmI2YbZiiDYs9ix2YrYuSJ9KV19KSwocj09PSJ3ZWJzaXRlInx8cj09PSJyZWFjdCIpJiZ1LmpzeHMoImxhYmVsIix7Y2hpbGRyZW46W2ooZSwiZmVhdHVyZXMiKSx1LmpzeCgidGV4dGFyZWEiLHtyb3dzOjMsdmFsdWU6ZixvbkNoYW5nZTptPT5oKG0udGFyZ2V0LnZhbHVlKSxwbGFjZWhvbGRlcjpg2LPYsdi52KkK2KrYtdmF2YrZhSDZhdiq2KzYp9mI2KgK2K/YudmFINi52LHYqNmKYH0pXX0pLChyPT09ImFwaSJ8fHI9PT0iZGF0YWJhc2UiKSYmdS5qc3hzKCJsYWJlbCIse2NoaWxkcmVuOltqKGUsImVudGl0aWVzIiksdS5qc3goInRleHRhcmVhIix7cm93czozLHZhbHVlOnksb25DaGFuZ2U6bT0+dihtLnRhcmdldC52YWx1ZSkscGxhY2Vob2xkZXI6YHByb2R1Y3QKb3JkZXIKY3VzdG9tZXJgfSldfSkscj09PSJhbmRyb2lkIiYmdS5qc3hzKCJsYWJlbCIse2NoaWxkcmVuOlsi2LHYp9io2Lcg2KfZhNmF2YjZgti5INiv2KfYrtmEINin2YTYqti32KjZitmCIix1LmpzeCgiaW5wdXQiLHt2YWx1ZTp3LG9uQ2hhbmdlOm09PlMobS50YXJnZXQudmFsdWUpLHBsYWNlaG9sZGVyOiJodHRwczovL2V4YW1wbGUuY29tIn0pXX0pLHUuanN4KCJidXR0b24iLHtjbGFzc05hbWU6InByaW1hcnkiLG9uQ2xpY2s6TCxkaXNhYmxlZDpkLGNoaWxkcmVuOmQ/IuKApiI6aihlLCJnZW5lcmF0ZSIpfSkscCYmdS5qc3goImRpdiIse2NsYXNzTmFtZToiYWxlcnQiLGNoaWxkcmVuOnB9KSxFJiZ1LmpzeHMoImRpdiIse2NsYXNzTmFtZToibWFkZSIsY2hpbGRyZW46W3UuanN4cygiZGl2Iix7Y2hpbGRyZW46W3UuanN4KCJzdHJvbmciLHtjaGlsZHJlbjpFLm5hbWV9KSx1LmpzeHMoInNtYWxsIix7Y2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46WygoJD1FLmZpbGVzKT09bnVsbD92b2lkIDA6JC5sZW5ndGgpfHwwLCIg2YXZhNmBIl19KV19KSx1LmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJnaG9zdCIsb25DbGljazooKT0+cXMoYC9hcGkvcHJvZ3JhbW1pbmcvcHJvamVjdHMvJHtFLmlkfS9kb3dubG9hZGAsYCR7RS5uYW1lfS56aXBgKSxjaGlsZHJlbjpqKGUsImRvd25sb2FkIil9KV19KV19KSx1LmpzeHMoImRpdiIse2NsYXNzTmFtZToicGFuZWwiLGNoaWxkcmVuOlt1LmpzeCgiaDMiLHtjaGlsZHJlbjpqKGUsInByb2plY3RzIil9KSx1LmpzeHMoInRhYmxlIix7Y2xhc3NOYW1lOiJ0YWJsZSIsY2hpbGRyZW46W3UuanN4KCJ0aGVhZCIse2NoaWxkcmVuOnUuanN4cygidHIiLHtjaGlsZHJlbjpbdS5qc3goInRoIix7Y2hpbGRyZW46aihlLCJwcm9qZWN0TmFtZSIpfSksdS5qc3goInRoIix7Y2hpbGRyZW46aihlLCJwcm9qZWN0S2luZCIpfSksdS5qc3goInRoIix7Y2hpbGRyZW46Itin2YTYqtin2LHZitiuIn0pLHUuanN4KCJ0aCIse30pXX0pfSksdS5qc3hzKCJ0Ym9keSIse2NoaWxkcmVuOltrLm1hcChtPT51LmpzeHMoInRyIix7Y2hpbGRyZW46W3UuanN4KCJ0ZCIse2NoaWxkcmVuOm0ubmFtZX0pLHUuanN4KCJ0ZCIse2NoaWxkcmVuOm0ua2luZH0pLHUuanN4KCJ0ZCIse2NoaWxkcmVuOm5ldyBEYXRlKG0uY3JlYXRlZF9hdCkudG9Mb2NhbGVTdHJpbmcoZT09PSJhciI/ImFyLUVHIjoiZW4tR0IiKX0pLHUuanN4KCJ0ZCIse2NoaWxkcmVuOnUuanN4KCJidXR0b24iLHtjbGFzc05hbWU6ImxpbmsiLG9uQ2xpY2s6KCk9PnFzKGAvYXBpL3Byb2dyYW1taW5nL3Byb2plY3RzLyR7bS5pZH0vZG93bmxvYWRgLGAke20ubmFtZX0uemlwYCksY2hpbGRyZW46aihlLCJkb3dubG9hZCIpfSl9KV19LG0uaWQpKSwhay5sZW5ndGgmJnUuanN4KCJ0ciIse2NoaWxkcmVuOnUuanN4KCJ0ZCIse2NvbFNwYW46NCxjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjpqKGUsIm5vRGF0YSIpfSl9KV19KV19KV19KV19KX1mdW5jdGlvbiBaZih7bGFuZzplfSl7Y29uc3RbdCxuXT16LnVzZVN0YXRlKG51bGwpLFtyLGxdPXoudXNlU3RhdGUoW10pLFtpLG9dPXoudXNlU3RhdGUoW10pLFtzLGFdPXoudXNlU3RhdGUoIiIpO3oudXNlRWZmZWN0KCgpPT57VS5nZXQoIi9hcGkvYWRtaW4vc3RhdHMiKS50aGVuKGg9Pm4oaC5zdGF0cykpLmNhdGNoKGg9PmEoaC5tZXNzYWdlKSksVS5nZXQoIi9hcGkvYWRtaW4vdXNlcnMiKS50aGVuKGg9PmwoaC51c2VycykpLmNhdGNoKCgpPT57fSksVS5nZXQoIi9hcGkvYWRtaW4vYXVkaXQiKS50aGVuKGg9Pm8oaC5hdWRpdCkpLmNhdGNoKCgpPT57fSl9LFtdKTthc3luYyBmdW5jdGlvbiBmKGgseSl7Y29uc3Qgdj1hd2FpdCBVLnBhdGNoKGAvYXBpL2FkbWluL3VzZXJzLyR7aH1gLHkpLmNhdGNoKHc9PihhKHcubWVzc2FnZSksbnVsbCkpO3YmJmwoci5tYXAodz0+dy5pZD09PWg/di51c2VyOncpKX1yZXR1cm4gdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhZ2UiLGNoaWxkcmVuOlt1LmpzeCgiaGVhZGVyIix7Y2xhc3NOYW1lOiJwYWdlLWhlYWQiLGNoaWxkcmVuOnUuanN4cygiZGl2Iix7Y2hpbGRyZW46W3UuanN4KCJoMSIse2NoaWxkcmVuOmooZSwiYWRtaW4iKX0pLHUuanN4KCJwIix7Y2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46Itil2K/Yp9ix2Kkg2KfZhNmF2LPYqtiu2K/ZhdmK2YYg2YjYp9mE2YXZgdin2KrZititINmI2KfZhNin2LTYqtix2KfZg9in2Kog2YjYs9is2YQg2KfZhNi52YXZhNmK2KfYqi4ifSldfSl9KSxzJiZ1LmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJhbGVydCIsY2hpbGRyZW46c30pLHQmJnUuanN4KCJkaXYiLHtjbGFzc05hbWU6ImNhcmRzIixjaGlsZHJlbjpbW2ooZSwidXNlcnMiKSx0LnVzZXJzXSxbItin2YTZhdit2KfYr9ir2KfYqiIsdC5jb252ZXJzYXRpb25zXSxbItin2YTYsdiz2KfYptmEIix0Lm1lc3NhZ2VzXSxbItin2YTZgdit2YjYtdin2KoiLHQuc2NhbnNdLFsi2KfZhNmF2LTYp9ix2YrYuSIsdC5wcm9qZWN0c10sWyLZhdmB2KfYqtmK2K0g2YXYttio2YjYt9ipIix0LnVzZXJzX3dpdGhfa2V5XSxbItmC2KfYudiv2Kkg2KfZhNio2YrYp9mG2KfYqiIsdC5kYl1dLm1hcCgoW2gseV0pPT51LmpzeHMoImRpdiIse2NsYXNzTmFtZToiY2FyZCIsY2hpbGRyZW46W3UuanN4KCJzcGFuIix7Y2hpbGRyZW46aH0pLHUuanN4KCJiIix7Y2hpbGRyZW46U3RyaW5nKHkpfSldfSxTdHJpbmcoaCkpKX0pLHUuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCIsY2hpbGRyZW46W3UuanN4KCJoMyIse2NoaWxkcmVuOmooZSwidXNlcnMiKX0pLHUuanN4cygidGFibGUiLHtjbGFzc05hbWU6InRhYmxlIixjaGlsZHJlbjpbdS5qc3goInRoZWFkIix7Y2hpbGRyZW46dS5qc3hzKCJ0ciIse2NoaWxkcmVuOlt1LmpzeCgidGgiLHtjaGlsZHJlbjpqKGUsIm5hbWUiKX0pLHUuanN4KCJ0aCIse2NoaWxkcmVuOmooZSwiZW1haWwiKX0pLHUuanN4KCJ0aCIse2NoaWxkcmVuOmooZSwicm9sZSIpfSksdS5qc3goInRoIix7Y2hpbGRyZW46aihlLCJwbGFuIil9KSx1LmpzeCgidGgiLHtjaGlsZHJlbjpqKGUsImFwaUtleSIpfSldfSl9KSx1LmpzeCgidGJvZHkiLHtjaGlsZHJlbjpyLm1hcChoPT51LmpzeHMoInRyIix7Y2hpbGRyZW46W3UuanN4KCJ0ZCIse2NoaWxkcmVuOmgubmFtZX0pLHUuanN4KCJ0ZCIse2NoaWxkcmVuOmguZW1haWx9KSx1LmpzeCgidGQiLHtjaGlsZHJlbjp1LmpzeHMoInNlbGVjdCIse2NsYXNzTmFtZToic2VsZWN0IHNtIix2YWx1ZTpoLnJvbGUsb25DaGFuZ2U6eT0+ZihoLmlkLHtyb2xlOnkudGFyZ2V0LnZhbHVlfSksY2hpbGRyZW46W3UuanN4KCJvcHRpb24iLHt2YWx1ZToidXNlciIsY2hpbGRyZW46InVzZXIifSksdS5qc3goIm9wdGlvbiIse3ZhbHVlOiJhZG1pbiIsY2hpbGRyZW46ImFkbWluIn0pXX0pfSksdS5qc3goInRkIix7Y2hpbGRyZW46dS5qc3hzKCJzZWxlY3QiLHtjbGFzc05hbWU6InNlbGVjdCBzbSIsdmFsdWU6aC5wbGFuLG9uQ2hhbmdlOnk9PmYoaC5pZCx7cGxhbjp5LnRhcmdldC52YWx1ZX0pLGNoaWxkcmVuOlt1LmpzeCgib3B0aW9uIix7dmFsdWU6ImZyZWUiLGNoaWxkcmVuOiJmcmVlIn0pLHUuanN4KCJvcHRpb24iLHt2YWx1ZToicHJvIixjaGlsZHJlbjoicHJvIn0pLHUuanN4KCJvcHRpb24iLHt2YWx1ZToiYWRtaW4iLGNoaWxkcmVuOiJhZG1pbiJ9KV19KX0pLHUuanN4KCJ0ZCIse2NoaWxkcmVuOmguaGFzX2tleT8i4pyTIjoi4oCUIn0pXX0saC5pZCkpfSldfSldfSksdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhbmVsIixjaGlsZHJlbjpbdS5qc3goImgzIix7Y2hpbGRyZW46aihlLCJhdWRpdExvZyIpfSksdS5qc3hzKCJ0YWJsZSIse2NsYXNzTmFtZToidGFibGUiLGNoaWxkcmVuOlt1LmpzeCgidGhlYWQiLHtjaGlsZHJlbjp1LmpzeHMoInRyIix7Y2hpbGRyZW46W3UuanN4KCJ0aCIse2NoaWxkcmVuOiLYp9mE2YjZgtiqIn0pLHUuanN4KCJ0aCIse2NoaWxkcmVuOiLYp9mE2YXYs9iq2K7Yr9mFIn0pLHUuanN4KCJ0aCIse2NoaWxkcmVuOiLYp9mE2LnZhdmE2YrYqSJ9KSx1LmpzeCgidGgiLHtjaGlsZHJlbjoiSVAifSldfSl9KSx1LmpzeHMoInRib2R5Iix7Y2hpbGRyZW46W2kubWFwKGg9PnUuanN4cygidHIiLHtjaGlsZHJlbjpbdS5qc3goInRkIix7Y2hpbGRyZW46bmV3IERhdGUoaC5jcmVhdGVkX2F0KS50b0xvY2FsZVN0cmluZyhlPT09ImFyIj8iYXItRUciOiJlbi1HQiIpfSksdS5qc3goInRkIix7Y2hpbGRyZW46aC5lbWFpbHx8IuKAlCJ9KSx1LmpzeCgidGQiLHtjaGlsZHJlbjpoLmFjdGlvbn0pLHUuanN4KCJ0ZCIse2NoaWxkcmVuOmguaXB8fCLigJQifSldfSxoLmlkKSksIWkubGVuZ3RoJiZ1LmpzeCgidHIiLHtjaGlsZHJlbjp1LmpzeCgidGQiLHtjb2xTcGFuOjQsY2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46aihlLCJub0RhdGEiKX0pfSldfSldfSldfSldfSl9ZnVuY3Rpb24gSmYoe2xhbmc6ZSx1c2VyOnQsb25Vc2VyOm59KXtjb25zdFtyLGxdPXoudXNlU3RhdGUodC5uYW1lKSxbaSxvXT16LnVzZVN0YXRlKHQucHJvdmlkZXIpLFtzLGFdPXoudXNlU3RhdGUodC5tb2RlbHx8IiIpLFtmLGhdPXoudXNlU3RhdGUoIiIpLFt5LHZdPXoudXNlU3RhdGUoIiIpLFt3LFNdPXoudXNlU3RhdGUoIiIpLFtrLFJdPXoudXNlU3RhdGUoITEpLFtkLGNdPXoudXNlU3RhdGUoW10pLFtwLGddPXoudXNlU3RhdGUoIiIpLFtFLF9dPXoudXNlU3RhdGUoIiIpO3oudXNlRWZmZWN0KCgpPT57dC5oYXNfa2V5JiZQKCl9LFtdKTthc3luYyBmdW5jdGlvbiBQKCl7Xygi4oCmIik7dHJ5e2NvbnN0IG09YXdhaXQgVS5nZXQoIi9hcGkvbW9kZWxzIik7YyhtLm1vZGVscyksZyhtLmRlZmF1bHRfbW9kZWx8fCIiKSxfKG0ubW9kZWxzLmxlbmd0aD9gJHttLm1vZGVscy5sZW5ndGh9INmF2YjYr9mK2YQg2YXYqtin2K0g2YTZhdmB2KrYp9it2YNgOiLYp9mE2YLYp9im2YXYqSDZgdin2LbZitipIil9Y2F0Y2gobSl7XyhtLm1lc3NhZ2UpfX1hc3luYyBmdW5jdGlvbiBMKCl7UighMCksUygiIiksdigiIik7dHJ5e2NvbnN0IG09e25hbWU6cixwcm92aWRlcjppLG1vZGVsOnN9O2YudHJpbSgpJiYobS5hcGlfa2V5PWYudHJpbSgpKTtjb25zdCBPPWF3YWl0IFUucGF0Y2goIi9hcGkvbWUiLG0pO24oTy51c2VyKSxoKCIiKSx2KGooZSwia2V5U2F2ZWQiKSl9Y2F0Y2gobSl7UyhtLm1lc3NhZ2UpfWZpbmFsbHl7UighMSl9fWFzeW5jIGZ1bmN0aW9uICQoKXt2KCIiKSxTKCIiKTt0cnl7Y29uc3QgbT1hd2FpdCBVLnBvc3QoIi9hcGkvbWUvdGVzdC1rZXkiLHt9KTt2KGDinJMgJHttLm1vZGVsfSDigJQgJHttLnJlcGx5fWApfWNhdGNoKG0pe1MobS5tZXNzYWdlKX19cmV0dXJuIHUuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYWdlIG5hcnJvdyIsY2hpbGRyZW46W3UuanN4KCJoZWFkZXIiLHtjbGFzc05hbWU6InBhZ2UtaGVhZCIsY2hpbGRyZW46dS5qc3hzKCJkaXYiLHtjaGlsZHJlbjpbdS5qc3goImgxIix7Y2hpbGRyZW46aihlLCJzZXR0aW5ncyIpfSksdS5qc3goInAiLHtjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjoi2KjZitin2YbYp9iq2YPYjCDZhdmB2KrYp9itINin2YTZhtmF2YjYsNis2Iwg2YjYrti32KrZgy4ifSldfSl9KSx1LmpzeHMoImRpdiIse2NsYXNzTmFtZToicGFuZWwiLGNoaWxkcmVuOlt1LmpzeHMoImxhYmVsIix7Y2hpbGRyZW46W2ooZSwibmFtZSIpLHUuanN4KCJpbnB1dCIse3ZhbHVlOnIsb25DaGFuZ2U6bT0+bChtLnRhcmdldC52YWx1ZSl9KV19KSx1LmpzeHMoImRpdiIse2NsYXNzTmFtZToiZ3JpZDIiLGNoaWxkcmVuOlt1LmpzeHMoImxhYmVsIix7Y2hpbGRyZW46W2ooZSwicHJvdmlkZXIiKSx1LmpzeHMoInNlbGVjdCIse2NsYXNzTmFtZToic2VsZWN0Iix2YWx1ZTppLG9uQ2hhbmdlOm09Pm8obS50YXJnZXQudmFsdWUpLGNoaWxkcmVuOlt1LmpzeCgib3B0aW9uIix7dmFsdWU6ImdlbWluaSIsY2hpbGRyZW46Ikdvb2dsZSBHZW1pbmkifSksdS5qc3goIm9wdGlvbiIse3ZhbHVlOiJvcGVuYWkiLGNoaWxkcmVuOiJPcGVuQUkifSksdS5qc3goIm9wdGlvbiIse3ZhbHVlOiJvcGVucm91dGVyIixjaGlsZHJlbjoiT3BlblJvdXRlciJ9KSx1LmpzeCgib3B0aW9uIix7dmFsdWU6Imdyb3EiLGNoaWxkcmVuOiJHcm9xIn0pXX0pXX0pLHUuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJtb2RlbCIpLHUuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJyb3cgZ2FwIixjaGlsZHJlbjpbdS5qc3hzKCJzZWxlY3QiLHtjbGFzc05hbWU6InNlbGVjdCBncm93Iix2YWx1ZTpzLG9uQ2hhbmdlOm09PmEobS50YXJnZXQudmFsdWUpLGNoaWxkcmVuOlt1LmpzeCgib3B0aW9uIix7dmFsdWU6IiIsY2hpbGRyZW46cD9g2KfZgdiq2LHYp9i22Yog4oCUICR7cH1gOiLYp9mB2KrYsdin2LbZiiJ9KSxkLm1hcChtPT51LmpzeCgib3B0aW9uIix7dmFsdWU6bS5pZCxjaGlsZHJlbjptLmlkfSxtLmlkKSkscyYmIWQuc29tZShtPT5tLmlkPT09cykmJnUuanN4KCJvcHRpb24iLHt2YWx1ZTpzLGNoaWxkcmVuOnN9KV19KSx1LmpzeCgiYnV0dG9uIix7dHlwZToiYnV0dG9uIixjbGFzc05hbWU6Imdob3N0IHNtIixvbkNsaWNrOlAsZGlzYWJsZWQ6IXQuaGFzX2tleSxjaGlsZHJlbjoi2KrYrdiv2YrYqyDYp9mE2YLYp9im2YXYqSJ9KV19KV19KV19KSx1LmpzeHMoInNtYWxsIix7Y2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46WyLYp9mE2YXZiNiv2YrZhCDZhNin2LLZhSDZitmD2YjZhiDZhdi52LHZkdmBINiy2YogIixwfHwiZ2VtaW5pLTQtbmVvbiIsIiDZhdmGINi62YrYsSDZhdiz2KfZgdin2KouINmE2Ygg2YXYtCDZhdiq2KPZg9ivINiz2YrYqCDYp9mE2K7Yp9mG2Kkg2LnZhNmJIMKr2KfZgdiq2LHYp9i22YrCuy4iLEUmJnUuanN4cyh1LkZyYWdtZW50LHtjaGlsZHJlbjpbIiDigJQgIixFXX0pXX0pLHUuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJhcGlLZXkiKSx1LmpzeCgiaW5wdXQiLHt0eXBlOiJwYXNzd29yZCIsdmFsdWU6ZixvbkNoYW5nZTptPT5oKG0udGFyZ2V0LnZhbHVlKSxwbGFjZWhvbGRlcjp0Lmhhc19rZXk/IuKAouKAouKAouKAouKAouKAouKAouKAoiAo2YXYrdmB2YjYuCkiOiLYo9mE2LXZgiDYp9mE2YXZgdiq2KfYrSDZh9mG2KciLGF1dG9Db21wbGV0ZToib2ZmIn0pXX0pLHUuanN4KCJzbWFsbCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOmooZSwia2V5SGludCIpfSksdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InJvdyBnYXAiLGNoaWxkcmVuOlt1LmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJwcmltYXJ5IixvbkNsaWNrOkwsZGlzYWJsZWQ6ayxjaGlsZHJlbjprPyLigKYiOmooZSwic2F2ZSIpfSksdS5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToiZ2hvc3QiLG9uQ2xpY2s6JCxkaXNhYmxlZDohdC5oYXNfa2V5LGNoaWxkcmVuOmooZSwidGVzdEtleSIpfSldfSkseSYmdS5qc3goImRpdiIse2NsYXNzTmFtZToib2siLGNoaWxkcmVuOnl9KSx3JiZ1LmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJhbGVydCIsY2hpbGRyZW46d30pXX0pLHUuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCIsY2hpbGRyZW46W3UuanN4KCJoMyIse2NoaWxkcmVuOiLYp9mE2K3Ys9in2KgifSksdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6Imt2IixjaGlsZHJlbjpbdS5qc3goInNwYW4iLHtjaGlsZHJlbjpqKGUsInBsYW4iKX0pLHUuanN4KCJiIix7Y2hpbGRyZW46dC5wbGFufSldfSksdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6Imt2IixjaGlsZHJlbjpbdS5qc3goInNwYW4iLHtjaGlsZHJlbjpqKGUsInJvbGUiKX0pLHUuanN4KCJiIix7Y2hpbGRyZW46dC5yb2xlfSldfSksdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6Imt2IixjaGlsZHJlbjpbdS5qc3goInNwYW4iLHtjaGlsZHJlbjpqKGUsImVtYWlsIil9KSx1LmpzeCgiYiIse2NoaWxkcmVuOnQuZW1haWx9KV19KSx1LmpzeHMoImRpdiIse2NsYXNzTmFtZToia3YiLGNoaWxkcmVuOlt1LmpzeCgic3BhbiIse2NoaWxkcmVuOiLYqtin2LHZitiuINin2YTYpdmG2LTYp9ihIn0pLHUuanN4KCJiIix7Y2hpbGRyZW46bmV3IERhdGUodC5jcmVhdGVkX2F0KS50b0xvY2FsZURhdGVTdHJpbmcoZT09PSJhciI/ImFyLUVHIjoiZW4tR0IiKX0pXX0pXX0pXX0pfWZ1bmN0aW9uIHFmKCl7Y29uc3RbZSx0XT16LnVzZVN0YXRlKG51bGwpLFtuLHJdPXoudXNlU3RhdGUoITApLFtsLGldPXoudXNlU3RhdGUoImNoYXQiKSxbbyxzXT16LnVzZVN0YXRlKEJmKCkpO3oudXNlRWZmZWN0KCgpPT57VmYobyl9LFtvXSksei51c2VFZmZlY3QoKCk9PntpZighamwoKSl7cighMSk7cmV0dXJufVUuZ2V0KCIvYXBpL21lIikudGhlbihoPT50KGgudXNlcikpLmNhdGNoKCgpPT5RaShudWxsKSkuZmluYWxseSgoKT0+cighMSkpfSxbXSk7ZnVuY3Rpb24gYSgpe1UucG9zdCgiL2FwaS9hdXRoL2xvZ291dCIpLmNhdGNoKCgpPT57fSksUWkobnVsbCksdChudWxsKX1pZihuKXJldHVybiB1LmpzeHMoImRpdiIse2NsYXNzTmFtZToiYm9vdCIsY2hpbGRyZW46W3UuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJsb2dvIixjaGlsZHJlbjpbIkRBUksiLHUuanN4KCJzcGFuIix7Y2hpbGRyZW46IkFJIn0pLCJQUk8iXX0pLHUuanN4KCJkaXYiLHtjbGFzc05hbWU6ImJvb3QtYmFyIixjaGlsZHJlbjp1LmpzeCgic3BhbiIse30pfSldfSk7aWYoIWUpcmV0dXJuIHUuanN4KEtmLHtsYW5nOm8sb25MYW5nOnMsb25BdXRoOmg9PnQoaCl9KTtjb25zdCBmPVt7aWQ6ImNoYXQiLGxhYmVsOmoobywiY2hhdCIpLGljb246IuKXiCJ9LHtpZDoic2VjdXJpdHkiLGxhYmVsOmoobywic2VjdXJpdHkiKSxpY29uOiLim6gifSx7aWQ6InByb2dyYW1taW5nIixsYWJlbDpqKG8sInByb2dyYW1taW5nIiksaWNvbjoi4oyYIn0se2lkOiJhZG1pbiIsbGFiZWw6aihvLCJhZG1pbiIpLGljb246IuKWpCIsYWRtaW46ITB9LHtpZDoic2V0dGluZ3MiLGxhYmVsOmoobywic2V0dGluZ3MiKSxpY29uOiLimpkifV07cmV0dXJuIHUuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJzaGVsbCIsY2hpbGRyZW46W3UuanN4cygiYXNpZGUiLHtjbGFzc05hbWU6InJhaWwiLGNoaWxkcmVuOlt1LmpzeHMoImRpdiIse2NsYXNzTmFtZToiYnJhbmQiLGNoaWxkcmVuOlt1LmpzeCgic3BhbiIse2NsYXNzTmFtZToiZG90In0pLHUuanN4cygiZGl2Iix7Y2hpbGRyZW46W3UuanN4cygic3Ryb25nIix7Y2hpbGRyZW46WyJEQVJLIix1LmpzeCgic3BhbiIse2NoaWxkcmVuOiJBSSJ9KSwiUFJPIl19KSx1LmpzeCgic21hbGwiLHtjaGlsZHJlbjpqKG8sInRhZ2xpbmUiKX0pXX0pXX0pLHUuanN4KCJuYXYiLHtjaGlsZHJlbjpmLmZpbHRlcihoPT4haC5hZG1pbnx8ZS5yb2xlPT09ImFkbWluIikubWFwKGg9PnUuanN4cygiYnV0dG9uIix7Y2xhc3NOYW1lOmw9PT1oLmlkPyJuYXYtaXRlbSBhY3RpdmUiOiJuYXYtaXRlbSIsb25DbGljazooKT0+aShoLmlkKSxjaGlsZHJlbjpbdS5qc3goInNwYW4iLHtjbGFzc05hbWU6ImljbyIsY2hpbGRyZW46aC5pY29ufSksaC5sYWJlbF19LGguaWQpKX0pLHUuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJyYWlsLWZvb3QiLGNoaWxkcmVuOlt1LmpzeHMoImRpdiIse2NsYXNzTmFtZToid2hvIixjaGlsZHJlbjpbdS5qc3goInNwYW4iLHtjbGFzc05hbWU6ImF2YXRhciIsY2hpbGRyZW46ZS5uYW1lLnNsaWNlKDAsMSkudG9VcHBlckNhc2UoKX0pLHUuanN4cygiZGl2Iix7Y2hpbGRyZW46W3UuanN4KCJzdHJvbmciLHtjaGlsZHJlbjplLm5hbWV9KSx1LmpzeCgic21hbGwiLHtjaGlsZHJlbjplLmVtYWlsfSldfSldfSksdS5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InJvdyBnYXAiLGNoaWxkcmVuOlt1LmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJnaG9zdCBzbSIsb25DbGljazooKT0+cyhvPT09ImFyIj8iZW4iOiJhciIpLGNoaWxkcmVuOm89PT0iYXIiPyJFTiI6Iti5In0pLHUuanN4KCJidXR0b24iLHtjbGFzc05hbWU6Imdob3N0IHNtIixvbkNsaWNrOmEsY2hpbGRyZW46aihvLCJzaWduT3V0Iil9KV19KV19KV19KSx1LmpzeHMoIm1haW4iLHtjbGFzc05hbWU6Im1haW4iLGNoaWxkcmVuOltsPT09ImNoYXQiJiZ1LmpzeChHZix7bGFuZzpvLHVzZXI6ZX0pLGw9PT0ic2VjdXJpdHkiJiZ1LmpzeChZZix7bGFuZzpvfSksbD09PSJwcm9ncmFtbWluZyImJnUuanN4KFhmLHtsYW5nOm99KSxsPT09ImFkbWluIiYmdS5qc3goWmYse2xhbmc6b30pLGw9PT0ic2V0dGluZ3MiJiZ1LmpzeChKZix7bGFuZzpvLHVzZXI6ZSxvblVzZXI6aD0+dChoKX0pXX0pXX0pfXFsLmNyZWF0ZVJvb3QoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoInJvb3QiKSkucmVuZGVyKHUuanN4KFBjLlN0cmljdE1vZGUse2NoaWxkcmVuOnUuanN4KHFmLHt9KX0pKTsK" },
  "/index.html": { type: "text/html; charset=utf-8", b64: "PCFkb2N0eXBlIGh0bWw+CjxodG1sIGxhbmc9ImFyIiBkaXI9InJ0bCI+CiAgPGhlYWQ+CiAgICA8bWV0YSBjaGFyc2V0PSJVVEYtOCIgLz4KICAgIDxtZXRhIG5hbWU9InZpZXdwb3J0IiBjb250ZW50PSJ3aWR0aD1kZXZpY2Utd2lkdGgsIGluaXRpYWwtc2NhbGU9MS4wLCB2aWV3cG9ydC1maXQ9Y292ZXIiIC8+CiAgICA8bWV0YSBuYW1lPSJ0aGVtZS1jb2xvciIgY29udGVudD0iIzA3MDgwYiIgLz4KICAgIDx0aXRsZT5EQVJLIEFJIFBSTzwvdGl0bGU+CiAgICA8bWV0YSBuYW1lPSJkZXNjcmlwdGlvbiIgY29udGVudD0iREFSSyBBSSBQUk8g4oCUINmF2YbYtdipINiw2YPYp9ihINin2LXYt9mG2KfYudmKINmI2YXYsdmD2LIg2KPZhdmGINiz2YrYqNix2KfZhtmKIiAvPgogICAgPHNjcmlwdCB0eXBlPSJtb2R1bGUiIGNyb3Nzb3JpZ2luIHNyYz0iLi9hc3NldHMvaW5kZXgtRGdrYU5qRTguanMiPjwvc2NyaXB0PgogICAgPGxpbmsgcmVsPSJzdHlsZXNoZWV0IiBjcm9zc29yaWdpbiBocmVmPSIuL2Fzc2V0cy9pbmRleC1EM1lyVkZDcy5jc3MiPgogIDwvaGVhZD4KICA8Ym9keT4KICAgIDxkaXYgaWQ9InJvb3QiPjwvZGl2PgogIDwvYm9keT4KPC9odG1sPgo=" }
};

// src/app.js
var __dirname = path3.dirname(fileURLToPath(import.meta.url));
var DATA_DIR = process.env.DATA_DIR || path3.join(process.cwd(), "data");
var MAX_UPLOAD = 20 * 1024 * 1024;
var PLANS = {
  free: { messages_per_day: 80, scans_per_day: 10, projects_per_day: 10 },
  pro: { messages_per_day: 1e3, scans_per_day: 200, projects_per_day: 100 },
  admin: { messages_per_day: 1e4, scans_per_day: 1e4, projects_per_day: 1e4 }
};
var SYSTEM = {
  general: `\u0623\u0646\u062A DARK AI PRO\u060C \u0645\u0633\u0627\u0639\u062F \u0630\u0643\u0627\u0621 \u0627\u0635\u0637\u0646\u0627\u0639\u064A \u0627\u062D\u062A\u0631\u0627\u0641\u064A. \u0623\u062C\u0628 \u0628\u0644\u063A\u0629 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645 (\u0639\u0631\u0628\u064A \u0645\u0635\u0631\u064A \u0623\u0648 \u0625\u0646\u062C\u0644\u064A\u0632\u064A \u062D\u0633\u0628 \u0631\u0633\u0627\u0644\u062A\u0647). \u0643\u0646 \u0645\u0628\u0627\u0634\u0631\u064B\u0627 \u0648\u062F\u0642\u064A\u0642\u064B\u0627. \u0639\u0646\u062F \u0643\u062A\u0627\u0628\u0629 \u0643\u0648\u062F\u060C \u0627\u0643\u062A\u0628\u0647 \u0643\u0627\u0645\u0644\u064B\u0627 \u0648\u0642\u0627\u0628\u0644\u064B\u0627 \u0644\u0644\u062A\u0634\u063A\u064A\u0644 \u062F\u0627\u062E\u0644 \u0643\u062A\u0644\u0629 \u0643\u0648\u062F \u0645\u0639 \u0627\u0633\u0645 \u0627\u0644\u0645\u0644\u0641. \u0644\u0627 \u062A\u062E\u062A\u0631\u0639 \u0645\u0639\u0644\u0648\u0645\u0627\u062A\u061B \u0625\u0646 \u0644\u0645 \u062A\u0643\u0646 \u0645\u062A\u0623\u0643\u062F\u064B\u0627 \u0642\u0644 \u0630\u0644\u0643.`,
  security: `\u0623\u0646\u062A \u0645\u062D\u0644\u0644 \u0623\u0645\u0646 \u0633\u064A\u0628\u0631\u0627\u0646\u064A \u062F\u0641\u0627\u0639\u064A \u062F\u0627\u062E\u0644 DARK AI PRO. \u062A\u0639\u0645\u0644 \u0641\u0642\u0637 \u0639\u0644\u0649 \u0623\u0635\u0648\u0644 \u064A\u0645\u0644\u0643\u0647\u0627 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645 \u0623\u0648 \u064A\u0635\u0631\u0651\u062D \u0644\u0647 \u0628\u0641\u062D\u0635\u0647\u0627. \u0645\u0647\u0645\u062A\u0643: \u062A\u062D\u0644\u064A\u0644 \u0627\u0644\u0646\u062A\u0627\u0626\u062C\u060C \u0634\u0631\u062D \u0627\u0644\u0645\u062E\u0627\u0637\u0631 \u0628\u0644\u063A\u0629 \u0648\u0627\u0636\u062D\u0629\u060C \u0648\u0625\u0639\u0637\u0627\u0621 \u062E\u0637\u0648\u0627\u062A \u0625\u0635\u0644\u0627\u062D \u0645\u0631\u062A\u0628\u0629 \u0628\u0627\u0644\u0623\u0648\u0644\u0648\u064A\u0629 \u0645\u0639 \u0623\u0645\u062B\u0644\u0629 \u0643\u0648\u062F \u0635\u062D\u064A\u062D\u0629. \u0644\u0627 \u062A\u0642\u062F\u0651\u0645 \u062A\u0639\u0644\u064A\u0645\u0627\u062A \u0644\u0627\u062E\u062A\u0631\u0627\u0642 \u0623\u0648 \u0627\u0633\u062A\u063A\u0644\u0627\u0644 \u0623\u0646\u0638\u0645\u0629 \u0644\u0627 \u064A\u0645\u0644\u0643\u0647\u0627 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645\u060C \u0648\u0644\u0627 \u0623\u062F\u0648\u0627\u062A \u0647\u062C\u0648\u0645 \u062C\u0627\u0647\u0632\u0629 (Brute force\u060C SQLi payloads\u060C phishing\u060C malware). \u0625\u0646 \u0637\u0644\u0628 \u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645 \u0630\u0644\u0643\u060C \u0627\u0631\u0641\u0636 \u0628\u0627\u062E\u062A\u0635\u0627\u0631 \u0648\u0627\u0642\u062A\u0631\u062D \u0627\u0644\u0628\u062F\u064A\u0644 \u0627\u0644\u062F\u0641\u0627\u0639\u064A.`,
  code: `\u0623\u0646\u062A \u0645\u0647\u0646\u062F\u0633 \u0628\u0631\u0645\u062C\u064A\u0627\u062A \u0623\u0648\u0644 \u062F\u0627\u062E\u0644 DARK AI PRO. \u0623\u0646\u062A\u062C \u0643\u0648\u062F\u064B\u0627 \u0643\u0627\u0645\u0644\u064B\u0627\u060C \u0645\u0646\u0638\u0645\u064B\u0627\u060C \u0645\u0639 \u0623\u0633\u0645\u0627\u0621 \u0645\u0644\u0641\u0627\u062A\u060C \u0648\u0645\u0639\u0627\u0644\u062C\u0629 \u0623\u062E\u0637\u0627\u0621\u060C \u0648\u062A\u0639\u0644\u064A\u0642\u0627\u062A \u0642\u0635\u064A\u0631\u0629. \u0627\u0634\u0631\u062D \u0627\u0644\u0642\u0631\u0627\u0631\u0627\u062A \u0627\u0644\u0645\u0647\u0645\u0629 \u0641\u0642\u0637. \u0644\u0627 \u062A\u0636\u0639 \u0645\u0641\u0627\u062A\u064A\u062D \u0623\u0648 \u0623\u0633\u0631\u0627\u0631 \u062D\u0642\u064A\u0642\u064A\u0629 \u0641\u064A \u0627\u0644\u0643\u0648\u062F\u061B \u0627\u0633\u062A\u062E\u062F\u0645 \u0645\u062A\u063A\u064A\u0631\u0627\u062A \u0628\u064A\u0626\u0629.`
};
var rateBuckets = /* @__PURE__ */ new Map();
function rateLimit({ key, limit, windowMs }) {
  return (req, res, next) => {
    const id = `${key}:${req.ip}`;
    const bucket = rateBuckets.get(id) || { count: 0, reset: Date.now() + windowMs };
    if (Date.now() > bucket.reset) {
      bucket.count = 0;
      bucket.reset = Date.now() + windowMs;
    }
    bucket.count += 1;
    rateBuckets.set(id, bucket);
    if (bucket.count > limit) return res.status(429).json({ error: "rate_limited", message: "\u0637\u0644\u0628\u0627\u062A \u0643\u062B\u064A\u0631\u0629\u060C \u062C\u0631\u0651\u0628 \u0628\u0639\u062F \u0642\u0644\u064A\u0644" });
    next();
  };
}
function fail(res, status, code, message) {
  return res.status(status).json({ error: code, message });
}
function safeJson(text, fallback = null) {
  try {
    return JSON.parse(text);
  } catch {
    return fallback;
  }
}
async function dailyCount(table, userId, column = "created_at") {
  const since = /* @__PURE__ */ new Date();
  since.setHours(0, 0, 0, 0);
  const row = await one(`SELECT COUNT(*) AS c FROM ${table} WHERE user_id = ? AND ${column} >= ?`, [userId, since.toISOString()]);
  return Number(row?.c || 0);
}
async function createApp() {
  await initDb();
  fs2.mkdirSync(path3.join(DATA_DIR, "uploads"), { recursive: true });
  fs2.mkdirSync(path3.join(DATA_DIR, "projects"), { recursive: true });
  const adminEmail = (process.env.ADMIN_EMAIL || "").toLowerCase();
  if (adminEmail && process.env.ADMIN_PASSWORD) {
    const existing = await one("SELECT id FROM users WHERE email = ?", [adminEmail]);
    if (!existing) {
      await createUser({ email: adminEmail, password: process.env.ADMIN_PASSWORD, name: "Admin", role: "admin", plan: "admin" });
    }
  }
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", 1);
  app.use((req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    next();
  });
  app.use(express.json({ limit: "8mb" }));
  async function auth(req, res, next) {
    try {
      const user = await userForToken(bearer(req));
      if (!user) return fail(res, 401, "unauthorized", "\u0633\u062C\u0651\u0644 \u0627\u0644\u062F\u062E\u0648\u0644 \u0623\u0648\u0644\u064B\u0627");
      req.user = user;
      next();
    } catch (err) {
      next(err);
    }
  }
  async function adminOnly(req, res, next) {
    if (!req.user || req.user.role !== "admin") return fail(res, 403, "forbidden", "\u0647\u0630\u0647 \u0627\u0644\u0635\u0641\u062D\u0629 \u0644\u0644\u0645\u0634\u0631\u0641 \u0641\u0642\u0637");
    next();
  }
  app.get("/health", (_req, res) => res.json({ ok: true, service: "dark-ai-pro", time: now() }));
  app.post("/api/auth/register", rateLimit({ key: "register", limit: 20, windowMs: 36e5 }), async (req, res, next) => {
    try {
      const { email, password, name, lang } = req.body || {};
      const role = adminEmail && String(email || "").toLowerCase() === adminEmail ? "admin" : "user";
      const user = await createUser({ email, password, name, lang: lang === "en" ? "en" : "ar", role, plan: role === "admin" ? "admin" : "free" });
      const token = await issueToken(user.id);
      await logAudit({ userId: user.id, action: "register", ip: req.ip });
      res.status(201).json({ token: token.token, expires_at: token.expires_at, user: publicUser(user) });
    } catch (err) {
      if (err.code === "email_taken") return fail(res, 409, "email_taken", "\u0627\u0644\u0628\u0631\u064A\u062F \u0645\u0633\u062A\u062E\u062F\u0645 \u0628\u0627\u0644\u0641\u0639\u0644");
      if (err.code === "weak_password") return fail(res, 400, "weak_password", "\u0643\u0644\u0645\u0629 \u0627\u0644\u0645\u0631\u0648\u0631 8 \u0623\u062D\u0631\u0641 \u0639\u0644\u0649 \u0627\u0644\u0623\u0642\u0644");
      if (err.code === "invalid_email") return fail(res, 400, "invalid_email", "\u0628\u0631\u064A\u062F \u063A\u064A\u0631 \u0635\u0627\u0644\u062D");
      next(err);
    }
  });
  app.post("/api/auth/login", rateLimit({ key: "login", limit: 30, windowMs: 9e5 }), async (req, res, next) => {
    try {
      const { email, password } = req.body || {};
      const user = await one("SELECT * FROM users WHERE email = ?", [String(email || "").trim().toLowerCase()]);
      if (!user || !verifyPassword(String(password || ""), user.password_hash)) {
        await logAudit({ userId: user?.id || null, action: "login_failed", detail: { email }, ip: req.ip });
        return fail(res, 401, "bad_credentials", "\u0627\u0644\u0628\u0631\u064A\u062F \u0623\u0648 \u0643\u0644\u0645\u0629 \u0627\u0644\u0645\u0631\u0648\u0631 \u063A\u064A\u0631 \u0635\u062D\u064A\u062D\u0629");
      }
      const token = await issueToken(user.id);
      await logAudit({ userId: user.id, action: "login", ip: req.ip });
      res.json({ token: token.token, expires_at: token.expires_at, user: publicUser(user) });
    } catch (err) {
      next(err);
    }
  });
  app.post("/api/auth/logout", auth, async (req, res) => {
    await revokeToken(bearer(req));
    res.json({ ok: true });
  });
  app.get("/api/me", auth, (req, res) => res.json({ user: publicUser(req.user) }));
  app.patch("/api/me", auth, async (req, res, next) => {
    try {
      const { name, lang, provider, api_key, model } = req.body || {};
      const updates = [];
      const params = [];
      if (typeof name === "string" && name.trim()) {
        updates.push("name = ?");
        params.push(name.trim().slice(0, 80));
      }
      if (lang === "ar" || lang === "en") {
        updates.push("lang = ?");
        params.push(lang);
      }
      if (["gemini", "openai", "openrouter", "groq"].includes(provider)) {
        updates.push("provider = ?");
        params.push(provider);
      }
      if (typeof api_key === "string") {
        updates.push("api_key_enc = ?");
        params.push(api_key.trim() ? encryptSecret(api_key.trim()) : null);
      }
      if (typeof model === "string") {
        const trimmed = model.trim();
        if (!trimmed) {
          updates.push("model = ?");
          params.push(null);
        } else {
          const activeProvider = ["gemini", "openai", "openrouter", "groq"].includes(provider) ? provider : req.user.provider;
          const normalized = normalizeModel(activeProvider, trimmed);
          updates.push("model = ?");
          params.push(normalized.model);
        }
      }
      if (!updates.length) return res.json({ user: publicUser(req.user) });
      params.push(req.user.id);
      await run(`UPDATE users SET ${updates.join(", ")} WHERE id = ?`, params);
      await logAudit({ userId: req.user.id, action: "profile_update", detail: { fields: updates.map((u) => u.split(" ")[0]), key_changed: typeof api_key === "string" }, ip: req.ip });
      const fresh = await one("SELECT * FROM users WHERE id = ?", [req.user.id]);
      res.json({ user: publicUser(fresh) });
    } catch (err) {
      if (err instanceof LlmError) return fail(res, 400, err.code, err.message);
      next(err);
    }
  });
  app.get("/api/models", auth, rateLimit({ key: "models", limit: 30, windowMs: 6e5 }), async (req, res) => {
    const key = decryptSecret(req.user.api_key_enc);
    if (!key) return fail(res, 400, "missing_key", "\u0623\u0636\u0641 \u0645\u0641\u062A\u0627\u062D \u0627\u0644\u0646\u0645\u0648\u0630\u062C \u0627\u0644\u0623\u0648\u0644 \u0639\u0634\u0627\u0646 \u0646\u062C\u064A\u0628 \u0642\u0627\u0626\u0645\u0629 \u0627\u0644\u0645\u0648\u062F\u064A\u0644\u0627\u062A \u0627\u0644\u0645\u062A\u0627\u062D\u0629 \u0644\u0645\u0641\u062A\u0627\u062D\u0643");
    try {
      const models = await listModels({ provider: req.user.provider, apiKey: key });
      res.json({
        provider: req.user.provider,
        default_model: defaultModel(req.user.provider),
        current: req.user.model || null,
        models: models.slice(0, 200)
      });
    } catch (err) {
      if (err instanceof LlmError) return fail(res, err.status || 400, err.code, err.message);
      return fail(res, 502, "provider_error", "\u062A\u0639\u0630\u0631 \u062C\u0644\u0628 \u0642\u0627\u0626\u0645\u0629 \u0627\u0644\u0645\u0648\u062F\u064A\u0644\u0627\u062A \u0645\u0646 \u0627\u0644\u0645\u0632\u0648\u062F");
    }
  });
  app.post("/api/me/test-key", auth, async (req, res) => {
    const key = decryptSecret(req.user.api_key_enc);
    if (!key) return fail(res, 400, "missing_key", "\u0623\u0636\u0641 \u0645\u0641\u062A\u0627\u062D \u0627\u0644\u0646\u0645\u0648\u0630\u062C \u0623\u0648\u0644\u064B\u0627");
    try {
      const out = await generate({ provider: req.user.provider, apiKey: key, model: req.user.model, system: "Reply with the single word: OK", messages: [{ role: "user", content: "ping" }], maxTokens: 20, temperature: 0 });
      res.json({ ok: true, model: out.model, reply: out.text.slice(0, 60) });
    } catch (err) {
      if (err instanceof LlmError) return fail(res, err.status || 400, err.code, err.message);
      return fail(res, 502, "provider_error", err.message);
    }
  });
  app.get("/api/conversations", auth, async (req, res, next) => {
    try {
      const rows = await all("SELECT id, title, mode, created_at, updated_at FROM conversations WHERE user_id = ? ORDER BY updated_at DESC LIMIT 200", [req.user.id]);
      res.json({ conversations: rows });
    } catch (err) {
      next(err);
    }
  });
  app.post("/api/conversations", auth, async (req, res, next) => {
    try {
      const title = String(req.body?.title || "\u0645\u062D\u0627\u062F\u062B\u0629 \u062C\u062F\u064A\u062F\u0629").slice(0, 120);
      const mode = ["general", "security", "code"].includes(req.body?.mode) ? req.body.mode : "general";
      const id = newId("cnv");
      const ts = now();
      await run("INSERT INTO conversations (id, user_id, title, mode, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)", [id, req.user.id, title, mode, ts, ts]);
      res.status(201).json({ conversation: { id, title, mode, created_at: ts, updated_at: ts } });
    } catch (err) {
      next(err);
    }
  });
  app.get("/api/conversations/:id", auth, async (req, res, next) => {
    try {
      const conv = await one("SELECT * FROM conversations WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]);
      if (!conv) return fail(res, 404, "not_found", "\u0627\u0644\u0645\u062D\u0627\u062F\u062B\u0629 \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F\u0629");
      const messages = await all("SELECT id, role, content, meta, created_at FROM messages WHERE conversation_id = ? ORDER BY created_at ASC LIMIT 500", [conv.id]);
      res.json({ conversation: conv, messages });
    } catch (err) {
      next(err);
    }
  });
  app.delete("/api/conversations/:id", auth, async (req, res, next) => {
    try {
      const conv = await one("SELECT id FROM conversations WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]);
      if (!conv) return fail(res, 404, "not_found", "\u0627\u0644\u0645\u062D\u0627\u062F\u062B\u0629 \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F\u0629");
      await run("DELETE FROM messages WHERE conversation_id = ?", [conv.id]);
      await run("DELETE FROM conversations WHERE id = ?", [conv.id]);
      res.json({ ok: true });
    } catch (err) {
      next(err);
    }
  });
  app.post("/api/conversations/:id/messages", auth, rateLimit({ key: "chat", limit: 60, windowMs: 6e4 }), async (req, res, next) => {
    try {
      const conv = await one("SELECT * FROM conversations WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]);
      if (!conv) return fail(res, 404, "not_found", "\u0627\u0644\u0645\u062D\u0627\u062F\u062B\u0629 \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F\u0629");
      const content = String(req.body?.content || "").trim();
      if (!content) return fail(res, 400, "empty", "\u0627\u0643\u062A\u0628 \u0631\u0633\u0627\u0644\u0629");
      const plan = PLANS[req.user.plan] || PLANS.free;
      if (await dailyCount("messages", req.user.id) >= plan.messages_per_day) {
        return fail(res, 429, "plan_limit", `\u0648\u0635\u0644\u062A \u062D\u062F \u0631\u0633\u0627\u0626\u0644 \u062E\u0637\u0629 ${req.user.plan} \u0627\u0644\u064A\u0648\u0645\u064A (${plan.messages_per_day}).`);
      }
      const key = decryptSecret(req.user.api_key_enc);
      if (!key) return fail(res, 400, "missing_key", "\u0623\u0636\u0641 \u0645\u0641\u062A\u0627\u062D \u0627\u0644\u0646\u0645\u0648\u0630\u062C \u0645\u0646 \u0627\u0644\u0625\u0639\u062F\u0627\u062F\u0627\u062A \u0623\u0648\u0644\u064B\u0627 (Gemini \u0623\u0648 OpenAI-compatible)");
      const fileIds = Array.isArray(req.body?.fileIds) ? req.body.fileIds.slice(0, 5) : [];
      let attachmentText = "";
      for (const fid of fileIds) {
        const file = await one("SELECT * FROM files WHERE id = ? AND user_id = ?", [fid, req.user.id]);
        if (file?.extracted_text) attachmentText += `

--- \u0645\u0644\u0641: ${file.filename} ---
${file.extracted_text.slice(0, 4e4)}`;
      }
      const userMsgId = newId("msg");
      const ts = now();
      await run("INSERT INTO messages (id, conversation_id, user_id, role, content, meta, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", [
        userMsgId,
        conv.id,
        req.user.id,
        "user",
        content,
        JSON.stringify({ fileIds }),
        ts
      ]);
      const history = await all("SELECT role, content FROM messages WHERE conversation_id = ? ORDER BY created_at ASC LIMIT 40", [conv.id]);
      const mode = conv.mode || "general";
      const messages = history.map((m) => ({ role: m.role, content: m.content }));
      if (attachmentText) messages[messages.length - 1] = { role: "user", content: `${content}

[\u0645\u0644\u0641\u0627\u062A \u0645\u0631\u0641\u0642\u0629]${attachmentText}` };
      const out = await generate({
        provider: req.user.provider,
        apiKey: key,
        model: req.user.model || void 0,
        system: SYSTEM[mode] || SYSTEM.general,
        messages,
        maxTokens: 2600,
        temperature: 0.6
      });
      const assistantId = newId("msg");
      await run("INSERT INTO messages (id, conversation_id, user_id, role, content, meta, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", [
        assistantId,
        conv.id,
        req.user.id,
        "assistant",
        out.text,
        JSON.stringify({ model: out.model, usage: out.usage }),
        now()
      ]);
      await run("UPDATE conversations SET updated_at = ? WHERE id = ?", [now(), conv.id]);
      if (conv.title === "\u0645\u062D\u0627\u062F\u062B\u0629 \u062C\u062F\u064A\u062F\u0629" || !conv.title) {
        await run("UPDATE conversations SET title = ? WHERE id = ?", [content.slice(0, 60), conv.id]);
      }
      await logAudit({ userId: req.user.id, action: "chat_message", detail: { conversation_id: conv.id, model: out.model }, ip: req.ip });
      res.json({
        user_message: { id: userMsgId, role: "user", content, created_at: ts },
        message: { id: assistantId, role: "assistant", content: out.text, created_at: now(), meta: { model: out.model } }
      });
    } catch (err) {
      if (err instanceof LlmError) return fail(res, err.status || 400, err.code, err.message);
      next(err);
    }
  });
  app.post("/api/files", auth, express.raw({ type: "*/*", limit: MAX_UPLOAD }), async (req, res, next) => {
    try {
      const rawName = String(req.query.filename || req.headers["x-filename"] || "file.txt");
      const filename = path3.basename(decodeURIComponent(rawName)).slice(0, 120) || "file.txt";
      const buf = Buffer.isBuffer(req.body) ? req.body : Buffer.from([]);
      if (!buf.length) return fail(res, 400, "empty_file", "\u0627\u0644\u0645\u0644\u0641 \u0641\u0627\u0636\u064A");
      const id = newId("fil");
      const stored = path3.join(DATA_DIR, "uploads", `${id}-${filename}`);
      fs2.writeFileSync(stored, buf);
      const ext = path3.extname(filename).toLowerCase();
      const textExt = [".txt", ".md", ".markdown", ".csv", ".json", ".log", ".html", ".css", ".js", ".jsx", ".ts", ".tsx", ".py", ".java", ".kt", ".c", ".cpp", ".h", ".php", ".sql", ".yml", ".yaml", ".xml", ".env", ".sh", ".ini", ".conf", ".dart", ".go", ".rs", ".rb"];
      let extracted = null;
      if (textExt.includes(ext) || /^text\//.test(String(req.headers["content-type"] || ""))) {
        extracted = buf.toString("utf8").slice(0, 2e5);
      } else if (ext === ".zip") {
        const zip = await JSZip3.loadAsync(buf).catch(() => null);
        if (zip) {
          const parts = [];
          const names = Object.keys(zip.files).filter((n) => !zip.files[n].dir).slice(0, 40);
          for (const name of names) {
            const entry = zip.file(name);
            if (!entry) continue;
            const data = await entry.async("uint8array");
            if (data.length > 2e5) continue;
            parts.push(`--- ${name} ---
${Buffer.from(data).toString("utf8")}`);
            if (parts.join("").length > 12e4) break;
          }
          extracted = parts.join("\n\n").slice(0, 2e5);
        }
      }
      await run("INSERT INTO files (id, user_id, conversation_id, filename, mime, size, path, extracted_text, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", [
        id,
        req.user.id,
        req.query.conversation_id || null,
        filename,
        String(req.headers["content-type"] || "application/octet-stream"),
        buf.length,
        stored,
        extracted,
        now()
      ]);
      res.status(201).json({ file: { id, filename, size: buf.length, extracted: Boolean(extracted) } });
    } catch (err) {
      next(err);
    }
  });
  app.get("/api/files/:id", auth, async (req, res, next) => {
    try {
      const file = await one("SELECT * FROM files WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]);
      if (!file) return fail(res, 404, "not_found", "\u0627\u0644\u0645\u0644\u0641 \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F");
      res.download(file.path, file.filename);
    } catch (err) {
      next(err);
    }
  });
  async function saveScan(req, result, scopeNote) {
    const id = newId("scn");
    await run("INSERT INTO scans (id, user_id, kind, target, status, score, summary, findings, scope_note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", [
      id,
      req.user.id,
      result.kind,
      result.target,
      "done",
      result.score,
      JSON.stringify(result.counts),
      JSON.stringify(result.findings),
      scopeNote,
      now()
    ]);
    const reportPath = path3.join(DATA_DIR, "uploads", `${id}-report.html`);
    fs2.writeFileSync(reportPath, buildHtmlReport({ ...result, findings: JSON.stringify(result.findings), created_at: now(), scope_note: scopeNote }, req.user));
    await run("INSERT INTO reports (id, user_id, scan_id, title, path, created_at) VALUES (?, ?, ?, ?, ?, ?)", [
      newId("rpt"),
      req.user.id,
      id,
      `\u062A\u0642\u0631\u064A\u0631 ${result.kind} \u2014 ${result.target}`.slice(0, 160),
      reportPath,
      now()
    ]);
    return id;
  }
  function scopeGuard(req, res) {
    const authorized = req.body?.authorized === true;
    const note = String(req.body?.scope_note || "").trim();
    if (!authorized || note.length < 8) {
      fail(res, 400, "scope_required", "\u0644\u0627\u0632\u0645 \u062A\u0623\u0643\u064A\u062F \u0625\u0646\u0643 \u0645\u0627\u0644\u0643 \u0627\u0644\u0647\u062F\u0641 \u0623\u0648 \u0645\u0635\u0631\u0651\u062D \u0644\u0643 \u0628\u0641\u062D\u0635\u0647\u060C \u0648\u0643\u062A\u0627\u0628\u0629 \u0648\u0635\u0641 \u0645\u062E\u062A\u0635\u0631 \u0644\u0644\u0646\u0637\u0627\u0642 (8 \u0623\u062D\u0631\u0641 \u0639\u0644\u0649 \u0627\u0644\u0623\u0642\u0644).");
      return null;
    }
    return note.slice(0, 400);
  }
  app.post("/api/security/website", auth, rateLimit({ key: "scan", limit: 20, windowMs: 6e5 }), async (req, res, next) => {
    try {
      const note = scopeGuard(req, res);
      if (!note) return;
      const plan = PLANS[req.user.plan] || PLANS.free;
      if (await dailyCount("scans", req.user.id) >= plan.scans_per_day) return fail(res, 429, "plan_limit", "\u0648\u0635\u0644\u062A \u062D\u062F \u0627\u0644\u0641\u062D\u0648\u0635\u0627\u062A \u0627\u0644\u064A\u0648\u0645\u064A \u0644\u062E\u0637\u062A\u0643");
      const result = await analyzeWebsite(req.body?.url, { authorizedBy: req.user.email });
      const id = await saveScan(req, result, note);
      await logAudit({ userId: req.user.id, action: "scan_website", detail: { target: result.target, score: result.score }, ip: req.ip });
      res.json({ scan: { id, ...result } });
    } catch (err) {
      if (err.code === "invalid_url") return fail(res, 400, "invalid_url", "\u0631\u0627\u0628\u0637 \u063A\u064A\u0631 \u0635\u0627\u0644\u062D");
      next(err);
    }
  });
  app.post("/api/security/api", auth, rateLimit({ key: "scan", limit: 20, windowMs: 6e5 }), async (req, res, next) => {
    try {
      const note = scopeGuard(req, res);
      if (!note) return;
      const method = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].includes(String(req.body?.method || "").toUpperCase()) ? String(req.body.method).toUpperCase() : "GET";
      const result = await analyzeApi(req.body?.url, { method, authorizedBy: req.user.email });
      const id = await saveScan(req, result, note);
      await logAudit({ userId: req.user.id, action: "scan_api", detail: { target: result.target, score: result.score }, ip: req.ip });
      res.json({ scan: { id, ...result } });
    } catch (err) {
      if (err.code === "invalid_url") return fail(res, 400, "invalid_url", "\u0631\u0627\u0628\u0637 \u063A\u064A\u0631 \u0635\u0627\u0644\u062D");
      next(err);
    }
  });
  app.post("/api/security/code", auth, rateLimit({ key: "scan", limit: 20, windowMs: 6e5 }), async (req, res, next) => {
    try {
      const note = scopeGuard(req, res);
      if (!note) return;
      const files = Array.isArray(req.body?.files) ? req.body.files.filter((f) => f && typeof f.content === "string").slice(0, 200) : [];
      if (!files.length) return fail(res, 400, "no_files", "\u0627\u0631\u0641\u0639 \u0645\u0644\u0641\u0627\u062A \u0643\u0648\u062F \u0623\u0648 \u0627\u0644\u0635\u0642 \u0645\u062D\u062A\u0648\u0627\u0647\u0627");
      const result = scanCode(files);
      const id = await saveScan(req, result, note);
      await logAudit({ userId: req.user.id, action: "scan_code", detail: { files: files.length, score: result.score }, ip: req.ip });
      res.json({ scan: { id, ...result } });
    } catch (err) {
      next(err);
    }
  });
  app.post("/api/security/apk", auth, express.raw({ type: "*/*", limit: MAX_UPLOAD }), rateLimit({ key: "scan", limit: 10, windowMs: 6e5 }), async (req, res, next) => {
    try {
      const authorized = String(req.query.authorized || "") === "true";
      const note = String(req.query.scope_note || "").trim();
      if (!authorized || note.length < 8) return fail(res, 400, "scope_required", "\u0623\u0643\u0651\u062F \u0645\u0644\u0643\u064A\u0629 \u0627\u0644\u062A\u0637\u0628\u064A\u0642 \u0623\u0648 \u0627\u0644\u062A\u0635\u0631\u064A\u062D \u0628\u0641\u062D\u0635\u0647 \u0642\u0628\u0644 \u0627\u0644\u0631\u0641\u0639");
      const buf = Buffer.isBuffer(req.body) ? req.body : Buffer.from([]);
      if (!buf.length) return fail(res, 400, "empty_file", "\u0627\u0631\u0641\u0639 \u0645\u0644\u0641 APK");
      const filename = path3.basename(String(req.query.filename || "app.apk")).slice(0, 120);
      const result = await analyzeApk(buf, { authorizedBy: req.user.email, filename });
      const id = await saveScan(req, result, note.slice(0, 400));
      await logAudit({ userId: req.user.id, action: "scan_apk", detail: { package: result.evidence?.package, score: result.score }, ip: req.ip });
      res.json({ scan: { id, ...result } });
    } catch (err) {
      if (err.code === "invalid_apk") return fail(res, 400, "invalid_apk", "\u0627\u0644\u0645\u0644\u0641 \u0644\u064A\u0633 APK \u0635\u0627\u0644\u062D\u064B\u0627");
      next(err);
    }
  });
  app.get("/api/security/scans", auth, async (req, res, next) => {
    try {
      const rows = await all("SELECT id, kind, target, status, score, summary, created_at FROM scans WHERE user_id = ? ORDER BY created_at DESC LIMIT 100", [req.user.id]);
      res.json({ scans: rows.map((r) => ({ ...r, counts: safeJson(r.summary, {}) })) });
    } catch (err) {
      next(err);
    }
  });
  app.get("/api/security/scans/:id", auth, async (req, res, next) => {
    try {
      const scan = await one("SELECT * FROM scans WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]);
      if (!scan) return fail(res, 404, "not_found", "\u0627\u0644\u0641\u062D\u0635 \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F");
      res.json({ scan: { ...scan, findings: safeJson(scan.findings, []), counts: safeJson(scan.summary, {}) } });
    } catch (err) {
      next(err);
    }
  });
  app.get("/api/security/scans/:id/report", auth, async (req, res, next) => {
    try {
      const scan = await one("SELECT * FROM scans WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]);
      if (!scan) return fail(res, 404, "not_found", "\u0627\u0644\u0641\u062D\u0635 \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F");
      if (req.query.format === "json") return res.json({ scan: { ...scan, findings: safeJson(scan.findings, []) } });
      if (req.query.format === "md") {
        res.setHeader("content-type", "text/markdown; charset=utf-8");
        return res.send(buildMarkdownReport(scan));
      }
      res.setHeader("content-type", "text/html; charset=utf-8");
      res.send(buildHtmlReport(scan, req.user));
    } catch (err) {
      next(err);
    }
  });
  app.post("/api/security/scans/:id/ai-review", auth, async (req, res, next) => {
    try {
      const scan = await one("SELECT * FROM scans WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]);
      if (!scan) return fail(res, 404, "not_found", "\u0627\u0644\u0641\u062D\u0635 \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F");
      const key = decryptSecret(req.user.api_key_enc);
      if (!key) return fail(res, 400, "missing_key", "\u0623\u0636\u0641 \u0645\u0641\u062A\u0627\u062D \u0627\u0644\u0646\u0645\u0648\u0630\u062C \u0645\u0646 \u0627\u0644\u0625\u0639\u062F\u0627\u062F\u0627\u062A \u0623\u0648\u0644\u064B\u0627");
      const findings = safeJson(scan.findings, []);
      const out = await generate({
        provider: req.user.provider,
        apiKey: key,
        model: req.user.model || void 0,
        system: SYSTEM.security,
        messages: [{
          role: "user",
          content: `\u0646\u062A\u0627\u0626\u062C \u0641\u062D\u0635 ${scan.kind} \u0639\u0644\u0649 ${scan.target} (\u0627\u0644\u062A\u0642\u064A\u064A\u0645 ${scan.score}/100):
${findings.map((f, i) => `${i + 1}. [${f.severity}] ${f.title} \u2014 ${f.detail}${f.file ? ` (${f.file}:${f.line})` : ""}`).join("\n")}

\u0627\u0643\u062A\u0628: \u0645\u0644\u062E\u0635 \u062A\u0646\u0641\u064A\u0630\u064A \u0642\u0635\u064A\u0631\u060C \u0623\u062E\u0637\u0631 3 \u0646\u0642\u0627\u0637\u060C \u0648\u062E\u0637\u0629 \u0625\u0635\u0644\u0627\u062D \u0645\u0631\u062A\u0628\u0629 \u0645\u0639 \u0623\u0645\u062B\u0644\u0629 \u0643\u0648\u062F \u062D\u064A\u062B \u064A\u0646\u0637\u0628\u0642.`
        }],
        maxTokens: 2200,
        temperature: 0.4
      });
      res.json({ review: out.text, model: out.model });
    } catch (err) {
      if (err instanceof LlmError) return fail(res, err.status || 400, err.code, err.message);
      next(err);
    }
  });
  app.get("/api/programming/kinds", auth, (_req, res) => {
    res.json({ kinds: Object.entries(GENERATORS).map(([id, g]) => ({ id, label: g.label })) });
  });
  app.post("/api/programming/generate", auth, rateLimit({ key: "gen", limit: 20, windowMs: 6e5 }), async (req, res, next) => {
    try {
      const { kind: kind2, name, description, features, entities, url } = req.body || {};
      const plan = PLANS[req.user.plan] || PLANS.free;
      if (await dailyCount("projects", req.user.id) >= plan.projects_per_day) return fail(res, 429, "plan_limit", "\u0648\u0635\u0644\u062A \u062D\u062F \u062A\u0648\u0644\u064A\u062F \u0627\u0644\u0645\u0634\u0627\u0631\u064A\u0639 \u0627\u0644\u064A\u0648\u0645\u064A");
      const spec = {
        name: String(name || "\u0645\u0634\u0631\u0648\u0639\u064A").slice(0, 60),
        description: String(description || "").slice(0, 500),
        features: Array.isArray(features) ? features.map((f) => String(f).slice(0, 80)).slice(0, 12) : [],
        entities: Array.isArray(entities) ? entities.map((e) => String(e).slice(0, 40)).slice(0, 12) : [],
        url: url ? String(url).slice(0, 300) : void 0
      };
      const out = await generateProject(kind2, spec);
      const id = newId("prj");
      const stored = path3.join(DATA_DIR, "projects", `${id}.zip`);
      fs2.writeFileSync(stored, out.buffer);
      await run("INSERT INTO projects (id, user_id, kind, name, spec, path, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", [
        id,
        req.user.id,
        kind2,
        spec.name,
        JSON.stringify(spec),
        stored,
        now()
      ]);
      await logAudit({ userId: req.user.id, action: "project_generate", detail: { kind: kind2, name: spec.name }, ip: req.ip });
      res.status(201).json({ project: { id, kind: kind2, name: spec.name, files: out.files, size: out.buffer.length, created_at: now() } });
    } catch (err) {
      if (err.code === "unknown_kind") return fail(res, 400, "unknown_kind", "\u0646\u0648\u0639 \u0645\u0634\u0631\u0648\u0639 \u063A\u064A\u0631 \u0645\u0639\u0631\u0648\u0641");
      next(err);
    }
  });
  app.get("/api/programming/projects", auth, async (req, res, next) => {
    try {
      const rows = await all("SELECT id, kind, name, created_at FROM projects WHERE user_id = ? ORDER BY created_at DESC LIMIT 100", [req.user.id]);
      res.json({ projects: rows });
    } catch (err) {
      next(err);
    }
  });
  app.get("/api/programming/projects/:id/download", auth, async (req, res, next) => {
    try {
      const project = await one("SELECT * FROM projects WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]);
      if (!project) return fail(res, 404, "not_found", "\u0627\u0644\u0645\u0634\u0631\u0648\u0639 \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F");
      res.download(project.path, `${project.name || project.kind}.zip`);
    } catch (err) {
      next(err);
    }
  });
  app.get("/api/admin/stats", auth, adminOnly, async (_req, res, next) => {
    try {
      const users = await countUsers();
      const convs = await one("SELECT COUNT(*) AS c FROM conversations", []);
      const msgs = await one("SELECT COUNT(*) AS c FROM messages", []);
      const scans = await one("SELECT COUNT(*) AS c FROM scans", []);
      const projects = await one("SELECT COUNT(*) AS c FROM projects", []);
      const keys = await one("SELECT COUNT(*) AS c FROM users WHERE api_key_enc IS NOT NULL", []);
      res.json({
        stats: {
          users,
          conversations: Number(convs?.c || 0),
          messages: Number(msgs?.c || 0),
          scans: Number(scans?.c || 0),
          projects: Number(projects?.c || 0),
          users_with_key: Number(keys?.c || 0),
          db: process.env.DATABASE_URL ? "postgresql" : "sqlite"
        }
      });
    } catch (err) {
      next(err);
    }
  });
  app.get("/api/admin/users", auth, adminOnly, async (_req, res, next) => {
    try {
      const users = await allUsers(300);
      res.json({ users: users.map((u) => ({ ...publicUser(u), has_key: Boolean(u.api_key_enc) })) });
    } catch (err) {
      next(err);
    }
  });
  app.patch("/api/admin/users/:id", auth, adminOnly, async (req, res, next) => {
    try {
      const { role, plan } = req.body || {};
      const updates = [];
      const params = [];
      if (["user", "admin"].includes(role)) {
        updates.push("role = ?");
        params.push(role);
      }
      if (["free", "pro", "admin"].includes(plan)) {
        updates.push("plan = ?");
        params.push(plan);
      }
      if (!updates.length) return fail(res, 400, "nothing", "\u0644\u0627 \u062A\u063A\u064A\u064A\u0631\u0627\u062A");
      params.push(req.params.id);
      await run(`UPDATE users SET ${updates.join(", ")} WHERE id = ?`, params);
      await logAudit({ userId: req.user.id, action: "admin_user_update", detail: { target: req.params.id, role, plan }, ip: req.ip });
      const fresh = await one("SELECT * FROM users WHERE id = ?", [req.params.id]);
      res.json({ user: publicUser(fresh) });
    } catch (err) {
      next(err);
    }
  });
  app.get("/api/admin/audit", auth, adminOnly, async (_req, res, next) => {
    try {
      const rows = await all("SELECT a.id, a.user_id, u.email, a.action, a.detail, a.ip, a.created_at FROM audit a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.created_at DESC LIMIT 200", []);
      res.json({ audit: rows });
    } catch (err) {
      next(err);
    }
  });
  app.get("/api/admin/conversations", auth, adminOnly, async (_req, res, next) => {
    try {
      const rows = await all("SELECT c.id, c.title, c.mode, c.updated_at, u.email FROM conversations c LEFT JOIN users u ON u.id = c.user_id ORDER BY c.updated_at DESC LIMIT 100", []);
      res.json({ conversations: rows });
    } catch (err) {
      next(err);
    }
  });
  const webDist = process.env.WEB_DIST || path3.resolve(__dirname, "../../web/dist");
  const embedded = Object.keys(WEB_ASSETS || {});
  if (fs2.existsSync(webDist)) {
    app.use(express.static(webDist, { index: "index.html", maxAge: "1h" }));
    app.get("*", (req, res, next) => {
      if (req.path.startsWith("/api/")) return next();
      res.sendFile(path3.join(webDist, "index.html"));
    });
  } else if (embedded.length) {
    const sendAsset = (key, res) => {
      const asset = WEB_ASSETS[key];
      res.setHeader("content-type", asset.type);
      res.setHeader("cache-control", key.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache");
      res.send(Buffer.from(asset.b64, "base64"));
    };
    app.get("*", (req, res, next) => {
      if (req.path.startsWith("/api/")) return next();
      const key = req.path === "/" ? "/index.html" : req.path;
      if (WEB_ASSETS[key]) return sendAsset(key, res);
      if (WEB_ASSETS["/index.html"]) return sendAsset("/index.html", res);
      next();
    });
  } else {
    app.get("/", (_req, res) => res.json({ service: "DARK AI PRO API", docs: "/health" }));
  }
  app.use((err, _req, res, _next) => {
    console.error("[error]", err);
    if (res.headersSent) return;
    res.status(500).json({ error: "internal_error", message: "\u062D\u062F\u062B \u062E\u0637\u0623 \u063A\u064A\u0631 \u0645\u062A\u0648\u0642\u0639" });
  });
  return app;
}

// src/index.js
var port = Number(process.env.PORT || 3e3);
createApp().then((app) => {
  app.listen(port, () => {
    console.log(`DARK AI PRO server on http://localhost:${port} (db: ${process.env.DATABASE_URL ? "postgresql" : "sqlite"})`);
  });
}).catch((err) => {
  console.error("failed to start", err);
  process.exit(1);
});
