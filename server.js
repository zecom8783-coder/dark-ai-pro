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
function requireSecretKey() {
  const key = process.env.SECRET_KEY;
  if (!key || String(key).length < 16) {
    throw new Error("SECRET_KEY is required and must be at least 16 characters. Refusing to start without it: stored API keys are encrypted with it.");
  }
  return String(key);
}
function secret() {
  return requireSecretKey();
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
  gemini: "gemini-3.8-flash",
  openai: "gpt-6.2-sol"
};
var BASES = {
  openai: "https://api.openai.com/v1",
  openrouter: "https://openrouter.ai/api/v1",
  groq: "https://api.groq.com/openai/v1"
};
var LlmError = class extends Error {
  constructor(code, message, status = 400, upstream = null) {
    super(message);
    this.code = code;
    this.status = status;
    this.upstream = upstream;
  }
};
function logUpstream(provider, model, status, detail) {
  try {
    console.error(`[llm] provider=${provider} model=${model} status=${status} detail=${String(detail).slice(0, 500)}`);
  } catch {
  }
}
function upstreamOf(provider, model, status, message) {
  return { provider, model, status, message: String(message || "").slice(0, 600) };
}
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
    logUpstream("gemini", model, res.status, msg);
    if (res.status === 429) {
      throw new LlmError(
        "quota",
        `\u062C\u0648\u062C\u0644 \u0631\u0641\u0636\u062A \u0627\u0644\u0637\u0644\u0628 \u0628\u062D\u0635\u0629 \u0645\u0646\u062A\u0647\u064A\u0629 (429): \xAB${msg}\xBB. \u0644\u0648 \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u062C\u062F\u064A\u062F\u060C \u063A\u0627\u0644\u0628\u064B\u0627 \u0627\u0644\u0645\u0648\u062F\u064A\u0644 \xAB${model}\xBB \u0645\u0634 \u0645\u062A\u0627\u062D \u0639\u0644\u0649 \u0627\u0644\u062E\u0637\u0629 \u0627\u0644\u0645\u062C\u0627\u0646\u064A\u0629 \u2014 \u0645\u0646 \u0627\u0644\u0625\u0639\u062F\u0627\u062F\u0627\u062A \u0627\u0636\u063A\u0637 \xAB\u062A\u062D\u062F\u064A\u062B \u0642\u0627\u0626\u0645\u0629 \u0627\u0644\u0645\u0648\u062F\u064A\u0644\u0627\u062A\xBB \u0648\u0627\u062E\u062A\u0627\u0631 \u0645\u0648\u062F\u064A\u0644 \u0645\u062A\u0627\u062D \u0644\u0645\u0641\u062A\u0627\u062D\u0643\u060C \u0623\u0648 \u0641\u0639\u0651\u0644 \u0627\u0644\u0641\u0627\u062A\u0648\u0631\u0629 \u0641\u064A Google AI Studio.`,
        429,
        upstreamOf("gemini", model, res.status, msg)
      );
    }
    if (res.status === 400 && isModelError(res.status, msg, data)) {
      throw new LlmError("invalid_model", `\u0627\u0644\u0645\u0648\u062F\u064A\u0644 \xAB${model}\xBB \u0645\u0634 \u0645\u0648\u062C\u0648\u062F \u0639\u0646\u062F Gemini. \u0627\u0645\u0633\u062D \u062E\u0627\u0646\u0629 \u0627\u0644\u0645\u0648\u062F\u064A\u0644 \u0639\u0634\u0627\u0646 \u0646\u0633\u062A\u062E\u062F\u0645 ${defaultModel("gemini")}\u060C \u0623\u0648 \u0627\u062E\u062A\u0627\u0631 \u0645\u0648\u062F\u064A\u0644 \u0645\u0646 \u0627\u0644\u0642\u0627\u0626\u0645\u0629.`, 400);
    }
    if (res.status === 400 || res.status === 403) throw new LlmError("invalid_key", `\u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0645\u0631\u0641\u0648\u0636 \u0623\u0648 \u063A\u064A\u0631 \u0635\u0627\u0644\u062D: ${msg}`, 400, upstreamOf("gemini", model, res.status, msg));
    throw new LlmError("provider_error", `\u0631\u062F \u062C\u0648\u062C\u0644 (${res.status}): ${msg}`, 502, upstreamOf("gemini", model, res.status, msg));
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
    logUpstream(provider, model, res.status, msg);
    if (res.status === 401 || res.status === 403) throw new LlmError("invalid_key", `\u0627\u0644\u0645\u0641\u062A\u0627\u062D \u0645\u0631\u0641\u0648\u0636: ${msg}`, 400, upstreamOf(provider, model, res.status, msg));
    if (res.status === 429) {
      throw new LlmError(
        "quota",
        `\u0627\u0644\u0645\u0632\u0648\u062F \u0631\u0641\u0636 \u0627\u0644\u0637\u0644\u0628 \u0628\u062D\u0635\u0629 \u0645\u0646\u062A\u0647\u064A\u0629 (429): \xAB${msg}\xBB. \u0631\u0627\u062C\u0639 \u0631\u0635\u064A\u062F/\u062E\u0637\u0629 \u0627\u0644\u062D\u0633\u0627\u0628 \u0639\u0646\u062F ${provider}\u060C \u0623\u0648 \u062C\u0631\u0651\u0628 \u0645\u0648\u062F\u064A\u0644 \u0623\u0631\u062E\u0635 \u0645\u0646 \u0627\u0644\u0642\u0627\u0626\u0645\u0629 \u0641\u064A \u0627\u0644\u0625\u0639\u062F\u0627\u062F\u0627\u062A.`,
        429,
        upstreamOf(provider, model, res.status, msg)
      );
    }
    if (isModelError(res.status, msg, data)) {
      throw new LlmError("invalid_model", `\u0627\u0644\u0645\u0648\u062F\u064A\u0644 \xAB${model}\xBB \u0645\u0634 \u0645\u0648\u062C\u0648\u062F \u0639\u0646\u062F ${provider}. \u0627\u0645\u0633\u062D \u062E\u0627\u0646\u0629 \u0627\u0644\u0645\u0648\u062F\u064A\u0644 \u0639\u0634\u0627\u0646 \u0646\u0633\u062A\u062E\u062F\u0645 ${defaultModel(provider) || "\u0627\u0644\u0627\u0641\u062A\u0631\u0627\u0636\u064A"}\u060C \u0623\u0648 \u0627\u062E\u062A\u0627\u0631 \u0645\u0648\u062F\u064A\u0644 \u0645\u0646 \u0627\u0644\u0642\u0627\u0626\u0645\u0629.`, 400);
    }
    throw new LlmError("provider_error", `\u0631\u062F ${provider} (${res.status}): ${msg}`, 502, upstreamOf(provider, model, res.status, msg));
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
async function generateStream({ provider = "gemini", apiKey, model, system, messages, maxTokens = 2048, temperature = 0.6 }, onDelta) {
  if (!apiKey) throw new LlmError("missing_key", "\u0645\u0641\u062A\u0627\u062D \u0627\u0644\u0646\u0645\u0648\u0630\u062C \u063A\u064A\u0631 \u0645\u0636\u0628\u0648\u0637. \u0623\u0636\u0641\u0647 \u0645\u0646 \u0627\u0644\u0625\u0639\u062F\u0627\u062F\u0627\u062A", 400);
  const { model: useModel } = normalizeModel(provider, model);
  if (!useModel) throw new LlmError("model_required", `\u0627\u062E\u062A\u0627\u0631 \u0645\u0648\u062F\u064A\u0644 \u0644\u0640${provider} \u0645\u0646 \u0627\u0644\u0642\u0627\u0626\u0645\u0629 \u0641\u064A \u0627\u0644\u0625\u0639\u062F\u0627\u062F\u0627\u062A.`, 400);
  if (provider === "gemini") {
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(useModel)}:streamGenerateContent?alt=sse&key=${encodeURIComponent(apiKey)}`;
    const body = {
      contents: messages.map((m) => ({ role: m.role === "assistant" ? "model" : "user", parts: [{ text: clip(m.content, 12e4) }] })),
      generationConfig: { maxOutputTokens: maxTokens, temperature }
    };
    if (system) body.systemInstruction = { parts: [{ text: system }] };
    const res2 = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!res2.ok) {
      const data = await res2.json().catch(() => ({}));
      const msg = data?.error?.message || `HTTP ${res2.status}`;
      logUpstream("gemini", useModel, res2.status, msg);
      if (res2.status === 429) throw new LlmError("quota", `\u062C\u0648\u062C\u0644 \u0631\u0641\u0636\u062A \u0627\u0644\u0637\u0644\u0628 \u0628\u062D\u0635\u0629 \u0645\u0646\u062A\u0647\u064A\u0629 (429): \xAB${msg}\xBB. \u0644\u0648 \u0627\u0644\u0645\u0641\u062A\u0627\u062D \u062C\u062F\u064A\u062F \u063A\u0627\u0644\u0628\u064B\u0627 \u0627\u0644\u0645\u0648\u062F\u064A\u0644 \xAB${useModel}\xBB \u0645\u0634 \u0645\u062A\u0627\u062D \u0639\u0644\u0649 \u0627\u0644\u062E\u0637\u0629 \u0627\u0644\u0645\u062C\u0627\u0646\u064A\u0629 \u2014 \u0627\u062E\u062A\u0627\u0631 \u0645\u0648\u062F\u064A\u0644 \u062A\u0627\u0646\u064A \u0645\u0646 \u0627\u0644\u0642\u0627\u0626\u0645\u0629.`, 429, upstreamOf("gemini", useModel, res2.status, msg));
      if (res2.status === 400 && isModelError(res2.status, msg, data)) throw new LlmError("invalid_model", `\u0627\u0644\u0645\u0648\u062F\u064A\u0644 \xAB${useModel}\xBB \u0645\u0634 \u0645\u0648\u062C\u0648\u062F \u0639\u0646\u062F Gemini. \u0627\u062E\u062A\u0627\u0631 \u0645\u0648\u062F\u064A\u0644 \u0645\u0646 \u0627\u0644\u0642\u0627\u0626\u0645\u0629.`, 400, upstreamOf("gemini", useModel, res2.status, msg));
      throw new LlmError(res2.status === 400 || res2.status === 403 ? "invalid_key" : "provider_error", `\u0631\u062F \u062C\u0648\u062C\u0644 (${res2.status}): ${msg}`, 400, upstreamOf("gemini", useModel, res2.status, msg));
    }
    return readSse(res2, (json) => (json?.candidates?.[0]?.content?.parts || []).map((p) => p.text || "").join(""), onDelta, useModel);
  }
  const base = process.env.OPENAI_BASE_URL || BASES[provider] || BASES.openai;
  const res = await fetch(`${base.replace(/\/$/, "")}/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${apiKey}` },
    body: JSON.stringify({
      model: useModel,
      stream: true,
      messages: [{ role: "system", content: system || "You are a helpful assistant." }, ...messages.map((m) => ({ role: m.role === "assistant" ? "assistant" : "user", content: clip(m.content, 12e4) }))],
      max_tokens: maxTokens,
      temperature
    })
  });
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    const msg = data?.error?.message || `HTTP ${res.status}`;
    logUpstream(provider, useModel, res.status, msg);
    if (res.status === 429) throw new LlmError("quota", `\u0627\u0644\u0645\u0632\u0648\u062F \u0631\u0641\u0636 \u0627\u0644\u0637\u0644\u0628 \u0628\u062D\u0635\u0629 \u0645\u0646\u062A\u0647\u064A\u0629 (429): \xAB${msg}\xBB.`, 429, upstreamOf(provider, useModel, res.status, msg));
    if (res.status === 400 && isModelError(res.status, msg, data)) throw new LlmError("invalid_model", `\u0627\u0644\u0645\u0648\u062F\u064A\u0644 \xAB${useModel}\xBB \u0645\u0634 \u0645\u0648\u062C\u0648\u062F \u0639\u0646\u062F ${provider}. \u0627\u062E\u062A\u0627\u0631 \u0645\u0648\u062F\u064A\u0644 \u0645\u0646 \u0627\u0644\u0642\u0627\u0626\u0645\u0629.`, 400, upstreamOf(provider, useModel, res.status, msg));
    throw new LlmError(res.status === 401 || res.status === 403 ? "invalid_key" : "provider_error", `\u0631\u062F ${provider} (${res.status}): ${msg}`, 400, upstreamOf(provider, useModel, res.status, msg));
  }
  return readSse(res, (json) => json?.choices?.[0]?.delta?.content || "", onDelta, useModel);
}
async function readSse(res, pick, onDelta, model) {
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let full = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop() || "";
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed.startsWith("data:")) continue;
      const payload = trimmed.slice(5).trim();
      if (!payload || payload === "[DONE]") continue;
      try {
        const json = JSON.parse(payload);
        const delta = pick(json);
        if (delta) {
          full += delta;
          onDelta(delta);
        }
      } catch {
      }
    }
  }
  return { text: full.trim(), model };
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
import http from "node:http";
import https from "node:https";
import dns from "node:dns";
import net from "node:net";
import tls from "node:tls";
var UA = "DarkAIPro-SecurityScanner/1.0 (authorized-owner-scan)";
var MAX_REDIRECTS = 3;
var TIMEOUT_MS = 12e3;
var MAX_BODY = 512 * 1024;
var BLOCKED_V4 = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4]
];
function ipv4ToInt(ip) {
  return ip.split(".").reduce((acc, part) => (acc << 8) + Number(part), 0) >>> 0;
}
function isBlockedV4(ip) {
  const value = ipv4ToInt(ip);
  return BLOCKED_V4.some(([base, bits]) => {
    const mask = bits === 0 ? 0 : 4294967295 << 32 - bits >>> 0;
    return (value & mask) === (ipv4ToInt(base) & mask);
  });
}
function isBlockedV6(ip) {
  const lower = ip.toLowerCase();
  if (lower === "::1" || lower === "::") return true;
  if (lower.startsWith("fe80") || lower.startsWith("fc") || lower.startsWith("fd")) return true;
  if (lower.startsWith("ff")) return true;
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(lower);
  if (mapped) return isBlockedV4(mapped[1]);
  return false;
}
function isBlockedAddress(address) {
  if (!address) return true;
  const family = net.isIP(address);
  if (family === 4) return isBlockedV4(address);
  if (family === 6) return isBlockedV6(address);
  return true;
}
var SsrfError = class extends Error {
  constructor(message = "\u0639\u0646\u0648\u0627\u0646 \u062F\u0627\u062E\u0644\u064A \u0623\u0648 \u063A\u064A\u0631 \u0645\u0633\u0645\u0648\u062D") {
    super(message);
    this.code = "blocked_target";
  }
};
function assertHttpUrl(rawUrl) {
  let url;
  try {
    url = new URL(String(rawUrl).trim());
  } catch {
    throw Object.assign(new Error("invalid_url"), { code: "invalid_url" });
  }
  if (!["http:", "https:"].includes(url.protocol)) {
    throw Object.assign(new Error("invalid_scheme"), { code: "invalid_scheme" });
  }
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (!host) throw Object.assign(new Error("invalid_url"), { code: "invalid_url" });
  if (net.isIP(host) && isBlockedAddress(host)) throw new SsrfError();
  if (/^(localhost|.*\.localhost|.*\.internal|.*\.local|metadata\.google\.internal)$/i.test(host)) throw new SsrfError();
  return url;
}
async function assertResolvable(url) {
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host)) {
    if (isBlockedAddress(host)) throw new SsrfError();
    return host;
  }
  const records = await dns.promises.lookup(host, { all: true }).catch(() => []);
  if (!records.length) throw Object.assign(new Error("dns_failed"), { code: "dns_failed" });
  for (const record of records) {
    if (isBlockedAddress(record.address)) throw new SsrfError();
  }
  return records[0].address;
}
function requestOnce(url, { address, method = "GET", headers = {}, timeoutMs = TIMEOUT_MS, wantBody = true } = {}) {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === "https:";
    const host = url.hostname.replace(/^\[|\]$/g, "");
    const options = {
      method,
      host: address,
      // connect to the address we already validated, not a fresh DNS answer
      port: url.port ? Number(url.port) : isHttps ? 443 : 80,
      path: `${url.pathname}${url.search}`,
      headers: { host: url.host, "user-agent": UA, accept: "text/html,application/json;q=0.9,*/*;q=0.8", ...headers },
      timeout: timeoutMs
    };
    const lib = isHttps ? https : http;
    if (isHttps) options.servername = host;
    const req = lib.request(options, (res) => {
      const chunks = [];
      let total = 0;
      if (!wantBody) {
        res.resume();
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: "" }));
        return;
      }
      res.on("data", (chunk) => {
        total += chunk.length;
        if (total <= MAX_BODY) chunks.push(chunk);
      });
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("timeout", () => {
      req.destroy(Object.assign(new Error("timeout"), { code: "timeout" }));
    });
    req.on("error", reject);
    req.end();
  });
}
async function fetchChain(rawUrl, { maxRedirects = MAX_REDIRECTS, timeoutMs = TIMEOUT_MS, method = "GET", headers = {} } = {}) {
  const chain = [];
  let current = assertHttpUrl(rawUrl);
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const address = await assertResolvable(current);
    const res = await requestOnce(current, { address, method, headers, timeoutMs });
    const headerMap = {};
    for (const [key, value] of Object.entries(res.headers)) {
      headerMap[key.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value;
    }
    chain.push({ url: current.toString(), status: res.status, headers: headerMap, body: res.body });
    const location = headerMap.location;
    if (location && res.status >= 300 && res.status < 400) {
      const next = new URL(location, current);
      assertHttpUrl(next);
      current = next;
      continue;
    }
    break;
  }
  return chain;
}
function tlsInfo(hostname, port2 = 443, timeoutMs = 12e3) {
  return new Promise((resolve) => {
    if (net.isIP(hostname) && isBlockedAddress(hostname)) {
      resolve({ error: "blocked_address" });
      return;
    }
    let done = false;
    const finish = (value) => {
      if (!done) {
        done = true;
        resolve(value);
      }
    };
    const start = async () => {
      let address = hostname;
      try {
        address = await assertResolvable(new URL(`https://${hostname}`));
      } catch (err) {
        finish({ error: err.code || err.message });
        return;
      }
      const socket = tls.connect({ host: address, port: port2, servername: hostname, rejectUnauthorized: false, timeout: timeoutMs }, () => {
        const cert = socket.getPeerCertificate() || {};
        finish({
          protocol: socket.getProtocol(),
          authorized: socket.authorized,
          authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
          validTo: cert.valid_to || null,
          validFrom: cert.valid_from || null,
          issuer: cert.issuer ? cert.issuer.O || cert.issuer.CN || null : null,
          subject: cert.subject ? cert.subject.CN || null : null,
          daysLeft: cert.valid_to ? Math.round((new Date(cert.valid_to).getTime() - Date.now()) / 864e5) : null
        });
        socket.end();
      });
      socket.on("error", (err) => finish({ error: err.message }));
      socket.on("timeout", () => {
        socket.destroy();
        finish({ error: "timeout" });
      });
    };
    start();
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
    if (["blocked_target", "invalid_scheme", "invalid_url", "dns_failed"].includes(err.code)) throw err;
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
  "/assets/index-BIWe4sRk.js": { type: "text/javascript; charset=utf-8", b64: "KGZ1bmN0aW9uKCl7Y29uc3QgdD1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCJsaW5rIikucmVsTGlzdDtpZih0JiZ0LnN1cHBvcnRzJiZ0LnN1cHBvcnRzKCJtb2R1bGVwcmVsb2FkIikpcmV0dXJuO2Zvcihjb25zdCBsIG9mIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ2xpbmtbcmVsPSJtb2R1bGVwcmVsb2FkIl0nKSlyKGwpO25ldyBNdXRhdGlvbk9ic2VydmVyKGw9Pntmb3IoY29uc3QgaSBvZiBsKWlmKGkudHlwZT09PSJjaGlsZExpc3QiKWZvcihjb25zdCBvIG9mIGkuYWRkZWROb2RlcylvLnRhZ05hbWU9PT0iTElOSyImJm8ucmVsPT09Im1vZHVsZXByZWxvYWQiJiZyKG8pfSkub2JzZXJ2ZShkb2N1bWVudCx7Y2hpbGRMaXN0OiEwLHN1YnRyZWU6ITB9KTtmdW5jdGlvbiBuKGwpe2NvbnN0IGk9e307cmV0dXJuIGwuaW50ZWdyaXR5JiYoaS5pbnRlZ3JpdHk9bC5pbnRlZ3JpdHkpLGwucmVmZXJyZXJQb2xpY3kmJihpLnJlZmVycmVyUG9saWN5PWwucmVmZXJyZXJQb2xpY3kpLGwuY3Jvc3NPcmlnaW49PT0idXNlLWNyZWRlbnRpYWxzIj9pLmNyZWRlbnRpYWxzPSJpbmNsdWRlIjpsLmNyb3NzT3JpZ2luPT09ImFub255bW91cyI/aS5jcmVkZW50aWFscz0ib21pdCI6aS5jcmVkZW50aWFscz0ic2FtZS1vcmlnaW4iLGl9ZnVuY3Rpb24gcihsKXtpZihsLmVwKXJldHVybjtsLmVwPSEwO2NvbnN0IGk9bihsKTtmZXRjaChsLmhyZWYsaSl9fSkoKTtmdW5jdGlvbiBqYyhlKXtyZXR1cm4gZSYmZS5fX2VzTW9kdWxlJiZPYmplY3QucHJvdG90eXBlLmhhc093blByb3BlcnR5LmNhbGwoZSwiZGVmYXVsdCIpP2UuZGVmYXVsdDplfXZhciB1dT17ZXhwb3J0czp7fX0sbWw9e30sYXU9e2V4cG9ydHM6e319LEQ9e307LyoqCiAqIEBsaWNlbnNlIFJlYWN0CiAqIHJlYWN0LnByb2R1Y3Rpb24ubWluLmpzCiAqCiAqIENvcHlyaWdodCAoYykgRmFjZWJvb2ssIEluYy4gYW5kIGl0cyBhZmZpbGlhdGVzLgogKgogKiBUaGlzIHNvdXJjZSBjb2RlIGlzIGxpY2Vuc2VkIHVuZGVyIHRoZSBNSVQgbGljZW5zZSBmb3VuZCBpbiB0aGUKICogTElDRU5TRSBmaWxlIGluIHRoZSByb290IGRpcmVjdG9yeSBvZiB0aGlzIHNvdXJjZSB0cmVlLgogKi92YXIgdXI9U3ltYm9sLmZvcigicmVhY3QuZWxlbWVudCIpLE5jPVN5bWJvbC5mb3IoInJlYWN0LnBvcnRhbCIpLEVjPVN5bWJvbC5mb3IoInJlYWN0LmZyYWdtZW50IiksQ2M9U3ltYm9sLmZvcigicmVhY3Quc3RyaWN0X21vZGUiKSxfYz1TeW1ib2wuZm9yKCJyZWFjdC5wcm9maWxlciIpLFBjPVN5bWJvbC5mb3IoInJlYWN0LnByb3ZpZGVyIiksemM9U3ltYm9sLmZvcigicmVhY3QuY29udGV4dCIpLFRjPVN5bWJvbC5mb3IoInJlYWN0LmZvcndhcmRfcmVmIiksTGM9U3ltYm9sLmZvcigicmVhY3Quc3VzcGVuc2UiKSxSYz1TeW1ib2wuZm9yKCJyZWFjdC5tZW1vIiksT2M9U3ltYm9sLmZvcigicmVhY3QubGF6eSIpLHFvPVN5bWJvbC5pdGVyYXRvcjtmdW5jdGlvbiBJYyhlKXtyZXR1cm4gZT09PW51bGx8fHR5cGVvZiBlIT0ib2JqZWN0Ij9udWxsOihlPXFvJiZlW3FvXXx8ZVsiQEBpdGVyYXRvciJdLHR5cGVvZiBlPT0iZnVuY3Rpb24iP2U6bnVsbCl9dmFyIGN1PXtpc01vdW50ZWQ6ZnVuY3Rpb24oKXtyZXR1cm4hMX0sZW5xdWV1ZUZvcmNlVXBkYXRlOmZ1bmN0aW9uKCl7fSxlbnF1ZXVlUmVwbGFjZVN0YXRlOmZ1bmN0aW9uKCl7fSxlbnF1ZXVlU2V0U3RhdGU6ZnVuY3Rpb24oKXt9fSxkdT1PYmplY3QuYXNzaWduLGZ1PXt9O2Z1bmN0aW9uIGduKGUsdCxuKXt0aGlzLnByb3BzPWUsdGhpcy5jb250ZXh0PXQsdGhpcy5yZWZzPWZ1LHRoaXMudXBkYXRlcj1ufHxjdX1nbi5wcm90b3R5cGUuaXNSZWFjdENvbXBvbmVudD17fTtnbi5wcm90b3R5cGUuc2V0U3RhdGU9ZnVuY3Rpb24oZSx0KXtpZih0eXBlb2YgZSE9Im9iamVjdCImJnR5cGVvZiBlIT0iZnVuY3Rpb24iJiZlIT1udWxsKXRocm93IEVycm9yKCJzZXRTdGF0ZSguLi4pOiB0YWtlcyBhbiBvYmplY3Qgb2Ygc3RhdGUgdmFyaWFibGVzIHRvIHVwZGF0ZSBvciBhIGZ1bmN0aW9uIHdoaWNoIHJldHVybnMgYW4gb2JqZWN0IG9mIHN0YXRlIHZhcmlhYmxlcy4iKTt0aGlzLnVwZGF0ZXIuZW5xdWV1ZVNldFN0YXRlKHRoaXMsZSx0LCJzZXRTdGF0ZSIpfTtnbi5wcm90b3R5cGUuZm9yY2VVcGRhdGU9ZnVuY3Rpb24oZSl7dGhpcy51cGRhdGVyLmVucXVldWVGb3JjZVVwZGF0ZSh0aGlzLGUsImZvcmNlVXBkYXRlIil9O2Z1bmN0aW9uIHB1KCl7fXB1LnByb3RvdHlwZT1nbi5wcm90b3R5cGU7ZnVuY3Rpb24gZW8oZSx0LG4pe3RoaXMucHJvcHM9ZSx0aGlzLmNvbnRleHQ9dCx0aGlzLnJlZnM9ZnUsdGhpcy51cGRhdGVyPW58fGN1fXZhciB0bz1lby5wcm90b3R5cGU9bmV3IHB1O3RvLmNvbnN0cnVjdG9yPWVvO2R1KHRvLGduLnByb3RvdHlwZSk7dG8uaXNQdXJlUmVhY3RDb21wb25lbnQ9ITA7dmFyIGJvPUFycmF5LmlzQXJyYXksaHU9T2JqZWN0LnByb3RvdHlwZS5oYXNPd25Qcm9wZXJ0eSxubz17Y3VycmVudDpudWxsfSxtdT17a2V5OiEwLHJlZjohMCxfX3NlbGY6ITAsX19zb3VyY2U6ITB9O2Z1bmN0aW9uIHZ1KGUsdCxuKXt2YXIgcixsPXt9LGk9bnVsbCxvPW51bGw7aWYodCE9bnVsbClmb3IociBpbiB0LnJlZiE9PXZvaWQgMCYmKG89dC5yZWYpLHQua2V5IT09dm9pZCAwJiYoaT0iIit0LmtleSksdClodS5jYWxsKHQscikmJiFtdS5oYXNPd25Qcm9wZXJ0eShyKSYmKGxbcl09dFtyXSk7dmFyIHU9YXJndW1lbnRzLmxlbmd0aC0yO2lmKHU9PT0xKWwuY2hpbGRyZW49bjtlbHNlIGlmKDE8dSl7Zm9yKHZhciBhPUFycmF5KHUpLGY9MDtmPHU7ZisrKWFbZl09YXJndW1lbnRzW2YrMl07bC5jaGlsZHJlbj1hfWlmKGUmJmUuZGVmYXVsdFByb3BzKWZvcihyIGluIHU9ZS5kZWZhdWx0UHJvcHMsdSlsW3JdPT09dm9pZCAwJiYobFtyXT11W3JdKTtyZXR1cm57JCR0eXBlb2Y6dXIsdHlwZTplLGtleTppLHJlZjpvLHByb3BzOmwsX293bmVyOm5vLmN1cnJlbnR9fWZ1bmN0aW9uIERjKGUsdCl7cmV0dXJueyQkdHlwZW9mOnVyLHR5cGU6ZS50eXBlLGtleTp0LHJlZjplLnJlZixwcm9wczplLnByb3BzLF9vd25lcjplLl9vd25lcn19ZnVuY3Rpb24gcm8oZSl7cmV0dXJuIHR5cGVvZiBlPT0ib2JqZWN0IiYmZSE9PW51bGwmJmUuJCR0eXBlb2Y9PT11cn1mdW5jdGlvbiBNYyhlKXt2YXIgdD17Ij0iOiI9MCIsIjoiOiI9MiJ9O3JldHVybiIkIitlLnJlcGxhY2UoL1s9Ol0vZyxmdW5jdGlvbihuKXtyZXR1cm4gdFtuXX0pfXZhciBlcz0vXC8rL2c7ZnVuY3Rpb24gT2woZSx0KXtyZXR1cm4gdHlwZW9mIGU9PSJvYmplY3QiJiZlIT09bnVsbCYmZS5rZXkhPW51bGw/TWMoIiIrZS5rZXkpOnQudG9TdHJpbmcoMzYpfWZ1bmN0aW9uIE9yKGUsdCxuLHIsbCl7dmFyIGk9dHlwZW9mIGU7KGk9PT0idW5kZWZpbmVkInx8aT09PSJib29sZWFuIikmJihlPW51bGwpO3ZhciBvPSExO2lmKGU9PT1udWxsKW89ITA7ZWxzZSBzd2l0Y2goaSl7Y2FzZSJzdHJpbmciOmNhc2UibnVtYmVyIjpvPSEwO2JyZWFrO2Nhc2Uib2JqZWN0Ijpzd2l0Y2goZS4kJHR5cGVvZil7Y2FzZSB1cjpjYXNlIE5jOm89ITB9fWlmKG8pcmV0dXJuIG89ZSxsPWwobyksZT1yPT09IiI/Ii4iK09sKG8sMCk6cixibyhsKT8obj0iIixlIT1udWxsJiYobj1lLnJlcGxhY2UoZXMsIiQmLyIpKyIvIiksT3IobCx0LG4sIiIsZnVuY3Rpb24oZil7cmV0dXJuIGZ9KSk6bCE9bnVsbCYmKHJvKGwpJiYobD1EYyhsLG4rKCFsLmtleXx8byYmby5rZXk9PT1sLmtleT8iIjooIiIrbC5rZXkpLnJlcGxhY2UoZXMsIiQmLyIpKyIvIikrZSkpLHQucHVzaChsKSksMTtpZihvPTAscj1yPT09IiI/Ii4iOnIrIjoiLGJvKGUpKWZvcih2YXIgdT0wO3U8ZS5sZW5ndGg7dSsrKXtpPWVbdV07dmFyIGE9citPbChpLHUpO28rPU9yKGksdCxuLGEsbCl9ZWxzZSBpZihhPUljKGUpLHR5cGVvZiBhPT0iZnVuY3Rpb24iKWZvcihlPWEuY2FsbChlKSx1PTA7IShpPWUubmV4dCgpKS5kb25lOylpPWkudmFsdWUsYT1yK09sKGksdSsrKSxvKz1PcihpLHQsbixhLGwpO2Vsc2UgaWYoaT09PSJvYmplY3QiKXRocm93IHQ9U3RyaW5nKGUpLEVycm9yKCJPYmplY3RzIGFyZSBub3QgdmFsaWQgYXMgYSBSZWFjdCBjaGlsZCAoZm91bmQ6ICIrKHQ9PT0iW29iamVjdCBPYmplY3RdIj8ib2JqZWN0IHdpdGgga2V5cyB7IitPYmplY3Qua2V5cyhlKS5qb2luKCIsICIpKyJ9Ijp0KSsiKS4gSWYgeW91IG1lYW50IHRvIHJlbmRlciBhIGNvbGxlY3Rpb24gb2YgY2hpbGRyZW4sIHVzZSBhbiBhcnJheSBpbnN0ZWFkLiIpO3JldHVybiBvfWZ1bmN0aW9uIHZyKGUsdCxuKXtpZihlPT1udWxsKXJldHVybiBlO3ZhciByPVtdLGw9MDtyZXR1cm4gT3IoZSxyLCIiLCIiLGZ1bmN0aW9uKGkpe3JldHVybiB0LmNhbGwobixpLGwrKyl9KSxyfWZ1bmN0aW9uICRjKGUpe2lmKGUuX3N0YXR1cz09PS0xKXt2YXIgdD1lLl9yZXN1bHQ7dD10KCksdC50aGVuKGZ1bmN0aW9uKG4peyhlLl9zdGF0dXM9PT0wfHxlLl9zdGF0dXM9PT0tMSkmJihlLl9zdGF0dXM9MSxlLl9yZXN1bHQ9bil9LGZ1bmN0aW9uKG4peyhlLl9zdGF0dXM9PT0wfHxlLl9zdGF0dXM9PT0tMSkmJihlLl9zdGF0dXM9MixlLl9yZXN1bHQ9bil9KSxlLl9zdGF0dXM9PT0tMSYmKGUuX3N0YXR1cz0wLGUuX3Jlc3VsdD10KX1pZihlLl9zdGF0dXM9PT0xKXJldHVybiBlLl9yZXN1bHQuZGVmYXVsdDt0aHJvdyBlLl9yZXN1bHR9dmFyIHllPXtjdXJyZW50Om51bGx9LElyPXt0cmFuc2l0aW9uOm51bGx9LEZjPXtSZWFjdEN1cnJlbnREaXNwYXRjaGVyOnllLFJlYWN0Q3VycmVudEJhdGNoQ29uZmlnOklyLFJlYWN0Q3VycmVudE93bmVyOm5vfTtmdW5jdGlvbiB5dSgpe3Rocm93IEVycm9yKCJhY3QoLi4uKSBpcyBub3Qgc3VwcG9ydGVkIGluIHByb2R1Y3Rpb24gYnVpbGRzIG9mIFJlYWN0LiIpfUQuQ2hpbGRyZW49e21hcDp2cixmb3JFYWNoOmZ1bmN0aW9uKGUsdCxuKXt2cihlLGZ1bmN0aW9uKCl7dC5hcHBseSh0aGlzLGFyZ3VtZW50cyl9LG4pfSxjb3VudDpmdW5jdGlvbihlKXt2YXIgdD0wO3JldHVybiB2cihlLGZ1bmN0aW9uKCl7dCsrfSksdH0sdG9BcnJheTpmdW5jdGlvbihlKXtyZXR1cm4gdnIoZSxmdW5jdGlvbih0KXtyZXR1cm4gdH0pfHxbXX0sb25seTpmdW5jdGlvbihlKXtpZighcm8oZSkpdGhyb3cgRXJyb3IoIlJlYWN0LkNoaWxkcmVuLm9ubHkgZXhwZWN0ZWQgdG8gcmVjZWl2ZSBhIHNpbmdsZSBSZWFjdCBlbGVtZW50IGNoaWxkLiIpO3JldHVybiBlfX07RC5Db21wb25lbnQ9Z247RC5GcmFnbWVudD1FYztELlByb2ZpbGVyPV9jO0QuUHVyZUNvbXBvbmVudD1lbztELlN0cmljdE1vZGU9Q2M7RC5TdXNwZW5zZT1MYztELl9fU0VDUkVUX0lOVEVSTkFMU19ET19OT1RfVVNFX09SX1lPVV9XSUxMX0JFX0ZJUkVEPUZjO0QuYWN0PXl1O0QuY2xvbmVFbGVtZW50PWZ1bmN0aW9uKGUsdCxuKXtpZihlPT1udWxsKXRocm93IEVycm9yKCJSZWFjdC5jbG9uZUVsZW1lbnQoLi4uKTogVGhlIGFyZ3VtZW50IG11c3QgYmUgYSBSZWFjdCBlbGVtZW50LCBidXQgeW91IHBhc3NlZCAiK2UrIi4iKTt2YXIgcj1kdSh7fSxlLnByb3BzKSxsPWUua2V5LGk9ZS5yZWYsbz1lLl9vd25lcjtpZih0IT1udWxsKXtpZih0LnJlZiE9PXZvaWQgMCYmKGk9dC5yZWYsbz1uby5jdXJyZW50KSx0LmtleSE9PXZvaWQgMCYmKGw9IiIrdC5rZXkpLGUudHlwZSYmZS50eXBlLmRlZmF1bHRQcm9wcyl2YXIgdT1lLnR5cGUuZGVmYXVsdFByb3BzO2ZvcihhIGluIHQpaHUuY2FsbCh0LGEpJiYhbXUuaGFzT3duUHJvcGVydHkoYSkmJihyW2FdPXRbYV09PT12b2lkIDAmJnUhPT12b2lkIDA/dVthXTp0W2FdKX12YXIgYT1hcmd1bWVudHMubGVuZ3RoLTI7aWYoYT09PTEpci5jaGlsZHJlbj1uO2Vsc2UgaWYoMTxhKXt1PUFycmF5KGEpO2Zvcih2YXIgZj0wO2Y8YTtmKyspdVtmXT1hcmd1bWVudHNbZisyXTtyLmNoaWxkcmVuPXV9cmV0dXJueyQkdHlwZW9mOnVyLHR5cGU6ZS50eXBlLGtleTpsLHJlZjppLHByb3BzOnIsX293bmVyOm99fTtELmNyZWF0ZUNvbnRleHQ9ZnVuY3Rpb24oZSl7cmV0dXJuIGU9eyQkdHlwZW9mOnpjLF9jdXJyZW50VmFsdWU6ZSxfY3VycmVudFZhbHVlMjplLF90aHJlYWRDb3VudDowLFByb3ZpZGVyOm51bGwsQ29uc3VtZXI6bnVsbCxfZGVmYXVsdFZhbHVlOm51bGwsX2dsb2JhbE5hbWU6bnVsbH0sZS5Qcm92aWRlcj17JCR0eXBlb2Y6UGMsX2NvbnRleHQ6ZX0sZS5Db25zdW1lcj1lfTtELmNyZWF0ZUVsZW1lbnQ9dnU7RC5jcmVhdGVGYWN0b3J5PWZ1bmN0aW9uKGUpe3ZhciB0PXZ1LmJpbmQobnVsbCxlKTtyZXR1cm4gdC50eXBlPWUsdH07RC5jcmVhdGVSZWY9ZnVuY3Rpb24oKXtyZXR1cm57Y3VycmVudDpudWxsfX07RC5mb3J3YXJkUmVmPWZ1bmN0aW9uKGUpe3JldHVybnskJHR5cGVvZjpUYyxyZW5kZXI6ZX19O0QuaXNWYWxpZEVsZW1lbnQ9cm87RC5sYXp5PWZ1bmN0aW9uKGUpe3JldHVybnskJHR5cGVvZjpPYyxfcGF5bG9hZDp7X3N0YXR1czotMSxfcmVzdWx0OmV9LF9pbml0OiRjfX07RC5tZW1vPWZ1bmN0aW9uKGUsdCl7cmV0dXJueyQkdHlwZW9mOlJjLHR5cGU6ZSxjb21wYXJlOnQ9PT12b2lkIDA/bnVsbDp0fX07RC5zdGFydFRyYW5zaXRpb249ZnVuY3Rpb24oZSl7dmFyIHQ9SXIudHJhbnNpdGlvbjtJci50cmFuc2l0aW9uPXt9O3RyeXtlKCl9ZmluYWxseXtJci50cmFuc2l0aW9uPXR9fTtELnVuc3RhYmxlX2FjdD15dTtELnVzZUNhbGxiYWNrPWZ1bmN0aW9uKGUsdCl7cmV0dXJuIHllLmN1cnJlbnQudXNlQ2FsbGJhY2soZSx0KX07RC51c2VDb250ZXh0PWZ1bmN0aW9uKGUpe3JldHVybiB5ZS5jdXJyZW50LnVzZUNvbnRleHQoZSl9O0QudXNlRGVidWdWYWx1ZT1mdW5jdGlvbigpe307RC51c2VEZWZlcnJlZFZhbHVlPWZ1bmN0aW9uKGUpe3JldHVybiB5ZS5jdXJyZW50LnVzZURlZmVycmVkVmFsdWUoZSl9O0QudXNlRWZmZWN0PWZ1bmN0aW9uKGUsdCl7cmV0dXJuIHllLmN1cnJlbnQudXNlRWZmZWN0KGUsdCl9O0QudXNlSWQ9ZnVuY3Rpb24oKXtyZXR1cm4geWUuY3VycmVudC51c2VJZCgpfTtELnVzZUltcGVyYXRpdmVIYW5kbGU9ZnVuY3Rpb24oZSx0LG4pe3JldHVybiB5ZS5jdXJyZW50LnVzZUltcGVyYXRpdmVIYW5kbGUoZSx0LG4pfTtELnVzZUluc2VydGlvbkVmZmVjdD1mdW5jdGlvbihlLHQpe3JldHVybiB5ZS5jdXJyZW50LnVzZUluc2VydGlvbkVmZmVjdChlLHQpfTtELnVzZUxheW91dEVmZmVjdD1mdW5jdGlvbihlLHQpe3JldHVybiB5ZS5jdXJyZW50LnVzZUxheW91dEVmZmVjdChlLHQpfTtELnVzZU1lbW89ZnVuY3Rpb24oZSx0KXtyZXR1cm4geWUuY3VycmVudC51c2VNZW1vKGUsdCl9O0QudXNlUmVkdWNlcj1mdW5jdGlvbihlLHQsbil7cmV0dXJuIHllLmN1cnJlbnQudXNlUmVkdWNlcihlLHQsbil9O0QudXNlUmVmPWZ1bmN0aW9uKGUpe3JldHVybiB5ZS5jdXJyZW50LnVzZVJlZihlKX07RC51c2VTdGF0ZT1mdW5jdGlvbihlKXtyZXR1cm4geWUuY3VycmVudC51c2VTdGF0ZShlKX07RC51c2VTeW5jRXh0ZXJuYWxTdG9yZT1mdW5jdGlvbihlLHQsbil7cmV0dXJuIHllLmN1cnJlbnQudXNlU3luY0V4dGVybmFsU3RvcmUoZSx0LG4pfTtELnVzZVRyYW5zaXRpb249ZnVuY3Rpb24oKXtyZXR1cm4geWUuY3VycmVudC51c2VUcmFuc2l0aW9uKCl9O0QudmVyc2lvbj0iMTguMy4xIjthdS5leHBvcnRzPUQ7dmFyIFA9YXUuZXhwb3J0cztjb25zdCBBYz1qYyhQKTsvKioKICogQGxpY2Vuc2UgUmVhY3QKICogcmVhY3QtanN4LXJ1bnRpbWUucHJvZHVjdGlvbi5taW4uanMKICoKICogQ29weXJpZ2h0IChjKSBGYWNlYm9vaywgSW5jLiBhbmQgaXRzIGFmZmlsaWF0ZXMuCiAqCiAqIFRoaXMgc291cmNlIGNvZGUgaXMgbGljZW5zZWQgdW5kZXIgdGhlIE1JVCBsaWNlbnNlIGZvdW5kIGluIHRoZQogKiBMSUNFTlNFIGZpbGUgaW4gdGhlIHJvb3QgZGlyZWN0b3J5IG9mIHRoaXMgc291cmNlIHRyZWUuCiAqL3ZhciBVYz1QLEJjPVN5bWJvbC5mb3IoInJlYWN0LmVsZW1lbnQiKSxWYz1TeW1ib2wuZm9yKCJyZWFjdC5mcmFnbWVudCIpLEhjPU9iamVjdC5wcm90b3R5cGUuaGFzT3duUHJvcGVydHksV2M9VWMuX19TRUNSRVRfSU5URVJOQUxTX0RPX05PVF9VU0VfT1JfWU9VX1dJTExfQkVfRklSRUQuUmVhY3RDdXJyZW50T3duZXIsS2M9e2tleTohMCxyZWY6ITAsX19zZWxmOiEwLF9fc291cmNlOiEwfTtmdW5jdGlvbiBndShlLHQsbil7dmFyIHIsbD17fSxpPW51bGwsbz1udWxsO24hPT12b2lkIDAmJihpPSIiK24pLHQua2V5IT09dm9pZCAwJiYoaT0iIit0LmtleSksdC5yZWYhPT12b2lkIDAmJihvPXQucmVmKTtmb3IociBpbiB0KUhjLmNhbGwodCxyKSYmIUtjLmhhc093blByb3BlcnR5KHIpJiYobFtyXT10W3JdKTtpZihlJiZlLmRlZmF1bHRQcm9wcylmb3IociBpbiB0PWUuZGVmYXVsdFByb3BzLHQpbFtyXT09PXZvaWQgMCYmKGxbcl09dFtyXSk7cmV0dXJueyQkdHlwZW9mOkJjLHR5cGU6ZSxrZXk6aSxyZWY6byxwcm9wczpsLF9vd25lcjpXYy5jdXJyZW50fX1tbC5GcmFnbWVudD1WYzttbC5qc3g9Z3U7bWwuanN4cz1ndTt1dS5leHBvcnRzPW1sO3ZhciBzPXV1LmV4cG9ydHMsaWk9e30sd3U9e2V4cG9ydHM6e319LFBlPXt9LHh1PXtleHBvcnRzOnt9fSxTdT17fTsvKioKICogQGxpY2Vuc2UgUmVhY3QKICogc2NoZWR1bGVyLnByb2R1Y3Rpb24ubWluLmpzCiAqCiAqIENvcHlyaWdodCAoYykgRmFjZWJvb2ssIEluYy4gYW5kIGl0cyBhZmZpbGlhdGVzLgogKgogKiBUaGlzIHNvdXJjZSBjb2RlIGlzIGxpY2Vuc2VkIHVuZGVyIHRoZSBNSVQgbGljZW5zZSBmb3VuZCBpbiB0aGUKICogTElDRU5TRSBmaWxlIGluIHRoZSByb290IGRpcmVjdG9yeSBvZiB0aGlzIHNvdXJjZSB0cmVlLgogKi8oZnVuY3Rpb24oZSl7ZnVuY3Rpb24gdChtLEUpe3ZhciBPPW0ubGVuZ3RoO20ucHVzaChFKTtlOmZvcig7MDxPOyl7dmFyIFU9Ty0xPj4+MSxIPW1bVV07aWYoMDxsKEgsRSkpbVtVXT1FLG1bT109SCxPPVU7ZWxzZSBicmVhayBlfX1mdW5jdGlvbiBuKG0pe3JldHVybiBtLmxlbmd0aD09PTA/bnVsbDptWzBdfWZ1bmN0aW9uIHIobSl7aWYobS5sZW5ndGg9PT0wKXJldHVybiBudWxsO3ZhciBFPW1bMF0sTz1tLnBvcCgpO2lmKE8hPT1FKXttWzBdPU87ZTpmb3IodmFyIFU9MCxIPW0ubGVuZ3RoLGl0PUg+Pj4xO1U8aXQ7KXt2YXIgcT0yKihVKzEpLTEsWWU9bVtxXSxoZT1xKzEsb3Q9bVtoZV07aWYoMD5sKFllLE8pKWhlPEgmJjA+bChvdCxZZSk/KG1bVV09b3QsbVtoZV09TyxVPWhlKToobVtVXT1ZZSxtW3FdPU8sVT1xKTtlbHNlIGlmKGhlPEgmJjA+bChvdCxPKSltW1VdPW90LG1baGVdPU8sVT1oZTtlbHNlIGJyZWFrIGV9fXJldHVybiBFfWZ1bmN0aW9uIGwobSxFKXt2YXIgTz1tLnNvcnRJbmRleC1FLnNvcnRJbmRleDtyZXR1cm4gTyE9PTA/TzptLmlkLUUuaWR9aWYodHlwZW9mIHBlcmZvcm1hbmNlPT0ib2JqZWN0IiYmdHlwZW9mIHBlcmZvcm1hbmNlLm5vdz09ImZ1bmN0aW9uIil7dmFyIGk9cGVyZm9ybWFuY2U7ZS51bnN0YWJsZV9ub3c9ZnVuY3Rpb24oKXtyZXR1cm4gaS5ub3coKX19ZWxzZXt2YXIgbz1EYXRlLHU9by5ub3coKTtlLnVuc3RhYmxlX25vdz1mdW5jdGlvbigpe3JldHVybiBvLm5vdygpLXV9fXZhciBhPVtdLGY9W10saD0xLHk9bnVsbCx2PTMsdz0hMSxTPSExLGs9ITEsTT10eXBlb2Ygc2V0VGltZW91dD09ImZ1bmN0aW9uIj9zZXRUaW1lb3V0Om51bGwsZD10eXBlb2YgY2xlYXJUaW1lb3V0PT0iZnVuY3Rpb24iP2NsZWFyVGltZW91dDpudWxsLGM9dHlwZW9mIHNldEltbWVkaWF0ZTwidSI/c2V0SW1tZWRpYXRlOm51bGw7dHlwZW9mIG5hdmlnYXRvcjwidSImJm5hdmlnYXRvci5zY2hlZHVsaW5nIT09dm9pZCAwJiZuYXZpZ2F0b3Iuc2NoZWR1bGluZy5pc0lucHV0UGVuZGluZyE9PXZvaWQgMCYmbmF2aWdhdG9yLnNjaGVkdWxpbmcuaXNJbnB1dFBlbmRpbmcuYmluZChuYXZpZ2F0b3Iuc2NoZWR1bGluZyk7ZnVuY3Rpb24gcChtKXtmb3IodmFyIEU9bihmKTtFIT09bnVsbDspe2lmKEUuY2FsbGJhY2s9PT1udWxsKXIoZik7ZWxzZSBpZihFLnN0YXJ0VGltZTw9bSlyKGYpLEUuc29ydEluZGV4PUUuZXhwaXJhdGlvblRpbWUsdChhLEUpO2Vsc2UgYnJlYWs7RT1uKGYpfX1mdW5jdGlvbiBnKG0pe2lmKGs9ITEscChtKSwhUylpZihuKGEpIT09bnVsbClTPSEwLE4oQyk7ZWxzZXt2YXIgRT1uKGYpO0UhPT1udWxsJiZlZShnLEUuc3RhcnRUaW1lLW0pfX1mdW5jdGlvbiBDKG0sRSl7Uz0hMSxrJiYoaz0hMSxkKFIpLFI9LTEpLHc9ITA7dmFyIE89djt0cnl7Zm9yKHAoRSkseT1uKGEpO3khPT1udWxsJiYoISh5LmV4cGlyYXRpb25UaW1lPkUpfHxtJiYhRygpKTspe3ZhciBVPXkuY2FsbGJhY2s7aWYodHlwZW9mIFU9PSJmdW5jdGlvbiIpe3kuY2FsbGJhY2s9bnVsbCx2PXkucHJpb3JpdHlMZXZlbDt2YXIgSD1VKHkuZXhwaXJhdGlvblRpbWU8PUUpO0U9ZS51bnN0YWJsZV9ub3coKSx0eXBlb2YgSD09ImZ1bmN0aW9uIj95LmNhbGxiYWNrPUg6eT09PW4oYSkmJnIoYSkscChFKX1lbHNlIHIoYSk7eT1uKGEpfWlmKHkhPT1udWxsKXZhciBpdD0hMDtlbHNle3ZhciBxPW4oZik7cSE9PW51bGwmJmVlKGcscS5zdGFydFRpbWUtRSksaXQ9ITF9cmV0dXJuIGl0fWZpbmFsbHl7eT1udWxsLHY9Tyx3PSExfX12YXIgej0hMSxUPW51bGwsUj0tMSwkPTUsXz0tMTtmdW5jdGlvbiBHKCl7cmV0dXJuIShlLnVuc3RhYmxlX25vdygpLV88JCl9ZnVuY3Rpb24gSSgpe2lmKFQhPT1udWxsKXt2YXIgbT1lLnVuc3RhYmxlX25vdygpO189bTt2YXIgRT0hMDt0cnl7RT1UKCEwLG0pfWZpbmFsbHl7RT9vZSgpOih6PSExLFQ9bnVsbCl9fWVsc2Ugej0hMX12YXIgb2U7aWYodHlwZW9mIGM9PSJmdW5jdGlvbiIpb2U9ZnVuY3Rpb24oKXtjKEkpfTtlbHNlIGlmKHR5cGVvZiBNZXNzYWdlQ2hhbm5lbDwidSIpe3ZhciBfdD1uZXcgTWVzc2FnZUNoYW5uZWwsU249X3QucG9ydDI7X3QucG9ydDEub25tZXNzYWdlPUksb2U9ZnVuY3Rpb24oKXtTbi5wb3N0TWVzc2FnZShudWxsKX19ZWxzZSBvZT1mdW5jdGlvbigpe00oSSwwKX07ZnVuY3Rpb24gTihtKXtUPW0senx8KHo9ITAsb2UoKSl9ZnVuY3Rpb24gZWUobSxFKXtSPU0oZnVuY3Rpb24oKXttKGUudW5zdGFibGVfbm93KCkpfSxFKX1lLnVuc3RhYmxlX0lkbGVQcmlvcml0eT01LGUudW5zdGFibGVfSW1tZWRpYXRlUHJpb3JpdHk9MSxlLnVuc3RhYmxlX0xvd1ByaW9yaXR5PTQsZS51bnN0YWJsZV9Ob3JtYWxQcmlvcml0eT0zLGUudW5zdGFibGVfUHJvZmlsaW5nPW51bGwsZS51bnN0YWJsZV9Vc2VyQmxvY2tpbmdQcmlvcml0eT0yLGUudW5zdGFibGVfY2FuY2VsQ2FsbGJhY2s9ZnVuY3Rpb24obSl7bS5jYWxsYmFjaz1udWxsfSxlLnVuc3RhYmxlX2NvbnRpbnVlRXhlY3V0aW9uPWZ1bmN0aW9uKCl7U3x8d3x8KFM9ITAsTihDKSl9LGUudW5zdGFibGVfZm9yY2VGcmFtZVJhdGU9ZnVuY3Rpb24obSl7MD5tfHwxMjU8bT9jb25zb2xlLmVycm9yKCJmb3JjZUZyYW1lUmF0ZSB0YWtlcyBhIHBvc2l0aXZlIGludCBiZXR3ZWVuIDAgYW5kIDEyNSwgZm9yY2luZyBmcmFtZSByYXRlcyBoaWdoZXIgdGhhbiAxMjUgZnBzIGlzIG5vdCBzdXBwb3J0ZWQiKTokPTA8bT9NYXRoLmZsb29yKDFlMy9tKTo1fSxlLnVuc3RhYmxlX2dldEN1cnJlbnRQcmlvcml0eUxldmVsPWZ1bmN0aW9uKCl7cmV0dXJuIHZ9LGUudW5zdGFibGVfZ2V0Rmlyc3RDYWxsYmFja05vZGU9ZnVuY3Rpb24oKXtyZXR1cm4gbihhKX0sZS51bnN0YWJsZV9uZXh0PWZ1bmN0aW9uKG0pe3N3aXRjaCh2KXtjYXNlIDE6Y2FzZSAyOmNhc2UgMzp2YXIgRT0zO2JyZWFrO2RlZmF1bHQ6RT12fXZhciBPPXY7dj1FO3RyeXtyZXR1cm4gbSgpfWZpbmFsbHl7dj1PfX0sZS51bnN0YWJsZV9wYXVzZUV4ZWN1dGlvbj1mdW5jdGlvbigpe30sZS51bnN0YWJsZV9yZXF1ZXN0UGFpbnQ9ZnVuY3Rpb24oKXt9LGUudW5zdGFibGVfcnVuV2l0aFByaW9yaXR5PWZ1bmN0aW9uKG0sRSl7c3dpdGNoKG0pe2Nhc2UgMTpjYXNlIDI6Y2FzZSAzOmNhc2UgNDpjYXNlIDU6YnJlYWs7ZGVmYXVsdDptPTN9dmFyIE89djt2PW07dHJ5e3JldHVybiBFKCl9ZmluYWxseXt2PU99fSxlLnVuc3RhYmxlX3NjaGVkdWxlQ2FsbGJhY2s9ZnVuY3Rpb24obSxFLE8pe3ZhciBVPWUudW5zdGFibGVfbm93KCk7c3dpdGNoKHR5cGVvZiBPPT0ib2JqZWN0IiYmTyE9PW51bGw/KE89Ty5kZWxheSxPPXR5cGVvZiBPPT0ibnVtYmVyIiYmMDxPP1UrTzpVKTpPPVUsbSl7Y2FzZSAxOnZhciBIPS0xO2JyZWFrO2Nhc2UgMjpIPTI1MDticmVhaztjYXNlIDU6SD0xMDczNzQxODIzO2JyZWFrO2Nhc2UgNDpIPTFlNDticmVhaztkZWZhdWx0Okg9NWUzfXJldHVybiBIPU8rSCxtPXtpZDpoKyssY2FsbGJhY2s6RSxwcmlvcml0eUxldmVsOm0sc3RhcnRUaW1lOk8sZXhwaXJhdGlvblRpbWU6SCxzb3J0SW5kZXg6LTF9LE8+VT8obS5zb3J0SW5kZXg9Tyx0KGYsbSksbihhKT09PW51bGwmJm09PT1uKGYpJiYoaz8oZChSKSxSPS0xKTprPSEwLGVlKGcsTy1VKSkpOihtLnNvcnRJbmRleD1ILHQoYSxtKSxTfHx3fHwoUz0hMCxOKEMpKSksbX0sZS51bnN0YWJsZV9zaG91bGRZaWVsZD1HLGUudW5zdGFibGVfd3JhcENhbGxiYWNrPWZ1bmN0aW9uKG0pe3ZhciBFPXY7cmV0dXJuIGZ1bmN0aW9uKCl7dmFyIE89djt2PUU7dHJ5e3JldHVybiBtLmFwcGx5KHRoaXMsYXJndW1lbnRzKX1maW5hbGx5e3Y9T319fX0pKFN1KTt4dS5leHBvcnRzPVN1O3ZhciBRYz14dS5leHBvcnRzOy8qKgogKiBAbGljZW5zZSBSZWFjdAogKiByZWFjdC1kb20ucHJvZHVjdGlvbi5taW4uanMKICoKICogQ29weXJpZ2h0IChjKSBGYWNlYm9vaywgSW5jLiBhbmQgaXRzIGFmZmlsaWF0ZXMuCiAqCiAqIFRoaXMgc291cmNlIGNvZGUgaXMgbGljZW5zZWQgdW5kZXIgdGhlIE1JVCBsaWNlbnNlIGZvdW5kIGluIHRoZQogKiBMSUNFTlNFIGZpbGUgaW4gdGhlIHJvb3QgZGlyZWN0b3J5IG9mIHRoaXMgc291cmNlIHRyZWUuCiAqL3ZhciBHYz1QLF9lPVFjO2Z1bmN0aW9uIHgoZSl7Zm9yKHZhciB0PSJodHRwczovL3JlYWN0anMub3JnL2RvY3MvZXJyb3ItZGVjb2Rlci5odG1sP2ludmFyaWFudD0iK2Usbj0xO248YXJndW1lbnRzLmxlbmd0aDtuKyspdCs9IiZhcmdzW109IitlbmNvZGVVUklDb21wb25lbnQoYXJndW1lbnRzW25dKTtyZXR1cm4iTWluaWZpZWQgUmVhY3QgZXJyb3IgIyIrZSsiOyB2aXNpdCAiK3QrIiBmb3IgdGhlIGZ1bGwgbWVzc2FnZSBvciB1c2UgdGhlIG5vbi1taW5pZmllZCBkZXYgZW52aXJvbm1lbnQgZm9yIGZ1bGwgZXJyb3JzIGFuZCBhZGRpdGlvbmFsIGhlbHBmdWwgd2FybmluZ3MuIn12YXIga3U9bmV3IFNldCxLbj17fTtmdW5jdGlvbiBWdChlLHQpe2RuKGUsdCksZG4oZSsiQ2FwdHVyZSIsdCl9ZnVuY3Rpb24gZG4oZSx0KXtmb3IoS25bZV09dCxlPTA7ZTx0Lmxlbmd0aDtlKyspa3UuYWRkKHRbZV0pfXZhciBldD0hKHR5cGVvZiB3aW5kb3c+InUifHx0eXBlb2Ygd2luZG93LmRvY3VtZW50PiJ1Inx8dHlwZW9mIHdpbmRvdy5kb2N1bWVudC5jcmVhdGVFbGVtZW50PiJ1Iiksb2k9T2JqZWN0LnByb3RvdHlwZS5oYXNPd25Qcm9wZXJ0eSxZYz0vXls6QS1aX2Etelx1MDBDMC1cdTAwRDZcdTAwRDgtXHUwMEY2XHUwMEY4LVx1MDJGRlx1MDM3MC1cdTAzN0RcdTAzN0YtXHUxRkZGXHUyMDBDLVx1MjAwRFx1MjA3MC1cdTIxOEZcdTJDMDAtXHUyRkVGXHUzMDAxLVx1RDdGRlx1RjkwMC1cdUZEQ0ZcdUZERjAtXHVGRkZEXVs6QS1aX2Etelx1MDBDMC1cdTAwRDZcdTAwRDgtXHUwMEY2XHUwMEY4LVx1MDJGRlx1MDM3MC1cdTAzN0RcdTAzN0YtXHUxRkZGXHUyMDBDLVx1MjAwRFx1MjA3MC1cdTIxOEZcdTJDMDAtXHUyRkVGXHUzMDAxLVx1RDdGRlx1RjkwMC1cdUZEQ0ZcdUZERjAtXHVGRkZEXC0uMC05XHUwMEI3XHUwMzAwLVx1MDM2Rlx1MjAzRi1cdTIwNDBdKiQvLHRzPXt9LG5zPXt9O2Z1bmN0aW9uIFhjKGUpe3JldHVybiBvaS5jYWxsKG5zLGUpPyEwOm9pLmNhbGwodHMsZSk/ITE6WWMudGVzdChlKT9uc1tlXT0hMDoodHNbZV09ITAsITEpfWZ1bmN0aW9uIFpjKGUsdCxuLHIpe2lmKG4hPT1udWxsJiZuLnR5cGU9PT0wKXJldHVybiExO3N3aXRjaCh0eXBlb2YgdCl7Y2FzZSJmdW5jdGlvbiI6Y2FzZSJzeW1ib2wiOnJldHVybiEwO2Nhc2UiYm9vbGVhbiI6cmV0dXJuIHI/ITE6biE9PW51bGw/IW4uYWNjZXB0c0Jvb2xlYW5zOihlPWUudG9Mb3dlckNhc2UoKS5zbGljZSgwLDUpLGUhPT0iZGF0YS0iJiZlIT09ImFyaWEtIik7ZGVmYXVsdDpyZXR1cm4hMX19ZnVuY3Rpb24gSmMoZSx0LG4scil7aWYodD09PW51bGx8fHR5cGVvZiB0PiJ1Inx8WmMoZSx0LG4scikpcmV0dXJuITA7aWYocilyZXR1cm4hMTtpZihuIT09bnVsbClzd2l0Y2gobi50eXBlKXtjYXNlIDM6cmV0dXJuIXQ7Y2FzZSA0OnJldHVybiB0PT09ITE7Y2FzZSA1OnJldHVybiBpc05hTih0KTtjYXNlIDY6cmV0dXJuIGlzTmFOKHQpfHwxPnR9cmV0dXJuITF9ZnVuY3Rpb24gZ2UoZSx0LG4scixsLGksbyl7dGhpcy5hY2NlcHRzQm9vbGVhbnM9dD09PTJ8fHQ9PT0zfHx0PT09NCx0aGlzLmF0dHJpYnV0ZU5hbWU9cix0aGlzLmF0dHJpYnV0ZU5hbWVzcGFjZT1sLHRoaXMubXVzdFVzZVByb3BlcnR5PW4sdGhpcy5wcm9wZXJ0eU5hbWU9ZSx0aGlzLnR5cGU9dCx0aGlzLnNhbml0aXplVVJMPWksdGhpcy5yZW1vdmVFbXB0eVN0cmluZz1vfXZhciBhZT17fTsiY2hpbGRyZW4gZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwgZGVmYXVsdFZhbHVlIGRlZmF1bHRDaGVja2VkIGlubmVySFRNTCBzdXBwcmVzc0NvbnRlbnRFZGl0YWJsZVdhcm5pbmcgc3VwcHJlc3NIeWRyYXRpb25XYXJuaW5nIHN0eWxlIi5zcGxpdCgiICIpLmZvckVhY2goZnVuY3Rpb24oZSl7YWVbZV09bmV3IGdlKGUsMCwhMSxlLG51bGwsITEsITEpfSk7W1siYWNjZXB0Q2hhcnNldCIsImFjY2VwdC1jaGFyc2V0Il0sWyJjbGFzc05hbWUiLCJjbGFzcyJdLFsiaHRtbEZvciIsImZvciJdLFsiaHR0cEVxdWl2IiwiaHR0cC1lcXVpdiJdXS5mb3JFYWNoKGZ1bmN0aW9uKGUpe3ZhciB0PWVbMF07YWVbdF09bmV3IGdlKHQsMSwhMSxlWzFdLG51bGwsITEsITEpfSk7WyJjb250ZW50RWRpdGFibGUiLCJkcmFnZ2FibGUiLCJzcGVsbENoZWNrIiwidmFsdWUiXS5mb3JFYWNoKGZ1bmN0aW9uKGUpe2FlW2VdPW5ldyBnZShlLDIsITEsZS50b0xvd2VyQ2FzZSgpLG51bGwsITEsITEpfSk7WyJhdXRvUmV2ZXJzZSIsImV4dGVybmFsUmVzb3VyY2VzUmVxdWlyZWQiLCJmb2N1c2FibGUiLCJwcmVzZXJ2ZUFscGhhIl0uZm9yRWFjaChmdW5jdGlvbihlKXthZVtlXT1uZXcgZ2UoZSwyLCExLGUsbnVsbCwhMSwhMSl9KTsiYWxsb3dGdWxsU2NyZWVuIGFzeW5jIGF1dG9Gb2N1cyBhdXRvUGxheSBjb250cm9scyBkZWZhdWx0IGRlZmVyIGRpc2FibGVkIGRpc2FibGVQaWN0dXJlSW5QaWN0dXJlIGRpc2FibGVSZW1vdGVQbGF5YmFjayBmb3JtTm9WYWxpZGF0ZSBoaWRkZW4gbG9vcCBub01vZHVsZSBub1ZhbGlkYXRlIG9wZW4gcGxheXNJbmxpbmUgcmVhZE9ubHkgcmVxdWlyZWQgcmV2ZXJzZWQgc2NvcGVkIHNlYW1sZXNzIGl0ZW1TY29wZSIuc3BsaXQoIiAiKS5mb3JFYWNoKGZ1bmN0aW9uKGUpe2FlW2VdPW5ldyBnZShlLDMsITEsZS50b0xvd2VyQ2FzZSgpLG51bGwsITEsITEpfSk7WyJjaGVja2VkIiwibXVsdGlwbGUiLCJtdXRlZCIsInNlbGVjdGVkIl0uZm9yRWFjaChmdW5jdGlvbihlKXthZVtlXT1uZXcgZ2UoZSwzLCEwLGUsbnVsbCwhMSwhMSl9KTtbImNhcHR1cmUiLCJkb3dubG9hZCJdLmZvckVhY2goZnVuY3Rpb24oZSl7YWVbZV09bmV3IGdlKGUsNCwhMSxlLG51bGwsITEsITEpfSk7WyJjb2xzIiwicm93cyIsInNpemUiLCJzcGFuIl0uZm9yRWFjaChmdW5jdGlvbihlKXthZVtlXT1uZXcgZ2UoZSw2LCExLGUsbnVsbCwhMSwhMSl9KTtbInJvd1NwYW4iLCJzdGFydCJdLmZvckVhY2goZnVuY3Rpb24oZSl7YWVbZV09bmV3IGdlKGUsNSwhMSxlLnRvTG93ZXJDYXNlKCksbnVsbCwhMSwhMSl9KTt2YXIgbG89L1tcLTpdKFthLXpdKS9nO2Z1bmN0aW9uIGlvKGUpe3JldHVybiBlWzFdLnRvVXBwZXJDYXNlKCl9ImFjY2VudC1oZWlnaHQgYWxpZ25tZW50LWJhc2VsaW5lIGFyYWJpYy1mb3JtIGJhc2VsaW5lLXNoaWZ0IGNhcC1oZWlnaHQgY2xpcC1wYXRoIGNsaXAtcnVsZSBjb2xvci1pbnRlcnBvbGF0aW9uIGNvbG9yLWludGVycG9sYXRpb24tZmlsdGVycyBjb2xvci1wcm9maWxlIGNvbG9yLXJlbmRlcmluZyBkb21pbmFudC1iYXNlbGluZSBlbmFibGUtYmFja2dyb3VuZCBmaWxsLW9wYWNpdHkgZmlsbC1ydWxlIGZsb29kLWNvbG9yIGZsb29kLW9wYWNpdHkgZm9udC1mYW1pbHkgZm9udC1zaXplIGZvbnQtc2l6ZS1hZGp1c3QgZm9udC1zdHJldGNoIGZvbnQtc3R5bGUgZm9udC12YXJpYW50IGZvbnQtd2VpZ2h0IGdseXBoLW5hbWUgZ2x5cGgtb3JpZW50YXRpb24taG9yaXpvbnRhbCBnbHlwaC1vcmllbnRhdGlvbi12ZXJ0aWNhbCBob3Jpei1hZHYteCBob3Jpei1vcmlnaW4teCBpbWFnZS1yZW5kZXJpbmcgbGV0dGVyLXNwYWNpbmcgbGlnaHRpbmctY29sb3IgbWFya2VyLWVuZCBtYXJrZXItbWlkIG1hcmtlci1zdGFydCBvdmVybGluZS1wb3NpdGlvbiBvdmVybGluZS10aGlja25lc3MgcGFpbnQtb3JkZXIgcGFub3NlLTEgcG9pbnRlci1ldmVudHMgcmVuZGVyaW5nLWludGVudCBzaGFwZS1yZW5kZXJpbmcgc3RvcC1jb2xvciBzdG9wLW9wYWNpdHkgc3RyaWtldGhyb3VnaC1wb3NpdGlvbiBzdHJpa2V0aHJvdWdoLXRoaWNrbmVzcyBzdHJva2UtZGFzaGFycmF5IHN0cm9rZS1kYXNob2Zmc2V0IHN0cm9rZS1saW5lY2FwIHN0cm9rZS1saW5lam9pbiBzdHJva2UtbWl0ZXJsaW1pdCBzdHJva2Utb3BhY2l0eSBzdHJva2Utd2lkdGggdGV4dC1hbmNob3IgdGV4dC1kZWNvcmF0aW9uIHRleHQtcmVuZGVyaW5nIHVuZGVybGluZS1wb3NpdGlvbiB1bmRlcmxpbmUtdGhpY2tuZXNzIHVuaWNvZGUtYmlkaSB1bmljb2RlLXJhbmdlIHVuaXRzLXBlci1lbSB2LWFscGhhYmV0aWMgdi1oYW5naW5nIHYtaWRlb2dyYXBoaWMgdi1tYXRoZW1hdGljYWwgdmVjdG9yLWVmZmVjdCB2ZXJ0LWFkdi15IHZlcnQtb3JpZ2luLXggdmVydC1vcmlnaW4teSB3b3JkLXNwYWNpbmcgd3JpdGluZy1tb2RlIHhtbG5zOnhsaW5rIHgtaGVpZ2h0Ii5zcGxpdCgiICIpLmZvckVhY2goZnVuY3Rpb24oZSl7dmFyIHQ9ZS5yZXBsYWNlKGxvLGlvKTthZVt0XT1uZXcgZ2UodCwxLCExLGUsbnVsbCwhMSwhMSl9KTsieGxpbms6YWN0dWF0ZSB4bGluazphcmNyb2xlIHhsaW5rOnJvbGUgeGxpbms6c2hvdyB4bGluazp0aXRsZSB4bGluazp0eXBlIi5zcGxpdCgiICIpLmZvckVhY2goZnVuY3Rpb24oZSl7dmFyIHQ9ZS5yZXBsYWNlKGxvLGlvKTthZVt0XT1uZXcgZ2UodCwxLCExLGUsImh0dHA6Ly93d3cudzMub3JnLzE5OTkveGxpbmsiLCExLCExKX0pO1sieG1sOmJhc2UiLCJ4bWw6bGFuZyIsInhtbDpzcGFjZSJdLmZvckVhY2goZnVuY3Rpb24oZSl7dmFyIHQ9ZS5yZXBsYWNlKGxvLGlvKTthZVt0XT1uZXcgZ2UodCwxLCExLGUsImh0dHA6Ly93d3cudzMub3JnL1hNTC8xOTk4L25hbWVzcGFjZSIsITEsITEpfSk7WyJ0YWJJbmRleCIsImNyb3NzT3JpZ2luIl0uZm9yRWFjaChmdW5jdGlvbihlKXthZVtlXT1uZXcgZ2UoZSwxLCExLGUudG9Mb3dlckNhc2UoKSxudWxsLCExLCExKX0pO2FlLnhsaW5rSHJlZj1uZXcgZ2UoInhsaW5rSHJlZiIsMSwhMSwieGxpbms6aHJlZiIsImh0dHA6Ly93d3cudzMub3JnLzE5OTkveGxpbmsiLCEwLCExKTtbInNyYyIsImhyZWYiLCJhY3Rpb24iLCJmb3JtQWN0aW9uIl0uZm9yRWFjaChmdW5jdGlvbihlKXthZVtlXT1uZXcgZ2UoZSwxLCExLGUudG9Mb3dlckNhc2UoKSxudWxsLCEwLCEwKX0pO2Z1bmN0aW9uIG9vKGUsdCxuLHIpe3ZhciBsPWFlLmhhc093blByb3BlcnR5KHQpP2FlW3RdOm51bGw7KGwhPT1udWxsP2wudHlwZSE9PTA6cnx8ISgyPHQubGVuZ3RoKXx8dFswXSE9PSJvIiYmdFswXSE9PSJPInx8dFsxXSE9PSJuIiYmdFsxXSE9PSJOIikmJihKYyh0LG4sbCxyKSYmKG49bnVsbCkscnx8bD09PW51bGw/WGModCkmJihuPT09bnVsbD9lLnJlbW92ZUF0dHJpYnV0ZSh0KTplLnNldEF0dHJpYnV0ZSh0LCIiK24pKTpsLm11c3RVc2VQcm9wZXJ0eT9lW2wucHJvcGVydHlOYW1lXT1uPT09bnVsbD9sLnR5cGU9PT0zPyExOiIiOm46KHQ9bC5hdHRyaWJ1dGVOYW1lLHI9bC5hdHRyaWJ1dGVOYW1lc3BhY2Usbj09PW51bGw/ZS5yZW1vdmVBdHRyaWJ1dGUodCk6KGw9bC50eXBlLG49bD09PTN8fGw9PT00JiZuPT09ITA/IiI6IiIrbixyP2Uuc2V0QXR0cmlidXRlTlMocix0LG4pOmUuc2V0QXR0cmlidXRlKHQsbikpKSl9dmFyIGx0PUdjLl9fU0VDUkVUX0lOVEVSTkFMU19ET19OT1RfVVNFX09SX1lPVV9XSUxMX0JFX0ZJUkVELHlyPVN5bWJvbC5mb3IoInJlYWN0LmVsZW1lbnQiKSxRdD1TeW1ib2wuZm9yKCJyZWFjdC5wb3J0YWwiKSxHdD1TeW1ib2wuZm9yKCJyZWFjdC5mcmFnbWVudCIpLHNvPVN5bWJvbC5mb3IoInJlYWN0LnN0cmljdF9tb2RlIiksc2k9U3ltYm9sLmZvcigicmVhY3QucHJvZmlsZXIiKSxqdT1TeW1ib2wuZm9yKCJyZWFjdC5wcm92aWRlciIpLE51PVN5bWJvbC5mb3IoInJlYWN0LmNvbnRleHQiKSx1bz1TeW1ib2wuZm9yKCJyZWFjdC5mb3J3YXJkX3JlZiIpLHVpPVN5bWJvbC5mb3IoInJlYWN0LnN1c3BlbnNlIiksYWk9U3ltYm9sLmZvcigicmVhY3Quc3VzcGVuc2VfbGlzdCIpLGFvPVN5bWJvbC5mb3IoInJlYWN0Lm1lbW8iKSx1dD1TeW1ib2wuZm9yKCJyZWFjdC5sYXp5IiksRXU9U3ltYm9sLmZvcigicmVhY3Qub2Zmc2NyZWVuIikscnM9U3ltYm9sLml0ZXJhdG9yO2Z1bmN0aW9uIGpuKGUpe3JldHVybiBlPT09bnVsbHx8dHlwZW9mIGUhPSJvYmplY3QiP251bGw6KGU9cnMmJmVbcnNdfHxlWyJAQGl0ZXJhdG9yIl0sdHlwZW9mIGU9PSJmdW5jdGlvbiI/ZTpudWxsKX12YXIgWj1PYmplY3QuYXNzaWduLElsO2Z1bmN0aW9uIFJuKGUpe2lmKElsPT09dm9pZCAwKXRyeXt0aHJvdyBFcnJvcigpfWNhdGNoKG4pe3ZhciB0PW4uc3RhY2sudHJpbSgpLm1hdGNoKC9cbiggKihhdCApPykvKTtJbD10JiZ0WzFdfHwiIn1yZXR1cm5gCmArSWwrZX12YXIgRGw9ITE7ZnVuY3Rpb24gTWwoZSx0KXtpZighZXx8RGwpcmV0dXJuIiI7RGw9ITA7dmFyIG49RXJyb3IucHJlcGFyZVN0YWNrVHJhY2U7RXJyb3IucHJlcGFyZVN0YWNrVHJhY2U9dm9pZCAwO3RyeXtpZih0KWlmKHQ9ZnVuY3Rpb24oKXt0aHJvdyBFcnJvcigpfSxPYmplY3QuZGVmaW5lUHJvcGVydHkodC5wcm90b3R5cGUsInByb3BzIix7c2V0OmZ1bmN0aW9uKCl7dGhyb3cgRXJyb3IoKX19KSx0eXBlb2YgUmVmbGVjdD09Im9iamVjdCImJlJlZmxlY3QuY29uc3RydWN0KXt0cnl7UmVmbGVjdC5jb25zdHJ1Y3QodCxbXSl9Y2F0Y2goZil7dmFyIHI9Zn1SZWZsZWN0LmNvbnN0cnVjdChlLFtdLHQpfWVsc2V7dHJ5e3QuY2FsbCgpfWNhdGNoKGYpe3I9Zn1lLmNhbGwodC5wcm90b3R5cGUpfWVsc2V7dHJ5e3Rocm93IEVycm9yKCl9Y2F0Y2goZil7cj1mfWUoKX19Y2F0Y2goZil7aWYoZiYmciYmdHlwZW9mIGYuc3RhY2s9PSJzdHJpbmciKXtmb3IodmFyIGw9Zi5zdGFjay5zcGxpdChgCmApLGk9ci5zdGFjay5zcGxpdChgCmApLG89bC5sZW5ndGgtMSx1PWkubGVuZ3RoLTE7MTw9byYmMDw9dSYmbFtvXSE9PWlbdV07KXUtLTtmb3IoOzE8PW8mJjA8PXU7by0tLHUtLSlpZihsW29dIT09aVt1XSl7aWYobyE9PTF8fHUhPT0xKWRvIGlmKG8tLSx1LS0sMD51fHxsW29dIT09aVt1XSl7dmFyIGE9YApgK2xbb10ucmVwbGFjZSgiIGF0IG5ldyAiLCIgYXQgIik7cmV0dXJuIGUuZGlzcGxheU5hbWUmJmEuaW5jbHVkZXMoIjxhbm9ueW1vdXM+IikmJihhPWEucmVwbGFjZSgiPGFub255bW91cz4iLGUuZGlzcGxheU5hbWUpKSxhfXdoaWxlKDE8PW8mJjA8PXUpO2JyZWFrfX19ZmluYWxseXtEbD0hMSxFcnJvci5wcmVwYXJlU3RhY2tUcmFjZT1ufXJldHVybihlPWU/ZS5kaXNwbGF5TmFtZXx8ZS5uYW1lOiIiKT9SbihlKToiIn1mdW5jdGlvbiBxYyhlKXtzd2l0Y2goZS50YWcpe2Nhc2UgNTpyZXR1cm4gUm4oZS50eXBlKTtjYXNlIDE2OnJldHVybiBSbigiTGF6eSIpO2Nhc2UgMTM6cmV0dXJuIFJuKCJTdXNwZW5zZSIpO2Nhc2UgMTk6cmV0dXJuIFJuKCJTdXNwZW5zZUxpc3QiKTtjYXNlIDA6Y2FzZSAyOmNhc2UgMTU6cmV0dXJuIGU9TWwoZS50eXBlLCExKSxlO2Nhc2UgMTE6cmV0dXJuIGU9TWwoZS50eXBlLnJlbmRlciwhMSksZTtjYXNlIDE6cmV0dXJuIGU9TWwoZS50eXBlLCEwKSxlO2RlZmF1bHQ6cmV0dXJuIiJ9fWZ1bmN0aW9uIGNpKGUpe2lmKGU9PW51bGwpcmV0dXJuIG51bGw7aWYodHlwZW9mIGU9PSJmdW5jdGlvbiIpcmV0dXJuIGUuZGlzcGxheU5hbWV8fGUubmFtZXx8bnVsbDtpZih0eXBlb2YgZT09InN0cmluZyIpcmV0dXJuIGU7c3dpdGNoKGUpe2Nhc2UgR3Q6cmV0dXJuIkZyYWdtZW50IjtjYXNlIFF0OnJldHVybiJQb3J0YWwiO2Nhc2Ugc2k6cmV0dXJuIlByb2ZpbGVyIjtjYXNlIHNvOnJldHVybiJTdHJpY3RNb2RlIjtjYXNlIHVpOnJldHVybiJTdXNwZW5zZSI7Y2FzZSBhaTpyZXR1cm4iU3VzcGVuc2VMaXN0In1pZih0eXBlb2YgZT09Im9iamVjdCIpc3dpdGNoKGUuJCR0eXBlb2Ype2Nhc2UgTnU6cmV0dXJuKGUuZGlzcGxheU5hbWV8fCJDb250ZXh0IikrIi5Db25zdW1lciI7Y2FzZSBqdTpyZXR1cm4oZS5fY29udGV4dC5kaXNwbGF5TmFtZXx8IkNvbnRleHQiKSsiLlByb3ZpZGVyIjtjYXNlIHVvOnZhciB0PWUucmVuZGVyO3JldHVybiBlPWUuZGlzcGxheU5hbWUsZXx8KGU9dC5kaXNwbGF5TmFtZXx8dC5uYW1lfHwiIixlPWUhPT0iIj8iRm9yd2FyZFJlZigiK2UrIikiOiJGb3J3YXJkUmVmIiksZTtjYXNlIGFvOnJldHVybiB0PWUuZGlzcGxheU5hbWV8fG51bGwsdCE9PW51bGw/dDpjaShlLnR5cGUpfHwiTWVtbyI7Y2FzZSB1dDp0PWUuX3BheWxvYWQsZT1lLl9pbml0O3RyeXtyZXR1cm4gY2koZSh0KSl9Y2F0Y2h7fX1yZXR1cm4gbnVsbH1mdW5jdGlvbiBiYyhlKXt2YXIgdD1lLnR5cGU7c3dpdGNoKGUudGFnKXtjYXNlIDI0OnJldHVybiJDYWNoZSI7Y2FzZSA5OnJldHVybih0LmRpc3BsYXlOYW1lfHwiQ29udGV4dCIpKyIuQ29uc3VtZXIiO2Nhc2UgMTA6cmV0dXJuKHQuX2NvbnRleHQuZGlzcGxheU5hbWV8fCJDb250ZXh0IikrIi5Qcm92aWRlciI7Y2FzZSAxODpyZXR1cm4iRGVoeWRyYXRlZEZyYWdtZW50IjtjYXNlIDExOnJldHVybiBlPXQucmVuZGVyLGU9ZS5kaXNwbGF5TmFtZXx8ZS5uYW1lfHwiIix0LmRpc3BsYXlOYW1lfHwoZSE9PSIiPyJGb3J3YXJkUmVmKCIrZSsiKSI6IkZvcndhcmRSZWYiKTtjYXNlIDc6cmV0dXJuIkZyYWdtZW50IjtjYXNlIDU6cmV0dXJuIHQ7Y2FzZSA0OnJldHVybiJQb3J0YWwiO2Nhc2UgMzpyZXR1cm4iUm9vdCI7Y2FzZSA2OnJldHVybiJUZXh0IjtjYXNlIDE2OnJldHVybiBjaSh0KTtjYXNlIDg6cmV0dXJuIHQ9PT1zbz8iU3RyaWN0TW9kZSI6Ik1vZGUiO2Nhc2UgMjI6cmV0dXJuIk9mZnNjcmVlbiI7Y2FzZSAxMjpyZXR1cm4iUHJvZmlsZXIiO2Nhc2UgMjE6cmV0dXJuIlNjb3BlIjtjYXNlIDEzOnJldHVybiJTdXNwZW5zZSI7Y2FzZSAxOTpyZXR1cm4iU3VzcGVuc2VMaXN0IjtjYXNlIDI1OnJldHVybiJUcmFjaW5nTWFya2VyIjtjYXNlIDE6Y2FzZSAwOmNhc2UgMTc6Y2FzZSAyOmNhc2UgMTQ6Y2FzZSAxNTppZih0eXBlb2YgdD09ImZ1bmN0aW9uIilyZXR1cm4gdC5kaXNwbGF5TmFtZXx8dC5uYW1lfHxudWxsO2lmKHR5cGVvZiB0PT0ic3RyaW5nIilyZXR1cm4gdH1yZXR1cm4gbnVsbH1mdW5jdGlvbiBrdChlKXtzd2l0Y2godHlwZW9mIGUpe2Nhc2UiYm9vbGVhbiI6Y2FzZSJudW1iZXIiOmNhc2Uic3RyaW5nIjpjYXNlInVuZGVmaW5lZCI6cmV0dXJuIGU7Y2FzZSJvYmplY3QiOnJldHVybiBlO2RlZmF1bHQ6cmV0dXJuIiJ9fWZ1bmN0aW9uIEN1KGUpe3ZhciB0PWUudHlwZTtyZXR1cm4oZT1lLm5vZGVOYW1lKSYmZS50b0xvd2VyQ2FzZSgpPT09ImlucHV0IiYmKHQ9PT0iY2hlY2tib3gifHx0PT09InJhZGlvIil9ZnVuY3Rpb24gZWQoZSl7dmFyIHQ9Q3UoZSk/ImNoZWNrZWQiOiJ2YWx1ZSIsbj1PYmplY3QuZ2V0T3duUHJvcGVydHlEZXNjcmlwdG9yKGUuY29uc3RydWN0b3IucHJvdG90eXBlLHQpLHI9IiIrZVt0XTtpZighZS5oYXNPd25Qcm9wZXJ0eSh0KSYmdHlwZW9mIG48InUiJiZ0eXBlb2Ygbi5nZXQ9PSJmdW5jdGlvbiImJnR5cGVvZiBuLnNldD09ImZ1bmN0aW9uIil7dmFyIGw9bi5nZXQsaT1uLnNldDtyZXR1cm4gT2JqZWN0LmRlZmluZVByb3BlcnR5KGUsdCx7Y29uZmlndXJhYmxlOiEwLGdldDpmdW5jdGlvbigpe3JldHVybiBsLmNhbGwodGhpcyl9LHNldDpmdW5jdGlvbihvKXtyPSIiK28saS5jYWxsKHRoaXMsbyl9fSksT2JqZWN0LmRlZmluZVByb3BlcnR5KGUsdCx7ZW51bWVyYWJsZTpuLmVudW1lcmFibGV9KSx7Z2V0VmFsdWU6ZnVuY3Rpb24oKXtyZXR1cm4gcn0sc2V0VmFsdWU6ZnVuY3Rpb24obyl7cj0iIitvfSxzdG9wVHJhY2tpbmc6ZnVuY3Rpb24oKXtlLl92YWx1ZVRyYWNrZXI9bnVsbCxkZWxldGUgZVt0XX19fX1mdW5jdGlvbiBncihlKXtlLl92YWx1ZVRyYWNrZXJ8fChlLl92YWx1ZVRyYWNrZXI9ZWQoZSkpfWZ1bmN0aW9uIF91KGUpe2lmKCFlKXJldHVybiExO3ZhciB0PWUuX3ZhbHVlVHJhY2tlcjtpZighdClyZXR1cm4hMDt2YXIgbj10LmdldFZhbHVlKCkscj0iIjtyZXR1cm4gZSYmKHI9Q3UoZSk/ZS5jaGVja2VkPyJ0cnVlIjoiZmFsc2UiOmUudmFsdWUpLGU9cixlIT09bj8odC5zZXRWYWx1ZShlKSwhMCk6ITF9ZnVuY3Rpb24gS3IoZSl7aWYoZT1lfHwodHlwZW9mIGRvY3VtZW50PCJ1Ij9kb2N1bWVudDp2b2lkIDApLHR5cGVvZiBlPiJ1IilyZXR1cm4gbnVsbDt0cnl7cmV0dXJuIGUuYWN0aXZlRWxlbWVudHx8ZS5ib2R5fWNhdGNoe3JldHVybiBlLmJvZHl9fWZ1bmN0aW9uIGRpKGUsdCl7dmFyIG49dC5jaGVja2VkO3JldHVybiBaKHt9LHQse2RlZmF1bHRDaGVja2VkOnZvaWQgMCxkZWZhdWx0VmFsdWU6dm9pZCAwLHZhbHVlOnZvaWQgMCxjaGVja2VkOm4/P2UuX3dyYXBwZXJTdGF0ZS5pbml0aWFsQ2hlY2tlZH0pfWZ1bmN0aW9uIGxzKGUsdCl7dmFyIG49dC5kZWZhdWx0VmFsdWU9PW51bGw/IiI6dC5kZWZhdWx0VmFsdWUscj10LmNoZWNrZWQhPW51bGw/dC5jaGVja2VkOnQuZGVmYXVsdENoZWNrZWQ7bj1rdCh0LnZhbHVlIT1udWxsP3QudmFsdWU6biksZS5fd3JhcHBlclN0YXRlPXtpbml0aWFsQ2hlY2tlZDpyLGluaXRpYWxWYWx1ZTpuLGNvbnRyb2xsZWQ6dC50eXBlPT09ImNoZWNrYm94Inx8dC50eXBlPT09InJhZGlvIj90LmNoZWNrZWQhPW51bGw6dC52YWx1ZSE9bnVsbH19ZnVuY3Rpb24gUHUoZSx0KXt0PXQuY2hlY2tlZCx0IT1udWxsJiZvbyhlLCJjaGVja2VkIix0LCExKX1mdW5jdGlvbiBmaShlLHQpe1B1KGUsdCk7dmFyIG49a3QodC52YWx1ZSkscj10LnR5cGU7aWYobiE9bnVsbClyPT09Im51bWJlciI/KG49PT0wJiZlLnZhbHVlPT09IiJ8fGUudmFsdWUhPW4pJiYoZS52YWx1ZT0iIituKTplLnZhbHVlIT09IiIrbiYmKGUudmFsdWU9IiIrbik7ZWxzZSBpZihyPT09InN1Ym1pdCJ8fHI9PT0icmVzZXQiKXtlLnJlbW92ZUF0dHJpYnV0ZSgidmFsdWUiKTtyZXR1cm59dC5oYXNPd25Qcm9wZXJ0eSgidmFsdWUiKT9waShlLHQudHlwZSxuKTp0Lmhhc093blByb3BlcnR5KCJkZWZhdWx0VmFsdWUiKSYmcGkoZSx0LnR5cGUsa3QodC5kZWZhdWx0VmFsdWUpKSx0LmNoZWNrZWQ9PW51bGwmJnQuZGVmYXVsdENoZWNrZWQhPW51bGwmJihlLmRlZmF1bHRDaGVja2VkPSEhdC5kZWZhdWx0Q2hlY2tlZCl9ZnVuY3Rpb24gaXMoZSx0LG4pe2lmKHQuaGFzT3duUHJvcGVydHkoInZhbHVlIil8fHQuaGFzT3duUHJvcGVydHkoImRlZmF1bHRWYWx1ZSIpKXt2YXIgcj10LnR5cGU7aWYoIShyIT09InN1Ym1pdCImJnIhPT0icmVzZXQifHx0LnZhbHVlIT09dm9pZCAwJiZ0LnZhbHVlIT09bnVsbCkpcmV0dXJuO3Q9IiIrZS5fd3JhcHBlclN0YXRlLmluaXRpYWxWYWx1ZSxufHx0PT09ZS52YWx1ZXx8KGUudmFsdWU9dCksZS5kZWZhdWx0VmFsdWU9dH1uPWUubmFtZSxuIT09IiImJihlLm5hbWU9IiIpLGUuZGVmYXVsdENoZWNrZWQ9ISFlLl93cmFwcGVyU3RhdGUuaW5pdGlhbENoZWNrZWQsbiE9PSIiJiYoZS5uYW1lPW4pfWZ1bmN0aW9uIHBpKGUsdCxuKXsodCE9PSJudW1iZXIifHxLcihlLm93bmVyRG9jdW1lbnQpIT09ZSkmJihuPT1udWxsP2UuZGVmYXVsdFZhbHVlPSIiK2UuX3dyYXBwZXJTdGF0ZS5pbml0aWFsVmFsdWU6ZS5kZWZhdWx0VmFsdWUhPT0iIituJiYoZS5kZWZhdWx0VmFsdWU9IiIrbikpfXZhciBPbj1BcnJheS5pc0FycmF5O2Z1bmN0aW9uIGxuKGUsdCxuLHIpe2lmKGU9ZS5vcHRpb25zLHQpe3Q9e307Zm9yKHZhciBsPTA7bDxuLmxlbmd0aDtsKyspdFsiJCIrbltsXV09ITA7Zm9yKG49MDtuPGUubGVuZ3RoO24rKylsPXQuaGFzT3duUHJvcGVydHkoIiQiK2Vbbl0udmFsdWUpLGVbbl0uc2VsZWN0ZWQhPT1sJiYoZVtuXS5zZWxlY3RlZD1sKSxsJiZyJiYoZVtuXS5kZWZhdWx0U2VsZWN0ZWQ9ITApfWVsc2V7Zm9yKG49IiIra3QobiksdD1udWxsLGw9MDtsPGUubGVuZ3RoO2wrKyl7aWYoZVtsXS52YWx1ZT09PW4pe2VbbF0uc2VsZWN0ZWQ9ITAsciYmKGVbbF0uZGVmYXVsdFNlbGVjdGVkPSEwKTtyZXR1cm59dCE9PW51bGx8fGVbbF0uZGlzYWJsZWR8fCh0PWVbbF0pfXQhPT1udWxsJiYodC5zZWxlY3RlZD0hMCl9fWZ1bmN0aW9uIGhpKGUsdCl7aWYodC5kYW5nZXJvdXNseVNldElubmVySFRNTCE9bnVsbCl0aHJvdyBFcnJvcih4KDkxKSk7cmV0dXJuIFooe30sdCx7dmFsdWU6dm9pZCAwLGRlZmF1bHRWYWx1ZTp2b2lkIDAsY2hpbGRyZW46IiIrZS5fd3JhcHBlclN0YXRlLmluaXRpYWxWYWx1ZX0pfWZ1bmN0aW9uIG9zKGUsdCl7dmFyIG49dC52YWx1ZTtpZihuPT1udWxsKXtpZihuPXQuY2hpbGRyZW4sdD10LmRlZmF1bHRWYWx1ZSxuIT1udWxsKXtpZih0IT1udWxsKXRocm93IEVycm9yKHgoOTIpKTtpZihPbihuKSl7aWYoMTxuLmxlbmd0aCl0aHJvdyBFcnJvcih4KDkzKSk7bj1uWzBdfXQ9bn10PT1udWxsJiYodD0iIiksbj10fWUuX3dyYXBwZXJTdGF0ZT17aW5pdGlhbFZhbHVlOmt0KG4pfX1mdW5jdGlvbiB6dShlLHQpe3ZhciBuPWt0KHQudmFsdWUpLHI9a3QodC5kZWZhdWx0VmFsdWUpO24hPW51bGwmJihuPSIiK24sbiE9PWUudmFsdWUmJihlLnZhbHVlPW4pLHQuZGVmYXVsdFZhbHVlPT1udWxsJiZlLmRlZmF1bHRWYWx1ZSE9PW4mJihlLmRlZmF1bHRWYWx1ZT1uKSksciE9bnVsbCYmKGUuZGVmYXVsdFZhbHVlPSIiK3IpfWZ1bmN0aW9uIHNzKGUpe3ZhciB0PWUudGV4dENvbnRlbnQ7dD09PWUuX3dyYXBwZXJTdGF0ZS5pbml0aWFsVmFsdWUmJnQhPT0iIiYmdCE9PW51bGwmJihlLnZhbHVlPXQpfWZ1bmN0aW9uIFR1KGUpe3N3aXRjaChlKXtjYXNlInN2ZyI6cmV0dXJuImh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIjtjYXNlIm1hdGgiOnJldHVybiJodHRwOi8vd3d3LnczLm9yZy8xOTk4L01hdGgvTWF0aE1MIjtkZWZhdWx0OnJldHVybiJodHRwOi8vd3d3LnczLm9yZy8xOTk5L3hodG1sIn19ZnVuY3Rpb24gbWkoZSx0KXtyZXR1cm4gZT09bnVsbHx8ZT09PSJodHRwOi8vd3d3LnczLm9yZy8xOTk5L3hodG1sIj9UdSh0KTplPT09Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIiYmdD09PSJmb3JlaWduT2JqZWN0Ij8iaHR0cDovL3d3dy53My5vcmcvMTk5OS94aHRtbCI6ZX12YXIgd3IsTHU9ZnVuY3Rpb24oZSl7cmV0dXJuIHR5cGVvZiBNU0FwcDwidSImJk1TQXBwLmV4ZWNVbnNhZmVMb2NhbEZ1bmN0aW9uP2Z1bmN0aW9uKHQsbixyLGwpe01TQXBwLmV4ZWNVbnNhZmVMb2NhbEZ1bmN0aW9uKGZ1bmN0aW9uKCl7cmV0dXJuIGUodCxuLHIsbCl9KX06ZX0oZnVuY3Rpb24oZSx0KXtpZihlLm5hbWVzcGFjZVVSSSE9PSJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyJ8fCJpbm5lckhUTUwiaW4gZSllLmlubmVySFRNTD10O2Vsc2V7Zm9yKHdyPXdyfHxkb2N1bWVudC5jcmVhdGVFbGVtZW50KCJkaXYiKSx3ci5pbm5lckhUTUw9Ijxzdmc+Iit0LnZhbHVlT2YoKS50b1N0cmluZygpKyI8L3N2Zz4iLHQ9d3IuZmlyc3RDaGlsZDtlLmZpcnN0Q2hpbGQ7KWUucmVtb3ZlQ2hpbGQoZS5maXJzdENoaWxkKTtmb3IoO3QuZmlyc3RDaGlsZDspZS5hcHBlbmRDaGlsZCh0LmZpcnN0Q2hpbGQpfX0pO2Z1bmN0aW9uIFFuKGUsdCl7aWYodCl7dmFyIG49ZS5maXJzdENoaWxkO2lmKG4mJm49PT1lLmxhc3RDaGlsZCYmbi5ub2RlVHlwZT09PTMpe24ubm9kZVZhbHVlPXQ7cmV0dXJufX1lLnRleHRDb250ZW50PXR9dmFyIE1uPXthbmltYXRpb25JdGVyYXRpb25Db3VudDohMCxhc3BlY3RSYXRpbzohMCxib3JkZXJJbWFnZU91dHNldDohMCxib3JkZXJJbWFnZVNsaWNlOiEwLGJvcmRlckltYWdlV2lkdGg6ITAsYm94RmxleDohMCxib3hGbGV4R3JvdXA6ITAsYm94T3JkaW5hbEdyb3VwOiEwLGNvbHVtbkNvdW50OiEwLGNvbHVtbnM6ITAsZmxleDohMCxmbGV4R3JvdzohMCxmbGV4UG9zaXRpdmU6ITAsZmxleFNocmluazohMCxmbGV4TmVnYXRpdmU6ITAsZmxleE9yZGVyOiEwLGdyaWRBcmVhOiEwLGdyaWRSb3c6ITAsZ3JpZFJvd0VuZDohMCxncmlkUm93U3BhbjohMCxncmlkUm93U3RhcnQ6ITAsZ3JpZENvbHVtbjohMCxncmlkQ29sdW1uRW5kOiEwLGdyaWRDb2x1bW5TcGFuOiEwLGdyaWRDb2x1bW5TdGFydDohMCxmb250V2VpZ2h0OiEwLGxpbmVDbGFtcDohMCxsaW5lSGVpZ2h0OiEwLG9wYWNpdHk6ITAsb3JkZXI6ITAsb3JwaGFuczohMCx0YWJTaXplOiEwLHdpZG93czohMCx6SW5kZXg6ITAsem9vbTohMCxmaWxsT3BhY2l0eTohMCxmbG9vZE9wYWNpdHk6ITAsc3RvcE9wYWNpdHk6ITAsc3Ryb2tlRGFzaGFycmF5OiEwLHN0cm9rZURhc2hvZmZzZXQ6ITAsc3Ryb2tlTWl0ZXJsaW1pdDohMCxzdHJva2VPcGFjaXR5OiEwLHN0cm9rZVdpZHRoOiEwfSx0ZD1bIldlYmtpdCIsIm1zIiwiTW96IiwiTyJdO09iamVjdC5rZXlzKE1uKS5mb3JFYWNoKGZ1bmN0aW9uKGUpe3RkLmZvckVhY2goZnVuY3Rpb24odCl7dD10K2UuY2hhckF0KDApLnRvVXBwZXJDYXNlKCkrZS5zdWJzdHJpbmcoMSksTW5bdF09TW5bZV19KX0pO2Z1bmN0aW9uIFJ1KGUsdCxuKXtyZXR1cm4gdD09bnVsbHx8dHlwZW9mIHQ9PSJib29sZWFuInx8dD09PSIiPyIiOm58fHR5cGVvZiB0IT0ibnVtYmVyInx8dD09PTB8fE1uLmhhc093blByb3BlcnR5KGUpJiZNbltlXT8oIiIrdCkudHJpbSgpOnQrInB4In1mdW5jdGlvbiBPdShlLHQpe2U9ZS5zdHlsZTtmb3IodmFyIG4gaW4gdClpZih0Lmhhc093blByb3BlcnR5KG4pKXt2YXIgcj1uLmluZGV4T2YoIi0tIik9PT0wLGw9UnUobix0W25dLHIpO249PT0iZmxvYXQiJiYobj0iY3NzRmxvYXQiKSxyP2Uuc2V0UHJvcGVydHkobixsKTplW25dPWx9fXZhciBuZD1aKHttZW51aXRlbTohMH0se2FyZWE6ITAsYmFzZTohMCxicjohMCxjb2w6ITAsZW1iZWQ6ITAsaHI6ITAsaW1nOiEwLGlucHV0OiEwLGtleWdlbjohMCxsaW5rOiEwLG1ldGE6ITAscGFyYW06ITAsc291cmNlOiEwLHRyYWNrOiEwLHdicjohMH0pO2Z1bmN0aW9uIHZpKGUsdCl7aWYodCl7aWYobmRbZV0mJih0LmNoaWxkcmVuIT1udWxsfHx0LmRhbmdlcm91c2x5U2V0SW5uZXJIVE1MIT1udWxsKSl0aHJvdyBFcnJvcih4KDEzNyxlKSk7aWYodC5kYW5nZXJvdXNseVNldElubmVySFRNTCE9bnVsbCl7aWYodC5jaGlsZHJlbiE9bnVsbCl0aHJvdyBFcnJvcih4KDYwKSk7aWYodHlwZW9mIHQuZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwhPSJvYmplY3QifHwhKCJfX2h0bWwiaW4gdC5kYW5nZXJvdXNseVNldElubmVySFRNTCkpdGhyb3cgRXJyb3IoeCg2MSkpfWlmKHQuc3R5bGUhPW51bGwmJnR5cGVvZiB0LnN0eWxlIT0ib2JqZWN0Iil0aHJvdyBFcnJvcih4KDYyKSl9fWZ1bmN0aW9uIHlpKGUsdCl7aWYoZS5pbmRleE9mKCItIik9PT0tMSlyZXR1cm4gdHlwZW9mIHQuaXM9PSJzdHJpbmciO3N3aXRjaChlKXtjYXNlImFubm90YXRpb24teG1sIjpjYXNlImNvbG9yLXByb2ZpbGUiOmNhc2UiZm9udC1mYWNlIjpjYXNlImZvbnQtZmFjZS1zcmMiOmNhc2UiZm9udC1mYWNlLXVyaSI6Y2FzZSJmb250LWZhY2UtZm9ybWF0IjpjYXNlImZvbnQtZmFjZS1uYW1lIjpjYXNlIm1pc3NpbmctZ2x5cGgiOnJldHVybiExO2RlZmF1bHQ6cmV0dXJuITB9fXZhciBnaT1udWxsO2Z1bmN0aW9uIGNvKGUpe3JldHVybiBlPWUudGFyZ2V0fHxlLnNyY0VsZW1lbnR8fHdpbmRvdyxlLmNvcnJlc3BvbmRpbmdVc2VFbGVtZW50JiYoZT1lLmNvcnJlc3BvbmRpbmdVc2VFbGVtZW50KSxlLm5vZGVUeXBlPT09Mz9lLnBhcmVudE5vZGU6ZX12YXIgd2k9bnVsbCxvbj1udWxsLHNuPW51bGw7ZnVuY3Rpb24gdXMoZSl7aWYoZT1kcihlKSl7aWYodHlwZW9mIHdpIT0iZnVuY3Rpb24iKXRocm93IEVycm9yKHgoMjgwKSk7dmFyIHQ9ZS5zdGF0ZU5vZGU7dCYmKHQ9eGwodCksd2koZS5zdGF0ZU5vZGUsZS50eXBlLHQpKX19ZnVuY3Rpb24gSXUoZSl7b24/c24/c24ucHVzaChlKTpzbj1bZV06b249ZX1mdW5jdGlvbiBEdSgpe2lmKG9uKXt2YXIgZT1vbix0PXNuO2lmKHNuPW9uPW51bGwsdXMoZSksdClmb3IoZT0wO2U8dC5sZW5ndGg7ZSsrKXVzKHRbZV0pfX1mdW5jdGlvbiBNdShlLHQpe3JldHVybiBlKHQpfWZ1bmN0aW9uICR1KCl7fXZhciAkbD0hMTtmdW5jdGlvbiBGdShlLHQsbil7aWYoJGwpcmV0dXJuIGUodCxuKTskbD0hMDt0cnl7cmV0dXJuIE11KGUsdCxuKX1maW5hbGx5eyRsPSExLChvbiE9PW51bGx8fHNuIT09bnVsbCkmJigkdSgpLER1KCkpfX1mdW5jdGlvbiBHbihlLHQpe3ZhciBuPWUuc3RhdGVOb2RlO2lmKG49PT1udWxsKXJldHVybiBudWxsO3ZhciByPXhsKG4pO2lmKHI9PT1udWxsKXJldHVybiBudWxsO249clt0XTtlOnN3aXRjaCh0KXtjYXNlIm9uQ2xpY2siOmNhc2Uib25DbGlja0NhcHR1cmUiOmNhc2Uib25Eb3VibGVDbGljayI6Y2FzZSJvbkRvdWJsZUNsaWNrQ2FwdHVyZSI6Y2FzZSJvbk1vdXNlRG93biI6Y2FzZSJvbk1vdXNlRG93bkNhcHR1cmUiOmNhc2Uib25Nb3VzZU1vdmUiOmNhc2Uib25Nb3VzZU1vdmVDYXB0dXJlIjpjYXNlIm9uTW91c2VVcCI6Y2FzZSJvbk1vdXNlVXBDYXB0dXJlIjpjYXNlIm9uTW91c2VFbnRlciI6KHI9IXIuZGlzYWJsZWQpfHwoZT1lLnR5cGUscj0hKGU9PT0iYnV0dG9uInx8ZT09PSJpbnB1dCJ8fGU9PT0ic2VsZWN0Inx8ZT09PSJ0ZXh0YXJlYSIpKSxlPSFyO2JyZWFrIGU7ZGVmYXVsdDplPSExfWlmKGUpcmV0dXJuIG51bGw7aWYobiYmdHlwZW9mIG4hPSJmdW5jdGlvbiIpdGhyb3cgRXJyb3IoeCgyMzEsdCx0eXBlb2YgbikpO3JldHVybiBufXZhciB4aT0hMTtpZihldCl0cnl7dmFyIE5uPXt9O09iamVjdC5kZWZpbmVQcm9wZXJ0eShObiwicGFzc2l2ZSIse2dldDpmdW5jdGlvbigpe3hpPSEwfX0pLHdpbmRvdy5hZGRFdmVudExpc3RlbmVyKCJ0ZXN0IixObixObiksd2luZG93LnJlbW92ZUV2ZW50TGlzdGVuZXIoInRlc3QiLE5uLE5uKX1jYXRjaHt4aT0hMX1mdW5jdGlvbiByZChlLHQsbixyLGwsaSxvLHUsYSl7dmFyIGY9QXJyYXkucHJvdG90eXBlLnNsaWNlLmNhbGwoYXJndW1lbnRzLDMpO3RyeXt0LmFwcGx5KG4sZil9Y2F0Y2goaCl7dGhpcy5vbkVycm9yKGgpfX12YXIgJG49ITEsUXI9bnVsbCxHcj0hMSxTaT1udWxsLGxkPXtvbkVycm9yOmZ1bmN0aW9uKGUpeyRuPSEwLFFyPWV9fTtmdW5jdGlvbiBpZChlLHQsbixyLGwsaSxvLHUsYSl7JG49ITEsUXI9bnVsbCxyZC5hcHBseShsZCxhcmd1bWVudHMpfWZ1bmN0aW9uIG9kKGUsdCxuLHIsbCxpLG8sdSxhKXtpZihpZC5hcHBseSh0aGlzLGFyZ3VtZW50cyksJG4pe2lmKCRuKXt2YXIgZj1Rcjskbj0hMSxRcj1udWxsfWVsc2UgdGhyb3cgRXJyb3IoeCgxOTgpKTtHcnx8KEdyPSEwLFNpPWYpfX1mdW5jdGlvbiBIdChlKXt2YXIgdD1lLG49ZTtpZihlLmFsdGVybmF0ZSlmb3IoO3QucmV0dXJuOyl0PXQucmV0dXJuO2Vsc2V7ZT10O2RvIHQ9ZSx0LmZsYWdzJjQwOTgmJihuPXQucmV0dXJuKSxlPXQucmV0dXJuO3doaWxlKGUpfXJldHVybiB0LnRhZz09PTM/bjpudWxsfWZ1bmN0aW9uIEF1KGUpe2lmKGUudGFnPT09MTMpe3ZhciB0PWUubWVtb2l6ZWRTdGF0ZTtpZih0PT09bnVsbCYmKGU9ZS5hbHRlcm5hdGUsZSE9PW51bGwmJih0PWUubWVtb2l6ZWRTdGF0ZSkpLHQhPT1udWxsKXJldHVybiB0LmRlaHlkcmF0ZWR9cmV0dXJuIG51bGx9ZnVuY3Rpb24gYXMoZSl7aWYoSHQoZSkhPT1lKXRocm93IEVycm9yKHgoMTg4KSl9ZnVuY3Rpb24gc2QoZSl7dmFyIHQ9ZS5hbHRlcm5hdGU7aWYoIXQpe2lmKHQ9SHQoZSksdD09PW51bGwpdGhyb3cgRXJyb3IoeCgxODgpKTtyZXR1cm4gdCE9PWU/bnVsbDplfWZvcih2YXIgbj1lLHI9dDs7KXt2YXIgbD1uLnJldHVybjtpZihsPT09bnVsbClicmVhazt2YXIgaT1sLmFsdGVybmF0ZTtpZihpPT09bnVsbCl7aWYocj1sLnJldHVybixyIT09bnVsbCl7bj1yO2NvbnRpbnVlfWJyZWFrfWlmKGwuY2hpbGQ9PT1pLmNoaWxkKXtmb3IoaT1sLmNoaWxkO2k7KXtpZihpPT09bilyZXR1cm4gYXMobCksZTtpZihpPT09cilyZXR1cm4gYXMobCksdDtpPWkuc2libGluZ310aHJvdyBFcnJvcih4KDE4OCkpfWlmKG4ucmV0dXJuIT09ci5yZXR1cm4pbj1sLHI9aTtlbHNle2Zvcih2YXIgbz0hMSx1PWwuY2hpbGQ7dTspe2lmKHU9PT1uKXtvPSEwLG49bCxyPWk7YnJlYWt9aWYodT09PXIpe289ITAscj1sLG49aTticmVha311PXUuc2libGluZ31pZighbyl7Zm9yKHU9aS5jaGlsZDt1Oyl7aWYodT09PW4pe289ITAsbj1pLHI9bDticmVha31pZih1PT09cil7bz0hMCxyPWksbj1sO2JyZWFrfXU9dS5zaWJsaW5nfWlmKCFvKXRocm93IEVycm9yKHgoMTg5KSl9fWlmKG4uYWx0ZXJuYXRlIT09cil0aHJvdyBFcnJvcih4KDE5MCkpfWlmKG4udGFnIT09Myl0aHJvdyBFcnJvcih4KDE4OCkpO3JldHVybiBuLnN0YXRlTm9kZS5jdXJyZW50PT09bj9lOnR9ZnVuY3Rpb24gVXUoZSl7cmV0dXJuIGU9c2QoZSksZSE9PW51bGw/QnUoZSk6bnVsbH1mdW5jdGlvbiBCdShlKXtpZihlLnRhZz09PTV8fGUudGFnPT09NilyZXR1cm4gZTtmb3IoZT1lLmNoaWxkO2UhPT1udWxsOyl7dmFyIHQ9QnUoZSk7aWYodCE9PW51bGwpcmV0dXJuIHQ7ZT1lLnNpYmxpbmd9cmV0dXJuIG51bGx9dmFyIFZ1PV9lLnVuc3RhYmxlX3NjaGVkdWxlQ2FsbGJhY2ssY3M9X2UudW5zdGFibGVfY2FuY2VsQ2FsbGJhY2ssdWQ9X2UudW5zdGFibGVfc2hvdWxkWWllbGQsYWQ9X2UudW5zdGFibGVfcmVxdWVzdFBhaW50LGI9X2UudW5zdGFibGVfbm93LGNkPV9lLnVuc3RhYmxlX2dldEN1cnJlbnRQcmlvcml0eUxldmVsLGZvPV9lLnVuc3RhYmxlX0ltbWVkaWF0ZVByaW9yaXR5LEh1PV9lLnVuc3RhYmxlX1VzZXJCbG9ja2luZ1ByaW9yaXR5LFlyPV9lLnVuc3RhYmxlX05vcm1hbFByaW9yaXR5LGRkPV9lLnVuc3RhYmxlX0xvd1ByaW9yaXR5LFd1PV9lLnVuc3RhYmxlX0lkbGVQcmlvcml0eSx2bD1udWxsLFFlPW51bGw7ZnVuY3Rpb24gZmQoZSl7aWYoUWUmJnR5cGVvZiBRZS5vbkNvbW1pdEZpYmVyUm9vdD09ImZ1bmN0aW9uIil0cnl7UWUub25Db21taXRGaWJlclJvb3QodmwsZSx2b2lkIDAsKGUuY3VycmVudC5mbGFncyYxMjgpPT09MTI4KX1jYXRjaHt9fXZhciBVZT1NYXRoLmNsejMyP01hdGguY2x6MzI6bWQscGQ9TWF0aC5sb2csaGQ9TWF0aC5MTjI7ZnVuY3Rpb24gbWQoZSl7cmV0dXJuIGU+Pj49MCxlPT09MD8zMjozMS0ocGQoZSkvaGR8MCl8MH12YXIgeHI9NjQsU3I9NDE5NDMwNDtmdW5jdGlvbiBJbihlKXtzd2l0Y2goZSYtZSl7Y2FzZSAxOnJldHVybiAxO2Nhc2UgMjpyZXR1cm4gMjtjYXNlIDQ6cmV0dXJuIDQ7Y2FzZSA4OnJldHVybiA4O2Nhc2UgMTY6cmV0dXJuIDE2O2Nhc2UgMzI6cmV0dXJuIDMyO2Nhc2UgNjQ6Y2FzZSAxMjg6Y2FzZSAyNTY6Y2FzZSA1MTI6Y2FzZSAxMDI0OmNhc2UgMjA0ODpjYXNlIDQwOTY6Y2FzZSA4MTkyOmNhc2UgMTYzODQ6Y2FzZSAzMjc2ODpjYXNlIDY1NTM2OmNhc2UgMTMxMDcyOmNhc2UgMjYyMTQ0OmNhc2UgNTI0Mjg4OmNhc2UgMTA0ODU3NjpjYXNlIDIwOTcxNTI6cmV0dXJuIGUmNDE5NDI0MDtjYXNlIDQxOTQzMDQ6Y2FzZSA4Mzg4NjA4OmNhc2UgMTY3NzcyMTY6Y2FzZSAzMzU1NDQzMjpjYXNlIDY3MTA4ODY0OnJldHVybiBlJjEzMDAyMzQyNDtjYXNlIDEzNDIxNzcyODpyZXR1cm4gMTM0MjE3NzI4O2Nhc2UgMjY4NDM1NDU2OnJldHVybiAyNjg0MzU0NTY7Y2FzZSA1MzY4NzA5MTI6cmV0dXJuIDUzNjg3MDkxMjtjYXNlIDEwNzM3NDE4MjQ6cmV0dXJuIDEwNzM3NDE4MjQ7ZGVmYXVsdDpyZXR1cm4gZX19ZnVuY3Rpb24gWHIoZSx0KXt2YXIgbj1lLnBlbmRpbmdMYW5lcztpZihuPT09MClyZXR1cm4gMDt2YXIgcj0wLGw9ZS5zdXNwZW5kZWRMYW5lcyxpPWUucGluZ2VkTGFuZXMsbz1uJjI2ODQzNTQ1NTtpZihvIT09MCl7dmFyIHU9byZ+bDt1IT09MD9yPUluKHUpOihpJj1vLGkhPT0wJiYocj1JbihpKSkpfWVsc2Ugbz1uJn5sLG8hPT0wP3I9SW4obyk6aSE9PTAmJihyPUluKGkpKTtpZihyPT09MClyZXR1cm4gMDtpZih0IT09MCYmdCE9PXImJiEodCZsKSYmKGw9ciYtcixpPXQmLXQsbD49aXx8bD09PTE2JiYoaSY0MTk0MjQwKSE9PTApKXJldHVybiB0O2lmKHImNCYmKHJ8PW4mMTYpLHQ9ZS5lbnRhbmdsZWRMYW5lcyx0IT09MClmb3IoZT1lLmVudGFuZ2xlbWVudHMsdCY9cjswPHQ7KW49MzEtVWUodCksbD0xPDxuLHJ8PWVbbl0sdCY9fmw7cmV0dXJuIHJ9ZnVuY3Rpb24gdmQoZSx0KXtzd2l0Y2goZSl7Y2FzZSAxOmNhc2UgMjpjYXNlIDQ6cmV0dXJuIHQrMjUwO2Nhc2UgODpjYXNlIDE2OmNhc2UgMzI6Y2FzZSA2NDpjYXNlIDEyODpjYXNlIDI1NjpjYXNlIDUxMjpjYXNlIDEwMjQ6Y2FzZSAyMDQ4OmNhc2UgNDA5NjpjYXNlIDgxOTI6Y2FzZSAxNjM4NDpjYXNlIDMyNzY4OmNhc2UgNjU1MzY6Y2FzZSAxMzEwNzI6Y2FzZSAyNjIxNDQ6Y2FzZSA1MjQyODg6Y2FzZSAxMDQ4NTc2OmNhc2UgMjA5NzE1MjpyZXR1cm4gdCs1ZTM7Y2FzZSA0MTk0MzA0OmNhc2UgODM4ODYwODpjYXNlIDE2Nzc3MjE2OmNhc2UgMzM1NTQ0MzI6Y2FzZSA2NzEwODg2NDpyZXR1cm4tMTtjYXNlIDEzNDIxNzcyODpjYXNlIDI2ODQzNTQ1NjpjYXNlIDUzNjg3MDkxMjpjYXNlIDEwNzM3NDE4MjQ6cmV0dXJuLTE7ZGVmYXVsdDpyZXR1cm4tMX19ZnVuY3Rpb24geWQoZSx0KXtmb3IodmFyIG49ZS5zdXNwZW5kZWRMYW5lcyxyPWUucGluZ2VkTGFuZXMsbD1lLmV4cGlyYXRpb25UaW1lcyxpPWUucGVuZGluZ0xhbmVzOzA8aTspe3ZhciBvPTMxLVVlKGkpLHU9MTw8byxhPWxbb107YT09PS0xPyghKHUmbil8fHUmcikmJihsW29dPXZkKHUsdCkpOmE8PXQmJihlLmV4cGlyZWRMYW5lc3w9dSksaSY9fnV9fWZ1bmN0aW9uIGtpKGUpe3JldHVybiBlPWUucGVuZGluZ0xhbmVzJi0xMDczNzQxODI1LGUhPT0wP2U6ZSYxMDczNzQxODI0PzEwNzM3NDE4MjQ6MH1mdW5jdGlvbiBLdSgpe3ZhciBlPXhyO3JldHVybiB4cjw8PTEsISh4ciY0MTk0MjQwKSYmKHhyPTY0KSxlfWZ1bmN0aW9uIEZsKGUpe2Zvcih2YXIgdD1bXSxuPTA7MzE+bjtuKyspdC5wdXNoKGUpO3JldHVybiB0fWZ1bmN0aW9uIGFyKGUsdCxuKXtlLnBlbmRpbmdMYW5lc3w9dCx0IT09NTM2ODcwOTEyJiYoZS5zdXNwZW5kZWRMYW5lcz0wLGUucGluZ2VkTGFuZXM9MCksZT1lLmV2ZW50VGltZXMsdD0zMS1VZSh0KSxlW3RdPW59ZnVuY3Rpb24gZ2QoZSx0KXt2YXIgbj1lLnBlbmRpbmdMYW5lcyZ+dDtlLnBlbmRpbmdMYW5lcz10LGUuc3VzcGVuZGVkTGFuZXM9MCxlLnBpbmdlZExhbmVzPTAsZS5leHBpcmVkTGFuZXMmPXQsZS5tdXRhYmxlUmVhZExhbmVzJj10LGUuZW50YW5nbGVkTGFuZXMmPXQsdD1lLmVudGFuZ2xlbWVudHM7dmFyIHI9ZS5ldmVudFRpbWVzO2ZvcihlPWUuZXhwaXJhdGlvblRpbWVzOzA8bjspe3ZhciBsPTMxLVVlKG4pLGk9MTw8bDt0W2xdPTAscltsXT0tMSxlW2xdPS0xLG4mPX5pfX1mdW5jdGlvbiBwbyhlLHQpe3ZhciBuPWUuZW50YW5nbGVkTGFuZXN8PXQ7Zm9yKGU9ZS5lbnRhbmdsZW1lbnRzO247KXt2YXIgcj0zMS1VZShuKSxsPTE8PHI7bCZ0fGVbcl0mdCYmKGVbcl18PXQpLG4mPX5sfX12YXIgQT0wO2Z1bmN0aW9uIFF1KGUpe3JldHVybiBlJj0tZSwxPGU/NDxlP2UmMjY4NDM1NDU1PzE2OjUzNjg3MDkxMjo0OjF9dmFyIEd1LGhvLFl1LFh1LFp1LGppPSExLGtyPVtdLGh0PW51bGwsbXQ9bnVsbCx2dD1udWxsLFluPW5ldyBNYXAsWG49bmV3IE1hcCxjdD1bXSx3ZD0ibW91c2Vkb3duIG1vdXNldXAgdG91Y2hjYW5jZWwgdG91Y2hlbmQgdG91Y2hzdGFydCBhdXhjbGljayBkYmxjbGljayBwb2ludGVyY2FuY2VsIHBvaW50ZXJkb3duIHBvaW50ZXJ1cCBkcmFnZW5kIGRyYWdzdGFydCBkcm9wIGNvbXBvc2l0aW9uZW5kIGNvbXBvc2l0aW9uc3RhcnQga2V5ZG93biBrZXlwcmVzcyBrZXl1cCBpbnB1dCB0ZXh0SW5wdXQgY29weSBjdXQgcGFzdGUgY2xpY2sgY2hhbmdlIGNvbnRleHRtZW51IHJlc2V0IHN1Ym1pdCIuc3BsaXQoIiAiKTtmdW5jdGlvbiBkcyhlLHQpe3N3aXRjaChlKXtjYXNlImZvY3VzaW4iOmNhc2UiZm9jdXNvdXQiOmh0PW51bGw7YnJlYWs7Y2FzZSJkcmFnZW50ZXIiOmNhc2UiZHJhZ2xlYXZlIjptdD1udWxsO2JyZWFrO2Nhc2UibW91c2VvdmVyIjpjYXNlIm1vdXNlb3V0Ijp2dD1udWxsO2JyZWFrO2Nhc2UicG9pbnRlcm92ZXIiOmNhc2UicG9pbnRlcm91dCI6WW4uZGVsZXRlKHQucG9pbnRlcklkKTticmVhaztjYXNlImdvdHBvaW50ZXJjYXB0dXJlIjpjYXNlImxvc3Rwb2ludGVyY2FwdHVyZSI6WG4uZGVsZXRlKHQucG9pbnRlcklkKX19ZnVuY3Rpb24gRW4oZSx0LG4scixsLGkpe3JldHVybiBlPT09bnVsbHx8ZS5uYXRpdmVFdmVudCE9PWk/KGU9e2Jsb2NrZWRPbjp0LGRvbUV2ZW50TmFtZTpuLGV2ZW50U3lzdGVtRmxhZ3M6cixuYXRpdmVFdmVudDppLHRhcmdldENvbnRhaW5lcnM6W2xdfSx0IT09bnVsbCYmKHQ9ZHIodCksdCE9PW51bGwmJmhvKHQpKSxlKTooZS5ldmVudFN5c3RlbUZsYWdzfD1yLHQ9ZS50YXJnZXRDb250YWluZXJzLGwhPT1udWxsJiZ0LmluZGV4T2YobCk9PT0tMSYmdC5wdXNoKGwpLGUpfWZ1bmN0aW9uIHhkKGUsdCxuLHIsbCl7c3dpdGNoKHQpe2Nhc2UiZm9jdXNpbiI6cmV0dXJuIGh0PUVuKGh0LGUsdCxuLHIsbCksITA7Y2FzZSJkcmFnZW50ZXIiOnJldHVybiBtdD1FbihtdCxlLHQsbixyLGwpLCEwO2Nhc2UibW91c2VvdmVyIjpyZXR1cm4gdnQ9RW4odnQsZSx0LG4scixsKSwhMDtjYXNlInBvaW50ZXJvdmVyIjp2YXIgaT1sLnBvaW50ZXJJZDtyZXR1cm4gWW4uc2V0KGksRW4oWW4uZ2V0KGkpfHxudWxsLGUsdCxuLHIsbCkpLCEwO2Nhc2UiZ290cG9pbnRlcmNhcHR1cmUiOnJldHVybiBpPWwucG9pbnRlcklkLFhuLnNldChpLEVuKFhuLmdldChpKXx8bnVsbCxlLHQsbixyLGwpKSwhMH1yZXR1cm4hMX1mdW5jdGlvbiBKdShlKXt2YXIgdD1SdChlLnRhcmdldCk7aWYodCE9PW51bGwpe3ZhciBuPUh0KHQpO2lmKG4hPT1udWxsKXtpZih0PW4udGFnLHQ9PT0xMyl7aWYodD1BdShuKSx0IT09bnVsbCl7ZS5ibG9ja2VkT249dCxadShlLnByaW9yaXR5LGZ1bmN0aW9uKCl7WXUobil9KTtyZXR1cm59fWVsc2UgaWYodD09PTMmJm4uc3RhdGVOb2RlLmN1cnJlbnQubWVtb2l6ZWRTdGF0ZS5pc0RlaHlkcmF0ZWQpe2UuYmxvY2tlZE9uPW4udGFnPT09Mz9uLnN0YXRlTm9kZS5jb250YWluZXJJbmZvOm51bGw7cmV0dXJufX19ZS5ibG9ja2VkT249bnVsbH1mdW5jdGlvbiBEcihlKXtpZihlLmJsb2NrZWRPbiE9PW51bGwpcmV0dXJuITE7Zm9yKHZhciB0PWUudGFyZ2V0Q29udGFpbmVyczswPHQubGVuZ3RoOyl7dmFyIG49TmkoZS5kb21FdmVudE5hbWUsZS5ldmVudFN5c3RlbUZsYWdzLHRbMF0sZS5uYXRpdmVFdmVudCk7aWYobj09PW51bGwpe249ZS5uYXRpdmVFdmVudDt2YXIgcj1uZXcgbi5jb25zdHJ1Y3RvcihuLnR5cGUsbik7Z2k9cixuLnRhcmdldC5kaXNwYXRjaEV2ZW50KHIpLGdpPW51bGx9ZWxzZSByZXR1cm4gdD1kcihuKSx0IT09bnVsbCYmaG8odCksZS5ibG9ja2VkT249biwhMTt0LnNoaWZ0KCl9cmV0dXJuITB9ZnVuY3Rpb24gZnMoZSx0LG4pe0RyKGUpJiZuLmRlbGV0ZSh0KX1mdW5jdGlvbiBTZCgpe2ppPSExLGh0IT09bnVsbCYmRHIoaHQpJiYoaHQ9bnVsbCksbXQhPT1udWxsJiZEcihtdCkmJihtdD1udWxsKSx2dCE9PW51bGwmJkRyKHZ0KSYmKHZ0PW51bGwpLFluLmZvckVhY2goZnMpLFhuLmZvckVhY2goZnMpfWZ1bmN0aW9uIENuKGUsdCl7ZS5ibG9ja2VkT249PT10JiYoZS5ibG9ja2VkT249bnVsbCxqaXx8KGppPSEwLF9lLnVuc3RhYmxlX3NjaGVkdWxlQ2FsbGJhY2soX2UudW5zdGFibGVfTm9ybWFsUHJpb3JpdHksU2QpKSl9ZnVuY3Rpb24gWm4oZSl7ZnVuY3Rpb24gdChsKXtyZXR1cm4gQ24obCxlKX1pZigwPGtyLmxlbmd0aCl7Q24oa3JbMF0sZSk7Zm9yKHZhciBuPTE7bjxrci5sZW5ndGg7bisrKXt2YXIgcj1rcltuXTtyLmJsb2NrZWRPbj09PWUmJihyLmJsb2NrZWRPbj1udWxsKX19Zm9yKGh0IT09bnVsbCYmQ24oaHQsZSksbXQhPT1udWxsJiZDbihtdCxlKSx2dCE9PW51bGwmJkNuKHZ0LGUpLFluLmZvckVhY2godCksWG4uZm9yRWFjaCh0KSxuPTA7bjxjdC5sZW5ndGg7bisrKXI9Y3Rbbl0sci5ibG9ja2VkT249PT1lJiYoci5ibG9ja2VkT249bnVsbCk7Zm9yKDswPGN0Lmxlbmd0aCYmKG49Y3RbMF0sbi5ibG9ja2VkT249PT1udWxsKTspSnUobiksbi5ibG9ja2VkT249PT1udWxsJiZjdC5zaGlmdCgpfXZhciB1bj1sdC5SZWFjdEN1cnJlbnRCYXRjaENvbmZpZyxacj0hMDtmdW5jdGlvbiBrZChlLHQsbixyKXt2YXIgbD1BLGk9dW4udHJhbnNpdGlvbjt1bi50cmFuc2l0aW9uPW51bGw7dHJ5e0E9MSxtbyhlLHQsbixyKX1maW5hbGx5e0E9bCx1bi50cmFuc2l0aW9uPWl9fWZ1bmN0aW9uIGpkKGUsdCxuLHIpe3ZhciBsPUEsaT11bi50cmFuc2l0aW9uO3VuLnRyYW5zaXRpb249bnVsbDt0cnl7QT00LG1vKGUsdCxuLHIpfWZpbmFsbHl7QT1sLHVuLnRyYW5zaXRpb249aX19ZnVuY3Rpb24gbW8oZSx0LG4scil7aWYoWnIpe3ZhciBsPU5pKGUsdCxuLHIpO2lmKGw9PT1udWxsKVlsKGUsdCxyLEpyLG4pLGRzKGUscik7ZWxzZSBpZih4ZChsLGUsdCxuLHIpKXIuc3RvcFByb3BhZ2F0aW9uKCk7ZWxzZSBpZihkcyhlLHIpLHQmNCYmLTE8d2QuaW5kZXhPZihlKSl7Zm9yKDtsIT09bnVsbDspe3ZhciBpPWRyKGwpO2lmKGkhPT1udWxsJiZHdShpKSxpPU5pKGUsdCxuLHIpLGk9PT1udWxsJiZZbChlLHQscixKcixuKSxpPT09bClicmVhaztsPWl9bCE9PW51bGwmJnIuc3RvcFByb3BhZ2F0aW9uKCl9ZWxzZSBZbChlLHQscixudWxsLG4pfX12YXIgSnI9bnVsbDtmdW5jdGlvbiBOaShlLHQsbixyKXtpZihKcj1udWxsLGU9Y28ociksZT1SdChlKSxlIT09bnVsbClpZih0PUh0KGUpLHQ9PT1udWxsKWU9bnVsbDtlbHNlIGlmKG49dC50YWcsbj09PTEzKXtpZihlPUF1KHQpLGUhPT1udWxsKXJldHVybiBlO2U9bnVsbH1lbHNlIGlmKG49PT0zKXtpZih0LnN0YXRlTm9kZS5jdXJyZW50Lm1lbW9pemVkU3RhdGUuaXNEZWh5ZHJhdGVkKXJldHVybiB0LnRhZz09PTM/dC5zdGF0ZU5vZGUuY29udGFpbmVySW5mbzpudWxsO2U9bnVsbH1lbHNlIHQhPT1lJiYoZT1udWxsKTtyZXR1cm4gSnI9ZSxudWxsfWZ1bmN0aW9uIHF1KGUpe3N3aXRjaChlKXtjYXNlImNhbmNlbCI6Y2FzZSJjbGljayI6Y2FzZSJjbG9zZSI6Y2FzZSJjb250ZXh0bWVudSI6Y2FzZSJjb3B5IjpjYXNlImN1dCI6Y2FzZSJhdXhjbGljayI6Y2FzZSJkYmxjbGljayI6Y2FzZSJkcmFnZW5kIjpjYXNlImRyYWdzdGFydCI6Y2FzZSJkcm9wIjpjYXNlImZvY3VzaW4iOmNhc2UiZm9jdXNvdXQiOmNhc2UiaW5wdXQiOmNhc2UiaW52YWxpZCI6Y2FzZSJrZXlkb3duIjpjYXNlImtleXByZXNzIjpjYXNlImtleXVwIjpjYXNlIm1vdXNlZG93biI6Y2FzZSJtb3VzZXVwIjpjYXNlInBhc3RlIjpjYXNlInBhdXNlIjpjYXNlInBsYXkiOmNhc2UicG9pbnRlcmNhbmNlbCI6Y2FzZSJwb2ludGVyZG93biI6Y2FzZSJwb2ludGVydXAiOmNhc2UicmF0ZWNoYW5nZSI6Y2FzZSJyZXNldCI6Y2FzZSJyZXNpemUiOmNhc2Uic2Vla2VkIjpjYXNlInN1Ym1pdCI6Y2FzZSJ0b3VjaGNhbmNlbCI6Y2FzZSJ0b3VjaGVuZCI6Y2FzZSJ0b3VjaHN0YXJ0IjpjYXNlInZvbHVtZWNoYW5nZSI6Y2FzZSJjaGFuZ2UiOmNhc2Uic2VsZWN0aW9uY2hhbmdlIjpjYXNlInRleHRJbnB1dCI6Y2FzZSJjb21wb3NpdGlvbnN0YXJ0IjpjYXNlImNvbXBvc2l0aW9uZW5kIjpjYXNlImNvbXBvc2l0aW9udXBkYXRlIjpjYXNlImJlZm9yZWJsdXIiOmNhc2UiYWZ0ZXJibHVyIjpjYXNlImJlZm9yZWlucHV0IjpjYXNlImJsdXIiOmNhc2UiZnVsbHNjcmVlbmNoYW5nZSI6Y2FzZSJmb2N1cyI6Y2FzZSJoYXNoY2hhbmdlIjpjYXNlInBvcHN0YXRlIjpjYXNlInNlbGVjdCI6Y2FzZSJzZWxlY3RzdGFydCI6cmV0dXJuIDE7Y2FzZSJkcmFnIjpjYXNlImRyYWdlbnRlciI6Y2FzZSJkcmFnZXhpdCI6Y2FzZSJkcmFnbGVhdmUiOmNhc2UiZHJhZ292ZXIiOmNhc2UibW91c2Vtb3ZlIjpjYXNlIm1vdXNlb3V0IjpjYXNlIm1vdXNlb3ZlciI6Y2FzZSJwb2ludGVybW92ZSI6Y2FzZSJwb2ludGVyb3V0IjpjYXNlInBvaW50ZXJvdmVyIjpjYXNlInNjcm9sbCI6Y2FzZSJ0b2dnbGUiOmNhc2UidG91Y2htb3ZlIjpjYXNlIndoZWVsIjpjYXNlIm1vdXNlZW50ZXIiOmNhc2UibW91c2VsZWF2ZSI6Y2FzZSJwb2ludGVyZW50ZXIiOmNhc2UicG9pbnRlcmxlYXZlIjpyZXR1cm4gNDtjYXNlIm1lc3NhZ2UiOnN3aXRjaChjZCgpKXtjYXNlIGZvOnJldHVybiAxO2Nhc2UgSHU6cmV0dXJuIDQ7Y2FzZSBZcjpjYXNlIGRkOnJldHVybiAxNjtjYXNlIFd1OnJldHVybiA1MzY4NzA5MTI7ZGVmYXVsdDpyZXR1cm4gMTZ9ZGVmYXVsdDpyZXR1cm4gMTZ9fXZhciBmdD1udWxsLHZvPW51bGwsTXI9bnVsbDtmdW5jdGlvbiBidSgpe2lmKE1yKXJldHVybiBNcjt2YXIgZSx0PXZvLG49dC5sZW5ndGgscixsPSJ2YWx1ZSJpbiBmdD9mdC52YWx1ZTpmdC50ZXh0Q29udGVudCxpPWwubGVuZ3RoO2ZvcihlPTA7ZTxuJiZ0W2VdPT09bFtlXTtlKyspO3ZhciBvPW4tZTtmb3Iocj0xO3I8PW8mJnRbbi1yXT09PWxbaS1yXTtyKyspO3JldHVybiBNcj1sLnNsaWNlKGUsMTxyPzEtcjp2b2lkIDApfWZ1bmN0aW9uICRyKGUpe3ZhciB0PWUua2V5Q29kZTtyZXR1cm4iY2hhckNvZGUiaW4gZT8oZT1lLmNoYXJDb2RlLGU9PT0wJiZ0PT09MTMmJihlPTEzKSk6ZT10LGU9PT0xMCYmKGU9MTMpLDMyPD1lfHxlPT09MTM/ZTowfWZ1bmN0aW9uIGpyKCl7cmV0dXJuITB9ZnVuY3Rpb24gcHMoKXtyZXR1cm4hMX1mdW5jdGlvbiB6ZShlKXtmdW5jdGlvbiB0KG4scixsLGksbyl7dGhpcy5fcmVhY3ROYW1lPW4sdGhpcy5fdGFyZ2V0SW5zdD1sLHRoaXMudHlwZT1yLHRoaXMubmF0aXZlRXZlbnQ9aSx0aGlzLnRhcmdldD1vLHRoaXMuY3VycmVudFRhcmdldD1udWxsO2Zvcih2YXIgdSBpbiBlKWUuaGFzT3duUHJvcGVydHkodSkmJihuPWVbdV0sdGhpc1t1XT1uP24oaSk6aVt1XSk7cmV0dXJuIHRoaXMuaXNEZWZhdWx0UHJldmVudGVkPShpLmRlZmF1bHRQcmV2ZW50ZWQhPW51bGw/aS5kZWZhdWx0UHJldmVudGVkOmkucmV0dXJuVmFsdWU9PT0hMSk/anI6cHMsdGhpcy5pc1Byb3BhZ2F0aW9uU3RvcHBlZD1wcyx0aGlzfXJldHVybiBaKHQucHJvdG90eXBlLHtwcmV2ZW50RGVmYXVsdDpmdW5jdGlvbigpe3RoaXMuZGVmYXVsdFByZXZlbnRlZD0hMDt2YXIgbj10aGlzLm5hdGl2ZUV2ZW50O24mJihuLnByZXZlbnREZWZhdWx0P24ucHJldmVudERlZmF1bHQoKTp0eXBlb2Ygbi5yZXR1cm5WYWx1ZSE9InVua25vd24iJiYobi5yZXR1cm5WYWx1ZT0hMSksdGhpcy5pc0RlZmF1bHRQcmV2ZW50ZWQ9anIpfSxzdG9wUHJvcGFnYXRpb246ZnVuY3Rpb24oKXt2YXIgbj10aGlzLm5hdGl2ZUV2ZW50O24mJihuLnN0b3BQcm9wYWdhdGlvbj9uLnN0b3BQcm9wYWdhdGlvbigpOnR5cGVvZiBuLmNhbmNlbEJ1YmJsZSE9InVua25vd24iJiYobi5jYW5jZWxCdWJibGU9ITApLHRoaXMuaXNQcm9wYWdhdGlvblN0b3BwZWQ9anIpfSxwZXJzaXN0OmZ1bmN0aW9uKCl7fSxpc1BlcnNpc3RlbnQ6anJ9KSx0fXZhciB3bj17ZXZlbnRQaGFzZTowLGJ1YmJsZXM6MCxjYW5jZWxhYmxlOjAsdGltZVN0YW1wOmZ1bmN0aW9uKGUpe3JldHVybiBlLnRpbWVTdGFtcHx8RGF0ZS5ub3coKX0sZGVmYXVsdFByZXZlbnRlZDowLGlzVHJ1c3RlZDowfSx5bz16ZSh3biksY3I9Wih7fSx3bix7dmlldzowLGRldGFpbDowfSksTmQ9emUoY3IpLEFsLFVsLF9uLHlsPVooe30sY3Ise3NjcmVlblg6MCxzY3JlZW5ZOjAsY2xpZW50WDowLGNsaWVudFk6MCxwYWdlWDowLHBhZ2VZOjAsY3RybEtleTowLHNoaWZ0S2V5OjAsYWx0S2V5OjAsbWV0YUtleTowLGdldE1vZGlmaWVyU3RhdGU6Z28sYnV0dG9uOjAsYnV0dG9uczowLHJlbGF0ZWRUYXJnZXQ6ZnVuY3Rpb24oZSl7cmV0dXJuIGUucmVsYXRlZFRhcmdldD09PXZvaWQgMD9lLmZyb21FbGVtZW50PT09ZS5zcmNFbGVtZW50P2UudG9FbGVtZW50OmUuZnJvbUVsZW1lbnQ6ZS5yZWxhdGVkVGFyZ2V0fSxtb3ZlbWVudFg6ZnVuY3Rpb24oZSl7cmV0dXJuIm1vdmVtZW50WCJpbiBlP2UubW92ZW1lbnRYOihlIT09X24mJihfbiYmZS50eXBlPT09Im1vdXNlbW92ZSI/KEFsPWUuc2NyZWVuWC1fbi5zY3JlZW5YLFVsPWUuc2NyZWVuWS1fbi5zY3JlZW5ZKTpVbD1BbD0wLF9uPWUpLEFsKX0sbW92ZW1lbnRZOmZ1bmN0aW9uKGUpe3JldHVybiJtb3ZlbWVudFkiaW4gZT9lLm1vdmVtZW50WTpVbH19KSxocz16ZSh5bCksRWQ9Wih7fSx5bCx7ZGF0YVRyYW5zZmVyOjB9KSxDZD16ZShFZCksX2Q9Wih7fSxjcix7cmVsYXRlZFRhcmdldDowfSksQmw9emUoX2QpLFBkPVooe30sd24se2FuaW1hdGlvbk5hbWU6MCxlbGFwc2VkVGltZTowLHBzZXVkb0VsZW1lbnQ6MH0pLHpkPXplKFBkKSxUZD1aKHt9LHduLHtjbGlwYm9hcmREYXRhOmZ1bmN0aW9uKGUpe3JldHVybiJjbGlwYm9hcmREYXRhImluIGU/ZS5jbGlwYm9hcmREYXRhOndpbmRvdy5jbGlwYm9hcmREYXRhfX0pLExkPXplKFRkKSxSZD1aKHt9LHduLHtkYXRhOjB9KSxtcz16ZShSZCksT2Q9e0VzYzoiRXNjYXBlIixTcGFjZWJhcjoiICIsTGVmdDoiQXJyb3dMZWZ0IixVcDoiQXJyb3dVcCIsUmlnaHQ6IkFycm93UmlnaHQiLERvd246IkFycm93RG93biIsRGVsOiJEZWxldGUiLFdpbjoiT1MiLE1lbnU6IkNvbnRleHRNZW51IixBcHBzOiJDb250ZXh0TWVudSIsU2Nyb2xsOiJTY3JvbGxMb2NrIixNb3pQcmludGFibGVLZXk6IlVuaWRlbnRpZmllZCJ9LElkPXs4OiJCYWNrc3BhY2UiLDk6IlRhYiIsMTI6IkNsZWFyIiwxMzoiRW50ZXIiLDE2OiJTaGlmdCIsMTc6IkNvbnRyb2wiLDE4OiJBbHQiLDE5OiJQYXVzZSIsMjA6IkNhcHNMb2NrIiwyNzoiRXNjYXBlIiwzMjoiICIsMzM6IlBhZ2VVcCIsMzQ6IlBhZ2VEb3duIiwzNToiRW5kIiwzNjoiSG9tZSIsMzc6IkFycm93TGVmdCIsMzg6IkFycm93VXAiLDM5OiJBcnJvd1JpZ2h0Iiw0MDoiQXJyb3dEb3duIiw0NToiSW5zZXJ0Iiw0NjoiRGVsZXRlIiwxMTI6IkYxIiwxMTM6IkYyIiwxMTQ6IkYzIiwxMTU6IkY0IiwxMTY6IkY1IiwxMTc6IkY2IiwxMTg6IkY3IiwxMTk6IkY4IiwxMjA6IkY5IiwxMjE6IkYxMCIsMTIyOiJGMTEiLDEyMzoiRjEyIiwxNDQ6Ik51bUxvY2siLDE0NToiU2Nyb2xsTG9jayIsMjI0OiJNZXRhIn0sRGQ9e0FsdDoiYWx0S2V5IixDb250cm9sOiJjdHJsS2V5IixNZXRhOiJtZXRhS2V5IixTaGlmdDoic2hpZnRLZXkifTtmdW5jdGlvbiBNZChlKXt2YXIgdD10aGlzLm5hdGl2ZUV2ZW50O3JldHVybiB0LmdldE1vZGlmaWVyU3RhdGU/dC5nZXRNb2RpZmllclN0YXRlKGUpOihlPURkW2VdKT8hIXRbZV06ITF9ZnVuY3Rpb24gZ28oKXtyZXR1cm4gTWR9dmFyICRkPVooe30sY3Ise2tleTpmdW5jdGlvbihlKXtpZihlLmtleSl7dmFyIHQ9T2RbZS5rZXldfHxlLmtleTtpZih0IT09IlVuaWRlbnRpZmllZCIpcmV0dXJuIHR9cmV0dXJuIGUudHlwZT09PSJrZXlwcmVzcyI/KGU9JHIoZSksZT09PTEzPyJFbnRlciI6U3RyaW5nLmZyb21DaGFyQ29kZShlKSk6ZS50eXBlPT09ImtleWRvd24ifHxlLnR5cGU9PT0ia2V5dXAiP0lkW2Uua2V5Q29kZV18fCJVbmlkZW50aWZpZWQiOiIifSxjb2RlOjAsbG9jYXRpb246MCxjdHJsS2V5OjAsc2hpZnRLZXk6MCxhbHRLZXk6MCxtZXRhS2V5OjAscmVwZWF0OjAsbG9jYWxlOjAsZ2V0TW9kaWZpZXJTdGF0ZTpnbyxjaGFyQ29kZTpmdW5jdGlvbihlKXtyZXR1cm4gZS50eXBlPT09ImtleXByZXNzIj8kcihlKTowfSxrZXlDb2RlOmZ1bmN0aW9uKGUpe3JldHVybiBlLnR5cGU9PT0ia2V5ZG93biJ8fGUudHlwZT09PSJrZXl1cCI/ZS5rZXlDb2RlOjB9LHdoaWNoOmZ1bmN0aW9uKGUpe3JldHVybiBlLnR5cGU9PT0ia2V5cHJlc3MiPyRyKGUpOmUudHlwZT09PSJrZXlkb3duInx8ZS50eXBlPT09ImtleXVwIj9lLmtleUNvZGU6MH19KSxGZD16ZSgkZCksQWQ9Wih7fSx5bCx7cG9pbnRlcklkOjAsd2lkdGg6MCxoZWlnaHQ6MCxwcmVzc3VyZTowLHRhbmdlbnRpYWxQcmVzc3VyZTowLHRpbHRYOjAsdGlsdFk6MCx0d2lzdDowLHBvaW50ZXJUeXBlOjAsaXNQcmltYXJ5OjB9KSx2cz16ZShBZCksVWQ9Wih7fSxjcix7dG91Y2hlczowLHRhcmdldFRvdWNoZXM6MCxjaGFuZ2VkVG91Y2hlczowLGFsdEtleTowLG1ldGFLZXk6MCxjdHJsS2V5OjAsc2hpZnRLZXk6MCxnZXRNb2RpZmllclN0YXRlOmdvfSksQmQ9emUoVWQpLFZkPVooe30sd24se3Byb3BlcnR5TmFtZTowLGVsYXBzZWRUaW1lOjAscHNldWRvRWxlbWVudDowfSksSGQ9emUoVmQpLFdkPVooe30seWwse2RlbHRhWDpmdW5jdGlvbihlKXtyZXR1cm4iZGVsdGFYImluIGU/ZS5kZWx0YVg6IndoZWVsRGVsdGFYImluIGU/LWUud2hlZWxEZWx0YVg6MH0sZGVsdGFZOmZ1bmN0aW9uKGUpe3JldHVybiJkZWx0YVkiaW4gZT9lLmRlbHRhWToid2hlZWxEZWx0YVkiaW4gZT8tZS53aGVlbERlbHRhWToid2hlZWxEZWx0YSJpbiBlPy1lLndoZWVsRGVsdGE6MH0sZGVsdGFaOjAsZGVsdGFNb2RlOjB9KSxLZD16ZShXZCksUWQ9WzksMTMsMjcsMzJdLHdvPWV0JiYiQ29tcG9zaXRpb25FdmVudCJpbiB3aW5kb3csRm49bnVsbDtldCYmImRvY3VtZW50TW9kZSJpbiBkb2N1bWVudCYmKEZuPWRvY3VtZW50LmRvY3VtZW50TW9kZSk7dmFyIEdkPWV0JiYiVGV4dEV2ZW50ImluIHdpbmRvdyYmIUZuLGVhPWV0JiYoIXdvfHxGbiYmODxGbiYmMTE+PUZuKSx5cz0iICIsZ3M9ITE7ZnVuY3Rpb24gdGEoZSx0KXtzd2l0Y2goZSl7Y2FzZSJrZXl1cCI6cmV0dXJuIFFkLmluZGV4T2YodC5rZXlDb2RlKSE9PS0xO2Nhc2Uia2V5ZG93biI6cmV0dXJuIHQua2V5Q29kZSE9PTIyOTtjYXNlImtleXByZXNzIjpjYXNlIm1vdXNlZG93biI6Y2FzZSJmb2N1c291dCI6cmV0dXJuITA7ZGVmYXVsdDpyZXR1cm4hMX19ZnVuY3Rpb24gbmEoZSl7cmV0dXJuIGU9ZS5kZXRhaWwsdHlwZW9mIGU9PSJvYmplY3QiJiYiZGF0YSJpbiBlP2UuZGF0YTpudWxsfXZhciBZdD0hMTtmdW5jdGlvbiBZZChlLHQpe3N3aXRjaChlKXtjYXNlImNvbXBvc2l0aW9uZW5kIjpyZXR1cm4gbmEodCk7Y2FzZSJrZXlwcmVzcyI6cmV0dXJuIHQud2hpY2ghPT0zMj9udWxsOihncz0hMCx5cyk7Y2FzZSJ0ZXh0SW5wdXQiOnJldHVybiBlPXQuZGF0YSxlPT09eXMmJmdzP251bGw6ZTtkZWZhdWx0OnJldHVybiBudWxsfX1mdW5jdGlvbiBYZChlLHQpe2lmKFl0KXJldHVybiBlPT09ImNvbXBvc2l0aW9uZW5kInx8IXdvJiZ0YShlLHQpPyhlPWJ1KCksTXI9dm89ZnQ9bnVsbCxZdD0hMSxlKTpudWxsO3N3aXRjaChlKXtjYXNlInBhc3RlIjpyZXR1cm4gbnVsbDtjYXNlImtleXByZXNzIjppZighKHQuY3RybEtleXx8dC5hbHRLZXl8fHQubWV0YUtleSl8fHQuY3RybEtleSYmdC5hbHRLZXkpe2lmKHQuY2hhciYmMTx0LmNoYXIubGVuZ3RoKXJldHVybiB0LmNoYXI7aWYodC53aGljaClyZXR1cm4gU3RyaW5nLmZyb21DaGFyQ29kZSh0LndoaWNoKX1yZXR1cm4gbnVsbDtjYXNlImNvbXBvc2l0aW9uZW5kIjpyZXR1cm4gZWEmJnQubG9jYWxlIT09ImtvIj9udWxsOnQuZGF0YTtkZWZhdWx0OnJldHVybiBudWxsfX12YXIgWmQ9e2NvbG9yOiEwLGRhdGU6ITAsZGF0ZXRpbWU6ITAsImRhdGV0aW1lLWxvY2FsIjohMCxlbWFpbDohMCxtb250aDohMCxudW1iZXI6ITAscGFzc3dvcmQ6ITAscmFuZ2U6ITAsc2VhcmNoOiEwLHRlbDohMCx0ZXh0OiEwLHRpbWU6ITAsdXJsOiEwLHdlZWs6ITB9O2Z1bmN0aW9uIHdzKGUpe3ZhciB0PWUmJmUubm9kZU5hbWUmJmUubm9kZU5hbWUudG9Mb3dlckNhc2UoKTtyZXR1cm4gdD09PSJpbnB1dCI/ISFaZFtlLnR5cGVdOnQ9PT0idGV4dGFyZWEifWZ1bmN0aW9uIHJhKGUsdCxuLHIpe0l1KHIpLHQ9cXIodCwib25DaGFuZ2UiKSwwPHQubGVuZ3RoJiYobj1uZXcgeW8oIm9uQ2hhbmdlIiwiY2hhbmdlIixudWxsLG4sciksZS5wdXNoKHtldmVudDpuLGxpc3RlbmVyczp0fSkpfXZhciBBbj1udWxsLEpuPW51bGw7ZnVuY3Rpb24gSmQoZSl7aGEoZSwwKX1mdW5jdGlvbiBnbChlKXt2YXIgdD1KdChlKTtpZihfdSh0KSlyZXR1cm4gZX1mdW5jdGlvbiBxZChlLHQpe2lmKGU9PT0iY2hhbmdlIilyZXR1cm4gdH12YXIgbGE9ITE7aWYoZXQpe3ZhciBWbDtpZihldCl7dmFyIEhsPSJvbmlucHV0ImluIGRvY3VtZW50O2lmKCFIbCl7dmFyIHhzPWRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoImRpdiIpO3hzLnNldEF0dHJpYnV0ZSgib25pbnB1dCIsInJldHVybjsiKSxIbD10eXBlb2YgeHMub25pbnB1dD09ImZ1bmN0aW9uIn1WbD1IbH1lbHNlIFZsPSExO2xhPVZsJiYoIWRvY3VtZW50LmRvY3VtZW50TW9kZXx8OTxkb2N1bWVudC5kb2N1bWVudE1vZGUpfWZ1bmN0aW9uIFNzKCl7QW4mJihBbi5kZXRhY2hFdmVudCgib25wcm9wZXJ0eWNoYW5nZSIsaWEpLEpuPUFuPW51bGwpfWZ1bmN0aW9uIGlhKGUpe2lmKGUucHJvcGVydHlOYW1lPT09InZhbHVlIiYmZ2woSm4pKXt2YXIgdD1bXTtyYSh0LEpuLGUsY28oZSkpLEZ1KEpkLHQpfX1mdW5jdGlvbiBiZChlLHQsbil7ZT09PSJmb2N1c2luIj8oU3MoKSxBbj10LEpuPW4sQW4uYXR0YWNoRXZlbnQoIm9ucHJvcGVydHljaGFuZ2UiLGlhKSk6ZT09PSJmb2N1c291dCImJlNzKCl9ZnVuY3Rpb24gZWYoZSl7aWYoZT09PSJzZWxlY3Rpb25jaGFuZ2UifHxlPT09ImtleXVwInx8ZT09PSJrZXlkb3duIilyZXR1cm4gZ2woSm4pfWZ1bmN0aW9uIHRmKGUsdCl7aWYoZT09PSJjbGljayIpcmV0dXJuIGdsKHQpfWZ1bmN0aW9uIG5mKGUsdCl7aWYoZT09PSJpbnB1dCJ8fGU9PT0iY2hhbmdlIilyZXR1cm4gZ2wodCl9ZnVuY3Rpb24gcmYoZSx0KXtyZXR1cm4gZT09PXQmJihlIT09MHx8MS9lPT09MS90KXx8ZSE9PWUmJnQhPT10fXZhciBWZT10eXBlb2YgT2JqZWN0LmlzPT0iZnVuY3Rpb24iP09iamVjdC5pczpyZjtmdW5jdGlvbiBxbihlLHQpe2lmKFZlKGUsdCkpcmV0dXJuITA7aWYodHlwZW9mIGUhPSJvYmplY3QifHxlPT09bnVsbHx8dHlwZW9mIHQhPSJvYmplY3QifHx0PT09bnVsbClyZXR1cm4hMTt2YXIgbj1PYmplY3Qua2V5cyhlKSxyPU9iamVjdC5rZXlzKHQpO2lmKG4ubGVuZ3RoIT09ci5sZW5ndGgpcmV0dXJuITE7Zm9yKHI9MDtyPG4ubGVuZ3RoO3IrKyl7dmFyIGw9bltyXTtpZighb2kuY2FsbCh0LGwpfHwhVmUoZVtsXSx0W2xdKSlyZXR1cm4hMX1yZXR1cm4hMH1mdW5jdGlvbiBrcyhlKXtmb3IoO2UmJmUuZmlyc3RDaGlsZDspZT1lLmZpcnN0Q2hpbGQ7cmV0dXJuIGV9ZnVuY3Rpb24ganMoZSx0KXt2YXIgbj1rcyhlKTtlPTA7Zm9yKHZhciByO247KXtpZihuLm5vZGVUeXBlPT09Myl7aWYocj1lK24udGV4dENvbnRlbnQubGVuZ3RoLGU8PXQmJnI+PXQpcmV0dXJue25vZGU6bixvZmZzZXQ6dC1lfTtlPXJ9ZTp7Zm9yKDtuOyl7aWYobi5uZXh0U2libGluZyl7bj1uLm5leHRTaWJsaW5nO2JyZWFrIGV9bj1uLnBhcmVudE5vZGV9bj12b2lkIDB9bj1rcyhuKX19ZnVuY3Rpb24gb2EoZSx0KXtyZXR1cm4gZSYmdD9lPT09dD8hMDplJiZlLm5vZGVUeXBlPT09Mz8hMTp0JiZ0Lm5vZGVUeXBlPT09Mz9vYShlLHQucGFyZW50Tm9kZSk6ImNvbnRhaW5zImluIGU/ZS5jb250YWlucyh0KTplLmNvbXBhcmVEb2N1bWVudFBvc2l0aW9uPyEhKGUuY29tcGFyZURvY3VtZW50UG9zaXRpb24odCkmMTYpOiExOiExfWZ1bmN0aW9uIHNhKCl7Zm9yKHZhciBlPXdpbmRvdyx0PUtyKCk7dCBpbnN0YW5jZW9mIGUuSFRNTElGcmFtZUVsZW1lbnQ7KXt0cnl7dmFyIG49dHlwZW9mIHQuY29udGVudFdpbmRvdy5sb2NhdGlvbi5ocmVmPT0ic3RyaW5nIn1jYXRjaHtuPSExfWlmKG4pZT10LmNvbnRlbnRXaW5kb3c7ZWxzZSBicmVhazt0PUtyKGUuZG9jdW1lbnQpfXJldHVybiB0fWZ1bmN0aW9uIHhvKGUpe3ZhciB0PWUmJmUubm9kZU5hbWUmJmUubm9kZU5hbWUudG9Mb3dlckNhc2UoKTtyZXR1cm4gdCYmKHQ9PT0iaW5wdXQiJiYoZS50eXBlPT09InRleHQifHxlLnR5cGU9PT0ic2VhcmNoInx8ZS50eXBlPT09InRlbCJ8fGUudHlwZT09PSJ1cmwifHxlLnR5cGU9PT0icGFzc3dvcmQiKXx8dD09PSJ0ZXh0YXJlYSJ8fGUuY29udGVudEVkaXRhYmxlPT09InRydWUiKX1mdW5jdGlvbiBsZihlKXt2YXIgdD1zYSgpLG49ZS5mb2N1c2VkRWxlbSxyPWUuc2VsZWN0aW9uUmFuZ2U7aWYodCE9PW4mJm4mJm4ub3duZXJEb2N1bWVudCYmb2Eobi5vd25lckRvY3VtZW50LmRvY3VtZW50RWxlbWVudCxuKSl7aWYociE9PW51bGwmJnhvKG4pKXtpZih0PXIuc3RhcnQsZT1yLmVuZCxlPT09dm9pZCAwJiYoZT10KSwic2VsZWN0aW9uU3RhcnQiaW4gbiluLnNlbGVjdGlvblN0YXJ0PXQsbi5zZWxlY3Rpb25FbmQ9TWF0aC5taW4oZSxuLnZhbHVlLmxlbmd0aCk7ZWxzZSBpZihlPSh0PW4ub3duZXJEb2N1bWVudHx8ZG9jdW1lbnQpJiZ0LmRlZmF1bHRWaWV3fHx3aW5kb3csZS5nZXRTZWxlY3Rpb24pe2U9ZS5nZXRTZWxlY3Rpb24oKTt2YXIgbD1uLnRleHRDb250ZW50Lmxlbmd0aCxpPU1hdGgubWluKHIuc3RhcnQsbCk7cj1yLmVuZD09PXZvaWQgMD9pOk1hdGgubWluKHIuZW5kLGwpLCFlLmV4dGVuZCYmaT5yJiYobD1yLHI9aSxpPWwpLGw9anMobixpKTt2YXIgbz1qcyhuLHIpO2wmJm8mJihlLnJhbmdlQ291bnQhPT0xfHxlLmFuY2hvck5vZGUhPT1sLm5vZGV8fGUuYW5jaG9yT2Zmc2V0IT09bC5vZmZzZXR8fGUuZm9jdXNOb2RlIT09by5ub2RlfHxlLmZvY3VzT2Zmc2V0IT09by5vZmZzZXQpJiYodD10LmNyZWF0ZVJhbmdlKCksdC5zZXRTdGFydChsLm5vZGUsbC5vZmZzZXQpLGUucmVtb3ZlQWxsUmFuZ2VzKCksaT5yPyhlLmFkZFJhbmdlKHQpLGUuZXh0ZW5kKG8ubm9kZSxvLm9mZnNldCkpOih0LnNldEVuZChvLm5vZGUsby5vZmZzZXQpLGUuYWRkUmFuZ2UodCkpKX19Zm9yKHQ9W10sZT1uO2U9ZS5wYXJlbnROb2RlOyllLm5vZGVUeXBlPT09MSYmdC5wdXNoKHtlbGVtZW50OmUsbGVmdDplLnNjcm9sbExlZnQsdG9wOmUuc2Nyb2xsVG9wfSk7Zm9yKHR5cGVvZiBuLmZvY3VzPT0iZnVuY3Rpb24iJiZuLmZvY3VzKCksbj0wO248dC5sZW5ndGg7bisrKWU9dFtuXSxlLmVsZW1lbnQuc2Nyb2xsTGVmdD1lLmxlZnQsZS5lbGVtZW50LnNjcm9sbFRvcD1lLnRvcH19dmFyIG9mPWV0JiYiZG9jdW1lbnRNb2RlImluIGRvY3VtZW50JiYxMT49ZG9jdW1lbnQuZG9jdW1lbnRNb2RlLFh0PW51bGwsRWk9bnVsbCxVbj1udWxsLENpPSExO2Z1bmN0aW9uIE5zKGUsdCxuKXt2YXIgcj1uLndpbmRvdz09PW4/bi5kb2N1bWVudDpuLm5vZGVUeXBlPT09OT9uOm4ub3duZXJEb2N1bWVudDtDaXx8WHQ9PW51bGx8fFh0IT09S3Iocil8fChyPVh0LCJzZWxlY3Rpb25TdGFydCJpbiByJiZ4byhyKT9yPXtzdGFydDpyLnNlbGVjdGlvblN0YXJ0LGVuZDpyLnNlbGVjdGlvbkVuZH06KHI9KHIub3duZXJEb2N1bWVudCYmci5vd25lckRvY3VtZW50LmRlZmF1bHRWaWV3fHx3aW5kb3cpLmdldFNlbGVjdGlvbigpLHI9e2FuY2hvck5vZGU6ci5hbmNob3JOb2RlLGFuY2hvck9mZnNldDpyLmFuY2hvck9mZnNldCxmb2N1c05vZGU6ci5mb2N1c05vZGUsZm9jdXNPZmZzZXQ6ci5mb2N1c09mZnNldH0pLFVuJiZxbihVbixyKXx8KFVuPXIscj1xcihFaSwib25TZWxlY3QiKSwwPHIubGVuZ3RoJiYodD1uZXcgeW8oIm9uU2VsZWN0Iiwic2VsZWN0IixudWxsLHQsbiksZS5wdXNoKHtldmVudDp0LGxpc3RlbmVyczpyfSksdC50YXJnZXQ9WHQpKSl9ZnVuY3Rpb24gTnIoZSx0KXt2YXIgbj17fTtyZXR1cm4gbltlLnRvTG93ZXJDYXNlKCldPXQudG9Mb3dlckNhc2UoKSxuWyJXZWJraXQiK2VdPSJ3ZWJraXQiK3QsblsiTW96IitlXT0ibW96Iit0LG59dmFyIFp0PXthbmltYXRpb25lbmQ6TnIoIkFuaW1hdGlvbiIsIkFuaW1hdGlvbkVuZCIpLGFuaW1hdGlvbml0ZXJhdGlvbjpOcigiQW5pbWF0aW9uIiwiQW5pbWF0aW9uSXRlcmF0aW9uIiksYW5pbWF0aW9uc3RhcnQ6TnIoIkFuaW1hdGlvbiIsIkFuaW1hdGlvblN0YXJ0IiksdHJhbnNpdGlvbmVuZDpOcigiVHJhbnNpdGlvbiIsIlRyYW5zaXRpb25FbmQiKX0sV2w9e30sdWE9e307ZXQmJih1YT1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCJkaXYiKS5zdHlsZSwiQW5pbWF0aW9uRXZlbnQiaW4gd2luZG93fHwoZGVsZXRlIFp0LmFuaW1hdGlvbmVuZC5hbmltYXRpb24sZGVsZXRlIFp0LmFuaW1hdGlvbml0ZXJhdGlvbi5hbmltYXRpb24sZGVsZXRlIFp0LmFuaW1hdGlvbnN0YXJ0LmFuaW1hdGlvbiksIlRyYW5zaXRpb25FdmVudCJpbiB3aW5kb3d8fGRlbGV0ZSBadC50cmFuc2l0aW9uZW5kLnRyYW5zaXRpb24pO2Z1bmN0aW9uIHdsKGUpe2lmKFdsW2VdKXJldHVybiBXbFtlXTtpZighWnRbZV0pcmV0dXJuIGU7dmFyIHQ9WnRbZV0sbjtmb3IobiBpbiB0KWlmKHQuaGFzT3duUHJvcGVydHkobikmJm4gaW4gdWEpcmV0dXJuIFdsW2VdPXRbbl07cmV0dXJuIGV9dmFyIGFhPXdsKCJhbmltYXRpb25lbmQiKSxjYT13bCgiYW5pbWF0aW9uaXRlcmF0aW9uIiksZGE9d2woImFuaW1hdGlvbnN0YXJ0IiksZmE9d2woInRyYW5zaXRpb25lbmQiKSxwYT1uZXcgTWFwLEVzPSJhYm9ydCBhdXhDbGljayBjYW5jZWwgY2FuUGxheSBjYW5QbGF5VGhyb3VnaCBjbGljayBjbG9zZSBjb250ZXh0TWVudSBjb3B5IGN1dCBkcmFnIGRyYWdFbmQgZHJhZ0VudGVyIGRyYWdFeGl0IGRyYWdMZWF2ZSBkcmFnT3ZlciBkcmFnU3RhcnQgZHJvcCBkdXJhdGlvbkNoYW5nZSBlbXB0aWVkIGVuY3J5cHRlZCBlbmRlZCBlcnJvciBnb3RQb2ludGVyQ2FwdHVyZSBpbnB1dCBpbnZhbGlkIGtleURvd24ga2V5UHJlc3Mga2V5VXAgbG9hZCBsb2FkZWREYXRhIGxvYWRlZE1ldGFkYXRhIGxvYWRTdGFydCBsb3N0UG9pbnRlckNhcHR1cmUgbW91c2VEb3duIG1vdXNlTW92ZSBtb3VzZU91dCBtb3VzZU92ZXIgbW91c2VVcCBwYXN0ZSBwYXVzZSBwbGF5IHBsYXlpbmcgcG9pbnRlckNhbmNlbCBwb2ludGVyRG93biBwb2ludGVyTW92ZSBwb2ludGVyT3V0IHBvaW50ZXJPdmVyIHBvaW50ZXJVcCBwcm9ncmVzcyByYXRlQ2hhbmdlIHJlc2V0IHJlc2l6ZSBzZWVrZWQgc2Vla2luZyBzdGFsbGVkIHN1Ym1pdCBzdXNwZW5kIHRpbWVVcGRhdGUgdG91Y2hDYW5jZWwgdG91Y2hFbmQgdG91Y2hTdGFydCB2b2x1bWVDaGFuZ2Ugc2Nyb2xsIHRvZ2dsZSB0b3VjaE1vdmUgd2FpdGluZyB3aGVlbCIuc3BsaXQoIiAiKTtmdW5jdGlvbiBOdChlLHQpe3BhLnNldChlLHQpLFZ0KHQsW2VdKX1mb3IodmFyIEtsPTA7S2w8RXMubGVuZ3RoO0tsKyspe3ZhciBRbD1Fc1tLbF0sc2Y9UWwudG9Mb3dlckNhc2UoKSx1Zj1RbFswXS50b1VwcGVyQ2FzZSgpK1FsLnNsaWNlKDEpO050KHNmLCJvbiIrdWYpfU50KGFhLCJvbkFuaW1hdGlvbkVuZCIpO050KGNhLCJvbkFuaW1hdGlvbkl0ZXJhdGlvbiIpO050KGRhLCJvbkFuaW1hdGlvblN0YXJ0Iik7TnQoImRibGNsaWNrIiwib25Eb3VibGVDbGljayIpO050KCJmb2N1c2luIiwib25Gb2N1cyIpO050KCJmb2N1c291dCIsIm9uQmx1ciIpO050KGZhLCJvblRyYW5zaXRpb25FbmQiKTtkbigib25Nb3VzZUVudGVyIixbIm1vdXNlb3V0IiwibW91c2VvdmVyIl0pO2RuKCJvbk1vdXNlTGVhdmUiLFsibW91c2VvdXQiLCJtb3VzZW92ZXIiXSk7ZG4oIm9uUG9pbnRlckVudGVyIixbInBvaW50ZXJvdXQiLCJwb2ludGVyb3ZlciJdKTtkbigib25Qb2ludGVyTGVhdmUiLFsicG9pbnRlcm91dCIsInBvaW50ZXJvdmVyIl0pO1Z0KCJvbkNoYW5nZSIsImNoYW5nZSBjbGljayBmb2N1c2luIGZvY3Vzb3V0IGlucHV0IGtleWRvd24ga2V5dXAgc2VsZWN0aW9uY2hhbmdlIi5zcGxpdCgiICIpKTtWdCgib25TZWxlY3QiLCJmb2N1c291dCBjb250ZXh0bWVudSBkcmFnZW5kIGZvY3VzaW4ga2V5ZG93biBrZXl1cCBtb3VzZWRvd24gbW91c2V1cCBzZWxlY3Rpb25jaGFuZ2UiLnNwbGl0KCIgIikpO1Z0KCJvbkJlZm9yZUlucHV0IixbImNvbXBvc2l0aW9uZW5kIiwia2V5cHJlc3MiLCJ0ZXh0SW5wdXQiLCJwYXN0ZSJdKTtWdCgib25Db21wb3NpdGlvbkVuZCIsImNvbXBvc2l0aW9uZW5kIGZvY3Vzb3V0IGtleWRvd24ga2V5cHJlc3Mga2V5dXAgbW91c2Vkb3duIi5zcGxpdCgiICIpKTtWdCgib25Db21wb3NpdGlvblN0YXJ0IiwiY29tcG9zaXRpb25zdGFydCBmb2N1c291dCBrZXlkb3duIGtleXByZXNzIGtleXVwIG1vdXNlZG93biIuc3BsaXQoIiAiKSk7VnQoIm9uQ29tcG9zaXRpb25VcGRhdGUiLCJjb21wb3NpdGlvbnVwZGF0ZSBmb2N1c291dCBrZXlkb3duIGtleXByZXNzIGtleXVwIG1vdXNlZG93biIuc3BsaXQoIiAiKSk7dmFyIERuPSJhYm9ydCBjYW5wbGF5IGNhbnBsYXl0aHJvdWdoIGR1cmF0aW9uY2hhbmdlIGVtcHRpZWQgZW5jcnlwdGVkIGVuZGVkIGVycm9yIGxvYWRlZGRhdGEgbG9hZGVkbWV0YWRhdGEgbG9hZHN0YXJ0IHBhdXNlIHBsYXkgcGxheWluZyBwcm9ncmVzcyByYXRlY2hhbmdlIHJlc2l6ZSBzZWVrZWQgc2Vla2luZyBzdGFsbGVkIHN1c3BlbmQgdGltZXVwZGF0ZSB2b2x1bWVjaGFuZ2Ugd2FpdGluZyIuc3BsaXQoIiAiKSxhZj1uZXcgU2V0KCJjYW5jZWwgY2xvc2UgaW52YWxpZCBsb2FkIHNjcm9sbCB0b2dnbGUiLnNwbGl0KCIgIikuY29uY2F0KERuKSk7ZnVuY3Rpb24gQ3MoZSx0LG4pe3ZhciByPWUudHlwZXx8InVua25vd24tZXZlbnQiO2UuY3VycmVudFRhcmdldD1uLG9kKHIsdCx2b2lkIDAsZSksZS5jdXJyZW50VGFyZ2V0PW51bGx9ZnVuY3Rpb24gaGEoZSx0KXt0PSh0JjQpIT09MDtmb3IodmFyIG49MDtuPGUubGVuZ3RoO24rKyl7dmFyIHI9ZVtuXSxsPXIuZXZlbnQ7cj1yLmxpc3RlbmVycztlOnt2YXIgaT12b2lkIDA7aWYodClmb3IodmFyIG89ci5sZW5ndGgtMTswPD1vO28tLSl7dmFyIHU9cltvXSxhPXUuaW5zdGFuY2UsZj11LmN1cnJlbnRUYXJnZXQ7aWYodT11Lmxpc3RlbmVyLGEhPT1pJiZsLmlzUHJvcGFnYXRpb25TdG9wcGVkKCkpYnJlYWsgZTtDcyhsLHUsZiksaT1hfWVsc2UgZm9yKG89MDtvPHIubGVuZ3RoO28rKyl7aWYodT1yW29dLGE9dS5pbnN0YW5jZSxmPXUuY3VycmVudFRhcmdldCx1PXUubGlzdGVuZXIsYSE9PWkmJmwuaXNQcm9wYWdhdGlvblN0b3BwZWQoKSlicmVhayBlO0NzKGwsdSxmKSxpPWF9fX1pZihHcil0aHJvdyBlPVNpLEdyPSExLFNpPW51bGwsZX1mdW5jdGlvbiBXKGUsdCl7dmFyIG49dFtMaV07bj09PXZvaWQgMCYmKG49dFtMaV09bmV3IFNldCk7dmFyIHI9ZSsiX19idWJibGUiO24uaGFzKHIpfHwobWEodCxlLDIsITEpLG4uYWRkKHIpKX1mdW5jdGlvbiBHbChlLHQsbil7dmFyIHI9MDt0JiYocnw9NCksbWEobixlLHIsdCl9dmFyIEVyPSJfcmVhY3RMaXN0ZW5pbmciK01hdGgucmFuZG9tKCkudG9TdHJpbmcoMzYpLnNsaWNlKDIpO2Z1bmN0aW9uIGJuKGUpe2lmKCFlW0VyXSl7ZVtFcl09ITAsa3UuZm9yRWFjaChmdW5jdGlvbihuKXtuIT09InNlbGVjdGlvbmNoYW5nZSImJihhZi5oYXMobil8fEdsKG4sITEsZSksR2wobiwhMCxlKSl9KTt2YXIgdD1lLm5vZGVUeXBlPT09OT9lOmUub3duZXJEb2N1bWVudDt0PT09bnVsbHx8dFtFcl18fCh0W0VyXT0hMCxHbCgic2VsZWN0aW9uY2hhbmdlIiwhMSx0KSl9fWZ1bmN0aW9uIG1hKGUsdCxuLHIpe3N3aXRjaChxdSh0KSl7Y2FzZSAxOnZhciBsPWtkO2JyZWFrO2Nhc2UgNDpsPWpkO2JyZWFrO2RlZmF1bHQ6bD1tb31uPWwuYmluZChudWxsLHQsbixlKSxsPXZvaWQgMCwheGl8fHQhPT0idG91Y2hzdGFydCImJnQhPT0idG91Y2htb3ZlIiYmdCE9PSJ3aGVlbCJ8fChsPSEwKSxyP2whPT12b2lkIDA/ZS5hZGRFdmVudExpc3RlbmVyKHQsbix7Y2FwdHVyZTohMCxwYXNzaXZlOmx9KTplLmFkZEV2ZW50TGlzdGVuZXIodCxuLCEwKTpsIT09dm9pZCAwP2UuYWRkRXZlbnRMaXN0ZW5lcih0LG4se3Bhc3NpdmU6bH0pOmUuYWRkRXZlbnRMaXN0ZW5lcih0LG4sITEpfWZ1bmN0aW9uIFlsKGUsdCxuLHIsbCl7dmFyIGk9cjtpZighKHQmMSkmJiEodCYyKSYmciE9PW51bGwpZTpmb3IoOzspe2lmKHI9PT1udWxsKXJldHVybjt2YXIgbz1yLnRhZztpZihvPT09M3x8bz09PTQpe3ZhciB1PXIuc3RhdGVOb2RlLmNvbnRhaW5lckluZm87aWYodT09PWx8fHUubm9kZVR5cGU9PT04JiZ1LnBhcmVudE5vZGU9PT1sKWJyZWFrO2lmKG89PT00KWZvcihvPXIucmV0dXJuO28hPT1udWxsOyl7dmFyIGE9by50YWc7aWYoKGE9PT0zfHxhPT09NCkmJihhPW8uc3RhdGVOb2RlLmNvbnRhaW5lckluZm8sYT09PWx8fGEubm9kZVR5cGU9PT04JiZhLnBhcmVudE5vZGU9PT1sKSlyZXR1cm47bz1vLnJldHVybn1mb3IoO3UhPT1udWxsOyl7aWYobz1SdCh1KSxvPT09bnVsbClyZXR1cm47aWYoYT1vLnRhZyxhPT09NXx8YT09PTYpe3I9aT1vO2NvbnRpbnVlIGV9dT11LnBhcmVudE5vZGV9fXI9ci5yZXR1cm59RnUoZnVuY3Rpb24oKXt2YXIgZj1pLGg9Y28obikseT1bXTtlOnt2YXIgdj1wYS5nZXQoZSk7aWYodiE9PXZvaWQgMCl7dmFyIHc9eW8sUz1lO3N3aXRjaChlKXtjYXNlImtleXByZXNzIjppZigkcihuKT09PTApYnJlYWsgZTtjYXNlImtleWRvd24iOmNhc2Uia2V5dXAiOnc9RmQ7YnJlYWs7Y2FzZSJmb2N1c2luIjpTPSJmb2N1cyIsdz1CbDticmVhaztjYXNlImZvY3Vzb3V0IjpTPSJibHVyIix3PUJsO2JyZWFrO2Nhc2UiYmVmb3JlYmx1ciI6Y2FzZSJhZnRlcmJsdXIiOnc9Qmw7YnJlYWs7Y2FzZSJjbGljayI6aWYobi5idXR0b249PT0yKWJyZWFrIGU7Y2FzZSJhdXhjbGljayI6Y2FzZSJkYmxjbGljayI6Y2FzZSJtb3VzZWRvd24iOmNhc2UibW91c2Vtb3ZlIjpjYXNlIm1vdXNldXAiOmNhc2UibW91c2VvdXQiOmNhc2UibW91c2VvdmVyIjpjYXNlImNvbnRleHRtZW51Ijp3PWhzO2JyZWFrO2Nhc2UiZHJhZyI6Y2FzZSJkcmFnZW5kIjpjYXNlImRyYWdlbnRlciI6Y2FzZSJkcmFnZXhpdCI6Y2FzZSJkcmFnbGVhdmUiOmNhc2UiZHJhZ292ZXIiOmNhc2UiZHJhZ3N0YXJ0IjpjYXNlImRyb3AiOnc9Q2Q7YnJlYWs7Y2FzZSJ0b3VjaGNhbmNlbCI6Y2FzZSJ0b3VjaGVuZCI6Y2FzZSJ0b3VjaG1vdmUiOmNhc2UidG91Y2hzdGFydCI6dz1CZDticmVhaztjYXNlIGFhOmNhc2UgY2E6Y2FzZSBkYTp3PXpkO2JyZWFrO2Nhc2UgZmE6dz1IZDticmVhaztjYXNlInNjcm9sbCI6dz1OZDticmVhaztjYXNlIndoZWVsIjp3PUtkO2JyZWFrO2Nhc2UiY29weSI6Y2FzZSJjdXQiOmNhc2UicGFzdGUiOnc9TGQ7YnJlYWs7Y2FzZSJnb3Rwb2ludGVyY2FwdHVyZSI6Y2FzZSJsb3N0cG9pbnRlcmNhcHR1cmUiOmNhc2UicG9pbnRlcmNhbmNlbCI6Y2FzZSJwb2ludGVyZG93biI6Y2FzZSJwb2ludGVybW92ZSI6Y2FzZSJwb2ludGVyb3V0IjpjYXNlInBvaW50ZXJvdmVyIjpjYXNlInBvaW50ZXJ1cCI6dz12c312YXIgaz0odCY0KSE9PTAsTT0hayYmZT09PSJzY3JvbGwiLGQ9az92IT09bnVsbD92KyJDYXB0dXJlIjpudWxsOnY7az1bXTtmb3IodmFyIGM9ZixwO2MhPT1udWxsOyl7cD1jO3ZhciBnPXAuc3RhdGVOb2RlO2lmKHAudGFnPT09NSYmZyE9PW51bGwmJihwPWcsZCE9PW51bGwmJihnPUduKGMsZCksZyE9bnVsbCYmay5wdXNoKGVyKGMsZyxwKSkpKSxNKWJyZWFrO2M9Yy5yZXR1cm59MDxrLmxlbmd0aCYmKHY9bmV3IHcodixTLG51bGwsbixoKSx5LnB1c2goe2V2ZW50OnYsbGlzdGVuZXJzOmt9KSl9fWlmKCEodCY3KSl7ZTp7aWYodj1lPT09Im1vdXNlb3ZlciJ8fGU9PT0icG9pbnRlcm92ZXIiLHc9ZT09PSJtb3VzZW91dCJ8fGU9PT0icG9pbnRlcm91dCIsdiYmbiE9PWdpJiYoUz1uLnJlbGF0ZWRUYXJnZXR8fG4uZnJvbUVsZW1lbnQpJiYoUnQoUyl8fFNbdHRdKSlicmVhayBlO2lmKCh3fHx2KSYmKHY9aC53aW5kb3c9PT1oP2g6KHY9aC5vd25lckRvY3VtZW50KT92LmRlZmF1bHRWaWV3fHx2LnBhcmVudFdpbmRvdzp3aW5kb3csdz8oUz1uLnJlbGF0ZWRUYXJnZXR8fG4udG9FbGVtZW50LHc9ZixTPVM/UnQoUyk6bnVsbCxTIT09bnVsbCYmKE09SHQoUyksUyE9PU18fFMudGFnIT09NSYmUy50YWchPT02KSYmKFM9bnVsbCkpOih3PW51bGwsUz1mKSx3IT09Uykpe2lmKGs9aHMsZz0ib25Nb3VzZUxlYXZlIixkPSJvbk1vdXNlRW50ZXIiLGM9Im1vdXNlIiwoZT09PSJwb2ludGVyb3V0Inx8ZT09PSJwb2ludGVyb3ZlciIpJiYoaz12cyxnPSJvblBvaW50ZXJMZWF2ZSIsZD0ib25Qb2ludGVyRW50ZXIiLGM9InBvaW50ZXIiKSxNPXc9PW51bGw/djpKdCh3KSxwPVM9PW51bGw/djpKdChTKSx2PW5ldyBrKGcsYysibGVhdmUiLHcsbixoKSx2LnRhcmdldD1NLHYucmVsYXRlZFRhcmdldD1wLGc9bnVsbCxSdChoKT09PWYmJihrPW5ldyBrKGQsYysiZW50ZXIiLFMsbixoKSxrLnRhcmdldD1wLGsucmVsYXRlZFRhcmdldD1NLGc9ayksTT1nLHcmJlMpdDp7Zm9yKGs9dyxkPVMsYz0wLHA9aztwO3A9S3QocCkpYysrO2ZvcihwPTAsZz1kO2c7Zz1LdChnKSlwKys7Zm9yKDswPGMtcDspaz1LdChrKSxjLS07Zm9yKDswPHAtYzspZD1LdChkKSxwLS07Zm9yKDtjLS07KXtpZihrPT09ZHx8ZCE9PW51bGwmJms9PT1kLmFsdGVybmF0ZSlicmVhayB0O2s9S3QoayksZD1LdChkKX1rPW51bGx9ZWxzZSBrPW51bGw7dyE9PW51bGwmJl9zKHksdix3LGssITEpLFMhPT1udWxsJiZNIT09bnVsbCYmX3MoeSxNLFMsaywhMCl9fWU6e2lmKHY9Zj9KdChmKTp3aW5kb3csdz12Lm5vZGVOYW1lJiZ2Lm5vZGVOYW1lLnRvTG93ZXJDYXNlKCksdz09PSJzZWxlY3QifHx3PT09ImlucHV0IiYmdi50eXBlPT09ImZpbGUiKXZhciBDPXFkO2Vsc2UgaWYod3ModikpaWYobGEpQz1uZjtlbHNle0M9ZWY7dmFyIHo9YmR9ZWxzZSh3PXYubm9kZU5hbWUpJiZ3LnRvTG93ZXJDYXNlKCk9PT0iaW5wdXQiJiYodi50eXBlPT09ImNoZWNrYm94Inx8di50eXBlPT09InJhZGlvIikmJihDPXRmKTtpZihDJiYoQz1DKGUsZikpKXtyYSh5LEMsbixoKTticmVhayBlfXomJnooZSx2LGYpLGU9PT0iZm9jdXNvdXQiJiYoej12Ll93cmFwcGVyU3RhdGUpJiZ6LmNvbnRyb2xsZWQmJnYudHlwZT09PSJudW1iZXIiJiZwaSh2LCJudW1iZXIiLHYudmFsdWUpfXN3aXRjaCh6PWY/SnQoZik6d2luZG93LGUpe2Nhc2UiZm9jdXNpbiI6KHdzKHopfHx6LmNvbnRlbnRFZGl0YWJsZT09PSJ0cnVlIikmJihYdD16LEVpPWYsVW49bnVsbCk7YnJlYWs7Y2FzZSJmb2N1c291dCI6VW49RWk9WHQ9bnVsbDticmVhaztjYXNlIm1vdXNlZG93biI6Q2k9ITA7YnJlYWs7Y2FzZSJjb250ZXh0bWVudSI6Y2FzZSJtb3VzZXVwIjpjYXNlImRyYWdlbmQiOkNpPSExLE5zKHksbixoKTticmVhaztjYXNlInNlbGVjdGlvbmNoYW5nZSI6aWYob2YpYnJlYWs7Y2FzZSJrZXlkb3duIjpjYXNlImtleXVwIjpOcyh5LG4saCl9dmFyIFQ7aWYod28pZTp7c3dpdGNoKGUpe2Nhc2UiY29tcG9zaXRpb25zdGFydCI6dmFyIFI9Im9uQ29tcG9zaXRpb25TdGFydCI7YnJlYWsgZTtjYXNlImNvbXBvc2l0aW9uZW5kIjpSPSJvbkNvbXBvc2l0aW9uRW5kIjticmVhayBlO2Nhc2UiY29tcG9zaXRpb251cGRhdGUiOlI9Im9uQ29tcG9zaXRpb25VcGRhdGUiO2JyZWFrIGV9Uj12b2lkIDB9ZWxzZSBZdD90YShlLG4pJiYoUj0ib25Db21wb3NpdGlvbkVuZCIpOmU9PT0ia2V5ZG93biImJm4ua2V5Q29kZT09PTIyOSYmKFI9Im9uQ29tcG9zaXRpb25TdGFydCIpO1ImJihlYSYmbi5sb2NhbGUhPT0ia28iJiYoWXR8fFIhPT0ib25Db21wb3NpdGlvblN0YXJ0Ij9SPT09Im9uQ29tcG9zaXRpb25FbmQiJiZZdCYmKFQ9YnUoKSk6KGZ0PWgsdm89InZhbHVlImluIGZ0P2Z0LnZhbHVlOmZ0LnRleHRDb250ZW50LFl0PSEwKSksej1xcihmLFIpLDA8ei5sZW5ndGgmJihSPW5ldyBtcyhSLGUsbnVsbCxuLGgpLHkucHVzaCh7ZXZlbnQ6UixsaXN0ZW5lcnM6en0pLFQ/Ui5kYXRhPVQ6KFQ9bmEobiksVCE9PW51bGwmJihSLmRhdGE9VCkpKSksKFQ9R2Q/WWQoZSxuKTpYZChlLG4pKSYmKGY9cXIoZiwib25CZWZvcmVJbnB1dCIpLDA8Zi5sZW5ndGgmJihoPW5ldyBtcygib25CZWZvcmVJbnB1dCIsImJlZm9yZWlucHV0IixudWxsLG4saCkseS5wdXNoKHtldmVudDpoLGxpc3RlbmVyczpmfSksaC5kYXRhPVQpKX1oYSh5LHQpfSl9ZnVuY3Rpb24gZXIoZSx0LG4pe3JldHVybntpbnN0YW5jZTplLGxpc3RlbmVyOnQsY3VycmVudFRhcmdldDpufX1mdW5jdGlvbiBxcihlLHQpe2Zvcih2YXIgbj10KyJDYXB0dXJlIixyPVtdO2UhPT1udWxsOyl7dmFyIGw9ZSxpPWwuc3RhdGVOb2RlO2wudGFnPT09NSYmaSE9PW51bGwmJihsPWksaT1HbihlLG4pLGkhPW51bGwmJnIudW5zaGlmdChlcihlLGksbCkpLGk9R24oZSx0KSxpIT1udWxsJiZyLnB1c2goZXIoZSxpLGwpKSksZT1lLnJldHVybn1yZXR1cm4gcn1mdW5jdGlvbiBLdChlKXtpZihlPT09bnVsbClyZXR1cm4gbnVsbDtkbyBlPWUucmV0dXJuO3doaWxlKGUmJmUudGFnIT09NSk7cmV0dXJuIGV8fG51bGx9ZnVuY3Rpb24gX3MoZSx0LG4scixsKXtmb3IodmFyIGk9dC5fcmVhY3ROYW1lLG89W107biE9PW51bGwmJm4hPT1yOyl7dmFyIHU9bixhPXUuYWx0ZXJuYXRlLGY9dS5zdGF0ZU5vZGU7aWYoYSE9PW51bGwmJmE9PT1yKWJyZWFrO3UudGFnPT09NSYmZiE9PW51bGwmJih1PWYsbD8oYT1HbihuLGkpLGEhPW51bGwmJm8udW5zaGlmdChlcihuLGEsdSkpKTpsfHwoYT1HbihuLGkpLGEhPW51bGwmJm8ucHVzaChlcihuLGEsdSkpKSksbj1uLnJldHVybn1vLmxlbmd0aCE9PTAmJmUucHVzaCh7ZXZlbnQ6dCxsaXN0ZW5lcnM6b30pfXZhciBjZj0vXHJcbj8vZyxkZj0vXHUwMDAwfFx1RkZGRC9nO2Z1bmN0aW9uIFBzKGUpe3JldHVybih0eXBlb2YgZT09InN0cmluZyI/ZToiIitlKS5yZXBsYWNlKGNmLGAKYCkucmVwbGFjZShkZiwiIil9ZnVuY3Rpb24gQ3IoZSx0LG4pe2lmKHQ9UHModCksUHMoZSkhPT10JiZuKXRocm93IEVycm9yKHgoNDI1KSl9ZnVuY3Rpb24gYnIoKXt9dmFyIF9pPW51bGwsUGk9bnVsbDtmdW5jdGlvbiB6aShlLHQpe3JldHVybiBlPT09InRleHRhcmVhInx8ZT09PSJub3NjcmlwdCJ8fHR5cGVvZiB0LmNoaWxkcmVuPT0ic3RyaW5nInx8dHlwZW9mIHQuY2hpbGRyZW49PSJudW1iZXIifHx0eXBlb2YgdC5kYW5nZXJvdXNseVNldElubmVySFRNTD09Im9iamVjdCImJnQuZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwhPT1udWxsJiZ0LmRhbmdlcm91c2x5U2V0SW5uZXJIVE1MLl9faHRtbCE9bnVsbH12YXIgVGk9dHlwZW9mIHNldFRpbWVvdXQ9PSJmdW5jdGlvbiI/c2V0VGltZW91dDp2b2lkIDAsZmY9dHlwZW9mIGNsZWFyVGltZW91dD09ImZ1bmN0aW9uIj9jbGVhclRpbWVvdXQ6dm9pZCAwLHpzPXR5cGVvZiBQcm9taXNlPT0iZnVuY3Rpb24iP1Byb21pc2U6dm9pZCAwLHBmPXR5cGVvZiBxdWV1ZU1pY3JvdGFzaz09ImZ1bmN0aW9uIj9xdWV1ZU1pY3JvdGFzazp0eXBlb2YgenM8InUiP2Z1bmN0aW9uKGUpe3JldHVybiB6cy5yZXNvbHZlKG51bGwpLnRoZW4oZSkuY2F0Y2goaGYpfTpUaTtmdW5jdGlvbiBoZihlKXtzZXRUaW1lb3V0KGZ1bmN0aW9uKCl7dGhyb3cgZX0pfWZ1bmN0aW9uIFhsKGUsdCl7dmFyIG49dCxyPTA7ZG97dmFyIGw9bi5uZXh0U2libGluZztpZihlLnJlbW92ZUNoaWxkKG4pLGwmJmwubm9kZVR5cGU9PT04KWlmKG49bC5kYXRhLG49PT0iLyQiKXtpZihyPT09MCl7ZS5yZW1vdmVDaGlsZChsKSxabih0KTtyZXR1cm59ci0tfWVsc2UgbiE9PSIkIiYmbiE9PSIkPyImJm4hPT0iJCEifHxyKys7bj1sfXdoaWxlKG4pO1puKHQpfWZ1bmN0aW9uIHl0KGUpe2Zvcig7ZSE9bnVsbDtlPWUubmV4dFNpYmxpbmcpe3ZhciB0PWUubm9kZVR5cGU7aWYodD09PTF8fHQ9PT0zKWJyZWFrO2lmKHQ9PT04KXtpZih0PWUuZGF0YSx0PT09IiQifHx0PT09IiQhInx8dD09PSIkPyIpYnJlYWs7aWYodD09PSIvJCIpcmV0dXJuIG51bGx9fXJldHVybiBlfWZ1bmN0aW9uIFRzKGUpe2U9ZS5wcmV2aW91c1NpYmxpbmc7Zm9yKHZhciB0PTA7ZTspe2lmKGUubm9kZVR5cGU9PT04KXt2YXIgbj1lLmRhdGE7aWYobj09PSIkInx8bj09PSIkISJ8fG49PT0iJD8iKXtpZih0PT09MClyZXR1cm4gZTt0LS19ZWxzZSBuPT09Ii8kIiYmdCsrfWU9ZS5wcmV2aW91c1NpYmxpbmd9cmV0dXJuIG51bGx9dmFyIHhuPU1hdGgucmFuZG9tKCkudG9TdHJpbmcoMzYpLnNsaWNlKDIpLEtlPSJfX3JlYWN0RmliZXIkIit4bix0cj0iX19yZWFjdFByb3BzJCIreG4sdHQ9Il9fcmVhY3RDb250YWluZXIkIit4bixMaT0iX19yZWFjdEV2ZW50cyQiK3huLG1mPSJfX3JlYWN0TGlzdGVuZXJzJCIreG4sdmY9Il9fcmVhY3RIYW5kbGVzJCIreG47ZnVuY3Rpb24gUnQoZSl7dmFyIHQ9ZVtLZV07aWYodClyZXR1cm4gdDtmb3IodmFyIG49ZS5wYXJlbnROb2RlO247KXtpZih0PW5bdHRdfHxuW0tlXSl7aWYobj10LmFsdGVybmF0ZSx0LmNoaWxkIT09bnVsbHx8biE9PW51bGwmJm4uY2hpbGQhPT1udWxsKWZvcihlPVRzKGUpO2UhPT1udWxsOyl7aWYobj1lW0tlXSlyZXR1cm4gbjtlPVRzKGUpfXJldHVybiB0fWU9bixuPWUucGFyZW50Tm9kZX1yZXR1cm4gbnVsbH1mdW5jdGlvbiBkcihlKXtyZXR1cm4gZT1lW0tlXXx8ZVt0dF0sIWV8fGUudGFnIT09NSYmZS50YWchPT02JiZlLnRhZyE9PTEzJiZlLnRhZyE9PTM/bnVsbDplfWZ1bmN0aW9uIEp0KGUpe2lmKGUudGFnPT09NXx8ZS50YWc9PT02KXJldHVybiBlLnN0YXRlTm9kZTt0aHJvdyBFcnJvcih4KDMzKSl9ZnVuY3Rpb24geGwoZSl7cmV0dXJuIGVbdHJdfHxudWxsfXZhciBSaT1bXSxxdD0tMTtmdW5jdGlvbiBFdChlKXtyZXR1cm57Y3VycmVudDplfX1mdW5jdGlvbiBLKGUpezA+cXR8fChlLmN1cnJlbnQ9UmlbcXRdLFJpW3F0XT1udWxsLHF0LS0pfWZ1bmN0aW9uIFYoZSx0KXtxdCsrLFJpW3F0XT1lLmN1cnJlbnQsZS5jdXJyZW50PXR9dmFyIGp0PXt9LHBlPUV0KGp0KSxTZT1FdCghMSksJHQ9anQ7ZnVuY3Rpb24gZm4oZSx0KXt2YXIgbj1lLnR5cGUuY29udGV4dFR5cGVzO2lmKCFuKXJldHVybiBqdDt2YXIgcj1lLnN0YXRlTm9kZTtpZihyJiZyLl9fcmVhY3RJbnRlcm5hbE1lbW9pemVkVW5tYXNrZWRDaGlsZENvbnRleHQ9PT10KXJldHVybiByLl9fcmVhY3RJbnRlcm5hbE1lbW9pemVkTWFza2VkQ2hpbGRDb250ZXh0O3ZhciBsPXt9LGk7Zm9yKGkgaW4gbilsW2ldPXRbaV07cmV0dXJuIHImJihlPWUuc3RhdGVOb2RlLGUuX19yZWFjdEludGVybmFsTWVtb2l6ZWRVbm1hc2tlZENoaWxkQ29udGV4dD10LGUuX19yZWFjdEludGVybmFsTWVtb2l6ZWRNYXNrZWRDaGlsZENvbnRleHQ9bCksbH1mdW5jdGlvbiBrZShlKXtyZXR1cm4gZT1lLmNoaWxkQ29udGV4dFR5cGVzLGUhPW51bGx9ZnVuY3Rpb24gZWwoKXtLKFNlKSxLKHBlKX1mdW5jdGlvbiBMcyhlLHQsbil7aWYocGUuY3VycmVudCE9PWp0KXRocm93IEVycm9yKHgoMTY4KSk7VihwZSx0KSxWKFNlLG4pfWZ1bmN0aW9uIHZhKGUsdCxuKXt2YXIgcj1lLnN0YXRlTm9kZTtpZih0PXQuY2hpbGRDb250ZXh0VHlwZXMsdHlwZW9mIHIuZ2V0Q2hpbGRDb250ZXh0IT0iZnVuY3Rpb24iKXJldHVybiBuO3I9ci5nZXRDaGlsZENvbnRleHQoKTtmb3IodmFyIGwgaW4gcilpZighKGwgaW4gdCkpdGhyb3cgRXJyb3IoeCgxMDgsYmMoZSl8fCJVbmtub3duIixsKSk7cmV0dXJuIFooe30sbixyKX1mdW5jdGlvbiB0bChlKXtyZXR1cm4gZT0oZT1lLnN0YXRlTm9kZSkmJmUuX19yZWFjdEludGVybmFsTWVtb2l6ZWRNZXJnZWRDaGlsZENvbnRleHR8fGp0LCR0PXBlLmN1cnJlbnQsVihwZSxlKSxWKFNlLFNlLmN1cnJlbnQpLCEwfWZ1bmN0aW9uIFJzKGUsdCxuKXt2YXIgcj1lLnN0YXRlTm9kZTtpZighcil0aHJvdyBFcnJvcih4KDE2OSkpO24/KGU9dmEoZSx0LCR0KSxyLl9fcmVhY3RJbnRlcm5hbE1lbW9pemVkTWVyZ2VkQ2hpbGRDb250ZXh0PWUsSyhTZSksSyhwZSksVihwZSxlKSk6SyhTZSksVihTZSxuKX12YXIgWmU9bnVsbCxTbD0hMSxabD0hMTtmdW5jdGlvbiB5YShlKXtaZT09PW51bGw/WmU9W2VdOlplLnB1c2goZSl9ZnVuY3Rpb24geWYoZSl7U2w9ITAseWEoZSl9ZnVuY3Rpb24gQ3QoKXtpZighWmwmJlplIT09bnVsbCl7Wmw9ITA7dmFyIGU9MCx0PUE7dHJ5e3ZhciBuPVplO2ZvcihBPTE7ZTxuLmxlbmd0aDtlKyspe3ZhciByPW5bZV07ZG8gcj1yKCEwKTt3aGlsZShyIT09bnVsbCl9WmU9bnVsbCxTbD0hMX1jYXRjaChsKXt0aHJvdyBaZSE9PW51bGwmJihaZT1aZS5zbGljZShlKzEpKSxWdShmbyxDdCksbH1maW5hbGx5e0E9dCxabD0hMX19cmV0dXJuIG51bGx9dmFyIGJ0PVtdLGVuPTAsbmw9bnVsbCxybD0wLFRlPVtdLExlPTAsRnQ9bnVsbCxKZT0xLHFlPSIiO2Z1bmN0aW9uIFR0KGUsdCl7YnRbZW4rK109cmwsYnRbZW4rK109bmwsbmw9ZSxybD10fWZ1bmN0aW9uIGdhKGUsdCxuKXtUZVtMZSsrXT1KZSxUZVtMZSsrXT1xZSxUZVtMZSsrXT1GdCxGdD1lO3ZhciByPUplO2U9cWU7dmFyIGw9MzItVWUociktMTtyJj1+KDE8PGwpLG4rPTE7dmFyIGk9MzItVWUodCkrbDtpZigzMDxpKXt2YXIgbz1sLWwlNTtpPShyJigxPDxvKS0xKS50b1N0cmluZygzMikscj4+PW8sbC09byxKZT0xPDwzMi1VZSh0KStsfG48PGx8cixxZT1pK2V9ZWxzZSBKZT0xPDxpfG48PGx8cixxZT1lfWZ1bmN0aW9uIFNvKGUpe2UucmV0dXJuIT09bnVsbCYmKFR0KGUsMSksZ2EoZSwxLDApKX1mdW5jdGlvbiBrbyhlKXtmb3IoO2U9PT1ubDspbmw9YnRbLS1lbl0sYnRbZW5dPW51bGwscmw9YnRbLS1lbl0sYnRbZW5dPW51bGw7Zm9yKDtlPT09RnQ7KUZ0PVRlWy0tTGVdLFRlW0xlXT1udWxsLHFlPVRlWy0tTGVdLFRlW0xlXT1udWxsLEplPVRlWy0tTGVdLFRlW0xlXT1udWxsfXZhciBDZT1udWxsLEVlPW51bGwsUT0hMSxBZT1udWxsO2Z1bmN0aW9uIHdhKGUsdCl7dmFyIG49UmUoNSxudWxsLG51bGwsMCk7bi5lbGVtZW50VHlwZT0iREVMRVRFRCIsbi5zdGF0ZU5vZGU9dCxuLnJldHVybj1lLHQ9ZS5kZWxldGlvbnMsdD09PW51bGw/KGUuZGVsZXRpb25zPVtuXSxlLmZsYWdzfD0xNik6dC5wdXNoKG4pfWZ1bmN0aW9uIE9zKGUsdCl7c3dpdGNoKGUudGFnKXtjYXNlIDU6dmFyIG49ZS50eXBlO3JldHVybiB0PXQubm9kZVR5cGUhPT0xfHxuLnRvTG93ZXJDYXNlKCkhPT10Lm5vZGVOYW1lLnRvTG93ZXJDYXNlKCk/bnVsbDp0LHQhPT1udWxsPyhlLnN0YXRlTm9kZT10LENlPWUsRWU9eXQodC5maXJzdENoaWxkKSwhMCk6ITE7Y2FzZSA2OnJldHVybiB0PWUucGVuZGluZ1Byb3BzPT09IiJ8fHQubm9kZVR5cGUhPT0zP251bGw6dCx0IT09bnVsbD8oZS5zdGF0ZU5vZGU9dCxDZT1lLEVlPW51bGwsITApOiExO2Nhc2UgMTM6cmV0dXJuIHQ9dC5ub2RlVHlwZSE9PTg/bnVsbDp0LHQhPT1udWxsPyhuPUZ0IT09bnVsbD97aWQ6SmUsb3ZlcmZsb3c6cWV9Om51bGwsZS5tZW1vaXplZFN0YXRlPXtkZWh5ZHJhdGVkOnQsdHJlZUNvbnRleHQ6bixyZXRyeUxhbmU6MTA3Mzc0MTgyNH0sbj1SZSgxOCxudWxsLG51bGwsMCksbi5zdGF0ZU5vZGU9dCxuLnJldHVybj1lLGUuY2hpbGQ9bixDZT1lLEVlPW51bGwsITApOiExO2RlZmF1bHQ6cmV0dXJuITF9fWZ1bmN0aW9uIE9pKGUpe3JldHVybihlLm1vZGUmMSkhPT0wJiYoZS5mbGFncyYxMjgpPT09MH1mdW5jdGlvbiBJaShlKXtpZihRKXt2YXIgdD1FZTtpZih0KXt2YXIgbj10O2lmKCFPcyhlLHQpKXtpZihPaShlKSl0aHJvdyBFcnJvcih4KDQxOCkpO3Q9eXQobi5uZXh0U2libGluZyk7dmFyIHI9Q2U7dCYmT3MoZSx0KT93YShyLG4pOihlLmZsYWdzPWUuZmxhZ3MmLTQwOTd8MixRPSExLENlPWUpfX1lbHNle2lmKE9pKGUpKXRocm93IEVycm9yKHgoNDE4KSk7ZS5mbGFncz1lLmZsYWdzJi00MDk3fDIsUT0hMSxDZT1lfX19ZnVuY3Rpb24gSXMoZSl7Zm9yKGU9ZS5yZXR1cm47ZSE9PW51bGwmJmUudGFnIT09NSYmZS50YWchPT0zJiZlLnRhZyE9PTEzOyllPWUucmV0dXJuO0NlPWV9ZnVuY3Rpb24gX3IoZSl7aWYoZSE9PUNlKXJldHVybiExO2lmKCFRKXJldHVybiBJcyhlKSxRPSEwLCExO3ZhciB0O2lmKCh0PWUudGFnIT09MykmJiEodD1lLnRhZyE9PTUpJiYodD1lLnR5cGUsdD10IT09ImhlYWQiJiZ0IT09ImJvZHkiJiYhemkoZS50eXBlLGUubWVtb2l6ZWRQcm9wcykpLHQmJih0PUVlKSl7aWYoT2koZSkpdGhyb3cgeGEoKSxFcnJvcih4KDQxOCkpO2Zvcig7dDspd2EoZSx0KSx0PXl0KHQubmV4dFNpYmxpbmcpfWlmKElzKGUpLGUudGFnPT09MTMpe2lmKGU9ZS5tZW1vaXplZFN0YXRlLGU9ZSE9PW51bGw/ZS5kZWh5ZHJhdGVkOm51bGwsIWUpdGhyb3cgRXJyb3IoeCgzMTcpKTtlOntmb3IoZT1lLm5leHRTaWJsaW5nLHQ9MDtlOyl7aWYoZS5ub2RlVHlwZT09PTgpe3ZhciBuPWUuZGF0YTtpZihuPT09Ii8kIil7aWYodD09PTApe0VlPXl0KGUubmV4dFNpYmxpbmcpO2JyZWFrIGV9dC0tfWVsc2UgbiE9PSIkIiYmbiE9PSIkISImJm4hPT0iJD8ifHx0Kyt9ZT1lLm5leHRTaWJsaW5nfUVlPW51bGx9fWVsc2UgRWU9Q2U/eXQoZS5zdGF0ZU5vZGUubmV4dFNpYmxpbmcpOm51bGw7cmV0dXJuITB9ZnVuY3Rpb24geGEoKXtmb3IodmFyIGU9RWU7ZTspZT15dChlLm5leHRTaWJsaW5nKX1mdW5jdGlvbiBwbigpe0VlPUNlPW51bGwsUT0hMX1mdW5jdGlvbiBqbyhlKXtBZT09PW51bGw/QWU9W2VdOkFlLnB1c2goZSl9dmFyIGdmPWx0LlJlYWN0Q3VycmVudEJhdGNoQ29uZmlnO2Z1bmN0aW9uIFBuKGUsdCxuKXtpZihlPW4ucmVmLGUhPT1udWxsJiZ0eXBlb2YgZSE9ImZ1bmN0aW9uIiYmdHlwZW9mIGUhPSJvYmplY3QiKXtpZihuLl9vd25lcil7aWYobj1uLl9vd25lcixuKXtpZihuLnRhZyE9PTEpdGhyb3cgRXJyb3IoeCgzMDkpKTt2YXIgcj1uLnN0YXRlTm9kZX1pZighcil0aHJvdyBFcnJvcih4KDE0NyxlKSk7dmFyIGw9cixpPSIiK2U7cmV0dXJuIHQhPT1udWxsJiZ0LnJlZiE9PW51bGwmJnR5cGVvZiB0LnJlZj09ImZ1bmN0aW9uIiYmdC5yZWYuX3N0cmluZ1JlZj09PWk/dC5yZWY6KHQ9ZnVuY3Rpb24obyl7dmFyIHU9bC5yZWZzO289PT1udWxsP2RlbGV0ZSB1W2ldOnVbaV09b30sdC5fc3RyaW5nUmVmPWksdCl9aWYodHlwZW9mIGUhPSJzdHJpbmciKXRocm93IEVycm9yKHgoMjg0KSk7aWYoIW4uX293bmVyKXRocm93IEVycm9yKHgoMjkwLGUpKX1yZXR1cm4gZX1mdW5jdGlvbiBQcihlLHQpe3Rocm93IGU9T2JqZWN0LnByb3RvdHlwZS50b1N0cmluZy5jYWxsKHQpLEVycm9yKHgoMzEsZT09PSJbb2JqZWN0IE9iamVjdF0iPyJvYmplY3Qgd2l0aCBrZXlzIHsiK09iamVjdC5rZXlzKHQpLmpvaW4oIiwgIikrIn0iOmUpKX1mdW5jdGlvbiBEcyhlKXt2YXIgdD1lLl9pbml0O3JldHVybiB0KGUuX3BheWxvYWQpfWZ1bmN0aW9uIFNhKGUpe2Z1bmN0aW9uIHQoZCxjKXtpZihlKXt2YXIgcD1kLmRlbGV0aW9ucztwPT09bnVsbD8oZC5kZWxldGlvbnM9W2NdLGQuZmxhZ3N8PTE2KTpwLnB1c2goYyl9fWZ1bmN0aW9uIG4oZCxjKXtpZighZSlyZXR1cm4gbnVsbDtmb3IoO2MhPT1udWxsOyl0KGQsYyksYz1jLnNpYmxpbmc7cmV0dXJuIG51bGx9ZnVuY3Rpb24gcihkLGMpe2ZvcihkPW5ldyBNYXA7YyE9PW51bGw7KWMua2V5IT09bnVsbD9kLnNldChjLmtleSxjKTpkLnNldChjLmluZGV4LGMpLGM9Yy5zaWJsaW5nO3JldHVybiBkfWZ1bmN0aW9uIGwoZCxjKXtyZXR1cm4gZD1TdChkLGMpLGQuaW5kZXg9MCxkLnNpYmxpbmc9bnVsbCxkfWZ1bmN0aW9uIGkoZCxjLHApe3JldHVybiBkLmluZGV4PXAsZT8ocD1kLmFsdGVybmF0ZSxwIT09bnVsbD8ocD1wLmluZGV4LHA8Yz8oZC5mbGFnc3w9MixjKTpwKTooZC5mbGFnc3w9MixjKSk6KGQuZmxhZ3N8PTEwNDg1NzYsYyl9ZnVuY3Rpb24gbyhkKXtyZXR1cm4gZSYmZC5hbHRlcm5hdGU9PT1udWxsJiYoZC5mbGFnc3w9MiksZH1mdW5jdGlvbiB1KGQsYyxwLGcpe3JldHVybiBjPT09bnVsbHx8Yy50YWchPT02PyhjPXJpKHAsZC5tb2RlLGcpLGMucmV0dXJuPWQsYyk6KGM9bChjLHApLGMucmV0dXJuPWQsYyl9ZnVuY3Rpb24gYShkLGMscCxnKXt2YXIgQz1wLnR5cGU7cmV0dXJuIEM9PT1HdD9oKGQsYyxwLnByb3BzLmNoaWxkcmVuLGcscC5rZXkpOmMhPT1udWxsJiYoYy5lbGVtZW50VHlwZT09PUN8fHR5cGVvZiBDPT0ib2JqZWN0IiYmQyE9PW51bGwmJkMuJCR0eXBlb2Y9PT11dCYmRHMoQyk9PT1jLnR5cGUpPyhnPWwoYyxwLnByb3BzKSxnLnJlZj1QbihkLGMscCksZy5yZXR1cm49ZCxnKTooZz1XcihwLnR5cGUscC5rZXkscC5wcm9wcyxudWxsLGQubW9kZSxnKSxnLnJlZj1QbihkLGMscCksZy5yZXR1cm49ZCxnKX1mdW5jdGlvbiBmKGQsYyxwLGcpe3JldHVybiBjPT09bnVsbHx8Yy50YWchPT00fHxjLnN0YXRlTm9kZS5jb250YWluZXJJbmZvIT09cC5jb250YWluZXJJbmZvfHxjLnN0YXRlTm9kZS5pbXBsZW1lbnRhdGlvbiE9PXAuaW1wbGVtZW50YXRpb24/KGM9bGkocCxkLm1vZGUsZyksYy5yZXR1cm49ZCxjKTooYz1sKGMscC5jaGlsZHJlbnx8W10pLGMucmV0dXJuPWQsYyl9ZnVuY3Rpb24gaChkLGMscCxnLEMpe3JldHVybiBjPT09bnVsbHx8Yy50YWchPT03PyhjPU10KHAsZC5tb2RlLGcsQyksYy5yZXR1cm49ZCxjKTooYz1sKGMscCksYy5yZXR1cm49ZCxjKX1mdW5jdGlvbiB5KGQsYyxwKXtpZih0eXBlb2YgYz09InN0cmluZyImJmMhPT0iInx8dHlwZW9mIGM9PSJudW1iZXIiKXJldHVybiBjPXJpKCIiK2MsZC5tb2RlLHApLGMucmV0dXJuPWQsYztpZih0eXBlb2YgYz09Im9iamVjdCImJmMhPT1udWxsKXtzd2l0Y2goYy4kJHR5cGVvZil7Y2FzZSB5cjpyZXR1cm4gcD1XcihjLnR5cGUsYy5rZXksYy5wcm9wcyxudWxsLGQubW9kZSxwKSxwLnJlZj1QbihkLG51bGwsYykscC5yZXR1cm49ZCxwO2Nhc2UgUXQ6cmV0dXJuIGM9bGkoYyxkLm1vZGUscCksYy5yZXR1cm49ZCxjO2Nhc2UgdXQ6dmFyIGc9Yy5faW5pdDtyZXR1cm4geShkLGcoYy5fcGF5bG9hZCkscCl9aWYoT24oYyl8fGpuKGMpKXJldHVybiBjPU10KGMsZC5tb2RlLHAsbnVsbCksYy5yZXR1cm49ZCxjO1ByKGQsYyl9cmV0dXJuIG51bGx9ZnVuY3Rpb24gdihkLGMscCxnKXt2YXIgQz1jIT09bnVsbD9jLmtleTpudWxsO2lmKHR5cGVvZiBwPT0ic3RyaW5nIiYmcCE9PSIifHx0eXBlb2YgcD09Im51bWJlciIpcmV0dXJuIEMhPT1udWxsP251bGw6dShkLGMsIiIrcCxnKTtpZih0eXBlb2YgcD09Im9iamVjdCImJnAhPT1udWxsKXtzd2l0Y2gocC4kJHR5cGVvZil7Y2FzZSB5cjpyZXR1cm4gcC5rZXk9PT1DP2EoZCxjLHAsZyk6bnVsbDtjYXNlIFF0OnJldHVybiBwLmtleT09PUM/ZihkLGMscCxnKTpudWxsO2Nhc2UgdXQ6cmV0dXJuIEM9cC5faW5pdCx2KGQsYyxDKHAuX3BheWxvYWQpLGcpfWlmKE9uKHApfHxqbihwKSlyZXR1cm4gQyE9PW51bGw/bnVsbDpoKGQsYyxwLGcsbnVsbCk7UHIoZCxwKX1yZXR1cm4gbnVsbH1mdW5jdGlvbiB3KGQsYyxwLGcsQyl7aWYodHlwZW9mIGc9PSJzdHJpbmciJiZnIT09IiJ8fHR5cGVvZiBnPT0ibnVtYmVyIilyZXR1cm4gZD1kLmdldChwKXx8bnVsbCx1KGMsZCwiIitnLEMpO2lmKHR5cGVvZiBnPT0ib2JqZWN0IiYmZyE9PW51bGwpe3N3aXRjaChnLiQkdHlwZW9mKXtjYXNlIHlyOnJldHVybiBkPWQuZ2V0KGcua2V5PT09bnVsbD9wOmcua2V5KXx8bnVsbCxhKGMsZCxnLEMpO2Nhc2UgUXQ6cmV0dXJuIGQ9ZC5nZXQoZy5rZXk9PT1udWxsP3A6Zy5rZXkpfHxudWxsLGYoYyxkLGcsQyk7Y2FzZSB1dDp2YXIgej1nLl9pbml0O3JldHVybiB3KGQsYyxwLHooZy5fcGF5bG9hZCksQyl9aWYoT24oZyl8fGpuKGcpKXJldHVybiBkPWQuZ2V0KHApfHxudWxsLGgoYyxkLGcsQyxudWxsKTtQcihjLGcpfXJldHVybiBudWxsfWZ1bmN0aW9uIFMoZCxjLHAsZyl7Zm9yKHZhciBDPW51bGwsej1udWxsLFQ9YyxSPWM9MCwkPW51bGw7VCE9PW51bGwmJlI8cC5sZW5ndGg7UisrKXtULmluZGV4PlI/KCQ9VCxUPW51bGwpOiQ9VC5zaWJsaW5nO3ZhciBfPXYoZCxULHBbUl0sZyk7aWYoXz09PW51bGwpe1Q9PT1udWxsJiYoVD0kKTticmVha31lJiZUJiZfLmFsdGVybmF0ZT09PW51bGwmJnQoZCxUKSxjPWkoXyxjLFIpLHo9PT1udWxsP0M9Xzp6LnNpYmxpbmc9Xyx6PV8sVD0kfWlmKFI9PT1wLmxlbmd0aClyZXR1cm4gbihkLFQpLFEmJlR0KGQsUiksQztpZihUPT09bnVsbCl7Zm9yKDtSPHAubGVuZ3RoO1IrKylUPXkoZCxwW1JdLGcpLFQhPT1udWxsJiYoYz1pKFQsYyxSKSx6PT09bnVsbD9DPVQ6ei5zaWJsaW5nPVQsej1UKTtyZXR1cm4gUSYmVHQoZCxSKSxDfWZvcihUPXIoZCxUKTtSPHAubGVuZ3RoO1IrKykkPXcoVCxkLFIscFtSXSxnKSwkIT09bnVsbCYmKGUmJiQuYWx0ZXJuYXRlIT09bnVsbCYmVC5kZWxldGUoJC5rZXk9PT1udWxsP1I6JC5rZXkpLGM9aSgkLGMsUiksej09PW51bGw/Qz0kOnouc2libGluZz0kLHo9JCk7cmV0dXJuIGUmJlQuZm9yRWFjaChmdW5jdGlvbihHKXtyZXR1cm4gdChkLEcpfSksUSYmVHQoZCxSKSxDfWZ1bmN0aW9uIGsoZCxjLHAsZyl7dmFyIEM9am4ocCk7aWYodHlwZW9mIEMhPSJmdW5jdGlvbiIpdGhyb3cgRXJyb3IoeCgxNTApKTtpZihwPUMuY2FsbChwKSxwPT1udWxsKXRocm93IEVycm9yKHgoMTUxKSk7Zm9yKHZhciB6PUM9bnVsbCxUPWMsUj1jPTAsJD1udWxsLF89cC5uZXh0KCk7VCE9PW51bGwmJiFfLmRvbmU7UisrLF89cC5uZXh0KCkpe1QuaW5kZXg+Uj8oJD1ULFQ9bnVsbCk6JD1ULnNpYmxpbmc7dmFyIEc9dihkLFQsXy52YWx1ZSxnKTtpZihHPT09bnVsbCl7VD09PW51bGwmJihUPSQpO2JyZWFrfWUmJlQmJkcuYWx0ZXJuYXRlPT09bnVsbCYmdChkLFQpLGM9aShHLGMsUiksej09PW51bGw/Qz1HOnouc2libGluZz1HLHo9RyxUPSR9aWYoXy5kb25lKXJldHVybiBuKGQsVCksUSYmVHQoZCxSKSxDO2lmKFQ9PT1udWxsKXtmb3IoOyFfLmRvbmU7UisrLF89cC5uZXh0KCkpXz15KGQsXy52YWx1ZSxnKSxfIT09bnVsbCYmKGM9aShfLGMsUiksej09PW51bGw/Qz1fOnouc2libGluZz1fLHo9Xyk7cmV0dXJuIFEmJlR0KGQsUiksQ31mb3IoVD1yKGQsVCk7IV8uZG9uZTtSKyssXz1wLm5leHQoKSlfPXcoVCxkLFIsXy52YWx1ZSxnKSxfIT09bnVsbCYmKGUmJl8uYWx0ZXJuYXRlIT09bnVsbCYmVC5kZWxldGUoXy5rZXk9PT1udWxsP1I6Xy5rZXkpLGM9aShfLGMsUiksej09PW51bGw/Qz1fOnouc2libGluZz1fLHo9Xyk7cmV0dXJuIGUmJlQuZm9yRWFjaChmdW5jdGlvbihJKXtyZXR1cm4gdChkLEkpfSksUSYmVHQoZCxSKSxDfWZ1bmN0aW9uIE0oZCxjLHAsZyl7aWYodHlwZW9mIHA9PSJvYmplY3QiJiZwIT09bnVsbCYmcC50eXBlPT09R3QmJnAua2V5PT09bnVsbCYmKHA9cC5wcm9wcy5jaGlsZHJlbiksdHlwZW9mIHA9PSJvYmplY3QiJiZwIT09bnVsbCl7c3dpdGNoKHAuJCR0eXBlb2Ype2Nhc2UgeXI6ZTp7Zm9yKHZhciBDPXAua2V5LHo9Yzt6IT09bnVsbDspe2lmKHoua2V5PT09Qyl7aWYoQz1wLnR5cGUsQz09PUd0KXtpZih6LnRhZz09PTcpe24oZCx6LnNpYmxpbmcpLGM9bCh6LHAucHJvcHMuY2hpbGRyZW4pLGMucmV0dXJuPWQsZD1jO2JyZWFrIGV9fWVsc2UgaWYoei5lbGVtZW50VHlwZT09PUN8fHR5cGVvZiBDPT0ib2JqZWN0IiYmQyE9PW51bGwmJkMuJCR0eXBlb2Y9PT11dCYmRHMoQyk9PT16LnR5cGUpe24oZCx6LnNpYmxpbmcpLGM9bCh6LHAucHJvcHMpLGMucmVmPVBuKGQseixwKSxjLnJldHVybj1kLGQ9YzticmVhayBlfW4oZCx6KTticmVha31lbHNlIHQoZCx6KTt6PXouc2libGluZ31wLnR5cGU9PT1HdD8oYz1NdChwLnByb3BzLmNoaWxkcmVuLGQubW9kZSxnLHAua2V5KSxjLnJldHVybj1kLGQ9Yyk6KGc9V3IocC50eXBlLHAua2V5LHAucHJvcHMsbnVsbCxkLm1vZGUsZyksZy5yZWY9UG4oZCxjLHApLGcucmV0dXJuPWQsZD1nKX1yZXR1cm4gbyhkKTtjYXNlIFF0OmU6e2Zvcih6PXAua2V5O2MhPT1udWxsOyl7aWYoYy5rZXk9PT16KWlmKGMudGFnPT09NCYmYy5zdGF0ZU5vZGUuY29udGFpbmVySW5mbz09PXAuY29udGFpbmVySW5mbyYmYy5zdGF0ZU5vZGUuaW1wbGVtZW50YXRpb249PT1wLmltcGxlbWVudGF0aW9uKXtuKGQsYy5zaWJsaW5nKSxjPWwoYyxwLmNoaWxkcmVufHxbXSksYy5yZXR1cm49ZCxkPWM7YnJlYWsgZX1lbHNle24oZCxjKTticmVha31lbHNlIHQoZCxjKTtjPWMuc2libGluZ31jPWxpKHAsZC5tb2RlLGcpLGMucmV0dXJuPWQsZD1jfXJldHVybiBvKGQpO2Nhc2UgdXQ6cmV0dXJuIHo9cC5faW5pdCxNKGQsYyx6KHAuX3BheWxvYWQpLGcpfWlmKE9uKHApKXJldHVybiBTKGQsYyxwLGcpO2lmKGpuKHApKXJldHVybiBrKGQsYyxwLGcpO1ByKGQscCl9cmV0dXJuIHR5cGVvZiBwPT0ic3RyaW5nIiYmcCE9PSIifHx0eXBlb2YgcD09Im51bWJlciI/KHA9IiIrcCxjIT09bnVsbCYmYy50YWc9PT02PyhuKGQsYy5zaWJsaW5nKSxjPWwoYyxwKSxjLnJldHVybj1kLGQ9Yyk6KG4oZCxjKSxjPXJpKHAsZC5tb2RlLGcpLGMucmV0dXJuPWQsZD1jKSxvKGQpKTpuKGQsYyl9cmV0dXJuIE19dmFyIGhuPVNhKCEwKSxrYT1TYSghMSksbGw9RXQobnVsbCksaWw9bnVsbCx0bj1udWxsLE5vPW51bGw7ZnVuY3Rpb24gRW8oKXtObz10bj1pbD1udWxsfWZ1bmN0aW9uIENvKGUpe3ZhciB0PWxsLmN1cnJlbnQ7SyhsbCksZS5fY3VycmVudFZhbHVlPXR9ZnVuY3Rpb24gRGkoZSx0LG4pe2Zvcig7ZSE9PW51bGw7KXt2YXIgcj1lLmFsdGVybmF0ZTtpZigoZS5jaGlsZExhbmVzJnQpIT09dD8oZS5jaGlsZExhbmVzfD10LHIhPT1udWxsJiYoci5jaGlsZExhbmVzfD10KSk6ciE9PW51bGwmJihyLmNoaWxkTGFuZXMmdCkhPT10JiYoci5jaGlsZExhbmVzfD10KSxlPT09bilicmVhaztlPWUucmV0dXJufX1mdW5jdGlvbiBhbihlLHQpe2lsPWUsTm89dG49bnVsbCxlPWUuZGVwZW5kZW5jaWVzLGUhPT1udWxsJiZlLmZpcnN0Q29udGV4dCE9PW51bGwmJihlLmxhbmVzJnQmJih4ZT0hMCksZS5maXJzdENvbnRleHQ9bnVsbCl9ZnVuY3Rpb24gSWUoZSl7dmFyIHQ9ZS5fY3VycmVudFZhbHVlO2lmKE5vIT09ZSlpZihlPXtjb250ZXh0OmUsbWVtb2l6ZWRWYWx1ZTp0LG5leHQ6bnVsbH0sdG49PT1udWxsKXtpZihpbD09PW51bGwpdGhyb3cgRXJyb3IoeCgzMDgpKTt0bj1lLGlsLmRlcGVuZGVuY2llcz17bGFuZXM6MCxmaXJzdENvbnRleHQ6ZX19ZWxzZSB0bj10bi5uZXh0PWU7cmV0dXJuIHR9dmFyIE90PW51bGw7ZnVuY3Rpb24gX28oZSl7T3Q9PT1udWxsP090PVtlXTpPdC5wdXNoKGUpfWZ1bmN0aW9uIGphKGUsdCxuLHIpe3ZhciBsPXQuaW50ZXJsZWF2ZWQ7cmV0dXJuIGw9PT1udWxsPyhuLm5leHQ9bixfbyh0KSk6KG4ubmV4dD1sLm5leHQsbC5uZXh0PW4pLHQuaW50ZXJsZWF2ZWQ9bixudChlLHIpfWZ1bmN0aW9uIG50KGUsdCl7ZS5sYW5lc3w9dDt2YXIgbj1lLmFsdGVybmF0ZTtmb3IobiE9PW51bGwmJihuLmxhbmVzfD10KSxuPWUsZT1lLnJldHVybjtlIT09bnVsbDspZS5jaGlsZExhbmVzfD10LG49ZS5hbHRlcm5hdGUsbiE9PW51bGwmJihuLmNoaWxkTGFuZXN8PXQpLG49ZSxlPWUucmV0dXJuO3JldHVybiBuLnRhZz09PTM/bi5zdGF0ZU5vZGU6bnVsbH12YXIgYXQ9ITE7ZnVuY3Rpb24gUG8oZSl7ZS51cGRhdGVRdWV1ZT17YmFzZVN0YXRlOmUubWVtb2l6ZWRTdGF0ZSxmaXJzdEJhc2VVcGRhdGU6bnVsbCxsYXN0QmFzZVVwZGF0ZTpudWxsLHNoYXJlZDp7cGVuZGluZzpudWxsLGludGVybGVhdmVkOm51bGwsbGFuZXM6MH0sZWZmZWN0czpudWxsfX1mdW5jdGlvbiBOYShlLHQpe2U9ZS51cGRhdGVRdWV1ZSx0LnVwZGF0ZVF1ZXVlPT09ZSYmKHQudXBkYXRlUXVldWU9e2Jhc2VTdGF0ZTplLmJhc2VTdGF0ZSxmaXJzdEJhc2VVcGRhdGU6ZS5maXJzdEJhc2VVcGRhdGUsbGFzdEJhc2VVcGRhdGU6ZS5sYXN0QmFzZVVwZGF0ZSxzaGFyZWQ6ZS5zaGFyZWQsZWZmZWN0czplLmVmZmVjdHN9KX1mdW5jdGlvbiBiZShlLHQpe3JldHVybntldmVudFRpbWU6ZSxsYW5lOnQsdGFnOjAscGF5bG9hZDpudWxsLGNhbGxiYWNrOm51bGwsbmV4dDpudWxsfX1mdW5jdGlvbiBndChlLHQsbil7dmFyIHI9ZS51cGRhdGVRdWV1ZTtpZihyPT09bnVsbClyZXR1cm4gbnVsbDtpZihyPXIuc2hhcmVkLEYmMil7dmFyIGw9ci5wZW5kaW5nO3JldHVybiBsPT09bnVsbD90Lm5leHQ9dDoodC5uZXh0PWwubmV4dCxsLm5leHQ9dCksci5wZW5kaW5nPXQsbnQoZSxuKX1yZXR1cm4gbD1yLmludGVybGVhdmVkLGw9PT1udWxsPyh0Lm5leHQ9dCxfbyhyKSk6KHQubmV4dD1sLm5leHQsbC5uZXh0PXQpLHIuaW50ZXJsZWF2ZWQ9dCxudChlLG4pfWZ1bmN0aW9uIEZyKGUsdCxuKXtpZih0PXQudXBkYXRlUXVldWUsdCE9PW51bGwmJih0PXQuc2hhcmVkLChuJjQxOTQyNDApIT09MCkpe3ZhciByPXQubGFuZXM7ciY9ZS5wZW5kaW5nTGFuZXMsbnw9cix0LmxhbmVzPW4scG8oZSxuKX19ZnVuY3Rpb24gTXMoZSx0KXt2YXIgbj1lLnVwZGF0ZVF1ZXVlLHI9ZS5hbHRlcm5hdGU7aWYociE9PW51bGwmJihyPXIudXBkYXRlUXVldWUsbj09PXIpKXt2YXIgbD1udWxsLGk9bnVsbDtpZihuPW4uZmlyc3RCYXNlVXBkYXRlLG4hPT1udWxsKXtkb3t2YXIgbz17ZXZlbnRUaW1lOm4uZXZlbnRUaW1lLGxhbmU6bi5sYW5lLHRhZzpuLnRhZyxwYXlsb2FkOm4ucGF5bG9hZCxjYWxsYmFjazpuLmNhbGxiYWNrLG5leHQ6bnVsbH07aT09PW51bGw/bD1pPW86aT1pLm5leHQ9byxuPW4ubmV4dH13aGlsZShuIT09bnVsbCk7aT09PW51bGw/bD1pPXQ6aT1pLm5leHQ9dH1lbHNlIGw9aT10O249e2Jhc2VTdGF0ZTpyLmJhc2VTdGF0ZSxmaXJzdEJhc2VVcGRhdGU6bCxsYXN0QmFzZVVwZGF0ZTppLHNoYXJlZDpyLnNoYXJlZCxlZmZlY3RzOnIuZWZmZWN0c30sZS51cGRhdGVRdWV1ZT1uO3JldHVybn1lPW4ubGFzdEJhc2VVcGRhdGUsZT09PW51bGw/bi5maXJzdEJhc2VVcGRhdGU9dDplLm5leHQ9dCxuLmxhc3RCYXNlVXBkYXRlPXR9ZnVuY3Rpb24gb2woZSx0LG4scil7dmFyIGw9ZS51cGRhdGVRdWV1ZTthdD0hMTt2YXIgaT1sLmZpcnN0QmFzZVVwZGF0ZSxvPWwubGFzdEJhc2VVcGRhdGUsdT1sLnNoYXJlZC5wZW5kaW5nO2lmKHUhPT1udWxsKXtsLnNoYXJlZC5wZW5kaW5nPW51bGw7dmFyIGE9dSxmPWEubmV4dDthLm5leHQ9bnVsbCxvPT09bnVsbD9pPWY6by5uZXh0PWYsbz1hO3ZhciBoPWUuYWx0ZXJuYXRlO2ghPT1udWxsJiYoaD1oLnVwZGF0ZVF1ZXVlLHU9aC5sYXN0QmFzZVVwZGF0ZSx1IT09byYmKHU9PT1udWxsP2guZmlyc3RCYXNlVXBkYXRlPWY6dS5uZXh0PWYsaC5sYXN0QmFzZVVwZGF0ZT1hKSl9aWYoaSE9PW51bGwpe3ZhciB5PWwuYmFzZVN0YXRlO289MCxoPWY9YT1udWxsLHU9aTtkb3t2YXIgdj11LmxhbmUsdz11LmV2ZW50VGltZTtpZigociZ2KT09PXYpe2ghPT1udWxsJiYoaD1oLm5leHQ9e2V2ZW50VGltZTp3LGxhbmU6MCx0YWc6dS50YWcscGF5bG9hZDp1LnBheWxvYWQsY2FsbGJhY2s6dS5jYWxsYmFjayxuZXh0Om51bGx9KTtlOnt2YXIgUz1lLGs9dTtzd2l0Y2godj10LHc9bixrLnRhZyl7Y2FzZSAxOmlmKFM9ay5wYXlsb2FkLHR5cGVvZiBTPT0iZnVuY3Rpb24iKXt5PVMuY2FsbCh3LHksdik7YnJlYWsgZX15PVM7YnJlYWsgZTtjYXNlIDM6Uy5mbGFncz1TLmZsYWdzJi02NTUzN3wxMjg7Y2FzZSAwOmlmKFM9ay5wYXlsb2FkLHY9dHlwZW9mIFM9PSJmdW5jdGlvbiI/Uy5jYWxsKHcseSx2KTpTLHY9PW51bGwpYnJlYWsgZTt5PVooe30seSx2KTticmVhayBlO2Nhc2UgMjphdD0hMH19dS5jYWxsYmFjayE9PW51bGwmJnUubGFuZSE9PTAmJihlLmZsYWdzfD02NCx2PWwuZWZmZWN0cyx2PT09bnVsbD9sLmVmZmVjdHM9W3VdOnYucHVzaCh1KSl9ZWxzZSB3PXtldmVudFRpbWU6dyxsYW5lOnYsdGFnOnUudGFnLHBheWxvYWQ6dS5wYXlsb2FkLGNhbGxiYWNrOnUuY2FsbGJhY2ssbmV4dDpudWxsfSxoPT09bnVsbD8oZj1oPXcsYT15KTpoPWgubmV4dD13LG98PXY7aWYodT11Lm5leHQsdT09PW51bGwpe2lmKHU9bC5zaGFyZWQucGVuZGluZyx1PT09bnVsbClicmVhazt2PXUsdT12Lm5leHQsdi5uZXh0PW51bGwsbC5sYXN0QmFzZVVwZGF0ZT12LGwuc2hhcmVkLnBlbmRpbmc9bnVsbH19d2hpbGUoITApO2lmKGg9PT1udWxsJiYoYT15KSxsLmJhc2VTdGF0ZT1hLGwuZmlyc3RCYXNlVXBkYXRlPWYsbC5sYXN0QmFzZVVwZGF0ZT1oLHQ9bC5zaGFyZWQuaW50ZXJsZWF2ZWQsdCE9PW51bGwpe2w9dDtkbyBvfD1sLmxhbmUsbD1sLm5leHQ7d2hpbGUobCE9PXQpfWVsc2UgaT09PW51bGwmJihsLnNoYXJlZC5sYW5lcz0wKTtVdHw9byxlLmxhbmVzPW8sZS5tZW1vaXplZFN0YXRlPXl9fWZ1bmN0aW9uICRzKGUsdCxuKXtpZihlPXQuZWZmZWN0cyx0LmVmZmVjdHM9bnVsbCxlIT09bnVsbClmb3IodD0wO3Q8ZS5sZW5ndGg7dCsrKXt2YXIgcj1lW3RdLGw9ci5jYWxsYmFjaztpZihsIT09bnVsbCl7aWYoci5jYWxsYmFjaz1udWxsLHI9bix0eXBlb2YgbCE9ImZ1bmN0aW9uIil0aHJvdyBFcnJvcih4KDE5MSxsKSk7bC5jYWxsKHIpfX19dmFyIGZyPXt9LEdlPUV0KGZyKSxucj1FdChmcikscnI9RXQoZnIpO2Z1bmN0aW9uIEl0KGUpe2lmKGU9PT1mcil0aHJvdyBFcnJvcih4KDE3NCkpO3JldHVybiBlfWZ1bmN0aW9uIHpvKGUsdCl7c3dpdGNoKFYocnIsdCksVihucixlKSxWKEdlLGZyKSxlPXQubm9kZVR5cGUsZSl7Y2FzZSA5OmNhc2UgMTE6dD0odD10LmRvY3VtZW50RWxlbWVudCk/dC5uYW1lc3BhY2VVUkk6bWkobnVsbCwiIik7YnJlYWs7ZGVmYXVsdDplPWU9PT04P3QucGFyZW50Tm9kZTp0LHQ9ZS5uYW1lc3BhY2VVUkl8fG51bGwsZT1lLnRhZ05hbWUsdD1taSh0LGUpfUsoR2UpLFYoR2UsdCl9ZnVuY3Rpb24gbW4oKXtLKEdlKSxLKG5yKSxLKHJyKX1mdW5jdGlvbiBFYShlKXtJdChyci5jdXJyZW50KTt2YXIgdD1JdChHZS5jdXJyZW50KSxuPW1pKHQsZS50eXBlKTt0IT09biYmKFYobnIsZSksVihHZSxuKSl9ZnVuY3Rpb24gVG8oZSl7bnIuY3VycmVudD09PWUmJihLKEdlKSxLKG5yKSl9dmFyIFk9RXQoMCk7ZnVuY3Rpb24gc2woZSl7Zm9yKHZhciB0PWU7dCE9PW51bGw7KXtpZih0LnRhZz09PTEzKXt2YXIgbj10Lm1lbW9pemVkU3RhdGU7aWYobiE9PW51bGwmJihuPW4uZGVoeWRyYXRlZCxuPT09bnVsbHx8bi5kYXRhPT09IiQ/Inx8bi5kYXRhPT09IiQhIikpcmV0dXJuIHR9ZWxzZSBpZih0LnRhZz09PTE5JiZ0Lm1lbW9pemVkUHJvcHMucmV2ZWFsT3JkZXIhPT12b2lkIDApe2lmKHQuZmxhZ3MmMTI4KXJldHVybiB0fWVsc2UgaWYodC5jaGlsZCE9PW51bGwpe3QuY2hpbGQucmV0dXJuPXQsdD10LmNoaWxkO2NvbnRpbnVlfWlmKHQ9PT1lKWJyZWFrO2Zvcig7dC5zaWJsaW5nPT09bnVsbDspe2lmKHQucmV0dXJuPT09bnVsbHx8dC5yZXR1cm49PT1lKXJldHVybiBudWxsO3Q9dC5yZXR1cm59dC5zaWJsaW5nLnJldHVybj10LnJldHVybix0PXQuc2libGluZ31yZXR1cm4gbnVsbH12YXIgSmw9W107ZnVuY3Rpb24gTG8oKXtmb3IodmFyIGU9MDtlPEpsLmxlbmd0aDtlKyspSmxbZV0uX3dvcmtJblByb2dyZXNzVmVyc2lvblByaW1hcnk9bnVsbDtKbC5sZW5ndGg9MH12YXIgQXI9bHQuUmVhY3RDdXJyZW50RGlzcGF0Y2hlcixxbD1sdC5SZWFjdEN1cnJlbnRCYXRjaENvbmZpZyxBdD0wLFg9bnVsbCxuZT1udWxsLGxlPW51bGwsdWw9ITEsQm49ITEsbHI9MCx3Zj0wO2Z1bmN0aW9uIGNlKCl7dGhyb3cgRXJyb3IoeCgzMjEpKX1mdW5jdGlvbiBSbyhlLHQpe2lmKHQ9PT1udWxsKXJldHVybiExO2Zvcih2YXIgbj0wO248dC5sZW5ndGgmJm48ZS5sZW5ndGg7bisrKWlmKCFWZShlW25dLHRbbl0pKXJldHVybiExO3JldHVybiEwfWZ1bmN0aW9uIE9vKGUsdCxuLHIsbCxpKXtpZihBdD1pLFg9dCx0Lm1lbW9pemVkU3RhdGU9bnVsbCx0LnVwZGF0ZVF1ZXVlPW51bGwsdC5sYW5lcz0wLEFyLmN1cnJlbnQ9ZT09PW51bGx8fGUubWVtb2l6ZWRTdGF0ZT09PW51bGw/amY6TmYsZT1uKHIsbCksQm4pe2k9MDtkb3tpZihCbj0hMSxscj0wLDI1PD1pKXRocm93IEVycm9yKHgoMzAxKSk7aSs9MSxsZT1uZT1udWxsLHQudXBkYXRlUXVldWU9bnVsbCxBci5jdXJyZW50PUVmLGU9bihyLGwpfXdoaWxlKEJuKX1pZihBci5jdXJyZW50PWFsLHQ9bmUhPT1udWxsJiZuZS5uZXh0IT09bnVsbCxBdD0wLGxlPW5lPVg9bnVsbCx1bD0hMSx0KXRocm93IEVycm9yKHgoMzAwKSk7cmV0dXJuIGV9ZnVuY3Rpb24gSW8oKXt2YXIgZT1sciE9PTA7cmV0dXJuIGxyPTAsZX1mdW5jdGlvbiBXZSgpe3ZhciBlPXttZW1vaXplZFN0YXRlOm51bGwsYmFzZVN0YXRlOm51bGwsYmFzZVF1ZXVlOm51bGwscXVldWU6bnVsbCxuZXh0Om51bGx9O3JldHVybiBsZT09PW51bGw/WC5tZW1vaXplZFN0YXRlPWxlPWU6bGU9bGUubmV4dD1lLGxlfWZ1bmN0aW9uIERlKCl7aWYobmU9PT1udWxsKXt2YXIgZT1YLmFsdGVybmF0ZTtlPWUhPT1udWxsP2UubWVtb2l6ZWRTdGF0ZTpudWxsfWVsc2UgZT1uZS5uZXh0O3ZhciB0PWxlPT09bnVsbD9YLm1lbW9pemVkU3RhdGU6bGUubmV4dDtpZih0IT09bnVsbClsZT10LG5lPWU7ZWxzZXtpZihlPT09bnVsbCl0aHJvdyBFcnJvcih4KDMxMCkpO25lPWUsZT17bWVtb2l6ZWRTdGF0ZTpuZS5tZW1vaXplZFN0YXRlLGJhc2VTdGF0ZTpuZS5iYXNlU3RhdGUsYmFzZVF1ZXVlOm5lLmJhc2VRdWV1ZSxxdWV1ZTpuZS5xdWV1ZSxuZXh0Om51bGx9LGxlPT09bnVsbD9YLm1lbW9pemVkU3RhdGU9bGU9ZTpsZT1sZS5uZXh0PWV9cmV0dXJuIGxlfWZ1bmN0aW9uIGlyKGUsdCl7cmV0dXJuIHR5cGVvZiB0PT0iZnVuY3Rpb24iP3QoZSk6dH1mdW5jdGlvbiBibChlKXt2YXIgdD1EZSgpLG49dC5xdWV1ZTtpZihuPT09bnVsbCl0aHJvdyBFcnJvcih4KDMxMSkpO24ubGFzdFJlbmRlcmVkUmVkdWNlcj1lO3ZhciByPW5lLGw9ci5iYXNlUXVldWUsaT1uLnBlbmRpbmc7aWYoaSE9PW51bGwpe2lmKGwhPT1udWxsKXt2YXIgbz1sLm5leHQ7bC5uZXh0PWkubmV4dCxpLm5leHQ9b31yLmJhc2VRdWV1ZT1sPWksbi5wZW5kaW5nPW51bGx9aWYobCE9PW51bGwpe2k9bC5uZXh0LHI9ci5iYXNlU3RhdGU7dmFyIHU9bz1udWxsLGE9bnVsbCxmPWk7ZG97dmFyIGg9Zi5sYW5lO2lmKChBdCZoKT09PWgpYSE9PW51bGwmJihhPWEubmV4dD17bGFuZTowLGFjdGlvbjpmLmFjdGlvbixoYXNFYWdlclN0YXRlOmYuaGFzRWFnZXJTdGF0ZSxlYWdlclN0YXRlOmYuZWFnZXJTdGF0ZSxuZXh0Om51bGx9KSxyPWYuaGFzRWFnZXJTdGF0ZT9mLmVhZ2VyU3RhdGU6ZShyLGYuYWN0aW9uKTtlbHNle3ZhciB5PXtsYW5lOmgsYWN0aW9uOmYuYWN0aW9uLGhhc0VhZ2VyU3RhdGU6Zi5oYXNFYWdlclN0YXRlLGVhZ2VyU3RhdGU6Zi5lYWdlclN0YXRlLG5leHQ6bnVsbH07YT09PW51bGw/KHU9YT15LG89cik6YT1hLm5leHQ9eSxYLmxhbmVzfD1oLFV0fD1ofWY9Zi5uZXh0fXdoaWxlKGYhPT1udWxsJiZmIT09aSk7YT09PW51bGw/bz1yOmEubmV4dD11LFZlKHIsdC5tZW1vaXplZFN0YXRlKXx8KHhlPSEwKSx0Lm1lbW9pemVkU3RhdGU9cix0LmJhc2VTdGF0ZT1vLHQuYmFzZVF1ZXVlPWEsbi5sYXN0UmVuZGVyZWRTdGF0ZT1yfWlmKGU9bi5pbnRlcmxlYXZlZCxlIT09bnVsbCl7bD1lO2RvIGk9bC5sYW5lLFgubGFuZXN8PWksVXR8PWksbD1sLm5leHQ7d2hpbGUobCE9PWUpfWVsc2UgbD09PW51bGwmJihuLmxhbmVzPTApO3JldHVyblt0Lm1lbW9pemVkU3RhdGUsbi5kaXNwYXRjaF19ZnVuY3Rpb24gZWkoZSl7dmFyIHQ9RGUoKSxuPXQucXVldWU7aWYobj09PW51bGwpdGhyb3cgRXJyb3IoeCgzMTEpKTtuLmxhc3RSZW5kZXJlZFJlZHVjZXI9ZTt2YXIgcj1uLmRpc3BhdGNoLGw9bi5wZW5kaW5nLGk9dC5tZW1vaXplZFN0YXRlO2lmKGwhPT1udWxsKXtuLnBlbmRpbmc9bnVsbDt2YXIgbz1sPWwubmV4dDtkbyBpPWUoaSxvLmFjdGlvbiksbz1vLm5leHQ7d2hpbGUobyE9PWwpO1ZlKGksdC5tZW1vaXplZFN0YXRlKXx8KHhlPSEwKSx0Lm1lbW9pemVkU3RhdGU9aSx0LmJhc2VRdWV1ZT09PW51bGwmJih0LmJhc2VTdGF0ZT1pKSxuLmxhc3RSZW5kZXJlZFN0YXRlPWl9cmV0dXJuW2kscl19ZnVuY3Rpb24gQ2EoKXt9ZnVuY3Rpb24gX2EoZSx0KXt2YXIgbj1YLHI9RGUoKSxsPXQoKSxpPSFWZShyLm1lbW9pemVkU3RhdGUsbCk7aWYoaSYmKHIubWVtb2l6ZWRTdGF0ZT1sLHhlPSEwKSxyPXIucXVldWUsRG8oVGEuYmluZChudWxsLG4scixlKSxbZV0pLHIuZ2V0U25hcHNob3QhPT10fHxpfHxsZSE9PW51bGwmJmxlLm1lbW9pemVkU3RhdGUudGFnJjEpe2lmKG4uZmxhZ3N8PTIwNDgsb3IoOSx6YS5iaW5kKG51bGwsbixyLGwsdCksdm9pZCAwLG51bGwpLGllPT09bnVsbCl0aHJvdyBFcnJvcih4KDM0OSkpO0F0JjMwfHxQYShuLHQsbCl9cmV0dXJuIGx9ZnVuY3Rpb24gUGEoZSx0LG4pe2UuZmxhZ3N8PTE2Mzg0LGU9e2dldFNuYXBzaG90OnQsdmFsdWU6bn0sdD1YLnVwZGF0ZVF1ZXVlLHQ9PT1udWxsPyh0PXtsYXN0RWZmZWN0Om51bGwsc3RvcmVzOm51bGx9LFgudXBkYXRlUXVldWU9dCx0LnN0b3Jlcz1bZV0pOihuPXQuc3RvcmVzLG49PT1udWxsP3Quc3RvcmVzPVtlXTpuLnB1c2goZSkpfWZ1bmN0aW9uIHphKGUsdCxuLHIpe3QudmFsdWU9bix0LmdldFNuYXBzaG90PXIsTGEodCkmJlJhKGUpfWZ1bmN0aW9uIFRhKGUsdCxuKXtyZXR1cm4gbihmdW5jdGlvbigpe0xhKHQpJiZSYShlKX0pfWZ1bmN0aW9uIExhKGUpe3ZhciB0PWUuZ2V0U25hcHNob3Q7ZT1lLnZhbHVlO3RyeXt2YXIgbj10KCk7cmV0dXJuIVZlKGUsbil9Y2F0Y2h7cmV0dXJuITB9fWZ1bmN0aW9uIFJhKGUpe3ZhciB0PW50KGUsMSk7dCE9PW51bGwmJkJlKHQsZSwxLC0xKX1mdW5jdGlvbiBGcyhlKXt2YXIgdD1XZSgpO3JldHVybiB0eXBlb2YgZT09ImZ1bmN0aW9uIiYmKGU9ZSgpKSx0Lm1lbW9pemVkU3RhdGU9dC5iYXNlU3RhdGU9ZSxlPXtwZW5kaW5nOm51bGwsaW50ZXJsZWF2ZWQ6bnVsbCxsYW5lczowLGRpc3BhdGNoOm51bGwsbGFzdFJlbmRlcmVkUmVkdWNlcjppcixsYXN0UmVuZGVyZWRTdGF0ZTplfSx0LnF1ZXVlPWUsZT1lLmRpc3BhdGNoPWtmLmJpbmQobnVsbCxYLGUpLFt0Lm1lbW9pemVkU3RhdGUsZV19ZnVuY3Rpb24gb3IoZSx0LG4scil7cmV0dXJuIGU9e3RhZzplLGNyZWF0ZTp0LGRlc3Ryb3k6bixkZXBzOnIsbmV4dDpudWxsfSx0PVgudXBkYXRlUXVldWUsdD09PW51bGw/KHQ9e2xhc3RFZmZlY3Q6bnVsbCxzdG9yZXM6bnVsbH0sWC51cGRhdGVRdWV1ZT10LHQubGFzdEVmZmVjdD1lLm5leHQ9ZSk6KG49dC5sYXN0RWZmZWN0LG49PT1udWxsP3QubGFzdEVmZmVjdD1lLm5leHQ9ZToocj1uLm5leHQsbi5uZXh0PWUsZS5uZXh0PXIsdC5sYXN0RWZmZWN0PWUpKSxlfWZ1bmN0aW9uIE9hKCl7cmV0dXJuIERlKCkubWVtb2l6ZWRTdGF0ZX1mdW5jdGlvbiBVcihlLHQsbixyKXt2YXIgbD1XZSgpO1guZmxhZ3N8PWUsbC5tZW1vaXplZFN0YXRlPW9yKDF8dCxuLHZvaWQgMCxyPT09dm9pZCAwP251bGw6cil9ZnVuY3Rpb24ga2woZSx0LG4scil7dmFyIGw9RGUoKTtyPXI9PT12b2lkIDA/bnVsbDpyO3ZhciBpPXZvaWQgMDtpZihuZSE9PW51bGwpe3ZhciBvPW5lLm1lbW9pemVkU3RhdGU7aWYoaT1vLmRlc3Ryb3ksciE9PW51bGwmJlJvKHIsby5kZXBzKSl7bC5tZW1vaXplZFN0YXRlPW9yKHQsbixpLHIpO3JldHVybn19WC5mbGFnc3w9ZSxsLm1lbW9pemVkU3RhdGU9b3IoMXx0LG4saSxyKX1mdW5jdGlvbiBBcyhlLHQpe3JldHVybiBVcig4MzkwNjU2LDgsZSx0KX1mdW5jdGlvbiBEbyhlLHQpe3JldHVybiBrbCgyMDQ4LDgsZSx0KX1mdW5jdGlvbiBJYShlLHQpe3JldHVybiBrbCg0LDIsZSx0KX1mdW5jdGlvbiBEYShlLHQpe3JldHVybiBrbCg0LDQsZSx0KX1mdW5jdGlvbiBNYShlLHQpe2lmKHR5cGVvZiB0PT0iZnVuY3Rpb24iKXJldHVybiBlPWUoKSx0KGUpLGZ1bmN0aW9uKCl7dChudWxsKX07aWYodCE9bnVsbClyZXR1cm4gZT1lKCksdC5jdXJyZW50PWUsZnVuY3Rpb24oKXt0LmN1cnJlbnQ9bnVsbH19ZnVuY3Rpb24gJGEoZSx0LG4pe3JldHVybiBuPW4hPW51bGw/bi5jb25jYXQoW2VdKTpudWxsLGtsKDQsNCxNYS5iaW5kKG51bGwsdCxlKSxuKX1mdW5jdGlvbiBNbygpe31mdW5jdGlvbiBGYShlLHQpe3ZhciBuPURlKCk7dD10PT09dm9pZCAwP251bGw6dDt2YXIgcj1uLm1lbW9pemVkU3RhdGU7cmV0dXJuIHIhPT1udWxsJiZ0IT09bnVsbCYmUm8odCxyWzFdKT9yWzBdOihuLm1lbW9pemVkU3RhdGU9W2UsdF0sZSl9ZnVuY3Rpb24gQWEoZSx0KXt2YXIgbj1EZSgpO3Q9dD09PXZvaWQgMD9udWxsOnQ7dmFyIHI9bi5tZW1vaXplZFN0YXRlO3JldHVybiByIT09bnVsbCYmdCE9PW51bGwmJlJvKHQsclsxXSk/clswXTooZT1lKCksbi5tZW1vaXplZFN0YXRlPVtlLHRdLGUpfWZ1bmN0aW9uIFVhKGUsdCxuKXtyZXR1cm4gQXQmMjE/KFZlKG4sdCl8fChuPUt1KCksWC5sYW5lc3w9bixVdHw9bixlLmJhc2VTdGF0ZT0hMCksdCk6KGUuYmFzZVN0YXRlJiYoZS5iYXNlU3RhdGU9ITEseGU9ITApLGUubWVtb2l6ZWRTdGF0ZT1uKX1mdW5jdGlvbiB4ZihlLHQpe3ZhciBuPUE7QT1uIT09MCYmND5uP246NCxlKCEwKTt2YXIgcj1xbC50cmFuc2l0aW9uO3FsLnRyYW5zaXRpb249e307dHJ5e2UoITEpLHQoKX1maW5hbGx5e0E9bixxbC50cmFuc2l0aW9uPXJ9fWZ1bmN0aW9uIEJhKCl7cmV0dXJuIERlKCkubWVtb2l6ZWRTdGF0ZX1mdW5jdGlvbiBTZihlLHQsbil7dmFyIHI9eHQoZSk7aWYobj17bGFuZTpyLGFjdGlvbjpuLGhhc0VhZ2VyU3RhdGU6ITEsZWFnZXJTdGF0ZTpudWxsLG5leHQ6bnVsbH0sVmEoZSkpSGEodCxuKTtlbHNlIGlmKG49amEoZSx0LG4sciksbiE9PW51bGwpe3ZhciBsPXZlKCk7QmUobixlLHIsbCksV2Eobix0LHIpfX1mdW5jdGlvbiBrZihlLHQsbil7dmFyIHI9eHQoZSksbD17bGFuZTpyLGFjdGlvbjpuLGhhc0VhZ2VyU3RhdGU6ITEsZWFnZXJTdGF0ZTpudWxsLG5leHQ6bnVsbH07aWYoVmEoZSkpSGEodCxsKTtlbHNle3ZhciBpPWUuYWx0ZXJuYXRlO2lmKGUubGFuZXM9PT0wJiYoaT09PW51bGx8fGkubGFuZXM9PT0wKSYmKGk9dC5sYXN0UmVuZGVyZWRSZWR1Y2VyLGkhPT1udWxsKSl0cnl7dmFyIG89dC5sYXN0UmVuZGVyZWRTdGF0ZSx1PWkobyxuKTtpZihsLmhhc0VhZ2VyU3RhdGU9ITAsbC5lYWdlclN0YXRlPXUsVmUodSxvKSl7dmFyIGE9dC5pbnRlcmxlYXZlZDthPT09bnVsbD8obC5uZXh0PWwsX28odCkpOihsLm5leHQ9YS5uZXh0LGEubmV4dD1sKSx0LmludGVybGVhdmVkPWw7cmV0dXJufX1jYXRjaHt9ZmluYWxseXt9bj1qYShlLHQsbCxyKSxuIT09bnVsbCYmKGw9dmUoKSxCZShuLGUscixsKSxXYShuLHQscikpfX1mdW5jdGlvbiBWYShlKXt2YXIgdD1lLmFsdGVybmF0ZTtyZXR1cm4gZT09PVh8fHQhPT1udWxsJiZ0PT09WH1mdW5jdGlvbiBIYShlLHQpe0JuPXVsPSEwO3ZhciBuPWUucGVuZGluZztuPT09bnVsbD90Lm5leHQ9dDoodC5uZXh0PW4ubmV4dCxuLm5leHQ9dCksZS5wZW5kaW5nPXR9ZnVuY3Rpb24gV2EoZSx0LG4pe2lmKG4mNDE5NDI0MCl7dmFyIHI9dC5sYW5lcztyJj1lLnBlbmRpbmdMYW5lcyxufD1yLHQubGFuZXM9bixwbyhlLG4pfX12YXIgYWw9e3JlYWRDb250ZXh0OkllLHVzZUNhbGxiYWNrOmNlLHVzZUNvbnRleHQ6Y2UsdXNlRWZmZWN0OmNlLHVzZUltcGVyYXRpdmVIYW5kbGU6Y2UsdXNlSW5zZXJ0aW9uRWZmZWN0OmNlLHVzZUxheW91dEVmZmVjdDpjZSx1c2VNZW1vOmNlLHVzZVJlZHVjZXI6Y2UsdXNlUmVmOmNlLHVzZVN0YXRlOmNlLHVzZURlYnVnVmFsdWU6Y2UsdXNlRGVmZXJyZWRWYWx1ZTpjZSx1c2VUcmFuc2l0aW9uOmNlLHVzZU11dGFibGVTb3VyY2U6Y2UsdXNlU3luY0V4dGVybmFsU3RvcmU6Y2UsdXNlSWQ6Y2UsdW5zdGFibGVfaXNOZXdSZWNvbmNpbGVyOiExfSxqZj17cmVhZENvbnRleHQ6SWUsdXNlQ2FsbGJhY2s6ZnVuY3Rpb24oZSx0KXtyZXR1cm4gV2UoKS5tZW1vaXplZFN0YXRlPVtlLHQ9PT12b2lkIDA/bnVsbDp0XSxlfSx1c2VDb250ZXh0OkllLHVzZUVmZmVjdDpBcyx1c2VJbXBlcmF0aXZlSGFuZGxlOmZ1bmN0aW9uKGUsdCxuKXtyZXR1cm4gbj1uIT1udWxsP24uY29uY2F0KFtlXSk6bnVsbCxVcig0MTk0MzA4LDQsTWEuYmluZChudWxsLHQsZSksbil9LHVzZUxheW91dEVmZmVjdDpmdW5jdGlvbihlLHQpe3JldHVybiBVcig0MTk0MzA4LDQsZSx0KX0sdXNlSW5zZXJ0aW9uRWZmZWN0OmZ1bmN0aW9uKGUsdCl7cmV0dXJuIFVyKDQsMixlLHQpfSx1c2VNZW1vOmZ1bmN0aW9uKGUsdCl7dmFyIG49V2UoKTtyZXR1cm4gdD10PT09dm9pZCAwP251bGw6dCxlPWUoKSxuLm1lbW9pemVkU3RhdGU9W2UsdF0sZX0sdXNlUmVkdWNlcjpmdW5jdGlvbihlLHQsbil7dmFyIHI9V2UoKTtyZXR1cm4gdD1uIT09dm9pZCAwP24odCk6dCxyLm1lbW9pemVkU3RhdGU9ci5iYXNlU3RhdGU9dCxlPXtwZW5kaW5nOm51bGwsaW50ZXJsZWF2ZWQ6bnVsbCxsYW5lczowLGRpc3BhdGNoOm51bGwsbGFzdFJlbmRlcmVkUmVkdWNlcjplLGxhc3RSZW5kZXJlZFN0YXRlOnR9LHIucXVldWU9ZSxlPWUuZGlzcGF0Y2g9U2YuYmluZChudWxsLFgsZSksW3IubWVtb2l6ZWRTdGF0ZSxlXX0sdXNlUmVmOmZ1bmN0aW9uKGUpe3ZhciB0PVdlKCk7cmV0dXJuIGU9e2N1cnJlbnQ6ZX0sdC5tZW1vaXplZFN0YXRlPWV9LHVzZVN0YXRlOkZzLHVzZURlYnVnVmFsdWU6TW8sdXNlRGVmZXJyZWRWYWx1ZTpmdW5jdGlvbihlKXtyZXR1cm4gV2UoKS5tZW1vaXplZFN0YXRlPWV9LHVzZVRyYW5zaXRpb246ZnVuY3Rpb24oKXt2YXIgZT1GcyghMSksdD1lWzBdO3JldHVybiBlPXhmLmJpbmQobnVsbCxlWzFdKSxXZSgpLm1lbW9pemVkU3RhdGU9ZSxbdCxlXX0sdXNlTXV0YWJsZVNvdXJjZTpmdW5jdGlvbigpe30sdXNlU3luY0V4dGVybmFsU3RvcmU6ZnVuY3Rpb24oZSx0LG4pe3ZhciByPVgsbD1XZSgpO2lmKFEpe2lmKG49PT12b2lkIDApdGhyb3cgRXJyb3IoeCg0MDcpKTtuPW4oKX1lbHNle2lmKG49dCgpLGllPT09bnVsbCl0aHJvdyBFcnJvcih4KDM0OSkpO0F0JjMwfHxQYShyLHQsbil9bC5tZW1vaXplZFN0YXRlPW47dmFyIGk9e3ZhbHVlOm4sZ2V0U25hcHNob3Q6dH07cmV0dXJuIGwucXVldWU9aSxBcyhUYS5iaW5kKG51bGwscixpLGUpLFtlXSksci5mbGFnc3w9MjA0OCxvcig5LHphLmJpbmQobnVsbCxyLGksbix0KSx2b2lkIDAsbnVsbCksbn0sdXNlSWQ6ZnVuY3Rpb24oKXt2YXIgZT1XZSgpLHQ9aWUuaWRlbnRpZmllclByZWZpeDtpZihRKXt2YXIgbj1xZSxyPUplO249KHImfigxPDwzMi1VZShyKS0xKSkudG9TdHJpbmcoMzIpK24sdD0iOiIrdCsiUiIrbixuPWxyKyssMDxuJiYodCs9IkgiK24udG9TdHJpbmcoMzIpKSx0Kz0iOiJ9ZWxzZSBuPXdmKyssdD0iOiIrdCsiciIrbi50b1N0cmluZygzMikrIjoiO3JldHVybiBlLm1lbW9pemVkU3RhdGU9dH0sdW5zdGFibGVfaXNOZXdSZWNvbmNpbGVyOiExfSxOZj17cmVhZENvbnRleHQ6SWUsdXNlQ2FsbGJhY2s6RmEsdXNlQ29udGV4dDpJZSx1c2VFZmZlY3Q6RG8sdXNlSW1wZXJhdGl2ZUhhbmRsZTokYSx1c2VJbnNlcnRpb25FZmZlY3Q6SWEsdXNlTGF5b3V0RWZmZWN0OkRhLHVzZU1lbW86QWEsdXNlUmVkdWNlcjpibCx1c2VSZWY6T2EsdXNlU3RhdGU6ZnVuY3Rpb24oKXtyZXR1cm4gYmwoaXIpfSx1c2VEZWJ1Z1ZhbHVlOk1vLHVzZURlZmVycmVkVmFsdWU6ZnVuY3Rpb24oZSl7dmFyIHQ9RGUoKTtyZXR1cm4gVWEodCxuZS5tZW1vaXplZFN0YXRlLGUpfSx1c2VUcmFuc2l0aW9uOmZ1bmN0aW9uKCl7dmFyIGU9YmwoaXIpWzBdLHQ9RGUoKS5tZW1vaXplZFN0YXRlO3JldHVybltlLHRdfSx1c2VNdXRhYmxlU291cmNlOkNhLHVzZVN5bmNFeHRlcm5hbFN0b3JlOl9hLHVzZUlkOkJhLHVuc3RhYmxlX2lzTmV3UmVjb25jaWxlcjohMX0sRWY9e3JlYWRDb250ZXh0OkllLHVzZUNhbGxiYWNrOkZhLHVzZUNvbnRleHQ6SWUsdXNlRWZmZWN0OkRvLHVzZUltcGVyYXRpdmVIYW5kbGU6JGEsdXNlSW5zZXJ0aW9uRWZmZWN0OklhLHVzZUxheW91dEVmZmVjdDpEYSx1c2VNZW1vOkFhLHVzZVJlZHVjZXI6ZWksdXNlUmVmOk9hLHVzZVN0YXRlOmZ1bmN0aW9uKCl7cmV0dXJuIGVpKGlyKX0sdXNlRGVidWdWYWx1ZTpNbyx1c2VEZWZlcnJlZFZhbHVlOmZ1bmN0aW9uKGUpe3ZhciB0PURlKCk7cmV0dXJuIG5lPT09bnVsbD90Lm1lbW9pemVkU3RhdGU9ZTpVYSh0LG5lLm1lbW9pemVkU3RhdGUsZSl9LHVzZVRyYW5zaXRpb246ZnVuY3Rpb24oKXt2YXIgZT1laShpcilbMF0sdD1EZSgpLm1lbW9pemVkU3RhdGU7cmV0dXJuW2UsdF19LHVzZU11dGFibGVTb3VyY2U6Q2EsdXNlU3luY0V4dGVybmFsU3RvcmU6X2EsdXNlSWQ6QmEsdW5zdGFibGVfaXNOZXdSZWNvbmNpbGVyOiExfTtmdW5jdGlvbiAkZShlLHQpe2lmKGUmJmUuZGVmYXVsdFByb3BzKXt0PVooe30sdCksZT1lLmRlZmF1bHRQcm9wcztmb3IodmFyIG4gaW4gZSl0W25dPT09dm9pZCAwJiYodFtuXT1lW25dKTtyZXR1cm4gdH1yZXR1cm4gdH1mdW5jdGlvbiBNaShlLHQsbixyKXt0PWUubWVtb2l6ZWRTdGF0ZSxuPW4ocix0KSxuPW49PW51bGw/dDpaKHt9LHQsbiksZS5tZW1vaXplZFN0YXRlPW4sZS5sYW5lcz09PTAmJihlLnVwZGF0ZVF1ZXVlLmJhc2VTdGF0ZT1uKX12YXIgamw9e2lzTW91bnRlZDpmdW5jdGlvbihlKXtyZXR1cm4oZT1lLl9yZWFjdEludGVybmFscyk/SHQoZSk9PT1lOiExfSxlbnF1ZXVlU2V0U3RhdGU6ZnVuY3Rpb24oZSx0LG4pe2U9ZS5fcmVhY3RJbnRlcm5hbHM7dmFyIHI9dmUoKSxsPXh0KGUpLGk9YmUocixsKTtpLnBheWxvYWQ9dCxuIT1udWxsJiYoaS5jYWxsYmFjaz1uKSx0PWd0KGUsaSxsKSx0IT09bnVsbCYmKEJlKHQsZSxsLHIpLEZyKHQsZSxsKSl9LGVucXVldWVSZXBsYWNlU3RhdGU6ZnVuY3Rpb24oZSx0LG4pe2U9ZS5fcmVhY3RJbnRlcm5hbHM7dmFyIHI9dmUoKSxsPXh0KGUpLGk9YmUocixsKTtpLnRhZz0xLGkucGF5bG9hZD10LG4hPW51bGwmJihpLmNhbGxiYWNrPW4pLHQ9Z3QoZSxpLGwpLHQhPT1udWxsJiYoQmUodCxlLGwsciksRnIodCxlLGwpKX0sZW5xdWV1ZUZvcmNlVXBkYXRlOmZ1bmN0aW9uKGUsdCl7ZT1lLl9yZWFjdEludGVybmFsczt2YXIgbj12ZSgpLHI9eHQoZSksbD1iZShuLHIpO2wudGFnPTIsdCE9bnVsbCYmKGwuY2FsbGJhY2s9dCksdD1ndChlLGwsciksdCE9PW51bGwmJihCZSh0LGUscixuKSxGcih0LGUscikpfX07ZnVuY3Rpb24gVXMoZSx0LG4scixsLGksbyl7cmV0dXJuIGU9ZS5zdGF0ZU5vZGUsdHlwZW9mIGUuc2hvdWxkQ29tcG9uZW50VXBkYXRlPT0iZnVuY3Rpb24iP2Uuc2hvdWxkQ29tcG9uZW50VXBkYXRlKHIsaSxvKTp0LnByb3RvdHlwZSYmdC5wcm90b3R5cGUuaXNQdXJlUmVhY3RDb21wb25lbnQ/IXFuKG4scil8fCFxbihsLGkpOiEwfWZ1bmN0aW9uIEthKGUsdCxuKXt2YXIgcj0hMSxsPWp0LGk9dC5jb250ZXh0VHlwZTtyZXR1cm4gdHlwZW9mIGk9PSJvYmplY3QiJiZpIT09bnVsbD9pPUllKGkpOihsPWtlKHQpPyR0OnBlLmN1cnJlbnQscj10LmNvbnRleHRUeXBlcyxpPShyPXIhPW51bGwpP2ZuKGUsbCk6anQpLHQ9bmV3IHQobixpKSxlLm1lbW9pemVkU3RhdGU9dC5zdGF0ZSE9PW51bGwmJnQuc3RhdGUhPT12b2lkIDA/dC5zdGF0ZTpudWxsLHQudXBkYXRlcj1qbCxlLnN0YXRlTm9kZT10LHQuX3JlYWN0SW50ZXJuYWxzPWUsciYmKGU9ZS5zdGF0ZU5vZGUsZS5fX3JlYWN0SW50ZXJuYWxNZW1vaXplZFVubWFza2VkQ2hpbGRDb250ZXh0PWwsZS5fX3JlYWN0SW50ZXJuYWxNZW1vaXplZE1hc2tlZENoaWxkQ29udGV4dD1pKSx0fWZ1bmN0aW9uIEJzKGUsdCxuLHIpe2U9dC5zdGF0ZSx0eXBlb2YgdC5jb21wb25lbnRXaWxsUmVjZWl2ZVByb3BzPT0iZnVuY3Rpb24iJiZ0LmNvbXBvbmVudFdpbGxSZWNlaXZlUHJvcHMobixyKSx0eXBlb2YgdC5VTlNBRkVfY29tcG9uZW50V2lsbFJlY2VpdmVQcm9wcz09ImZ1bmN0aW9uIiYmdC5VTlNBRkVfY29tcG9uZW50V2lsbFJlY2VpdmVQcm9wcyhuLHIpLHQuc3RhdGUhPT1lJiZqbC5lbnF1ZXVlUmVwbGFjZVN0YXRlKHQsdC5zdGF0ZSxudWxsKX1mdW5jdGlvbiAkaShlLHQsbixyKXt2YXIgbD1lLnN0YXRlTm9kZTtsLnByb3BzPW4sbC5zdGF0ZT1lLm1lbW9pemVkU3RhdGUsbC5yZWZzPXt9LFBvKGUpO3ZhciBpPXQuY29udGV4dFR5cGU7dHlwZW9mIGk9PSJvYmplY3QiJiZpIT09bnVsbD9sLmNvbnRleHQ9SWUoaSk6KGk9a2UodCk/JHQ6cGUuY3VycmVudCxsLmNvbnRleHQ9Zm4oZSxpKSksbC5zdGF0ZT1lLm1lbW9pemVkU3RhdGUsaT10LmdldERlcml2ZWRTdGF0ZUZyb21Qcm9wcyx0eXBlb2YgaT09ImZ1bmN0aW9uIiYmKE1pKGUsdCxpLG4pLGwuc3RhdGU9ZS5tZW1vaXplZFN0YXRlKSx0eXBlb2YgdC5nZXREZXJpdmVkU3RhdGVGcm9tUHJvcHM9PSJmdW5jdGlvbiJ8fHR5cGVvZiBsLmdldFNuYXBzaG90QmVmb3JlVXBkYXRlPT0iZnVuY3Rpb24ifHx0eXBlb2YgbC5VTlNBRkVfY29tcG9uZW50V2lsbE1vdW50IT0iZnVuY3Rpb24iJiZ0eXBlb2YgbC5jb21wb25lbnRXaWxsTW91bnQhPSJmdW5jdGlvbiJ8fCh0PWwuc3RhdGUsdHlwZW9mIGwuY29tcG9uZW50V2lsbE1vdW50PT0iZnVuY3Rpb24iJiZsLmNvbXBvbmVudFdpbGxNb3VudCgpLHR5cGVvZiBsLlVOU0FGRV9jb21wb25lbnRXaWxsTW91bnQ9PSJmdW5jdGlvbiImJmwuVU5TQUZFX2NvbXBvbmVudFdpbGxNb3VudCgpLHQhPT1sLnN0YXRlJiZqbC5lbnF1ZXVlUmVwbGFjZVN0YXRlKGwsbC5zdGF0ZSxudWxsKSxvbChlLG4sbCxyKSxsLnN0YXRlPWUubWVtb2l6ZWRTdGF0ZSksdHlwZW9mIGwuY29tcG9uZW50RGlkTW91bnQ9PSJmdW5jdGlvbiImJihlLmZsYWdzfD00MTk0MzA4KX1mdW5jdGlvbiB2bihlLHQpe3RyeXt2YXIgbj0iIixyPXQ7ZG8gbis9cWMocikscj1yLnJldHVybjt3aGlsZShyKTt2YXIgbD1ufWNhdGNoKGkpe2w9YApFcnJvciBnZW5lcmF0aW5nIHN0YWNrOiBgK2kubWVzc2FnZStgCmAraS5zdGFja31yZXR1cm57dmFsdWU6ZSxzb3VyY2U6dCxzdGFjazpsLGRpZ2VzdDpudWxsfX1mdW5jdGlvbiB0aShlLHQsbil7cmV0dXJue3ZhbHVlOmUsc291cmNlOm51bGwsc3RhY2s6bj8/bnVsbCxkaWdlc3Q6dD8/bnVsbH19ZnVuY3Rpb24gRmkoZSx0KXt0cnl7Y29uc29sZS5lcnJvcih0LnZhbHVlKX1jYXRjaChuKXtzZXRUaW1lb3V0KGZ1bmN0aW9uKCl7dGhyb3cgbn0pfX12YXIgQ2Y9dHlwZW9mIFdlYWtNYXA9PSJmdW5jdGlvbiI/V2Vha01hcDpNYXA7ZnVuY3Rpb24gUWEoZSx0LG4pe249YmUoLTEsbiksbi50YWc9MyxuLnBheWxvYWQ9e2VsZW1lbnQ6bnVsbH07dmFyIHI9dC52YWx1ZTtyZXR1cm4gbi5jYWxsYmFjaz1mdW5jdGlvbigpe2RsfHwoZGw9ITAsWWk9ciksRmkoZSx0KX0sbn1mdW5jdGlvbiBHYShlLHQsbil7bj1iZSgtMSxuKSxuLnRhZz0zO3ZhciByPWUudHlwZS5nZXREZXJpdmVkU3RhdGVGcm9tRXJyb3I7aWYodHlwZW9mIHI9PSJmdW5jdGlvbiIpe3ZhciBsPXQudmFsdWU7bi5wYXlsb2FkPWZ1bmN0aW9uKCl7cmV0dXJuIHIobCl9LG4uY2FsbGJhY2s9ZnVuY3Rpb24oKXtGaShlLHQpfX12YXIgaT1lLnN0YXRlTm9kZTtyZXR1cm4gaSE9PW51bGwmJnR5cGVvZiBpLmNvbXBvbmVudERpZENhdGNoPT0iZnVuY3Rpb24iJiYobi5jYWxsYmFjaz1mdW5jdGlvbigpe0ZpKGUsdCksdHlwZW9mIHIhPSJmdW5jdGlvbiImJih3dD09PW51bGw/d3Q9bmV3IFNldChbdGhpc10pOnd0LmFkZCh0aGlzKSk7dmFyIG89dC5zdGFjazt0aGlzLmNvbXBvbmVudERpZENhdGNoKHQudmFsdWUse2NvbXBvbmVudFN0YWNrOm8hPT1udWxsP286IiJ9KX0pLG59ZnVuY3Rpb24gVnMoZSx0LG4pe3ZhciByPWUucGluZ0NhY2hlO2lmKHI9PT1udWxsKXtyPWUucGluZ0NhY2hlPW5ldyBDZjt2YXIgbD1uZXcgU2V0O3Iuc2V0KHQsbCl9ZWxzZSBsPXIuZ2V0KHQpLGw9PT12b2lkIDAmJihsPW5ldyBTZXQsci5zZXQodCxsKSk7bC5oYXMobil8fChsLmFkZChuKSxlPVVmLmJpbmQobnVsbCxlLHQsbiksdC50aGVuKGUsZSkpfWZ1bmN0aW9uIEhzKGUpe2Rve3ZhciB0O2lmKCh0PWUudGFnPT09MTMpJiYodD1lLm1lbW9pemVkU3RhdGUsdD10IT09bnVsbD90LmRlaHlkcmF0ZWQhPT1udWxsOiEwKSx0KXJldHVybiBlO2U9ZS5yZXR1cm59d2hpbGUoZSE9PW51bGwpO3JldHVybiBudWxsfWZ1bmN0aW9uIFdzKGUsdCxuLHIsbCl7cmV0dXJuIGUubW9kZSYxPyhlLmZsYWdzfD02NTUzNixlLmxhbmVzPWwsZSk6KGU9PT10P2UuZmxhZ3N8PTY1NTM2OihlLmZsYWdzfD0xMjgsbi5mbGFnc3w9MTMxMDcyLG4uZmxhZ3MmPS01MjgwNSxuLnRhZz09PTEmJihuLmFsdGVybmF0ZT09PW51bGw/bi50YWc9MTc6KHQ9YmUoLTEsMSksdC50YWc9MixndChuLHQsMSkpKSxuLmxhbmVzfD0xKSxlKX12YXIgX2Y9bHQuUmVhY3RDdXJyZW50T3duZXIseGU9ITE7ZnVuY3Rpb24gbWUoZSx0LG4scil7dC5jaGlsZD1lPT09bnVsbD9rYSh0LG51bGwsbixyKTpobih0LGUuY2hpbGQsbixyKX1mdW5jdGlvbiBLcyhlLHQsbixyLGwpe249bi5yZW5kZXI7dmFyIGk9dC5yZWY7cmV0dXJuIGFuKHQsbCkscj1PbyhlLHQsbixyLGksbCksbj1JbygpLGUhPT1udWxsJiYheGU/KHQudXBkYXRlUXVldWU9ZS51cGRhdGVRdWV1ZSx0LmZsYWdzJj0tMjA1MyxlLmxhbmVzJj1+bCxydChlLHQsbCkpOihRJiZuJiZTbyh0KSx0LmZsYWdzfD0xLG1lKGUsdCxyLGwpLHQuY2hpbGQpfWZ1bmN0aW9uIFFzKGUsdCxuLHIsbCl7aWYoZT09PW51bGwpe3ZhciBpPW4udHlwZTtyZXR1cm4gdHlwZW9mIGk9PSJmdW5jdGlvbiImJiFXbyhpKSYmaS5kZWZhdWx0UHJvcHM9PT12b2lkIDAmJm4uY29tcGFyZT09PW51bGwmJm4uZGVmYXVsdFByb3BzPT09dm9pZCAwPyh0LnRhZz0xNSx0LnR5cGU9aSxZYShlLHQsaSxyLGwpKTooZT1XcihuLnR5cGUsbnVsbCxyLHQsdC5tb2RlLGwpLGUucmVmPXQucmVmLGUucmV0dXJuPXQsdC5jaGlsZD1lKX1pZihpPWUuY2hpbGQsIShlLmxhbmVzJmwpKXt2YXIgbz1pLm1lbW9pemVkUHJvcHM7aWYobj1uLmNvbXBhcmUsbj1uIT09bnVsbD9uOnFuLG4obyxyKSYmZS5yZWY9PT10LnJlZilyZXR1cm4gcnQoZSx0LGwpfXJldHVybiB0LmZsYWdzfD0xLGU9U3QoaSxyKSxlLnJlZj10LnJlZixlLnJldHVybj10LHQuY2hpbGQ9ZX1mdW5jdGlvbiBZYShlLHQsbixyLGwpe2lmKGUhPT1udWxsKXt2YXIgaT1lLm1lbW9pemVkUHJvcHM7aWYocW4oaSxyKSYmZS5yZWY9PT10LnJlZilpZih4ZT0hMSx0LnBlbmRpbmdQcm9wcz1yPWksKGUubGFuZXMmbCkhPT0wKWUuZmxhZ3MmMTMxMDcyJiYoeGU9ITApO2Vsc2UgcmV0dXJuIHQubGFuZXM9ZS5sYW5lcyxydChlLHQsbCl9cmV0dXJuIEFpKGUsdCxuLHIsbCl9ZnVuY3Rpb24gWGEoZSx0LG4pe3ZhciByPXQucGVuZGluZ1Byb3BzLGw9ci5jaGlsZHJlbixpPWUhPT1udWxsP2UubWVtb2l6ZWRTdGF0ZTpudWxsO2lmKHIubW9kZT09PSJoaWRkZW4iKWlmKCEodC5tb2RlJjEpKXQubWVtb2l6ZWRTdGF0ZT17YmFzZUxhbmVzOjAsY2FjaGVQb29sOm51bGwsdHJhbnNpdGlvbnM6bnVsbH0sVihybixOZSksTmV8PW47ZWxzZXtpZighKG4mMTA3Mzc0MTgyNCkpcmV0dXJuIGU9aSE9PW51bGw/aS5iYXNlTGFuZXN8bjpuLHQubGFuZXM9dC5jaGlsZExhbmVzPTEwNzM3NDE4MjQsdC5tZW1vaXplZFN0YXRlPXtiYXNlTGFuZXM6ZSxjYWNoZVBvb2w6bnVsbCx0cmFuc2l0aW9uczpudWxsfSx0LnVwZGF0ZVF1ZXVlPW51bGwsVihybixOZSksTmV8PWUsbnVsbDt0Lm1lbW9pemVkU3RhdGU9e2Jhc2VMYW5lczowLGNhY2hlUG9vbDpudWxsLHRyYW5zaXRpb25zOm51bGx9LHI9aSE9PW51bGw/aS5iYXNlTGFuZXM6bixWKHJuLE5lKSxOZXw9cn1lbHNlIGkhPT1udWxsPyhyPWkuYmFzZUxhbmVzfG4sdC5tZW1vaXplZFN0YXRlPW51bGwpOnI9bixWKHJuLE5lKSxOZXw9cjtyZXR1cm4gbWUoZSx0LGwsbiksdC5jaGlsZH1mdW5jdGlvbiBaYShlLHQpe3ZhciBuPXQucmVmOyhlPT09bnVsbCYmbiE9PW51bGx8fGUhPT1udWxsJiZlLnJlZiE9PW4pJiYodC5mbGFnc3w9NTEyLHQuZmxhZ3N8PTIwOTcxNTIpfWZ1bmN0aW9uIEFpKGUsdCxuLHIsbCl7dmFyIGk9a2Uobik/JHQ6cGUuY3VycmVudDtyZXR1cm4gaT1mbih0LGkpLGFuKHQsbCksbj1PbyhlLHQsbixyLGksbCkscj1JbygpLGUhPT1udWxsJiYheGU/KHQudXBkYXRlUXVldWU9ZS51cGRhdGVRdWV1ZSx0LmZsYWdzJj0tMjA1MyxlLmxhbmVzJj1+bCxydChlLHQsbCkpOihRJiZyJiZTbyh0KSx0LmZsYWdzfD0xLG1lKGUsdCxuLGwpLHQuY2hpbGQpfWZ1bmN0aW9uIEdzKGUsdCxuLHIsbCl7aWYoa2Uobikpe3ZhciBpPSEwO3RsKHQpfWVsc2UgaT0hMTtpZihhbih0LGwpLHQuc3RhdGVOb2RlPT09bnVsbClCcihlLHQpLEthKHQsbixyKSwkaSh0LG4scixsKSxyPSEwO2Vsc2UgaWYoZT09PW51bGwpe3ZhciBvPXQuc3RhdGVOb2RlLHU9dC5tZW1vaXplZFByb3BzO28ucHJvcHM9dTt2YXIgYT1vLmNvbnRleHQsZj1uLmNvbnRleHRUeXBlO3R5cGVvZiBmPT0ib2JqZWN0IiYmZiE9PW51bGw/Zj1JZShmKTooZj1rZShuKT8kdDpwZS5jdXJyZW50LGY9Zm4odCxmKSk7dmFyIGg9bi5nZXREZXJpdmVkU3RhdGVGcm9tUHJvcHMseT10eXBlb2YgaD09ImZ1bmN0aW9uInx8dHlwZW9mIG8uZ2V0U25hcHNob3RCZWZvcmVVcGRhdGU9PSJmdW5jdGlvbiI7eXx8dHlwZW9mIG8uVU5TQUZFX2NvbXBvbmVudFdpbGxSZWNlaXZlUHJvcHMhPSJmdW5jdGlvbiImJnR5cGVvZiBvLmNvbXBvbmVudFdpbGxSZWNlaXZlUHJvcHMhPSJmdW5jdGlvbiJ8fCh1IT09cnx8YSE9PWYpJiZCcyh0LG8scixmKSxhdD0hMTt2YXIgdj10Lm1lbW9pemVkU3RhdGU7by5zdGF0ZT12LG9sKHQscixvLGwpLGE9dC5tZW1vaXplZFN0YXRlLHUhPT1yfHx2IT09YXx8U2UuY3VycmVudHx8YXQ/KHR5cGVvZiBoPT0iZnVuY3Rpb24iJiYoTWkodCxuLGgsciksYT10Lm1lbW9pemVkU3RhdGUpLCh1PWF0fHxVcyh0LG4sdSxyLHYsYSxmKSk/KHl8fHR5cGVvZiBvLlVOU0FGRV9jb21wb25lbnRXaWxsTW91bnQhPSJmdW5jdGlvbiImJnR5cGVvZiBvLmNvbXBvbmVudFdpbGxNb3VudCE9ImZ1bmN0aW9uInx8KHR5cGVvZiBvLmNvbXBvbmVudFdpbGxNb3VudD09ImZ1bmN0aW9uIiYmby5jb21wb25lbnRXaWxsTW91bnQoKSx0eXBlb2Ygby5VTlNBRkVfY29tcG9uZW50V2lsbE1vdW50PT0iZnVuY3Rpb24iJiZvLlVOU0FGRV9jb21wb25lbnRXaWxsTW91bnQoKSksdHlwZW9mIG8uY29tcG9uZW50RGlkTW91bnQ9PSJmdW5jdGlvbiImJih0LmZsYWdzfD00MTk0MzA4KSk6KHR5cGVvZiBvLmNvbXBvbmVudERpZE1vdW50PT0iZnVuY3Rpb24iJiYodC5mbGFnc3w9NDE5NDMwOCksdC5tZW1vaXplZFByb3BzPXIsdC5tZW1vaXplZFN0YXRlPWEpLG8ucHJvcHM9cixvLnN0YXRlPWEsby5jb250ZXh0PWYscj11KToodHlwZW9mIG8uY29tcG9uZW50RGlkTW91bnQ9PSJmdW5jdGlvbiImJih0LmZsYWdzfD00MTk0MzA4KSxyPSExKX1lbHNle289dC5zdGF0ZU5vZGUsTmEoZSx0KSx1PXQubWVtb2l6ZWRQcm9wcyxmPXQudHlwZT09PXQuZWxlbWVudFR5cGU/dTokZSh0LnR5cGUsdSksby5wcm9wcz1mLHk9dC5wZW5kaW5nUHJvcHMsdj1vLmNvbnRleHQsYT1uLmNvbnRleHRUeXBlLHR5cGVvZiBhPT0ib2JqZWN0IiYmYSE9PW51bGw/YT1JZShhKTooYT1rZShuKT8kdDpwZS5jdXJyZW50LGE9Zm4odCxhKSk7dmFyIHc9bi5nZXREZXJpdmVkU3RhdGVGcm9tUHJvcHM7KGg9dHlwZW9mIHc9PSJmdW5jdGlvbiJ8fHR5cGVvZiBvLmdldFNuYXBzaG90QmVmb3JlVXBkYXRlPT0iZnVuY3Rpb24iKXx8dHlwZW9mIG8uVU5TQUZFX2NvbXBvbmVudFdpbGxSZWNlaXZlUHJvcHMhPSJmdW5jdGlvbiImJnR5cGVvZiBvLmNvbXBvbmVudFdpbGxSZWNlaXZlUHJvcHMhPSJmdW5jdGlvbiJ8fCh1IT09eXx8diE9PWEpJiZCcyh0LG8scixhKSxhdD0hMSx2PXQubWVtb2l6ZWRTdGF0ZSxvLnN0YXRlPXYsb2wodCxyLG8sbCk7dmFyIFM9dC5tZW1vaXplZFN0YXRlO3UhPT15fHx2IT09U3x8U2UuY3VycmVudHx8YXQ/KHR5cGVvZiB3PT0iZnVuY3Rpb24iJiYoTWkodCxuLHcsciksUz10Lm1lbW9pemVkU3RhdGUpLChmPWF0fHxVcyh0LG4sZixyLHYsUyxhKXx8ITEpPyhofHx0eXBlb2Ygby5VTlNBRkVfY29tcG9uZW50V2lsbFVwZGF0ZSE9ImZ1bmN0aW9uIiYmdHlwZW9mIG8uY29tcG9uZW50V2lsbFVwZGF0ZSE9ImZ1bmN0aW9uInx8KHR5cGVvZiBvLmNvbXBvbmVudFdpbGxVcGRhdGU9PSJmdW5jdGlvbiImJm8uY29tcG9uZW50V2lsbFVwZGF0ZShyLFMsYSksdHlwZW9mIG8uVU5TQUZFX2NvbXBvbmVudFdpbGxVcGRhdGU9PSJmdW5jdGlvbiImJm8uVU5TQUZFX2NvbXBvbmVudFdpbGxVcGRhdGUocixTLGEpKSx0eXBlb2Ygby5jb21wb25lbnREaWRVcGRhdGU9PSJmdW5jdGlvbiImJih0LmZsYWdzfD00KSx0eXBlb2Ygby5nZXRTbmFwc2hvdEJlZm9yZVVwZGF0ZT09ImZ1bmN0aW9uIiYmKHQuZmxhZ3N8PTEwMjQpKToodHlwZW9mIG8uY29tcG9uZW50RGlkVXBkYXRlIT0iZnVuY3Rpb24ifHx1PT09ZS5tZW1vaXplZFByb3BzJiZ2PT09ZS5tZW1vaXplZFN0YXRlfHwodC5mbGFnc3w9NCksdHlwZW9mIG8uZ2V0U25hcHNob3RCZWZvcmVVcGRhdGUhPSJmdW5jdGlvbiJ8fHU9PT1lLm1lbW9pemVkUHJvcHMmJnY9PT1lLm1lbW9pemVkU3RhdGV8fCh0LmZsYWdzfD0xMDI0KSx0Lm1lbW9pemVkUHJvcHM9cix0Lm1lbW9pemVkU3RhdGU9Uyksby5wcm9wcz1yLG8uc3RhdGU9UyxvLmNvbnRleHQ9YSxyPWYpOih0eXBlb2Ygby5jb21wb25lbnREaWRVcGRhdGUhPSJmdW5jdGlvbiJ8fHU9PT1lLm1lbW9pemVkUHJvcHMmJnY9PT1lLm1lbW9pemVkU3RhdGV8fCh0LmZsYWdzfD00KSx0eXBlb2Ygby5nZXRTbmFwc2hvdEJlZm9yZVVwZGF0ZSE9ImZ1bmN0aW9uInx8dT09PWUubWVtb2l6ZWRQcm9wcyYmdj09PWUubWVtb2l6ZWRTdGF0ZXx8KHQuZmxhZ3N8PTEwMjQpLHI9ITEpfXJldHVybiBVaShlLHQsbixyLGksbCl9ZnVuY3Rpb24gVWkoZSx0LG4scixsLGkpe1phKGUsdCk7dmFyIG89KHQuZmxhZ3MmMTI4KSE9PTA7aWYoIXImJiFvKXJldHVybiBsJiZScyh0LG4sITEpLHJ0KGUsdCxpKTtyPXQuc3RhdGVOb2RlLF9mLmN1cnJlbnQ9dDt2YXIgdT1vJiZ0eXBlb2Ygbi5nZXREZXJpdmVkU3RhdGVGcm9tRXJyb3IhPSJmdW5jdGlvbiI/bnVsbDpyLnJlbmRlcigpO3JldHVybiB0LmZsYWdzfD0xLGUhPT1udWxsJiZvPyh0LmNoaWxkPWhuKHQsZS5jaGlsZCxudWxsLGkpLHQuY2hpbGQ9aG4odCxudWxsLHUsaSkpOm1lKGUsdCx1LGkpLHQubWVtb2l6ZWRTdGF0ZT1yLnN0YXRlLGwmJlJzKHQsbiwhMCksdC5jaGlsZH1mdW5jdGlvbiBKYShlKXt2YXIgdD1lLnN0YXRlTm9kZTt0LnBlbmRpbmdDb250ZXh0P0xzKGUsdC5wZW5kaW5nQ29udGV4dCx0LnBlbmRpbmdDb250ZXh0IT09dC5jb250ZXh0KTp0LmNvbnRleHQmJkxzKGUsdC5jb250ZXh0LCExKSx6byhlLHQuY29udGFpbmVySW5mbyl9ZnVuY3Rpb24gWXMoZSx0LG4scixsKXtyZXR1cm4gcG4oKSxqbyhsKSx0LmZsYWdzfD0yNTYsbWUoZSx0LG4sciksdC5jaGlsZH12YXIgQmk9e2RlaHlkcmF0ZWQ6bnVsbCx0cmVlQ29udGV4dDpudWxsLHJldHJ5TGFuZTowfTtmdW5jdGlvbiBWaShlKXtyZXR1cm57YmFzZUxhbmVzOmUsY2FjaGVQb29sOm51bGwsdHJhbnNpdGlvbnM6bnVsbH19ZnVuY3Rpb24gcWEoZSx0LG4pe3ZhciByPXQucGVuZGluZ1Byb3BzLGw9WS5jdXJyZW50LGk9ITEsbz0odC5mbGFncyYxMjgpIT09MCx1O2lmKCh1PW8pfHwodT1lIT09bnVsbCYmZS5tZW1vaXplZFN0YXRlPT09bnVsbD8hMToobCYyKSE9PTApLHU/KGk9ITAsdC5mbGFncyY9LTEyOSk6KGU9PT1udWxsfHxlLm1lbW9pemVkU3RhdGUhPT1udWxsKSYmKGx8PTEpLFYoWSxsJjEpLGU9PT1udWxsKXJldHVybiBJaSh0KSxlPXQubWVtb2l6ZWRTdGF0ZSxlIT09bnVsbCYmKGU9ZS5kZWh5ZHJhdGVkLGUhPT1udWxsKT8odC5tb2RlJjE/ZS5kYXRhPT09IiQhIj90LmxhbmVzPTg6dC5sYW5lcz0xMDczNzQxODI0OnQubGFuZXM9MSxudWxsKToobz1yLmNoaWxkcmVuLGU9ci5mYWxsYmFjayxpPyhyPXQubW9kZSxpPXQuY2hpbGQsbz17bW9kZToiaGlkZGVuIixjaGlsZHJlbjpvfSwhKHImMSkmJmkhPT1udWxsPyhpLmNoaWxkTGFuZXM9MCxpLnBlbmRpbmdQcm9wcz1vKTppPUNsKG8sciwwLG51bGwpLGU9TXQoZSxyLG4sbnVsbCksaS5yZXR1cm49dCxlLnJldHVybj10LGkuc2libGluZz1lLHQuY2hpbGQ9aSx0LmNoaWxkLm1lbW9pemVkU3RhdGU9VmkobiksdC5tZW1vaXplZFN0YXRlPUJpLGUpOiRvKHQsbykpO2lmKGw9ZS5tZW1vaXplZFN0YXRlLGwhPT1udWxsJiYodT1sLmRlaHlkcmF0ZWQsdSE9PW51bGwpKXJldHVybiBQZihlLHQsbyxyLHUsbCxuKTtpZihpKXtpPXIuZmFsbGJhY2ssbz10Lm1vZGUsbD1lLmNoaWxkLHU9bC5zaWJsaW5nO3ZhciBhPXttb2RlOiJoaWRkZW4iLGNoaWxkcmVuOnIuY2hpbGRyZW59O3JldHVybiEobyYxKSYmdC5jaGlsZCE9PWw/KHI9dC5jaGlsZCxyLmNoaWxkTGFuZXM9MCxyLnBlbmRpbmdQcm9wcz1hLHQuZGVsZXRpb25zPW51bGwpOihyPVN0KGwsYSksci5zdWJ0cmVlRmxhZ3M9bC5zdWJ0cmVlRmxhZ3MmMTQ2ODAwNjQpLHUhPT1udWxsP2k9U3QodSxpKTooaT1NdChpLG8sbixudWxsKSxpLmZsYWdzfD0yKSxpLnJldHVybj10LHIucmV0dXJuPXQsci5zaWJsaW5nPWksdC5jaGlsZD1yLHI9aSxpPXQuY2hpbGQsbz1lLmNoaWxkLm1lbW9pemVkU3RhdGUsbz1vPT09bnVsbD9WaShuKTp7YmFzZUxhbmVzOm8uYmFzZUxhbmVzfG4sY2FjaGVQb29sOm51bGwsdHJhbnNpdGlvbnM6by50cmFuc2l0aW9uc30saS5tZW1vaXplZFN0YXRlPW8saS5jaGlsZExhbmVzPWUuY2hpbGRMYW5lcyZ+bix0Lm1lbW9pemVkU3RhdGU9Qmkscn1yZXR1cm4gaT1lLmNoaWxkLGU9aS5zaWJsaW5nLHI9U3QoaSx7bW9kZToidmlzaWJsZSIsY2hpbGRyZW46ci5jaGlsZHJlbn0pLCEodC5tb2RlJjEpJiYoci5sYW5lcz1uKSxyLnJldHVybj10LHIuc2libGluZz1udWxsLGUhPT1udWxsJiYobj10LmRlbGV0aW9ucyxuPT09bnVsbD8odC5kZWxldGlvbnM9W2VdLHQuZmxhZ3N8PTE2KTpuLnB1c2goZSkpLHQuY2hpbGQ9cix0Lm1lbW9pemVkU3RhdGU9bnVsbCxyfWZ1bmN0aW9uICRvKGUsdCl7cmV0dXJuIHQ9Q2woe21vZGU6InZpc2libGUiLGNoaWxkcmVuOnR9LGUubW9kZSwwLG51bGwpLHQucmV0dXJuPWUsZS5jaGlsZD10fWZ1bmN0aW9uIHpyKGUsdCxuLHIpe3JldHVybiByIT09bnVsbCYmam8ociksaG4odCxlLmNoaWxkLG51bGwsbiksZT0kbyh0LHQucGVuZGluZ1Byb3BzLmNoaWxkcmVuKSxlLmZsYWdzfD0yLHQubWVtb2l6ZWRTdGF0ZT1udWxsLGV9ZnVuY3Rpb24gUGYoZSx0LG4scixsLGksbyl7aWYobilyZXR1cm4gdC5mbGFncyYyNTY/KHQuZmxhZ3MmPS0yNTcscj10aShFcnJvcih4KDQyMikpKSx6cihlLHQsbyxyKSk6dC5tZW1vaXplZFN0YXRlIT09bnVsbD8odC5jaGlsZD1lLmNoaWxkLHQuZmxhZ3N8PTEyOCxudWxsKTooaT1yLmZhbGxiYWNrLGw9dC5tb2RlLHI9Q2woe21vZGU6InZpc2libGUiLGNoaWxkcmVuOnIuY2hpbGRyZW59LGwsMCxudWxsKSxpPU10KGksbCxvLG51bGwpLGkuZmxhZ3N8PTIsci5yZXR1cm49dCxpLnJldHVybj10LHIuc2libGluZz1pLHQuY2hpbGQ9cix0Lm1vZGUmMSYmaG4odCxlLmNoaWxkLG51bGwsbyksdC5jaGlsZC5tZW1vaXplZFN0YXRlPVZpKG8pLHQubWVtb2l6ZWRTdGF0ZT1CaSxpKTtpZighKHQubW9kZSYxKSlyZXR1cm4genIoZSx0LG8sbnVsbCk7aWYobC5kYXRhPT09IiQhIil7aWYocj1sLm5leHRTaWJsaW5nJiZsLm5leHRTaWJsaW5nLmRhdGFzZXQscil2YXIgdT1yLmRnc3Q7cmV0dXJuIHI9dSxpPUVycm9yKHgoNDE5KSkscj10aShpLHIsdm9pZCAwKSx6cihlLHQsbyxyKX1pZih1PShvJmUuY2hpbGRMYW5lcykhPT0wLHhlfHx1KXtpZihyPWllLHIhPT1udWxsKXtzd2l0Y2gobyYtbyl7Y2FzZSA0Omw9MjticmVhaztjYXNlIDE2Omw9ODticmVhaztjYXNlIDY0OmNhc2UgMTI4OmNhc2UgMjU2OmNhc2UgNTEyOmNhc2UgMTAyNDpjYXNlIDIwNDg6Y2FzZSA0MDk2OmNhc2UgODE5MjpjYXNlIDE2Mzg0OmNhc2UgMzI3Njg6Y2FzZSA2NTUzNjpjYXNlIDEzMTA3MjpjYXNlIDI2MjE0NDpjYXNlIDUyNDI4ODpjYXNlIDEwNDg1NzY6Y2FzZSAyMDk3MTUyOmNhc2UgNDE5NDMwNDpjYXNlIDgzODg2MDg6Y2FzZSAxNjc3NzIxNjpjYXNlIDMzNTU0NDMyOmNhc2UgNjcxMDg4NjQ6bD0zMjticmVhaztjYXNlIDUzNjg3MDkxMjpsPTI2ODQzNTQ1NjticmVhaztkZWZhdWx0Omw9MH1sPWwmKHIuc3VzcGVuZGVkTGFuZXN8byk/MDpsLGwhPT0wJiZsIT09aS5yZXRyeUxhbmUmJihpLnJldHJ5TGFuZT1sLG50KGUsbCksQmUocixlLGwsLTEpKX1yZXR1cm4gSG8oKSxyPXRpKEVycm9yKHgoNDIxKSkpLHpyKGUsdCxvLHIpfXJldHVybiBsLmRhdGE9PT0iJD8iPyh0LmZsYWdzfD0xMjgsdC5jaGlsZD1lLmNoaWxkLHQ9QmYuYmluZChudWxsLGUpLGwuX3JlYWN0UmV0cnk9dCxudWxsKTooZT1pLnRyZWVDb250ZXh0LEVlPXl0KGwubmV4dFNpYmxpbmcpLENlPXQsUT0hMCxBZT1udWxsLGUhPT1udWxsJiYoVGVbTGUrK109SmUsVGVbTGUrK109cWUsVGVbTGUrK109RnQsSmU9ZS5pZCxxZT1lLm92ZXJmbG93LEZ0PXQpLHQ9JG8odCxyLmNoaWxkcmVuKSx0LmZsYWdzfD00MDk2LHQpfWZ1bmN0aW9uIFhzKGUsdCxuKXtlLmxhbmVzfD10O3ZhciByPWUuYWx0ZXJuYXRlO3IhPT1udWxsJiYoci5sYW5lc3w9dCksRGkoZS5yZXR1cm4sdCxuKX1mdW5jdGlvbiBuaShlLHQsbixyLGwpe3ZhciBpPWUubWVtb2l6ZWRTdGF0ZTtpPT09bnVsbD9lLm1lbW9pemVkU3RhdGU9e2lzQmFja3dhcmRzOnQscmVuZGVyaW5nOm51bGwscmVuZGVyaW5nU3RhcnRUaW1lOjAsbGFzdDpyLHRhaWw6bix0YWlsTW9kZTpsfTooaS5pc0JhY2t3YXJkcz10LGkucmVuZGVyaW5nPW51bGwsaS5yZW5kZXJpbmdTdGFydFRpbWU9MCxpLmxhc3Q9cixpLnRhaWw9bixpLnRhaWxNb2RlPWwpfWZ1bmN0aW9uIGJhKGUsdCxuKXt2YXIgcj10LnBlbmRpbmdQcm9wcyxsPXIucmV2ZWFsT3JkZXIsaT1yLnRhaWw7aWYobWUoZSx0LHIuY2hpbGRyZW4sbikscj1ZLmN1cnJlbnQsciYyKXI9ciYxfDIsdC5mbGFnc3w9MTI4O2Vsc2V7aWYoZSE9PW51bGwmJmUuZmxhZ3MmMTI4KWU6Zm9yKGU9dC5jaGlsZDtlIT09bnVsbDspe2lmKGUudGFnPT09MTMpZS5tZW1vaXplZFN0YXRlIT09bnVsbCYmWHMoZSxuLHQpO2Vsc2UgaWYoZS50YWc9PT0xOSlYcyhlLG4sdCk7ZWxzZSBpZihlLmNoaWxkIT09bnVsbCl7ZS5jaGlsZC5yZXR1cm49ZSxlPWUuY2hpbGQ7Y29udGludWV9aWYoZT09PXQpYnJlYWsgZTtmb3IoO2Uuc2libGluZz09PW51bGw7KXtpZihlLnJldHVybj09PW51bGx8fGUucmV0dXJuPT09dClicmVhayBlO2U9ZS5yZXR1cm59ZS5zaWJsaW5nLnJldHVybj1lLnJldHVybixlPWUuc2libGluZ31yJj0xfWlmKFYoWSxyKSwhKHQubW9kZSYxKSl0Lm1lbW9pemVkU3RhdGU9bnVsbDtlbHNlIHN3aXRjaChsKXtjYXNlImZvcndhcmRzIjpmb3Iobj10LmNoaWxkLGw9bnVsbDtuIT09bnVsbDspZT1uLmFsdGVybmF0ZSxlIT09bnVsbCYmc2woZSk9PT1udWxsJiYobD1uKSxuPW4uc2libGluZztuPWwsbj09PW51bGw/KGw9dC5jaGlsZCx0LmNoaWxkPW51bGwpOihsPW4uc2libGluZyxuLnNpYmxpbmc9bnVsbCksbmkodCwhMSxsLG4saSk7YnJlYWs7Y2FzZSJiYWNrd2FyZHMiOmZvcihuPW51bGwsbD10LmNoaWxkLHQuY2hpbGQ9bnVsbDtsIT09bnVsbDspe2lmKGU9bC5hbHRlcm5hdGUsZSE9PW51bGwmJnNsKGUpPT09bnVsbCl7dC5jaGlsZD1sO2JyZWFrfWU9bC5zaWJsaW5nLGwuc2libGluZz1uLG49bCxsPWV9bmkodCwhMCxuLG51bGwsaSk7YnJlYWs7Y2FzZSJ0b2dldGhlciI6bmkodCwhMSxudWxsLG51bGwsdm9pZCAwKTticmVhaztkZWZhdWx0OnQubWVtb2l6ZWRTdGF0ZT1udWxsfXJldHVybiB0LmNoaWxkfWZ1bmN0aW9uIEJyKGUsdCl7ISh0Lm1vZGUmMSkmJmUhPT1udWxsJiYoZS5hbHRlcm5hdGU9bnVsbCx0LmFsdGVybmF0ZT1udWxsLHQuZmxhZ3N8PTIpfWZ1bmN0aW9uIHJ0KGUsdCxuKXtpZihlIT09bnVsbCYmKHQuZGVwZW5kZW5jaWVzPWUuZGVwZW5kZW5jaWVzKSxVdHw9dC5sYW5lcywhKG4mdC5jaGlsZExhbmVzKSlyZXR1cm4gbnVsbDtpZihlIT09bnVsbCYmdC5jaGlsZCE9PWUuY2hpbGQpdGhyb3cgRXJyb3IoeCgxNTMpKTtpZih0LmNoaWxkIT09bnVsbCl7Zm9yKGU9dC5jaGlsZCxuPVN0KGUsZS5wZW5kaW5nUHJvcHMpLHQuY2hpbGQ9bixuLnJldHVybj10O2Uuc2libGluZyE9PW51bGw7KWU9ZS5zaWJsaW5nLG49bi5zaWJsaW5nPVN0KGUsZS5wZW5kaW5nUHJvcHMpLG4ucmV0dXJuPXQ7bi5zaWJsaW5nPW51bGx9cmV0dXJuIHQuY2hpbGR9ZnVuY3Rpb24gemYoZSx0LG4pe3N3aXRjaCh0LnRhZyl7Y2FzZSAzOkphKHQpLHBuKCk7YnJlYWs7Y2FzZSA1OkVhKHQpO2JyZWFrO2Nhc2UgMTprZSh0LnR5cGUpJiZ0bCh0KTticmVhaztjYXNlIDQ6em8odCx0LnN0YXRlTm9kZS5jb250YWluZXJJbmZvKTticmVhaztjYXNlIDEwOnZhciByPXQudHlwZS5fY29udGV4dCxsPXQubWVtb2l6ZWRQcm9wcy52YWx1ZTtWKGxsLHIuX2N1cnJlbnRWYWx1ZSksci5fY3VycmVudFZhbHVlPWw7YnJlYWs7Y2FzZSAxMzppZihyPXQubWVtb2l6ZWRTdGF0ZSxyIT09bnVsbClyZXR1cm4gci5kZWh5ZHJhdGVkIT09bnVsbD8oVihZLFkuY3VycmVudCYxKSx0LmZsYWdzfD0xMjgsbnVsbCk6biZ0LmNoaWxkLmNoaWxkTGFuZXM/cWEoZSx0LG4pOihWKFksWS5jdXJyZW50JjEpLGU9cnQoZSx0LG4pLGUhPT1udWxsP2Uuc2libGluZzpudWxsKTtWKFksWS5jdXJyZW50JjEpO2JyZWFrO2Nhc2UgMTk6aWYocj0obiZ0LmNoaWxkTGFuZXMpIT09MCxlLmZsYWdzJjEyOCl7aWYocilyZXR1cm4gYmEoZSx0LG4pO3QuZmxhZ3N8PTEyOH1pZihsPXQubWVtb2l6ZWRTdGF0ZSxsIT09bnVsbCYmKGwucmVuZGVyaW5nPW51bGwsbC50YWlsPW51bGwsbC5sYXN0RWZmZWN0PW51bGwpLFYoWSxZLmN1cnJlbnQpLHIpYnJlYWs7cmV0dXJuIG51bGw7Y2FzZSAyMjpjYXNlIDIzOnJldHVybiB0LmxhbmVzPTAsWGEoZSx0LG4pfXJldHVybiBydChlLHQsbil9dmFyIGVjLEhpLHRjLG5jO2VjPWZ1bmN0aW9uKGUsdCl7Zm9yKHZhciBuPXQuY2hpbGQ7biE9PW51bGw7KXtpZihuLnRhZz09PTV8fG4udGFnPT09NillLmFwcGVuZENoaWxkKG4uc3RhdGVOb2RlKTtlbHNlIGlmKG4udGFnIT09NCYmbi5jaGlsZCE9PW51bGwpe24uY2hpbGQucmV0dXJuPW4sbj1uLmNoaWxkO2NvbnRpbnVlfWlmKG49PT10KWJyZWFrO2Zvcig7bi5zaWJsaW5nPT09bnVsbDspe2lmKG4ucmV0dXJuPT09bnVsbHx8bi5yZXR1cm49PT10KXJldHVybjtuPW4ucmV0dXJufW4uc2libGluZy5yZXR1cm49bi5yZXR1cm4sbj1uLnNpYmxpbmd9fTtIaT1mdW5jdGlvbigpe307dGM9ZnVuY3Rpb24oZSx0LG4scil7dmFyIGw9ZS5tZW1vaXplZFByb3BzO2lmKGwhPT1yKXtlPXQuc3RhdGVOb2RlLEl0KEdlLmN1cnJlbnQpO3ZhciBpPW51bGw7c3dpdGNoKG4pe2Nhc2UiaW5wdXQiOmw9ZGkoZSxsKSxyPWRpKGUsciksaT1bXTticmVhaztjYXNlInNlbGVjdCI6bD1aKHt9LGwse3ZhbHVlOnZvaWQgMH0pLHI9Wih7fSxyLHt2YWx1ZTp2b2lkIDB9KSxpPVtdO2JyZWFrO2Nhc2UidGV4dGFyZWEiOmw9aGkoZSxsKSxyPWhpKGUsciksaT1bXTticmVhaztkZWZhdWx0OnR5cGVvZiBsLm9uQ2xpY2shPSJmdW5jdGlvbiImJnR5cGVvZiByLm9uQ2xpY2s9PSJmdW5jdGlvbiImJihlLm9uY2xpY2s9YnIpfXZpKG4scik7dmFyIG87bj1udWxsO2ZvcihmIGluIGwpaWYoIXIuaGFzT3duUHJvcGVydHkoZikmJmwuaGFzT3duUHJvcGVydHkoZikmJmxbZl0hPW51bGwpaWYoZj09PSJzdHlsZSIpe3ZhciB1PWxbZl07Zm9yKG8gaW4gdSl1Lmhhc093blByb3BlcnR5KG8pJiYobnx8KG49e30pLG5bb109IiIpfWVsc2UgZiE9PSJkYW5nZXJvdXNseVNldElubmVySFRNTCImJmYhPT0iY2hpbGRyZW4iJiZmIT09InN1cHByZXNzQ29udGVudEVkaXRhYmxlV2FybmluZyImJmYhPT0ic3VwcHJlc3NIeWRyYXRpb25XYXJuaW5nIiYmZiE9PSJhdXRvRm9jdXMiJiYoS24uaGFzT3duUHJvcGVydHkoZik/aXx8KGk9W10pOihpPWl8fFtdKS5wdXNoKGYsbnVsbCkpO2ZvcihmIGluIHIpe3ZhciBhPXJbZl07aWYodT1sIT1udWxsP2xbZl06dm9pZCAwLHIuaGFzT3duUHJvcGVydHkoZikmJmEhPT11JiYoYSE9bnVsbHx8dSE9bnVsbCkpaWYoZj09PSJzdHlsZSIpaWYodSl7Zm9yKG8gaW4gdSkhdS5oYXNPd25Qcm9wZXJ0eShvKXx8YSYmYS5oYXNPd25Qcm9wZXJ0eShvKXx8KG58fChuPXt9KSxuW29dPSIiKTtmb3IobyBpbiBhKWEuaGFzT3duUHJvcGVydHkobykmJnVbb10hPT1hW29dJiYobnx8KG49e30pLG5bb109YVtvXSl9ZWxzZSBufHwoaXx8KGk9W10pLGkucHVzaChmLG4pKSxuPWE7ZWxzZSBmPT09ImRhbmdlcm91c2x5U2V0SW5uZXJIVE1MIj8oYT1hP2EuX19odG1sOnZvaWQgMCx1PXU/dS5fX2h0bWw6dm9pZCAwLGEhPW51bGwmJnUhPT1hJiYoaT1pfHxbXSkucHVzaChmLGEpKTpmPT09ImNoaWxkcmVuIj90eXBlb2YgYSE9InN0cmluZyImJnR5cGVvZiBhIT0ibnVtYmVyInx8KGk9aXx8W10pLnB1c2goZiwiIithKTpmIT09InN1cHByZXNzQ29udGVudEVkaXRhYmxlV2FybmluZyImJmYhPT0ic3VwcHJlc3NIeWRyYXRpb25XYXJuaW5nIiYmKEtuLmhhc093blByb3BlcnR5KGYpPyhhIT1udWxsJiZmPT09Im9uU2Nyb2xsIiYmVygic2Nyb2xsIixlKSxpfHx1PT09YXx8KGk9W10pKTooaT1pfHxbXSkucHVzaChmLGEpKX1uJiYoaT1pfHxbXSkucHVzaCgic3R5bGUiLG4pO3ZhciBmPWk7KHQudXBkYXRlUXVldWU9ZikmJih0LmZsYWdzfD00KX19O25jPWZ1bmN0aW9uKGUsdCxuLHIpe24hPT1yJiYodC5mbGFnc3w9NCl9O2Z1bmN0aW9uIHpuKGUsdCl7aWYoIVEpc3dpdGNoKGUudGFpbE1vZGUpe2Nhc2UiaGlkZGVuIjp0PWUudGFpbDtmb3IodmFyIG49bnVsbDt0IT09bnVsbDspdC5hbHRlcm5hdGUhPT1udWxsJiYobj10KSx0PXQuc2libGluZztuPT09bnVsbD9lLnRhaWw9bnVsbDpuLnNpYmxpbmc9bnVsbDticmVhaztjYXNlImNvbGxhcHNlZCI6bj1lLnRhaWw7Zm9yKHZhciByPW51bGw7biE9PW51bGw7KW4uYWx0ZXJuYXRlIT09bnVsbCYmKHI9biksbj1uLnNpYmxpbmc7cj09PW51bGw/dHx8ZS50YWlsPT09bnVsbD9lLnRhaWw9bnVsbDplLnRhaWwuc2libGluZz1udWxsOnIuc2libGluZz1udWxsfX1mdW5jdGlvbiBkZShlKXt2YXIgdD1lLmFsdGVybmF0ZSE9PW51bGwmJmUuYWx0ZXJuYXRlLmNoaWxkPT09ZS5jaGlsZCxuPTAscj0wO2lmKHQpZm9yKHZhciBsPWUuY2hpbGQ7bCE9PW51bGw7KW58PWwubGFuZXN8bC5jaGlsZExhbmVzLHJ8PWwuc3VidHJlZUZsYWdzJjE0NjgwMDY0LHJ8PWwuZmxhZ3MmMTQ2ODAwNjQsbC5yZXR1cm49ZSxsPWwuc2libGluZztlbHNlIGZvcihsPWUuY2hpbGQ7bCE9PW51bGw7KW58PWwubGFuZXN8bC5jaGlsZExhbmVzLHJ8PWwuc3VidHJlZUZsYWdzLHJ8PWwuZmxhZ3MsbC5yZXR1cm49ZSxsPWwuc2libGluZztyZXR1cm4gZS5zdWJ0cmVlRmxhZ3N8PXIsZS5jaGlsZExhbmVzPW4sdH1mdW5jdGlvbiBUZihlLHQsbil7dmFyIHI9dC5wZW5kaW5nUHJvcHM7c3dpdGNoKGtvKHQpLHQudGFnKXtjYXNlIDI6Y2FzZSAxNjpjYXNlIDE1OmNhc2UgMDpjYXNlIDExOmNhc2UgNzpjYXNlIDg6Y2FzZSAxMjpjYXNlIDk6Y2FzZSAxNDpyZXR1cm4gZGUodCksbnVsbDtjYXNlIDE6cmV0dXJuIGtlKHQudHlwZSkmJmVsKCksZGUodCksbnVsbDtjYXNlIDM6cmV0dXJuIHI9dC5zdGF0ZU5vZGUsbW4oKSxLKFNlKSxLKHBlKSxMbygpLHIucGVuZGluZ0NvbnRleHQmJihyLmNvbnRleHQ9ci5wZW5kaW5nQ29udGV4dCxyLnBlbmRpbmdDb250ZXh0PW51bGwpLChlPT09bnVsbHx8ZS5jaGlsZD09PW51bGwpJiYoX3IodCk/dC5mbGFnc3w9NDplPT09bnVsbHx8ZS5tZW1vaXplZFN0YXRlLmlzRGVoeWRyYXRlZCYmISh0LmZsYWdzJjI1Nil8fCh0LmZsYWdzfD0xMDI0LEFlIT09bnVsbCYmKEppKEFlKSxBZT1udWxsKSkpLEhpKGUsdCksZGUodCksbnVsbDtjYXNlIDU6VG8odCk7dmFyIGw9SXQocnIuY3VycmVudCk7aWYobj10LnR5cGUsZSE9PW51bGwmJnQuc3RhdGVOb2RlIT1udWxsKXRjKGUsdCxuLHIsbCksZS5yZWYhPT10LnJlZiYmKHQuZmxhZ3N8PTUxMix0LmZsYWdzfD0yMDk3MTUyKTtlbHNle2lmKCFyKXtpZih0LnN0YXRlTm9kZT09PW51bGwpdGhyb3cgRXJyb3IoeCgxNjYpKTtyZXR1cm4gZGUodCksbnVsbH1pZihlPUl0KEdlLmN1cnJlbnQpLF9yKHQpKXtyPXQuc3RhdGVOb2RlLG49dC50eXBlO3ZhciBpPXQubWVtb2l6ZWRQcm9wcztzd2l0Y2gocltLZV09dCxyW3RyXT1pLGU9KHQubW9kZSYxKSE9PTAsbil7Y2FzZSJkaWFsb2ciOlcoImNhbmNlbCIsciksVygiY2xvc2UiLHIpO2JyZWFrO2Nhc2UiaWZyYW1lIjpjYXNlIm9iamVjdCI6Y2FzZSJlbWJlZCI6VygibG9hZCIscik7YnJlYWs7Y2FzZSJ2aWRlbyI6Y2FzZSJhdWRpbyI6Zm9yKGw9MDtsPERuLmxlbmd0aDtsKyspVyhEbltsXSxyKTticmVhaztjYXNlInNvdXJjZSI6VygiZXJyb3IiLHIpO2JyZWFrO2Nhc2UiaW1nIjpjYXNlImltYWdlIjpjYXNlImxpbmsiOlcoImVycm9yIixyKSxXKCJsb2FkIixyKTticmVhaztjYXNlImRldGFpbHMiOlcoInRvZ2dsZSIscik7YnJlYWs7Y2FzZSJpbnB1dCI6bHMocixpKSxXKCJpbnZhbGlkIixyKTticmVhaztjYXNlInNlbGVjdCI6ci5fd3JhcHBlclN0YXRlPXt3YXNNdWx0aXBsZTohIWkubXVsdGlwbGV9LFcoImludmFsaWQiLHIpO2JyZWFrO2Nhc2UidGV4dGFyZWEiOm9zKHIsaSksVygiaW52YWxpZCIscil9dmkobixpKSxsPW51bGw7Zm9yKHZhciBvIGluIGkpaWYoaS5oYXNPd25Qcm9wZXJ0eShvKSl7dmFyIHU9aVtvXTtvPT09ImNoaWxkcmVuIj90eXBlb2YgdT09InN0cmluZyI/ci50ZXh0Q29udGVudCE9PXUmJihpLnN1cHByZXNzSHlkcmF0aW9uV2FybmluZyE9PSEwJiZDcihyLnRleHRDb250ZW50LHUsZSksbD1bImNoaWxkcmVuIix1XSk6dHlwZW9mIHU9PSJudW1iZXIiJiZyLnRleHRDb250ZW50IT09IiIrdSYmKGkuc3VwcHJlc3NIeWRyYXRpb25XYXJuaW5nIT09ITAmJkNyKHIudGV4dENvbnRlbnQsdSxlKSxsPVsiY2hpbGRyZW4iLCIiK3VdKTpLbi5oYXNPd25Qcm9wZXJ0eShvKSYmdSE9bnVsbCYmbz09PSJvblNjcm9sbCImJlcoInNjcm9sbCIscil9c3dpdGNoKG4pe2Nhc2UiaW5wdXQiOmdyKHIpLGlzKHIsaSwhMCk7YnJlYWs7Y2FzZSJ0ZXh0YXJlYSI6Z3Iociksc3Mocik7YnJlYWs7Y2FzZSJzZWxlY3QiOmNhc2Uib3B0aW9uIjpicmVhaztkZWZhdWx0OnR5cGVvZiBpLm9uQ2xpY2s9PSJmdW5jdGlvbiImJihyLm9uY2xpY2s9YnIpfXI9bCx0LnVwZGF0ZVF1ZXVlPXIsciE9PW51bGwmJih0LmZsYWdzfD00KX1lbHNle289bC5ub2RlVHlwZT09PTk/bDpsLm93bmVyRG9jdW1lbnQsZT09PSJodHRwOi8vd3d3LnczLm9yZy8xOTk5L3hodG1sIiYmKGU9VHUobikpLGU9PT0iaHR0cDovL3d3dy53My5vcmcvMTk5OS94aHRtbCI/bj09PSJzY3JpcHQiPyhlPW8uY3JlYXRlRWxlbWVudCgiZGl2IiksZS5pbm5lckhUTUw9IjxzY3JpcHQ+PFwvc2NyaXB0PiIsZT1lLnJlbW92ZUNoaWxkKGUuZmlyc3RDaGlsZCkpOnR5cGVvZiByLmlzPT0ic3RyaW5nIj9lPW8uY3JlYXRlRWxlbWVudChuLHtpczpyLmlzfSk6KGU9by5jcmVhdGVFbGVtZW50KG4pLG49PT0ic2VsZWN0IiYmKG89ZSxyLm11bHRpcGxlP28ubXVsdGlwbGU9ITA6ci5zaXplJiYoby5zaXplPXIuc2l6ZSkpKTplPW8uY3JlYXRlRWxlbWVudE5TKGUsbiksZVtLZV09dCxlW3RyXT1yLGVjKGUsdCwhMSwhMSksdC5zdGF0ZU5vZGU9ZTtlOntzd2l0Y2gobz15aShuLHIpLG4pe2Nhc2UiZGlhbG9nIjpXKCJjYW5jZWwiLGUpLFcoImNsb3NlIixlKSxsPXI7YnJlYWs7Y2FzZSJpZnJhbWUiOmNhc2Uib2JqZWN0IjpjYXNlImVtYmVkIjpXKCJsb2FkIixlKSxsPXI7YnJlYWs7Y2FzZSJ2aWRlbyI6Y2FzZSJhdWRpbyI6Zm9yKGw9MDtsPERuLmxlbmd0aDtsKyspVyhEbltsXSxlKTtsPXI7YnJlYWs7Y2FzZSJzb3VyY2UiOlcoImVycm9yIixlKSxsPXI7YnJlYWs7Y2FzZSJpbWciOmNhc2UiaW1hZ2UiOmNhc2UibGluayI6VygiZXJyb3IiLGUpLFcoImxvYWQiLGUpLGw9cjticmVhaztjYXNlImRldGFpbHMiOlcoInRvZ2dsZSIsZSksbD1yO2JyZWFrO2Nhc2UiaW5wdXQiOmxzKGUsciksbD1kaShlLHIpLFcoImludmFsaWQiLGUpO2JyZWFrO2Nhc2Uib3B0aW9uIjpsPXI7YnJlYWs7Y2FzZSJzZWxlY3QiOmUuX3dyYXBwZXJTdGF0ZT17d2FzTXVsdGlwbGU6ISFyLm11bHRpcGxlfSxsPVooe30scix7dmFsdWU6dm9pZCAwfSksVygiaW52YWxpZCIsZSk7YnJlYWs7Y2FzZSJ0ZXh0YXJlYSI6b3MoZSxyKSxsPWhpKGUsciksVygiaW52YWxpZCIsZSk7YnJlYWs7ZGVmYXVsdDpsPXJ9dmkobixsKSx1PWw7Zm9yKGkgaW4gdSlpZih1Lmhhc093blByb3BlcnR5KGkpKXt2YXIgYT11W2ldO2k9PT0ic3R5bGUiP091KGUsYSk6aT09PSJkYW5nZXJvdXNseVNldElubmVySFRNTCI/KGE9YT9hLl9faHRtbDp2b2lkIDAsYSE9bnVsbCYmTHUoZSxhKSk6aT09PSJjaGlsZHJlbiI/dHlwZW9mIGE9PSJzdHJpbmciPyhuIT09InRleHRhcmVhInx8YSE9PSIiKSYmUW4oZSxhKTp0eXBlb2YgYT09Im51bWJlciImJlFuKGUsIiIrYSk6aSE9PSJzdXBwcmVzc0NvbnRlbnRFZGl0YWJsZVdhcm5pbmciJiZpIT09InN1cHByZXNzSHlkcmF0aW9uV2FybmluZyImJmkhPT0iYXV0b0ZvY3VzIiYmKEtuLmhhc093blByb3BlcnR5KGkpP2EhPW51bGwmJmk9PT0ib25TY3JvbGwiJiZXKCJzY3JvbGwiLGUpOmEhPW51bGwmJm9vKGUsaSxhLG8pKX1zd2l0Y2gobil7Y2FzZSJpbnB1dCI6Z3IoZSksaXMoZSxyLCExKTticmVhaztjYXNlInRleHRhcmVhIjpncihlKSxzcyhlKTticmVhaztjYXNlIm9wdGlvbiI6ci52YWx1ZSE9bnVsbCYmZS5zZXRBdHRyaWJ1dGUoInZhbHVlIiwiIitrdChyLnZhbHVlKSk7YnJlYWs7Y2FzZSJzZWxlY3QiOmUubXVsdGlwbGU9ISFyLm11bHRpcGxlLGk9ci52YWx1ZSxpIT1udWxsP2xuKGUsISFyLm11bHRpcGxlLGksITEpOnIuZGVmYXVsdFZhbHVlIT1udWxsJiZsbihlLCEhci5tdWx0aXBsZSxyLmRlZmF1bHRWYWx1ZSwhMCk7YnJlYWs7ZGVmYXVsdDp0eXBlb2YgbC5vbkNsaWNrPT0iZnVuY3Rpb24iJiYoZS5vbmNsaWNrPWJyKX1zd2l0Y2gobil7Y2FzZSJidXR0b24iOmNhc2UiaW5wdXQiOmNhc2Uic2VsZWN0IjpjYXNlInRleHRhcmVhIjpyPSEhci5hdXRvRm9jdXM7YnJlYWsgZTtjYXNlImltZyI6cj0hMDticmVhayBlO2RlZmF1bHQ6cj0hMX19ciYmKHQuZmxhZ3N8PTQpfXQucmVmIT09bnVsbCYmKHQuZmxhZ3N8PTUxMix0LmZsYWdzfD0yMDk3MTUyKX1yZXR1cm4gZGUodCksbnVsbDtjYXNlIDY6aWYoZSYmdC5zdGF0ZU5vZGUhPW51bGwpbmMoZSx0LGUubWVtb2l6ZWRQcm9wcyxyKTtlbHNle2lmKHR5cGVvZiByIT0ic3RyaW5nIiYmdC5zdGF0ZU5vZGU9PT1udWxsKXRocm93IEVycm9yKHgoMTY2KSk7aWYobj1JdChyci5jdXJyZW50KSxJdChHZS5jdXJyZW50KSxfcih0KSl7aWYocj10LnN0YXRlTm9kZSxuPXQubWVtb2l6ZWRQcm9wcyxyW0tlXT10LChpPXIubm9kZVZhbHVlIT09bikmJihlPUNlLGUhPT1udWxsKSlzd2l0Y2goZS50YWcpe2Nhc2UgMzpDcihyLm5vZGVWYWx1ZSxuLChlLm1vZGUmMSkhPT0wKTticmVhaztjYXNlIDU6ZS5tZW1vaXplZFByb3BzLnN1cHByZXNzSHlkcmF0aW9uV2FybmluZyE9PSEwJiZDcihyLm5vZGVWYWx1ZSxuLChlLm1vZGUmMSkhPT0wKX1pJiYodC5mbGFnc3w9NCl9ZWxzZSByPShuLm5vZGVUeXBlPT09OT9uOm4ub3duZXJEb2N1bWVudCkuY3JlYXRlVGV4dE5vZGUocikscltLZV09dCx0LnN0YXRlTm9kZT1yfXJldHVybiBkZSh0KSxudWxsO2Nhc2UgMTM6aWYoSyhZKSxyPXQubWVtb2l6ZWRTdGF0ZSxlPT09bnVsbHx8ZS5tZW1vaXplZFN0YXRlIT09bnVsbCYmZS5tZW1vaXplZFN0YXRlLmRlaHlkcmF0ZWQhPT1udWxsKXtpZihRJiZFZSE9PW51bGwmJnQubW9kZSYxJiYhKHQuZmxhZ3MmMTI4KSl4YSgpLHBuKCksdC5mbGFnc3w9OTg1NjAsaT0hMTtlbHNlIGlmKGk9X3IodCksciE9PW51bGwmJnIuZGVoeWRyYXRlZCE9PW51bGwpe2lmKGU9PT1udWxsKXtpZighaSl0aHJvdyBFcnJvcih4KDMxOCkpO2lmKGk9dC5tZW1vaXplZFN0YXRlLGk9aSE9PW51bGw/aS5kZWh5ZHJhdGVkOm51bGwsIWkpdGhyb3cgRXJyb3IoeCgzMTcpKTtpW0tlXT10fWVsc2UgcG4oKSwhKHQuZmxhZ3MmMTI4KSYmKHQubWVtb2l6ZWRTdGF0ZT1udWxsKSx0LmZsYWdzfD00O2RlKHQpLGk9ITF9ZWxzZSBBZSE9PW51bGwmJihKaShBZSksQWU9bnVsbCksaT0hMDtpZighaSlyZXR1cm4gdC5mbGFncyY2NTUzNj90Om51bGx9cmV0dXJuIHQuZmxhZ3MmMTI4Pyh0LmxhbmVzPW4sdCk6KHI9ciE9PW51bGwsciE9PShlIT09bnVsbCYmZS5tZW1vaXplZFN0YXRlIT09bnVsbCkmJnImJih0LmNoaWxkLmZsYWdzfD04MTkyLHQubW9kZSYxJiYoZT09PW51bGx8fFkuY3VycmVudCYxP3JlPT09MCYmKHJlPTMpOkhvKCkpKSx0LnVwZGF0ZVF1ZXVlIT09bnVsbCYmKHQuZmxhZ3N8PTQpLGRlKHQpLG51bGwpO2Nhc2UgNDpyZXR1cm4gbW4oKSxIaShlLHQpLGU9PT1udWxsJiZibih0LnN0YXRlTm9kZS5jb250YWluZXJJbmZvKSxkZSh0KSxudWxsO2Nhc2UgMTA6cmV0dXJuIENvKHQudHlwZS5fY29udGV4dCksZGUodCksbnVsbDtjYXNlIDE3OnJldHVybiBrZSh0LnR5cGUpJiZlbCgpLGRlKHQpLG51bGw7Y2FzZSAxOTppZihLKFkpLGk9dC5tZW1vaXplZFN0YXRlLGk9PT1udWxsKXJldHVybiBkZSh0KSxudWxsO2lmKHI9KHQuZmxhZ3MmMTI4KSE9PTAsbz1pLnJlbmRlcmluZyxvPT09bnVsbClpZihyKXpuKGksITEpO2Vsc2V7aWYocmUhPT0wfHxlIT09bnVsbCYmZS5mbGFncyYxMjgpZm9yKGU9dC5jaGlsZDtlIT09bnVsbDspe2lmKG89c2woZSksbyE9PW51bGwpe2Zvcih0LmZsYWdzfD0xMjgsem4oaSwhMSkscj1vLnVwZGF0ZVF1ZXVlLHIhPT1udWxsJiYodC51cGRhdGVRdWV1ZT1yLHQuZmxhZ3N8PTQpLHQuc3VidHJlZUZsYWdzPTAscj1uLG49dC5jaGlsZDtuIT09bnVsbDspaT1uLGU9cixpLmZsYWdzJj0xNDY4MDA2NixvPWkuYWx0ZXJuYXRlLG89PT1udWxsPyhpLmNoaWxkTGFuZXM9MCxpLmxhbmVzPWUsaS5jaGlsZD1udWxsLGkuc3VidHJlZUZsYWdzPTAsaS5tZW1vaXplZFByb3BzPW51bGwsaS5tZW1vaXplZFN0YXRlPW51bGwsaS51cGRhdGVRdWV1ZT1udWxsLGkuZGVwZW5kZW5jaWVzPW51bGwsaS5zdGF0ZU5vZGU9bnVsbCk6KGkuY2hpbGRMYW5lcz1vLmNoaWxkTGFuZXMsaS5sYW5lcz1vLmxhbmVzLGkuY2hpbGQ9by5jaGlsZCxpLnN1YnRyZWVGbGFncz0wLGkuZGVsZXRpb25zPW51bGwsaS5tZW1vaXplZFByb3BzPW8ubWVtb2l6ZWRQcm9wcyxpLm1lbW9pemVkU3RhdGU9by5tZW1vaXplZFN0YXRlLGkudXBkYXRlUXVldWU9by51cGRhdGVRdWV1ZSxpLnR5cGU9by50eXBlLGU9by5kZXBlbmRlbmNpZXMsaS5kZXBlbmRlbmNpZXM9ZT09PW51bGw/bnVsbDp7bGFuZXM6ZS5sYW5lcyxmaXJzdENvbnRleHQ6ZS5maXJzdENvbnRleHR9KSxuPW4uc2libGluZztyZXR1cm4gVihZLFkuY3VycmVudCYxfDIpLHQuY2hpbGR9ZT1lLnNpYmxpbmd9aS50YWlsIT09bnVsbCYmYigpPnluJiYodC5mbGFnc3w9MTI4LHI9ITAsem4oaSwhMSksdC5sYW5lcz00MTk0MzA0KX1lbHNle2lmKCFyKWlmKGU9c2wobyksZSE9PW51bGwpe2lmKHQuZmxhZ3N8PTEyOCxyPSEwLG49ZS51cGRhdGVRdWV1ZSxuIT09bnVsbCYmKHQudXBkYXRlUXVldWU9bix0LmZsYWdzfD00KSx6bihpLCEwKSxpLnRhaWw9PT1udWxsJiZpLnRhaWxNb2RlPT09ImhpZGRlbiImJiFvLmFsdGVybmF0ZSYmIVEpcmV0dXJuIGRlKHQpLG51bGx9ZWxzZSAyKmIoKS1pLnJlbmRlcmluZ1N0YXJ0VGltZT55biYmbiE9PTEwNzM3NDE4MjQmJih0LmZsYWdzfD0xMjgscj0hMCx6bihpLCExKSx0LmxhbmVzPTQxOTQzMDQpO2kuaXNCYWNrd2FyZHM/KG8uc2libGluZz10LmNoaWxkLHQuY2hpbGQ9byk6KG49aS5sYXN0LG4hPT1udWxsP24uc2libGluZz1vOnQuY2hpbGQ9byxpLmxhc3Q9byl9cmV0dXJuIGkudGFpbCE9PW51bGw/KHQ9aS50YWlsLGkucmVuZGVyaW5nPXQsaS50YWlsPXQuc2libGluZyxpLnJlbmRlcmluZ1N0YXJ0VGltZT1iKCksdC5zaWJsaW5nPW51bGwsbj1ZLmN1cnJlbnQsVihZLHI/biYxfDI6biYxKSx0KTooZGUodCksbnVsbCk7Y2FzZSAyMjpjYXNlIDIzOnJldHVybiBWbygpLHI9dC5tZW1vaXplZFN0YXRlIT09bnVsbCxlIT09bnVsbCYmZS5tZW1vaXplZFN0YXRlIT09bnVsbCE9PXImJih0LmZsYWdzfD04MTkyKSxyJiZ0Lm1vZGUmMT9OZSYxMDczNzQxODI0JiYoZGUodCksdC5zdWJ0cmVlRmxhZ3MmNiYmKHQuZmxhZ3N8PTgxOTIpKTpkZSh0KSxudWxsO2Nhc2UgMjQ6cmV0dXJuIG51bGw7Y2FzZSAyNTpyZXR1cm4gbnVsbH10aHJvdyBFcnJvcih4KDE1Nix0LnRhZykpfWZ1bmN0aW9uIExmKGUsdCl7c3dpdGNoKGtvKHQpLHQudGFnKXtjYXNlIDE6cmV0dXJuIGtlKHQudHlwZSkmJmVsKCksZT10LmZsYWdzLGUmNjU1MzY/KHQuZmxhZ3M9ZSYtNjU1Mzd8MTI4LHQpOm51bGw7Y2FzZSAzOnJldHVybiBtbigpLEsoU2UpLEsocGUpLExvKCksZT10LmZsYWdzLGUmNjU1MzYmJiEoZSYxMjgpPyh0LmZsYWdzPWUmLTY1NTM3fDEyOCx0KTpudWxsO2Nhc2UgNTpyZXR1cm4gVG8odCksbnVsbDtjYXNlIDEzOmlmKEsoWSksZT10Lm1lbW9pemVkU3RhdGUsZSE9PW51bGwmJmUuZGVoeWRyYXRlZCE9PW51bGwpe2lmKHQuYWx0ZXJuYXRlPT09bnVsbCl0aHJvdyBFcnJvcih4KDM0MCkpO3BuKCl9cmV0dXJuIGU9dC5mbGFncyxlJjY1NTM2Pyh0LmZsYWdzPWUmLTY1NTM3fDEyOCx0KTpudWxsO2Nhc2UgMTk6cmV0dXJuIEsoWSksbnVsbDtjYXNlIDQ6cmV0dXJuIG1uKCksbnVsbDtjYXNlIDEwOnJldHVybiBDbyh0LnR5cGUuX2NvbnRleHQpLG51bGw7Y2FzZSAyMjpjYXNlIDIzOnJldHVybiBWbygpLG51bGw7Y2FzZSAyNDpyZXR1cm4gbnVsbDtkZWZhdWx0OnJldHVybiBudWxsfX12YXIgVHI9ITEsZmU9ITEsUmY9dHlwZW9mIFdlYWtTZXQ9PSJmdW5jdGlvbiI/V2Vha1NldDpTZXQsTD1udWxsO2Z1bmN0aW9uIG5uKGUsdCl7dmFyIG49ZS5yZWY7aWYobiE9PW51bGwpaWYodHlwZW9mIG49PSJmdW5jdGlvbiIpdHJ5e24obnVsbCl9Y2F0Y2gocil7SihlLHQscil9ZWxzZSBuLmN1cnJlbnQ9bnVsbH1mdW5jdGlvbiBXaShlLHQsbil7dHJ5e24oKX1jYXRjaChyKXtKKGUsdCxyKX19dmFyIFpzPSExO2Z1bmN0aW9uIE9mKGUsdCl7aWYoX2k9WnIsZT1zYSgpLHhvKGUpKXtpZigic2VsZWN0aW9uU3RhcnQiaW4gZSl2YXIgbj17c3RhcnQ6ZS5zZWxlY3Rpb25TdGFydCxlbmQ6ZS5zZWxlY3Rpb25FbmR9O2Vsc2UgZTp7bj0obj1lLm93bmVyRG9jdW1lbnQpJiZuLmRlZmF1bHRWaWV3fHx3aW5kb3c7dmFyIHI9bi5nZXRTZWxlY3Rpb24mJm4uZ2V0U2VsZWN0aW9uKCk7aWYociYmci5yYW5nZUNvdW50IT09MCl7bj1yLmFuY2hvck5vZGU7dmFyIGw9ci5hbmNob3JPZmZzZXQsaT1yLmZvY3VzTm9kZTtyPXIuZm9jdXNPZmZzZXQ7dHJ5e24ubm9kZVR5cGUsaS5ub2RlVHlwZX1jYXRjaHtuPW51bGw7YnJlYWsgZX12YXIgbz0wLHU9LTEsYT0tMSxmPTAsaD0wLHk9ZSx2PW51bGw7dDpmb3IoOzspe2Zvcih2YXIgdzt5IT09bnx8bCE9PTAmJnkubm9kZVR5cGUhPT0zfHwodT1vK2wpLHkhPT1pfHxyIT09MCYmeS5ub2RlVHlwZSE9PTN8fChhPW8rcikseS5ub2RlVHlwZT09PTMmJihvKz15Lm5vZGVWYWx1ZS5sZW5ndGgpLCh3PXkuZmlyc3RDaGlsZCkhPT1udWxsOyl2PXkseT13O2Zvcig7Oyl7aWYoeT09PWUpYnJlYWsgdDtpZih2PT09biYmKytmPT09bCYmKHU9byksdj09PWkmJisraD09PXImJihhPW8pLCh3PXkubmV4dFNpYmxpbmcpIT09bnVsbClicmVhazt5PXYsdj15LnBhcmVudE5vZGV9eT13fW49dT09PS0xfHxhPT09LTE/bnVsbDp7c3RhcnQ6dSxlbmQ6YX19ZWxzZSBuPW51bGx9bj1ufHx7c3RhcnQ6MCxlbmQ6MH19ZWxzZSBuPW51bGw7Zm9yKFBpPXtmb2N1c2VkRWxlbTplLHNlbGVjdGlvblJhbmdlOm59LFpyPSExLEw9dDtMIT09bnVsbDspaWYodD1MLGU9dC5jaGlsZCwodC5zdWJ0cmVlRmxhZ3MmMTAyOCkhPT0wJiZlIT09bnVsbCllLnJldHVybj10LEw9ZTtlbHNlIGZvcig7TCE9PW51bGw7KXt0PUw7dHJ5e3ZhciBTPXQuYWx0ZXJuYXRlO2lmKHQuZmxhZ3MmMTAyNClzd2l0Y2godC50YWcpe2Nhc2UgMDpjYXNlIDExOmNhc2UgMTU6YnJlYWs7Y2FzZSAxOmlmKFMhPT1udWxsKXt2YXIgaz1TLm1lbW9pemVkUHJvcHMsTT1TLm1lbW9pemVkU3RhdGUsZD10LnN0YXRlTm9kZSxjPWQuZ2V0U25hcHNob3RCZWZvcmVVcGRhdGUodC5lbGVtZW50VHlwZT09PXQudHlwZT9rOiRlKHQudHlwZSxrKSxNKTtkLl9fcmVhY3RJbnRlcm5hbFNuYXBzaG90QmVmb3JlVXBkYXRlPWN9YnJlYWs7Y2FzZSAzOnZhciBwPXQuc3RhdGVOb2RlLmNvbnRhaW5lckluZm87cC5ub2RlVHlwZT09PTE/cC50ZXh0Q29udGVudD0iIjpwLm5vZGVUeXBlPT09OSYmcC5kb2N1bWVudEVsZW1lbnQmJnAucmVtb3ZlQ2hpbGQocC5kb2N1bWVudEVsZW1lbnQpO2JyZWFrO2Nhc2UgNTpjYXNlIDY6Y2FzZSA0OmNhc2UgMTc6YnJlYWs7ZGVmYXVsdDp0aHJvdyBFcnJvcih4KDE2MykpfX1jYXRjaChnKXtKKHQsdC5yZXR1cm4sZyl9aWYoZT10LnNpYmxpbmcsZSE9PW51bGwpe2UucmV0dXJuPXQucmV0dXJuLEw9ZTticmVha31MPXQucmV0dXJufXJldHVybiBTPVpzLFpzPSExLFN9ZnVuY3Rpb24gVm4oZSx0LG4pe3ZhciByPXQudXBkYXRlUXVldWU7aWYocj1yIT09bnVsbD9yLmxhc3RFZmZlY3Q6bnVsbCxyIT09bnVsbCl7dmFyIGw9cj1yLm5leHQ7ZG97aWYoKGwudGFnJmUpPT09ZSl7dmFyIGk9bC5kZXN0cm95O2wuZGVzdHJveT12b2lkIDAsaSE9PXZvaWQgMCYmV2kodCxuLGkpfWw9bC5uZXh0fXdoaWxlKGwhPT1yKX19ZnVuY3Rpb24gTmwoZSx0KXtpZih0PXQudXBkYXRlUXVldWUsdD10IT09bnVsbD90Lmxhc3RFZmZlY3Q6bnVsbCx0IT09bnVsbCl7dmFyIG49dD10Lm5leHQ7ZG97aWYoKG4udGFnJmUpPT09ZSl7dmFyIHI9bi5jcmVhdGU7bi5kZXN0cm95PXIoKX1uPW4ubmV4dH13aGlsZShuIT09dCl9fWZ1bmN0aW9uIEtpKGUpe3ZhciB0PWUucmVmO2lmKHQhPT1udWxsKXt2YXIgbj1lLnN0YXRlTm9kZTtzd2l0Y2goZS50YWcpe2Nhc2UgNTplPW47YnJlYWs7ZGVmYXVsdDplPW59dHlwZW9mIHQ9PSJmdW5jdGlvbiI/dChlKTp0LmN1cnJlbnQ9ZX19ZnVuY3Rpb24gcmMoZSl7dmFyIHQ9ZS5hbHRlcm5hdGU7dCE9PW51bGwmJihlLmFsdGVybmF0ZT1udWxsLHJjKHQpKSxlLmNoaWxkPW51bGwsZS5kZWxldGlvbnM9bnVsbCxlLnNpYmxpbmc9bnVsbCxlLnRhZz09PTUmJih0PWUuc3RhdGVOb2RlLHQhPT1udWxsJiYoZGVsZXRlIHRbS2VdLGRlbGV0ZSB0W3RyXSxkZWxldGUgdFtMaV0sZGVsZXRlIHRbbWZdLGRlbGV0ZSB0W3ZmXSkpLGUuc3RhdGVOb2RlPW51bGwsZS5yZXR1cm49bnVsbCxlLmRlcGVuZGVuY2llcz1udWxsLGUubWVtb2l6ZWRQcm9wcz1udWxsLGUubWVtb2l6ZWRTdGF0ZT1udWxsLGUucGVuZGluZ1Byb3BzPW51bGwsZS5zdGF0ZU5vZGU9bnVsbCxlLnVwZGF0ZVF1ZXVlPW51bGx9ZnVuY3Rpb24gbGMoZSl7cmV0dXJuIGUudGFnPT09NXx8ZS50YWc9PT0zfHxlLnRhZz09PTR9ZnVuY3Rpb24gSnMoZSl7ZTpmb3IoOzspe2Zvcig7ZS5zaWJsaW5nPT09bnVsbDspe2lmKGUucmV0dXJuPT09bnVsbHx8bGMoZS5yZXR1cm4pKXJldHVybiBudWxsO2U9ZS5yZXR1cm59Zm9yKGUuc2libGluZy5yZXR1cm49ZS5yZXR1cm4sZT1lLnNpYmxpbmc7ZS50YWchPT01JiZlLnRhZyE9PTYmJmUudGFnIT09MTg7KXtpZihlLmZsYWdzJjJ8fGUuY2hpbGQ9PT1udWxsfHxlLnRhZz09PTQpY29udGludWUgZTtlLmNoaWxkLnJldHVybj1lLGU9ZS5jaGlsZH1pZighKGUuZmxhZ3MmMikpcmV0dXJuIGUuc3RhdGVOb2RlfX1mdW5jdGlvbiBRaShlLHQsbil7dmFyIHI9ZS50YWc7aWYocj09PTV8fHI9PT02KWU9ZS5zdGF0ZU5vZGUsdD9uLm5vZGVUeXBlPT09OD9uLnBhcmVudE5vZGUuaW5zZXJ0QmVmb3JlKGUsdCk6bi5pbnNlcnRCZWZvcmUoZSx0KToobi5ub2RlVHlwZT09PTg/KHQ9bi5wYXJlbnROb2RlLHQuaW5zZXJ0QmVmb3JlKGUsbikpOih0PW4sdC5hcHBlbmRDaGlsZChlKSksbj1uLl9yZWFjdFJvb3RDb250YWluZXIsbiE9bnVsbHx8dC5vbmNsaWNrIT09bnVsbHx8KHQub25jbGljaz1icikpO2Vsc2UgaWYociE9PTQmJihlPWUuY2hpbGQsZSE9PW51bGwpKWZvcihRaShlLHQsbiksZT1lLnNpYmxpbmc7ZSE9PW51bGw7KVFpKGUsdCxuKSxlPWUuc2libGluZ31mdW5jdGlvbiBHaShlLHQsbil7dmFyIHI9ZS50YWc7aWYocj09PTV8fHI9PT02KWU9ZS5zdGF0ZU5vZGUsdD9uLmluc2VydEJlZm9yZShlLHQpOm4uYXBwZW5kQ2hpbGQoZSk7ZWxzZSBpZihyIT09NCYmKGU9ZS5jaGlsZCxlIT09bnVsbCkpZm9yKEdpKGUsdCxuKSxlPWUuc2libGluZztlIT09bnVsbDspR2koZSx0LG4pLGU9ZS5zaWJsaW5nfXZhciBzZT1udWxsLEZlPSExO2Z1bmN0aW9uIHN0KGUsdCxuKXtmb3Iobj1uLmNoaWxkO24hPT1udWxsOylpYyhlLHQsbiksbj1uLnNpYmxpbmd9ZnVuY3Rpb24gaWMoZSx0LG4pe2lmKFFlJiZ0eXBlb2YgUWUub25Db21taXRGaWJlclVubW91bnQ9PSJmdW5jdGlvbiIpdHJ5e1FlLm9uQ29tbWl0RmliZXJVbm1vdW50KHZsLG4pfWNhdGNoe31zd2l0Y2gobi50YWcpe2Nhc2UgNTpmZXx8bm4obix0KTtjYXNlIDY6dmFyIHI9c2UsbD1GZTtzZT1udWxsLHN0KGUsdCxuKSxzZT1yLEZlPWwsc2UhPT1udWxsJiYoRmU/KGU9c2Usbj1uLnN0YXRlTm9kZSxlLm5vZGVUeXBlPT09OD9lLnBhcmVudE5vZGUucmVtb3ZlQ2hpbGQobik6ZS5yZW1vdmVDaGlsZChuKSk6c2UucmVtb3ZlQ2hpbGQobi5zdGF0ZU5vZGUpKTticmVhaztjYXNlIDE4OnNlIT09bnVsbCYmKEZlPyhlPXNlLG49bi5zdGF0ZU5vZGUsZS5ub2RlVHlwZT09PTg/WGwoZS5wYXJlbnROb2RlLG4pOmUubm9kZVR5cGU9PT0xJiZYbChlLG4pLFpuKGUpKTpYbChzZSxuLnN0YXRlTm9kZSkpO2JyZWFrO2Nhc2UgNDpyPXNlLGw9RmUsc2U9bi5zdGF0ZU5vZGUuY29udGFpbmVySW5mbyxGZT0hMCxzdChlLHQsbiksc2U9cixGZT1sO2JyZWFrO2Nhc2UgMDpjYXNlIDExOmNhc2UgMTQ6Y2FzZSAxNTppZighZmUmJihyPW4udXBkYXRlUXVldWUsciE9PW51bGwmJihyPXIubGFzdEVmZmVjdCxyIT09bnVsbCkpKXtsPXI9ci5uZXh0O2Rve3ZhciBpPWwsbz1pLmRlc3Ryb3k7aT1pLnRhZyxvIT09dm9pZCAwJiYoaSYyfHxpJjQpJiZXaShuLHQsbyksbD1sLm5leHR9d2hpbGUobCE9PXIpfXN0KGUsdCxuKTticmVhaztjYXNlIDE6aWYoIWZlJiYobm4obix0KSxyPW4uc3RhdGVOb2RlLHR5cGVvZiByLmNvbXBvbmVudFdpbGxVbm1vdW50PT0iZnVuY3Rpb24iKSl0cnl7ci5wcm9wcz1uLm1lbW9pemVkUHJvcHMsci5zdGF0ZT1uLm1lbW9pemVkU3RhdGUsci5jb21wb25lbnRXaWxsVW5tb3VudCgpfWNhdGNoKHUpe0oobix0LHUpfXN0KGUsdCxuKTticmVhaztjYXNlIDIxOnN0KGUsdCxuKTticmVhaztjYXNlIDIyOm4ubW9kZSYxPyhmZT0ocj1mZSl8fG4ubWVtb2l6ZWRTdGF0ZSE9PW51bGwsc3QoZSx0LG4pLGZlPXIpOnN0KGUsdCxuKTticmVhaztkZWZhdWx0OnN0KGUsdCxuKX19ZnVuY3Rpb24gcXMoZSl7dmFyIHQ9ZS51cGRhdGVRdWV1ZTtpZih0IT09bnVsbCl7ZS51cGRhdGVRdWV1ZT1udWxsO3ZhciBuPWUuc3RhdGVOb2RlO249PT1udWxsJiYobj1lLnN0YXRlTm9kZT1uZXcgUmYpLHQuZm9yRWFjaChmdW5jdGlvbihyKXt2YXIgbD1WZi5iaW5kKG51bGwsZSxyKTtuLmhhcyhyKXx8KG4uYWRkKHIpLHIudGhlbihsLGwpKX0pfX1mdW5jdGlvbiBNZShlLHQpe3ZhciBuPXQuZGVsZXRpb25zO2lmKG4hPT1udWxsKWZvcih2YXIgcj0wO3I8bi5sZW5ndGg7cisrKXt2YXIgbD1uW3JdO3RyeXt2YXIgaT1lLG89dCx1PW87ZTpmb3IoO3UhPT1udWxsOyl7c3dpdGNoKHUudGFnKXtjYXNlIDU6c2U9dS5zdGF0ZU5vZGUsRmU9ITE7YnJlYWsgZTtjYXNlIDM6c2U9dS5zdGF0ZU5vZGUuY29udGFpbmVySW5mbyxGZT0hMDticmVhayBlO2Nhc2UgNDpzZT11LnN0YXRlTm9kZS5jb250YWluZXJJbmZvLEZlPSEwO2JyZWFrIGV9dT11LnJldHVybn1pZihzZT09PW51bGwpdGhyb3cgRXJyb3IoeCgxNjApKTtpYyhpLG8sbCksc2U9bnVsbCxGZT0hMTt2YXIgYT1sLmFsdGVybmF0ZTthIT09bnVsbCYmKGEucmV0dXJuPW51bGwpLGwucmV0dXJuPW51bGx9Y2F0Y2goZil7SihsLHQsZil9fWlmKHQuc3VidHJlZUZsYWdzJjEyODU0KWZvcih0PXQuY2hpbGQ7dCE9PW51bGw7KW9jKHQsZSksdD10LnNpYmxpbmd9ZnVuY3Rpb24gb2MoZSx0KXt2YXIgbj1lLmFsdGVybmF0ZSxyPWUuZmxhZ3M7c3dpdGNoKGUudGFnKXtjYXNlIDA6Y2FzZSAxMTpjYXNlIDE0OmNhc2UgMTU6aWYoTWUodCxlKSxIZShlKSxyJjQpe3RyeXtWbigzLGUsZS5yZXR1cm4pLE5sKDMsZSl9Y2F0Y2goayl7SihlLGUucmV0dXJuLGspfXRyeXtWbig1LGUsZS5yZXR1cm4pfWNhdGNoKGspe0ooZSxlLnJldHVybixrKX19YnJlYWs7Y2FzZSAxOk1lKHQsZSksSGUoZSksciY1MTImJm4hPT1udWxsJiZubihuLG4ucmV0dXJuKTticmVhaztjYXNlIDU6aWYoTWUodCxlKSxIZShlKSxyJjUxMiYmbiE9PW51bGwmJm5uKG4sbi5yZXR1cm4pLGUuZmxhZ3MmMzIpe3ZhciBsPWUuc3RhdGVOb2RlO3RyeXtRbihsLCIiKX1jYXRjaChrKXtKKGUsZS5yZXR1cm4sayl9fWlmKHImNCYmKGw9ZS5zdGF0ZU5vZGUsbCE9bnVsbCkpe3ZhciBpPWUubWVtb2l6ZWRQcm9wcyxvPW4hPT1udWxsP24ubWVtb2l6ZWRQcm9wczppLHU9ZS50eXBlLGE9ZS51cGRhdGVRdWV1ZTtpZihlLnVwZGF0ZVF1ZXVlPW51bGwsYSE9PW51bGwpdHJ5e3U9PT0iaW5wdXQiJiZpLnR5cGU9PT0icmFkaW8iJiZpLm5hbWUhPW51bGwmJlB1KGwsaSkseWkodSxvKTt2YXIgZj15aSh1LGkpO2ZvcihvPTA7bzxhLmxlbmd0aDtvKz0yKXt2YXIgaD1hW29dLHk9YVtvKzFdO2g9PT0ic3R5bGUiP091KGwseSk6aD09PSJkYW5nZXJvdXNseVNldElubmVySFRNTCI/THUobCx5KTpoPT09ImNoaWxkcmVuIj9RbihsLHkpOm9vKGwsaCx5LGYpfXN3aXRjaCh1KXtjYXNlImlucHV0IjpmaShsLGkpO2JyZWFrO2Nhc2UidGV4dGFyZWEiOnp1KGwsaSk7YnJlYWs7Y2FzZSJzZWxlY3QiOnZhciB2PWwuX3dyYXBwZXJTdGF0ZS53YXNNdWx0aXBsZTtsLl93cmFwcGVyU3RhdGUud2FzTXVsdGlwbGU9ISFpLm11bHRpcGxlO3ZhciB3PWkudmFsdWU7dyE9bnVsbD9sbihsLCEhaS5tdWx0aXBsZSx3LCExKTp2IT09ISFpLm11bHRpcGxlJiYoaS5kZWZhdWx0VmFsdWUhPW51bGw/bG4obCwhIWkubXVsdGlwbGUsaS5kZWZhdWx0VmFsdWUsITApOmxuKGwsISFpLm11bHRpcGxlLGkubXVsdGlwbGU/W106IiIsITEpKX1sW3RyXT1pfWNhdGNoKGspe0ooZSxlLnJldHVybixrKX19YnJlYWs7Y2FzZSA2OmlmKE1lKHQsZSksSGUoZSksciY0KXtpZihlLnN0YXRlTm9kZT09PW51bGwpdGhyb3cgRXJyb3IoeCgxNjIpKTtsPWUuc3RhdGVOb2RlLGk9ZS5tZW1vaXplZFByb3BzO3RyeXtsLm5vZGVWYWx1ZT1pfWNhdGNoKGspe0ooZSxlLnJldHVybixrKX19YnJlYWs7Y2FzZSAzOmlmKE1lKHQsZSksSGUoZSksciY0JiZuIT09bnVsbCYmbi5tZW1vaXplZFN0YXRlLmlzRGVoeWRyYXRlZCl0cnl7Wm4odC5jb250YWluZXJJbmZvKX1jYXRjaChrKXtKKGUsZS5yZXR1cm4sayl9YnJlYWs7Y2FzZSA0Ok1lKHQsZSksSGUoZSk7YnJlYWs7Y2FzZSAxMzpNZSh0LGUpLEhlKGUpLGw9ZS5jaGlsZCxsLmZsYWdzJjgxOTImJihpPWwubWVtb2l6ZWRTdGF0ZSE9PW51bGwsbC5zdGF0ZU5vZGUuaXNIaWRkZW49aSwhaXx8bC5hbHRlcm5hdGUhPT1udWxsJiZsLmFsdGVybmF0ZS5tZW1vaXplZFN0YXRlIT09bnVsbHx8KFVvPWIoKSkpLHImNCYmcXMoZSk7YnJlYWs7Y2FzZSAyMjppZihoPW4hPT1udWxsJiZuLm1lbW9pemVkU3RhdGUhPT1udWxsLGUubW9kZSYxPyhmZT0oZj1mZSl8fGgsTWUodCxlKSxmZT1mKTpNZSh0LGUpLEhlKGUpLHImODE5Mil7aWYoZj1lLm1lbW9pemVkU3RhdGUhPT1udWxsLChlLnN0YXRlTm9kZS5pc0hpZGRlbj1mKSYmIWgmJmUubW9kZSYxKWZvcihMPWUsaD1lLmNoaWxkO2ghPT1udWxsOyl7Zm9yKHk9TD1oO0whPT1udWxsOyl7c3dpdGNoKHY9TCx3PXYuY2hpbGQsdi50YWcpe2Nhc2UgMDpjYXNlIDExOmNhc2UgMTQ6Y2FzZSAxNTpWbig0LHYsdi5yZXR1cm4pO2JyZWFrO2Nhc2UgMTpubih2LHYucmV0dXJuKTt2YXIgUz12LnN0YXRlTm9kZTtpZih0eXBlb2YgUy5jb21wb25lbnRXaWxsVW5tb3VudD09ImZ1bmN0aW9uIil7cj12LG49di5yZXR1cm47dHJ5e3Q9cixTLnByb3BzPXQubWVtb2l6ZWRQcm9wcyxTLnN0YXRlPXQubWVtb2l6ZWRTdGF0ZSxTLmNvbXBvbmVudFdpbGxVbm1vdW50KCl9Y2F0Y2goayl7SihyLG4sayl9fWJyZWFrO2Nhc2UgNTpubih2LHYucmV0dXJuKTticmVhaztjYXNlIDIyOmlmKHYubWVtb2l6ZWRTdGF0ZSE9PW51bGwpe2V1KHkpO2NvbnRpbnVlfX13IT09bnVsbD8ody5yZXR1cm49dixMPXcpOmV1KHkpfWg9aC5zaWJsaW5nfWU6Zm9yKGg9bnVsbCx5PWU7Oyl7aWYoeS50YWc9PT01KXtpZihoPT09bnVsbCl7aD15O3RyeXtsPXkuc3RhdGVOb2RlLGY/KGk9bC5zdHlsZSx0eXBlb2YgaS5zZXRQcm9wZXJ0eT09ImZ1bmN0aW9uIj9pLnNldFByb3BlcnR5KCJkaXNwbGF5Iiwibm9uZSIsImltcG9ydGFudCIpOmkuZGlzcGxheT0ibm9uZSIpOih1PXkuc3RhdGVOb2RlLGE9eS5tZW1vaXplZFByb3BzLnN0eWxlLG89YSE9bnVsbCYmYS5oYXNPd25Qcm9wZXJ0eSgiZGlzcGxheSIpP2EuZGlzcGxheTpudWxsLHUuc3R5bGUuZGlzcGxheT1SdSgiZGlzcGxheSIsbykpfWNhdGNoKGspe0ooZSxlLnJldHVybixrKX19fWVsc2UgaWYoeS50YWc9PT02KXtpZihoPT09bnVsbCl0cnl7eS5zdGF0ZU5vZGUubm9kZVZhbHVlPWY/IiI6eS5tZW1vaXplZFByb3BzfWNhdGNoKGspe0ooZSxlLnJldHVybixrKX19ZWxzZSBpZigoeS50YWchPT0yMiYmeS50YWchPT0yM3x8eS5tZW1vaXplZFN0YXRlPT09bnVsbHx8eT09PWUpJiZ5LmNoaWxkIT09bnVsbCl7eS5jaGlsZC5yZXR1cm49eSx5PXkuY2hpbGQ7Y29udGludWV9aWYoeT09PWUpYnJlYWsgZTtmb3IoO3kuc2libGluZz09PW51bGw7KXtpZih5LnJldHVybj09PW51bGx8fHkucmV0dXJuPT09ZSlicmVhayBlO2g9PT15JiYoaD1udWxsKSx5PXkucmV0dXJufWg9PT15JiYoaD1udWxsKSx5LnNpYmxpbmcucmV0dXJuPXkucmV0dXJuLHk9eS5zaWJsaW5nfX1icmVhaztjYXNlIDE5Ok1lKHQsZSksSGUoZSksciY0JiZxcyhlKTticmVhaztjYXNlIDIxOmJyZWFrO2RlZmF1bHQ6TWUodCxlKSxIZShlKX19ZnVuY3Rpb24gSGUoZSl7dmFyIHQ9ZS5mbGFncztpZih0JjIpe3RyeXtlOntmb3IodmFyIG49ZS5yZXR1cm47biE9PW51bGw7KXtpZihsYyhuKSl7dmFyIHI9bjticmVhayBlfW49bi5yZXR1cm59dGhyb3cgRXJyb3IoeCgxNjApKX1zd2l0Y2goci50YWcpe2Nhc2UgNTp2YXIgbD1yLnN0YXRlTm9kZTtyLmZsYWdzJjMyJiYoUW4obCwiIiksci5mbGFncyY9LTMzKTt2YXIgaT1KcyhlKTtHaShlLGksbCk7YnJlYWs7Y2FzZSAzOmNhc2UgNDp2YXIgbz1yLnN0YXRlTm9kZS5jb250YWluZXJJbmZvLHU9SnMoZSk7UWkoZSx1LG8pO2JyZWFrO2RlZmF1bHQ6dGhyb3cgRXJyb3IoeCgxNjEpKX19Y2F0Y2goYSl7SihlLGUucmV0dXJuLGEpfWUuZmxhZ3MmPS0zfXQmNDA5NiYmKGUuZmxhZ3MmPS00MDk3KX1mdW5jdGlvbiBJZihlLHQsbil7TD1lLHNjKGUpfWZ1bmN0aW9uIHNjKGUsdCxuKXtmb3IodmFyIHI9KGUubW9kZSYxKSE9PTA7TCE9PW51bGw7KXt2YXIgbD1MLGk9bC5jaGlsZDtpZihsLnRhZz09PTIyJiZyKXt2YXIgbz1sLm1lbW9pemVkU3RhdGUhPT1udWxsfHxUcjtpZighbyl7dmFyIHU9bC5hbHRlcm5hdGUsYT11IT09bnVsbCYmdS5tZW1vaXplZFN0YXRlIT09bnVsbHx8ZmU7dT1Ucjt2YXIgZj1mZTtpZihUcj1vLChmZT1hKSYmIWYpZm9yKEw9bDtMIT09bnVsbDspbz1MLGE9by5jaGlsZCxvLnRhZz09PTIyJiZvLm1lbW9pemVkU3RhdGUhPT1udWxsP3R1KGwpOmEhPT1udWxsPyhhLnJldHVybj1vLEw9YSk6dHUobCk7Zm9yKDtpIT09bnVsbDspTD1pLHNjKGkpLGk9aS5zaWJsaW5nO0w9bCxUcj11LGZlPWZ9YnMoZSl9ZWxzZSBsLnN1YnRyZWVGbGFncyY4NzcyJiZpIT09bnVsbD8oaS5yZXR1cm49bCxMPWkpOmJzKGUpfX1mdW5jdGlvbiBicyhlKXtmb3IoO0whPT1udWxsOyl7dmFyIHQ9TDtpZih0LmZsYWdzJjg3NzIpe3ZhciBuPXQuYWx0ZXJuYXRlO3RyeXtpZih0LmZsYWdzJjg3NzIpc3dpdGNoKHQudGFnKXtjYXNlIDA6Y2FzZSAxMTpjYXNlIDE1OmZlfHxObCg1LHQpO2JyZWFrO2Nhc2UgMTp2YXIgcj10LnN0YXRlTm9kZTtpZih0LmZsYWdzJjQmJiFmZSlpZihuPT09bnVsbClyLmNvbXBvbmVudERpZE1vdW50KCk7ZWxzZXt2YXIgbD10LmVsZW1lbnRUeXBlPT09dC50eXBlP24ubWVtb2l6ZWRQcm9wczokZSh0LnR5cGUsbi5tZW1vaXplZFByb3BzKTtyLmNvbXBvbmVudERpZFVwZGF0ZShsLG4ubWVtb2l6ZWRTdGF0ZSxyLl9fcmVhY3RJbnRlcm5hbFNuYXBzaG90QmVmb3JlVXBkYXRlKX12YXIgaT10LnVwZGF0ZVF1ZXVlO2khPT1udWxsJiYkcyh0LGkscik7YnJlYWs7Y2FzZSAzOnZhciBvPXQudXBkYXRlUXVldWU7aWYobyE9PW51bGwpe2lmKG49bnVsbCx0LmNoaWxkIT09bnVsbClzd2l0Y2godC5jaGlsZC50YWcpe2Nhc2UgNTpuPXQuY2hpbGQuc3RhdGVOb2RlO2JyZWFrO2Nhc2UgMTpuPXQuY2hpbGQuc3RhdGVOb2RlfSRzKHQsbyxuKX1icmVhaztjYXNlIDU6dmFyIHU9dC5zdGF0ZU5vZGU7aWYobj09PW51bGwmJnQuZmxhZ3MmNCl7bj11O3ZhciBhPXQubWVtb2l6ZWRQcm9wcztzd2l0Y2godC50eXBlKXtjYXNlImJ1dHRvbiI6Y2FzZSJpbnB1dCI6Y2FzZSJzZWxlY3QiOmNhc2UidGV4dGFyZWEiOmEuYXV0b0ZvY3VzJiZuLmZvY3VzKCk7YnJlYWs7Y2FzZSJpbWciOmEuc3JjJiYobi5zcmM9YS5zcmMpfX1icmVhaztjYXNlIDY6YnJlYWs7Y2FzZSA0OmJyZWFrO2Nhc2UgMTI6YnJlYWs7Y2FzZSAxMzppZih0Lm1lbW9pemVkU3RhdGU9PT1udWxsKXt2YXIgZj10LmFsdGVybmF0ZTtpZihmIT09bnVsbCl7dmFyIGg9Zi5tZW1vaXplZFN0YXRlO2lmKGghPT1udWxsKXt2YXIgeT1oLmRlaHlkcmF0ZWQ7eSE9PW51bGwmJlpuKHkpfX19YnJlYWs7Y2FzZSAxOTpjYXNlIDE3OmNhc2UgMjE6Y2FzZSAyMjpjYXNlIDIzOmNhc2UgMjU6YnJlYWs7ZGVmYXVsdDp0aHJvdyBFcnJvcih4KDE2MykpfWZlfHx0LmZsYWdzJjUxMiYmS2kodCl9Y2F0Y2godil7Sih0LHQucmV0dXJuLHYpfX1pZih0PT09ZSl7TD1udWxsO2JyZWFrfWlmKG49dC5zaWJsaW5nLG4hPT1udWxsKXtuLnJldHVybj10LnJldHVybixMPW47YnJlYWt9TD10LnJldHVybn19ZnVuY3Rpb24gZXUoZSl7Zm9yKDtMIT09bnVsbDspe3ZhciB0PUw7aWYodD09PWUpe0w9bnVsbDticmVha312YXIgbj10LnNpYmxpbmc7aWYobiE9PW51bGwpe24ucmV0dXJuPXQucmV0dXJuLEw9bjticmVha31MPXQucmV0dXJufX1mdW5jdGlvbiB0dShlKXtmb3IoO0whPT1udWxsOyl7dmFyIHQ9TDt0cnl7c3dpdGNoKHQudGFnKXtjYXNlIDA6Y2FzZSAxMTpjYXNlIDE1OnZhciBuPXQucmV0dXJuO3RyeXtObCg0LHQpfWNhdGNoKGEpe0oodCxuLGEpfWJyZWFrO2Nhc2UgMTp2YXIgcj10LnN0YXRlTm9kZTtpZih0eXBlb2Ygci5jb21wb25lbnREaWRNb3VudD09ImZ1bmN0aW9uIil7dmFyIGw9dC5yZXR1cm47dHJ5e3IuY29tcG9uZW50RGlkTW91bnQoKX1jYXRjaChhKXtKKHQsbCxhKX19dmFyIGk9dC5yZXR1cm47dHJ5e0tpKHQpfWNhdGNoKGEpe0oodCxpLGEpfWJyZWFrO2Nhc2UgNTp2YXIgbz10LnJldHVybjt0cnl7S2kodCl9Y2F0Y2goYSl7Sih0LG8sYSl9fX1jYXRjaChhKXtKKHQsdC5yZXR1cm4sYSl9aWYodD09PWUpe0w9bnVsbDticmVha312YXIgdT10LnNpYmxpbmc7aWYodSE9PW51bGwpe3UucmV0dXJuPXQucmV0dXJuLEw9dTticmVha31MPXQucmV0dXJufX12YXIgRGY9TWF0aC5jZWlsLGNsPWx0LlJlYWN0Q3VycmVudERpc3BhdGNoZXIsRm89bHQuUmVhY3RDdXJyZW50T3duZXIsT2U9bHQuUmVhY3RDdXJyZW50QmF0Y2hDb25maWcsRj0wLGllPW51bGwsdGU9bnVsbCx1ZT0wLE5lPTAscm49RXQoMCkscmU9MCxzcj1udWxsLFV0PTAsRWw9MCxBbz0wLEhuPW51bGwsd2U9bnVsbCxVbz0wLHluPTEvMCxYZT1udWxsLGRsPSExLFlpPW51bGwsd3Q9bnVsbCxMcj0hMSxwdD1udWxsLGZsPTAsV249MCxYaT1udWxsLFZyPS0xLEhyPTA7ZnVuY3Rpb24gdmUoKXtyZXR1cm4gRiY2P2IoKTpWciE9PS0xP1ZyOlZyPWIoKX1mdW5jdGlvbiB4dChlKXtyZXR1cm4gZS5tb2RlJjE/RiYyJiZ1ZSE9PTA/dWUmLXVlOmdmLnRyYW5zaXRpb24hPT1udWxsPyhIcj09PTAmJihIcj1LdSgpKSxIcik6KGU9QSxlIT09MHx8KGU9d2luZG93LmV2ZW50LGU9ZT09PXZvaWQgMD8xNjpxdShlLnR5cGUpKSxlKToxfWZ1bmN0aW9uIEJlKGUsdCxuLHIpe2lmKDUwPFduKXRocm93IFduPTAsWGk9bnVsbCxFcnJvcih4KDE4NSkpO2FyKGUsbixyKSwoIShGJjIpfHxlIT09aWUpJiYoZT09PWllJiYoIShGJjIpJiYoRWx8PW4pLHJlPT09NCYmZHQoZSx1ZSkpLGplKGUsciksbj09PTEmJkY9PT0wJiYhKHQubW9kZSYxKSYmKHluPWIoKSs1MDAsU2wmJkN0KCkpKX1mdW5jdGlvbiBqZShlLHQpe3ZhciBuPWUuY2FsbGJhY2tOb2RlO3lkKGUsdCk7dmFyIHI9WHIoZSxlPT09aWU/dWU6MCk7aWYocj09PTApbiE9PW51bGwmJmNzKG4pLGUuY2FsbGJhY2tOb2RlPW51bGwsZS5jYWxsYmFja1ByaW9yaXR5PTA7ZWxzZSBpZih0PXImLXIsZS5jYWxsYmFja1ByaW9yaXR5IT09dCl7aWYobiE9bnVsbCYmY3MobiksdD09PTEpZS50YWc9PT0wP3lmKG51LmJpbmQobnVsbCxlKSk6eWEobnUuYmluZChudWxsLGUpKSxwZihmdW5jdGlvbigpeyEoRiY2KSYmQ3QoKX0pLG49bnVsbDtlbHNle3N3aXRjaChRdShyKSl7Y2FzZSAxOm49Zm87YnJlYWs7Y2FzZSA0Om49SHU7YnJlYWs7Y2FzZSAxNjpuPVlyO2JyZWFrO2Nhc2UgNTM2ODcwOTEyOm49V3U7YnJlYWs7ZGVmYXVsdDpuPVlyfW49bWMobix1Yy5iaW5kKG51bGwsZSkpfWUuY2FsbGJhY2tQcmlvcml0eT10LGUuY2FsbGJhY2tOb2RlPW59fWZ1bmN0aW9uIHVjKGUsdCl7aWYoVnI9LTEsSHI9MCxGJjYpdGhyb3cgRXJyb3IoeCgzMjcpKTt2YXIgbj1lLmNhbGxiYWNrTm9kZTtpZihjbigpJiZlLmNhbGxiYWNrTm9kZSE9PW4pcmV0dXJuIG51bGw7dmFyIHI9WHIoZSxlPT09aWU/dWU6MCk7aWYocj09PTApcmV0dXJuIG51bGw7aWYociYzMHx8ciZlLmV4cGlyZWRMYW5lc3x8dCl0PXBsKGUscik7ZWxzZXt0PXI7dmFyIGw9RjtGfD0yO3ZhciBpPWNjKCk7KGllIT09ZXx8dWUhPT10KSYmKFhlPW51bGwseW49YigpKzUwMCxEdChlLHQpKTtkbyB0cnl7RmYoKTticmVha31jYXRjaCh1KXthYyhlLHUpfXdoaWxlKCEwKTtFbygpLGNsLmN1cnJlbnQ9aSxGPWwsdGUhPT1udWxsP3Q9MDooaWU9bnVsbCx1ZT0wLHQ9cmUpfWlmKHQhPT0wKXtpZih0PT09MiYmKGw9a2koZSksbCE9PTAmJihyPWwsdD1aaShlLGwpKSksdD09PTEpdGhyb3cgbj1zcixEdChlLDApLGR0KGUsciksamUoZSxiKCkpLG47aWYodD09PTYpZHQoZSxyKTtlbHNle2lmKGw9ZS5jdXJyZW50LmFsdGVybmF0ZSwhKHImMzApJiYhTWYobCkmJih0PXBsKGUsciksdD09PTImJihpPWtpKGUpLGkhPT0wJiYocj1pLHQ9WmkoZSxpKSkpLHQ9PT0xKSl0aHJvdyBuPXNyLER0KGUsMCksZHQoZSxyKSxqZShlLGIoKSksbjtzd2l0Y2goZS5maW5pc2hlZFdvcms9bCxlLmZpbmlzaGVkTGFuZXM9cix0KXtjYXNlIDA6Y2FzZSAxOnRocm93IEVycm9yKHgoMzQ1KSk7Y2FzZSAyOkx0KGUsd2UsWGUpO2JyZWFrO2Nhc2UgMzppZihkdChlLHIpLChyJjEzMDAyMzQyNCk9PT1yJiYodD1Vbys1MDAtYigpLDEwPHQpKXtpZihYcihlLDApIT09MClicmVhaztpZihsPWUuc3VzcGVuZGVkTGFuZXMsKGwmcikhPT1yKXt2ZSgpLGUucGluZ2VkTGFuZXN8PWUuc3VzcGVuZGVkTGFuZXMmbDticmVha31lLnRpbWVvdXRIYW5kbGU9VGkoTHQuYmluZChudWxsLGUsd2UsWGUpLHQpO2JyZWFrfUx0KGUsd2UsWGUpO2JyZWFrO2Nhc2UgNDppZihkdChlLHIpLChyJjQxOTQyNDApPT09cilicmVhaztmb3IodD1lLmV2ZW50VGltZXMsbD0tMTswPHI7KXt2YXIgbz0zMS1VZShyKTtpPTE8PG8sbz10W29dLG8+bCYmKGw9byksciY9fml9aWYocj1sLHI9YigpLXIscj0oMTIwPnI/MTIwOjQ4MD5yPzQ4MDoxMDgwPnI/MTA4MDoxOTIwPnI/MTkyMDozZTM+cj8zZTM6NDMyMD5yPzQzMjA6MTk2MCpEZihyLzE5NjApKS1yLDEwPHIpe2UudGltZW91dEhhbmRsZT1UaShMdC5iaW5kKG51bGwsZSx3ZSxYZSkscik7YnJlYWt9THQoZSx3ZSxYZSk7YnJlYWs7Y2FzZSA1Okx0KGUsd2UsWGUpO2JyZWFrO2RlZmF1bHQ6dGhyb3cgRXJyb3IoeCgzMjkpKX19fXJldHVybiBqZShlLGIoKSksZS5jYWxsYmFja05vZGU9PT1uP3VjLmJpbmQobnVsbCxlKTpudWxsfWZ1bmN0aW9uIFppKGUsdCl7dmFyIG49SG47cmV0dXJuIGUuY3VycmVudC5tZW1vaXplZFN0YXRlLmlzRGVoeWRyYXRlZCYmKER0KGUsdCkuZmxhZ3N8PTI1NiksZT1wbChlLHQpLGUhPT0yJiYodD13ZSx3ZT1uLHQhPT1udWxsJiZKaSh0KSksZX1mdW5jdGlvbiBKaShlKXt3ZT09PW51bGw/d2U9ZTp3ZS5wdXNoLmFwcGx5KHdlLGUpfWZ1bmN0aW9uIE1mKGUpe2Zvcih2YXIgdD1lOzspe2lmKHQuZmxhZ3MmMTYzODQpe3ZhciBuPXQudXBkYXRlUXVldWU7aWYobiE9PW51bGwmJihuPW4uc3RvcmVzLG4hPT1udWxsKSlmb3IodmFyIHI9MDtyPG4ubGVuZ3RoO3IrKyl7dmFyIGw9bltyXSxpPWwuZ2V0U25hcHNob3Q7bD1sLnZhbHVlO3RyeXtpZighVmUoaSgpLGwpKXJldHVybiExfWNhdGNoe3JldHVybiExfX19aWYobj10LmNoaWxkLHQuc3VidHJlZUZsYWdzJjE2Mzg0JiZuIT09bnVsbCluLnJldHVybj10LHQ9bjtlbHNle2lmKHQ9PT1lKWJyZWFrO2Zvcig7dC5zaWJsaW5nPT09bnVsbDspe2lmKHQucmV0dXJuPT09bnVsbHx8dC5yZXR1cm49PT1lKXJldHVybiEwO3Q9dC5yZXR1cm59dC5zaWJsaW5nLnJldHVybj10LnJldHVybix0PXQuc2libGluZ319cmV0dXJuITB9ZnVuY3Rpb24gZHQoZSx0KXtmb3IodCY9fkFvLHQmPX5FbCxlLnN1c3BlbmRlZExhbmVzfD10LGUucGluZ2VkTGFuZXMmPX50LGU9ZS5leHBpcmF0aW9uVGltZXM7MDx0Oyl7dmFyIG49MzEtVWUodCkscj0xPDxuO2Vbbl09LTEsdCY9fnJ9fWZ1bmN0aW9uIG51KGUpe2lmKEYmNil0aHJvdyBFcnJvcih4KDMyNykpO2NuKCk7dmFyIHQ9WHIoZSwwKTtpZighKHQmMSkpcmV0dXJuIGplKGUsYigpKSxudWxsO3ZhciBuPXBsKGUsdCk7aWYoZS50YWchPT0wJiZuPT09Mil7dmFyIHI9a2koZSk7ciE9PTAmJih0PXIsbj1aaShlLHIpKX1pZihuPT09MSl0aHJvdyBuPXNyLER0KGUsMCksZHQoZSx0KSxqZShlLGIoKSksbjtpZihuPT09Nil0aHJvdyBFcnJvcih4KDM0NSkpO3JldHVybiBlLmZpbmlzaGVkV29yaz1lLmN1cnJlbnQuYWx0ZXJuYXRlLGUuZmluaXNoZWRMYW5lcz10LEx0KGUsd2UsWGUpLGplKGUsYigpKSxudWxsfWZ1bmN0aW9uIEJvKGUsdCl7dmFyIG49RjtGfD0xO3RyeXtyZXR1cm4gZSh0KX1maW5hbGx5e0Y9bixGPT09MCYmKHluPWIoKSs1MDAsU2wmJkN0KCkpfX1mdW5jdGlvbiBCdChlKXtwdCE9PW51bGwmJnB0LnRhZz09PTAmJiEoRiY2KSYmY24oKTt2YXIgdD1GO0Z8PTE7dmFyIG49T2UudHJhbnNpdGlvbixyPUE7dHJ5e2lmKE9lLnRyYW5zaXRpb249bnVsbCxBPTEsZSlyZXR1cm4gZSgpfWZpbmFsbHl7QT1yLE9lLnRyYW5zaXRpb249bixGPXQsIShGJjYpJiZDdCgpfX1mdW5jdGlvbiBWbygpe05lPXJuLmN1cnJlbnQsSyhybil9ZnVuY3Rpb24gRHQoZSx0KXtlLmZpbmlzaGVkV29yaz1udWxsLGUuZmluaXNoZWRMYW5lcz0wO3ZhciBuPWUudGltZW91dEhhbmRsZTtpZihuIT09LTEmJihlLnRpbWVvdXRIYW5kbGU9LTEsZmYobikpLHRlIT09bnVsbClmb3Iobj10ZS5yZXR1cm47biE9PW51bGw7KXt2YXIgcj1uO3N3aXRjaChrbyhyKSxyLnRhZyl7Y2FzZSAxOnI9ci50eXBlLmNoaWxkQ29udGV4dFR5cGVzLHIhPW51bGwmJmVsKCk7YnJlYWs7Y2FzZSAzOm1uKCksSyhTZSksSyhwZSksTG8oKTticmVhaztjYXNlIDU6VG8ocik7YnJlYWs7Y2FzZSA0Om1uKCk7YnJlYWs7Y2FzZSAxMzpLKFkpO2JyZWFrO2Nhc2UgMTk6SyhZKTticmVhaztjYXNlIDEwOkNvKHIudHlwZS5fY29udGV4dCk7YnJlYWs7Y2FzZSAyMjpjYXNlIDIzOlZvKCl9bj1uLnJldHVybn1pZihpZT1lLHRlPWU9U3QoZS5jdXJyZW50LG51bGwpLHVlPU5lPXQscmU9MCxzcj1udWxsLEFvPUVsPVV0PTAsd2U9SG49bnVsbCxPdCE9PW51bGwpe2Zvcih0PTA7dDxPdC5sZW5ndGg7dCsrKWlmKG49T3RbdF0scj1uLmludGVybGVhdmVkLHIhPT1udWxsKXtuLmludGVybGVhdmVkPW51bGw7dmFyIGw9ci5uZXh0LGk9bi5wZW5kaW5nO2lmKGkhPT1udWxsKXt2YXIgbz1pLm5leHQ7aS5uZXh0PWwsci5uZXh0PW99bi5wZW5kaW5nPXJ9T3Q9bnVsbH1yZXR1cm4gZX1mdW5jdGlvbiBhYyhlLHQpe2Rve3ZhciBuPXRlO3RyeXtpZihFbygpLEFyLmN1cnJlbnQ9YWwsdWwpe2Zvcih2YXIgcj1YLm1lbW9pemVkU3RhdGU7ciE9PW51bGw7KXt2YXIgbD1yLnF1ZXVlO2whPT1udWxsJiYobC5wZW5kaW5nPW51bGwpLHI9ci5uZXh0fXVsPSExfWlmKEF0PTAsbGU9bmU9WD1udWxsLEJuPSExLGxyPTAsRm8uY3VycmVudD1udWxsLG49PT1udWxsfHxuLnJldHVybj09PW51bGwpe3JlPTEsc3I9dCx0ZT1udWxsO2JyZWFrfWU6e3ZhciBpPWUsbz1uLnJldHVybix1PW4sYT10O2lmKHQ9dWUsdS5mbGFnc3w9MzI3NjgsYSE9PW51bGwmJnR5cGVvZiBhPT0ib2JqZWN0IiYmdHlwZW9mIGEudGhlbj09ImZ1bmN0aW9uIil7dmFyIGY9YSxoPXUseT1oLnRhZztpZighKGgubW9kZSYxKSYmKHk9PT0wfHx5PT09MTF8fHk9PT0xNSkpe3ZhciB2PWguYWx0ZXJuYXRlO3Y/KGgudXBkYXRlUXVldWU9di51cGRhdGVRdWV1ZSxoLm1lbW9pemVkU3RhdGU9di5tZW1vaXplZFN0YXRlLGgubGFuZXM9di5sYW5lcyk6KGgudXBkYXRlUXVldWU9bnVsbCxoLm1lbW9pemVkU3RhdGU9bnVsbCl9dmFyIHc9SHMobyk7aWYodyE9PW51bGwpe3cuZmxhZ3MmPS0yNTcsV3ModyxvLHUsaSx0KSx3Lm1vZGUmMSYmVnMoaSxmLHQpLHQ9dyxhPWY7dmFyIFM9dC51cGRhdGVRdWV1ZTtpZihTPT09bnVsbCl7dmFyIGs9bmV3IFNldDtrLmFkZChhKSx0LnVwZGF0ZVF1ZXVlPWt9ZWxzZSBTLmFkZChhKTticmVhayBlfWVsc2V7aWYoISh0JjEpKXtWcyhpLGYsdCksSG8oKTticmVhayBlfWE9RXJyb3IoeCg0MjYpKX19ZWxzZSBpZihRJiZ1Lm1vZGUmMSl7dmFyIE09SHMobyk7aWYoTSE9PW51bGwpeyEoTS5mbGFncyY2NTUzNikmJihNLmZsYWdzfD0yNTYpLFdzKE0sbyx1LGksdCksam8odm4oYSx1KSk7YnJlYWsgZX19aT1hPXZuKGEsdSkscmUhPT00JiYocmU9MiksSG49PT1udWxsP0huPVtpXTpIbi5wdXNoKGkpLGk9bztkb3tzd2l0Y2goaS50YWcpe2Nhc2UgMzppLmZsYWdzfD02NTUzNix0Jj0tdCxpLmxhbmVzfD10O3ZhciBkPVFhKGksYSx0KTtNcyhpLGQpO2JyZWFrIGU7Y2FzZSAxOnU9YTt2YXIgYz1pLnR5cGUscD1pLnN0YXRlTm9kZTtpZighKGkuZmxhZ3MmMTI4KSYmKHR5cGVvZiBjLmdldERlcml2ZWRTdGF0ZUZyb21FcnJvcj09ImZ1bmN0aW9uInx8cCE9PW51bGwmJnR5cGVvZiBwLmNvbXBvbmVudERpZENhdGNoPT0iZnVuY3Rpb24iJiYod3Q9PT1udWxsfHwhd3QuaGFzKHApKSkpe2kuZmxhZ3N8PTY1NTM2LHQmPS10LGkubGFuZXN8PXQ7dmFyIGc9R2EoaSx1LHQpO01zKGksZyk7YnJlYWsgZX19aT1pLnJldHVybn13aGlsZShpIT09bnVsbCl9ZmMobil9Y2F0Y2goQyl7dD1DLHRlPT09biYmbiE9PW51bGwmJih0ZT1uPW4ucmV0dXJuKTtjb250aW51ZX1icmVha313aGlsZSghMCl9ZnVuY3Rpb24gY2MoKXt2YXIgZT1jbC5jdXJyZW50O3JldHVybiBjbC5jdXJyZW50PWFsLGU9PT1udWxsP2FsOmV9ZnVuY3Rpb24gSG8oKXsocmU9PT0wfHxyZT09PTN8fHJlPT09MikmJihyZT00KSxpZT09PW51bGx8fCEoVXQmMjY4NDM1NDU1KSYmIShFbCYyNjg0MzU0NTUpfHxkdChpZSx1ZSl9ZnVuY3Rpb24gcGwoZSx0KXt2YXIgbj1GO0Z8PTI7dmFyIHI9Y2MoKTsoaWUhPT1lfHx1ZSE9PXQpJiYoWGU9bnVsbCxEdChlLHQpKTtkbyB0cnl7JGYoKTticmVha31jYXRjaChsKXthYyhlLGwpfXdoaWxlKCEwKTtpZihFbygpLEY9bixjbC5jdXJyZW50PXIsdGUhPT1udWxsKXRocm93IEVycm9yKHgoMjYxKSk7cmV0dXJuIGllPW51bGwsdWU9MCxyZX1mdW5jdGlvbiAkZigpe2Zvcig7dGUhPT1udWxsOylkYyh0ZSl9ZnVuY3Rpb24gRmYoKXtmb3IoO3RlIT09bnVsbCYmIXVkKCk7KWRjKHRlKX1mdW5jdGlvbiBkYyhlKXt2YXIgdD1oYyhlLmFsdGVybmF0ZSxlLE5lKTtlLm1lbW9pemVkUHJvcHM9ZS5wZW5kaW5nUHJvcHMsdD09PW51bGw/ZmMoZSk6dGU9dCxGby5jdXJyZW50PW51bGx9ZnVuY3Rpb24gZmMoZSl7dmFyIHQ9ZTtkb3t2YXIgbj10LmFsdGVybmF0ZTtpZihlPXQucmV0dXJuLHQuZmxhZ3MmMzI3Njgpe2lmKG49TGYobix0KSxuIT09bnVsbCl7bi5mbGFncyY9MzI3NjcsdGU9bjtyZXR1cm59aWYoZSE9PW51bGwpZS5mbGFnc3w9MzI3NjgsZS5zdWJ0cmVlRmxhZ3M9MCxlLmRlbGV0aW9ucz1udWxsO2Vsc2V7cmU9Nix0ZT1udWxsO3JldHVybn19ZWxzZSBpZihuPVRmKG4sdCxOZSksbiE9PW51bGwpe3RlPW47cmV0dXJufWlmKHQ9dC5zaWJsaW5nLHQhPT1udWxsKXt0ZT10O3JldHVybn10ZT10PWV9d2hpbGUodCE9PW51bGwpO3JlPT09MCYmKHJlPTUpfWZ1bmN0aW9uIEx0KGUsdCxuKXt2YXIgcj1BLGw9T2UudHJhbnNpdGlvbjt0cnl7T2UudHJhbnNpdGlvbj1udWxsLEE9MSxBZihlLHQsbixyKX1maW5hbGx5e09lLnRyYW5zaXRpb249bCxBPXJ9cmV0dXJuIG51bGx9ZnVuY3Rpb24gQWYoZSx0LG4scil7ZG8gY24oKTt3aGlsZShwdCE9PW51bGwpO2lmKEYmNil0aHJvdyBFcnJvcih4KDMyNykpO249ZS5maW5pc2hlZFdvcms7dmFyIGw9ZS5maW5pc2hlZExhbmVzO2lmKG49PT1udWxsKXJldHVybiBudWxsO2lmKGUuZmluaXNoZWRXb3JrPW51bGwsZS5maW5pc2hlZExhbmVzPTAsbj09PWUuY3VycmVudCl0aHJvdyBFcnJvcih4KDE3NykpO2UuY2FsbGJhY2tOb2RlPW51bGwsZS5jYWxsYmFja1ByaW9yaXR5PTA7dmFyIGk9bi5sYW5lc3xuLmNoaWxkTGFuZXM7aWYoZ2QoZSxpKSxlPT09aWUmJih0ZT1pZT1udWxsLHVlPTApLCEobi5zdWJ0cmVlRmxhZ3MmMjA2NCkmJiEobi5mbGFncyYyMDY0KXx8THJ8fChMcj0hMCxtYyhZcixmdW5jdGlvbigpe3JldHVybiBjbigpLG51bGx9KSksaT0obi5mbGFncyYxNTk5MCkhPT0wLG4uc3VidHJlZUZsYWdzJjE1OTkwfHxpKXtpPU9lLnRyYW5zaXRpb24sT2UudHJhbnNpdGlvbj1udWxsO3ZhciBvPUE7QT0xO3ZhciB1PUY7Rnw9NCxGby5jdXJyZW50PW51bGwsT2YoZSxuKSxvYyhuLGUpLGxmKFBpKSxacj0hIV9pLFBpPV9pPW51bGwsZS5jdXJyZW50PW4sSWYobiksYWQoKSxGPXUsQT1vLE9lLnRyYW5zaXRpb249aX1lbHNlIGUuY3VycmVudD1uO2lmKExyJiYoTHI9ITEscHQ9ZSxmbD1sKSxpPWUucGVuZGluZ0xhbmVzLGk9PT0wJiYod3Q9bnVsbCksZmQobi5zdGF0ZU5vZGUpLGplKGUsYigpKSx0IT09bnVsbClmb3Iocj1lLm9uUmVjb3ZlcmFibGVFcnJvcixuPTA7bjx0Lmxlbmd0aDtuKyspbD10W25dLHIobC52YWx1ZSx7Y29tcG9uZW50U3RhY2s6bC5zdGFjayxkaWdlc3Q6bC5kaWdlc3R9KTtpZihkbCl0aHJvdyBkbD0hMSxlPVlpLFlpPW51bGwsZTtyZXR1cm4gZmwmMSYmZS50YWchPT0wJiZjbigpLGk9ZS5wZW5kaW5nTGFuZXMsaSYxP2U9PT1YaT9XbisrOihXbj0wLFhpPWUpOlduPTAsQ3QoKSxudWxsfWZ1bmN0aW9uIGNuKCl7aWYocHQhPT1udWxsKXt2YXIgZT1RdShmbCksdD1PZS50cmFuc2l0aW9uLG49QTt0cnl7aWYoT2UudHJhbnNpdGlvbj1udWxsLEE9MTY+ZT8xNjplLHB0PT09bnVsbCl2YXIgcj0hMTtlbHNle2lmKGU9cHQscHQ9bnVsbCxmbD0wLEYmNil0aHJvdyBFcnJvcih4KDMzMSkpO3ZhciBsPUY7Zm9yKEZ8PTQsTD1lLmN1cnJlbnQ7TCE9PW51bGw7KXt2YXIgaT1MLG89aS5jaGlsZDtpZihMLmZsYWdzJjE2KXt2YXIgdT1pLmRlbGV0aW9ucztpZih1IT09bnVsbCl7Zm9yKHZhciBhPTA7YTx1Lmxlbmd0aDthKyspe3ZhciBmPXVbYV07Zm9yKEw9ZjtMIT09bnVsbDspe3ZhciBoPUw7c3dpdGNoKGgudGFnKXtjYXNlIDA6Y2FzZSAxMTpjYXNlIDE1OlZuKDgsaCxpKX12YXIgeT1oLmNoaWxkO2lmKHkhPT1udWxsKXkucmV0dXJuPWgsTD15O2Vsc2UgZm9yKDtMIT09bnVsbDspe2g9TDt2YXIgdj1oLnNpYmxpbmcsdz1oLnJldHVybjtpZihyYyhoKSxoPT09Zil7TD1udWxsO2JyZWFrfWlmKHYhPT1udWxsKXt2LnJldHVybj13LEw9djticmVha31MPXd9fX12YXIgUz1pLmFsdGVybmF0ZTtpZihTIT09bnVsbCl7dmFyIGs9Uy5jaGlsZDtpZihrIT09bnVsbCl7Uy5jaGlsZD1udWxsO2Rve3ZhciBNPWsuc2libGluZztrLnNpYmxpbmc9bnVsbCxrPU19d2hpbGUoayE9PW51bGwpfX1MPWl9fWlmKGkuc3VidHJlZUZsYWdzJjIwNjQmJm8hPT1udWxsKW8ucmV0dXJuPWksTD1vO2Vsc2UgZTpmb3IoO0whPT1udWxsOyl7aWYoaT1MLGkuZmxhZ3MmMjA0OClzd2l0Y2goaS50YWcpe2Nhc2UgMDpjYXNlIDExOmNhc2UgMTU6Vm4oOSxpLGkucmV0dXJuKX12YXIgZD1pLnNpYmxpbmc7aWYoZCE9PW51bGwpe2QucmV0dXJuPWkucmV0dXJuLEw9ZDticmVhayBlfUw9aS5yZXR1cm59fXZhciBjPWUuY3VycmVudDtmb3IoTD1jO0whPT1udWxsOyl7bz1MO3ZhciBwPW8uY2hpbGQ7aWYoby5zdWJ0cmVlRmxhZ3MmMjA2NCYmcCE9PW51bGwpcC5yZXR1cm49byxMPXA7ZWxzZSBlOmZvcihvPWM7TCE9PW51bGw7KXtpZih1PUwsdS5mbGFncyYyMDQ4KXRyeXtzd2l0Y2godS50YWcpe2Nhc2UgMDpjYXNlIDExOmNhc2UgMTU6TmwoOSx1KX19Y2F0Y2goQyl7Sih1LHUucmV0dXJuLEMpfWlmKHU9PT1vKXtMPW51bGw7YnJlYWsgZX12YXIgZz11LnNpYmxpbmc7aWYoZyE9PW51bGwpe2cucmV0dXJuPXUucmV0dXJuLEw9ZzticmVhayBlfUw9dS5yZXR1cm59fWlmKEY9bCxDdCgpLFFlJiZ0eXBlb2YgUWUub25Qb3N0Q29tbWl0RmliZXJSb290PT0iZnVuY3Rpb24iKXRyeXtRZS5vblBvc3RDb21taXRGaWJlclJvb3QodmwsZSl9Y2F0Y2h7fXI9ITB9cmV0dXJuIHJ9ZmluYWxseXtBPW4sT2UudHJhbnNpdGlvbj10fX1yZXR1cm4hMX1mdW5jdGlvbiBydShlLHQsbil7dD12bihuLHQpLHQ9UWEoZSx0LDEpLGU9Z3QoZSx0LDEpLHQ9dmUoKSxlIT09bnVsbCYmKGFyKGUsMSx0KSxqZShlLHQpKX1mdW5jdGlvbiBKKGUsdCxuKXtpZihlLnRhZz09PTMpcnUoZSxlLG4pO2Vsc2UgZm9yKDt0IT09bnVsbDspe2lmKHQudGFnPT09Myl7cnUodCxlLG4pO2JyZWFrfWVsc2UgaWYodC50YWc9PT0xKXt2YXIgcj10LnN0YXRlTm9kZTtpZih0eXBlb2YgdC50eXBlLmdldERlcml2ZWRTdGF0ZUZyb21FcnJvcj09ImZ1bmN0aW9uInx8dHlwZW9mIHIuY29tcG9uZW50RGlkQ2F0Y2g9PSJmdW5jdGlvbiImJih3dD09PW51bGx8fCF3dC5oYXMocikpKXtlPXZuKG4sZSksZT1HYSh0LGUsMSksdD1ndCh0LGUsMSksZT12ZSgpLHQhPT1udWxsJiYoYXIodCwxLGUpLGplKHQsZSkpO2JyZWFrfX10PXQucmV0dXJufX1mdW5jdGlvbiBVZihlLHQsbil7dmFyIHI9ZS5waW5nQ2FjaGU7ciE9PW51bGwmJnIuZGVsZXRlKHQpLHQ9dmUoKSxlLnBpbmdlZExhbmVzfD1lLnN1c3BlbmRlZExhbmVzJm4saWU9PT1lJiYodWUmbik9PT1uJiYocmU9PT00fHxyZT09PTMmJih1ZSYxMzAwMjM0MjQpPT09dWUmJjUwMD5iKCktVW8/RHQoZSwwKTpBb3w9biksamUoZSx0KX1mdW5jdGlvbiBwYyhlLHQpe3Q9PT0wJiYoZS5tb2RlJjE/KHQ9U3IsU3I8PD0xLCEoU3ImMTMwMDIzNDI0KSYmKFNyPTQxOTQzMDQpKTp0PTEpO3ZhciBuPXZlKCk7ZT1udChlLHQpLGUhPT1udWxsJiYoYXIoZSx0LG4pLGplKGUsbikpfWZ1bmN0aW9uIEJmKGUpe3ZhciB0PWUubWVtb2l6ZWRTdGF0ZSxuPTA7dCE9PW51bGwmJihuPXQucmV0cnlMYW5lKSxwYyhlLG4pfWZ1bmN0aW9uIFZmKGUsdCl7dmFyIG49MDtzd2l0Y2goZS50YWcpe2Nhc2UgMTM6dmFyIHI9ZS5zdGF0ZU5vZGUsbD1lLm1lbW9pemVkU3RhdGU7bCE9PW51bGwmJihuPWwucmV0cnlMYW5lKTticmVhaztjYXNlIDE5OnI9ZS5zdGF0ZU5vZGU7YnJlYWs7ZGVmYXVsdDp0aHJvdyBFcnJvcih4KDMxNCkpfXIhPT1udWxsJiZyLmRlbGV0ZSh0KSxwYyhlLG4pfXZhciBoYztoYz1mdW5jdGlvbihlLHQsbil7aWYoZSE9PW51bGwpaWYoZS5tZW1vaXplZFByb3BzIT09dC5wZW5kaW5nUHJvcHN8fFNlLmN1cnJlbnQpeGU9ITA7ZWxzZXtpZighKGUubGFuZXMmbikmJiEodC5mbGFncyYxMjgpKXJldHVybiB4ZT0hMSx6ZihlLHQsbik7eGU9ISEoZS5mbGFncyYxMzEwNzIpfWVsc2UgeGU9ITEsUSYmdC5mbGFncyYxMDQ4NTc2JiZnYSh0LHJsLHQuaW5kZXgpO3N3aXRjaCh0LmxhbmVzPTAsdC50YWcpe2Nhc2UgMjp2YXIgcj10LnR5cGU7QnIoZSx0KSxlPXQucGVuZGluZ1Byb3BzO3ZhciBsPWZuKHQscGUuY3VycmVudCk7YW4odCxuKSxsPU9vKG51bGwsdCxyLGUsbCxuKTt2YXIgaT1JbygpO3JldHVybiB0LmZsYWdzfD0xLHR5cGVvZiBsPT0ib2JqZWN0IiYmbCE9PW51bGwmJnR5cGVvZiBsLnJlbmRlcj09ImZ1bmN0aW9uIiYmbC4kJHR5cGVvZj09PXZvaWQgMD8odC50YWc9MSx0Lm1lbW9pemVkU3RhdGU9bnVsbCx0LnVwZGF0ZVF1ZXVlPW51bGwsa2Uocik/KGk9ITAsdGwodCkpOmk9ITEsdC5tZW1vaXplZFN0YXRlPWwuc3RhdGUhPT1udWxsJiZsLnN0YXRlIT09dm9pZCAwP2wuc3RhdGU6bnVsbCxQbyh0KSxsLnVwZGF0ZXI9amwsdC5zdGF0ZU5vZGU9bCxsLl9yZWFjdEludGVybmFscz10LCRpKHQscixlLG4pLHQ9VWkobnVsbCx0LHIsITAsaSxuKSk6KHQudGFnPTAsUSYmaSYmU28odCksbWUobnVsbCx0LGwsbiksdD10LmNoaWxkKSx0O2Nhc2UgMTY6cj10LmVsZW1lbnRUeXBlO2U6e3N3aXRjaChCcihlLHQpLGU9dC5wZW5kaW5nUHJvcHMsbD1yLl9pbml0LHI9bChyLl9wYXlsb2FkKSx0LnR5cGU9cixsPXQudGFnPVdmKHIpLGU9JGUocixlKSxsKXtjYXNlIDA6dD1BaShudWxsLHQscixlLG4pO2JyZWFrIGU7Y2FzZSAxOnQ9R3MobnVsbCx0LHIsZSxuKTticmVhayBlO2Nhc2UgMTE6dD1LcyhudWxsLHQscixlLG4pO2JyZWFrIGU7Y2FzZSAxNDp0PVFzKG51bGwsdCxyLCRlKHIudHlwZSxlKSxuKTticmVhayBlfXRocm93IEVycm9yKHgoMzA2LHIsIiIpKX1yZXR1cm4gdDtjYXNlIDA6cmV0dXJuIHI9dC50eXBlLGw9dC5wZW5kaW5nUHJvcHMsbD10LmVsZW1lbnRUeXBlPT09cj9sOiRlKHIsbCksQWkoZSx0LHIsbCxuKTtjYXNlIDE6cmV0dXJuIHI9dC50eXBlLGw9dC5wZW5kaW5nUHJvcHMsbD10LmVsZW1lbnRUeXBlPT09cj9sOiRlKHIsbCksR3MoZSx0LHIsbCxuKTtjYXNlIDM6ZTp7aWYoSmEodCksZT09PW51bGwpdGhyb3cgRXJyb3IoeCgzODcpKTtyPXQucGVuZGluZ1Byb3BzLGk9dC5tZW1vaXplZFN0YXRlLGw9aS5lbGVtZW50LE5hKGUsdCksb2wodCxyLG51bGwsbik7dmFyIG89dC5tZW1vaXplZFN0YXRlO2lmKHI9by5lbGVtZW50LGkuaXNEZWh5ZHJhdGVkKWlmKGk9e2VsZW1lbnQ6cixpc0RlaHlkcmF0ZWQ6ITEsY2FjaGU6by5jYWNoZSxwZW5kaW5nU3VzcGVuc2VCb3VuZGFyaWVzOm8ucGVuZGluZ1N1c3BlbnNlQm91bmRhcmllcyx0cmFuc2l0aW9uczpvLnRyYW5zaXRpb25zfSx0LnVwZGF0ZVF1ZXVlLmJhc2VTdGF0ZT1pLHQubWVtb2l6ZWRTdGF0ZT1pLHQuZmxhZ3MmMjU2KXtsPXZuKEVycm9yKHgoNDIzKSksdCksdD1ZcyhlLHQscixuLGwpO2JyZWFrIGV9ZWxzZSBpZihyIT09bCl7bD12bihFcnJvcih4KDQyNCkpLHQpLHQ9WXMoZSx0LHIsbixsKTticmVhayBlfWVsc2UgZm9yKEVlPXl0KHQuc3RhdGVOb2RlLmNvbnRhaW5lckluZm8uZmlyc3RDaGlsZCksQ2U9dCxRPSEwLEFlPW51bGwsbj1rYSh0LG51bGwscixuKSx0LmNoaWxkPW47bjspbi5mbGFncz1uLmZsYWdzJi0zfDQwOTYsbj1uLnNpYmxpbmc7ZWxzZXtpZihwbigpLHI9PT1sKXt0PXJ0KGUsdCxuKTticmVhayBlfW1lKGUsdCxyLG4pfXQ9dC5jaGlsZH1yZXR1cm4gdDtjYXNlIDU6cmV0dXJuIEVhKHQpLGU9PT1udWxsJiZJaSh0KSxyPXQudHlwZSxsPXQucGVuZGluZ1Byb3BzLGk9ZSE9PW51bGw/ZS5tZW1vaXplZFByb3BzOm51bGwsbz1sLmNoaWxkcmVuLHppKHIsbCk/bz1udWxsOmkhPT1udWxsJiZ6aShyLGkpJiYodC5mbGFnc3w9MzIpLFphKGUsdCksbWUoZSx0LG8sbiksdC5jaGlsZDtjYXNlIDY6cmV0dXJuIGU9PT1udWxsJiZJaSh0KSxudWxsO2Nhc2UgMTM6cmV0dXJuIHFhKGUsdCxuKTtjYXNlIDQ6cmV0dXJuIHpvKHQsdC5zdGF0ZU5vZGUuY29udGFpbmVySW5mbykscj10LnBlbmRpbmdQcm9wcyxlPT09bnVsbD90LmNoaWxkPWhuKHQsbnVsbCxyLG4pOm1lKGUsdCxyLG4pLHQuY2hpbGQ7Y2FzZSAxMTpyZXR1cm4gcj10LnR5cGUsbD10LnBlbmRpbmdQcm9wcyxsPXQuZWxlbWVudFR5cGU9PT1yP2w6JGUocixsKSxLcyhlLHQscixsLG4pO2Nhc2UgNzpyZXR1cm4gbWUoZSx0LHQucGVuZGluZ1Byb3BzLG4pLHQuY2hpbGQ7Y2FzZSA4OnJldHVybiBtZShlLHQsdC5wZW5kaW5nUHJvcHMuY2hpbGRyZW4sbiksdC5jaGlsZDtjYXNlIDEyOnJldHVybiBtZShlLHQsdC5wZW5kaW5nUHJvcHMuY2hpbGRyZW4sbiksdC5jaGlsZDtjYXNlIDEwOmU6e2lmKHI9dC50eXBlLl9jb250ZXh0LGw9dC5wZW5kaW5nUHJvcHMsaT10Lm1lbW9pemVkUHJvcHMsbz1sLnZhbHVlLFYobGwsci5fY3VycmVudFZhbHVlKSxyLl9jdXJyZW50VmFsdWU9byxpIT09bnVsbClpZihWZShpLnZhbHVlLG8pKXtpZihpLmNoaWxkcmVuPT09bC5jaGlsZHJlbiYmIVNlLmN1cnJlbnQpe3Q9cnQoZSx0LG4pO2JyZWFrIGV9fWVsc2UgZm9yKGk9dC5jaGlsZCxpIT09bnVsbCYmKGkucmV0dXJuPXQpO2khPT1udWxsOyl7dmFyIHU9aS5kZXBlbmRlbmNpZXM7aWYodSE9PW51bGwpe289aS5jaGlsZDtmb3IodmFyIGE9dS5maXJzdENvbnRleHQ7YSE9PW51bGw7KXtpZihhLmNvbnRleHQ9PT1yKXtpZihpLnRhZz09PTEpe2E9YmUoLTEsbiYtbiksYS50YWc9Mjt2YXIgZj1pLnVwZGF0ZVF1ZXVlO2lmKGYhPT1udWxsKXtmPWYuc2hhcmVkO3ZhciBoPWYucGVuZGluZztoPT09bnVsbD9hLm5leHQ9YTooYS5uZXh0PWgubmV4dCxoLm5leHQ9YSksZi5wZW5kaW5nPWF9fWkubGFuZXN8PW4sYT1pLmFsdGVybmF0ZSxhIT09bnVsbCYmKGEubGFuZXN8PW4pLERpKGkucmV0dXJuLG4sdCksdS5sYW5lc3w9bjticmVha31hPWEubmV4dH19ZWxzZSBpZihpLnRhZz09PTEwKW89aS50eXBlPT09dC50eXBlP251bGw6aS5jaGlsZDtlbHNlIGlmKGkudGFnPT09MTgpe2lmKG89aS5yZXR1cm4sbz09PW51bGwpdGhyb3cgRXJyb3IoeCgzNDEpKTtvLmxhbmVzfD1uLHU9by5hbHRlcm5hdGUsdSE9PW51bGwmJih1LmxhbmVzfD1uKSxEaShvLG4sdCksbz1pLnNpYmxpbmd9ZWxzZSBvPWkuY2hpbGQ7aWYobyE9PW51bGwpby5yZXR1cm49aTtlbHNlIGZvcihvPWk7byE9PW51bGw7KXtpZihvPT09dCl7bz1udWxsO2JyZWFrfWlmKGk9by5zaWJsaW5nLGkhPT1udWxsKXtpLnJldHVybj1vLnJldHVybixvPWk7YnJlYWt9bz1vLnJldHVybn1pPW99bWUoZSx0LGwuY2hpbGRyZW4sbiksdD10LmNoaWxkfXJldHVybiB0O2Nhc2UgOTpyZXR1cm4gbD10LnR5cGUscj10LnBlbmRpbmdQcm9wcy5jaGlsZHJlbixhbih0LG4pLGw9SWUobCkscj1yKGwpLHQuZmxhZ3N8PTEsbWUoZSx0LHIsbiksdC5jaGlsZDtjYXNlIDE0OnJldHVybiByPXQudHlwZSxsPSRlKHIsdC5wZW5kaW5nUHJvcHMpLGw9JGUoci50eXBlLGwpLFFzKGUsdCxyLGwsbik7Y2FzZSAxNTpyZXR1cm4gWWEoZSx0LHQudHlwZSx0LnBlbmRpbmdQcm9wcyxuKTtjYXNlIDE3OnJldHVybiByPXQudHlwZSxsPXQucGVuZGluZ1Byb3BzLGw9dC5lbGVtZW50VHlwZT09PXI/bDokZShyLGwpLEJyKGUsdCksdC50YWc9MSxrZShyKT8oZT0hMCx0bCh0KSk6ZT0hMSxhbih0LG4pLEthKHQscixsKSwkaSh0LHIsbCxuKSxVaShudWxsLHQsciwhMCxlLG4pO2Nhc2UgMTk6cmV0dXJuIGJhKGUsdCxuKTtjYXNlIDIyOnJldHVybiBYYShlLHQsbil9dGhyb3cgRXJyb3IoeCgxNTYsdC50YWcpKX07ZnVuY3Rpb24gbWMoZSx0KXtyZXR1cm4gVnUoZSx0KX1mdW5jdGlvbiBIZihlLHQsbixyKXt0aGlzLnRhZz1lLHRoaXMua2V5PW4sdGhpcy5zaWJsaW5nPXRoaXMuY2hpbGQ9dGhpcy5yZXR1cm49dGhpcy5zdGF0ZU5vZGU9dGhpcy50eXBlPXRoaXMuZWxlbWVudFR5cGU9bnVsbCx0aGlzLmluZGV4PTAsdGhpcy5yZWY9bnVsbCx0aGlzLnBlbmRpbmdQcm9wcz10LHRoaXMuZGVwZW5kZW5jaWVzPXRoaXMubWVtb2l6ZWRTdGF0ZT10aGlzLnVwZGF0ZVF1ZXVlPXRoaXMubWVtb2l6ZWRQcm9wcz1udWxsLHRoaXMubW9kZT1yLHRoaXMuc3VidHJlZUZsYWdzPXRoaXMuZmxhZ3M9MCx0aGlzLmRlbGV0aW9ucz1udWxsLHRoaXMuY2hpbGRMYW5lcz10aGlzLmxhbmVzPTAsdGhpcy5hbHRlcm5hdGU9bnVsbH1mdW5jdGlvbiBSZShlLHQsbixyKXtyZXR1cm4gbmV3IEhmKGUsdCxuLHIpfWZ1bmN0aW9uIFdvKGUpe3JldHVybiBlPWUucHJvdG90eXBlLCEoIWV8fCFlLmlzUmVhY3RDb21wb25lbnQpfWZ1bmN0aW9uIFdmKGUpe2lmKHR5cGVvZiBlPT0iZnVuY3Rpb24iKXJldHVybiBXbyhlKT8xOjA7aWYoZSE9bnVsbCl7aWYoZT1lLiQkdHlwZW9mLGU9PT11bylyZXR1cm4gMTE7aWYoZT09PWFvKXJldHVybiAxNH1yZXR1cm4gMn1mdW5jdGlvbiBTdChlLHQpe3ZhciBuPWUuYWx0ZXJuYXRlO3JldHVybiBuPT09bnVsbD8obj1SZShlLnRhZyx0LGUua2V5LGUubW9kZSksbi5lbGVtZW50VHlwZT1lLmVsZW1lbnRUeXBlLG4udHlwZT1lLnR5cGUsbi5zdGF0ZU5vZGU9ZS5zdGF0ZU5vZGUsbi5hbHRlcm5hdGU9ZSxlLmFsdGVybmF0ZT1uKToobi5wZW5kaW5nUHJvcHM9dCxuLnR5cGU9ZS50eXBlLG4uZmxhZ3M9MCxuLnN1YnRyZWVGbGFncz0wLG4uZGVsZXRpb25zPW51bGwpLG4uZmxhZ3M9ZS5mbGFncyYxNDY4MDA2NCxuLmNoaWxkTGFuZXM9ZS5jaGlsZExhbmVzLG4ubGFuZXM9ZS5sYW5lcyxuLmNoaWxkPWUuY2hpbGQsbi5tZW1vaXplZFByb3BzPWUubWVtb2l6ZWRQcm9wcyxuLm1lbW9pemVkU3RhdGU9ZS5tZW1vaXplZFN0YXRlLG4udXBkYXRlUXVldWU9ZS51cGRhdGVRdWV1ZSx0PWUuZGVwZW5kZW5jaWVzLG4uZGVwZW5kZW5jaWVzPXQ9PT1udWxsP251bGw6e2xhbmVzOnQubGFuZXMsZmlyc3RDb250ZXh0OnQuZmlyc3RDb250ZXh0fSxuLnNpYmxpbmc9ZS5zaWJsaW5nLG4uaW5kZXg9ZS5pbmRleCxuLnJlZj1lLnJlZixufWZ1bmN0aW9uIFdyKGUsdCxuLHIsbCxpKXt2YXIgbz0yO2lmKHI9ZSx0eXBlb2YgZT09ImZ1bmN0aW9uIilXbyhlKSYmKG89MSk7ZWxzZSBpZih0eXBlb2YgZT09InN0cmluZyIpbz01O2Vsc2UgZTpzd2l0Y2goZSl7Y2FzZSBHdDpyZXR1cm4gTXQobi5jaGlsZHJlbixsLGksdCk7Y2FzZSBzbzpvPTgsbHw9ODticmVhaztjYXNlIHNpOnJldHVybiBlPVJlKDEyLG4sdCxsfDIpLGUuZWxlbWVudFR5cGU9c2ksZS5sYW5lcz1pLGU7Y2FzZSB1aTpyZXR1cm4gZT1SZSgxMyxuLHQsbCksZS5lbGVtZW50VHlwZT11aSxlLmxhbmVzPWksZTtjYXNlIGFpOnJldHVybiBlPVJlKDE5LG4sdCxsKSxlLmVsZW1lbnRUeXBlPWFpLGUubGFuZXM9aSxlO2Nhc2UgRXU6cmV0dXJuIENsKG4sbCxpLHQpO2RlZmF1bHQ6aWYodHlwZW9mIGU9PSJvYmplY3QiJiZlIT09bnVsbClzd2l0Y2goZS4kJHR5cGVvZil7Y2FzZSBqdTpvPTEwO2JyZWFrIGU7Y2FzZSBOdTpvPTk7YnJlYWsgZTtjYXNlIHVvOm89MTE7YnJlYWsgZTtjYXNlIGFvOm89MTQ7YnJlYWsgZTtjYXNlIHV0Om89MTYscj1udWxsO2JyZWFrIGV9dGhyb3cgRXJyb3IoeCgxMzAsZT09bnVsbD9lOnR5cGVvZiBlLCIiKSl9cmV0dXJuIHQ9UmUobyxuLHQsbCksdC5lbGVtZW50VHlwZT1lLHQudHlwZT1yLHQubGFuZXM9aSx0fWZ1bmN0aW9uIE10KGUsdCxuLHIpe3JldHVybiBlPVJlKDcsZSxyLHQpLGUubGFuZXM9bixlfWZ1bmN0aW9uIENsKGUsdCxuLHIpe3JldHVybiBlPVJlKDIyLGUscix0KSxlLmVsZW1lbnRUeXBlPUV1LGUubGFuZXM9bixlLnN0YXRlTm9kZT17aXNIaWRkZW46ITF9LGV9ZnVuY3Rpb24gcmkoZSx0LG4pe3JldHVybiBlPVJlKDYsZSxudWxsLHQpLGUubGFuZXM9bixlfWZ1bmN0aW9uIGxpKGUsdCxuKXtyZXR1cm4gdD1SZSg0LGUuY2hpbGRyZW4hPT1udWxsP2UuY2hpbGRyZW46W10sZS5rZXksdCksdC5sYW5lcz1uLHQuc3RhdGVOb2RlPXtjb250YWluZXJJbmZvOmUuY29udGFpbmVySW5mbyxwZW5kaW5nQ2hpbGRyZW46bnVsbCxpbXBsZW1lbnRhdGlvbjplLmltcGxlbWVudGF0aW9ufSx0fWZ1bmN0aW9uIEtmKGUsdCxuLHIsbCl7dGhpcy50YWc9dCx0aGlzLmNvbnRhaW5lckluZm89ZSx0aGlzLmZpbmlzaGVkV29yaz10aGlzLnBpbmdDYWNoZT10aGlzLmN1cnJlbnQ9dGhpcy5wZW5kaW5nQ2hpbGRyZW49bnVsbCx0aGlzLnRpbWVvdXRIYW5kbGU9LTEsdGhpcy5jYWxsYmFja05vZGU9dGhpcy5wZW5kaW5nQ29udGV4dD10aGlzLmNvbnRleHQ9bnVsbCx0aGlzLmNhbGxiYWNrUHJpb3JpdHk9MCx0aGlzLmV2ZW50VGltZXM9RmwoMCksdGhpcy5leHBpcmF0aW9uVGltZXM9RmwoLTEpLHRoaXMuZW50YW5nbGVkTGFuZXM9dGhpcy5maW5pc2hlZExhbmVzPXRoaXMubXV0YWJsZVJlYWRMYW5lcz10aGlzLmV4cGlyZWRMYW5lcz10aGlzLnBpbmdlZExhbmVzPXRoaXMuc3VzcGVuZGVkTGFuZXM9dGhpcy5wZW5kaW5nTGFuZXM9MCx0aGlzLmVudGFuZ2xlbWVudHM9RmwoMCksdGhpcy5pZGVudGlmaWVyUHJlZml4PXIsdGhpcy5vblJlY292ZXJhYmxlRXJyb3I9bCx0aGlzLm11dGFibGVTb3VyY2VFYWdlckh5ZHJhdGlvbkRhdGE9bnVsbH1mdW5jdGlvbiBLbyhlLHQsbixyLGwsaSxvLHUsYSl7cmV0dXJuIGU9bmV3IEtmKGUsdCxuLHUsYSksdD09PTE/KHQ9MSxpPT09ITAmJih0fD04KSk6dD0wLGk9UmUoMyxudWxsLG51bGwsdCksZS5jdXJyZW50PWksaS5zdGF0ZU5vZGU9ZSxpLm1lbW9pemVkU3RhdGU9e2VsZW1lbnQ6cixpc0RlaHlkcmF0ZWQ6bixjYWNoZTpudWxsLHRyYW5zaXRpb25zOm51bGwscGVuZGluZ1N1c3BlbnNlQm91bmRhcmllczpudWxsfSxQbyhpKSxlfWZ1bmN0aW9uIFFmKGUsdCxuKXt2YXIgcj0zPGFyZ3VtZW50cy5sZW5ndGgmJmFyZ3VtZW50c1szXSE9PXZvaWQgMD9hcmd1bWVudHNbM106bnVsbDtyZXR1cm57JCR0eXBlb2Y6UXQsa2V5OnI9PW51bGw/bnVsbDoiIityLGNoaWxkcmVuOmUsY29udGFpbmVySW5mbzp0LGltcGxlbWVudGF0aW9uOm59fWZ1bmN0aW9uIHZjKGUpe2lmKCFlKXJldHVybiBqdDtlPWUuX3JlYWN0SW50ZXJuYWxzO2U6e2lmKEh0KGUpIT09ZXx8ZS50YWchPT0xKXRocm93IEVycm9yKHgoMTcwKSk7dmFyIHQ9ZTtkb3tzd2l0Y2godC50YWcpe2Nhc2UgMzp0PXQuc3RhdGVOb2RlLmNvbnRleHQ7YnJlYWsgZTtjYXNlIDE6aWYoa2UodC50eXBlKSl7dD10LnN0YXRlTm9kZS5fX3JlYWN0SW50ZXJuYWxNZW1vaXplZE1lcmdlZENoaWxkQ29udGV4dDticmVhayBlfX10PXQucmV0dXJufXdoaWxlKHQhPT1udWxsKTt0aHJvdyBFcnJvcih4KDE3MSkpfWlmKGUudGFnPT09MSl7dmFyIG49ZS50eXBlO2lmKGtlKG4pKXJldHVybiB2YShlLG4sdCl9cmV0dXJuIHR9ZnVuY3Rpb24geWMoZSx0LG4scixsLGksbyx1LGEpe3JldHVybiBlPUtvKG4sciwhMCxlLGwsaSxvLHUsYSksZS5jb250ZXh0PXZjKG51bGwpLG49ZS5jdXJyZW50LHI9dmUoKSxsPXh0KG4pLGk9YmUocixsKSxpLmNhbGxiYWNrPXQ/P251bGwsZ3QobixpLGwpLGUuY3VycmVudC5sYW5lcz1sLGFyKGUsbCxyKSxqZShlLHIpLGV9ZnVuY3Rpb24gX2woZSx0LG4scil7dmFyIGw9dC5jdXJyZW50LGk9dmUoKSxvPXh0KGwpO3JldHVybiBuPXZjKG4pLHQuY29udGV4dD09PW51bGw/dC5jb250ZXh0PW46dC5wZW5kaW5nQ29udGV4dD1uLHQ9YmUoaSxvKSx0LnBheWxvYWQ9e2VsZW1lbnQ6ZX0scj1yPT09dm9pZCAwP251bGw6cixyIT09bnVsbCYmKHQuY2FsbGJhY2s9ciksZT1ndChsLHQsbyksZSE9PW51bGwmJihCZShlLGwsbyxpKSxGcihlLGwsbykpLG99ZnVuY3Rpb24gaGwoZSl7aWYoZT1lLmN1cnJlbnQsIWUuY2hpbGQpcmV0dXJuIG51bGw7c3dpdGNoKGUuY2hpbGQudGFnKXtjYXNlIDU6cmV0dXJuIGUuY2hpbGQuc3RhdGVOb2RlO2RlZmF1bHQ6cmV0dXJuIGUuY2hpbGQuc3RhdGVOb2RlfX1mdW5jdGlvbiBsdShlLHQpe2lmKGU9ZS5tZW1vaXplZFN0YXRlLGUhPT1udWxsJiZlLmRlaHlkcmF0ZWQhPT1udWxsKXt2YXIgbj1lLnJldHJ5TGFuZTtlLnJldHJ5TGFuZT1uIT09MCYmbjx0P246dH19ZnVuY3Rpb24gUW8oZSx0KXtsdShlLHQpLChlPWUuYWx0ZXJuYXRlKSYmbHUoZSx0KX1mdW5jdGlvbiBHZigpe3JldHVybiBudWxsfXZhciBnYz10eXBlb2YgcmVwb3J0RXJyb3I9PSJmdW5jdGlvbiI/cmVwb3J0RXJyb3I6ZnVuY3Rpb24oZSl7Y29uc29sZS5lcnJvcihlKX07ZnVuY3Rpb24gR28oZSl7dGhpcy5faW50ZXJuYWxSb290PWV9UGwucHJvdG90eXBlLnJlbmRlcj1Hby5wcm90b3R5cGUucmVuZGVyPWZ1bmN0aW9uKGUpe3ZhciB0PXRoaXMuX2ludGVybmFsUm9vdDtpZih0PT09bnVsbCl0aHJvdyBFcnJvcih4KDQwOSkpO19sKGUsdCxudWxsLG51bGwpfTtQbC5wcm90b3R5cGUudW5tb3VudD1Hby5wcm90b3R5cGUudW5tb3VudD1mdW5jdGlvbigpe3ZhciBlPXRoaXMuX2ludGVybmFsUm9vdDtpZihlIT09bnVsbCl7dGhpcy5faW50ZXJuYWxSb290PW51bGw7dmFyIHQ9ZS5jb250YWluZXJJbmZvO0J0KGZ1bmN0aW9uKCl7X2wobnVsbCxlLG51bGwsbnVsbCl9KSx0W3R0XT1udWxsfX07ZnVuY3Rpb24gUGwoZSl7dGhpcy5faW50ZXJuYWxSb290PWV9UGwucHJvdG90eXBlLnVuc3RhYmxlX3NjaGVkdWxlSHlkcmF0aW9uPWZ1bmN0aW9uKGUpe2lmKGUpe3ZhciB0PVh1KCk7ZT17YmxvY2tlZE9uOm51bGwsdGFyZ2V0OmUscHJpb3JpdHk6dH07Zm9yKHZhciBuPTA7bjxjdC5sZW5ndGgmJnQhPT0wJiZ0PGN0W25dLnByaW9yaXR5O24rKyk7Y3Quc3BsaWNlKG4sMCxlKSxuPT09MCYmSnUoZSl9fTtmdW5jdGlvbiBZbyhlKXtyZXR1cm4hKCFlfHxlLm5vZGVUeXBlIT09MSYmZS5ub2RlVHlwZSE9PTkmJmUubm9kZVR5cGUhPT0xMSl9ZnVuY3Rpb24gemwoZSl7cmV0dXJuISghZXx8ZS5ub2RlVHlwZSE9PTEmJmUubm9kZVR5cGUhPT05JiZlLm5vZGVUeXBlIT09MTEmJihlLm5vZGVUeXBlIT09OHx8ZS5ub2RlVmFsdWUhPT0iIHJlYWN0LW1vdW50LXBvaW50LXVuc3RhYmxlICIpKX1mdW5jdGlvbiBpdSgpe31mdW5jdGlvbiBZZihlLHQsbixyLGwpe2lmKGwpe2lmKHR5cGVvZiByPT0iZnVuY3Rpb24iKXt2YXIgaT1yO3I9ZnVuY3Rpb24oKXt2YXIgZj1obChvKTtpLmNhbGwoZil9fXZhciBvPXljKHQscixlLDAsbnVsbCwhMSwhMSwiIixpdSk7cmV0dXJuIGUuX3JlYWN0Um9vdENvbnRhaW5lcj1vLGVbdHRdPW8uY3VycmVudCxibihlLm5vZGVUeXBlPT09OD9lLnBhcmVudE5vZGU6ZSksQnQoKSxvfWZvcig7bD1lLmxhc3RDaGlsZDspZS5yZW1vdmVDaGlsZChsKTtpZih0eXBlb2Ygcj09ImZ1bmN0aW9uIil7dmFyIHU9cjtyPWZ1bmN0aW9uKCl7dmFyIGY9aGwoYSk7dS5jYWxsKGYpfX12YXIgYT1LbyhlLDAsITEsbnVsbCxudWxsLCExLCExLCIiLGl1KTtyZXR1cm4gZS5fcmVhY3RSb290Q29udGFpbmVyPWEsZVt0dF09YS5jdXJyZW50LGJuKGUubm9kZVR5cGU9PT04P2UucGFyZW50Tm9kZTplKSxCdChmdW5jdGlvbigpe19sKHQsYSxuLHIpfSksYX1mdW5jdGlvbiBUbChlLHQsbixyLGwpe3ZhciBpPW4uX3JlYWN0Um9vdENvbnRhaW5lcjtpZihpKXt2YXIgbz1pO2lmKHR5cGVvZiBsPT0iZnVuY3Rpb24iKXt2YXIgdT1sO2w9ZnVuY3Rpb24oKXt2YXIgYT1obChvKTt1LmNhbGwoYSl9fV9sKHQsbyxlLGwpfWVsc2Ugbz1ZZihuLHQsZSxsLHIpO3JldHVybiBobChvKX1HdT1mdW5jdGlvbihlKXtzd2l0Y2goZS50YWcpe2Nhc2UgMzp2YXIgdD1lLnN0YXRlTm9kZTtpZih0LmN1cnJlbnQubWVtb2l6ZWRTdGF0ZS5pc0RlaHlkcmF0ZWQpe3ZhciBuPUluKHQucGVuZGluZ0xhbmVzKTtuIT09MCYmKHBvKHQsbnwxKSxqZSh0LGIoKSksIShGJjYpJiYoeW49YigpKzUwMCxDdCgpKSl9YnJlYWs7Y2FzZSAxMzpCdChmdW5jdGlvbigpe3ZhciByPW50KGUsMSk7aWYociE9PW51bGwpe3ZhciBsPXZlKCk7QmUocixlLDEsbCl9fSksUW8oZSwxKX19O2hvPWZ1bmN0aW9uKGUpe2lmKGUudGFnPT09MTMpe3ZhciB0PW50KGUsMTM0MjE3NzI4KTtpZih0IT09bnVsbCl7dmFyIG49dmUoKTtCZSh0LGUsMTM0MjE3NzI4LG4pfVFvKGUsMTM0MjE3NzI4KX19O1l1PWZ1bmN0aW9uKGUpe2lmKGUudGFnPT09MTMpe3ZhciB0PXh0KGUpLG49bnQoZSx0KTtpZihuIT09bnVsbCl7dmFyIHI9dmUoKTtCZShuLGUsdCxyKX1RbyhlLHQpfX07WHU9ZnVuY3Rpb24oKXtyZXR1cm4gQX07WnU9ZnVuY3Rpb24oZSx0KXt2YXIgbj1BO3RyeXtyZXR1cm4gQT1lLHQoKX1maW5hbGx5e0E9bn19O3dpPWZ1bmN0aW9uKGUsdCxuKXtzd2l0Y2godCl7Y2FzZSJpbnB1dCI6aWYoZmkoZSxuKSx0PW4ubmFtZSxuLnR5cGU9PT0icmFkaW8iJiZ0IT1udWxsKXtmb3Iobj1lO24ucGFyZW50Tm9kZTspbj1uLnBhcmVudE5vZGU7Zm9yKG49bi5xdWVyeVNlbGVjdG9yQWxsKCJpbnB1dFtuYW1lPSIrSlNPTi5zdHJpbmdpZnkoIiIrdCkrJ11bdHlwZT0icmFkaW8iXScpLHQ9MDt0PG4ubGVuZ3RoO3QrKyl7dmFyIHI9blt0XTtpZihyIT09ZSYmci5mb3JtPT09ZS5mb3JtKXt2YXIgbD14bChyKTtpZighbCl0aHJvdyBFcnJvcih4KDkwKSk7X3UociksZmkocixsKX19fWJyZWFrO2Nhc2UidGV4dGFyZWEiOnp1KGUsbik7YnJlYWs7Y2FzZSJzZWxlY3QiOnQ9bi52YWx1ZSx0IT1udWxsJiZsbihlLCEhbi5tdWx0aXBsZSx0LCExKX19O011PUJvOyR1PUJ0O3ZhciBYZj17dXNpbmdDbGllbnRFbnRyeVBvaW50OiExLEV2ZW50czpbZHIsSnQseGwsSXUsRHUsQm9dfSxUbj17ZmluZEZpYmVyQnlIb3N0SW5zdGFuY2U6UnQsYnVuZGxlVHlwZTowLHZlcnNpb246IjE4LjMuMSIscmVuZGVyZXJQYWNrYWdlTmFtZToicmVhY3QtZG9tIn0sWmY9e2J1bmRsZVR5cGU6VG4uYnVuZGxlVHlwZSx2ZXJzaW9uOlRuLnZlcnNpb24scmVuZGVyZXJQYWNrYWdlTmFtZTpUbi5yZW5kZXJlclBhY2thZ2VOYW1lLHJlbmRlcmVyQ29uZmlnOlRuLnJlbmRlcmVyQ29uZmlnLG92ZXJyaWRlSG9va1N0YXRlOm51bGwsb3ZlcnJpZGVIb29rU3RhdGVEZWxldGVQYXRoOm51bGwsb3ZlcnJpZGVIb29rU3RhdGVSZW5hbWVQYXRoOm51bGwsb3ZlcnJpZGVQcm9wczpudWxsLG92ZXJyaWRlUHJvcHNEZWxldGVQYXRoOm51bGwsb3ZlcnJpZGVQcm9wc1JlbmFtZVBhdGg6bnVsbCxzZXRFcnJvckhhbmRsZXI6bnVsbCxzZXRTdXNwZW5zZUhhbmRsZXI6bnVsbCxzY2hlZHVsZVVwZGF0ZTpudWxsLGN1cnJlbnREaXNwYXRjaGVyUmVmOmx0LlJlYWN0Q3VycmVudERpc3BhdGNoZXIsZmluZEhvc3RJbnN0YW5jZUJ5RmliZXI6ZnVuY3Rpb24oZSl7cmV0dXJuIGU9VXUoZSksZT09PW51bGw/bnVsbDplLnN0YXRlTm9kZX0sZmluZEZpYmVyQnlIb3N0SW5zdGFuY2U6VG4uZmluZEZpYmVyQnlIb3N0SW5zdGFuY2V8fEdmLGZpbmRIb3N0SW5zdGFuY2VzRm9yUmVmcmVzaDpudWxsLHNjaGVkdWxlUmVmcmVzaDpudWxsLHNjaGVkdWxlUm9vdDpudWxsLHNldFJlZnJlc2hIYW5kbGVyOm51bGwsZ2V0Q3VycmVudEZpYmVyOm51bGwscmVjb25jaWxlclZlcnNpb246IjE4LjMuMS1uZXh0LWYxMzM4ZjgwODAtMjAyNDA0MjYifTtpZih0eXBlb2YgX19SRUFDVF9ERVZUT09MU19HTE9CQUxfSE9PS19fPCJ1Iil7dmFyIFJyPV9fUkVBQ1RfREVWVE9PTFNfR0xPQkFMX0hPT0tfXztpZighUnIuaXNEaXNhYmxlZCYmUnIuc3VwcG9ydHNGaWJlcil0cnl7dmw9UnIuaW5qZWN0KFpmKSxRZT1Scn1jYXRjaHt9fVBlLl9fU0VDUkVUX0lOVEVSTkFMU19ET19OT1RfVVNFX09SX1lPVV9XSUxMX0JFX0ZJUkVEPVhmO1BlLmNyZWF0ZVBvcnRhbD1mdW5jdGlvbihlLHQpe3ZhciBuPTI8YXJndW1lbnRzLmxlbmd0aCYmYXJndW1lbnRzWzJdIT09dm9pZCAwP2FyZ3VtZW50c1syXTpudWxsO2lmKCFZbyh0KSl0aHJvdyBFcnJvcih4KDIwMCkpO3JldHVybiBRZihlLHQsbnVsbCxuKX07UGUuY3JlYXRlUm9vdD1mdW5jdGlvbihlLHQpe2lmKCFZbyhlKSl0aHJvdyBFcnJvcih4KDI5OSkpO3ZhciBuPSExLHI9IiIsbD1nYztyZXR1cm4gdCE9bnVsbCYmKHQudW5zdGFibGVfc3RyaWN0TW9kZT09PSEwJiYobj0hMCksdC5pZGVudGlmaWVyUHJlZml4IT09dm9pZCAwJiYocj10LmlkZW50aWZpZXJQcmVmaXgpLHQub25SZWNvdmVyYWJsZUVycm9yIT09dm9pZCAwJiYobD10Lm9uUmVjb3ZlcmFibGVFcnJvcikpLHQ9S28oZSwxLCExLG51bGwsbnVsbCxuLCExLHIsbCksZVt0dF09dC5jdXJyZW50LGJuKGUubm9kZVR5cGU9PT04P2UucGFyZW50Tm9kZTplKSxuZXcgR28odCl9O1BlLmZpbmRET01Ob2RlPWZ1bmN0aW9uKGUpe2lmKGU9PW51bGwpcmV0dXJuIG51bGw7aWYoZS5ub2RlVHlwZT09PTEpcmV0dXJuIGU7dmFyIHQ9ZS5fcmVhY3RJbnRlcm5hbHM7aWYodD09PXZvaWQgMCl0aHJvdyB0eXBlb2YgZS5yZW5kZXI9PSJmdW5jdGlvbiI/RXJyb3IoeCgxODgpKTooZT1PYmplY3Qua2V5cyhlKS5qb2luKCIsIiksRXJyb3IoeCgyNjgsZSkpKTtyZXR1cm4gZT1VdSh0KSxlPWU9PT1udWxsP251bGw6ZS5zdGF0ZU5vZGUsZX07UGUuZmx1c2hTeW5jPWZ1bmN0aW9uKGUpe3JldHVybiBCdChlKX07UGUuaHlkcmF0ZT1mdW5jdGlvbihlLHQsbil7aWYoIXpsKHQpKXRocm93IEVycm9yKHgoMjAwKSk7cmV0dXJuIFRsKG51bGwsZSx0LCEwLG4pfTtQZS5oeWRyYXRlUm9vdD1mdW5jdGlvbihlLHQsbil7aWYoIVlvKGUpKXRocm93IEVycm9yKHgoNDA1KSk7dmFyIHI9biE9bnVsbCYmbi5oeWRyYXRlZFNvdXJjZXN8fG51bGwsbD0hMSxpPSIiLG89Z2M7aWYobiE9bnVsbCYmKG4udW5zdGFibGVfc3RyaWN0TW9kZT09PSEwJiYobD0hMCksbi5pZGVudGlmaWVyUHJlZml4IT09dm9pZCAwJiYoaT1uLmlkZW50aWZpZXJQcmVmaXgpLG4ub25SZWNvdmVyYWJsZUVycm9yIT09dm9pZCAwJiYobz1uLm9uUmVjb3ZlcmFibGVFcnJvcikpLHQ9eWModCxudWxsLGUsMSxuPz9udWxsLGwsITEsaSxvKSxlW3R0XT10LmN1cnJlbnQsYm4oZSkscilmb3IoZT0wO2U8ci5sZW5ndGg7ZSsrKW49cltlXSxsPW4uX2dldFZlcnNpb24sbD1sKG4uX3NvdXJjZSksdC5tdXRhYmxlU291cmNlRWFnZXJIeWRyYXRpb25EYXRhPT1udWxsP3QubXV0YWJsZVNvdXJjZUVhZ2VySHlkcmF0aW9uRGF0YT1bbixsXTp0Lm11dGFibGVTb3VyY2VFYWdlckh5ZHJhdGlvbkRhdGEucHVzaChuLGwpO3JldHVybiBuZXcgUGwodCl9O1BlLnJlbmRlcj1mdW5jdGlvbihlLHQsbil7aWYoIXpsKHQpKXRocm93IEVycm9yKHgoMjAwKSk7cmV0dXJuIFRsKG51bGwsZSx0LCExLG4pfTtQZS51bm1vdW50Q29tcG9uZW50QXROb2RlPWZ1bmN0aW9uKGUpe2lmKCF6bChlKSl0aHJvdyBFcnJvcih4KDQwKSk7cmV0dXJuIGUuX3JlYWN0Um9vdENvbnRhaW5lcj8oQnQoZnVuY3Rpb24oKXtUbChudWxsLG51bGwsZSwhMSxmdW5jdGlvbigpe2UuX3JlYWN0Um9vdENvbnRhaW5lcj1udWxsLGVbdHRdPW51bGx9KX0pLCEwKTohMX07UGUudW5zdGFibGVfYmF0Y2hlZFVwZGF0ZXM9Qm87UGUudW5zdGFibGVfcmVuZGVyU3VidHJlZUludG9Db250YWluZXI9ZnVuY3Rpb24oZSx0LG4scil7aWYoIXpsKG4pKXRocm93IEVycm9yKHgoMjAwKSk7aWYoZT09bnVsbHx8ZS5fcmVhY3RJbnRlcm5hbHM9PT12b2lkIDApdGhyb3cgRXJyb3IoeCgzOCkpO3JldHVybiBUbChlLHQsbiwhMSxyKX07UGUudmVyc2lvbj0iMTguMy4xLW5leHQtZjEzMzhmODA4MC0yMDI0MDQyNiI7ZnVuY3Rpb24gd2MoKXtpZighKHR5cGVvZiBfX1JFQUNUX0RFVlRPT0xTX0dMT0JBTF9IT09LX18+InUifHx0eXBlb2YgX19SRUFDVF9ERVZUT09MU19HTE9CQUxfSE9PS19fLmNoZWNrRENFIT0iZnVuY3Rpb24iKSl0cnl7X19SRUFDVF9ERVZUT09MU19HTE9CQUxfSE9PS19fLmNoZWNrRENFKHdjKX1jYXRjaChlKXtjb25zb2xlLmVycm9yKGUpfX13YygpLHd1LmV4cG9ydHM9UGU7dmFyIEpmPXd1LmV4cG9ydHMsb3U9SmY7aWkuY3JlYXRlUm9vdD1vdS5jcmVhdGVSb290LGlpLmh5ZHJhdGVSb290PW91Lmh5ZHJhdGVSb290O2NvbnN0IHFpPSJkYXBfdG9rZW4iLHhjPSJkYXBfbGFuZyI7ZnVuY3Rpb24gcHIoKXtyZXR1cm4gbG9jYWxTdG9yYWdlLmdldEl0ZW0ocWkpfWZ1bmN0aW9uIGJpKGUpe2U/bG9jYWxTdG9yYWdlLnNldEl0ZW0ocWksZSk6bG9jYWxTdG9yYWdlLnJlbW92ZUl0ZW0ocWkpfWZ1bmN0aW9uIHFmKCl7cmV0dXJuIGxvY2FsU3RvcmFnZS5nZXRJdGVtKHhjKXx8ImFyIn1mdW5jdGlvbiBiZihlKXtsb2NhbFN0b3JhZ2Uuc2V0SXRlbSh4YyxlKSxkb2N1bWVudC5kb2N1bWVudEVsZW1lbnQubGFuZz1lLGRvY3VtZW50LmRvY3VtZW50RWxlbWVudC5kaXI9ZT09PSJhciI/InJ0bCI6Imx0ciJ9Y29uc3QgaHI9IiI7Y2xhc3MgZXAgZXh0ZW5kcyBFcnJvcntjb25zdHJ1Y3Rvcih0LG4scil7c3VwZXIobiksdGhpcy5jb2RlPXQsdGhpcy5zdGF0dXM9cn19YXN5bmMgZnVuY3Rpb24gTG4oZSx0PXt9KXtjb25zdCBuPXByKCkscj17Li4udC5oZWFkZXJzfHx7fX07biYmKHIuYXV0aG9yaXphdGlvbj1gQmVhcmVyICR7bn1gKTtsZXQgbDt0LnJhdz9sPXQucmF3OnQuYm9keSE9PXZvaWQgMCYmKHJbImNvbnRlbnQtdHlwZSJdPSJhcHBsaWNhdGlvbi9qc29uIixsPUpTT04uc3RyaW5naWZ5KHQuYm9keSkpO2NvbnN0IGk9YXdhaXQgZmV0Y2goYCR7aHJ9JHtlfWAse21ldGhvZDp0Lm1ldGhvZHx8IkdFVCIsaGVhZGVyczpyLGJvZHk6bH0pLG89YXdhaXQgaS50ZXh0KCk7bGV0IHU9bnVsbDt0cnl7dT1vP0pTT04ucGFyc2Uobyk6bnVsbH1jYXRjaHt1PW51bGx9aWYoIWkub2spdGhyb3cgbmV3IGVwKCh1PT1udWxsP3ZvaWQgMDp1LmVycm9yKXx8Imh0dHBfZXJyb3IiLCh1PT1udWxsP3ZvaWQgMDp1Lm1lc3NhZ2UpfHxgSFRUUCAke2kuc3RhdHVzfWAsaS5zdGF0dXMpO3JldHVybiB1fWNvbnN0IEI9e2dldDplPT5MbihlKSxwb3N0OihlLHQpPT5MbihlLHttZXRob2Q6IlBPU1QiLGJvZHk6dH0pLHBhdGNoOihlLHQpPT5MbihlLHttZXRob2Q6IlBBVENIIixib2R5OnR9KSxkZWw6ZT0+TG4oZSx7bWV0aG9kOiJERUxFVEUifSkscmF3OihlLHQsbik9PkxuKGUse21ldGhvZDoiUE9TVCIscmF3OnQsaGVhZGVyczpufSl9O2Z1bmN0aW9uIHN1KGUsdCl7Y29uc3Qgbj1wcigpO2ZldGNoKGAke2hyfSR7ZX1gLHtoZWFkZXJzOm4/e2F1dGhvcml6YXRpb246YEJlYXJlciAke259YH06e319KS50aGVuKHI9PnIuYmxvYigpKS50aGVuKHI9Pntjb25zdCBsPVVSTC5jcmVhdGVPYmplY3RVUkwociksaT1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCJhIik7aS5ocmVmPWwsaS5kb3dubG9hZD10LGkuY2xpY2soKSxVUkwucmV2b2tlT2JqZWN0VVJMKGwpfSl9Y29uc3QgdHA9e2FyOnthcHBOYW1lOiJEQVJLIEFJIFBSTyIsdGFnbGluZToi2YXZhti12Kkg2LDZg9in2KEg2KfYtdi32YbYp9i52Yog2YjZhdix2YPYsiDYo9mF2YYg2LPZitio2LHYp9mG2YoiLGxvZ2luOiLYr9iu2YjZhCIscmVnaXN0ZXI6Itit2LPYp9ioINis2K/ZitivIixlbWFpbDoi2KfZhNio2LHZitivINin2YTYpdmE2YPYqtix2YjZhtmKIixwYXNzd29yZDoi2YPZhNmF2Kkg2KfZhNmF2LHZiNixIixuYW1lOiLYp9mE2KfYs9mFIixzaWduSW46Itiq2LPYrNmK2YQg2KfZhNiv2K7ZiNmEIixzaWduVXA6Itil2YbYtNin2KEg2KfZhNit2LPYp9ioIixzaWduT3V0OiLYrtix2YjYrCIsbmVlZEFjY291bnQ6ItmE2YrYsyDYudmG2K/ZgyDYrdiz2KfYqNifINij2YbYtNimINmI2KfYrdivIixoYXZlQWNjb3VudDoi2LnZhtiv2YMg2K3Ys9in2KjYnyDYs9is2ZHZhCDYp9mE2K/YrtmI2YQiLGNoYXQ6Itin2YTZhdit2KfYr9ir2KkiLHNlY3VyaXR5OiLZhdix2YPYsiDYp9mE2KPZhdmGIixwcm9ncmFtbWluZzoi2YXYsdmD2LIg2KfZhNio2LHZhdis2KkiLGFkbWluOiLZhNmI2K3YqSDYp9mE2KrYrdmD2YUiLHNldHRpbmdzOiLYp9mE2KXYudiv2KfYr9in2KoiLG5ld0NoYXQ6ItmF2K3Yp9iv2KvYqSDYrNiv2YrYr9ipIixjb252ZXJzYXRpb25zOiLYp9mE2YXYrdin2K/Yq9in2KoiLHR5cGVNZXNzYWdlOiLYp9mD2KrYqCDYsdiz2KfZhNiq2YPigKYiLHNlbmQ6Itil2LHYs9in2YQiLGF0dGFjaDoi2KXYsdmB2KfZgiDZhdmE2YEiLG1vZGU6Itin2YTZiNi22LkiLGdlbmVyYWw6Iti52KfZhSIsY29kZU1vZGU6Itio2LHZhdis2KkiLHNlY3VyaXR5TW9kZToi2KPZhdmGIixlbXB0eUNoYXQ6Itin2KjYr9ijINmF2K3Yp9iv2KvYqSDYrNiv2YrYr9ipIix0aGlua2luZzoi2YrZgdmD2LHigKYiLHdlYnNpdGU6ItmB2K3YtSDZhdmI2YLYuSIsYXBpU2Nhbjoi2YHYrdi1IEFQSSIsY29kZVNjYW46ItmB2K3YtSDZg9mI2K8iLGFwa1NjYW46ItmB2K3YtSBBUEsiLHRhcmdldDoi2KfZhNmH2K/ZgSIsc2NvcGVUaXRsZToi2KrYo9mD2YrYryDZhti32KfZgiDYp9mE2YHYrdi1IixzY29wZVRleHQ6Itij2KTZg9ivINij2YbZhtmKINmF2KfZhNmDINmH2LDYpyDYp9mE2YfYr9mBINij2Ygg2K3Yp9i12YQg2LnZhNmJINiq2LXYsdmK2K0g2YPYqtin2KjZiiDYqNmB2K3YtdmHLiDYp9mE2YHYrdi1INiz2YTYqNmKINmI2YTYpyDZitiz2KrYutmEINin2YTYq9i62LHYp9iqLiIsc2NvcGVOb3RlOiLZiNi12YEg2KfZhNmG2LfYp9mCICjZhdir2KfZhDog2YXZiNmC2LnZiiBjb21wYW55LmNvbSkiLHJ1blNjYW46Itin2KjYr9ijINin2YTZgdit2LUiLHNjb3JlOiLYp9mE2KrZgtmK2YrZhSIsZmluZGluZ3M6Itin2YTZhdmE2KfYrdi42KfYqiIsZml4OiLYp9mE2KXYtdmE2KfYrSDYp9mE2YXZgtiq2LHYrSIsaGlzdG9yeToi2KfZhNmB2K3ZiNi12KfYqiDYp9mE2LPYp9io2YLYqSIscmVwb3J0OiLYp9mE2KrZgtix2YrYsSIsYWlSZXZpZXc6ItmF2LHYp9is2LnYqSDYqNin2YTYsNmD2KfYoSDYp9mE2KfYtdi32YbYp9i52YoiLGdlbmVyYXRlOiLYqtmI2YTZitivINin2YTZhdi02LHZiNi5Iixwcm9qZWN0S2luZDoi2YbZiNi5INin2YTZhdi02LHZiNi5Iixwcm9qZWN0TmFtZToi2KfYs9mFINin2YTZhdi02LHZiNi5IixkZXNjcmlwdGlvbjoi2KfZhNmI2LXZgSIsZmVhdHVyZXM6Itin2YTZhdiy2KfZitinICjYs9i32LEg2YTZg9mEINmF2YrYstipKSIsZW50aXRpZXM6Itin2YTZg9mK2KfZhtin2Kov2KfZhNis2K/Yp9mI2YQgKNiz2LfYsSDZhNmD2YQg2YjYp9it2K8pIixwcm9qZWN0czoi2YXYtNin2LHZiti52YMiLGRvd25sb2FkOiLYqtit2YXZitmEIix1c2Vyczoi2KfZhNmF2LPYqtiu2K/ZhdmI2YYiLHN0YXRzOiLYpdit2LXYp9im2YrYp9iqIixhdWRpdExvZzoi2LPYrNmEINin2YTYudmF2YTZitin2KoiLGFwaUtleToi2YXZgdiq2KfYrSDYp9mE2YbZhdmI2LDYrCIscHJvdmlkZXI6Itin2YTZhdiy2YjYryIsbW9kZWw6Itin2YTZhdmI2K/ZitmEICjYp9iu2KrZitin2LHZiikiLHRlc3RLZXk6Itin2K7Yqtio2KfYsSDYp9mE2YXZgdiq2KfYrSIsc2F2ZToi2K3Zgdi4IixrZXlTYXZlZDoi2KrZhSDYp9mE2K3Zgdi4IixrZXlIaW50OiLYp9mE2YXZgdiq2KfYrSDZitmP2K7YstmO2ZHZhiDZhdi02YHZkdix2YvYpyDYudmE2Ykg2KfZhNiu2KfYr9mFINmI2YTYpyDZiti42YfYsSDYo9io2K/Zi9inINio2LnYryDYp9mE2K3Zgdi4LiIscGxhbjoi2KfZhNiu2LfYqSIscm9sZToi2KfZhNiv2YjYsSIsc2F2ZUNoYW5nZXM6Itit2YHYuCDYp9mE2KrYutmK2YrYsdin2KoiLG5vRGF0YToi2YTYpyDZitmI2KzYryDYtNmK2KEg2KjYudivIixlcnJvcjoi2K7Yt9ijIixjb3BpZWQ6Itiq2YUg2KfZhNmG2LPYriIsY29weToi2YbYs9iuIixsYW5ndWFnZToi2KfZhNmE2LrYqSIsc3RhdHVzOiLYp9mE2K3Yp9mE2KkiLGNyaXRpY2FsOiLYrdix2KwiLGhpZ2g6Iti52KfZhNmKIixtZWRpdW06ItmF2KrZiNiz2LciLGxvdzoi2YXZhtiu2YHYtiIsaW5mbzoi2YXYudmE2YjZhdipIix1cGxvYWRBcGs6Itin2K7YqtixINmF2YTZgSBBUEsiLHVwbG9hZENvZGU6Itin2K7YqtixINmF2YTZgdin2Kog2KfZhNmD2YjYryAo2KPZiCDYp9mE2LXZgiDZgdmKINin2YTYtdmG2K/ZiNmCKSIscGFzdGVDb2RlOiLYp9mE2LXZgiDYp9mE2YPZiNivINmH2YbYpyAo2YXZhNmBINmI2KfYrdivKSIsb3JQYXN0ZToi2KPZiCDYp9mE2LXZgiIsc2Nhbm5pbmc6Itis2KfYsdmNINin2YTZgdit2LXigKYiLG9wZW5SZXBvcnQ6ItmB2KrYrSDYp9mE2KrZgtix2YrYsSIsbmVlZEtleToi2KPYttmBINmF2YHYqtin2K0g2KfZhNmG2YXZiNiw2Kwg2YXZhiDYp9mE2KXYudiv2KfYr9in2Kog2YTYqti02LrZitmEINin2YTZhdit2KfYr9ir2KkuIn0sZW46e2FwcE5hbWU6IkRBUksgQUkgUFJPIix0YWdsaW5lOiJBSSBwbGF0Zm9ybSBhbmQgY3liZXItc2VjdXJpdHkgY2VudGVyIixsb2dpbjoiU2lnbiBpbiIscmVnaXN0ZXI6IkNyZWF0ZSBhY2NvdW50IixlbWFpbDoiRW1haWwiLHBhc3N3b3JkOiJQYXNzd29yZCIsbmFtZToiTmFtZSIsc2lnbkluOiJTaWduIGluIixzaWduVXA6IkNyZWF0ZSBhY2NvdW50IixzaWduT3V0OiJTaWduIG91dCIsbmVlZEFjY291bnQ6Ik5vIGFjY291bnQ/IENyZWF0ZSBvbmUiLGhhdmVBY2NvdW50OiJIYXZlIGFuIGFjY291bnQ/IFNpZ24gaW4iLGNoYXQ6IkNoYXQiLHNlY3VyaXR5OiJTZWN1cml0eSBjZW50ZXIiLHByb2dyYW1taW5nOiJQcm9ncmFtbWluZyBjZW50ZXIiLGFkbWluOiJBZG1pbiIsc2V0dGluZ3M6IlNldHRpbmdzIixuZXdDaGF0OiJOZXcgY2hhdCIsY29udmVyc2F0aW9uczoiQ29udmVyc2F0aW9ucyIsdHlwZU1lc3NhZ2U6IlR5cGUgeW91ciBtZXNzYWdl4oCmIixzZW5kOiJTZW5kIixhdHRhY2g6IkF0dGFjaCBmaWxlIixtb2RlOiJNb2RlIixnZW5lcmFsOiJHZW5lcmFsIixjb2RlTW9kZToiQ29kZSIsc2VjdXJpdHlNb2RlOiJTZWN1cml0eSIsZW1wdHlDaGF0OiJTdGFydCBhIG5ldyBjb252ZXJzYXRpb24iLHRoaW5raW5nOiJUaGlua2luZ+KApiIsd2Vic2l0ZToiV2Vic2l0ZSBzY2FuIixhcGlTY2FuOiJBUEkgc2NhbiIsY29kZVNjYW46IkNvZGUgc2NhbiIsYXBrU2NhbjoiQVBLIHNjYW4iLHRhcmdldDoiVGFyZ2V0IixzY29wZVRpdGxlOiJTY2FuIHNjb3BlIGNvbmZpcm1hdGlvbiIsc2NvcGVUZXh0OiJJIGNvbmZpcm0gSSBvd24gdGhpcyB0YXJnZXQgb3IgaGF2ZSB3cml0dGVuIGF1dGhvcmlzYXRpb24gdG8gdGVzdCBpdC4gVGhlIHNjYW4gaXMgcGFzc2l2ZSBhbmQgZG9lcyBub3QgZXhwbG9pdCB2dWxuZXJhYmlsaXRpZXMuIixzY29wZU5vdGU6IlNjb3BlIG5vdGUgKGUuZy4gbXkgc2l0ZSBjb21wYW55LmNvbSkiLHJ1blNjYW46IlJ1biBzY2FuIixzY29yZToiU2NvcmUiLGZpbmRpbmdzOiJGaW5kaW5ncyIsZml4OiJSZWNvbW1lbmRlZCBmaXgiLGhpc3Rvcnk6IlByZXZpb3VzIHNjYW5zIixyZXBvcnQ6IlJlcG9ydCIsYWlSZXZpZXc6IkFJIHJldmlldyIsZ2VuZXJhdGU6IkdlbmVyYXRlIHByb2plY3QiLHByb2plY3RLaW5kOiJQcm9qZWN0IGtpbmQiLHByb2plY3ROYW1lOiJQcm9qZWN0IG5hbWUiLGRlc2NyaXB0aW9uOiJEZXNjcmlwdGlvbiIsZmVhdHVyZXM6IkZlYXR1cmVzIChvbmUgcGVyIGxpbmUpIixlbnRpdGllczoiRW50aXRpZXMvdGFibGVzIChvbmUgcGVyIGxpbmUpIixwcm9qZWN0czoiWW91ciBwcm9qZWN0cyIsZG93bmxvYWQ6IkRvd25sb2FkIix1c2VyczoiVXNlcnMiLHN0YXRzOiJTdGF0cyIsYXVkaXRMb2c6IkF1ZGl0IGxvZyIsYXBpS2V5OiJNb2RlbCBBUEkga2V5Iixwcm92aWRlcjoiUHJvdmlkZXIiLG1vZGVsOiJNb2RlbCAob3B0aW9uYWwpIix0ZXN0S2V5OiJUZXN0IGtleSIsc2F2ZToiU2F2ZSIsa2V5U2F2ZWQ6IlNhdmVkIixrZXlIaW50OiJUaGUga2V5IGlzIGVuY3J5cHRlZCBvbiB0aGUgc2VydmVyIGFuZCBuZXZlciBzaG93biBhZ2FpbiBhZnRlciBzYXZpbmcuIixwbGFuOiJQbGFuIixyb2xlOiJSb2xlIixzYXZlQ2hhbmdlczoiU2F2ZSBjaGFuZ2VzIixub0RhdGE6Ik5vdGhpbmcgeWV0IixlcnJvcjoiRXJyb3IiLGNvcGllZDoiQ29waWVkIixjb3B5OiJDb3B5IixsYW5ndWFnZToiTGFuZ3VhZ2UiLHN0YXR1czoiU3RhdHVzIixjcml0aWNhbDoiQ3JpdGljYWwiLGhpZ2g6IkhpZ2giLG1lZGl1bToiTWVkaXVtIixsb3c6IkxvdyIsaW5mbzoiSW5mbyIsdXBsb2FkQXBrOiJDaG9vc2UgQVBLIGZpbGUiLHVwbG9hZENvZGU6IkNob29zZSBjb2RlIGZpbGVzIChvciBwYXN0ZSBiZWxvdykiLHBhc3RlQ29kZToiUGFzdGUgY29kZSBoZXJlIChzaW5nbGUgZmlsZSkiLG9yUGFzdGU6Im9yIHBhc3RlIixzY2FubmluZzoiU2Nhbm5pbmfigKYiLG9wZW5SZXBvcnQ6Ik9wZW4gcmVwb3J0IixuZWVkS2V5OiJBZGQgeW91ciBtb2RlbCBBUEkga2V5IGluIFNldHRpbmdzIHRvIHVzZSBjaGF0LiJ9fTtmdW5jdGlvbiBqKGUsdCl7cmV0dXJuIHRwW2VdW3RdfHxTdHJpbmcodCl9ZnVuY3Rpb24gbnAoe2xhbmc6ZSxvbkxhbmc6dCxvbkF1dGg6bn0pe2NvbnN0W3IsbF09UC51c2VTdGF0ZSgibG9naW4iKSxbaSxvXT1QLnVzZVN0YXRlKCIiKSxbdSxhXT1QLnVzZVN0YXRlKCIiKSxbZixoXT1QLnVzZVN0YXRlKCIiKSxbeSx2XT1QLnVzZVN0YXRlKCIiKSxbdyxTXT1QLnVzZVN0YXRlKCExKSxbayxNXT1QLnVzZVN0YXRlKCEwKTtQLnVzZUVmZmVjdCgoKT0+e2ZldGNoKGAke2hyfS9hcGkvYXV0aC9jb25maWdgKS50aGVuKGM9PmMuanNvbigpKS50aGVuKGM9PntjJiZ0eXBlb2YgYy5zaWdudXBfb3Blbj09ImJvb2xlYW4iJiYoTShjLnNpZ251cF9vcGVuKSxjLnNpZ251cF9vcGVufHxsKCJsb2dpbiIpKX0pLmNhdGNoKCgpPT57fSl9LFtdKTthc3luYyBmdW5jdGlvbiBkKGMpe2MucHJldmVudERlZmF1bHQoKSxTKCEwKSx2KCIiKTt0cnl7Y29uc3QgcD1yPT09ImxvZ2luIj8iL2FwaS9hdXRoL2xvZ2luIjoiL2FwaS9hdXRoL3JlZ2lzdGVyIixnPXI9PT0ibG9naW4iP3tlbWFpbDppLHBhc3N3b3JkOnV9OntlbWFpbDppLHBhc3N3b3JkOnUsbmFtZTpmLGxhbmc6ZX0sQz1hd2FpdCBCLnBvc3QocCxnKTtiaShDLnRva2VuKSxuKEMudXNlcil9Y2F0Y2gocCl7dihwLm1lc3NhZ2V8fCJlcnJvciIpfWZpbmFsbHl7UyghMSl9fXJldHVybiBzLmpzeHMoImRpdiIse2NsYXNzTmFtZToiYXV0aC13cmFwIixjaGlsZHJlbjpbcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImF1dGgtc2lkZSIsY2hpbGRyZW46W3MuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJsb2dvIGJpZyIsY2hpbGRyZW46WyJEQVJLIixzLmpzeCgic3BhbiIse2NoaWxkcmVuOiJBSSJ9KSwiUFJPIl19KSxzLmpzeCgicCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOmooZSwidGFnbGluZSIpfSkscy5qc3hzKCJ1bCIse2NsYXNzTmFtZToiYXV0aC1saXN0IixjaGlsZHJlbjpbcy5qc3goImxpIix7Y2hpbGRyZW46ItmF2K3Yp9iv2KvYqSDYsNmD2KfYoSDYp9i12LfZhtin2LnZiiDYqNmF2YHYqtin2K3ZgyDYp9mE2K7Yp9i1In0pLHMuanN4KCJsaSIse2NoaWxkcmVuOiLZgdit2LUg2KPZhdmG2Yog2LPZhNio2Yog2YTZhdmI2KfZgti52YMg2YhBUElz2YMg2YjYo9mD2YjYp9iv2YMg2YjYqti32KjZitmC2KfYqtmDIn0pLHMuanN4KCJsaSIse2NoaWxkcmVuOiLYqtmI2YTZitivINmF2LTYp9ix2YrYuSDZg9in2YXZhNipOiDZhdmI2KfZgti52IwgQVBJc9iMINmC2YjYp9i52K8g2KjZitin2YbYp9iq2Iwg2KrYt9io2YrZgtin2Kog2KPZhtiv2LHZiNmK2K8ifSldfSkscy5qc3goImRpdiIse2NsYXNzTmFtZToic2NhbmxpbmUifSldfSkscy5qc3hzKCJmb3JtIix7Y2xhc3NOYW1lOiJhdXRoLWNhcmQiLG9uU3VibWl0OmQsY2hpbGRyZW46W3MuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJyb3cgYmV0d2VlbiIsY2hpbGRyZW46W3MuanN4KCJoMiIse2NoaWxkcmVuOnI9PT0ibG9naW4iP2ooZSwic2lnbkluIik6aihlLCJzaWduVXAiKX0pLHMuanN4KCJidXR0b24iLHt0eXBlOiJidXR0b24iLGNsYXNzTmFtZToiZ2hvc3Qgc20iLG9uQ2xpY2s6KCk9PnQoZT09PSJhciI/ImVuIjoiYXIiKSxjaGlsZHJlbjplPT09ImFyIj8iRU4iOiLYuSJ9KV19KSxyPT09InJlZ2lzdGVyIiYmcy5qc3hzKCJsYWJlbCIse2NoaWxkcmVuOltqKGUsIm5hbWUiKSxzLmpzeCgiaW5wdXQiLHt2YWx1ZTpmLG9uQ2hhbmdlOmM9PmgoYy50YXJnZXQudmFsdWUpLHBsYWNlaG9sZGVyOiLZhdit2YXYryIsYXV0b0NvbXBsZXRlOiJuYW1lIn0pXX0pLHMuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJlbWFpbCIpLHMuanN4KCJpbnB1dCIse3R5cGU6ImVtYWlsIixyZXF1aXJlZDohMCx2YWx1ZTppLG9uQ2hhbmdlOmM9Pm8oYy50YXJnZXQudmFsdWUpLHBsYWNlaG9sZGVyOiJ5b3VAZXhhbXBsZS5jb20iLGF1dG9Db21wbGV0ZToiZW1haWwifSldfSkscy5qc3hzKCJsYWJlbCIse2NoaWxkcmVuOltqKGUsInBhc3N3b3JkIikscy5qc3goImlucHV0Iix7dHlwZToicGFzc3dvcmQiLHJlcXVpcmVkOiEwLG1pbkxlbmd0aDo4LHZhbHVlOnUsb25DaGFuZ2U6Yz0+YShjLnRhcmdldC52YWx1ZSkscGxhY2Vob2xkZXI6IuKAouKAouKAouKAouKAouKAouKAouKAoiIsYXV0b0NvbXBsZXRlOnI9PT0ibG9naW4iPyJjdXJyZW50LXBhc3N3b3JkIjoibmV3LXBhc3N3b3JkIn0pXX0pLHkmJnMuanN4KCJkaXYiLHtjbGFzc05hbWU6ImFsZXJ0IixjaGlsZHJlbjp5fSkscy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToicHJpbWFyeSIsZGlzYWJsZWQ6dyxjaGlsZHJlbjp3PyLigKYiOnI9PT0ibG9naW4iP2ooZSwic2lnbkluIik6aihlLCJzaWduVXAiKX0pLGs/cy5qc3goImJ1dHRvbiIse3R5cGU6ImJ1dHRvbiIsY2xhc3NOYW1lOiJsaW5rIixvbkNsaWNrOigpPT5sKHI9PT0ibG9naW4iPyJyZWdpc3RlciI6ImxvZ2luIiksY2hpbGRyZW46cj09PSJsb2dpbiI/aihlLCJuZWVkQWNjb3VudCIpOmooZSwiaGF2ZUFjY291bnQiKX0pOnMuanN4KCJwIix7Y2xhc3NOYW1lOiJtdXRlZCBzbWFsbCIsY2hpbGRyZW46Itin2YTYqtiz2KzZitmEINmF2YLZgdmI2YQg4oCUINiv2Yog2YXZhti12Kkg2LTYrti12YrYqS4g2LXYp9it2Kgg2KfZhNmF2YbYtdipINmK2YbYtNimINin2YTYrdiz2KfYqNin2Kog2YXZhiDZhNmI2K3YqSDYp9mE2KrYrdmD2YUuIn0pXX0pXX0pfWZ1bmN0aW9uIHJwKGUpe3JldHVybiBlLnNwbGl0KC9gYGAvKS5tYXAoKG4scik9PntpZihyJTI9PT0xKXtjb25zdCBsPW4ucmVwbGFjZSgvXlthLXpBLVowLTkrIy4tXSpcbi8sIiIpO3JldHVybiBzLmpzeHMoInByZSIse2NsYXNzTmFtZToiY29kZSIsY2hpbGRyZW46W3MuanN4KCJidXR0b24iLHtjbGFzc05hbWU6ImNvcHkiLG9uQ2xpY2s6KCk9Pm5hdmlnYXRvci5jbGlwYm9hcmQud3JpdGVUZXh0KGwpLGNoaWxkcmVuOiJjb3B5In0pLGxdfSxyKX1yZXR1cm4gcy5qc3goInAiLHtjbGFzc05hbWU6InRleHQiLGNoaWxkcmVuOm59LHIpfSl9ZnVuY3Rpb24gbHAoe2xhbmc6ZSx1c2VyOnR9KXt2YXIgZWU7Y29uc3RbbixyXT1QLnVzZVN0YXRlKFtdKSxbbCxpXT1QLnVzZVN0YXRlKG51bGwpLFtvLHVdPVAudXNlU3RhdGUoW10pLFthLGZdPVAudXNlU3RhdGUoIiIpLFtoLHldPVAudXNlU3RhdGUoImdlbmVyYWwiKSxbdix3XT1QLnVzZVN0YXRlKCIiKSxbUyxrXT1QLnVzZVN0YXRlKFtdKSxbTSxkXT1QLnVzZVN0YXRlKCIiKSxbYyxwXT1QLnVzZVN0YXRlKCExKSxnPVAudXNlUmVmKG51bGwpLFtDLHpdPVAudXNlU3RhdGUobnVsbCksW1QsUl09UC51c2VTdGF0ZSgiIiksJD1QLnVzZVJlZihudWxsKTtQLnVzZUVmZmVjdCgoKT0+e18oKX0sW10pLFAudXNlRWZmZWN0KCgpPT57dmFyIG07KG09JC5jdXJyZW50KT09bnVsbHx8bS5zY3JvbGxJbnRvVmlldyh7YmVoYXZpb3I6InNtb290aCJ9KX0sW28sY10pO2FzeW5jIGZ1bmN0aW9uIF8obT0iIil7Y29uc3QgRT1hd2FpdCBCLmdldChgL2FwaS9jb252ZXJzYXRpb25zJHttP2A/cT0ke2VuY29kZVVSSUNvbXBvbmVudChtKX1gOiIifWApLmNhdGNoKCgpPT4oe2NvbnZlcnNhdGlvbnM6W119KSk7cihFLmNvbnZlcnNhdGlvbnMpLEUuY29udmVyc2F0aW9uc1swXSYmIWwmJkcoRS5jb252ZXJzYXRpb25zWzBdLmlkKX1hc3luYyBmdW5jdGlvbiBHKG0pe2kobSksdygiIik7Y29uc3QgRT1hd2FpdCBCLmdldChgL2FwaS9jb252ZXJzYXRpb25zLyR7bX1gKS5jYXRjaCgoKT0+bnVsbCk7RSYmKHUoRS5tZXNzYWdlcykseShFLmNvbnZlcnNhdGlvbi5tb2RlKSl9YXN5bmMgZnVuY3Rpb24gSSgpe2NvbnN0IG09YXdhaXQgQi5wb3N0KCIvYXBpL2NvbnZlcnNhdGlvbnMiLHt0aXRsZToi2YXYrdin2K/Yq9ipINis2K/Zitiv2KkiLG1vZGU6aH0pO3IoW20uY29udmVyc2F0aW9uLC4uLm5dKSxpKG0uY29udmVyc2F0aW9uLmlkKSx1KFtdKSxrKFtdKX1hc3luYyBmdW5jdGlvbiBvZShtKXtjb25zdCBFPVQudHJpbSgpO2lmKCFFKXJldHVybiB6KG51bGwpO2F3YWl0IEIucGF0Y2goYC9hcGkvY29udmVyc2F0aW9ucy8ke219YCx7dGl0bGU6RX0pLmNhdGNoKCgpPT5udWxsKSx6KG51bGwpLHIobi5tYXAoTz0+Ty5pZD09PW0/ey4uLk8sdGl0bGU6RX06TykpfWFzeW5jIGZ1bmN0aW9uIF90KG0pe2F3YWl0IEIuZGVsKGAvYXBpL2NvbnZlcnNhdGlvbnMvJHttfWApLmNhdGNoKCgpPT5udWxsKSxyKG4uZmlsdGVyKEU9PkUuaWQhPT1tKSksbD09PW0mJihpKG51bGwpLHUoW10pKX1hc3luYyBmdW5jdGlvbiBTbihtKXt0cnl7Y29uc3QgRT1hd2FpdCBCLnJhdyhgL2FwaS9maWxlcz9maWxlbmFtZT0ke2VuY29kZVVSSUNvbXBvbmVudChtLm5hbWUpfWAsbSx7ImNvbnRlbnQtdHlwZSI6bS50eXBlfHwiYXBwbGljYXRpb24vb2N0ZXQtc3RyZWFtIn0pO2soTz0+Wy4uLk8sRS5maWxlXSksRS5maWxlLmV4dHJhY3RlZHx8dygi2KrZhSDYsdmB2Lkg2KfZhNmF2YTZgSDZhNmD2YYg2YTYpyDZitmF2YPZhiDYp9iz2KrYrtix2KfYrCDZhti1INmF2YbZhyAo2YbZiNi5INi62YrYsSDZhdiv2LnZiNmFKS4iKX1jYXRjaChFKXt3KEUubWVzc2FnZSl9fWFzeW5jIGZ1bmN0aW9uIE4oKXtjb25zdCBtPWEudHJpbSgpO2lmKCFtfHxjKXJldHVybjtsZXQgRT1sO2lmKCFFKXtjb25zdCBxPWF3YWl0IEIucG9zdCgiL2FwaS9jb252ZXJzYXRpb25zIix7dGl0bGU6bS5zbGljZSgwLDUwKSxtb2RlOmh9KTtFPXEuY29udmVyc2F0aW9uLmlkLHIoW3EuY29udmVyc2F0aW9uLC4uLm5dKSxpKEUpfXcoIiIpLGYoIiIpLHAoITApO2NvbnN0IE89YGxpdmUtJHtEYXRlLm5vdygpfWA7dShxPT5bLi4ucSx7aWQ6YHRtcC0ke0RhdGUubm93KCl9YCxyb2xlOiJ1c2VyIixjb250ZW50Om0sY3JlYXRlZF9hdDpuZXcgRGF0ZSgpLnRvSVNPU3RyaW5nKCl9LHtpZDpPLHJvbGU6ImFzc2lzdGFudCIsY29udGVudDoiIixjcmVhdGVkX2F0Om5ldyBEYXRlKCkudG9JU09TdHJpbmcoKX1dKTtjb25zdCBVPW5ldyBBYm9ydENvbnRyb2xsZXI7Zy5jdXJyZW50PVU7Y29uc3QgSD1wcigpO2xldCBpdD0iIjt0cnl7Y29uc3QgcT1hd2FpdCBmZXRjaChgJHtocn0vYXBpL2NvbnZlcnNhdGlvbnMvJHtFfS9zdHJlYW1gLHttZXRob2Q6IlBPU1QiLGhlYWRlcnM6eyJjb250ZW50LXR5cGUiOiJhcHBsaWNhdGlvbi9qc29uIiwuLi5IP3thdXRob3JpemF0aW9uOmBCZWFyZXIgJHtIfWB9Ont9fSxib2R5OkpTT04uc3RyaW5naWZ5KHtjb250ZW50Om0sZmlsZUlkczpTLm1hcChQdD0+UHQuaWQpLG1vZGU6aH0pLHNpZ25hbDpVLnNpZ25hbH0pO2lmKCFxLm9rfHwhcS5ib2R5KXtjb25zdCBQdD1hd2FpdCBxLmpzb24oKS5jYXRjaCgoKT0+bnVsbCk7dGhyb3cgbmV3IEVycm9yKChQdD09bnVsbD92b2lkIDA6UHQubWVzc2FnZSl8fGBIVFRQICR7cS5zdGF0dXN9YCl9Y29uc3QgWWU9cS5ib2R5LmdldFJlYWRlcigpLGhlPW5ldyBUZXh0RGVjb2RlcjtsZXQgb3Q9IiI7Zm9yKDs7KXtjb25zdHtkb25lOlB0LHZhbHVlOmtjfT1hd2FpdCBZZS5yZWFkKCk7aWYoUHQpYnJlYWs7b3QrPWhlLmRlY29kZShrYyx7c3RyZWFtOiEwfSk7Y29uc3QgWG89b3Quc3BsaXQoYAoKYCk7b3Q9WG8ucG9wKCl8fCIiO2Zvcihjb25zdCBabyBvZiBYbyl7Y29uc3QgbXI9L2V2ZW50OiAoW2Etel0rKS8uZXhlYyhabyksSm89L2RhdGE6ICguKikvcy5leGVjKFpvKTtpZighbXJ8fCFKbyljb250aW51ZTtsZXQgV3Q9bnVsbDt0cnl7V3Q9SlNPTi5wYXJzZShKb1sxXSl9Y2F0Y2h7Y29udGludWV9aWYobXJbMV09PT0iZGVsdGEiJiZXdC50KXtpdCs9V3QudDtjb25zdCBMbD1pdDt1KGtuPT5rbi5tYXAoUmw9PlJsLmlkPT09Tz97Li4uUmwsY29udGVudDpMbH06UmwpKX1lbHNle2lmKG1yWzFdPT09ImVycm9yIil0aHJvdyBuZXcgRXJyb3IoV3QubWVzc2FnZXx8Itiq2LnYsNixINiq2YjZhNmK2K8g2KfZhNix2K8iKTttclsxXT09PSJkb25lIiYmV3QubWVzc2FnZSYmdShMbD0+TGwubWFwKGtuPT5rbi5pZD09PU8/ey4uLmtuLC4uLld0Lm1lc3NhZ2V9OmtuKSl9fX1rKFtdKTtjb25zdCBTYz1hd2FpdCBCLmdldCgiL2FwaS9jb252ZXJzYXRpb25zIik7cihTYy5jb252ZXJzYXRpb25zKX1jYXRjaChxKXtxLm5hbWU9PT0iQWJvcnRFcnJvciI/dShZZT0+WWUubWFwKGhlPT5oZS5pZD09PU8/ey4uLmhlLGNvbnRlbnQ6YCR7aXR9Cgpb2KrZhSDYp9mE2KXZitmC2KfZgV1gfTpoZSkpOih3KHEubWVzc2FnZSksdShZZT0+WWUuZmlsdGVyKGhlPT5oZS5pZCE9PU8pKSxmKG0pKX1maW5hbGx5e3AoITEpLGcuY3VycmVudD1udWxsfX1yZXR1cm4gcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImNoYXQtbGF5b3V0IixjaGlsZHJlbjpbcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImNvbnYtbGlzdCIsY2hpbGRyZW46W3MuanN4cygiYnV0dG9uIix7Y2xhc3NOYW1lOiJwcmltYXJ5IHNtIGZ1bGwiLG9uQ2xpY2s6SSxjaGlsZHJlbjpbIisgIixqKGUsIm5ld0NoYXQiKV19KSxzLmpzeCgiaW5wdXQiLHtjbGFzc05hbWU6InNlYXJjaCIscGxhY2Vob2xkZXI6Itin2KjYrdirINmB2Yog2KfZhNmF2K3Yp9iv2KvYp9iq4oCmIix2YWx1ZTpNLG9uQ2hhbmdlOm09PntkKG0udGFyZ2V0LnZhbHVlKSxfKG0udGFyZ2V0LnZhbHVlKX19KSxzLmpzeHMoImRpdiIse2NsYXNzTmFtZToiY29udi1zY3JvbGwiLGNoaWxkcmVuOltuLm1hcChtPT5zLmpzeHMoImRpdiIse2NsYXNzTmFtZTptLmlkPT09bD8iY29udiBhY3RpdmUiOiJjb252IixvbkNsaWNrOigpPT5HKG0uaWQpLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NoaWxkcmVuOltDPT09bS5pZD9zLmpzeCgiaW5wdXQiLHthdXRvRm9jdXM6ITAsdmFsdWU6VCxvbkNsaWNrOkU9PkUuc3RvcFByb3BhZ2F0aW9uKCksb25DaGFuZ2U6RT0+UihFLnRhcmdldC52YWx1ZSksb25CbHVyOigpPT5vZShtLmlkKSxvbktleURvd246RT0+e0Uua2V5PT09IkVudGVyIiYmb2UobS5pZCksRS5rZXk9PT0iRXNjYXBlIiYmeihudWxsKX19KTpzLmpzeCgic3Ryb25nIix7Y2hpbGRyZW46bS50aXRsZX0pLHMuanN4KCJzbWFsbCIse2NoaWxkcmVuOm5ldyBEYXRlKG0udXBkYXRlZF9hdCkudG9Mb2NhbGVTdHJpbmcoZT09PSJhciI/ImFyLUVHIjoiZW4tR0IiKX0pXX0pLHMuanN4cygic3BhbiIse2NsYXNzTmFtZToiY29udi1hY3Rpb25zIixjaGlsZHJlbjpbcy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToieCIsdGl0bGU6Itiq2LnYr9mK2YQg2KfZhNin2LPZhSIsb25DbGljazpFPT57RS5zdG9wUHJvcGFnYXRpb24oKSx6KG0uaWQpLFIobS50aXRsZSl9LGNoaWxkcmVuOiLinI4ifSkscy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToieCIsdGl0bGU6Itit2LDZgSIsb25DbGljazpFPT57RS5zdG9wUHJvcGFnYXRpb24oKSxfdChtLmlkKX0sY2hpbGRyZW46IsOXIn0pXX0pXX0sbS5pZCkpLCFuLmxlbmd0aCYmcy5qc3goInAiLHtjbGFzc05hbWU6Im11dGVkIHNtYWxsIixjaGlsZHJlbjpqKGUsIm5vRGF0YSIpfSldfSldfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImNoYXQtbWFpbiIsY2hpbGRyZW46W3MuanN4cygiaGVhZGVyIix7Y2xhc3NOYW1lOiJjaGF0LWhlYWQiLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NoaWxkcmVuOltzLmpzeCgic3Ryb25nIix7Y2hpbGRyZW46KChlZT1uLmZpbmQobT0+bS5pZD09PWwpKT09bnVsbD92b2lkIDA6ZWUudGl0bGUpfHxqKGUsImNoYXQiKX0pLHMuanN4KCJzbWFsbCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOnQuaGFzX2tleT9gJHt0LnByb3ZpZGVyfSR7dC5tb2RlbD8iIMK3ICIrdC5tb2RlbDoiIn1gOmooZSwibmVlZEtleSIpfSldfSkscy5qc3hzKCJzZWxlY3QiLHt2YWx1ZTpoLG9uQ2hhbmdlOm09PnkobS50YXJnZXQudmFsdWUpLGNsYXNzTmFtZToic2VsZWN0IixjaGlsZHJlbjpbcy5qc3goIm9wdGlvbiIse3ZhbHVlOiJnZW5lcmFsIixjaGlsZHJlbjpqKGUsImdlbmVyYWwiKX0pLHMuanN4KCJvcHRpb24iLHt2YWx1ZToiY29kZSIsY2hpbGRyZW46aihlLCJjb2RlTW9kZSIpfSkscy5qc3goIm9wdGlvbiIse3ZhbHVlOiJzZWN1cml0eSIsY2hpbGRyZW46aihlLCJzZWN1cml0eU1vZGUiKX0pXX0pXX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJtZXNzYWdlcyIsY2hpbGRyZW46WyFvLmxlbmd0aCYmcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImVtcHR5IixjaGlsZHJlbjpbcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImxvZ28iLGNoaWxkcmVuOlsiREFSSyIscy5qc3goInNwYW4iLHtjaGlsZHJlbjoiQUkifSksIlBSTyJdfSkscy5qc3goInAiLHtjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjpqKGUsImVtcHR5Q2hhdCIpfSldfSksby5tYXAobT0+cy5qc3goImRpdiIse2NsYXNzTmFtZTpgbXNnICR7bS5yb2xlfWAsY2hpbGRyZW46cy5qc3goImRpdiIse2NsYXNzTmFtZToiYnViYmxlIixjaGlsZHJlbjpycChtLmNvbnRlbnQpfSl9LG0uaWQpKSxjJiYhby5zb21lKG09Pm0ucm9sZT09PSJhc3Npc3RhbnQiJiZtLmNvbnRlbnQ9PT0iIikmJnMuanN4KCJkaXYiLHtjbGFzc05hbWU6Im1zZyBhc3Npc3RhbnQiLGNoaWxkcmVuOnMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJidWJibGUgdHlwaW5nIixjaGlsZHJlbjpbcy5qc3goInNwYW4iLHt9KSxzLmpzeCgic3BhbiIse30pLHMuanN4KCJzcGFuIix7fSldfSl9KSxzLmpzeCgiZGl2Iix7cmVmOiR9KV19KSx2JiZzLmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJhbGVydCBpbmxpbmUiLGNoaWxkcmVuOnZ9KSxTLmxlbmd0aD4wJiZzLmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJjaGlwcyIsY2hpbGRyZW46Uy5tYXAobT0+cy5qc3hzKCJzcGFuIix7Y2xhc3NOYW1lOiJjaGlwIixjaGlsZHJlbjpbbS5maWxlbmFtZSxzLmpzeCgiYnV0dG9uIix7b25DbGljazooKT0+ayhTLmZpbHRlcihFPT5FLmlkIT09bS5pZCkpLGNoaWxkcmVuOiLDlyJ9KV19LG0uaWQpKX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJjb21wb3NlciIsY2hpbGRyZW46W3MuanN4cygibGFiZWwiLHtjbGFzc05hbWU6ImF0dGFjaCIsdGl0bGU6aihlLCJhdHRhY2giKSxjaGlsZHJlbjpbIvCfk44iLHMuanN4KCJpbnB1dCIse3R5cGU6ImZpbGUiLGhpZGRlbjohMCxvbkNoYW5nZTptPT57dmFyIEU7cmV0dXJuKChFPW0udGFyZ2V0LmZpbGVzKT09bnVsbD92b2lkIDA6RVswXSkmJlNuKG0udGFyZ2V0LmZpbGVzWzBdKX19KV19KSxzLmpzeCgidGV4dGFyZWEiLHt2YWx1ZTphLHBsYWNlaG9sZGVyOmooZSwidHlwZU1lc3NhZ2UiKSxvbkNoYW5nZTptPT5mKG0udGFyZ2V0LnZhbHVlKSxkaXNhYmxlZDpjLG9uS2V5RG93bjptPT57bS5rZXk9PT0iRW50ZXIiJiYhbS5zaGlmdEtleSYmKG0ucHJldmVudERlZmF1bHQoKSxOKCkpfSxyb3dzOjF9KSxjP3MuanN4KCJidXR0b24iLHtjbGFzc05hbWU6Imdob3N0IHN0b3AiLG9uQ2xpY2s6KCk9Pnt2YXIgbTtyZXR1cm4obT1nLmN1cnJlbnQpPT1udWxsP3ZvaWQgMDptLmFib3J0KCl9LGNoaWxkcmVuOiLYpdmK2YLYp9mBIOKWoCJ9KTpzLmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJwcmltYXJ5IixvbkNsaWNrOk4sZGlzYWJsZWQ6IWEudHJpbSgpLGNoaWxkcmVuOmooZSwic2VuZCIpfSldfSldfSldfSl9Y29uc3QgenQ9e2NyaXRpY2FsOiIjZmYyZDU1IixoaWdoOiIjZmY2YjM1IixtZWRpdW06IiNmZmIwMjAiLGxvdzoiIzNiYTdmZiIsaW5mbzoiIzhhOGY5OCJ9O2Z1bmN0aW9uIGlwKHtsYW5nOmV9KXtjb25zdFt0LG5dPVAudXNlU3RhdGUoIndlYnNpdGUiKSxbcixsXT1QLnVzZVN0YXRlKCIiKSxbaSxvXT1QLnVzZVN0YXRlKCJHRVQiKSxbdSxhXT1QLnVzZVN0YXRlKCExKSxbZixoXT1QLnVzZVN0YXRlKCIiKSxbeSx2XT1QLnVzZVN0YXRlKFtdKSxbdyxTXT1QLnVzZVN0YXRlKCIiKSxbayxNXT1QLnVzZVN0YXRlKG51bGwpLFtkLGNdPVAudXNlU3RhdGUobnVsbCksW3AsZ109UC51c2VTdGF0ZShbXSksW0Msel09UC51c2VTdGF0ZSghMSksW1QsUl09UC51c2VTdGF0ZSgiIiksWyQsX109UC51c2VTdGF0ZSgiIik7UC51c2VFZmZlY3QoKCk9PntHKCl9LFtdKTthc3luYyBmdW5jdGlvbiBHKCl7Y29uc3QgTj1hd2FpdCBCLmdldCgiL2FwaS9zZWN1cml0eS9zY2FucyIpLmNhdGNoKCgpPT4oe3NjYW5zOltdfSkpO2coTi5zY2Fucyl9YXN5bmMgZnVuY3Rpb24gSShOKXtpZighTilyZXR1cm47Y29uc3QgZWU9W107Zm9yKGNvbnN0IG0gb2YgQXJyYXkuZnJvbShOKS5zbGljZSgwLDQwKSltLnNpemU+NGU1fHxlZS5wdXNoKHtuYW1lOm0ubmFtZSxjb250ZW50OmF3YWl0IG0udGV4dCgpfSk7dihlZSl9YXN5bmMgZnVuY3Rpb24gb2UoKXt6KCEwKSxSKCIiKSxfKCIiKSxjKG51bGwpO3RyeXtsZXQgTjtpZih0PT09IndlYnNpdGUiKU49YXdhaXQgQi5wb3N0KCIvYXBpL3NlY3VyaXR5L3dlYnNpdGUiLHt1cmw6cixhdXRob3JpemVkOnUsc2NvcGVfbm90ZTpmfSk7ZWxzZSBpZih0PT09ImFwaSIpTj1hd2FpdCBCLnBvc3QoIi9hcGkvc2VjdXJpdHkvYXBpIix7dXJsOnIsbWV0aG9kOmksYXV0aG9yaXplZDp1LHNjb3BlX25vdGU6Zn0pO2Vsc2UgaWYodD09PSJjb2RlIil7Y29uc3QgZWU9eS5sZW5ndGg/eTp3LnRyaW0oKT9be25hbWU6InBhc3RlZC50eHQiLGNvbnRlbnQ6d31dOltdO2lmKCFlZS5sZW5ndGgpdGhyb3cgbmV3IEVycm9yKCLYp9ix2YHYuSDZhdmE2YHYp9iqINij2Ygg2KfZhNi12YIg2YPZiNiv2YvYpyIpO049YXdhaXQgQi5wb3N0KCIvYXBpL3NlY3VyaXR5L2NvZGUiLHtmaWxlczplZSxhdXRob3JpemVkOnUsc2NvcGVfbm90ZTpmfSl9ZWxzZXtpZighayl0aHJvdyBuZXcgRXJyb3IoItin2K7YqtixINmF2YTZgSBBUEsiKTtOPWF3YWl0IEIucmF3KGAvYXBpL3NlY3VyaXR5L2Fwaz9hdXRob3JpemVkPSR7dX0mc2NvcGVfbm90ZT0ke2VuY29kZVVSSUNvbXBvbmVudChmKX0mZmlsZW5hbWU9JHtlbmNvZGVVUklDb21wb25lbnQoay5uYW1lKX1gLGsseyJjb250ZW50LXR5cGUiOiJhcHBsaWNhdGlvbi9vY3RldC1zdHJlYW0ifSl9YyhOLnNjYW4pLEcoKX1jYXRjaChOKXtSKE4ubWVzc2FnZSl9ZmluYWxseXt6KCExKX19YXN5bmMgZnVuY3Rpb24gX3QoTixlZT0hMSl7Y29uc3QgbT1wcigpLE89YXdhaXQoYXdhaXQgZmV0Y2goYCR7aHJ9L2FwaS9zZWN1cml0eS9zY2Fucy8ke059L3JlcG9ydCR7ZWU/Ij9mb3JtYXQ9bWQiOiIifWAse2hlYWRlcnM6bT97YXV0aG9yaXphdGlvbjpgQmVhcmVyICR7bX1gfTp7fX0pKS5ibG9iKCksVT1VUkwuY3JlYXRlT2JqZWN0VVJMKE8pO2lmKGVlKXtjb25zdCBIPWRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoImEiKTtILmhyZWY9VSxILmRvd25sb2FkPWBkYXJrLWFpLXByby1yZXBvcnQtJHtOfS5tZGAsSC5jbGljaygpfWVsc2Ugd2luZG93Lm9wZW4oVSwiX2JsYW5rIik7c2V0VGltZW91dCgoKT0+VVJMLnJldm9rZU9iamVjdFVSTChVKSw2ZTQpfWFzeW5jIGZ1bmN0aW9uIFNuKCl7aWYoZCE9bnVsbCYmZC5pZCl7Xygi4oCmIik7dHJ5e2NvbnN0IE49YXdhaXQgQi5wb3N0KGAvYXBpL3NlY3VyaXR5L3NjYW5zLyR7ZC5pZH0vYWktcmV2aWV3YCx7fSk7XyhOLnJldmlldyl9Y2F0Y2goTil7Xyhg4pqgICR7Ti5tZXNzYWdlfWApfX19cmV0dXJuIHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYWdlIixjaGlsZHJlbjpbcy5qc3goImhlYWRlciIse2NsYXNzTmFtZToicGFnZS1oZWFkIixjaGlsZHJlbjpzLmpzeHMoImRpdiIse2NoaWxkcmVuOltzLmpzeCgiaDEiLHtjaGlsZHJlbjpqKGUsInNlY3VyaXR5Iil9KSxzLmpzeCgicCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOiLZgdit2LUg2LPZhNio2Yog2LnZhNmJINij2LXZiNmEINiq2YXZhNmD2YfYpyDYo9mIINmF2LXYsdmR2K0g2YTZgyDYqNmB2K3YtdmH2Kcg4oCUINio2K/ZiNmGINin2LPYqti62YTYp9mEINir2LrYsdin2KouIn0pXX0pfSkscy5qc3goImRpdiIse2NsYXNzTmFtZToidGFicyIsY2hpbGRyZW46WyJ3ZWJzaXRlIiwiYXBpIiwiY29kZSIsImFwayJdLm1hcChOPT5zLmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOnQ9PT1OPyJ0YWIgYWN0aXZlIjoidGFiIixvbkNsaWNrOigpPT57bihOKSxjKG51bGwpfSxjaGlsZHJlbjpOPT09IndlYnNpdGUiP2ooZSwid2Vic2l0ZSIpOk49PT0iYXBpIj9qKGUsImFwaVNjYW4iKTpOPT09ImNvZGUiP2ooZSwiY29kZVNjYW4iKTpqKGUsImFwa1NjYW4iKX0sTikpfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhbmVsIixjaGlsZHJlbjpbKHQ9PT0id2Vic2l0ZSJ8fHQ9PT0iYXBpIikmJnMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJyb3cgZ2FwIHdyYXAiLGNoaWxkcmVuOltzLmpzeCgiaW5wdXQiLHtjbGFzc05hbWU6Imdyb3ciLHBsYWNlaG9sZGVyOiJodHRwczovL2V4YW1wbGUuY29tIix2YWx1ZTpyLG9uQ2hhbmdlOk49PmwoTi50YXJnZXQudmFsdWUpfSksdD09PSJhcGkiJiZzLmpzeCgic2VsZWN0Iix7Y2xhc3NOYW1lOiJzZWxlY3QiLHZhbHVlOmksb25DaGFuZ2U6Tj0+byhOLnRhcmdldC52YWx1ZSksY2hpbGRyZW46WyJHRVQiLCJQT1NUIiwiUFVUIiwiUEFUQ0giLCJERUxFVEUiLCJPUFRJT05TIl0ubWFwKE49PnMuanN4KCJvcHRpb24iLHtjaGlsZHJlbjpOfSxOKSl9KV19KSx0PT09ImNvZGUiJiZzLmpzeHMoImRpdiIse2NsYXNzTmFtZToic3RhY2siLGNoaWxkcmVuOltzLmpzeCgiaW5wdXQiLHt0eXBlOiJmaWxlIixtdWx0aXBsZTohMCxvbkNoYW5nZTpOPT5JKE4udGFyZ2V0LmZpbGVzKSxhY2NlcHQ6Ii5qcywuanN4LC50cywudHN4LC5weSwuamF2YSwua3QsLmMsLmNwcCwuaCwucGhwLC5zcWwsLmpzb24sLmVudiwudHh0In0pLHMuanN4KCJ0ZXh0YXJlYSIse2NsYXNzTmFtZToiY29kZS1pbnB1dCIscm93czo2LHBsYWNlaG9sZGVyOmooZSwicGFzdGVDb2RlIiksdmFsdWU6dyxvbkNoYW5nZTpOPT5TKE4udGFyZ2V0LnZhbHVlKX0pLHkubGVuZ3RoPjAmJnMuanN4cygic21hbGwiLHtjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjpbeS5sZW5ndGgsIiDZhdmE2YE6ICIseS5tYXAoTj0+Ti5uYW1lKS5qb2luKCIsICIpXX0pXX0pLHQ9PT0iYXBrIiYmcy5qc3goImlucHV0Iix7dHlwZToiZmlsZSIsYWNjZXB0OiIuYXBrIixvbkNoYW5nZTpOPT57dmFyIGVlO3JldHVybiBNKCgoZWU9Ti50YXJnZXQuZmlsZXMpPT1udWxsP3ZvaWQgMDplZVswXSl8fG51bGwpfX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJzY29wZSIsY2hpbGRyZW46W3MuanN4cygibGFiZWwiLHtjbGFzc05hbWU6ImNoZWNrIixjaGlsZHJlbjpbcy5qc3goImlucHV0Iix7dHlwZToiY2hlY2tib3giLGNoZWNrZWQ6dSxvbkNoYW5nZTpOPT5hKE4udGFyZ2V0LmNoZWNrZWQpfSkscy5qc3goInNwYW4iLHtjaGlsZHJlbjpqKGUsInNjb3BlVGV4dCIpfSldfSkscy5qc3goImlucHV0Iix7cGxhY2Vob2xkZXI6aihlLCJzY29wZU5vdGUiKSx2YWx1ZTpmLG9uQ2hhbmdlOk49PmgoTi50YXJnZXQudmFsdWUpfSldfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InJvdyBnYXAiLGNoaWxkcmVuOltzLmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJwcmltYXJ5IixvbkNsaWNrOm9lLGRpc2FibGVkOkN8fCF1fHxmLnRyaW0oKS5sZW5ndGg8OCxjaGlsZHJlbjpDP2ooZSwic2Nhbm5pbmciKTpqKGUsInJ1blNjYW4iKX0pLChkPT1udWxsP3ZvaWQgMDpkLmlkKSYmcy5qc3hzKHMuRnJhZ21lbnQse2NoaWxkcmVuOltzLmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJnaG9zdCIsb25DbGljazooKT0+X3QoZC5pZCksY2hpbGRyZW46aihlLCJvcGVuUmVwb3J0Iil9KSxzLmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJnaG9zdCIsb25DbGljazpTbixjaGlsZHJlbjpqKGUsImFpUmV2aWV3Iil9KV19KV19KSxUJiZzLmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJhbGVydCIsY2hpbGRyZW46VH0pXX0pLGQmJnMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCByZXN1bHQiLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NsYXNzTmFtZToic2NvcmUtbGluZSIsY2hpbGRyZW46W3MuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJzY29yZS1iYWRnZSIsc3R5bGU6e2NvbG9yOmQuc2NvcmU+PTc1PyIjMjhkMTdjIjpkLnNjb3JlPj01MD8iI2ZmYjAyMCI6IiNmZjJkNTUifSxjaGlsZHJlbjpbZC5zY29yZSxzLmpzeCgic21hbGwiLHtjaGlsZHJlbjoiLzEwMCJ9KV19KSxzLmpzeHMoImRpdiIse2NoaWxkcmVuOltzLmpzeCgic3Ryb25nIix7Y2hpbGRyZW46ZC50YXJnZXR9KSxzLmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJzZXYtcm93IixjaGlsZHJlbjpPYmplY3QuZW50cmllcyhkLmNvdW50c3x8e30pLm1hcCgoW04sZWVdKT0+cy5qc3hzKCJzcGFuIix7Y2xhc3NOYW1lOiJzZXYiLHN0eWxlOntjb2xvcjp6dFtOXSxib3JkZXJDb2xvcjpgJHt6dFtOXX01NWAsYmFja2dyb3VuZDpgJHt6dFtOXX0xOGB9LGNoaWxkcmVuOltqKGUsTiksIjogIixlZV19LE4pKX0pXX0pXX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJmaW5kaW5ncyIsY2hpbGRyZW46W2QuZmluZGluZ3MubWFwKE49PnMuanN4cygiYXJ0aWNsZSIse2NsYXNzTmFtZToiZmluZGluZyIsc3R5bGU6e2JvcmRlcklubGluZVN0YXJ0Q29sb3I6enRbTi5zZXZlcml0eV19LGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NsYXNzTmFtZToicm93IGJldHdlZW4iLGNoaWxkcmVuOltzLmpzeCgic3Ryb25nIix7Y2hpbGRyZW46Ti50aXRsZX0pLHMuanN4KCJzcGFuIix7Y2xhc3NOYW1lOiJzZXYiLHN0eWxlOntjb2xvcjp6dFtOLnNldmVyaXR5XSxib3JkZXJDb2xvcjpgJHt6dFtOLnNldmVyaXR5XX01NWAsYmFja2dyb3VuZDpgJHt6dFtOLnNldmVyaXR5XX0xOGB9LGNoaWxkcmVuOmooZSxOLnNldmVyaXR5KX0pXX0pLHMuanN4KCJwIix7Y2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46Ti5kZXRhaWx9KSxOLmZpbGUmJnMuanN4cygiY29kZSIse2NsYXNzTmFtZToicGF0aCIsY2hpbGRyZW46W04uZmlsZSxOLmxpbmU/YDoke04ubGluZX1gOiIiXX0pLE4uc25pcHBldCYmcy5qc3goInByZSIse2NsYXNzTmFtZToiY29kZSIsY2hpbGRyZW46Ti5zbmlwcGV0fSkscy5qc3hzKCJwIix7Y2xhc3NOYW1lOiJmaXgiLGNoaWxkcmVuOltzLmpzeHMoInN0cm9uZyIse2NoaWxkcmVuOltqKGUsImZpeCIpLCI6ICJdfSksTi5maXhdfSldfSxgJHtOLmlkfS0ke04ubGluZXx8IiJ9YCkpLCFkLmZpbmRpbmdzLmxlbmd0aCYmcy5qc3goInAiLHtjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjpqKGUsIm5vRGF0YSIpfSldfSksJCYmcy5qc3goInByZSIse2NsYXNzTmFtZToiY29kZSByZXZpZXciLGNoaWxkcmVuOiR9KV19KSxzLmpzeHMoImRpdiIse2NsYXNzTmFtZToicGFuZWwiLGNoaWxkcmVuOltzLmpzeCgiaDMiLHtjaGlsZHJlbjpqKGUsImhpc3RvcnkiKX0pLHMuanN4cygidGFibGUiLHtjbGFzc05hbWU6InRhYmxlIixjaGlsZHJlbjpbcy5qc3goInRoZWFkIix7Y2hpbGRyZW46cy5qc3hzKCJ0ciIse2NoaWxkcmVuOltzLmpzeCgidGgiLHtjaGlsZHJlbjoi2KfZhNmG2YjYuSJ9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjoi2KfZhNmH2K/ZgSJ9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjpqKGUsInNjb3JlIil9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjoi2KfZhNiq2KfYsdmK2K4ifSkscy5qc3goInRoIix7fSldfSl9KSxzLmpzeHMoInRib2R5Iix7Y2hpbGRyZW46W3AubWFwKE49PnMuanN4cygidHIiLHtjaGlsZHJlbjpbcy5qc3goInRkIix7Y2hpbGRyZW46Ti5raW5kfSkscy5qc3goInRkIix7Y2xhc3NOYW1lOiJlbGxpcHNpcyIsY2hpbGRyZW46Ti50YXJnZXR9KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpOLnNjb3JlfSkscy5qc3goInRkIix7Y2hpbGRyZW46bmV3IERhdGUoTi5jcmVhdGVkX2F0KS50b0xvY2FsZVN0cmluZyhlPT09ImFyIj8iYXItRUciOiJlbi1HQiIpfSkscy5qc3goInRkIix7Y2hpbGRyZW46cy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToibGluayIsb25DbGljazooKT0+X3QoTi5pZCksY2hpbGRyZW46aihlLCJyZXBvcnQiKX0pfSldfSxOLmlkKSksIXAubGVuZ3RoJiZzLmpzeCgidHIiLHtjaGlsZHJlbjpzLmpzeCgidGQiLHtjb2xTcGFuOjUsY2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46aihlLCJub0RhdGEiKX0pfSldfSldfSldfSldfSl9ZnVuY3Rpb24gb3Aoe2xhbmc6ZX0pe3ZhciAkO2NvbnN0W3Qsbl09UC51c2VTdGF0ZShbXSksW3IsbF09UC51c2VTdGF0ZSgid2Vic2l0ZSIpLFtpLG9dPVAudXNlU3RhdGUoIiIpLFt1LGFdPVAudXNlU3RhdGUoIiIpLFtmLGhdPVAudXNlU3RhdGUoIiIpLFt5LHZdPVAudXNlU3RhdGUoIiIpLFt3LFNdPVAudXNlU3RhdGUoIiIpLFtrLE1dPVAudXNlU3RhdGUoW10pLFtkLGNdPVAudXNlU3RhdGUoITEpLFtwLGddPVAudXNlU3RhdGUoIiIpLFtDLHpdPVAudXNlU3RhdGUobnVsbCk7UC51c2VFZmZlY3QoKCk9PntCLmdldCgiL2FwaS9wcm9ncmFtbWluZy9raW5kcyIpLnRoZW4oXz0+bihfLmtpbmRzKSkuY2F0Y2goKCk9Pnt9KSxUKCl9LFtdKTthc3luYyBmdW5jdGlvbiBUKCl7Y29uc3QgXz1hd2FpdCBCLmdldCgiL2FwaS9wcm9ncmFtbWluZy9wcm9qZWN0cyIpLmNhdGNoKCgpPT4oe3Byb2plY3RzOltdfSkpO00oXy5wcm9qZWN0cyl9YXN5bmMgZnVuY3Rpb24gUigpe2MoITApLGcoIiIpLHoobnVsbCk7dHJ5e2NvbnN0IF89YXdhaXQgQi5wb3N0KCIvYXBpL3Byb2dyYW1taW5nL2dlbmVyYXRlIix7a2luZDpyLG5hbWU6aXx8ItmF2LTYsdmI2LnZiiIsZGVzY3JpcHRpb246dSxmZWF0dXJlczpmLnNwbGl0KGAKYCkubWFwKEc9PkcudHJpbSgpKS5maWx0ZXIoQm9vbGVhbiksZW50aXRpZXM6eS5zcGxpdChgCmApLm1hcChHPT5HLnRyaW0oKSkuZmlsdGVyKEJvb2xlYW4pLHVybDp3fHx2b2lkIDB9KTt6KF8ucHJvamVjdCksVCgpfWNhdGNoKF8pe2coXy5tZXNzYWdlKX1maW5hbGx5e2MoITEpfX1yZXR1cm4gcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhZ2UiLGNoaWxkcmVuOltzLmpzeCgiaGVhZGVyIix7Y2xhc3NOYW1lOiJwYWdlLWhlYWQiLGNoaWxkcmVuOnMuanN4cygiZGl2Iix7Y2hpbGRyZW46W3MuanN4KCJoMSIse2NoaWxkcmVuOmooZSwicHJvZ3JhbW1pbmciKX0pLHMuanN4KCJwIix7Y2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46ItmI2YTZkdivINmF2LTYsdmI2LnZi9inINmD2KfZhdmE2YvYpyDYqNmF2YTZgdin2Kog2K3ZgtmK2YLZitipINis2KfZh9iy2Kkg2YTZhNiq2LTYutmK2YQg2YjYp9mE2KrYrdmF2YrZhCDZg9mAWklQLiJ9KV19KX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCIsY2hpbGRyZW46W3MuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJncmlkMiIsY2hpbGRyZW46W3MuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJwcm9qZWN0S2luZCIpLHMuanN4KCJzZWxlY3QiLHtjbGFzc05hbWU6InNlbGVjdCIsdmFsdWU6cixvbkNoYW5nZTpfPT5sKF8udGFyZ2V0LnZhbHVlKSxjaGlsZHJlbjoodC5sZW5ndGg/dDpbe2lkOiJ3ZWJzaXRlIixsYWJlbDoi2YXZiNmC2LkifV0pLm1hcChfPT5zLmpzeCgib3B0aW9uIix7dmFsdWU6Xy5pZCxjaGlsZHJlbjpfLmxhYmVsfSxfLmlkKSl9KV19KSxzLmpzeHMoImxhYmVsIix7Y2hpbGRyZW46W2ooZSwicHJvamVjdE5hbWUiKSxzLmpzeCgiaW5wdXQiLHt2YWx1ZTppLG9uQ2hhbmdlOl89Pm8oXy50YXJnZXQudmFsdWUpLHBsYWNlaG9sZGVyOiLZhdiq2KzYsdmKIn0pXX0pXX0pLHMuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJkZXNjcmlwdGlvbiIpLHMuanN4KCJpbnB1dCIse3ZhbHVlOnUsb25DaGFuZ2U6Xz0+YShfLnRhcmdldC52YWx1ZSkscGxhY2Vob2xkZXI6ItmF2KrYrNixINil2YTZg9iq2LHZiNmG2Yog2LPYsdmK2LkifSldfSksKHI9PT0id2Vic2l0ZSJ8fHI9PT0icmVhY3QiKSYmcy5qc3hzKCJsYWJlbCIse2NoaWxkcmVuOltqKGUsImZlYXR1cmVzIikscy5qc3goInRleHRhcmVhIix7cm93czozLHZhbHVlOmYsb25DaGFuZ2U6Xz0+aChfLnRhcmdldC52YWx1ZSkscGxhY2Vob2xkZXI6YNiz2LHYudipCtiq2LXZhdmK2YUg2YXYqtis2KfZiNioCtiv2LnZhSDYudix2KjZimB9KV19KSwocj09PSJhcGkifHxyPT09ImRhdGFiYXNlIikmJnMuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJlbnRpdGllcyIpLHMuanN4KCJ0ZXh0YXJlYSIse3Jvd3M6Myx2YWx1ZTp5LG9uQ2hhbmdlOl89PnYoXy50YXJnZXQudmFsdWUpLHBsYWNlaG9sZGVyOmBwcm9kdWN0Cm9yZGVyCmN1c3RvbWVyYH0pXX0pLHI9PT0iYW5kcm9pZCImJnMuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbItix2KfYqNi3INin2YTZhdmI2YLYuSDYr9in2K7ZhCDYp9mE2KrYt9io2YrZgiIscy5qc3goImlucHV0Iix7dmFsdWU6dyxvbkNoYW5nZTpfPT5TKF8udGFyZ2V0LnZhbHVlKSxwbGFjZWhvbGRlcjoiaHR0cHM6Ly9leGFtcGxlLmNvbSJ9KV19KSxzLmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJwcmltYXJ5IixvbkNsaWNrOlIsZGlzYWJsZWQ6ZCxjaGlsZHJlbjpkPyLigKYiOmooZSwiZ2VuZXJhdGUiKX0pLHAmJnMuanN4KCJkaXYiLHtjbGFzc05hbWU6ImFsZXJ0IixjaGlsZHJlbjpwfSksQyYmcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6Im1hZGUiLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NoaWxkcmVuOltzLmpzeCgic3Ryb25nIix7Y2hpbGRyZW46Qy5uYW1lfSkscy5qc3hzKCJzbWFsbCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOlsoKCQ9Qy5maWxlcyk9PW51bGw/dm9pZCAwOiQubGVuZ3RoKXx8MCwiINmF2YTZgSJdfSldfSkscy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToiZ2hvc3QiLG9uQ2xpY2s6KCk9PnN1KGAvYXBpL3Byb2dyYW1taW5nL3Byb2plY3RzLyR7Qy5pZH0vZG93bmxvYWRgLGAke0MubmFtZX0uemlwYCksY2hpbGRyZW46aihlLCJkb3dubG9hZCIpfSldfSldfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhbmVsIixjaGlsZHJlbjpbcy5qc3goImgzIix7Y2hpbGRyZW46aihlLCJwcm9qZWN0cyIpfSkscy5qc3hzKCJ0YWJsZSIse2NsYXNzTmFtZToidGFibGUiLGNoaWxkcmVuOltzLmpzeCgidGhlYWQiLHtjaGlsZHJlbjpzLmpzeHMoInRyIix7Y2hpbGRyZW46W3MuanN4KCJ0aCIse2NoaWxkcmVuOmooZSwicHJvamVjdE5hbWUiKX0pLHMuanN4KCJ0aCIse2NoaWxkcmVuOmooZSwicHJvamVjdEtpbmQiKX0pLHMuanN4KCJ0aCIse2NoaWxkcmVuOiLYp9mE2KrYp9ix2YrYriJ9KSxzLmpzeCgidGgiLHt9KV19KX0pLHMuanN4cygidGJvZHkiLHtjaGlsZHJlbjpbay5tYXAoXz0+cy5qc3hzKCJ0ciIse2NoaWxkcmVuOltzLmpzeCgidGQiLHtjaGlsZHJlbjpfLm5hbWV9KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpfLmtpbmR9KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpuZXcgRGF0ZShfLmNyZWF0ZWRfYXQpLnRvTG9jYWxlU3RyaW5nKGU9PT0iYXIiPyJhci1FRyI6ImVuLUdCIil9KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpzLmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJsaW5rIixvbkNsaWNrOigpPT5zdShgL2FwaS9wcm9ncmFtbWluZy9wcm9qZWN0cy8ke18uaWR9L2Rvd25sb2FkYCxgJHtfLm5hbWV9LnppcGApLGNoaWxkcmVuOmooZSwiZG93bmxvYWQiKX0pfSldfSxfLmlkKSksIWsubGVuZ3RoJiZzLmpzeCgidHIiLHtjaGlsZHJlbjpzLmpzeCgidGQiLHtjb2xTcGFuOjQsY2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46aihlLCJub0RhdGEiKX0pfSldfSldfSldfSldfSl9ZnVuY3Rpb24gc3Aoe2xhbmc6ZX0pe2NvbnN0W3Qsbl09UC51c2VTdGF0ZShudWxsKSxbcixsXT1QLnVzZVN0YXRlKFtdKSxbaSxvXT1QLnVzZVN0YXRlKFtdKSxbdSxhXT1QLnVzZVN0YXRlKCIiKTtQLnVzZUVmZmVjdCgoKT0+e0IuZ2V0KCIvYXBpL2FkbWluL3N0YXRzIikudGhlbihoPT5uKGguc3RhdHMpKS5jYXRjaChoPT5hKGgubWVzc2FnZSkpLEIuZ2V0KCIvYXBpL2FkbWluL3VzZXJzIikudGhlbihoPT5sKGgudXNlcnMpKS5jYXRjaCgoKT0+e30pLEIuZ2V0KCIvYXBpL2FkbWluL2F1ZGl0IikudGhlbihoPT5vKGguYXVkaXQpKS5jYXRjaCgoKT0+e30pfSxbXSk7YXN5bmMgZnVuY3Rpb24gZihoLHkpe2NvbnN0IHY9YXdhaXQgQi5wYXRjaChgL2FwaS9hZG1pbi91c2Vycy8ke2h9YCx5KS5jYXRjaCh3PT4oYSh3Lm1lc3NhZ2UpLG51bGwpKTt2JiZsKHIubWFwKHc9PncuaWQ9PT1oP3YudXNlcjp3KSl9cmV0dXJuIHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYWdlIixjaGlsZHJlbjpbcy5qc3goImhlYWRlciIse2NsYXNzTmFtZToicGFnZS1oZWFkIixjaGlsZHJlbjpzLmpzeHMoImRpdiIse2NoaWxkcmVuOltzLmpzeCgiaDEiLHtjaGlsZHJlbjpqKGUsImFkbWluIil9KSxzLmpzeCgicCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOiLYpdiv2KfYsdipINin2YTZhdiz2KrYrtiv2YXZitmGINmI2KfZhNmF2YHYp9iq2YrYrSDZiNin2YTYp9i02KrYsdin2YPYp9iqINmI2LPYrNmEINin2YTYudmF2YTZitin2KouIn0pXX0pfSksdSYmcy5qc3goImRpdiIse2NsYXNzTmFtZToiYWxlcnQiLGNoaWxkcmVuOnV9KSx0JiZzLmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJjYXJkcyIsY2hpbGRyZW46W1tqKGUsInVzZXJzIiksdC51c2Vyc10sWyLYp9mE2YXYrdin2K/Yq9in2KoiLHQuY29udmVyc2F0aW9uc10sWyLYp9mE2LHYs9in2KbZhCIsdC5tZXNzYWdlc10sWyLYp9mE2YHYrdmI2LXYp9iqIix0LnNjYW5zXSxbItin2YTZhdi02KfYsdmK2LkiLHQucHJvamVjdHNdLFsi2YXZgdin2KrZititINmF2LbYqNmI2LfYqSIsdC51c2Vyc193aXRoX2tleV0sWyLZgtin2LnYr9ipINin2YTYqNmK2KfZhtin2KoiLHQuZGJdXS5tYXAoKFtoLHldKT0+cy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImNhcmQiLGNoaWxkcmVuOltzLmpzeCgic3BhbiIse2NoaWxkcmVuOmh9KSxzLmpzeCgiYiIse2NoaWxkcmVuOlN0cmluZyh5KX0pXX0sU3RyaW5nKGgpKSl9KSxzLmpzeHMoImRpdiIse2NsYXNzTmFtZToicGFuZWwiLGNoaWxkcmVuOltzLmpzeCgiaDMiLHtjaGlsZHJlbjpqKGUsInVzZXJzIil9KSxzLmpzeHMoInRhYmxlIix7Y2xhc3NOYW1lOiJ0YWJsZSIsY2hpbGRyZW46W3MuanN4KCJ0aGVhZCIse2NoaWxkcmVuOnMuanN4cygidHIiLHtjaGlsZHJlbjpbcy5qc3goInRoIix7Y2hpbGRyZW46aihlLCJuYW1lIil9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjpqKGUsImVtYWlsIil9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjpqKGUsInJvbGUiKX0pLHMuanN4KCJ0aCIse2NoaWxkcmVuOmooZSwicGxhbiIpfSkscy5qc3goInRoIix7Y2hpbGRyZW46aihlLCJhcGlLZXkiKX0pXX0pfSkscy5qc3goInRib2R5Iix7Y2hpbGRyZW46ci5tYXAoaD0+cy5qc3hzKCJ0ciIse2NoaWxkcmVuOltzLmpzeCgidGQiLHtjaGlsZHJlbjpoLm5hbWV9KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpoLmVtYWlsfSkscy5qc3goInRkIix7Y2hpbGRyZW46cy5qc3hzKCJzZWxlY3QiLHtjbGFzc05hbWU6InNlbGVjdCBzbSIsdmFsdWU6aC5yb2xlLG9uQ2hhbmdlOnk9PmYoaC5pZCx7cm9sZTp5LnRhcmdldC52YWx1ZX0pLGNoaWxkcmVuOltzLmpzeCgib3B0aW9uIix7dmFsdWU6InVzZXIiLGNoaWxkcmVuOiJ1c2VyIn0pLHMuanN4KCJvcHRpb24iLHt2YWx1ZToiYWRtaW4iLGNoaWxkcmVuOiJhZG1pbiJ9KV19KX0pLHMuanN4KCJ0ZCIse2NoaWxkcmVuOnMuanN4cygic2VsZWN0Iix7Y2xhc3NOYW1lOiJzZWxlY3Qgc20iLHZhbHVlOmgucGxhbixvbkNoYW5nZTp5PT5mKGguaWQse3BsYW46eS50YXJnZXQudmFsdWV9KSxjaGlsZHJlbjpbcy5qc3goIm9wdGlvbiIse3ZhbHVlOiJmcmVlIixjaGlsZHJlbjoiZnJlZSJ9KSxzLmpzeCgib3B0aW9uIix7dmFsdWU6InBybyIsY2hpbGRyZW46InBybyJ9KSxzLmpzeCgib3B0aW9uIix7dmFsdWU6ImFkbWluIixjaGlsZHJlbjoiYWRtaW4ifSldfSl9KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpoLmhhc19rZXk/IuKckyI6IuKAlCJ9KV19LGguaWQpKX0pXX0pXX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCIsY2hpbGRyZW46W3MuanN4KCJoMyIse2NoaWxkcmVuOmooZSwiYXVkaXRMb2ciKX0pLHMuanN4cygidGFibGUiLHtjbGFzc05hbWU6InRhYmxlIixjaGlsZHJlbjpbcy5qc3goInRoZWFkIix7Y2hpbGRyZW46cy5qc3hzKCJ0ciIse2NoaWxkcmVuOltzLmpzeCgidGgiLHtjaGlsZHJlbjoi2KfZhNmI2YLYqiJ9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjoi2KfZhNmF2LPYqtiu2K/ZhSJ9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjoi2KfZhNi52YXZhNmK2KkifSkscy5qc3goInRoIix7Y2hpbGRyZW46IklQIn0pXX0pfSkscy5qc3hzKCJ0Ym9keSIse2NoaWxkcmVuOltpLm1hcChoPT5zLmpzeHMoInRyIix7Y2hpbGRyZW46W3MuanN4KCJ0ZCIse2NoaWxkcmVuOm5ldyBEYXRlKGguY3JlYXRlZF9hdCkudG9Mb2NhbGVTdHJpbmcoZT09PSJhciI/ImFyLUVHIjoiZW4tR0IiKX0pLHMuanN4KCJ0ZCIse2NoaWxkcmVuOmguZW1haWx8fCLigJQifSkscy5qc3goInRkIix7Y2hpbGRyZW46aC5hY3Rpb259KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpoLmlwfHwi4oCUIn0pXX0saC5pZCkpLCFpLmxlbmd0aCYmcy5qc3goInRyIix7Y2hpbGRyZW46cy5qc3goInRkIix7Y29sU3Bhbjo0LGNsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOmooZSwibm9EYXRhIil9KX0pXX0pXX0pXX0pXX0pfWZ1bmN0aW9uIHVwKHtsYW5nOmUsdXNlcjp0LG9uVXNlcjpufSl7Y29uc3RbcixsXT1QLnVzZVN0YXRlKHQubmFtZSksW2ksb109UC51c2VTdGF0ZSh0LnByb3ZpZGVyKSxbdSxhXT1QLnVzZVN0YXRlKHQubW9kZWx8fCIiKSxbZixoXT1QLnVzZVN0YXRlKCIiKSxbeSx2XT1QLnVzZVN0YXRlKCIiKSxbdyxTXT1QLnVzZVN0YXRlKCIiKSxbayxNXT1QLnVzZVN0YXRlKCExKSxbZCxjXT1QLnVzZVN0YXRlKFtdKSxbcCxnXT1QLnVzZVN0YXRlKCIiKSxbQyx6XT1QLnVzZVN0YXRlKCIiKSxbVCxSXT1QLnVzZVN0YXRlKCIiKTtQLnVzZUVmZmVjdCgoKT0+e3QuaGFzX2tleSYmJCgpfSxbXSk7YXN5bmMgZnVuY3Rpb24gJCgpe3ooIuKApiIpO3RyeXtjb25zdCBJPWF3YWl0IEIuZ2V0KCIvYXBpL21vZGVscyIpO2MoSS5tb2RlbHMpLGcoSS5kZWZhdWx0X21vZGVsfHwiIikseihJLm1vZGVscy5sZW5ndGg/YCR7SS5tb2RlbHMubGVuZ3RofSDZhdmI2K/ZitmEINmF2KrYp9itINmE2YXZgdiq2KfYrdmDYDoi2KfZhNmC2KfYptmF2Kkg2YHYp9i22YrYqSIpfWNhdGNoKEkpe3ooSS5tZXNzYWdlKX19YXN5bmMgZnVuY3Rpb24gXygpe00oITApLFMoIiIpLHYoIiIpO3RyeXtjb25zdCBJPXtuYW1lOnIscHJvdmlkZXI6aSxtb2RlbDp1fTtmLnRyaW0oKSYmKEkuYXBpX2tleT1mLnRyaW0oKSk7Y29uc3Qgb2U9YXdhaXQgQi5wYXRjaCgiL2FwaS9tZSIsSSk7bihvZS51c2VyKSxoKCIiKSx2KGAke2ooZSwia2V5U2F2ZWQiKX0g4oCUICR7b2UudXNlci5wcm92aWRlcn0ke29lLnVzZXIubW9kZWw/IiDCtyAiK29lLnVzZXIubW9kZWw6IiDCtyDYp9mB2KrYsdin2LbZiiJ9YCksUihvZS53YXJuaW5nfHwiIiksb2UudXNlci5oYXNfa2V5JiYkKCl9Y2F0Y2goSSl7UyhJLm1lc3NhZ2UpfWZpbmFsbHl7TSghMSl9fWFzeW5jIGZ1bmN0aW9uIEcoKXt2KCIiKSxTKCIiKTt0cnl7Y29uc3QgST1hd2FpdCBCLnBvc3QoIi9hcGkvbWUvdGVzdC1rZXkiLHt9KTt2KGDinJMgJHtJLnByb3ZpZGVyfHxpfSDCtyAke0kubW9kZWx9IOKAlCAke0kucmVwbHl9YCl9Y2F0Y2goSSl7UyhJLm1lc3NhZ2UpfX1yZXR1cm4gcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhZ2UgbmFycm93IixjaGlsZHJlbjpbcy5qc3goImhlYWRlciIse2NsYXNzTmFtZToicGFnZS1oZWFkIixjaGlsZHJlbjpzLmpzeHMoImRpdiIse2NoaWxkcmVuOltzLmpzeCgiaDEiLHtjaGlsZHJlbjpqKGUsInNldHRpbmdzIil9KSxzLmpzeCgicCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOiLYqNmK2KfZhtin2KrZg9iMINmF2YHYqtin2K0g2KfZhNmG2YXZiNiw2KzYjCDZiNiu2LfYqtmDLiJ9KV19KX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCIsY2hpbGRyZW46W3MuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJuYW1lIikscy5qc3goImlucHV0Iix7dmFsdWU6cixvbkNoYW5nZTpJPT5sKEkudGFyZ2V0LnZhbHVlKX0pXX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJncmlkMiIsY2hpbGRyZW46W3MuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJwcm92aWRlciIpLHMuanN4cygic2VsZWN0Iix7Y2xhc3NOYW1lOiJzZWxlY3QiLHZhbHVlOmksb25DaGFuZ2U6ST0+e28oSS50YXJnZXQudmFsdWUpLGEoIiIpLGMoW10pLHooIiIpfSxjaGlsZHJlbjpbcy5qc3goIm9wdGlvbiIse3ZhbHVlOiJnZW1pbmkiLGNoaWxkcmVuOiJHb29nbGUgR2VtaW5pIn0pLHMuanN4KCJvcHRpb24iLHt2YWx1ZToib3BlbmFpIixjaGlsZHJlbjoiT3BlbkFJIn0pLHMuanN4KCJvcHRpb24iLHt2YWx1ZToib3BlbnJvdXRlciIsY2hpbGRyZW46Ik9wZW5Sb3V0ZXIifSkscy5qc3goIm9wdGlvbiIse3ZhbHVlOiJncm9xIixjaGlsZHJlbjoiR3JvcSJ9KV19KV19KSxzLmpzeHMoImxhYmVsIix7Y2hpbGRyZW46W2ooZSwibW9kZWwiKSxzLmpzeHMoImRpdiIse2NsYXNzTmFtZToicm93IGdhcCIsY2hpbGRyZW46W3MuanN4cygic2VsZWN0Iix7Y2xhc3NOYW1lOiJzZWxlY3QgZ3JvdyIsdmFsdWU6dSxvbkNoYW5nZTpJPT5hKEkudGFyZ2V0LnZhbHVlKSxjaGlsZHJlbjpbcy5qc3goIm9wdGlvbiIse3ZhbHVlOiIiLGNoaWxkcmVuOnA/YNin2YHYqtix2KfYttmKIOKAlCAke3B9YDoi2KfZgdiq2LHYp9i22YoifSksZC5tYXAoST0+cy5qc3goIm9wdGlvbiIse3ZhbHVlOkkuaWQsY2hpbGRyZW46SS5pZH0sSS5pZCkpLHUmJiFkLnNvbWUoST0+SS5pZD09PXUpJiZzLmpzeCgib3B0aW9uIix7dmFsdWU6dSxjaGlsZHJlbjp1fSldfSkscy5qc3goImJ1dHRvbiIse3R5cGU6ImJ1dHRvbiIsY2xhc3NOYW1lOiJnaG9zdCBzbSIsb25DbGljazokLGRpc2FibGVkOiF0Lmhhc19rZXksY2hpbGRyZW46Itiq2K3Yr9mK2Ksg2KfZhNmC2KfYptmF2KkifSldfSldfSldfSkscy5qc3hzKCJzbWFsbCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOlsi2KfZhNmF2YjYr9mK2YQg2YTYp9iy2YUg2YrZg9mI2YYg2YXYudix2ZHZgSDYstmKICIscHx8ImdlbWluaS0zLjgtZmxhc2giLCIg2YXZhiDYutmK2LEg2YXYs9in2YHYp9iqLiDZhNmIINmF2LQg2YXYqtij2YPYryDYs9mK2Kgg2KfZhNiu2KfZhtipINi52YTZiSDCq9in2YHYqtix2KfYttmKwrsuIixDJiZzLmpzeHMocy5GcmFnbWVudCx7Y2hpbGRyZW46WyIg4oCUICIsQ119KV19KSxzLmpzeHMoImxhYmVsIix7Y2hpbGRyZW46W2ooZSwiYXBpS2V5Iikscy5qc3goImlucHV0Iix7dHlwZToicGFzc3dvcmQiLHZhbHVlOmYsb25DaGFuZ2U6ST0+aChJLnRhcmdldC52YWx1ZSkscGxhY2Vob2xkZXI6dC5oYXNfa2V5PyLigKLigKLigKLigKLigKLigKLigKLigKIgKNmF2K3ZgdmI2LgpIjoi2KPZhNi12YIg2KfZhNmF2YHYqtin2K0g2YfZhtinIixhdXRvQ29tcGxldGU6Im9mZiJ9KV19KSxzLmpzeCgic21hbGwiLHtjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjpqKGUsImtleUhpbnQiKX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJyb3cgZ2FwIixjaGlsZHJlbjpbcy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToicHJpbWFyeSIsb25DbGljazpfLGRpc2FibGVkOmssY2hpbGRyZW46az8i4oCmIjpqKGUsInNhdmUiKX0pLHMuanN4KCJidXR0b24iLHtjbGFzc05hbWU6Imdob3N0IixvbkNsaWNrOkcsZGlzYWJsZWQ6IXQuaGFzX2tleSxjaGlsZHJlbjpqKGUsInRlc3RLZXkiKX0pXX0pLHkmJnMuanN4KCJkaXYiLHtjbGFzc05hbWU6Im9rIixjaGlsZHJlbjp5fSksVCYmcy5qc3goImRpdiIse2NsYXNzTmFtZToiYWxlcnQiLGNoaWxkcmVuOlR9KSx3JiZzLmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJhbGVydCIsY2hpbGRyZW46d30pXX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCIsY2hpbGRyZW46W3MuanN4KCJoMyIse2NoaWxkcmVuOiLYp9mE2K3Ys9in2KgifSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6Imt2IixjaGlsZHJlbjpbcy5qc3goInNwYW4iLHtjaGlsZHJlbjpqKGUsInBsYW4iKX0pLHMuanN4KCJiIix7Y2hpbGRyZW46dC5wbGFufSldfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6Imt2IixjaGlsZHJlbjpbcy5qc3goInNwYW4iLHtjaGlsZHJlbjpqKGUsInJvbGUiKX0pLHMuanN4KCJiIix7Y2hpbGRyZW46dC5yb2xlfSldfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6Imt2IixjaGlsZHJlbjpbcy5qc3goInNwYW4iLHtjaGlsZHJlbjpqKGUsImVtYWlsIil9KSxzLmpzeCgiYiIse2NoaWxkcmVuOnQuZW1haWx9KV19KSxzLmpzeHMoImRpdiIse2NsYXNzTmFtZToia3YiLGNoaWxkcmVuOltzLmpzeCgic3BhbiIse2NoaWxkcmVuOiLYqtin2LHZitiuINin2YTYpdmG2LTYp9ihIn0pLHMuanN4KCJiIix7Y2hpbGRyZW46bmV3IERhdGUodC5jcmVhdGVkX2F0KS50b0xvY2FsZURhdGVTdHJpbmcoZT09PSJhciI/ImFyLUVHIjoiZW4tR0IiKX0pXX0pXX0pXX0pfWZ1bmN0aW9uIGFwKCl7Y29uc3RbZSx0XT1QLnVzZVN0YXRlKG51bGwpLFtuLHJdPVAudXNlU3RhdGUoITApLFtsLGldPVAudXNlU3RhdGUoImNoYXQiKSxbbyx1XT1QLnVzZVN0YXRlKHFmKCkpO1AudXNlRWZmZWN0KCgpPT57YmYobyl9LFtvXSksUC51c2VFZmZlY3QoKCk9PntpZighcHIoKSl7cighMSk7cmV0dXJufUIuZ2V0KCIvYXBpL21lIikudGhlbihoPT50KGgudXNlcikpLmNhdGNoKCgpPT5iaShudWxsKSkuZmluYWxseSgoKT0+cighMSkpfSxbXSk7ZnVuY3Rpb24gYSgpe0IucG9zdCgiL2FwaS9hdXRoL2xvZ291dCIpLmNhdGNoKCgpPT57fSksYmkobnVsbCksdChudWxsKX1pZihuKXJldHVybiBzLmpzeHMoImRpdiIse2NsYXNzTmFtZToiYm9vdCIsY2hpbGRyZW46W3MuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJsb2dvIixjaGlsZHJlbjpbIkRBUksiLHMuanN4KCJzcGFuIix7Y2hpbGRyZW46IkFJIn0pLCJQUk8iXX0pLHMuanN4KCJkaXYiLHtjbGFzc05hbWU6ImJvb3QtYmFyIixjaGlsZHJlbjpzLmpzeCgic3BhbiIse30pfSldfSk7aWYoIWUpcmV0dXJuIHMuanN4KG5wLHtsYW5nOm8sb25MYW5nOnUsb25BdXRoOmg9PnQoaCl9KTtjb25zdCBmPVt7aWQ6ImNoYXQiLGxhYmVsOmoobywiY2hhdCIpLGljb246IuKXiCJ9LHtpZDoic2VjdXJpdHkiLGxhYmVsOmoobywic2VjdXJpdHkiKSxpY29uOiLim6gifSx7aWQ6InByb2dyYW1taW5nIixsYWJlbDpqKG8sInByb2dyYW1taW5nIiksaWNvbjoi4oyYIn0se2lkOiJhZG1pbiIsbGFiZWw6aihvLCJhZG1pbiIpLGljb246IuKWpCIsYWRtaW46ITB9LHtpZDoic2V0dGluZ3MiLGxhYmVsOmoobywic2V0dGluZ3MiKSxpY29uOiLimpkifV07cmV0dXJuIHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJzaGVsbCIsY2hpbGRyZW46W3MuanN4cygiYXNpZGUiLHtjbGFzc05hbWU6InJhaWwiLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NsYXNzTmFtZToiYnJhbmQiLGNoaWxkcmVuOltzLmpzeCgic3BhbiIse2NsYXNzTmFtZToiZG90In0pLHMuanN4cygiZGl2Iix7Y2hpbGRyZW46W3MuanN4cygic3Ryb25nIix7Y2hpbGRyZW46WyJEQVJLIixzLmpzeCgic3BhbiIse2NoaWxkcmVuOiJBSSJ9KSwiUFJPIl19KSxzLmpzeCgic21hbGwiLHtjaGlsZHJlbjpqKG8sInRhZ2xpbmUiKX0pXX0pXX0pLHMuanN4KCJuYXYiLHtjaGlsZHJlbjpmLmZpbHRlcihoPT4haC5hZG1pbnx8ZS5yb2xlPT09ImFkbWluIikubWFwKGg9PnMuanN4cygiYnV0dG9uIix7Y2xhc3NOYW1lOmw9PT1oLmlkPyJuYXYtaXRlbSBhY3RpdmUiOiJuYXYtaXRlbSIsb25DbGljazooKT0+aShoLmlkKSxjaGlsZHJlbjpbcy5qc3goInNwYW4iLHtjbGFzc05hbWU6ImljbyIsY2hpbGRyZW46aC5pY29ufSksaC5sYWJlbF19LGguaWQpKX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJyYWlsLWZvb3QiLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NsYXNzTmFtZToid2hvIixjaGlsZHJlbjpbcy5qc3goInNwYW4iLHtjbGFzc05hbWU6ImF2YXRhciIsY2hpbGRyZW46ZS5uYW1lLnNsaWNlKDAsMSkudG9VcHBlckNhc2UoKX0pLHMuanN4cygiZGl2Iix7Y2hpbGRyZW46W3MuanN4KCJzdHJvbmciLHtjaGlsZHJlbjplLm5hbWV9KSxzLmpzeCgic21hbGwiLHtjaGlsZHJlbjplLmVtYWlsfSldfSldfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InJvdyBnYXAiLGNoaWxkcmVuOltzLmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJnaG9zdCBzbSIsb25DbGljazooKT0+dShvPT09ImFyIj8iZW4iOiJhciIpLGNoaWxkcmVuOm89PT0iYXIiPyJFTiI6Iti5In0pLHMuanN4KCJidXR0b24iLHtjbGFzc05hbWU6Imdob3N0IHNtIixvbkNsaWNrOmEsY2hpbGRyZW46aihvLCJzaWduT3V0Iil9KV19KV19KV19KSxzLmpzeHMoIm1haW4iLHtjbGFzc05hbWU6Im1haW4iLGNoaWxkcmVuOltsPT09ImNoYXQiJiZzLmpzeChscCx7bGFuZzpvLHVzZXI6ZX0pLGw9PT0ic2VjdXJpdHkiJiZzLmpzeChpcCx7bGFuZzpvfSksbD09PSJwcm9ncmFtbWluZyImJnMuanN4KG9wLHtsYW5nOm99KSxsPT09ImFkbWluIiYmcy5qc3goc3Ase2xhbmc6b30pLGw9PT0ic2V0dGluZ3MiJiZzLmpzeCh1cCx7bGFuZzpvLHVzZXI6ZSxvblVzZXI6aD0+dChoKX0pXX0pXX0pfWlpLmNyZWF0ZVJvb3QoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoInJvb3QiKSkucmVuZGVyKHMuanN4KEFjLlN0cmljdE1vZGUse2NoaWxkcmVuOnMuanN4KGFwLHt9KX0pKTsK" },
  "/assets/index-g_v-Od1r.css": { type: "text/css; charset=utf-8", b64: "OnJvb3R7Y29sb3Itc2NoZW1lOmRhcms7LS1iZzogIzA2MDcwOTstLWJnMjogIzBiMGQxMTstLXBhbmVsOiAjMGUxMDE1Oy0tcGFuZWwyOiAjMTIxNTFiOy0tbGluZTogIzFiMWYyNzstLWxpbmUyOiAjMjYyYjM1Oy0tdGV4dDogI2U5ZWNmMTstLW11dGVkOiAjOGI5MjllOy0tYWNjZW50OiAjZmYyZDU1Oy0tYWNjZW50MjogIzAwZTBmZjstLW9rOiAjMjhkMTdjOy0tcmFkaXVzOiAxNHB4Oy0tbW9ubzogdWktbW9ub3NwYWNlLCAiU0YgTW9ubyIsICJKZXRCcmFpbnMgTW9ubyIsIE1lbmxvLCBtb25vc3BhY2V9Kntib3gtc2l6aW5nOmJvcmRlci1ib3h9aHRtbCxib2R5LCNyb290e2hlaWdodDoxMDAlfWJvZHl7bWFyZ2luOjA7YmFja2dyb3VuZDpyYWRpYWwtZ3JhZGllbnQoMTIwMHB4IDYwMHB4IGF0IDgwJSAtMTAlLCNmZjJkNTUxNCx0cmFuc3BhcmVudCA2MCUpLHJhZGlhbC1ncmFkaWVudCg5MDBweCA1MDBweCBhdCAwJSAxMDAlLCMwMGUwZmYxMCx0cmFuc3BhcmVudCA2MCUpLHZhcigtLWJnKTtjb2xvcjp2YXIoLS10ZXh0KTtmb250LWZhbWlseTpTZWdvZSBVSSxUYWhvbWEsc3lzdGVtLXVpLC1hcHBsZS1zeXN0ZW0sc2Fucy1zZXJpZjtmb250LXNpemU6MTVweDtsaW5lLWhlaWdodDoxLjY1Oy13ZWJraXQtZm9udC1zbW9vdGhpbmc6YW50aWFsaWFzZWR9YnV0dG9uLGlucHV0LHNlbGVjdCx0ZXh0YXJlYXtmb250OmluaGVyaXQ7Y29sb3I6aW5oZXJpdH1he2NvbG9yOnZhcigtLWFjY2VudDIpfWgxe2ZvbnQtc2l6ZToyMnB4O21hcmdpbjowIDAgNHB4O2xldHRlci1zcGFjaW5nOi4ycHh9aDJ7Zm9udC1zaXplOjIwcHg7bWFyZ2luOjB9aDN7Zm9udC1zaXplOjE2cHg7bWFyZ2luOjAgMCAxMnB4fXB7bWFyZ2luOjB9Lm11dGVke2NvbG9yOnZhcigtLW11dGVkKX0uc21hbGx7Zm9udC1zaXplOjEzcHh9LnJvd3tkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyfS5yb3cuYmV0d2VlbntqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2Vlbn0ucm93LmdhcHtnYXA6MTBweH0ucm93LndyYXB7ZmxleC13cmFwOndyYXB9Lmdyb3d7ZmxleDoxfS5zdGFja3tkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMHB4fS5ib290e2hlaWdodDoxMDAlO2Rpc3BsYXk6Z3JpZDtwbGFjZS1jb250ZW50OmNlbnRlcjtnYXA6MjBweDt0ZXh0LWFsaWduOmNlbnRlcn0uYm9vdC1iYXJ7d2lkdGg6MTgwcHg7aGVpZ2h0OjNweDtiYWNrZ3JvdW5kOnZhcigtLWxpbmUpO2JvcmRlci1yYWRpdXM6M3B4O292ZXJmbG93OmhpZGRlbjttYXJnaW46MCBhdXRvfS5ib290LWJhciBzcGFue2Rpc3BsYXk6YmxvY2s7aGVpZ2h0OjEwMCU7d2lkdGg6NDAlO2JhY2tncm91bmQ6dmFyKC0tYWNjZW50KTthbmltYXRpb246c2xpZGUgMS4xcyBpbmZpbml0ZSBlYXNlLWluLW91dH1Aa2V5ZnJhbWVzIHNsaWRlezAle3RyYW5zZm9ybTp0cmFuc2xhdGUoLTEwMCUpfXRve3RyYW5zZm9ybTp0cmFuc2xhdGUoMjUwJSl9fS5sb2dve2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtd2VpZ2h0OjcwMDtsZXR0ZXItc3BhY2luZzoxcHh9LmxvZ28gc3Bhbntjb2xvcjp2YXIoLS1hY2NlbnQpfS5sb2dvLmJpZ3tmb250LXNpemU6MzRweH0uYXV0aC13cmFwe21pbi1oZWlnaHQ6MTAwJTtkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjEuMWZyIC45ZnJ9LmF1dGgtc2lkZXtwYWRkaW5nOjU2cHg7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO2dhcDoxOHB4O2JvcmRlci1pbmxpbmUtZW5kOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwb3NpdGlvbjpyZWxhdGl2ZTtvdmVyZmxvdzpoaWRkZW59LmF1dGgtbGlzdHtsaXN0LXN0eWxlOm5vbmU7cGFkZGluZzowO21hcmdpbjoxMHB4IDAgMDtkaXNwbGF5OmdyaWQ7Z2FwOjEwcHg7Y29sb3I6dmFyKC0tbXV0ZWQpO2ZvbnQtc2l6ZToxNHB4fS5hdXRoLWxpc3QgbGk6YmVmb3Jle2NvbnRlbnQ6IuKWuCAiO2NvbG9yOnZhcigtLWFjY2VudCl9LnNjYW5saW5le3Bvc2l0aW9uOmFic29sdXRlO3RvcDowO3JpZ2h0OjA7Ym90dG9tOjA7bGVmdDowO2JhY2tncm91bmQ6cmVwZWF0aW5nLWxpbmVhci1ncmFkaWVudCgwZGVnLCNmZmZmZmYwNSAwIDFweCx0cmFuc3BhcmVudCAxcHggM3B4KTtwb2ludGVyLWV2ZW50czpub25lO29wYWNpdHk6LjV9LmF1dGgtY2FyZHtwYWRkaW5nOjU2cHggNDRweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxNHB4O2p1c3RpZnktY29udGVudDpjZW50ZXI7bWF4LXdpZHRoOjQ2MHB4O3dpZHRoOjEwMCU7bWFyZ2luOjAgYXV0b31sYWJlbHtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDo2cHg7Zm9udC1zaXplOjEzLjVweDtjb2xvcjp2YXIoLS1tdXRlZCl9aW5wdXQsc2VsZWN0LHRleHRhcmVhe2JhY2tncm91bmQ6IzBhMGMxMDtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUyKTtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGluZzoxMXB4IDEzcHg7Y29sb3I6dmFyKC0tdGV4dCk7b3V0bGluZTpub25lO3RyYW5zaXRpb246Ym9yZGVyLWNvbG9yIC4xNXMsYm94LXNoYWRvdyAuMTVzfWlucHV0OmZvY3VzLHNlbGVjdDpmb2N1cyx0ZXh0YXJlYTpmb2N1c3tib3JkZXItY29sb3I6dmFyKC0tYWNjZW50KTtib3gtc2hhZG93OjAgMCAwIDNweCAjZmYyZDU1MjJ9dGV4dGFyZWF7cmVzaXplOnZlcnRpY2FsfWJ1dHRvbntjdXJzb3I6cG9pbnRlcjtib3JkZXI6MDtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGluZzoxMXB4IDE4cHg7YmFja2dyb3VuZDp0cmFuc3BhcmVudH0ucHJpbWFyeXtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxODBkZWcsI2ZmM2I2MSwjZTAxZTQ1KTtjb2xvcjojZmZmO2ZvbnQtd2VpZ2h0OjcwMDtsZXR0ZXItc3BhY2luZzouMnB4O2JveC1zaGFkb3c6MCA4cHggMjRweCAtMTJweCAjZmYyZDU1fS5wcmltYXJ5OmhvdmVye2ZpbHRlcjpicmlnaHRuZXNzKDEuMDcpfS5wcmltYXJ5OmRpc2FibGVke29wYWNpdHk6LjU1O2N1cnNvcjpub3QtYWxsb3dlZH0ucHJpbWFyeS5zbXtwYWRkaW5nOjlweCAxMnB4O2ZvbnQtc2l6ZToxMy41cHh9LnByaW1hcnkuZnVsbHt3aWR0aDoxMDAlfS5naG9zdHtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUyKTtiYWNrZ3JvdW5kOiMwZDEwMTU7Y29sb3I6dmFyKC0tdGV4dCl9Lmdob3N0OmhvdmVye2JvcmRlci1jb2xvcjp2YXIoLS1hY2NlbnQpO2NvbG9yOiNmZmZ9Lmdob3N0LnNte3BhZGRpbmc6NnB4IDEwcHg7Zm9udC1zaXplOjEzcHh9Lmxpbmt7YmFja2dyb3VuZDpub25lO2NvbG9yOnZhcigtLWFjY2VudDIpO3BhZGRpbmc6MDt0ZXh0LWFsaWduOnN0YXJ0O2ZvbnQtc2l6ZToxMy41cHh9LmFsZXJ0e2JhY2tncm91bmQ6I2ZmMmQ1NTE1O2JvcmRlcjoxcHggc29saWQgI2ZmMmQ1NTQ0O2NvbG9yOiNmZjlkYjA7cGFkZGluZzoxMHB4IDEycHg7Ym9yZGVyLXJhZGl1czoxMHB4O2ZvbnQtc2l6ZToxMy41cHh9LmFsZXJ0LmlubGluZXttYXJnaW46MCAxNnB4IDhweH0ub2t7YmFja2dyb3VuZDojMjhkMTdjMTg7Ym9yZGVyOjFweCBzb2xpZCAjMjhkMTdjNDQ7Y29sb3I6IzdmZjBiNTtwYWRkaW5nOjEwcHggMTJweDtib3JkZXItcmFkaXVzOjEwcHg7Zm9udC1zaXplOjEzLjVweH0uc2hlbGx7ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczoyNjRweCAxZnI7aGVpZ2h0OjEwMCV9LnJhaWx7Ym9yZGVyLWlubGluZS1lbmQ6MXB4IHNvbGlkIHZhcigtLWxpbmUpO2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDE4MGRlZywjMGEwYzEwLCMwNjA3MDkpO2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47cGFkZGluZzoxOHB4IDE0cHg7Z2FwOjE4cHh9LmJyYW5ke2Rpc3BsYXk6ZmxleDtnYXA6MTBweDthbGlnbi1pdGVtczpjZW50ZXI7cGFkZGluZzo0cHggNnB4IDEycHg7Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tbGluZSl9LmJyYW5kIC5kb3R7d2lkdGg6MTBweDtoZWlnaHQ6MTBweDtib3JkZXItcmFkaXVzOjUwJTtiYWNrZ3JvdW5kOnZhcigtLWFjY2VudCk7Ym94LXNoYWRvdzowIDAgMTRweCB2YXIoLS1hY2NlbnQpfS5icmFuZCBzdHJvbmd7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjE1cHg7bGV0dGVyLXNwYWNpbmc6LjZweDtkaXNwbGF5OmJsb2NrfS5icmFuZCBzdHJvbmcgc3Bhbntjb2xvcjp2YXIoLS1hY2NlbnQpfS5icmFuZCBzbWFsbHtjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOjExcHh9bmF2e2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47Z2FwOjRweDtmbGV4OjF9Lm5hdi1pdGVte2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjEwcHg7cGFkZGluZzoxMXB4IDEycHg7Ym9yZGVyLXJhZGl1czoxMHB4O2NvbG9yOnZhcigtLW11dGVkKTt0ZXh0LWFsaWduOnN0YXJ0fS5uYXYtaXRlbSAuaWNve3dpZHRoOjE4cHg7dGV4dC1hbGlnbjpjZW50ZXI7Y29sb3I6dmFyKC0tbGluZTIpfS5uYXYtaXRlbTpob3ZlcntiYWNrZ3JvdW5kOiMxMDEzMWE7Y29sb3I6dmFyKC0tdGV4dCl9Lm5hdi1pdGVtLmFjdGl2ZXtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCg5MGRlZywjZmYyZDU1MTgsdHJhbnNwYXJlbnQpO2NvbG9yOiNmZmY7Ym94LXNoYWRvdzppbnNldCAycHggMCAwIHZhcigtLWFjY2VudCl9Lm5hdi1pdGVtLmFjdGl2ZSAuaWNve2NvbG9yOnZhcigtLWFjY2VudCl9LnJhaWwtZm9vdHtib3JkZXItdG9wOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwYWRkaW5nLXRvcDoxMnB4O2Rpc3BsYXk6Z3JpZDtnYXA6MTBweH0ud2hve2Rpc3BsYXk6ZmxleDtnYXA6MTBweDthbGlnbi1pdGVtczpjZW50ZXJ9LndobyBzbWFsbHtkaXNwbGF5OmJsb2NrO2NvbG9yOnZhcigtLW11dGVkKTtmb250LXNpemU6MTFweDttYXgtd2lkdGg6MTUwcHg7b3ZlcmZsb3c6aGlkZGVuO3RleHQtb3ZlcmZsb3c6ZWxsaXBzaXN9LmF2YXRhcnt3aWR0aDozNHB4O2hlaWdodDozNHB4O2JvcmRlci1yYWRpdXM6MTBweDtiYWNrZ3JvdW5kOiNmZjJkNTUyMjtib3JkZXI6MXB4IHNvbGlkICNmZjJkNTU0NDtkaXNwbGF5OmdyaWQ7cGxhY2UtaXRlbXM6Y2VudGVyO2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjojZmY3ZDk3fS5tYWlue292ZXJmbG93OmF1dG87bWluLXdpZHRoOjB9LnBhZ2V7cGFkZGluZzoyNnB4IDMwcHggNjBweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxOHB4O21heC13aWR0aDoxMDgwcHh9LnBhZ2UubmFycm93e21heC13aWR0aDo2MjBweH0ucGFnZS1oZWFke2Rpc3BsYXk6ZmxleDtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjthbGlnbi1pdGVtczpmbGV4LXN0YXJ0O2dhcDoxMnB4fS5wYW5lbHtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxODBkZWcsdmFyKC0tcGFuZWwpLCMwYTBjMTApO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Ym9yZGVyLXJhZGl1czp2YXIoLS1yYWRpdXMpO3BhZGRpbmc6MThweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMnB4fS50YWJze2Rpc3BsYXk6ZmxleDtnYXA6NnB4O2ZsZXgtd3JhcDp3cmFwfS50YWJ7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtiYWNrZ3JvdW5kOiMwYTBjMTA7Y29sb3I6dmFyKC0tbXV0ZWQpO3BhZGRpbmc6OXB4IDE2cHg7Ym9yZGVyLXJhZGl1czo5OTlweDtmb250LXNpemU6MTMuNXB4fS50YWIuYWN0aXZle2NvbG9yOiNmZmY7Ym9yZGVyLWNvbG9yOiNmZjJkNTU2NjtiYWNrZ3JvdW5kOiNmZjJkNTUxNH0uc2NvcGV7Ym9yZGVyOjFweCBkYXNoZWQgdmFyKC0tbGluZTIpO2JvcmRlci1yYWRpdXM6MTJweDtwYWRkaW5nOjEycHg7ZGlzcGxheTpncmlkO2dhcDoxMHB4fS5jaGVja3tmbGV4LWRpcmVjdGlvbjpyb3c7YWxpZ24taXRlbXM6ZmxleC1zdGFydDtnYXA6MTBweDtjb2xvcjp2YXIoLS10ZXh0KTtmb250LXNpemU6MTMuNXB4fS5jaGVjayBpbnB1dHt3aWR0aDoxOHB4O2hlaWdodDoxOHB4O2FjY2VudC1jb2xvcjp2YXIoLS1hY2NlbnQpO21hcmdpbi10b3A6M3B4fS5jb2RlLWlucHV0e2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxMi41cHg7ZGlyZWN0aW9uOmx0cjt0ZXh0LWFsaWduOmxlZnR9LnJlc3VsdHtnYXA6MTZweH0uc2NvcmUtbGluZXtkaXNwbGF5OmZsZXg7Z2FwOjE4cHg7YWxpZ24taXRlbXM6Y2VudGVyfS5zY29yZS1iYWRnZXtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6NDBweDtmb250LXdlaWdodDo3MDA7bGluZS1oZWlnaHQ6MX0uc2NvcmUtYmFkZ2Ugc21hbGx7Zm9udC1zaXplOjEzcHg7Y29sb3I6dmFyKC0tbXV0ZWQpO21hcmdpbi1pbmxpbmUtc3RhcnQ6NHB4fS5zZXYtcm93e2Rpc3BsYXk6ZmxleDtnYXA6NnB4O2ZsZXgtd3JhcDp3cmFwO21hcmdpbi10b3A6OHB4fS5zZXZ7Ym9yZGVyOjFweCBzb2xpZDtib3JkZXItcmFkaXVzOjk5OXB4O3BhZGRpbmc6MnB4IDEwcHg7Zm9udC1zaXplOjEycHg7d2hpdGUtc3BhY2U6bm93cmFwfS5maW5kaW5nc3tkaXNwbGF5OmdyaWQ7Z2FwOjEwcHh9LmZpbmRpbmd7YmFja2dyb3VuZDojMGEwYzEwO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Ym9yZGVyLWlubGluZS1zdGFydDozcHggc29saWQgdmFyKC0tYWNjZW50KTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzoxNHB4O2Rpc3BsYXk6Z3JpZDtnYXA6NnB4fS5maW5kaW5nIHB7Zm9udC1zaXplOjEzLjVweH0ucGF0aHtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6MTJweDtjb2xvcjp2YXIoLS1hY2NlbnQyKX0uZml4e2NvbG9yOiNiOWY1ZDN9cHJlLmNvZGV7YmFja2dyb3VuZDojMDcwODA5O2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Ym9yZGVyLXJhZGl1czoxMHB4O3BhZGRpbmc6MTJweDtvdmVyZmxvdzphdXRvO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxMi41cHg7ZGlyZWN0aW9uOmx0cjt0ZXh0LWFsaWduOmxlZnQ7d2hpdGUtc3BhY2U6cHJlLXdyYXA7d29yZC1icmVhazpicmVhay13b3JkO3Bvc2l0aW9uOnJlbGF0aXZlfXByZS5yZXZpZXd7Ym9yZGVyLWNvbG9yOiMwMGUwZmYzM30uY29weXtwb3NpdGlvbjphYnNvbHV0ZTtpbnNldC1pbmxpbmUtZW5kOjhweDt0b3A6OHB4O2ZvbnQtc2l6ZToxMXB4O2NvbG9yOnZhcigtLW11dGVkKTtiYWNrZ3JvdW5kOiMwZTEwMTU7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwYWRkaW5nOjJweCA4cHg7Ym9yZGVyLXJhZGl1czo2cHh9LnRhYmxle3dpZHRoOjEwMCU7Ym9yZGVyLWNvbGxhcHNlOmNvbGxhcHNlO2ZvbnQtc2l6ZToxMy41cHh9LnRhYmxlIHRoe3RleHQtYWxpZ246c3RhcnQ7Y29sb3I6dmFyKC0tbXV0ZWQpO2ZvbnQtd2VpZ2h0OjYwMDtwYWRkaW5nOjhweCAxMHB4O2JvcmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWxpbmUpfS50YWJsZSB0ZHtwYWRkaW5nOjlweCAxMHB4O2JvcmRlci1ib3R0b206MXB4IHNvbGlkICMxNDE3MWR9LmVsbGlwc2lze21heC13aWR0aDozMjBweDtvdmVyZmxvdzpoaWRkZW47dGV4dC1vdmVyZmxvdzplbGxpcHNpczt3aGl0ZS1zcGFjZTpub3dyYXB9LmNhcmRze2Rpc3BsYXk6Z3JpZDtncmlkLXRlbXBsYXRlLWNvbHVtbnM6cmVwZWF0KGF1dG8tZml0LG1pbm1heCgxNDBweCwxZnIpKTtnYXA6MTBweH0uY2FyZHtiYWNrZ3JvdW5kOiMwYTBjMTA7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzoxNHB4fS5jYXJkIHNwYW57ZGlzcGxheTpibG9jaztjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOjEycHg7bWFyZ2luLWJvdHRvbTo0cHh9LmNhcmQgYntmb250LXNpemU6MjBweDtmb250LWZhbWlseTp2YXIoLS1tb25vKX0uZ3JpZDJ7ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnIgMWZyO2dhcDoxMnB4fS5rdntkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47cGFkZGluZzo4cHggMDtib3JkZXItYm90dG9tOjFweCBzb2xpZCAjMTQxNzFkO2ZvbnQtc2l6ZToxNHB4fS5rdiBzcGFue2NvbG9yOnZhcigtLW11dGVkKX0ubWFkZXtkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47YWxpZ24taXRlbXM6Y2VudGVyO2dhcDoxMHB4O2JhY2tncm91bmQ6IzBhMGMxMDtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUyKTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzoxMnB4fS5zZWxlY3R7YmFja2dyb3VuZDojMGEwYzEwfS5zZWxlY3Quc217cGFkZGluZzo1cHggOHB4O2ZvbnQtc2l6ZToxM3B4fS5jaGF0LWxheW91dHtkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjI4MHB4IDFmcjtoZWlnaHQ6MTAwJX0uY29udi1saXN0e2JvcmRlci1pbmxpbmUtZW5kOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwYWRkaW5nOjE2cHggMTJweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMHB4O21pbi1oZWlnaHQ6MH0uY29udi1zY3JvbGx7b3ZlcmZsb3c6YXV0bztkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDo0cHh9LmNvbnZ7ZGlzcGxheTpmbGV4O2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuO2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6NnB4O3BhZGRpbmc6MTBweDtib3JkZXItcmFkaXVzOjEwcHg7Y3Vyc29yOnBvaW50ZXI7Ym9yZGVyOjFweCBzb2xpZCB0cmFuc3BhcmVudH0uY29udjpob3ZlcntiYWNrZ3JvdW5kOiMxMDEzMWF9LmNvbnYuYWN0aXZle2JhY2tncm91bmQ6I2ZmMmQ1NTEwO2JvcmRlci1jb2xvcjojZmYyZDU1MzN9LmNvbnYgc3Ryb25ne2Rpc3BsYXk6YmxvY2s7Zm9udC1zaXplOjEzLjVweDtmb250LXdlaWdodDo2MDA7bWF4LXdpZHRoOjE5MHB4O292ZXJmbG93OmhpZGRlbjt0ZXh0LW92ZXJmbG93OmVsbGlwc2lzO3doaXRlLXNwYWNlOm5vd3JhcH0uY29udiBzbWFsbHtjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOjExcHh9LmNvbnYgLnh7Y29sb3I6dmFyKC0tbXV0ZWQpO3BhZGRpbmc6MnB4IDZweH0uY29udiAueDpob3Zlcntjb2xvcjp2YXIoLS1hY2NlbnQpfS5jaGF0LW1haW57ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtcm93czphdXRvIDFmciBhdXRvO21pbi1oZWlnaHQ6MH0uY2hhdC1oZWFke2Rpc3BsYXk6ZmxleDtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjthbGlnbi1pdGVtczpjZW50ZXI7cGFkZGluZzoxNHB4IDIwcHg7Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tbGluZSk7Z2FwOjEwcHh9LmNoYXQtaGVhZCBzbWFsbHtkaXNwbGF5OmJsb2NrO2ZvbnQtc2l6ZToxMS41cHh9Lm1lc3NhZ2Vze292ZXJmbG93OmF1dG87cGFkZGluZzoyMnB4O2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47Z2FwOjE0cHh9LmVtcHR5e21hcmdpbjphdXRvO3RleHQtYWxpZ246Y2VudGVyO2Rpc3BsYXk6Z3JpZDtnYXA6OHB4O29wYWNpdHk6Ljl9Lm1zZ3tkaXNwbGF5OmZsZXh9Lm1zZy51c2Vye2p1c3RpZnktY29udGVudDpmbGV4LXN0YXJ0fS5tc2cuYXNzaXN0YW50e2p1c3RpZnktY29udGVudDpmbGV4LWVuZH0uYnViYmxle21heC13aWR0aDo3NiU7cGFkZGluZzoxM3B4IDE2cHg7Ym9yZGVyLXJhZGl1czoxNnB4O2JhY2tncm91bmQ6dmFyKC0tcGFuZWwpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSl9Lm1zZy51c2VyIC5idWJibGV7YmFja2dyb3VuZDojMTIxNjFkO2JvcmRlci1jb2xvcjojMjAyNDJkO2JvcmRlci1zdGFydC1zdGFydC1yYWRpdXM6NnB4fS5tc2cuYXNzaXN0YW50IC5idWJibGV7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTgwZGVnLCMxYTBkMTMsIzEyMGEwZSk7Ym9yZGVyLWNvbG9yOiMzYTE2MjI7Ym9yZGVyLXN0YXJ0LWVuZC1yYWRpdXM6NnB4fS5idWJibGUgLnRleHR7d2hpdGUtc3BhY2U6cHJlLXdyYXA7Zm9udC1zaXplOjE0LjVweH0uYnViYmxlIC50ZXh0Ky50ZXh0e21hcmdpbi10b3A6OHB4fS50eXBpbmd7ZGlzcGxheTpmbGV4O2dhcDo1cHg7cGFkZGluZzoxNnB4fS50eXBpbmcgc3Bhbnt3aWR0aDo3cHg7aGVpZ2h0OjdweDtib3JkZXItcmFkaXVzOjUwJTtiYWNrZ3JvdW5kOnZhcigtLWFjY2VudCk7YW5pbWF0aW9uOmJsaW5rIDEuMnMgaW5maW5pdGV9LnR5cGluZyBzcGFuOm50aC1jaGlsZCgyKXthbmltYXRpb24tZGVsYXk6LjJzfS50eXBpbmcgc3BhbjpudGgtY2hpbGQoMyl7YW5pbWF0aW9uLWRlbGF5Oi40c31Aa2V5ZnJhbWVzIGJsaW5rezAlLDYwJSx0b3tvcGFjaXR5Oi4yNX0zMCV7b3BhY2l0eToxfX0uY29tcG9zZXJ7ZGlzcGxheTpmbGV4O2dhcDoxMHB4O2FsaWduLWl0ZW1zOmZsZXgtZW5kO3BhZGRpbmc6MTRweCAxOHB4IDIwcHg7Ym9yZGVyLXRvcDoxcHggc29saWQgdmFyKC0tbGluZSl9LmNvbXBvc2VyIHRleHRhcmVhe2ZsZXg6MTttYXgtaGVpZ2h0OjE2MHB4fS5hdHRhY2h7Y3Vyc29yOnBvaW50ZXI7cGFkZGluZzoxMXB4O2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZTIpO2JvcmRlci1yYWRpdXM6MTBweDtiYWNrZ3JvdW5kOiMwYTBjMTB9LmNoaXBze2Rpc3BsYXk6ZmxleDtnYXA6NnB4O3BhZGRpbmc6MCAxOHB4IDhweDtmbGV4LXdyYXA6d3JhcH0uY2hpcHtiYWNrZ3JvdW5kOiMwZTEwMTU7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lMik7Ym9yZGVyLXJhZGl1czo5OTlweDtwYWRkaW5nOjNweCAxMHB4O2ZvbnQtc2l6ZToxMnB4O2Rpc3BsYXk6ZmxleDtnYXA6NnB4O2FsaWduLWl0ZW1zOmNlbnRlcn0uY2hpcCBidXR0b257cGFkZGluZzowO2NvbG9yOnZhcigtLW11dGVkKX1AbWVkaWEgKG1heC13aWR0aDogOTAwcHgpey5zaGVsbHtncmlkLXRlbXBsYXRlLWNvbHVtbnM6MWZyO2dyaWQtdGVtcGxhdGUtcm93czphdXRvIDFmcn0ucmFpbHtmbGV4LWRpcmVjdGlvbjpyb3c7YWxpZ24taXRlbXM6Y2VudGVyO292ZXJmbG93LXg6YXV0bztwYWRkaW5nOjEwcHg7Z2FwOjEwcHg7Ym9yZGVyLWlubGluZS1lbmQ6MDtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1saW5lKX0uYnJhbmR7Ym9yZGVyOjA7cGFkZGluZzowfS5icmFuZCBzbWFsbHtkaXNwbGF5Om5vbmV9bmF2e2ZsZXgtZGlyZWN0aW9uOnJvdztmbGV4OjAgMCBhdXRvfS5uYXYtaXRlbXt3aGl0ZS1zcGFjZTpub3dyYXA7cGFkZGluZzo4cHggMTBweH0ucmFpbC1mb290e2JvcmRlcjowO3BhZGRpbmc6MDtkaXNwbGF5OmZsZXh9Lndob3tkaXNwbGF5Om5vbmV9LmNoYXQtbGF5b3V0e2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnI7Z3JpZC10ZW1wbGF0ZS1yb3dzOmF1dG8gMWZyfS5jb252LWxpc3R7Ym9yZGVyLWlubGluZS1lbmQ6MDtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1saW5lKTttYXgtaGVpZ2h0OjE2OHB4fS5jb252LXNjcm9sbHtmbGV4LWRpcmVjdGlvbjpyb3d9LmNvbnZ7bWluLXdpZHRoOjE4MHB4fS5hdXRoLXdyYXB7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjFmcn0uYXV0aC1zaWRle2Rpc3BsYXk6bm9uZX0uYXV0aC1jYXJke3BhZGRpbmc6MzJweCAyMHB4fS5wYWdle3BhZGRpbmc6MThweCAxNnB4IDUwcHh9LmdyaWQye2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnJ9LmJ1YmJsZXttYXgtd2lkdGg6OTIlfX0uc2VhcmNoe2JhY2tncm91bmQ6IzBhMGMxMDtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUyKTtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGluZzo4cHggMTJweDtmb250LXNpemU6MTNweH0uY29udi1hY3Rpb25ze2Rpc3BsYXk6ZmxleDtnYXA6MnB4O29wYWNpdHk6LjY1fS5jb252OmhvdmVyIC5jb252LWFjdGlvbnN7b3BhY2l0eToxfS5jb252IGlucHV0e3dpZHRoOjEwMCU7cGFkZGluZzo0cHggOHB4O2ZvbnQtc2l6ZToxM3B4fS5zdG9we2JvcmRlci1jb2xvcjojZmYyZDU1NjY7Y29sb3I6I2ZmOWRiMH0K" },
  "/index.html": { type: "text/html; charset=utf-8", b64: "PCFkb2N0eXBlIGh0bWw+CjxodG1sIGxhbmc9ImFyIiBkaXI9InJ0bCI+CiAgPGhlYWQ+CiAgICA8bWV0YSBjaGFyc2V0PSJVVEYtOCIgLz4KICAgIDxtZXRhIG5hbWU9InZpZXdwb3J0IiBjb250ZW50PSJ3aWR0aD1kZXZpY2Utd2lkdGgsIGluaXRpYWwtc2NhbGU9MS4wLCB2aWV3cG9ydC1maXQ9Y292ZXIiIC8+CiAgICA8bWV0YSBuYW1lPSJ0aGVtZS1jb2xvciIgY29udGVudD0iIzA3MDgwYiIgLz4KICAgIDx0aXRsZT5EQVJLIEFJIFBSTzwvdGl0bGU+CiAgICA8bWV0YSBuYW1lPSJkZXNjcmlwdGlvbiIgY29udGVudD0iREFSSyBBSSBQUk8g4oCUINmF2YbYtdipINiw2YPYp9ihINin2LXYt9mG2KfYudmKINmI2YXYsdmD2LIg2KPZhdmGINiz2YrYqNix2KfZhtmKIiAvPgogICAgPHNjcmlwdCB0eXBlPSJtb2R1bGUiIGNyb3Nzb3JpZ2luIHNyYz0iLi9hc3NldHMvaW5kZXgtQklXZTRzUmsuanMiPjwvc2NyaXB0PgogICAgPGxpbmsgcmVsPSJzdHlsZXNoZWV0IiBjcm9zc29yaWdpbiBocmVmPSIuL2Fzc2V0cy9pbmRleC1nX3YtT2Qxci5jc3MiPgogIDwvaGVhZD4KICA8Ym9keT4KICAgIDxkaXYgaWQ9InJvb3QiPjwvZGl2PgogIDwvYm9keT4KPC9odG1sPgo=" }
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
function fail(res, status, code, message, extra = null) {
  return res.status(status).json({ error: code, message, ...extra || {} });
}
function llmFail(res, err, req, action) {
  if (req?.user) {
    logAudit({
      userId: req.user.id,
      action,
      detail: { provider: req.user.provider, model: req.user.model || null, code: err.code, upstream: err.upstream || null },
      ip: req?.ip
    });
  }
  return fail(res, err.status || 400, err.code, err.message, err.upstream ? { upstream: err.upstream } : null);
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
  requireSecretKey();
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
  const signupOpenEnv = () => String(process.env.ALLOW_SIGNUP ?? "false").toLowerCase() === "true";
  app.get("/api/auth/config", async (_req, res) => {
    const users = await countUsers();
    res.json({ signup_open: signupOpenEnv() || users === 0, has_users: users > 0, allow_signup_env: signupOpenEnv() });
  });
  app.post("/api/auth/register", rateLimit({ key: "register", limit: 20, windowMs: 36e5 }), async (req, res, next) => {
    try {
      const { email, password, name, lang } = req.body || {};
      const existingUsers = await countUsers();
      const isBootstrap = existingUsers === 0;
      if (!signupOpenEnv() && !isBootstrap) {
        await logAudit({ action: "signup_blocked", detail: { email: String(email || "").slice(0, 80) }, ip: req.ip });
        return fail(res, 403, "signup_closed", "\u0627\u0644\u062A\u0633\u062C\u064A\u0644 \u0645\u0642\u0641\u0648\u0644 \u2014 \u062F\u064A \u0645\u0646\u0635\u0629 \u0634\u062E\u0635\u064A\u0629 \u0644\u0635\u0627\u062D\u0628\u0647\u0627. \u0644\u0648 \u0645\u062D\u062A\u0627\u062C \u062D\u0633\u0627\u0628\u060C \u0635\u0627\u062D\u0628 \u0627\u0644\u0645\u0646\u0635\u0629 \u064A\u0646\u0634\u0626\u0647 \u0645\u0646 \u0644\u0648\u062D\u0629 \u0627\u0644\u062A\u062D\u0643\u0645.");
      }
      const role = isBootstrap || adminEmail && String(email || "").toLowerCase() === adminEmail ? "admin" : "user";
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
        if (typeof model !== "string" && provider !== req.user.provider) {
          updates.push("model = ?");
          params.push(null);
        }
      }
      if (typeof api_key === "string") {
        updates.push("api_key_enc = ?");
        params.push(api_key.trim() ? encryptSecret(api_key.trim()) : null);
      }
      let warning = null;
      if (typeof model === "string") {
        const trimmed = model.trim();
        const activeProvider = ["gemini", "openai", "openrouter", "groq"].includes(provider) ? provider : req.user.provider;
        if (!trimmed) {
          updates.push("model = ?");
          params.push(null);
        } else {
          try {
            const normalized = normalizeModel(activeProvider, trimmed);
            updates.push("model = ?");
            params.push(normalized.model);
          } catch (err) {
            updates.push("model = ?");
            params.push(null);
            warning = err.message;
          }
        }
      }
      if (!updates.length) return res.json({ user: publicUser(req.user), warning: null });
      params.push(req.user.id);
      await run(`UPDATE users SET ${updates.join(", ")} WHERE id = ?`, params);
      await logAudit({ userId: req.user.id, action: "profile_update", detail: { fields: updates.map((u) => u.split(" ")[0]), key_changed: typeof api_key === "string" }, ip: req.ip });
      const fresh = await one("SELECT * FROM users WHERE id = ?", [req.user.id]);
      res.json({ user: publicUser(fresh), warning });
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
      res.json({ ok: true, provider: req.user.provider, model: out.model, reply: out.text.slice(0, 60) });
    } catch (err) {
      if (err instanceof LlmError) return llmFail(res, err, req, "llm_error_test_key");
      return fail(res, 502, "provider_error", err.message);
    }
  });
  app.get("/api/conversations", auth, async (req, res, next) => {
    try {
      const q = String(req.query.q || "").trim();
      if (q) {
        const like = `%${q}%`;
        const rows2 = await all(
          `SELECT DISTINCT c.id, c.title, c.mode, c.created_at, c.updated_at
             FROM conversations c LEFT JOIN messages m ON m.conversation_id = c.id
            WHERE c.user_id = ? AND (c.title LIKE ? OR m.content LIKE ?)
            ORDER BY c.updated_at DESC LIMIT 100`,
          [req.user.id, like, like]
        );
        return res.json({ conversations: rows2, query: q });
      }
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
  app.patch("/api/conversations/:id", auth, async (req, res, next) => {
    try {
      const title = String(req.body?.title || "").trim().slice(0, 120);
      if (!title) return fail(res, 400, "empty_title", "\u0627\u0643\u062A\u0628 \u0639\u0646\u0648\u0627\u0646\u064B\u0627 \u0644\u0644\u0645\u062D\u0627\u062F\u062B\u0629");
      const conv = await one("SELECT id FROM conversations WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]);
      if (!conv) return fail(res, 404, "not_found", "\u0627\u0644\u0645\u062D\u0627\u062F\u062B\u0629 \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F\u0629");
      await run("UPDATE conversations SET title = ?, updated_at = ? WHERE id = ?", [title, now(), conv.id]);
      res.json({ conversation: { id: conv.id, title } });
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
      if (err instanceof LlmError) return llmFail(res, err, req, "llm_error_chat");
      next(err);
    }
  });
  app.post("/api/conversations/:id/stream", auth, rateLimit({ key: "chat", limit: 60, windowMs: 6e4 }), async (req, res) => {
    const conv = await one("SELECT * FROM conversations WHERE id = ? AND user_id = ?", [req.params.id, req.user.id]).catch(() => null);
    if (!conv) return fail(res, 404, "not_found", "\u0627\u0644\u0645\u062D\u0627\u062F\u062B\u0629 \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F\u0629");
    const content = String(req.body?.content || "").trim();
    if (!content) return fail(res, 400, "empty", "\u0627\u0643\u062A\u0628 \u0631\u0633\u0627\u0644\u0629");
    const plan = PLANS[req.user.plan] || PLANS.free;
    if (await dailyCount("messages", req.user.id) >= plan.messages_per_day) {
      return fail(res, 429, "plan_limit", `\u0648\u0635\u0644\u062A \u062D\u062F \u0631\u0633\u0627\u0626\u0644 \u062E\u0637\u0629 ${req.user.plan} \u0627\u0644\u064A\u0648\u0645\u064A (${plan.messages_per_day}).`);
    }
    const key = decryptSecret(req.user.api_key_enc);
    if (!key) return fail(res, 400, "missing_key", "\u0623\u0636\u0641 \u0645\u0641\u062A\u0627\u062D \u0627\u0644\u0646\u0645\u0648\u0630\u062C \u0645\u0646 \u0627\u0644\u0625\u0639\u062F\u0627\u062F\u0627\u062A \u0623\u0648\u0644\u064B\u0627");
    res.setHeader("content-type", "text/event-stream; charset=utf-8");
    res.setHeader("cache-control", "no-cache, no-transform");
    res.setHeader("x-accel-buffering", "no");
    res.flushHeaders?.();
    const send = (event, data) => {
      try {
        res.write(`event: ${event}
data: ${JSON.stringify(data)}

`);
      } catch {
      }
    };
    let closed = false;
    req.on("close", () => {
      closed = true;
    });
    try {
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
      const messages = history.map((m) => ({ role: m.role, content: m.content }));
      if (attachmentText) messages[messages.length - 1] = { role: "user", content: `${content}

[\u0645\u0644\u0641\u0627\u062A \u0645\u0631\u0641\u0642\u0629]${attachmentText}` };
      send("start", { user_message_id: userMsgId });
      const out = await generateStream(
        {
          provider: req.user.provider,
          apiKey: key,
          model: req.user.model || void 0,
          system: SYSTEM[conv.mode] || SYSTEM.general,
          messages,
          maxTokens: 2600,
          temperature: 0.6
        },
        (delta) => {
          if (!closed) send("delta", { t: delta });
        }
      );
      const assistantId = newId("msg");
      const text = out.text || "(\u0644\u0627 \u064A\u0648\u062C\u062F \u0646\u0635)";
      await run("INSERT INTO messages (id, conversation_id, user_id, role, content, meta, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)", [
        assistantId,
        conv.id,
        req.user.id,
        "assistant",
        text,
        JSON.stringify({ model: out.model, streamed: true }),
        now()
      ]);
      await run("UPDATE conversations SET updated_at = ? WHERE id = ?", [now(), conv.id]);
      if (conv.title === "\u0645\u062D\u0627\u062F\u062B\u0629 \u062C\u062F\u064A\u062F\u0629" || !conv.title) await run("UPDATE conversations SET title = ? WHERE id = ?", [content.slice(0, 60), conv.id]);
      await logAudit({ userId: req.user.id, action: "chat_stream", detail: { conversation_id: conv.id, model: out.model }, ip: req.ip });
      send("done", { message: { id: assistantId, role: "assistant", content: text, created_at: now() }, model: out.model });
    } catch (err) {
      if (err instanceof LlmError) {
        await logAudit({ userId: req.user.id, action: "llm_error_chat_stream", detail: { provider: req.user.provider, model: req.user.model || null, code: err.code, upstream: err.upstream || null }, ip: req.ip });
        send("error", { error: err.code, message: err.message, upstream: err.upstream || null });
      } else {
        console.error("[stream error]", err);
        send("error", { error: "internal_error", message: "\u062D\u062F\u062B \u062E\u0637\u0623 \u063A\u064A\u0631 \u0645\u062A\u0648\u0642\u0639 \u0623\u062B\u0646\u0627\u0621 \u062A\u0648\u0644\u064A\u062F \u0627\u0644\u0631\u062F" });
      }
    } finally {
      res.end();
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
  app.post("/api/security/website", auth, rateLimit({ key: "scan", limit: 60, windowMs: 6e5 }), async (req, res, next) => {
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
      if (err.code === "invalid_scheme") return fail(res, 400, "invalid_scheme", "\u0627\u0644\u0641\u062D\u0635 \u0628\u064A\u0642\u0628\u0644 \u0631\u0648\u0627\u0628\u0637 http \u0648 https \u0628\u0633");
      if (err.code === "blocked_target") {
        await logAudit({ userId: req.user.id, action: "scan_blocked_target", detail: { url: String(req.body?.url || "").slice(0, 200) }, ip: req.ip });
        return fail(res, 400, "blocked_target", "\u0627\u0644\u0639\u0646\u0648\u0627\u0646 \u062F\u0647 \u062F\u0627\u062E\u0644\u064A \u0623\u0648 \u0645\u062D\u062C\u0648\u0632 (127.0.0.1 \u0623\u0648 \u0634\u0628\u0643\u0629 \u062E\u0627\u0635\u0629 \u0623\u0648 \u0639\u0646\u0648\u0627\u0646 \u0628\u064A\u0627\u0646\u0627\u062A \u0633\u062D\u0627\u0628\u064A\u0629) \u2014 \u0627\u0644\u0641\u062D\u0635 \u0645\u0633\u0645\u0648\u062D \u0639\u0644\u0649 \u0639\u0646\u0627\u0648\u064A\u0646 \u0639\u0627\u0645\u0629 \u0628\u0633.");
      }
      if (err.code === "dns_failed") return fail(res, 400, "dns_failed", "\u062A\u0639\u0630\u0631 \u0627\u0644\u0648\u0635\u0648\u0644 \u0644\u0644\u0639\u0646\u0648\u0627\u0646 \u2014 \u062A\u0623\u0643\u062F \u0645\u0646 \u0635\u062D\u0629 \u0627\u0644\u062F\u0648\u0645\u064A\u0646");
      if (err.code === "timeout") return fail(res, 504, "timeout", "\u0627\u0644\u0647\u062F\u0641 \u0645\u0627 \u0631\u062F\u0651\u0634 \u0641\u064A \u0627\u0644\u0648\u0642\u062A \u0627\u0644\u0645\u0633\u0645\u0648\u062D");
      next(err);
    }
  });
  app.post("/api/security/api", auth, rateLimit({ key: "scan", limit: 60, windowMs: 6e5 }), async (req, res, next) => {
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
      if (err.code === "invalid_scheme") return fail(res, 400, "invalid_scheme", "\u0627\u0644\u0641\u062D\u0635 \u0628\u064A\u0642\u0628\u0644 \u0631\u0648\u0627\u0628\u0637 http \u0648 https \u0628\u0633");
      if (err.code === "blocked_target") {
        await logAudit({ userId: req.user.id, action: "scan_blocked_target", detail: { url: String(req.body?.url || "").slice(0, 200) }, ip: req.ip });
        return fail(res, 400, "blocked_target", "\u0627\u0644\u0639\u0646\u0648\u0627\u0646 \u062F\u0647 \u062F\u0627\u062E\u0644\u064A \u0623\u0648 \u0645\u062D\u062C\u0648\u0632 (127.0.0.1 \u0623\u0648 \u0634\u0628\u0643\u0629 \u062E\u0627\u0635\u0629 \u0623\u0648 \u0639\u0646\u0648\u0627\u0646 \u0628\u064A\u0627\u0646\u0627\u062A \u0633\u062D\u0627\u0628\u064A\u0629) \u2014 \u0627\u0644\u0641\u062D\u0635 \u0645\u0633\u0645\u0648\u062D \u0639\u0644\u0649 \u0639\u0646\u0627\u0648\u064A\u0646 \u0639\u0627\u0645\u0629 \u0628\u0633.");
      }
      if (err.code === "dns_failed") return fail(res, 400, "dns_failed", "\u062A\u0639\u0630\u0631 \u0627\u0644\u0648\u0635\u0648\u0644 \u0644\u0644\u0639\u0646\u0648\u0627\u0646 \u2014 \u062A\u0623\u0643\u062F \u0645\u0646 \u0635\u062D\u0629 \u0627\u0644\u062F\u0648\u0645\u064A\u0646");
      if (err.code === "timeout") return fail(res, 504, "timeout", "\u0627\u0644\u0647\u062F\u0641 \u0645\u0627 \u0631\u062F\u0651\u0634 \u0641\u064A \u0627\u0644\u0648\u0642\u062A \u0627\u0644\u0645\u0633\u0645\u0648\u062D");
      next(err);
    }
  });
  app.post("/api/security/code", auth, rateLimit({ key: "scan", limit: 60, windowMs: 6e5 }), async (req, res, next) => {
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
  app.post("/api/security/apk", auth, express.raw({ type: "*/*", limit: MAX_UPLOAD }), rateLimit({ key: "scan_apk", limit: 20, windowMs: 6e5 }), async (req, res, next) => {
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
      if (err instanceof LlmError) return llmFail(res, err, req, "llm_error_review");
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
  app.post("/api/admin/users", auth, adminOnly, async (req, res, next) => {
    try {
      const { email, password, name, role, plan } = req.body || {};
      const user = await createUser({
        email,
        password,
        name,
        role: role === "admin" ? "admin" : "user",
        plan: ["free", "pro", "admin"].includes(plan) ? plan : "free"
      });
      await logAudit({ userId: req.user.id, action: "admin_user_create", detail: { email: user.email, role: user.role }, ip: req.ip });
      res.status(201).json({ user: publicUser(user) });
    } catch (err) {
      if (err.code === "email_taken") return fail(res, 409, "email_taken", "\u0627\u0644\u0628\u0631\u064A\u062F \u0645\u0633\u062A\u062E\u062F\u0645 \u0628\u0627\u0644\u0641\u0639\u0644");
      if (err.code === "weak_password") return fail(res, 400, "weak_password", "\u0643\u0644\u0645\u0629 \u0627\u0644\u0645\u0631\u0648\u0631 8 \u0623\u062D\u0631\u0641 \u0639\u0644\u0649 \u0627\u0644\u0623\u0642\u0644");
      if (err.code === "invalid_email") return fail(res, 400, "invalid_email", "\u0628\u0631\u064A\u062F \u063A\u064A\u0631 \u0635\u0627\u0644\u062D");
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
  app.delete("/api/admin/users/:id", auth, adminOnly, async (req, res, next) => {
    try {
      const target = await one("SELECT id, email FROM users WHERE id = ?", [req.params.id]);
      if (!target) return fail(res, 404, "not_found", "\u0627\u0644\u0645\u0633\u062A\u062E\u062F\u0645 \u063A\u064A\u0631 \u0645\u0648\u062C\u0648\u062F");
      await run("UPDATE tokens SET revoked = 1 WHERE user_id = ?", [target.id]);
      await run("DELETE FROM messages WHERE user_id = ?", [target.id]);
      await run("DELETE FROM conversations WHERE user_id = ?", [target.id]);
      await run("DELETE FROM scans WHERE user_id = ?", [target.id]);
      await run("DELETE FROM projects WHERE user_id = ?", [target.id]);
      await run("DELETE FROM files WHERE user_id = ?", [target.id]);
      await run("DELETE FROM users WHERE id = ?", [target.id]);
      await logAudit({ userId: req.user.id, action: "admin_user_delete", detail: { target: target.email }, ip: req.ip });
      res.json({ deleted: true, id: target.id });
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
