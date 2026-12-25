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
  "/assets/index-D1ykZR0j.js": { type: "text/javascript; charset=utf-8", b64: "KGZ1bmN0aW9uKCl7Y29uc3QgdD1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCJsaW5rIikucmVsTGlzdDtpZih0JiZ0LnN1cHBvcnRzJiZ0LnN1cHBvcnRzKCJtb2R1bGVwcmVsb2FkIikpcmV0dXJuO2Zvcihjb25zdCBsIG9mIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJ2xpbmtbcmVsPSJtb2R1bGVwcmVsb2FkIl0nKSlyKGwpO25ldyBNdXRhdGlvbk9ic2VydmVyKGw9Pntmb3IoY29uc3QgaSBvZiBsKWlmKGkudHlwZT09PSJjaGlsZExpc3QiKWZvcihjb25zdCBvIG9mIGkuYWRkZWROb2RlcylvLnRhZ05hbWU9PT0iTElOSyImJm8ucmVsPT09Im1vZHVsZXByZWxvYWQiJiZyKG8pfSkub2JzZXJ2ZShkb2N1bWVudCx7Y2hpbGRMaXN0OiEwLHN1YnRyZWU6ITB9KTtmdW5jdGlvbiBuKGwpe2NvbnN0IGk9e307cmV0dXJuIGwuaW50ZWdyaXR5JiYoaS5pbnRlZ3JpdHk9bC5pbnRlZ3JpdHkpLGwucmVmZXJyZXJQb2xpY3kmJihpLnJlZmVycmVyUG9saWN5PWwucmVmZXJyZXJQb2xpY3kpLGwuY3Jvc3NPcmlnaW49PT0idXNlLWNyZWRlbnRpYWxzIj9pLmNyZWRlbnRpYWxzPSJpbmNsdWRlIjpsLmNyb3NzT3JpZ2luPT09ImFub255bW91cyI/aS5jcmVkZW50aWFscz0ib21pdCI6aS5jcmVkZW50aWFscz0ic2FtZS1vcmlnaW4iLGl9ZnVuY3Rpb24gcihsKXtpZihsLmVwKXJldHVybjtsLmVwPSEwO2NvbnN0IGk9bihsKTtmZXRjaChsLmhyZWYsaSl9fSkoKTtmdW5jdGlvbiBmYyhlKXtyZXR1cm4gZSYmZS5fX2VzTW9kdWxlJiZPYmplY3QucHJvdG90eXBlLmhhc093blByb3BlcnR5LmNhbGwoZSwiZGVmYXVsdCIpP2UuZGVmYXVsdDplfXZhciBicz17ZXhwb3J0czp7fX0sdWw9e30sZXU9e2V4cG9ydHM6e319LEY9e307LyoqCiAqIEBsaWNlbnNlIFJlYWN0CiAqIHJlYWN0LnByb2R1Y3Rpb24ubWluLmpzCiAqCiAqIENvcHlyaWdodCAoYykgRmFjZWJvb2ssIEluYy4gYW5kIGl0cyBhZmZpbGlhdGVzLgogKgogKiBUaGlzIHNvdXJjZSBjb2RlIGlzIGxpY2Vuc2VkIHVuZGVyIHRoZSBNSVQgbGljZW5zZSBmb3VuZCBpbiB0aGUKICogTElDRU5TRSBmaWxlIGluIHRoZSByb290IGRpcmVjdG9yeSBvZiB0aGlzIHNvdXJjZSB0cmVlLgogKi92YXIgbnI9U3ltYm9sLmZvcigicmVhY3QuZWxlbWVudCIpLHBjPVN5bWJvbC5mb3IoInJlYWN0LnBvcnRhbCIpLGhjPVN5bWJvbC5mb3IoInJlYWN0LmZyYWdtZW50IiksbWM9U3ltYm9sLmZvcigicmVhY3Quc3RyaWN0X21vZGUiKSx2Yz1TeW1ib2wuZm9yKCJyZWFjdC5wcm9maWxlciIpLHljPVN5bWJvbC5mb3IoInJlYWN0LnByb3ZpZGVyIiksZ2M9U3ltYm9sLmZvcigicmVhY3QuY29udGV4dCIpLHdjPVN5bWJvbC5mb3IoInJlYWN0LmZvcndhcmRfcmVmIikseGM9U3ltYm9sLmZvcigicmVhY3Quc3VzcGVuc2UiKSxTYz1TeW1ib2wuZm9yKCJyZWFjdC5tZW1vIiksa2M9U3ltYm9sLmZvcigicmVhY3QubGF6eSIpLEhvPVN5bWJvbC5pdGVyYXRvcjtmdW5jdGlvbiBqYyhlKXtyZXR1cm4gZT09PW51bGx8fHR5cGVvZiBlIT0ib2JqZWN0Ij9udWxsOihlPUhvJiZlW0hvXXx8ZVsiQEBpdGVyYXRvciJdLHR5cGVvZiBlPT0iZnVuY3Rpb24iP2U6bnVsbCl9dmFyIHR1PXtpc01vdW50ZWQ6ZnVuY3Rpb24oKXtyZXR1cm4hMX0sZW5xdWV1ZUZvcmNlVXBkYXRlOmZ1bmN0aW9uKCl7fSxlbnF1ZXVlUmVwbGFjZVN0YXRlOmZ1bmN0aW9uKCl7fSxlbnF1ZXVlU2V0U3RhdGU6ZnVuY3Rpb24oKXt9fSxudT1PYmplY3QuYXNzaWduLHJ1PXt9O2Z1bmN0aW9uIGhuKGUsdCxuKXt0aGlzLnByb3BzPWUsdGhpcy5jb250ZXh0PXQsdGhpcy5yZWZzPXJ1LHRoaXMudXBkYXRlcj1ufHx0dX1obi5wcm90b3R5cGUuaXNSZWFjdENvbXBvbmVudD17fTtobi5wcm90b3R5cGUuc2V0U3RhdGU9ZnVuY3Rpb24oZSx0KXtpZih0eXBlb2YgZSE9Im9iamVjdCImJnR5cGVvZiBlIT0iZnVuY3Rpb24iJiZlIT1udWxsKXRocm93IEVycm9yKCJzZXRTdGF0ZSguLi4pOiB0YWtlcyBhbiBvYmplY3Qgb2Ygc3RhdGUgdmFyaWFibGVzIHRvIHVwZGF0ZSBvciBhIGZ1bmN0aW9uIHdoaWNoIHJldHVybnMgYW4gb2JqZWN0IG9mIHN0YXRlIHZhcmlhYmxlcy4iKTt0aGlzLnVwZGF0ZXIuZW5xdWV1ZVNldFN0YXRlKHRoaXMsZSx0LCJzZXRTdGF0ZSIpfTtobi5wcm90b3R5cGUuZm9yY2VVcGRhdGU9ZnVuY3Rpb24oZSl7dGhpcy51cGRhdGVyLmVucXVldWVGb3JjZVVwZGF0ZSh0aGlzLGUsImZvcmNlVXBkYXRlIil9O2Z1bmN0aW9uIGx1KCl7fWx1LnByb3RvdHlwZT1obi5wcm90b3R5cGU7ZnVuY3Rpb24gR2koZSx0LG4pe3RoaXMucHJvcHM9ZSx0aGlzLmNvbnRleHQ9dCx0aGlzLnJlZnM9cnUsdGhpcy51cGRhdGVyPW58fHR1fXZhciBZaT1HaS5wcm90b3R5cGU9bmV3IGx1O1lpLmNvbnN0cnVjdG9yPUdpO251KFlpLGhuLnByb3RvdHlwZSk7WWkuaXNQdXJlUmVhY3RDb21wb25lbnQ9ITA7dmFyIFdvPUFycmF5LmlzQXJyYXksaXU9T2JqZWN0LnByb3RvdHlwZS5oYXNPd25Qcm9wZXJ0eSxYaT17Y3VycmVudDpudWxsfSxvdT17a2V5OiEwLHJlZjohMCxfX3NlbGY6ITAsX19zb3VyY2U6ITB9O2Z1bmN0aW9uIHN1KGUsdCxuKXt2YXIgcixsPXt9LGk9bnVsbCxvPW51bGw7aWYodCE9bnVsbClmb3IociBpbiB0LnJlZiE9PXZvaWQgMCYmKG89dC5yZWYpLHQua2V5IT09dm9pZCAwJiYoaT0iIit0LmtleSksdClpdS5jYWxsKHQscikmJiFvdS5oYXNPd25Qcm9wZXJ0eShyKSYmKGxbcl09dFtyXSk7dmFyIHU9YXJndW1lbnRzLmxlbmd0aC0yO2lmKHU9PT0xKWwuY2hpbGRyZW49bjtlbHNlIGlmKDE8dSl7Zm9yKHZhciBhPUFycmF5KHUpLGY9MDtmPHU7ZisrKWFbZl09YXJndW1lbnRzW2YrMl07bC5jaGlsZHJlbj1hfWlmKGUmJmUuZGVmYXVsdFByb3BzKWZvcihyIGluIHU9ZS5kZWZhdWx0UHJvcHMsdSlsW3JdPT09dm9pZCAwJiYobFtyXT11W3JdKTtyZXR1cm57JCR0eXBlb2Y6bnIsdHlwZTplLGtleTppLHJlZjpvLHByb3BzOmwsX293bmVyOlhpLmN1cnJlbnR9fWZ1bmN0aW9uIE5jKGUsdCl7cmV0dXJueyQkdHlwZW9mOm5yLHR5cGU6ZS50eXBlLGtleTp0LHJlZjplLnJlZixwcm9wczplLnByb3BzLF9vd25lcjplLl9vd25lcn19ZnVuY3Rpb24gWmkoZSl7cmV0dXJuIHR5cGVvZiBlPT0ib2JqZWN0IiYmZSE9PW51bGwmJmUuJCR0eXBlb2Y9PT1ucn1mdW5jdGlvbiBFYyhlKXt2YXIgdD17Ij0iOiI9MCIsIjoiOiI9MiJ9O3JldHVybiIkIitlLnJlcGxhY2UoL1s9Ol0vZyxmdW5jdGlvbihuKXtyZXR1cm4gdFtuXX0pfXZhciBLbz0vXC8rL2c7ZnVuY3Rpb24gQ2woZSx0KXtyZXR1cm4gdHlwZW9mIGU9PSJvYmplY3QiJiZlIT09bnVsbCYmZS5rZXkhPW51bGw/RWMoIiIrZS5rZXkpOnQudG9TdHJpbmcoMzYpfWZ1bmN0aW9uIENyKGUsdCxuLHIsbCl7dmFyIGk9dHlwZW9mIGU7KGk9PT0idW5kZWZpbmVkInx8aT09PSJib29sZWFuIikmJihlPW51bGwpO3ZhciBvPSExO2lmKGU9PT1udWxsKW89ITA7ZWxzZSBzd2l0Y2goaSl7Y2FzZSJzdHJpbmciOmNhc2UibnVtYmVyIjpvPSEwO2JyZWFrO2Nhc2Uib2JqZWN0Ijpzd2l0Y2goZS4kJHR5cGVvZil7Y2FzZSBucjpjYXNlIHBjOm89ITB9fWlmKG8pcmV0dXJuIG89ZSxsPWwobyksZT1yPT09IiI/Ii4iK0NsKG8sMCk6cixXbyhsKT8obj0iIixlIT1udWxsJiYobj1lLnJlcGxhY2UoS28sIiQmLyIpKyIvIiksQ3IobCx0LG4sIiIsZnVuY3Rpb24oZil7cmV0dXJuIGZ9KSk6bCE9bnVsbCYmKFppKGwpJiYobD1OYyhsLG4rKCFsLmtleXx8byYmby5rZXk9PT1sLmtleT8iIjooIiIrbC5rZXkpLnJlcGxhY2UoS28sIiQmLyIpKyIvIikrZSkpLHQucHVzaChsKSksMTtpZihvPTAscj1yPT09IiI/Ii4iOnIrIjoiLFdvKGUpKWZvcih2YXIgdT0wO3U8ZS5sZW5ndGg7dSsrKXtpPWVbdV07dmFyIGE9citDbChpLHUpO28rPUNyKGksdCxuLGEsbCl9ZWxzZSBpZihhPWpjKGUpLHR5cGVvZiBhPT0iZnVuY3Rpb24iKWZvcihlPWEuY2FsbChlKSx1PTA7IShpPWUubmV4dCgpKS5kb25lOylpPWkudmFsdWUsYT1yK0NsKGksdSsrKSxvKz1DcihpLHQsbixhLGwpO2Vsc2UgaWYoaT09PSJvYmplY3QiKXRocm93IHQ9U3RyaW5nKGUpLEVycm9yKCJPYmplY3RzIGFyZSBub3QgdmFsaWQgYXMgYSBSZWFjdCBjaGlsZCAoZm91bmQ6ICIrKHQ9PT0iW29iamVjdCBPYmplY3RdIj8ib2JqZWN0IHdpdGgga2V5cyB7IitPYmplY3Qua2V5cyhlKS5qb2luKCIsICIpKyJ9Ijp0KSsiKS4gSWYgeW91IG1lYW50IHRvIHJlbmRlciBhIGNvbGxlY3Rpb24gb2YgY2hpbGRyZW4sIHVzZSBhbiBhcnJheSBpbnN0ZWFkLiIpO3JldHVybiBvfWZ1bmN0aW9uIGFyKGUsdCxuKXtpZihlPT1udWxsKXJldHVybiBlO3ZhciByPVtdLGw9MDtyZXR1cm4gQ3IoZSxyLCIiLCIiLGZ1bmN0aW9uKGkpe3JldHVybiB0LmNhbGwobixpLGwrKyl9KSxyfWZ1bmN0aW9uIENjKGUpe2lmKGUuX3N0YXR1cz09PS0xKXt2YXIgdD1lLl9yZXN1bHQ7dD10KCksdC50aGVuKGZ1bmN0aW9uKG4peyhlLl9zdGF0dXM9PT0wfHxlLl9zdGF0dXM9PT0tMSkmJihlLl9zdGF0dXM9MSxlLl9yZXN1bHQ9bil9LGZ1bmN0aW9uKG4peyhlLl9zdGF0dXM9PT0wfHxlLl9zdGF0dXM9PT0tMSkmJihlLl9zdGF0dXM9MixlLl9yZXN1bHQ9bil9KSxlLl9zdGF0dXM9PT0tMSYmKGUuX3N0YXR1cz0wLGUuX3Jlc3VsdD10KX1pZihlLl9zdGF0dXM9PT0xKXJldHVybiBlLl9yZXN1bHQuZGVmYXVsdDt0aHJvdyBlLl9yZXN1bHR9dmFyIG1lPXtjdXJyZW50Om51bGx9LF9yPXt0cmFuc2l0aW9uOm51bGx9LF9jPXtSZWFjdEN1cnJlbnREaXNwYXRjaGVyOm1lLFJlYWN0Q3VycmVudEJhdGNoQ29uZmlnOl9yLFJlYWN0Q3VycmVudE93bmVyOlhpfTtmdW5jdGlvbiB1dSgpe3Rocm93IEVycm9yKCJhY3QoLi4uKSBpcyBub3Qgc3VwcG9ydGVkIGluIHByb2R1Y3Rpb24gYnVpbGRzIG9mIFJlYWN0LiIpfUYuQ2hpbGRyZW49e21hcDphcixmb3JFYWNoOmZ1bmN0aW9uKGUsdCxuKXthcihlLGZ1bmN0aW9uKCl7dC5hcHBseSh0aGlzLGFyZ3VtZW50cyl9LG4pfSxjb3VudDpmdW5jdGlvbihlKXt2YXIgdD0wO3JldHVybiBhcihlLGZ1bmN0aW9uKCl7dCsrfSksdH0sdG9BcnJheTpmdW5jdGlvbihlKXtyZXR1cm4gYXIoZSxmdW5jdGlvbih0KXtyZXR1cm4gdH0pfHxbXX0sb25seTpmdW5jdGlvbihlKXtpZighWmkoZSkpdGhyb3cgRXJyb3IoIlJlYWN0LkNoaWxkcmVuLm9ubHkgZXhwZWN0ZWQgdG8gcmVjZWl2ZSBhIHNpbmdsZSBSZWFjdCBlbGVtZW50IGNoaWxkLiIpO3JldHVybiBlfX07Ri5Db21wb25lbnQ9aG47Ri5GcmFnbWVudD1oYztGLlByb2ZpbGVyPXZjO0YuUHVyZUNvbXBvbmVudD1HaTtGLlN0cmljdE1vZGU9bWM7Ri5TdXNwZW5zZT14YztGLl9fU0VDUkVUX0lOVEVSTkFMU19ET19OT1RfVVNFX09SX1lPVV9XSUxMX0JFX0ZJUkVEPV9jO0YuYWN0PXV1O0YuY2xvbmVFbGVtZW50PWZ1bmN0aW9uKGUsdCxuKXtpZihlPT1udWxsKXRocm93IEVycm9yKCJSZWFjdC5jbG9uZUVsZW1lbnQoLi4uKTogVGhlIGFyZ3VtZW50IG11c3QgYmUgYSBSZWFjdCBlbGVtZW50LCBidXQgeW91IHBhc3NlZCAiK2UrIi4iKTt2YXIgcj1udSh7fSxlLnByb3BzKSxsPWUua2V5LGk9ZS5yZWYsbz1lLl9vd25lcjtpZih0IT1udWxsKXtpZih0LnJlZiE9PXZvaWQgMCYmKGk9dC5yZWYsbz1YaS5jdXJyZW50KSx0LmtleSE9PXZvaWQgMCYmKGw9IiIrdC5rZXkpLGUudHlwZSYmZS50eXBlLmRlZmF1bHRQcm9wcyl2YXIgdT1lLnR5cGUuZGVmYXVsdFByb3BzO2ZvcihhIGluIHQpaXUuY2FsbCh0LGEpJiYhb3UuaGFzT3duUHJvcGVydHkoYSkmJihyW2FdPXRbYV09PT12b2lkIDAmJnUhPT12b2lkIDA/dVthXTp0W2FdKX12YXIgYT1hcmd1bWVudHMubGVuZ3RoLTI7aWYoYT09PTEpci5jaGlsZHJlbj1uO2Vsc2UgaWYoMTxhKXt1PUFycmF5KGEpO2Zvcih2YXIgZj0wO2Y8YTtmKyspdVtmXT1hcmd1bWVudHNbZisyXTtyLmNoaWxkcmVuPXV9cmV0dXJueyQkdHlwZW9mOm5yLHR5cGU6ZS50eXBlLGtleTpsLHJlZjppLHByb3BzOnIsX293bmVyOm99fTtGLmNyZWF0ZUNvbnRleHQ9ZnVuY3Rpb24oZSl7cmV0dXJuIGU9eyQkdHlwZW9mOmdjLF9jdXJyZW50VmFsdWU6ZSxfY3VycmVudFZhbHVlMjplLF90aHJlYWRDb3VudDowLFByb3ZpZGVyOm51bGwsQ29uc3VtZXI6bnVsbCxfZGVmYXVsdFZhbHVlOm51bGwsX2dsb2JhbE5hbWU6bnVsbH0sZS5Qcm92aWRlcj17JCR0eXBlb2Y6eWMsX2NvbnRleHQ6ZX0sZS5Db25zdW1lcj1lfTtGLmNyZWF0ZUVsZW1lbnQ9c3U7Ri5jcmVhdGVGYWN0b3J5PWZ1bmN0aW9uKGUpe3ZhciB0PXN1LmJpbmQobnVsbCxlKTtyZXR1cm4gdC50eXBlPWUsdH07Ri5jcmVhdGVSZWY9ZnVuY3Rpb24oKXtyZXR1cm57Y3VycmVudDpudWxsfX07Ri5mb3J3YXJkUmVmPWZ1bmN0aW9uKGUpe3JldHVybnskJHR5cGVvZjp3YyxyZW5kZXI6ZX19O0YuaXNWYWxpZEVsZW1lbnQ9Wmk7Ri5sYXp5PWZ1bmN0aW9uKGUpe3JldHVybnskJHR5cGVvZjprYyxfcGF5bG9hZDp7X3N0YXR1czotMSxfcmVzdWx0OmV9LF9pbml0OkNjfX07Ri5tZW1vPWZ1bmN0aW9uKGUsdCl7cmV0dXJueyQkdHlwZW9mOlNjLHR5cGU6ZSxjb21wYXJlOnQ9PT12b2lkIDA/bnVsbDp0fX07Ri5zdGFydFRyYW5zaXRpb249ZnVuY3Rpb24oZSl7dmFyIHQ9X3IudHJhbnNpdGlvbjtfci50cmFuc2l0aW9uPXt9O3RyeXtlKCl9ZmluYWxseXtfci50cmFuc2l0aW9uPXR9fTtGLnVuc3RhYmxlX2FjdD11dTtGLnVzZUNhbGxiYWNrPWZ1bmN0aW9uKGUsdCl7cmV0dXJuIG1lLmN1cnJlbnQudXNlQ2FsbGJhY2soZSx0KX07Ri51c2VDb250ZXh0PWZ1bmN0aW9uKGUpe3JldHVybiBtZS5jdXJyZW50LnVzZUNvbnRleHQoZSl9O0YudXNlRGVidWdWYWx1ZT1mdW5jdGlvbigpe307Ri51c2VEZWZlcnJlZFZhbHVlPWZ1bmN0aW9uKGUpe3JldHVybiBtZS5jdXJyZW50LnVzZURlZmVycmVkVmFsdWUoZSl9O0YudXNlRWZmZWN0PWZ1bmN0aW9uKGUsdCl7cmV0dXJuIG1lLmN1cnJlbnQudXNlRWZmZWN0KGUsdCl9O0YudXNlSWQ9ZnVuY3Rpb24oKXtyZXR1cm4gbWUuY3VycmVudC51c2VJZCgpfTtGLnVzZUltcGVyYXRpdmVIYW5kbGU9ZnVuY3Rpb24oZSx0LG4pe3JldHVybiBtZS5jdXJyZW50LnVzZUltcGVyYXRpdmVIYW5kbGUoZSx0LG4pfTtGLnVzZUluc2VydGlvbkVmZmVjdD1mdW5jdGlvbihlLHQpe3JldHVybiBtZS5jdXJyZW50LnVzZUluc2VydGlvbkVmZmVjdChlLHQpfTtGLnVzZUxheW91dEVmZmVjdD1mdW5jdGlvbihlLHQpe3JldHVybiBtZS5jdXJyZW50LnVzZUxheW91dEVmZmVjdChlLHQpfTtGLnVzZU1lbW89ZnVuY3Rpb24oZSx0KXtyZXR1cm4gbWUuY3VycmVudC51c2VNZW1vKGUsdCl9O0YudXNlUmVkdWNlcj1mdW5jdGlvbihlLHQsbil7cmV0dXJuIG1lLmN1cnJlbnQudXNlUmVkdWNlcihlLHQsbil9O0YudXNlUmVmPWZ1bmN0aW9uKGUpe3JldHVybiBtZS5jdXJyZW50LnVzZVJlZihlKX07Ri51c2VTdGF0ZT1mdW5jdGlvbihlKXtyZXR1cm4gbWUuY3VycmVudC51c2VTdGF0ZShlKX07Ri51c2VTeW5jRXh0ZXJuYWxTdG9yZT1mdW5jdGlvbihlLHQsbil7cmV0dXJuIG1lLmN1cnJlbnQudXNlU3luY0V4dGVybmFsU3RvcmUoZSx0LG4pfTtGLnVzZVRyYW5zaXRpb249ZnVuY3Rpb24oKXtyZXR1cm4gbWUuY3VycmVudC51c2VUcmFuc2l0aW9uKCl9O0YudmVyc2lvbj0iMTguMy4xIjtldS5leHBvcnRzPUY7dmFyIFA9ZXUuZXhwb3J0cztjb25zdCBQYz1mYyhQKTsvKioKICogQGxpY2Vuc2UgUmVhY3QKICogcmVhY3QtanN4LXJ1bnRpbWUucHJvZHVjdGlvbi5taW4uanMKICoKICogQ29weXJpZ2h0IChjKSBGYWNlYm9vaywgSW5jLiBhbmQgaXRzIGFmZmlsaWF0ZXMuCiAqCiAqIFRoaXMgc291cmNlIGNvZGUgaXMgbGljZW5zZWQgdW5kZXIgdGhlIE1JVCBsaWNlbnNlIGZvdW5kIGluIHRoZQogKiBMSUNFTlNFIGZpbGUgaW4gdGhlIHJvb3QgZGlyZWN0b3J5IG9mIHRoaXMgc291cmNlIHRyZWUuCiAqL3ZhciB6Yz1QLFRjPVN5bWJvbC5mb3IoInJlYWN0LmVsZW1lbnQiKSxMYz1TeW1ib2wuZm9yKCJyZWFjdC5mcmFnbWVudCIpLFJjPU9iamVjdC5wcm90b3R5cGUuaGFzT3duUHJvcGVydHksT2M9emMuX19TRUNSRVRfSU5URVJOQUxTX0RPX05PVF9VU0VfT1JfWU9VX1dJTExfQkVfRklSRUQuUmVhY3RDdXJyZW50T3duZXIsSWM9e2tleTohMCxyZWY6ITAsX19zZWxmOiEwLF9fc291cmNlOiEwfTtmdW5jdGlvbiBhdShlLHQsbil7dmFyIHIsbD17fSxpPW51bGwsbz1udWxsO24hPT12b2lkIDAmJihpPSIiK24pLHQua2V5IT09dm9pZCAwJiYoaT0iIit0LmtleSksdC5yZWYhPT12b2lkIDAmJihvPXQucmVmKTtmb3IociBpbiB0KVJjLmNhbGwodCxyKSYmIUljLmhhc093blByb3BlcnR5KHIpJiYobFtyXT10W3JdKTtpZihlJiZlLmRlZmF1bHRQcm9wcylmb3IociBpbiB0PWUuZGVmYXVsdFByb3BzLHQpbFtyXT09PXZvaWQgMCYmKGxbcl09dFtyXSk7cmV0dXJueyQkdHlwZW9mOlRjLHR5cGU6ZSxrZXk6aSxyZWY6byxwcm9wczpsLF9vd25lcjpPYy5jdXJyZW50fX11bC5GcmFnbWVudD1MYzt1bC5qc3g9YXU7dWwuanN4cz1hdTticy5leHBvcnRzPXVsO3ZhciBzPWJzLmV4cG9ydHMscWw9e30sY3U9e2V4cG9ydHM6e319LENlPXt9LGR1PXtleHBvcnRzOnt9fSxmdT17fTsvKioKICogQGxpY2Vuc2UgUmVhY3QKICogc2NoZWR1bGVyLnByb2R1Y3Rpb24ubWluLmpzCiAqCiAqIENvcHlyaWdodCAoYykgRmFjZWJvb2ssIEluYy4gYW5kIGl0cyBhZmZpbGlhdGVzLgogKgogKiBUaGlzIHNvdXJjZSBjb2RlIGlzIGxpY2Vuc2VkIHVuZGVyIHRoZSBNSVQgbGljZW5zZSBmb3VuZCBpbiB0aGUKICogTElDRU5TRSBmaWxlIGluIHRoZSByb290IGRpcmVjdG9yeSBvZiB0aGlzIHNvdXJjZSB0cmVlLgogKi8oZnVuY3Rpb24oZSl7ZnVuY3Rpb24gdCh5LE8pe3ZhciBNPXkubGVuZ3RoO3kucHVzaChPKTtlOmZvcig7MDxNOyl7dmFyIFU9TS0xPj4+MSxKPXlbVV07aWYoMDxsKEosTykpeVtVXT1PLHlbTV09SixNPVU7ZWxzZSBicmVhayBlfX1mdW5jdGlvbiBuKHkpe3JldHVybiB5Lmxlbmd0aD09PTA/bnVsbDp5WzBdfWZ1bmN0aW9uIHIoeSl7aWYoeS5sZW5ndGg9PT0wKXJldHVybiBudWxsO3ZhciBPPXlbMF0sTT15LnBvcCgpO2lmKE0hPT1PKXt5WzBdPU07ZTpmb3IodmFyIFU9MCxKPXkubGVuZ3RoLHNyPUo+Pj4xO1U8c3I7KXt2YXIganQ9MiooVSsxKS0xLEVsPXlbanRdLE50PWp0KzEsdXI9eVtOdF07aWYoMD5sKEVsLE0pKU50PEomJjA+bCh1cixFbCk/KHlbVV09dXIseVtOdF09TSxVPU50KTooeVtVXT1FbCx5W2p0XT1NLFU9anQpO2Vsc2UgaWYoTnQ8SiYmMD5sKHVyLE0pKXlbVV09dXIseVtOdF09TSxVPU50O2Vsc2UgYnJlYWsgZX19cmV0dXJuIE99ZnVuY3Rpb24gbCh5LE8pe3ZhciBNPXkuc29ydEluZGV4LU8uc29ydEluZGV4O3JldHVybiBNIT09MD9NOnkuaWQtTy5pZH1pZih0eXBlb2YgcGVyZm9ybWFuY2U9PSJvYmplY3QiJiZ0eXBlb2YgcGVyZm9ybWFuY2Uubm93PT0iZnVuY3Rpb24iKXt2YXIgaT1wZXJmb3JtYW5jZTtlLnVuc3RhYmxlX25vdz1mdW5jdGlvbigpe3JldHVybiBpLm5vdygpfX1lbHNle3ZhciBvPURhdGUsdT1vLm5vdygpO2UudW5zdGFibGVfbm93PWZ1bmN0aW9uKCl7cmV0dXJuIG8ubm93KCktdX19dmFyIGE9W10sZj1bXSxoPTEsdj1udWxsLG09Myx3PSExLFM9ITEsaz0hMSxJPXR5cGVvZiBzZXRUaW1lb3V0PT0iZnVuY3Rpb24iP3NldFRpbWVvdXQ6bnVsbCxkPXR5cGVvZiBjbGVhclRpbWVvdXQ9PSJmdW5jdGlvbiI/Y2xlYXJUaW1lb3V0Om51bGwsYz10eXBlb2Ygc2V0SW1tZWRpYXRlPCJ1Ij9zZXRJbW1lZGlhdGU6bnVsbDt0eXBlb2YgbmF2aWdhdG9yPCJ1IiYmbmF2aWdhdG9yLnNjaGVkdWxpbmchPT12b2lkIDAmJm5hdmlnYXRvci5zY2hlZHVsaW5nLmlzSW5wdXRQZW5kaW5nIT09dm9pZCAwJiZuYXZpZ2F0b3Iuc2NoZWR1bGluZy5pc0lucHV0UGVuZGluZy5iaW5kKG5hdmlnYXRvci5zY2hlZHVsaW5nKTtmdW5jdGlvbiBwKHkpe2Zvcih2YXIgTz1uKGYpO08hPT1udWxsOyl7aWYoTy5jYWxsYmFjaz09PW51bGwpcihmKTtlbHNlIGlmKE8uc3RhcnRUaW1lPD15KXIoZiksTy5zb3J0SW5kZXg9Ty5leHBpcmF0aW9uVGltZSx0KGEsTyk7ZWxzZSBicmVhaztPPW4oZil9fWZ1bmN0aW9uIGcoeSl7aWYoaz0hMSxwKHkpLCFTKWlmKG4oYSkhPT1udWxsKVM9ITAsTihDKTtlbHNle3ZhciBPPW4oZik7TyE9PW51bGwmJkUoZyxPLnN0YXJ0VGltZS15KX19ZnVuY3Rpb24gQyh5LE8pe1M9ITEsayYmKGs9ITEsZChSKSxSPS0xKSx3PSEwO3ZhciBNPW07dHJ5e2ZvcihwKE8pLHY9bihhKTt2IT09bnVsbCYmKCEodi5leHBpcmF0aW9uVGltZT5PKXx8eSYmIVooKSk7KXt2YXIgVT12LmNhbGxiYWNrO2lmKHR5cGVvZiBVPT0iZnVuY3Rpb24iKXt2LmNhbGxiYWNrPW51bGwsbT12LnByaW9yaXR5TGV2ZWw7dmFyIEo9VSh2LmV4cGlyYXRpb25UaW1lPD1PKTtPPWUudW5zdGFibGVfbm93KCksdHlwZW9mIEo9PSJmdW5jdGlvbiI/di5jYWxsYmFjaz1KOnY9PT1uKGEpJiZyKGEpLHAoTyl9ZWxzZSByKGEpO3Y9bihhKX1pZih2IT09bnVsbCl2YXIgc3I9ITA7ZWxzZXt2YXIganQ9bihmKTtqdCE9PW51bGwmJkUoZyxqdC5zdGFydFRpbWUtTyksc3I9ITF9cmV0dXJuIHNyfWZpbmFsbHl7dj1udWxsLG09TSx3PSExfX12YXIgej0hMSxUPW51bGwsUj0tMSwkPTUsXz0tMTtmdW5jdGlvbiBaKCl7cmV0dXJuIShlLnVuc3RhYmxlX25vdygpLV88JCl9ZnVuY3Rpb24gRCgpe2lmKFQhPT1udWxsKXt2YXIgeT1lLnVuc3RhYmxlX25vdygpO189eTt2YXIgTz0hMDt0cnl7Tz1UKCEwLHkpfWZpbmFsbHl7Tz91ZSgpOih6PSExLFQ9bnVsbCl9fWVsc2Ugej0hMX12YXIgdWU7aWYodHlwZW9mIGM9PSJmdW5jdGlvbiIpdWU9ZnVuY3Rpb24oKXtjKEQpfTtlbHNlIGlmKHR5cGVvZiBNZXNzYWdlQ2hhbm5lbDwidSIpe3ZhciBrdD1uZXcgTWVzc2FnZUNoYW5uZWwsVXQ9a3QucG9ydDI7a3QucG9ydDEub25tZXNzYWdlPUQsdWU9ZnVuY3Rpb24oKXtVdC5wb3N0TWVzc2FnZShudWxsKX19ZWxzZSB1ZT1mdW5jdGlvbigpe0koRCwwKX07ZnVuY3Rpb24gTih5KXtUPXksenx8KHo9ITAsdWUoKSl9ZnVuY3Rpb24gRSh5LE8pe1I9SShmdW5jdGlvbigpe3koZS51bnN0YWJsZV9ub3coKSl9LE8pfWUudW5zdGFibGVfSWRsZVByaW9yaXR5PTUsZS51bnN0YWJsZV9JbW1lZGlhdGVQcmlvcml0eT0xLGUudW5zdGFibGVfTG93UHJpb3JpdHk9NCxlLnVuc3RhYmxlX05vcm1hbFByaW9yaXR5PTMsZS51bnN0YWJsZV9Qcm9maWxpbmc9bnVsbCxlLnVuc3RhYmxlX1VzZXJCbG9ja2luZ1ByaW9yaXR5PTIsZS51bnN0YWJsZV9jYW5jZWxDYWxsYmFjaz1mdW5jdGlvbih5KXt5LmNhbGxiYWNrPW51bGx9LGUudW5zdGFibGVfY29udGludWVFeGVjdXRpb249ZnVuY3Rpb24oKXtTfHx3fHwoUz0hMCxOKEMpKX0sZS51bnN0YWJsZV9mb3JjZUZyYW1lUmF0ZT1mdW5jdGlvbih5KXswPnl8fDEyNTx5P2NvbnNvbGUuZXJyb3IoImZvcmNlRnJhbWVSYXRlIHRha2VzIGEgcG9zaXRpdmUgaW50IGJldHdlZW4gMCBhbmQgMTI1LCBmb3JjaW5nIGZyYW1lIHJhdGVzIGhpZ2hlciB0aGFuIDEyNSBmcHMgaXMgbm90IHN1cHBvcnRlZCIpOiQ9MDx5P01hdGguZmxvb3IoMWUzL3kpOjV9LGUudW5zdGFibGVfZ2V0Q3VycmVudFByaW9yaXR5TGV2ZWw9ZnVuY3Rpb24oKXtyZXR1cm4gbX0sZS51bnN0YWJsZV9nZXRGaXJzdENhbGxiYWNrTm9kZT1mdW5jdGlvbigpe3JldHVybiBuKGEpfSxlLnVuc3RhYmxlX25leHQ9ZnVuY3Rpb24oeSl7c3dpdGNoKG0pe2Nhc2UgMTpjYXNlIDI6Y2FzZSAzOnZhciBPPTM7YnJlYWs7ZGVmYXVsdDpPPW19dmFyIE09bTttPU87dHJ5e3JldHVybiB5KCl9ZmluYWxseXttPU19fSxlLnVuc3RhYmxlX3BhdXNlRXhlY3V0aW9uPWZ1bmN0aW9uKCl7fSxlLnVuc3RhYmxlX3JlcXVlc3RQYWludD1mdW5jdGlvbigpe30sZS51bnN0YWJsZV9ydW5XaXRoUHJpb3JpdHk9ZnVuY3Rpb24oeSxPKXtzd2l0Y2goeSl7Y2FzZSAxOmNhc2UgMjpjYXNlIDM6Y2FzZSA0OmNhc2UgNTpicmVhaztkZWZhdWx0Onk9M312YXIgTT1tO209eTt0cnl7cmV0dXJuIE8oKX1maW5hbGx5e209TX19LGUudW5zdGFibGVfc2NoZWR1bGVDYWxsYmFjaz1mdW5jdGlvbih5LE8sTSl7dmFyIFU9ZS51bnN0YWJsZV9ub3coKTtzd2l0Y2godHlwZW9mIE09PSJvYmplY3QiJiZNIT09bnVsbD8oTT1NLmRlbGF5LE09dHlwZW9mIE09PSJudW1iZXIiJiYwPE0/VStNOlUpOk09VSx5KXtjYXNlIDE6dmFyIEo9LTE7YnJlYWs7Y2FzZSAyOko9MjUwO2JyZWFrO2Nhc2UgNTpKPTEwNzM3NDE4MjM7YnJlYWs7Y2FzZSA0Oko9MWU0O2JyZWFrO2RlZmF1bHQ6Sj01ZTN9cmV0dXJuIEo9TStKLHk9e2lkOmgrKyxjYWxsYmFjazpPLHByaW9yaXR5TGV2ZWw6eSxzdGFydFRpbWU6TSxleHBpcmF0aW9uVGltZTpKLHNvcnRJbmRleDotMX0sTT5VPyh5LnNvcnRJbmRleD1NLHQoZix5KSxuKGEpPT09bnVsbCYmeT09PW4oZikmJihrPyhkKFIpLFI9LTEpOms9ITAsRShnLE0tVSkpKTooeS5zb3J0SW5kZXg9Six0KGEseSksU3x8d3x8KFM9ITAsTihDKSkpLHl9LGUudW5zdGFibGVfc2hvdWxkWWllbGQ9WixlLnVuc3RhYmxlX3dyYXBDYWxsYmFjaz1mdW5jdGlvbih5KXt2YXIgTz1tO3JldHVybiBmdW5jdGlvbigpe3ZhciBNPW07bT1PO3RyeXtyZXR1cm4geS5hcHBseSh0aGlzLGFyZ3VtZW50cyl9ZmluYWxseXttPU19fX19KShmdSk7ZHUuZXhwb3J0cz1mdTt2YXIgRGM9ZHUuZXhwb3J0czsvKioKICogQGxpY2Vuc2UgUmVhY3QKICogcmVhY3QtZG9tLnByb2R1Y3Rpb24ubWluLmpzCiAqCiAqIENvcHlyaWdodCAoYykgRmFjZWJvb2ssIEluYy4gYW5kIGl0cyBhZmZpbGlhdGVzLgogKgogKiBUaGlzIHNvdXJjZSBjb2RlIGlzIGxpY2Vuc2VkIHVuZGVyIHRoZSBNSVQgbGljZW5zZSBmb3VuZCBpbiB0aGUKICogTElDRU5TRSBmaWxlIGluIHRoZSByb290IGRpcmVjdG9yeSBvZiB0aGlzIHNvdXJjZSB0cmVlLgogKi92YXIgTWM9UCxFZT1EYztmdW5jdGlvbiB4KGUpe2Zvcih2YXIgdD0iaHR0cHM6Ly9yZWFjdGpzLm9yZy9kb2NzL2Vycm9yLWRlY29kZXIuaHRtbD9pbnZhcmlhbnQ9IitlLG49MTtuPGFyZ3VtZW50cy5sZW5ndGg7bisrKXQrPSImYXJnc1tdPSIrZW5jb2RlVVJJQ29tcG9uZW50KGFyZ3VtZW50c1tuXSk7cmV0dXJuIk1pbmlmaWVkIFJlYWN0IGVycm9yICMiK2UrIjsgdmlzaXQgIit0KyIgZm9yIHRoZSBmdWxsIG1lc3NhZ2Ugb3IgdXNlIHRoZSBub24tbWluaWZpZWQgZGV2IGVudmlyb25tZW50IGZvciBmdWxsIGVycm9ycyBhbmQgYWRkaXRpb25hbCBoZWxwZnVsIHdhcm5pbmdzLiJ9dmFyIHB1PW5ldyBTZXQsQW49e307ZnVuY3Rpb24gJHQoZSx0KXtzbihlLHQpLHNuKGUrIkNhcHR1cmUiLHQpfWZ1bmN0aW9uIHNuKGUsdCl7Zm9yKEFuW2VdPXQsZT0wO2U8dC5sZW5ndGg7ZSsrKXB1LmFkZCh0W2VdKX12YXIgSmU9ISh0eXBlb2Ygd2luZG93PiJ1Inx8dHlwZW9mIHdpbmRvdy5kb2N1bWVudD4idSJ8fHR5cGVvZiB3aW5kb3cuZG9jdW1lbnQuY3JlYXRlRWxlbWVudD4idSIpLGJsPU9iamVjdC5wcm90b3R5cGUuaGFzT3duUHJvcGVydHksRmM9L15bOkEtWl9hLXpcdTAwQzAtXHUwMEQ2XHUwMEQ4LVx1MDBGNlx1MDBGOC1cdTAyRkZcdTAzNzAtXHUwMzdEXHUwMzdGLVx1MUZGRlx1MjAwQy1cdTIwMERcdTIwNzAtXHUyMThGXHUyQzAwLVx1MkZFRlx1MzAwMS1cdUQ3RkZcdUY5MDAtXHVGRENGXHVGREYwLVx1RkZGRF1bOkEtWl9hLXpcdTAwQzAtXHUwMEQ2XHUwMEQ4LVx1MDBGNlx1MDBGOC1cdTAyRkZcdTAzNzAtXHUwMzdEXHUwMzdGLVx1MUZGRlx1MjAwQy1cdTIwMERcdTIwNzAtXHUyMThGXHUyQzAwLVx1MkZFRlx1MzAwMS1cdUQ3RkZcdUY5MDAtXHVGRENGXHVGREYwLVx1RkZGRFwtLjAtOVx1MDBCN1x1MDMwMC1cdTAzNkZcdTIwM0YtXHUyMDQwXSokLyxRbz17fSxHbz17fTtmdW5jdGlvbiAkYyhlKXtyZXR1cm4gYmwuY2FsbChHbyxlKT8hMDpibC5jYWxsKFFvLGUpPyExOkZjLnRlc3QoZSk/R29bZV09ITA6KFFvW2VdPSEwLCExKX1mdW5jdGlvbiBBYyhlLHQsbixyKXtpZihuIT09bnVsbCYmbi50eXBlPT09MClyZXR1cm4hMTtzd2l0Y2godHlwZW9mIHQpe2Nhc2UiZnVuY3Rpb24iOmNhc2Uic3ltYm9sIjpyZXR1cm4hMDtjYXNlImJvb2xlYW4iOnJldHVybiByPyExOm4hPT1udWxsPyFuLmFjY2VwdHNCb29sZWFuczooZT1lLnRvTG93ZXJDYXNlKCkuc2xpY2UoMCw1KSxlIT09ImRhdGEtIiYmZSE9PSJhcmlhLSIpO2RlZmF1bHQ6cmV0dXJuITF9fWZ1bmN0aW9uIFVjKGUsdCxuLHIpe2lmKHQ9PT1udWxsfHx0eXBlb2YgdD4idSJ8fEFjKGUsdCxuLHIpKXJldHVybiEwO2lmKHIpcmV0dXJuITE7aWYobiE9PW51bGwpc3dpdGNoKG4udHlwZSl7Y2FzZSAzOnJldHVybiF0O2Nhc2UgNDpyZXR1cm4gdD09PSExO2Nhc2UgNTpyZXR1cm4gaXNOYU4odCk7Y2FzZSA2OnJldHVybiBpc05hTih0KXx8MT50fXJldHVybiExfWZ1bmN0aW9uIHZlKGUsdCxuLHIsbCxpLG8pe3RoaXMuYWNjZXB0c0Jvb2xlYW5zPXQ9PT0yfHx0PT09M3x8dD09PTQsdGhpcy5hdHRyaWJ1dGVOYW1lPXIsdGhpcy5hdHRyaWJ1dGVOYW1lc3BhY2U9bCx0aGlzLm11c3RVc2VQcm9wZXJ0eT1uLHRoaXMucHJvcGVydHlOYW1lPWUsdGhpcy50eXBlPXQsdGhpcy5zYW5pdGl6ZVVSTD1pLHRoaXMucmVtb3ZlRW1wdHlTdHJpbmc9b312YXIgc2U9e307ImNoaWxkcmVuIGRhbmdlcm91c2x5U2V0SW5uZXJIVE1MIGRlZmF1bHRWYWx1ZSBkZWZhdWx0Q2hlY2tlZCBpbm5lckhUTUwgc3VwcHJlc3NDb250ZW50RWRpdGFibGVXYXJuaW5nIHN1cHByZXNzSHlkcmF0aW9uV2FybmluZyBzdHlsZSIuc3BsaXQoIiAiKS5mb3JFYWNoKGZ1bmN0aW9uKGUpe3NlW2VdPW5ldyB2ZShlLDAsITEsZSxudWxsLCExLCExKX0pO1tbImFjY2VwdENoYXJzZXQiLCJhY2NlcHQtY2hhcnNldCJdLFsiY2xhc3NOYW1lIiwiY2xhc3MiXSxbImh0bWxGb3IiLCJmb3IiXSxbImh0dHBFcXVpdiIsImh0dHAtZXF1aXYiXV0uZm9yRWFjaChmdW5jdGlvbihlKXt2YXIgdD1lWzBdO3NlW3RdPW5ldyB2ZSh0LDEsITEsZVsxXSxudWxsLCExLCExKX0pO1siY29udGVudEVkaXRhYmxlIiwiZHJhZ2dhYmxlIiwic3BlbGxDaGVjayIsInZhbHVlIl0uZm9yRWFjaChmdW5jdGlvbihlKXtzZVtlXT1uZXcgdmUoZSwyLCExLGUudG9Mb3dlckNhc2UoKSxudWxsLCExLCExKX0pO1siYXV0b1JldmVyc2UiLCJleHRlcm5hbFJlc291cmNlc1JlcXVpcmVkIiwiZm9jdXNhYmxlIiwicHJlc2VydmVBbHBoYSJdLmZvckVhY2goZnVuY3Rpb24oZSl7c2VbZV09bmV3IHZlKGUsMiwhMSxlLG51bGwsITEsITEpfSk7ImFsbG93RnVsbFNjcmVlbiBhc3luYyBhdXRvRm9jdXMgYXV0b1BsYXkgY29udHJvbHMgZGVmYXVsdCBkZWZlciBkaXNhYmxlZCBkaXNhYmxlUGljdHVyZUluUGljdHVyZSBkaXNhYmxlUmVtb3RlUGxheWJhY2sgZm9ybU5vVmFsaWRhdGUgaGlkZGVuIGxvb3Agbm9Nb2R1bGUgbm9WYWxpZGF0ZSBvcGVuIHBsYXlzSW5saW5lIHJlYWRPbmx5IHJlcXVpcmVkIHJldmVyc2VkIHNjb3BlZCBzZWFtbGVzcyBpdGVtU2NvcGUiLnNwbGl0KCIgIikuZm9yRWFjaChmdW5jdGlvbihlKXtzZVtlXT1uZXcgdmUoZSwzLCExLGUudG9Mb3dlckNhc2UoKSxudWxsLCExLCExKX0pO1siY2hlY2tlZCIsIm11bHRpcGxlIiwibXV0ZWQiLCJzZWxlY3RlZCJdLmZvckVhY2goZnVuY3Rpb24oZSl7c2VbZV09bmV3IHZlKGUsMywhMCxlLG51bGwsITEsITEpfSk7WyJjYXB0dXJlIiwiZG93bmxvYWQiXS5mb3JFYWNoKGZ1bmN0aW9uKGUpe3NlW2VdPW5ldyB2ZShlLDQsITEsZSxudWxsLCExLCExKX0pO1siY29scyIsInJvd3MiLCJzaXplIiwic3BhbiJdLmZvckVhY2goZnVuY3Rpb24oZSl7c2VbZV09bmV3IHZlKGUsNiwhMSxlLG51bGwsITEsITEpfSk7WyJyb3dTcGFuIiwic3RhcnQiXS5mb3JFYWNoKGZ1bmN0aW9uKGUpe3NlW2VdPW5ldyB2ZShlLDUsITEsZS50b0xvd2VyQ2FzZSgpLG51bGwsITEsITEpfSk7dmFyIEppPS9bXC06XShbYS16XSkvZztmdW5jdGlvbiBxaShlKXtyZXR1cm4gZVsxXS50b1VwcGVyQ2FzZSgpfSJhY2NlbnQtaGVpZ2h0IGFsaWdubWVudC1iYXNlbGluZSBhcmFiaWMtZm9ybSBiYXNlbGluZS1zaGlmdCBjYXAtaGVpZ2h0IGNsaXAtcGF0aCBjbGlwLXJ1bGUgY29sb3ItaW50ZXJwb2xhdGlvbiBjb2xvci1pbnRlcnBvbGF0aW9uLWZpbHRlcnMgY29sb3ItcHJvZmlsZSBjb2xvci1yZW5kZXJpbmcgZG9taW5hbnQtYmFzZWxpbmUgZW5hYmxlLWJhY2tncm91bmQgZmlsbC1vcGFjaXR5IGZpbGwtcnVsZSBmbG9vZC1jb2xvciBmbG9vZC1vcGFjaXR5IGZvbnQtZmFtaWx5IGZvbnQtc2l6ZSBmb250LXNpemUtYWRqdXN0IGZvbnQtc3RyZXRjaCBmb250LXN0eWxlIGZvbnQtdmFyaWFudCBmb250LXdlaWdodCBnbHlwaC1uYW1lIGdseXBoLW9yaWVudGF0aW9uLWhvcml6b250YWwgZ2x5cGgtb3JpZW50YXRpb24tdmVydGljYWwgaG9yaXotYWR2LXggaG9yaXotb3JpZ2luLXggaW1hZ2UtcmVuZGVyaW5nIGxldHRlci1zcGFjaW5nIGxpZ2h0aW5nLWNvbG9yIG1hcmtlci1lbmQgbWFya2VyLW1pZCBtYXJrZXItc3RhcnQgb3ZlcmxpbmUtcG9zaXRpb24gb3ZlcmxpbmUtdGhpY2tuZXNzIHBhaW50LW9yZGVyIHBhbm9zZS0xIHBvaW50ZXItZXZlbnRzIHJlbmRlcmluZy1pbnRlbnQgc2hhcGUtcmVuZGVyaW5nIHN0b3AtY29sb3Igc3RvcC1vcGFjaXR5IHN0cmlrZXRocm91Z2gtcG9zaXRpb24gc3RyaWtldGhyb3VnaC10aGlja25lc3Mgc3Ryb2tlLWRhc2hhcnJheSBzdHJva2UtZGFzaG9mZnNldCBzdHJva2UtbGluZWNhcCBzdHJva2UtbGluZWpvaW4gc3Ryb2tlLW1pdGVybGltaXQgc3Ryb2tlLW9wYWNpdHkgc3Ryb2tlLXdpZHRoIHRleHQtYW5jaG9yIHRleHQtZGVjb3JhdGlvbiB0ZXh0LXJlbmRlcmluZyB1bmRlcmxpbmUtcG9zaXRpb24gdW5kZXJsaW5lLXRoaWNrbmVzcyB1bmljb2RlLWJpZGkgdW5pY29kZS1yYW5nZSB1bml0cy1wZXItZW0gdi1hbHBoYWJldGljIHYtaGFuZ2luZyB2LWlkZW9ncmFwaGljIHYtbWF0aGVtYXRpY2FsIHZlY3Rvci1lZmZlY3QgdmVydC1hZHYteSB2ZXJ0LW9yaWdpbi14IHZlcnQtb3JpZ2luLXkgd29yZC1zcGFjaW5nIHdyaXRpbmctbW9kZSB4bWxuczp4bGluayB4LWhlaWdodCIuc3BsaXQoIiAiKS5mb3JFYWNoKGZ1bmN0aW9uKGUpe3ZhciB0PWUucmVwbGFjZShKaSxxaSk7c2VbdF09bmV3IHZlKHQsMSwhMSxlLG51bGwsITEsITEpfSk7InhsaW5rOmFjdHVhdGUgeGxpbms6YXJjcm9sZSB4bGluazpyb2xlIHhsaW5rOnNob3cgeGxpbms6dGl0bGUgeGxpbms6dHlwZSIuc3BsaXQoIiAiKS5mb3JFYWNoKGZ1bmN0aW9uKGUpe3ZhciB0PWUucmVwbGFjZShKaSxxaSk7c2VbdF09bmV3IHZlKHQsMSwhMSxlLCJodHRwOi8vd3d3LnczLm9yZy8xOTk5L3hsaW5rIiwhMSwhMSl9KTtbInhtbDpiYXNlIiwieG1sOmxhbmciLCJ4bWw6c3BhY2UiXS5mb3JFYWNoKGZ1bmN0aW9uKGUpe3ZhciB0PWUucmVwbGFjZShKaSxxaSk7c2VbdF09bmV3IHZlKHQsMSwhMSxlLCJodHRwOi8vd3d3LnczLm9yZy9YTUwvMTk5OC9uYW1lc3BhY2UiLCExLCExKX0pO1sidGFiSW5kZXgiLCJjcm9zc09yaWdpbiJdLmZvckVhY2goZnVuY3Rpb24oZSl7c2VbZV09bmV3IHZlKGUsMSwhMSxlLnRvTG93ZXJDYXNlKCksbnVsbCwhMSwhMSl9KTtzZS54bGlua0hyZWY9bmV3IHZlKCJ4bGlua0hyZWYiLDEsITEsInhsaW5rOmhyZWYiLCJodHRwOi8vd3d3LnczLm9yZy8xOTk5L3hsaW5rIiwhMCwhMSk7WyJzcmMiLCJocmVmIiwiYWN0aW9uIiwiZm9ybUFjdGlvbiJdLmZvckVhY2goZnVuY3Rpb24oZSl7c2VbZV09bmV3IHZlKGUsMSwhMSxlLnRvTG93ZXJDYXNlKCksbnVsbCwhMCwhMCl9KTtmdW5jdGlvbiBiaShlLHQsbixyKXt2YXIgbD1zZS5oYXNPd25Qcm9wZXJ0eSh0KT9zZVt0XTpudWxsOyhsIT09bnVsbD9sLnR5cGUhPT0wOnJ8fCEoMjx0Lmxlbmd0aCl8fHRbMF0hPT0ibyImJnRbMF0hPT0iTyJ8fHRbMV0hPT0ibiImJnRbMV0hPT0iTiIpJiYoVWModCxuLGwscikmJihuPW51bGwpLHJ8fGw9PT1udWxsPyRjKHQpJiYobj09PW51bGw/ZS5yZW1vdmVBdHRyaWJ1dGUodCk6ZS5zZXRBdHRyaWJ1dGUodCwiIituKSk6bC5tdXN0VXNlUHJvcGVydHk/ZVtsLnByb3BlcnR5TmFtZV09bj09PW51bGw/bC50eXBlPT09Mz8hMToiIjpuOih0PWwuYXR0cmlidXRlTmFtZSxyPWwuYXR0cmlidXRlTmFtZXNwYWNlLG49PT1udWxsP2UucmVtb3ZlQXR0cmlidXRlKHQpOihsPWwudHlwZSxuPWw9PT0zfHxsPT09NCYmbj09PSEwPyIiOiIiK24scj9lLnNldEF0dHJpYnV0ZU5TKHIsdCxuKTplLnNldEF0dHJpYnV0ZSh0LG4pKSkpfXZhciB0dD1NYy5fX1NFQ1JFVF9JTlRFUk5BTFNfRE9fTk9UX1VTRV9PUl9ZT1VfV0lMTF9CRV9GSVJFRCxjcj1TeW1ib2wuZm9yKCJyZWFjdC5lbGVtZW50IiksVnQ9U3ltYm9sLmZvcigicmVhY3QucG9ydGFsIiksSHQ9U3ltYm9sLmZvcigicmVhY3QuZnJhZ21lbnQiKSxlbz1TeW1ib2wuZm9yKCJyZWFjdC5zdHJpY3RfbW9kZSIpLGVpPVN5bWJvbC5mb3IoInJlYWN0LnByb2ZpbGVyIiksaHU9U3ltYm9sLmZvcigicmVhY3QucHJvdmlkZXIiKSxtdT1TeW1ib2wuZm9yKCJyZWFjdC5jb250ZXh0IiksdG89U3ltYm9sLmZvcigicmVhY3QuZm9yd2FyZF9yZWYiKSx0aT1TeW1ib2wuZm9yKCJyZWFjdC5zdXNwZW5zZSIpLG5pPVN5bWJvbC5mb3IoInJlYWN0LnN1c3BlbnNlX2xpc3QiKSxubz1TeW1ib2wuZm9yKCJyZWFjdC5tZW1vIikscnQ9U3ltYm9sLmZvcigicmVhY3QubGF6eSIpLHZ1PVN5bWJvbC5mb3IoInJlYWN0Lm9mZnNjcmVlbiIpLFlvPVN5bWJvbC5pdGVyYXRvcjtmdW5jdGlvbiB5bihlKXtyZXR1cm4gZT09PW51bGx8fHR5cGVvZiBlIT0ib2JqZWN0Ij9udWxsOihlPVlvJiZlW1lvXXx8ZVsiQEBpdGVyYXRvciJdLHR5cGVvZiBlPT0iZnVuY3Rpb24iP2U6bnVsbCl9dmFyIFg9T2JqZWN0LmFzc2lnbixfbDtmdW5jdGlvbiBDbihlKXtpZihfbD09PXZvaWQgMCl0cnl7dGhyb3cgRXJyb3IoKX1jYXRjaChuKXt2YXIgdD1uLnN0YWNrLnRyaW0oKS5tYXRjaCgvXG4oICooYXQgKT8pLyk7X2w9dCYmdFsxXXx8IiJ9cmV0dXJuYApgK19sK2V9dmFyIFBsPSExO2Z1bmN0aW9uIHpsKGUsdCl7aWYoIWV8fFBsKXJldHVybiIiO1BsPSEwO3ZhciBuPUVycm9yLnByZXBhcmVTdGFja1RyYWNlO0Vycm9yLnByZXBhcmVTdGFja1RyYWNlPXZvaWQgMDt0cnl7aWYodClpZih0PWZ1bmN0aW9uKCl7dGhyb3cgRXJyb3IoKX0sT2JqZWN0LmRlZmluZVByb3BlcnR5KHQucHJvdG90eXBlLCJwcm9wcyIse3NldDpmdW5jdGlvbigpe3Rocm93IEVycm9yKCl9fSksdHlwZW9mIFJlZmxlY3Q9PSJvYmplY3QiJiZSZWZsZWN0LmNvbnN0cnVjdCl7dHJ5e1JlZmxlY3QuY29uc3RydWN0KHQsW10pfWNhdGNoKGYpe3ZhciByPWZ9UmVmbGVjdC5jb25zdHJ1Y3QoZSxbXSx0KX1lbHNle3RyeXt0LmNhbGwoKX1jYXRjaChmKXtyPWZ9ZS5jYWxsKHQucHJvdG90eXBlKX1lbHNle3RyeXt0aHJvdyBFcnJvcigpfWNhdGNoKGYpe3I9Zn1lKCl9fWNhdGNoKGYpe2lmKGYmJnImJnR5cGVvZiBmLnN0YWNrPT0ic3RyaW5nIil7Zm9yKHZhciBsPWYuc3RhY2suc3BsaXQoYApgKSxpPXIuc3RhY2suc3BsaXQoYApgKSxvPWwubGVuZ3RoLTEsdT1pLmxlbmd0aC0xOzE8PW8mJjA8PXUmJmxbb10hPT1pW3VdOyl1LS07Zm9yKDsxPD1vJiYwPD11O28tLSx1LS0paWYobFtvXSE9PWlbdV0pe2lmKG8hPT0xfHx1IT09MSlkbyBpZihvLS0sdS0tLDA+dXx8bFtvXSE9PWlbdV0pe3ZhciBhPWAKYCtsW29dLnJlcGxhY2UoIiBhdCBuZXcgIiwiIGF0ICIpO3JldHVybiBlLmRpc3BsYXlOYW1lJiZhLmluY2x1ZGVzKCI8YW5vbnltb3VzPiIpJiYoYT1hLnJlcGxhY2UoIjxhbm9ueW1vdXM+IixlLmRpc3BsYXlOYW1lKSksYX13aGlsZSgxPD1vJiYwPD11KTticmVha319fWZpbmFsbHl7UGw9ITEsRXJyb3IucHJlcGFyZVN0YWNrVHJhY2U9bn1yZXR1cm4oZT1lP2UuZGlzcGxheU5hbWV8fGUubmFtZToiIik/Q24oZSk6IiJ9ZnVuY3Rpb24gQmMoZSl7c3dpdGNoKGUudGFnKXtjYXNlIDU6cmV0dXJuIENuKGUudHlwZSk7Y2FzZSAxNjpyZXR1cm4gQ24oIkxhenkiKTtjYXNlIDEzOnJldHVybiBDbigiU3VzcGVuc2UiKTtjYXNlIDE5OnJldHVybiBDbigiU3VzcGVuc2VMaXN0Iik7Y2FzZSAwOmNhc2UgMjpjYXNlIDE1OnJldHVybiBlPXpsKGUudHlwZSwhMSksZTtjYXNlIDExOnJldHVybiBlPXpsKGUudHlwZS5yZW5kZXIsITEpLGU7Y2FzZSAxOnJldHVybiBlPXpsKGUudHlwZSwhMCksZTtkZWZhdWx0OnJldHVybiIifX1mdW5jdGlvbiByaShlKXtpZihlPT1udWxsKXJldHVybiBudWxsO2lmKHR5cGVvZiBlPT0iZnVuY3Rpb24iKXJldHVybiBlLmRpc3BsYXlOYW1lfHxlLm5hbWV8fG51bGw7aWYodHlwZW9mIGU9PSJzdHJpbmciKXJldHVybiBlO3N3aXRjaChlKXtjYXNlIEh0OnJldHVybiJGcmFnbWVudCI7Y2FzZSBWdDpyZXR1cm4iUG9ydGFsIjtjYXNlIGVpOnJldHVybiJQcm9maWxlciI7Y2FzZSBlbzpyZXR1cm4iU3RyaWN0TW9kZSI7Y2FzZSB0aTpyZXR1cm4iU3VzcGVuc2UiO2Nhc2Ugbmk6cmV0dXJuIlN1c3BlbnNlTGlzdCJ9aWYodHlwZW9mIGU9PSJvYmplY3QiKXN3aXRjaChlLiQkdHlwZW9mKXtjYXNlIG11OnJldHVybihlLmRpc3BsYXlOYW1lfHwiQ29udGV4dCIpKyIuQ29uc3VtZXIiO2Nhc2UgaHU6cmV0dXJuKGUuX2NvbnRleHQuZGlzcGxheU5hbWV8fCJDb250ZXh0IikrIi5Qcm92aWRlciI7Y2FzZSB0bzp2YXIgdD1lLnJlbmRlcjtyZXR1cm4gZT1lLmRpc3BsYXlOYW1lLGV8fChlPXQuZGlzcGxheU5hbWV8fHQubmFtZXx8IiIsZT1lIT09IiI/IkZvcndhcmRSZWYoIitlKyIpIjoiRm9yd2FyZFJlZiIpLGU7Y2FzZSBubzpyZXR1cm4gdD1lLmRpc3BsYXlOYW1lfHxudWxsLHQhPT1udWxsP3Q6cmkoZS50eXBlKXx8Ik1lbW8iO2Nhc2UgcnQ6dD1lLl9wYXlsb2FkLGU9ZS5faW5pdDt0cnl7cmV0dXJuIHJpKGUodCkpfWNhdGNoe319cmV0dXJuIG51bGx9ZnVuY3Rpb24gVmMoZSl7dmFyIHQ9ZS50eXBlO3N3aXRjaChlLnRhZyl7Y2FzZSAyNDpyZXR1cm4iQ2FjaGUiO2Nhc2UgOTpyZXR1cm4odC5kaXNwbGF5TmFtZXx8IkNvbnRleHQiKSsiLkNvbnN1bWVyIjtjYXNlIDEwOnJldHVybih0Ll9jb250ZXh0LmRpc3BsYXlOYW1lfHwiQ29udGV4dCIpKyIuUHJvdmlkZXIiO2Nhc2UgMTg6cmV0dXJuIkRlaHlkcmF0ZWRGcmFnbWVudCI7Y2FzZSAxMTpyZXR1cm4gZT10LnJlbmRlcixlPWUuZGlzcGxheU5hbWV8fGUubmFtZXx8IiIsdC5kaXNwbGF5TmFtZXx8KGUhPT0iIj8iRm9yd2FyZFJlZigiK2UrIikiOiJGb3J3YXJkUmVmIik7Y2FzZSA3OnJldHVybiJGcmFnbWVudCI7Y2FzZSA1OnJldHVybiB0O2Nhc2UgNDpyZXR1cm4iUG9ydGFsIjtjYXNlIDM6cmV0dXJuIlJvb3QiO2Nhc2UgNjpyZXR1cm4iVGV4dCI7Y2FzZSAxNjpyZXR1cm4gcmkodCk7Y2FzZSA4OnJldHVybiB0PT09ZW8/IlN0cmljdE1vZGUiOiJNb2RlIjtjYXNlIDIyOnJldHVybiJPZmZzY3JlZW4iO2Nhc2UgMTI6cmV0dXJuIlByb2ZpbGVyIjtjYXNlIDIxOnJldHVybiJTY29wZSI7Y2FzZSAxMzpyZXR1cm4iU3VzcGVuc2UiO2Nhc2UgMTk6cmV0dXJuIlN1c3BlbnNlTGlzdCI7Y2FzZSAyNTpyZXR1cm4iVHJhY2luZ01hcmtlciI7Y2FzZSAxOmNhc2UgMDpjYXNlIDE3OmNhc2UgMjpjYXNlIDE0OmNhc2UgMTU6aWYodHlwZW9mIHQ9PSJmdW5jdGlvbiIpcmV0dXJuIHQuZGlzcGxheU5hbWV8fHQubmFtZXx8bnVsbDtpZih0eXBlb2YgdD09InN0cmluZyIpcmV0dXJuIHR9cmV0dXJuIG51bGx9ZnVuY3Rpb24geXQoZSl7c3dpdGNoKHR5cGVvZiBlKXtjYXNlImJvb2xlYW4iOmNhc2UibnVtYmVyIjpjYXNlInN0cmluZyI6Y2FzZSJ1bmRlZmluZWQiOnJldHVybiBlO2Nhc2Uib2JqZWN0IjpyZXR1cm4gZTtkZWZhdWx0OnJldHVybiIifX1mdW5jdGlvbiB5dShlKXt2YXIgdD1lLnR5cGU7cmV0dXJuKGU9ZS5ub2RlTmFtZSkmJmUudG9Mb3dlckNhc2UoKT09PSJpbnB1dCImJih0PT09ImNoZWNrYm94Inx8dD09PSJyYWRpbyIpfWZ1bmN0aW9uIEhjKGUpe3ZhciB0PXl1KGUpPyJjaGVja2VkIjoidmFsdWUiLG49T2JqZWN0LmdldE93blByb3BlcnR5RGVzY3JpcHRvcihlLmNvbnN0cnVjdG9yLnByb3RvdHlwZSx0KSxyPSIiK2VbdF07aWYoIWUuaGFzT3duUHJvcGVydHkodCkmJnR5cGVvZiBuPCJ1IiYmdHlwZW9mIG4uZ2V0PT0iZnVuY3Rpb24iJiZ0eXBlb2Ygbi5zZXQ9PSJmdW5jdGlvbiIpe3ZhciBsPW4uZ2V0LGk9bi5zZXQ7cmV0dXJuIE9iamVjdC5kZWZpbmVQcm9wZXJ0eShlLHQse2NvbmZpZ3VyYWJsZTohMCxnZXQ6ZnVuY3Rpb24oKXtyZXR1cm4gbC5jYWxsKHRoaXMpfSxzZXQ6ZnVuY3Rpb24obyl7cj0iIitvLGkuY2FsbCh0aGlzLG8pfX0pLE9iamVjdC5kZWZpbmVQcm9wZXJ0eShlLHQse2VudW1lcmFibGU6bi5lbnVtZXJhYmxlfSkse2dldFZhbHVlOmZ1bmN0aW9uKCl7cmV0dXJuIHJ9LHNldFZhbHVlOmZ1bmN0aW9uKG8pe3I9IiIrb30sc3RvcFRyYWNraW5nOmZ1bmN0aW9uKCl7ZS5fdmFsdWVUcmFja2VyPW51bGwsZGVsZXRlIGVbdF19fX19ZnVuY3Rpb24gZHIoZSl7ZS5fdmFsdWVUcmFja2VyfHwoZS5fdmFsdWVUcmFja2VyPUhjKGUpKX1mdW5jdGlvbiBndShlKXtpZighZSlyZXR1cm4hMTt2YXIgdD1lLl92YWx1ZVRyYWNrZXI7aWYoIXQpcmV0dXJuITA7dmFyIG49dC5nZXRWYWx1ZSgpLHI9IiI7cmV0dXJuIGUmJihyPXl1KGUpP2UuY2hlY2tlZD8idHJ1ZSI6ImZhbHNlIjplLnZhbHVlKSxlPXIsZSE9PW4/KHQuc2V0VmFsdWUoZSksITApOiExfWZ1bmN0aW9uICRyKGUpe2lmKGU9ZXx8KHR5cGVvZiBkb2N1bWVudDwidSI/ZG9jdW1lbnQ6dm9pZCAwKSx0eXBlb2YgZT4idSIpcmV0dXJuIG51bGw7dHJ5e3JldHVybiBlLmFjdGl2ZUVsZW1lbnR8fGUuYm9keX1jYXRjaHtyZXR1cm4gZS5ib2R5fX1mdW5jdGlvbiBsaShlLHQpe3ZhciBuPXQuY2hlY2tlZDtyZXR1cm4gWCh7fSx0LHtkZWZhdWx0Q2hlY2tlZDp2b2lkIDAsZGVmYXVsdFZhbHVlOnZvaWQgMCx2YWx1ZTp2b2lkIDAsY2hlY2tlZDpuPz9lLl93cmFwcGVyU3RhdGUuaW5pdGlhbENoZWNrZWR9KX1mdW5jdGlvbiBYbyhlLHQpe3ZhciBuPXQuZGVmYXVsdFZhbHVlPT1udWxsPyIiOnQuZGVmYXVsdFZhbHVlLHI9dC5jaGVja2VkIT1udWxsP3QuY2hlY2tlZDp0LmRlZmF1bHRDaGVja2VkO249eXQodC52YWx1ZSE9bnVsbD90LnZhbHVlOm4pLGUuX3dyYXBwZXJTdGF0ZT17aW5pdGlhbENoZWNrZWQ6cixpbml0aWFsVmFsdWU6bixjb250cm9sbGVkOnQudHlwZT09PSJjaGVja2JveCJ8fHQudHlwZT09PSJyYWRpbyI/dC5jaGVja2VkIT1udWxsOnQudmFsdWUhPW51bGx9fWZ1bmN0aW9uIHd1KGUsdCl7dD10LmNoZWNrZWQsdCE9bnVsbCYmYmkoZSwiY2hlY2tlZCIsdCwhMSl9ZnVuY3Rpb24gaWkoZSx0KXt3dShlLHQpO3ZhciBuPXl0KHQudmFsdWUpLHI9dC50eXBlO2lmKG4hPW51bGwpcj09PSJudW1iZXIiPyhuPT09MCYmZS52YWx1ZT09PSIifHxlLnZhbHVlIT1uKSYmKGUudmFsdWU9IiIrbik6ZS52YWx1ZSE9PSIiK24mJihlLnZhbHVlPSIiK24pO2Vsc2UgaWYocj09PSJzdWJtaXQifHxyPT09InJlc2V0Iil7ZS5yZW1vdmVBdHRyaWJ1dGUoInZhbHVlIik7cmV0dXJufXQuaGFzT3duUHJvcGVydHkoInZhbHVlIik/b2koZSx0LnR5cGUsbik6dC5oYXNPd25Qcm9wZXJ0eSgiZGVmYXVsdFZhbHVlIikmJm9pKGUsdC50eXBlLHl0KHQuZGVmYXVsdFZhbHVlKSksdC5jaGVja2VkPT1udWxsJiZ0LmRlZmF1bHRDaGVja2VkIT1udWxsJiYoZS5kZWZhdWx0Q2hlY2tlZD0hIXQuZGVmYXVsdENoZWNrZWQpfWZ1bmN0aW9uIFpvKGUsdCxuKXtpZih0Lmhhc093blByb3BlcnR5KCJ2YWx1ZSIpfHx0Lmhhc093blByb3BlcnR5KCJkZWZhdWx0VmFsdWUiKSl7dmFyIHI9dC50eXBlO2lmKCEociE9PSJzdWJtaXQiJiZyIT09InJlc2V0Inx8dC52YWx1ZSE9PXZvaWQgMCYmdC52YWx1ZSE9PW51bGwpKXJldHVybjt0PSIiK2UuX3dyYXBwZXJTdGF0ZS5pbml0aWFsVmFsdWUsbnx8dD09PWUudmFsdWV8fChlLnZhbHVlPXQpLGUuZGVmYXVsdFZhbHVlPXR9bj1lLm5hbWUsbiE9PSIiJiYoZS5uYW1lPSIiKSxlLmRlZmF1bHRDaGVja2VkPSEhZS5fd3JhcHBlclN0YXRlLmluaXRpYWxDaGVja2VkLG4hPT0iIiYmKGUubmFtZT1uKX1mdW5jdGlvbiBvaShlLHQsbil7KHQhPT0ibnVtYmVyInx8JHIoZS5vd25lckRvY3VtZW50KSE9PWUpJiYobj09bnVsbD9lLmRlZmF1bHRWYWx1ZT0iIitlLl93cmFwcGVyU3RhdGUuaW5pdGlhbFZhbHVlOmUuZGVmYXVsdFZhbHVlIT09IiIrbiYmKGUuZGVmYXVsdFZhbHVlPSIiK24pKX12YXIgX249QXJyYXkuaXNBcnJheTtmdW5jdGlvbiBlbihlLHQsbixyKXtpZihlPWUub3B0aW9ucyx0KXt0PXt9O2Zvcih2YXIgbD0wO2w8bi5sZW5ndGg7bCsrKXRbIiQiK25bbF1dPSEwO2ZvcihuPTA7bjxlLmxlbmd0aDtuKyspbD10Lmhhc093blByb3BlcnR5KCIkIitlW25dLnZhbHVlKSxlW25dLnNlbGVjdGVkIT09bCYmKGVbbl0uc2VsZWN0ZWQ9bCksbCYmciYmKGVbbl0uZGVmYXVsdFNlbGVjdGVkPSEwKX1lbHNle2ZvcihuPSIiK3l0KG4pLHQ9bnVsbCxsPTA7bDxlLmxlbmd0aDtsKyspe2lmKGVbbF0udmFsdWU9PT1uKXtlW2xdLnNlbGVjdGVkPSEwLHImJihlW2xdLmRlZmF1bHRTZWxlY3RlZD0hMCk7cmV0dXJufXQhPT1udWxsfHxlW2xdLmRpc2FibGVkfHwodD1lW2xdKX10IT09bnVsbCYmKHQuc2VsZWN0ZWQ9ITApfX1mdW5jdGlvbiBzaShlLHQpe2lmKHQuZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwhPW51bGwpdGhyb3cgRXJyb3IoeCg5MSkpO3JldHVybiBYKHt9LHQse3ZhbHVlOnZvaWQgMCxkZWZhdWx0VmFsdWU6dm9pZCAwLGNoaWxkcmVuOiIiK2UuX3dyYXBwZXJTdGF0ZS5pbml0aWFsVmFsdWV9KX1mdW5jdGlvbiBKbyhlLHQpe3ZhciBuPXQudmFsdWU7aWYobj09bnVsbCl7aWYobj10LmNoaWxkcmVuLHQ9dC5kZWZhdWx0VmFsdWUsbiE9bnVsbCl7aWYodCE9bnVsbCl0aHJvdyBFcnJvcih4KDkyKSk7aWYoX24obikpe2lmKDE8bi5sZW5ndGgpdGhyb3cgRXJyb3IoeCg5MykpO249blswXX10PW59dD09bnVsbCYmKHQ9IiIpLG49dH1lLl93cmFwcGVyU3RhdGU9e2luaXRpYWxWYWx1ZTp5dChuKX19ZnVuY3Rpb24geHUoZSx0KXt2YXIgbj15dCh0LnZhbHVlKSxyPXl0KHQuZGVmYXVsdFZhbHVlKTtuIT1udWxsJiYobj0iIituLG4hPT1lLnZhbHVlJiYoZS52YWx1ZT1uKSx0LmRlZmF1bHRWYWx1ZT09bnVsbCYmZS5kZWZhdWx0VmFsdWUhPT1uJiYoZS5kZWZhdWx0VmFsdWU9bikpLHIhPW51bGwmJihlLmRlZmF1bHRWYWx1ZT0iIityKX1mdW5jdGlvbiBxbyhlKXt2YXIgdD1lLnRleHRDb250ZW50O3Q9PT1lLl93cmFwcGVyU3RhdGUuaW5pdGlhbFZhbHVlJiZ0IT09IiImJnQhPT1udWxsJiYoZS52YWx1ZT10KX1mdW5jdGlvbiBTdShlKXtzd2l0Y2goZSl7Y2FzZSJzdmciOnJldHVybiJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyI7Y2FzZSJtYXRoIjpyZXR1cm4iaHR0cDovL3d3dy53My5vcmcvMTk5OC9NYXRoL01hdGhNTCI7ZGVmYXVsdDpyZXR1cm4iaHR0cDovL3d3dy53My5vcmcvMTk5OS94aHRtbCJ9fWZ1bmN0aW9uIHVpKGUsdCl7cmV0dXJuIGU9PW51bGx8fGU9PT0iaHR0cDovL3d3dy53My5vcmcvMTk5OS94aHRtbCI/U3UodCk6ZT09PSJodHRwOi8vd3d3LnczLm9yZy8yMDAwL3N2ZyImJnQ9PT0iZm9yZWlnbk9iamVjdCI/Imh0dHA6Ly93d3cudzMub3JnLzE5OTkveGh0bWwiOmV9dmFyIGZyLGt1PWZ1bmN0aW9uKGUpe3JldHVybiB0eXBlb2YgTVNBcHA8InUiJiZNU0FwcC5leGVjVW5zYWZlTG9jYWxGdW5jdGlvbj9mdW5jdGlvbih0LG4scixsKXtNU0FwcC5leGVjVW5zYWZlTG9jYWxGdW5jdGlvbihmdW5jdGlvbigpe3JldHVybiBlKHQsbixyLGwpfSl9OmV9KGZ1bmN0aW9uKGUsdCl7aWYoZS5uYW1lc3BhY2VVUkkhPT0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmcifHwiaW5uZXJIVE1MImluIGUpZS5pbm5lckhUTUw9dDtlbHNle2Zvcihmcj1mcnx8ZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgiZGl2IiksZnIuaW5uZXJIVE1MPSI8c3ZnPiIrdC52YWx1ZU9mKCkudG9TdHJpbmcoKSsiPC9zdmc+Iix0PWZyLmZpcnN0Q2hpbGQ7ZS5maXJzdENoaWxkOyllLnJlbW92ZUNoaWxkKGUuZmlyc3RDaGlsZCk7Zm9yKDt0LmZpcnN0Q2hpbGQ7KWUuYXBwZW5kQ2hpbGQodC5maXJzdENoaWxkKX19KTtmdW5jdGlvbiBVbihlLHQpe2lmKHQpe3ZhciBuPWUuZmlyc3RDaGlsZDtpZihuJiZuPT09ZS5sYXN0Q2hpbGQmJm4ubm9kZVR5cGU9PT0zKXtuLm5vZGVWYWx1ZT10O3JldHVybn19ZS50ZXh0Q29udGVudD10fXZhciBUbj17YW5pbWF0aW9uSXRlcmF0aW9uQ291bnQ6ITAsYXNwZWN0UmF0aW86ITAsYm9yZGVySW1hZ2VPdXRzZXQ6ITAsYm9yZGVySW1hZ2VTbGljZTohMCxib3JkZXJJbWFnZVdpZHRoOiEwLGJveEZsZXg6ITAsYm94RmxleEdyb3VwOiEwLGJveE9yZGluYWxHcm91cDohMCxjb2x1bW5Db3VudDohMCxjb2x1bW5zOiEwLGZsZXg6ITAsZmxleEdyb3c6ITAsZmxleFBvc2l0aXZlOiEwLGZsZXhTaHJpbms6ITAsZmxleE5lZ2F0aXZlOiEwLGZsZXhPcmRlcjohMCxncmlkQXJlYTohMCxncmlkUm93OiEwLGdyaWRSb3dFbmQ6ITAsZ3JpZFJvd1NwYW46ITAsZ3JpZFJvd1N0YXJ0OiEwLGdyaWRDb2x1bW46ITAsZ3JpZENvbHVtbkVuZDohMCxncmlkQ29sdW1uU3BhbjohMCxncmlkQ29sdW1uU3RhcnQ6ITAsZm9udFdlaWdodDohMCxsaW5lQ2xhbXA6ITAsbGluZUhlaWdodDohMCxvcGFjaXR5OiEwLG9yZGVyOiEwLG9ycGhhbnM6ITAsdGFiU2l6ZTohMCx3aWRvd3M6ITAsekluZGV4OiEwLHpvb206ITAsZmlsbE9wYWNpdHk6ITAsZmxvb2RPcGFjaXR5OiEwLHN0b3BPcGFjaXR5OiEwLHN0cm9rZURhc2hhcnJheTohMCxzdHJva2VEYXNob2Zmc2V0OiEwLHN0cm9rZU1pdGVybGltaXQ6ITAsc3Ryb2tlT3BhY2l0eTohMCxzdHJva2VXaWR0aDohMH0sV2M9WyJXZWJraXQiLCJtcyIsIk1veiIsIk8iXTtPYmplY3Qua2V5cyhUbikuZm9yRWFjaChmdW5jdGlvbihlKXtXYy5mb3JFYWNoKGZ1bmN0aW9uKHQpe3Q9dCtlLmNoYXJBdCgwKS50b1VwcGVyQ2FzZSgpK2Uuc3Vic3RyaW5nKDEpLFRuW3RdPVRuW2VdfSl9KTtmdW5jdGlvbiBqdShlLHQsbil7cmV0dXJuIHQ9PW51bGx8fHR5cGVvZiB0PT0iYm9vbGVhbiJ8fHQ9PT0iIj8iIjpufHx0eXBlb2YgdCE9Im51bWJlciJ8fHQ9PT0wfHxUbi5oYXNPd25Qcm9wZXJ0eShlKSYmVG5bZV0/KCIiK3QpLnRyaW0oKTp0KyJweCJ9ZnVuY3Rpb24gTnUoZSx0KXtlPWUuc3R5bGU7Zm9yKHZhciBuIGluIHQpaWYodC5oYXNPd25Qcm9wZXJ0eShuKSl7dmFyIHI9bi5pbmRleE9mKCItLSIpPT09MCxsPWp1KG4sdFtuXSxyKTtuPT09ImZsb2F0IiYmKG49ImNzc0Zsb2F0Iikscj9lLnNldFByb3BlcnR5KG4sbCk6ZVtuXT1sfX12YXIgS2M9WCh7bWVudWl0ZW06ITB9LHthcmVhOiEwLGJhc2U6ITAsYnI6ITAsY29sOiEwLGVtYmVkOiEwLGhyOiEwLGltZzohMCxpbnB1dDohMCxrZXlnZW46ITAsbGluazohMCxtZXRhOiEwLHBhcmFtOiEwLHNvdXJjZTohMCx0cmFjazohMCx3YnI6ITB9KTtmdW5jdGlvbiBhaShlLHQpe2lmKHQpe2lmKEtjW2VdJiYodC5jaGlsZHJlbiE9bnVsbHx8dC5kYW5nZXJvdXNseVNldElubmVySFRNTCE9bnVsbCkpdGhyb3cgRXJyb3IoeCgxMzcsZSkpO2lmKHQuZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwhPW51bGwpe2lmKHQuY2hpbGRyZW4hPW51bGwpdGhyb3cgRXJyb3IoeCg2MCkpO2lmKHR5cGVvZiB0LmRhbmdlcm91c2x5U2V0SW5uZXJIVE1MIT0ib2JqZWN0Inx8ISgiX19odG1sImluIHQuZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwpKXRocm93IEVycm9yKHgoNjEpKX1pZih0LnN0eWxlIT1udWxsJiZ0eXBlb2YgdC5zdHlsZSE9Im9iamVjdCIpdGhyb3cgRXJyb3IoeCg2MikpfX1mdW5jdGlvbiBjaShlLHQpe2lmKGUuaW5kZXhPZigiLSIpPT09LTEpcmV0dXJuIHR5cGVvZiB0LmlzPT0ic3RyaW5nIjtzd2l0Y2goZSl7Y2FzZSJhbm5vdGF0aW9uLXhtbCI6Y2FzZSJjb2xvci1wcm9maWxlIjpjYXNlImZvbnQtZmFjZSI6Y2FzZSJmb250LWZhY2Utc3JjIjpjYXNlImZvbnQtZmFjZS11cmkiOmNhc2UiZm9udC1mYWNlLWZvcm1hdCI6Y2FzZSJmb250LWZhY2UtbmFtZSI6Y2FzZSJtaXNzaW5nLWdseXBoIjpyZXR1cm4hMTtkZWZhdWx0OnJldHVybiEwfX12YXIgZGk9bnVsbDtmdW5jdGlvbiBybyhlKXtyZXR1cm4gZT1lLnRhcmdldHx8ZS5zcmNFbGVtZW50fHx3aW5kb3csZS5jb3JyZXNwb25kaW5nVXNlRWxlbWVudCYmKGU9ZS5jb3JyZXNwb25kaW5nVXNlRWxlbWVudCksZS5ub2RlVHlwZT09PTM/ZS5wYXJlbnROb2RlOmV9dmFyIGZpPW51bGwsdG49bnVsbCxubj1udWxsO2Z1bmN0aW9uIGJvKGUpe2lmKGU9aXIoZSkpe2lmKHR5cGVvZiBmaSE9ImZ1bmN0aW9uIil0aHJvdyBFcnJvcih4KDI4MCkpO3ZhciB0PWUuc3RhdGVOb2RlO3QmJih0PXBsKHQpLGZpKGUuc3RhdGVOb2RlLGUudHlwZSx0KSl9fWZ1bmN0aW9uIEV1KGUpe3RuP25uP25uLnB1c2goZSk6bm49W2VdOnRuPWV9ZnVuY3Rpb24gQ3UoKXtpZih0bil7dmFyIGU9dG4sdD1ubjtpZihubj10bj1udWxsLGJvKGUpLHQpZm9yKGU9MDtlPHQubGVuZ3RoO2UrKylibyh0W2VdKX19ZnVuY3Rpb24gX3UoZSx0KXtyZXR1cm4gZSh0KX1mdW5jdGlvbiBQdSgpe312YXIgVGw9ITE7ZnVuY3Rpb24genUoZSx0LG4pe2lmKFRsKXJldHVybiBlKHQsbik7VGw9ITA7dHJ5e3JldHVybiBfdShlLHQsbil9ZmluYWxseXtUbD0hMSwodG4hPT1udWxsfHxubiE9PW51bGwpJiYoUHUoKSxDdSgpKX19ZnVuY3Rpb24gQm4oZSx0KXt2YXIgbj1lLnN0YXRlTm9kZTtpZihuPT09bnVsbClyZXR1cm4gbnVsbDt2YXIgcj1wbChuKTtpZihyPT09bnVsbClyZXR1cm4gbnVsbDtuPXJbdF07ZTpzd2l0Y2godCl7Y2FzZSJvbkNsaWNrIjpjYXNlIm9uQ2xpY2tDYXB0dXJlIjpjYXNlIm9uRG91YmxlQ2xpY2siOmNhc2Uib25Eb3VibGVDbGlja0NhcHR1cmUiOmNhc2Uib25Nb3VzZURvd24iOmNhc2Uib25Nb3VzZURvd25DYXB0dXJlIjpjYXNlIm9uTW91c2VNb3ZlIjpjYXNlIm9uTW91c2VNb3ZlQ2FwdHVyZSI6Y2FzZSJvbk1vdXNlVXAiOmNhc2Uib25Nb3VzZVVwQ2FwdHVyZSI6Y2FzZSJvbk1vdXNlRW50ZXIiOihyPSFyLmRpc2FibGVkKXx8KGU9ZS50eXBlLHI9IShlPT09ImJ1dHRvbiJ8fGU9PT0iaW5wdXQifHxlPT09InNlbGVjdCJ8fGU9PT0idGV4dGFyZWEiKSksZT0hcjticmVhayBlO2RlZmF1bHQ6ZT0hMX1pZihlKXJldHVybiBudWxsO2lmKG4mJnR5cGVvZiBuIT0iZnVuY3Rpb24iKXRocm93IEVycm9yKHgoMjMxLHQsdHlwZW9mIG4pKTtyZXR1cm4gbn12YXIgcGk9ITE7aWYoSmUpdHJ5e3ZhciBnbj17fTtPYmplY3QuZGVmaW5lUHJvcGVydHkoZ24sInBhc3NpdmUiLHtnZXQ6ZnVuY3Rpb24oKXtwaT0hMH19KSx3aW5kb3cuYWRkRXZlbnRMaXN0ZW5lcigidGVzdCIsZ24sZ24pLHdpbmRvdy5yZW1vdmVFdmVudExpc3RlbmVyKCJ0ZXN0Iixnbixnbil9Y2F0Y2h7cGk9ITF9ZnVuY3Rpb24gUWMoZSx0LG4scixsLGksbyx1LGEpe3ZhciBmPUFycmF5LnByb3RvdHlwZS5zbGljZS5jYWxsKGFyZ3VtZW50cywzKTt0cnl7dC5hcHBseShuLGYpfWNhdGNoKGgpe3RoaXMub25FcnJvcihoKX19dmFyIExuPSExLEFyPW51bGwsVXI9ITEsaGk9bnVsbCxHYz17b25FcnJvcjpmdW5jdGlvbihlKXtMbj0hMCxBcj1lfX07ZnVuY3Rpb24gWWMoZSx0LG4scixsLGksbyx1LGEpe0xuPSExLEFyPW51bGwsUWMuYXBwbHkoR2MsYXJndW1lbnRzKX1mdW5jdGlvbiBYYyhlLHQsbixyLGwsaSxvLHUsYSl7aWYoWWMuYXBwbHkodGhpcyxhcmd1bWVudHMpLExuKXtpZihMbil7dmFyIGY9QXI7TG49ITEsQXI9bnVsbH1lbHNlIHRocm93IEVycm9yKHgoMTk4KSk7VXJ8fChVcj0hMCxoaT1mKX19ZnVuY3Rpb24gQXQoZSl7dmFyIHQ9ZSxuPWU7aWYoZS5hbHRlcm5hdGUpZm9yKDt0LnJldHVybjspdD10LnJldHVybjtlbHNle2U9dDtkbyB0PWUsdC5mbGFncyY0MDk4JiYobj10LnJldHVybiksZT10LnJldHVybjt3aGlsZShlKX1yZXR1cm4gdC50YWc9PT0zP246bnVsbH1mdW5jdGlvbiBUdShlKXtpZihlLnRhZz09PTEzKXt2YXIgdD1lLm1lbW9pemVkU3RhdGU7aWYodD09PW51bGwmJihlPWUuYWx0ZXJuYXRlLGUhPT1udWxsJiYodD1lLm1lbW9pemVkU3RhdGUpKSx0IT09bnVsbClyZXR1cm4gdC5kZWh5ZHJhdGVkfXJldHVybiBudWxsfWZ1bmN0aW9uIGVzKGUpe2lmKEF0KGUpIT09ZSl0aHJvdyBFcnJvcih4KDE4OCkpfWZ1bmN0aW9uIFpjKGUpe3ZhciB0PWUuYWx0ZXJuYXRlO2lmKCF0KXtpZih0PUF0KGUpLHQ9PT1udWxsKXRocm93IEVycm9yKHgoMTg4KSk7cmV0dXJuIHQhPT1lP251bGw6ZX1mb3IodmFyIG49ZSxyPXQ7Oyl7dmFyIGw9bi5yZXR1cm47aWYobD09PW51bGwpYnJlYWs7dmFyIGk9bC5hbHRlcm5hdGU7aWYoaT09PW51bGwpe2lmKHI9bC5yZXR1cm4sciE9PW51bGwpe249cjtjb250aW51ZX1icmVha31pZihsLmNoaWxkPT09aS5jaGlsZCl7Zm9yKGk9bC5jaGlsZDtpOyl7aWYoaT09PW4pcmV0dXJuIGVzKGwpLGU7aWYoaT09PXIpcmV0dXJuIGVzKGwpLHQ7aT1pLnNpYmxpbmd9dGhyb3cgRXJyb3IoeCgxODgpKX1pZihuLnJldHVybiE9PXIucmV0dXJuKW49bCxyPWk7ZWxzZXtmb3IodmFyIG89ITEsdT1sLmNoaWxkO3U7KXtpZih1PT09bil7bz0hMCxuPWwscj1pO2JyZWFrfWlmKHU9PT1yKXtvPSEwLHI9bCxuPWk7YnJlYWt9dT11LnNpYmxpbmd9aWYoIW8pe2Zvcih1PWkuY2hpbGQ7dTspe2lmKHU9PT1uKXtvPSEwLG49aSxyPWw7YnJlYWt9aWYodT09PXIpe289ITAscj1pLG49bDticmVha311PXUuc2libGluZ31pZighbyl0aHJvdyBFcnJvcih4KDE4OSkpfX1pZihuLmFsdGVybmF0ZSE9PXIpdGhyb3cgRXJyb3IoeCgxOTApKX1pZihuLnRhZyE9PTMpdGhyb3cgRXJyb3IoeCgxODgpKTtyZXR1cm4gbi5zdGF0ZU5vZGUuY3VycmVudD09PW4/ZTp0fWZ1bmN0aW9uIEx1KGUpe3JldHVybiBlPVpjKGUpLGUhPT1udWxsP1J1KGUpOm51bGx9ZnVuY3Rpb24gUnUoZSl7aWYoZS50YWc9PT01fHxlLnRhZz09PTYpcmV0dXJuIGU7Zm9yKGU9ZS5jaGlsZDtlIT09bnVsbDspe3ZhciB0PVJ1KGUpO2lmKHQhPT1udWxsKXJldHVybiB0O2U9ZS5zaWJsaW5nfXJldHVybiBudWxsfXZhciBPdT1FZS51bnN0YWJsZV9zY2hlZHVsZUNhbGxiYWNrLHRzPUVlLnVuc3RhYmxlX2NhbmNlbENhbGxiYWNrLEpjPUVlLnVuc3RhYmxlX3Nob3VsZFlpZWxkLHFjPUVlLnVuc3RhYmxlX3JlcXVlc3RQYWludCxiPUVlLnVuc3RhYmxlX25vdyxiYz1FZS51bnN0YWJsZV9nZXRDdXJyZW50UHJpb3JpdHlMZXZlbCxsbz1FZS51bnN0YWJsZV9JbW1lZGlhdGVQcmlvcml0eSxJdT1FZS51bnN0YWJsZV9Vc2VyQmxvY2tpbmdQcmlvcml0eSxCcj1FZS51bnN0YWJsZV9Ob3JtYWxQcmlvcml0eSxlZD1FZS51bnN0YWJsZV9Mb3dQcmlvcml0eSxEdT1FZS51bnN0YWJsZV9JZGxlUHJpb3JpdHksYWw9bnVsbCxXZT1udWxsO2Z1bmN0aW9uIHRkKGUpe2lmKFdlJiZ0eXBlb2YgV2Uub25Db21taXRGaWJlclJvb3Q9PSJmdW5jdGlvbiIpdHJ5e1dlLm9uQ29tbWl0RmliZXJSb290KGFsLGUsdm9pZCAwLChlLmN1cnJlbnQuZmxhZ3MmMTI4KT09PTEyOCl9Y2F0Y2h7fX12YXIgJGU9TWF0aC5jbHozMj9NYXRoLmNsejMyOmxkLG5kPU1hdGgubG9nLHJkPU1hdGguTE4yO2Z1bmN0aW9uIGxkKGUpe3JldHVybiBlPj4+PTAsZT09PTA/MzI6MzEtKG5kKGUpL3JkfDApfDB9dmFyIHByPTY0LGhyPTQxOTQzMDQ7ZnVuY3Rpb24gUG4oZSl7c3dpdGNoKGUmLWUpe2Nhc2UgMTpyZXR1cm4gMTtjYXNlIDI6cmV0dXJuIDI7Y2FzZSA0OnJldHVybiA0O2Nhc2UgODpyZXR1cm4gODtjYXNlIDE2OnJldHVybiAxNjtjYXNlIDMyOnJldHVybiAzMjtjYXNlIDY0OmNhc2UgMTI4OmNhc2UgMjU2OmNhc2UgNTEyOmNhc2UgMTAyNDpjYXNlIDIwNDg6Y2FzZSA0MDk2OmNhc2UgODE5MjpjYXNlIDE2Mzg0OmNhc2UgMzI3Njg6Y2FzZSA2NTUzNjpjYXNlIDEzMTA3MjpjYXNlIDI2MjE0NDpjYXNlIDUyNDI4ODpjYXNlIDEwNDg1NzY6Y2FzZSAyMDk3MTUyOnJldHVybiBlJjQxOTQyNDA7Y2FzZSA0MTk0MzA0OmNhc2UgODM4ODYwODpjYXNlIDE2Nzc3MjE2OmNhc2UgMzM1NTQ0MzI6Y2FzZSA2NzEwODg2NDpyZXR1cm4gZSYxMzAwMjM0MjQ7Y2FzZSAxMzQyMTc3Mjg6cmV0dXJuIDEzNDIxNzcyODtjYXNlIDI2ODQzNTQ1NjpyZXR1cm4gMjY4NDM1NDU2O2Nhc2UgNTM2ODcwOTEyOnJldHVybiA1MzY4NzA5MTI7Y2FzZSAxMDczNzQxODI0OnJldHVybiAxMDczNzQxODI0O2RlZmF1bHQ6cmV0dXJuIGV9fWZ1bmN0aW9uIFZyKGUsdCl7dmFyIG49ZS5wZW5kaW5nTGFuZXM7aWYobj09PTApcmV0dXJuIDA7dmFyIHI9MCxsPWUuc3VzcGVuZGVkTGFuZXMsaT1lLnBpbmdlZExhbmVzLG89biYyNjg0MzU0NTU7aWYobyE9PTApe3ZhciB1PW8mfmw7dSE9PTA/cj1Qbih1KTooaSY9byxpIT09MCYmKHI9UG4oaSkpKX1lbHNlIG89biZ+bCxvIT09MD9yPVBuKG8pOmkhPT0wJiYocj1QbihpKSk7aWYocj09PTApcmV0dXJuIDA7aWYodCE9PTAmJnQhPT1yJiYhKHQmbCkmJihsPXImLXIsaT10Ji10LGw+PWl8fGw9PT0xNiYmKGkmNDE5NDI0MCkhPT0wKSlyZXR1cm4gdDtpZihyJjQmJihyfD1uJjE2KSx0PWUuZW50YW5nbGVkTGFuZXMsdCE9PTApZm9yKGU9ZS5lbnRhbmdsZW1lbnRzLHQmPXI7MDx0OyluPTMxLSRlKHQpLGw9MTw8bixyfD1lW25dLHQmPX5sO3JldHVybiByfWZ1bmN0aW9uIGlkKGUsdCl7c3dpdGNoKGUpe2Nhc2UgMTpjYXNlIDI6Y2FzZSA0OnJldHVybiB0KzI1MDtjYXNlIDg6Y2FzZSAxNjpjYXNlIDMyOmNhc2UgNjQ6Y2FzZSAxMjg6Y2FzZSAyNTY6Y2FzZSA1MTI6Y2FzZSAxMDI0OmNhc2UgMjA0ODpjYXNlIDQwOTY6Y2FzZSA4MTkyOmNhc2UgMTYzODQ6Y2FzZSAzMjc2ODpjYXNlIDY1NTM2OmNhc2UgMTMxMDcyOmNhc2UgMjYyMTQ0OmNhc2UgNTI0Mjg4OmNhc2UgMTA0ODU3NjpjYXNlIDIwOTcxNTI6cmV0dXJuIHQrNWUzO2Nhc2UgNDE5NDMwNDpjYXNlIDgzODg2MDg6Y2FzZSAxNjc3NzIxNjpjYXNlIDMzNTU0NDMyOmNhc2UgNjcxMDg4NjQ6cmV0dXJuLTE7Y2FzZSAxMzQyMTc3Mjg6Y2FzZSAyNjg0MzU0NTY6Y2FzZSA1MzY4NzA5MTI6Y2FzZSAxMDczNzQxODI0OnJldHVybi0xO2RlZmF1bHQ6cmV0dXJuLTF9fWZ1bmN0aW9uIG9kKGUsdCl7Zm9yKHZhciBuPWUuc3VzcGVuZGVkTGFuZXMscj1lLnBpbmdlZExhbmVzLGw9ZS5leHBpcmF0aW9uVGltZXMsaT1lLnBlbmRpbmdMYW5lczswPGk7KXt2YXIgbz0zMS0kZShpKSx1PTE8PG8sYT1sW29dO2E9PT0tMT8oISh1Jm4pfHx1JnIpJiYobFtvXT1pZCh1LHQpKTphPD10JiYoZS5leHBpcmVkTGFuZXN8PXUpLGkmPX51fX1mdW5jdGlvbiBtaShlKXtyZXR1cm4gZT1lLnBlbmRpbmdMYW5lcyYtMTA3Mzc0MTgyNSxlIT09MD9lOmUmMTA3Mzc0MTgyND8xMDczNzQxODI0OjB9ZnVuY3Rpb24gTXUoKXt2YXIgZT1wcjtyZXR1cm4gcHI8PD0xLCEocHImNDE5NDI0MCkmJihwcj02NCksZX1mdW5jdGlvbiBMbChlKXtmb3IodmFyIHQ9W10sbj0wOzMxPm47bisrKXQucHVzaChlKTtyZXR1cm4gdH1mdW5jdGlvbiBycihlLHQsbil7ZS5wZW5kaW5nTGFuZXN8PXQsdCE9PTUzNjg3MDkxMiYmKGUuc3VzcGVuZGVkTGFuZXM9MCxlLnBpbmdlZExhbmVzPTApLGU9ZS5ldmVudFRpbWVzLHQ9MzEtJGUodCksZVt0XT1ufWZ1bmN0aW9uIHNkKGUsdCl7dmFyIG49ZS5wZW5kaW5nTGFuZXMmfnQ7ZS5wZW5kaW5nTGFuZXM9dCxlLnN1c3BlbmRlZExhbmVzPTAsZS5waW5nZWRMYW5lcz0wLGUuZXhwaXJlZExhbmVzJj10LGUubXV0YWJsZVJlYWRMYW5lcyY9dCxlLmVudGFuZ2xlZExhbmVzJj10LHQ9ZS5lbnRhbmdsZW1lbnRzO3ZhciByPWUuZXZlbnRUaW1lcztmb3IoZT1lLmV4cGlyYXRpb25UaW1lczswPG47KXt2YXIgbD0zMS0kZShuKSxpPTE8PGw7dFtsXT0wLHJbbF09LTEsZVtsXT0tMSxuJj1+aX19ZnVuY3Rpb24gaW8oZSx0KXt2YXIgbj1lLmVudGFuZ2xlZExhbmVzfD10O2ZvcihlPWUuZW50YW5nbGVtZW50cztuOyl7dmFyIHI9MzEtJGUobiksbD0xPDxyO2wmdHxlW3JdJnQmJihlW3JdfD10KSxuJj1+bH19dmFyIEI9MDtmdW5jdGlvbiBGdShlKXtyZXR1cm4gZSY9LWUsMTxlPzQ8ZT9lJjI2ODQzNTQ1NT8xNjo1MzY4NzA5MTI6NDoxfXZhciAkdSxvbyxBdSxVdSxCdSx2aT0hMSxtcj1bXSxhdD1udWxsLGN0PW51bGwsZHQ9bnVsbCxWbj1uZXcgTWFwLEhuPW5ldyBNYXAsaXQ9W10sdWQ9Im1vdXNlZG93biBtb3VzZXVwIHRvdWNoY2FuY2VsIHRvdWNoZW5kIHRvdWNoc3RhcnQgYXV4Y2xpY2sgZGJsY2xpY2sgcG9pbnRlcmNhbmNlbCBwb2ludGVyZG93biBwb2ludGVydXAgZHJhZ2VuZCBkcmFnc3RhcnQgZHJvcCBjb21wb3NpdGlvbmVuZCBjb21wb3NpdGlvbnN0YXJ0IGtleWRvd24ga2V5cHJlc3Mga2V5dXAgaW5wdXQgdGV4dElucHV0IGNvcHkgY3V0IHBhc3RlIGNsaWNrIGNoYW5nZSBjb250ZXh0bWVudSByZXNldCBzdWJtaXQiLnNwbGl0KCIgIik7ZnVuY3Rpb24gbnMoZSx0KXtzd2l0Y2goZSl7Y2FzZSJmb2N1c2luIjpjYXNlImZvY3Vzb3V0IjphdD1udWxsO2JyZWFrO2Nhc2UiZHJhZ2VudGVyIjpjYXNlImRyYWdsZWF2ZSI6Y3Q9bnVsbDticmVhaztjYXNlIm1vdXNlb3ZlciI6Y2FzZSJtb3VzZW91dCI6ZHQ9bnVsbDticmVhaztjYXNlInBvaW50ZXJvdmVyIjpjYXNlInBvaW50ZXJvdXQiOlZuLmRlbGV0ZSh0LnBvaW50ZXJJZCk7YnJlYWs7Y2FzZSJnb3Rwb2ludGVyY2FwdHVyZSI6Y2FzZSJsb3N0cG9pbnRlcmNhcHR1cmUiOkhuLmRlbGV0ZSh0LnBvaW50ZXJJZCl9fWZ1bmN0aW9uIHduKGUsdCxuLHIsbCxpKXtyZXR1cm4gZT09PW51bGx8fGUubmF0aXZlRXZlbnQhPT1pPyhlPXtibG9ja2VkT246dCxkb21FdmVudE5hbWU6bixldmVudFN5c3RlbUZsYWdzOnIsbmF0aXZlRXZlbnQ6aSx0YXJnZXRDb250YWluZXJzOltsXX0sdCE9PW51bGwmJih0PWlyKHQpLHQhPT1udWxsJiZvbyh0KSksZSk6KGUuZXZlbnRTeXN0ZW1GbGFnc3w9cix0PWUudGFyZ2V0Q29udGFpbmVycyxsIT09bnVsbCYmdC5pbmRleE9mKGwpPT09LTEmJnQucHVzaChsKSxlKX1mdW5jdGlvbiBhZChlLHQsbixyLGwpe3N3aXRjaCh0KXtjYXNlImZvY3VzaW4iOnJldHVybiBhdD13bihhdCxlLHQsbixyLGwpLCEwO2Nhc2UiZHJhZ2VudGVyIjpyZXR1cm4gY3Q9d24oY3QsZSx0LG4scixsKSwhMDtjYXNlIm1vdXNlb3ZlciI6cmV0dXJuIGR0PXduKGR0LGUsdCxuLHIsbCksITA7Y2FzZSJwb2ludGVyb3ZlciI6dmFyIGk9bC5wb2ludGVySWQ7cmV0dXJuIFZuLnNldChpLHduKFZuLmdldChpKXx8bnVsbCxlLHQsbixyLGwpKSwhMDtjYXNlImdvdHBvaW50ZXJjYXB0dXJlIjpyZXR1cm4gaT1sLnBvaW50ZXJJZCxIbi5zZXQoaSx3bihIbi5nZXQoaSl8fG51bGwsZSx0LG4scixsKSksITB9cmV0dXJuITF9ZnVuY3Rpb24gVnUoZSl7dmFyIHQ9UHQoZS50YXJnZXQpO2lmKHQhPT1udWxsKXt2YXIgbj1BdCh0KTtpZihuIT09bnVsbCl7aWYodD1uLnRhZyx0PT09MTMpe2lmKHQ9VHUobiksdCE9PW51bGwpe2UuYmxvY2tlZE9uPXQsQnUoZS5wcmlvcml0eSxmdW5jdGlvbigpe0F1KG4pfSk7cmV0dXJufX1lbHNlIGlmKHQ9PT0zJiZuLnN0YXRlTm9kZS5jdXJyZW50Lm1lbW9pemVkU3RhdGUuaXNEZWh5ZHJhdGVkKXtlLmJsb2NrZWRPbj1uLnRhZz09PTM/bi5zdGF0ZU5vZGUuY29udGFpbmVySW5mbzpudWxsO3JldHVybn19fWUuYmxvY2tlZE9uPW51bGx9ZnVuY3Rpb24gUHIoZSl7aWYoZS5ibG9ja2VkT24hPT1udWxsKXJldHVybiExO2Zvcih2YXIgdD1lLnRhcmdldENvbnRhaW5lcnM7MDx0Lmxlbmd0aDspe3ZhciBuPXlpKGUuZG9tRXZlbnROYW1lLGUuZXZlbnRTeXN0ZW1GbGFncyx0WzBdLGUubmF0aXZlRXZlbnQpO2lmKG49PT1udWxsKXtuPWUubmF0aXZlRXZlbnQ7dmFyIHI9bmV3IG4uY29uc3RydWN0b3Iobi50eXBlLG4pO2RpPXIsbi50YXJnZXQuZGlzcGF0Y2hFdmVudChyKSxkaT1udWxsfWVsc2UgcmV0dXJuIHQ9aXIobiksdCE9PW51bGwmJm9vKHQpLGUuYmxvY2tlZE9uPW4sITE7dC5zaGlmdCgpfXJldHVybiEwfWZ1bmN0aW9uIHJzKGUsdCxuKXtQcihlKSYmbi5kZWxldGUodCl9ZnVuY3Rpb24gY2QoKXt2aT0hMSxhdCE9PW51bGwmJlByKGF0KSYmKGF0PW51bGwpLGN0IT09bnVsbCYmUHIoY3QpJiYoY3Q9bnVsbCksZHQhPT1udWxsJiZQcihkdCkmJihkdD1udWxsKSxWbi5mb3JFYWNoKHJzKSxIbi5mb3JFYWNoKHJzKX1mdW5jdGlvbiB4bihlLHQpe2UuYmxvY2tlZE9uPT09dCYmKGUuYmxvY2tlZE9uPW51bGwsdml8fCh2aT0hMCxFZS51bnN0YWJsZV9zY2hlZHVsZUNhbGxiYWNrKEVlLnVuc3RhYmxlX05vcm1hbFByaW9yaXR5LGNkKSkpfWZ1bmN0aW9uIFduKGUpe2Z1bmN0aW9uIHQobCl7cmV0dXJuIHhuKGwsZSl9aWYoMDxtci5sZW5ndGgpe3huKG1yWzBdLGUpO2Zvcih2YXIgbj0xO248bXIubGVuZ3RoO24rKyl7dmFyIHI9bXJbbl07ci5ibG9ja2VkT249PT1lJiYoci5ibG9ja2VkT249bnVsbCl9fWZvcihhdCE9PW51bGwmJnhuKGF0LGUpLGN0IT09bnVsbCYmeG4oY3QsZSksZHQhPT1udWxsJiZ4bihkdCxlKSxWbi5mb3JFYWNoKHQpLEhuLmZvckVhY2godCksbj0wO248aXQubGVuZ3RoO24rKylyPWl0W25dLHIuYmxvY2tlZE9uPT09ZSYmKHIuYmxvY2tlZE9uPW51bGwpO2Zvcig7MDxpdC5sZW5ndGgmJihuPWl0WzBdLG4uYmxvY2tlZE9uPT09bnVsbCk7KVZ1KG4pLG4uYmxvY2tlZE9uPT09bnVsbCYmaXQuc2hpZnQoKX12YXIgcm49dHQuUmVhY3RDdXJyZW50QmF0Y2hDb25maWcsSHI9ITA7ZnVuY3Rpb24gZGQoZSx0LG4scil7dmFyIGw9QixpPXJuLnRyYW5zaXRpb247cm4udHJhbnNpdGlvbj1udWxsO3RyeXtCPTEsc28oZSx0LG4scil9ZmluYWxseXtCPWwscm4udHJhbnNpdGlvbj1pfX1mdW5jdGlvbiBmZChlLHQsbixyKXt2YXIgbD1CLGk9cm4udHJhbnNpdGlvbjtybi50cmFuc2l0aW9uPW51bGw7dHJ5e0I9NCxzbyhlLHQsbixyKX1maW5hbGx5e0I9bCxybi50cmFuc2l0aW9uPWl9fWZ1bmN0aW9uIHNvKGUsdCxuLHIpe2lmKEhyKXt2YXIgbD15aShlLHQsbixyKTtpZihsPT09bnVsbClCbChlLHQscixXcixuKSxucyhlLHIpO2Vsc2UgaWYoYWQobCxlLHQsbixyKSlyLnN0b3BQcm9wYWdhdGlvbigpO2Vsc2UgaWYobnMoZSxyKSx0JjQmJi0xPHVkLmluZGV4T2YoZSkpe2Zvcig7bCE9PW51bGw7KXt2YXIgaT1pcihsKTtpZihpIT09bnVsbCYmJHUoaSksaT15aShlLHQsbixyKSxpPT09bnVsbCYmQmwoZSx0LHIsV3IsbiksaT09PWwpYnJlYWs7bD1pfWwhPT1udWxsJiZyLnN0b3BQcm9wYWdhdGlvbigpfWVsc2UgQmwoZSx0LHIsbnVsbCxuKX19dmFyIFdyPW51bGw7ZnVuY3Rpb24geWkoZSx0LG4scil7aWYoV3I9bnVsbCxlPXJvKHIpLGU9UHQoZSksZSE9PW51bGwpaWYodD1BdChlKSx0PT09bnVsbCllPW51bGw7ZWxzZSBpZihuPXQudGFnLG49PT0xMyl7aWYoZT1UdSh0KSxlIT09bnVsbClyZXR1cm4gZTtlPW51bGx9ZWxzZSBpZihuPT09Myl7aWYodC5zdGF0ZU5vZGUuY3VycmVudC5tZW1vaXplZFN0YXRlLmlzRGVoeWRyYXRlZClyZXR1cm4gdC50YWc9PT0zP3Quc3RhdGVOb2RlLmNvbnRhaW5lckluZm86bnVsbDtlPW51bGx9ZWxzZSB0IT09ZSYmKGU9bnVsbCk7cmV0dXJuIFdyPWUsbnVsbH1mdW5jdGlvbiBIdShlKXtzd2l0Y2goZSl7Y2FzZSJjYW5jZWwiOmNhc2UiY2xpY2siOmNhc2UiY2xvc2UiOmNhc2UiY29udGV4dG1lbnUiOmNhc2UiY29weSI6Y2FzZSJjdXQiOmNhc2UiYXV4Y2xpY2siOmNhc2UiZGJsY2xpY2siOmNhc2UiZHJhZ2VuZCI6Y2FzZSJkcmFnc3RhcnQiOmNhc2UiZHJvcCI6Y2FzZSJmb2N1c2luIjpjYXNlImZvY3Vzb3V0IjpjYXNlImlucHV0IjpjYXNlImludmFsaWQiOmNhc2Uia2V5ZG93biI6Y2FzZSJrZXlwcmVzcyI6Y2FzZSJrZXl1cCI6Y2FzZSJtb3VzZWRvd24iOmNhc2UibW91c2V1cCI6Y2FzZSJwYXN0ZSI6Y2FzZSJwYXVzZSI6Y2FzZSJwbGF5IjpjYXNlInBvaW50ZXJjYW5jZWwiOmNhc2UicG9pbnRlcmRvd24iOmNhc2UicG9pbnRlcnVwIjpjYXNlInJhdGVjaGFuZ2UiOmNhc2UicmVzZXQiOmNhc2UicmVzaXplIjpjYXNlInNlZWtlZCI6Y2FzZSJzdWJtaXQiOmNhc2UidG91Y2hjYW5jZWwiOmNhc2UidG91Y2hlbmQiOmNhc2UidG91Y2hzdGFydCI6Y2FzZSJ2b2x1bWVjaGFuZ2UiOmNhc2UiY2hhbmdlIjpjYXNlInNlbGVjdGlvbmNoYW5nZSI6Y2FzZSJ0ZXh0SW5wdXQiOmNhc2UiY29tcG9zaXRpb25zdGFydCI6Y2FzZSJjb21wb3NpdGlvbmVuZCI6Y2FzZSJjb21wb3NpdGlvbnVwZGF0ZSI6Y2FzZSJiZWZvcmVibHVyIjpjYXNlImFmdGVyYmx1ciI6Y2FzZSJiZWZvcmVpbnB1dCI6Y2FzZSJibHVyIjpjYXNlImZ1bGxzY3JlZW5jaGFuZ2UiOmNhc2UiZm9jdXMiOmNhc2UiaGFzaGNoYW5nZSI6Y2FzZSJwb3BzdGF0ZSI6Y2FzZSJzZWxlY3QiOmNhc2Uic2VsZWN0c3RhcnQiOnJldHVybiAxO2Nhc2UiZHJhZyI6Y2FzZSJkcmFnZW50ZXIiOmNhc2UiZHJhZ2V4aXQiOmNhc2UiZHJhZ2xlYXZlIjpjYXNlImRyYWdvdmVyIjpjYXNlIm1vdXNlbW92ZSI6Y2FzZSJtb3VzZW91dCI6Y2FzZSJtb3VzZW92ZXIiOmNhc2UicG9pbnRlcm1vdmUiOmNhc2UicG9pbnRlcm91dCI6Y2FzZSJwb2ludGVyb3ZlciI6Y2FzZSJzY3JvbGwiOmNhc2UidG9nZ2xlIjpjYXNlInRvdWNobW92ZSI6Y2FzZSJ3aGVlbCI6Y2FzZSJtb3VzZWVudGVyIjpjYXNlIm1vdXNlbGVhdmUiOmNhc2UicG9pbnRlcmVudGVyIjpjYXNlInBvaW50ZXJsZWF2ZSI6cmV0dXJuIDQ7Y2FzZSJtZXNzYWdlIjpzd2l0Y2goYmMoKSl7Y2FzZSBsbzpyZXR1cm4gMTtjYXNlIEl1OnJldHVybiA0O2Nhc2UgQnI6Y2FzZSBlZDpyZXR1cm4gMTY7Y2FzZSBEdTpyZXR1cm4gNTM2ODcwOTEyO2RlZmF1bHQ6cmV0dXJuIDE2fWRlZmF1bHQ6cmV0dXJuIDE2fX12YXIgc3Q9bnVsbCx1bz1udWxsLHpyPW51bGw7ZnVuY3Rpb24gV3UoKXtpZih6cilyZXR1cm4genI7dmFyIGUsdD11byxuPXQubGVuZ3RoLHIsbD0idmFsdWUiaW4gc3Q/c3QudmFsdWU6c3QudGV4dENvbnRlbnQsaT1sLmxlbmd0aDtmb3IoZT0wO2U8biYmdFtlXT09PWxbZV07ZSsrKTt2YXIgbz1uLWU7Zm9yKHI9MTtyPD1vJiZ0W24tcl09PT1sW2ktcl07cisrKTtyZXR1cm4genI9bC5zbGljZShlLDE8cj8xLXI6dm9pZCAwKX1mdW5jdGlvbiBUcihlKXt2YXIgdD1lLmtleUNvZGU7cmV0dXJuImNoYXJDb2RlImluIGU/KGU9ZS5jaGFyQ29kZSxlPT09MCYmdD09PTEzJiYoZT0xMykpOmU9dCxlPT09MTAmJihlPTEzKSwzMjw9ZXx8ZT09PTEzP2U6MH1mdW5jdGlvbiB2cigpe3JldHVybiEwfWZ1bmN0aW9uIGxzKCl7cmV0dXJuITF9ZnVuY3Rpb24gX2UoZSl7ZnVuY3Rpb24gdChuLHIsbCxpLG8pe3RoaXMuX3JlYWN0TmFtZT1uLHRoaXMuX3RhcmdldEluc3Q9bCx0aGlzLnR5cGU9cix0aGlzLm5hdGl2ZUV2ZW50PWksdGhpcy50YXJnZXQ9byx0aGlzLmN1cnJlbnRUYXJnZXQ9bnVsbDtmb3IodmFyIHUgaW4gZSllLmhhc093blByb3BlcnR5KHUpJiYobj1lW3VdLHRoaXNbdV09bj9uKGkpOmlbdV0pO3JldHVybiB0aGlzLmlzRGVmYXVsdFByZXZlbnRlZD0oaS5kZWZhdWx0UHJldmVudGVkIT1udWxsP2kuZGVmYXVsdFByZXZlbnRlZDppLnJldHVyblZhbHVlPT09ITEpP3ZyOmxzLHRoaXMuaXNQcm9wYWdhdGlvblN0b3BwZWQ9bHMsdGhpc31yZXR1cm4gWCh0LnByb3RvdHlwZSx7cHJldmVudERlZmF1bHQ6ZnVuY3Rpb24oKXt0aGlzLmRlZmF1bHRQcmV2ZW50ZWQ9ITA7dmFyIG49dGhpcy5uYXRpdmVFdmVudDtuJiYobi5wcmV2ZW50RGVmYXVsdD9uLnByZXZlbnREZWZhdWx0KCk6dHlwZW9mIG4ucmV0dXJuVmFsdWUhPSJ1bmtub3duIiYmKG4ucmV0dXJuVmFsdWU9ITEpLHRoaXMuaXNEZWZhdWx0UHJldmVudGVkPXZyKX0sc3RvcFByb3BhZ2F0aW9uOmZ1bmN0aW9uKCl7dmFyIG49dGhpcy5uYXRpdmVFdmVudDtuJiYobi5zdG9wUHJvcGFnYXRpb24/bi5zdG9wUHJvcGFnYXRpb24oKTp0eXBlb2Ygbi5jYW5jZWxCdWJibGUhPSJ1bmtub3duIiYmKG4uY2FuY2VsQnViYmxlPSEwKSx0aGlzLmlzUHJvcGFnYXRpb25TdG9wcGVkPXZyKX0scGVyc2lzdDpmdW5jdGlvbigpe30saXNQZXJzaXN0ZW50OnZyfSksdH12YXIgbW49e2V2ZW50UGhhc2U6MCxidWJibGVzOjAsY2FuY2VsYWJsZTowLHRpbWVTdGFtcDpmdW5jdGlvbihlKXtyZXR1cm4gZS50aW1lU3RhbXB8fERhdGUubm93KCl9LGRlZmF1bHRQcmV2ZW50ZWQ6MCxpc1RydXN0ZWQ6MH0sYW89X2UobW4pLGxyPVgoe30sbW4se3ZpZXc6MCxkZXRhaWw6MH0pLHBkPV9lKGxyKSxSbCxPbCxTbixjbD1YKHt9LGxyLHtzY3JlZW5YOjAsc2NyZWVuWTowLGNsaWVudFg6MCxjbGllbnRZOjAscGFnZVg6MCxwYWdlWTowLGN0cmxLZXk6MCxzaGlmdEtleTowLGFsdEtleTowLG1ldGFLZXk6MCxnZXRNb2RpZmllclN0YXRlOmNvLGJ1dHRvbjowLGJ1dHRvbnM6MCxyZWxhdGVkVGFyZ2V0OmZ1bmN0aW9uKGUpe3JldHVybiBlLnJlbGF0ZWRUYXJnZXQ9PT12b2lkIDA/ZS5mcm9tRWxlbWVudD09PWUuc3JjRWxlbWVudD9lLnRvRWxlbWVudDplLmZyb21FbGVtZW50OmUucmVsYXRlZFRhcmdldH0sbW92ZW1lbnRYOmZ1bmN0aW9uKGUpe3JldHVybiJtb3ZlbWVudFgiaW4gZT9lLm1vdmVtZW50WDooZSE9PVNuJiYoU24mJmUudHlwZT09PSJtb3VzZW1vdmUiPyhSbD1lLnNjcmVlblgtU24uc2NyZWVuWCxPbD1lLnNjcmVlblktU24uc2NyZWVuWSk6T2w9Umw9MCxTbj1lKSxSbCl9LG1vdmVtZW50WTpmdW5jdGlvbihlKXtyZXR1cm4ibW92ZW1lbnRZImluIGU/ZS5tb3ZlbWVudFk6T2x9fSksaXM9X2UoY2wpLGhkPVgoe30sY2wse2RhdGFUcmFuc2ZlcjowfSksbWQ9X2UoaGQpLHZkPVgoe30sbHIse3JlbGF0ZWRUYXJnZXQ6MH0pLElsPV9lKHZkKSx5ZD1YKHt9LG1uLHthbmltYXRpb25OYW1lOjAsZWxhcHNlZFRpbWU6MCxwc2V1ZG9FbGVtZW50OjB9KSxnZD1fZSh5ZCksd2Q9WCh7fSxtbix7Y2xpcGJvYXJkRGF0YTpmdW5jdGlvbihlKXtyZXR1cm4iY2xpcGJvYXJkRGF0YSJpbiBlP2UuY2xpcGJvYXJkRGF0YTp3aW5kb3cuY2xpcGJvYXJkRGF0YX19KSx4ZD1fZSh3ZCksU2Q9WCh7fSxtbix7ZGF0YTowfSksb3M9X2UoU2QpLGtkPXtFc2M6IkVzY2FwZSIsU3BhY2ViYXI6IiAiLExlZnQ6IkFycm93TGVmdCIsVXA6IkFycm93VXAiLFJpZ2h0OiJBcnJvd1JpZ2h0IixEb3duOiJBcnJvd0Rvd24iLERlbDoiRGVsZXRlIixXaW46Ik9TIixNZW51OiJDb250ZXh0TWVudSIsQXBwczoiQ29udGV4dE1lbnUiLFNjcm9sbDoiU2Nyb2xsTG9jayIsTW96UHJpbnRhYmxlS2V5OiJVbmlkZW50aWZpZWQifSxqZD17ODoiQmFja3NwYWNlIiw5OiJUYWIiLDEyOiJDbGVhciIsMTM6IkVudGVyIiwxNjoiU2hpZnQiLDE3OiJDb250cm9sIiwxODoiQWx0IiwxOToiUGF1c2UiLDIwOiJDYXBzTG9jayIsMjc6IkVzY2FwZSIsMzI6IiAiLDMzOiJQYWdlVXAiLDM0OiJQYWdlRG93biIsMzU6IkVuZCIsMzY6IkhvbWUiLDM3OiJBcnJvd0xlZnQiLDM4OiJBcnJvd1VwIiwzOToiQXJyb3dSaWdodCIsNDA6IkFycm93RG93biIsNDU6Ikluc2VydCIsNDY6IkRlbGV0ZSIsMTEyOiJGMSIsMTEzOiJGMiIsMTE0OiJGMyIsMTE1OiJGNCIsMTE2OiJGNSIsMTE3OiJGNiIsMTE4OiJGNyIsMTE5OiJGOCIsMTIwOiJGOSIsMTIxOiJGMTAiLDEyMjoiRjExIiwxMjM6IkYxMiIsMTQ0OiJOdW1Mb2NrIiwxNDU6IlNjcm9sbExvY2siLDIyNDoiTWV0YSJ9LE5kPXtBbHQ6ImFsdEtleSIsQ29udHJvbDoiY3RybEtleSIsTWV0YToibWV0YUtleSIsU2hpZnQ6InNoaWZ0S2V5In07ZnVuY3Rpb24gRWQoZSl7dmFyIHQ9dGhpcy5uYXRpdmVFdmVudDtyZXR1cm4gdC5nZXRNb2RpZmllclN0YXRlP3QuZ2V0TW9kaWZpZXJTdGF0ZShlKTooZT1OZFtlXSk/ISF0W2VdOiExfWZ1bmN0aW9uIGNvKCl7cmV0dXJuIEVkfXZhciBDZD1YKHt9LGxyLHtrZXk6ZnVuY3Rpb24oZSl7aWYoZS5rZXkpe3ZhciB0PWtkW2Uua2V5XXx8ZS5rZXk7aWYodCE9PSJVbmlkZW50aWZpZWQiKXJldHVybiB0fXJldHVybiBlLnR5cGU9PT0ia2V5cHJlc3MiPyhlPVRyKGUpLGU9PT0xMz8iRW50ZXIiOlN0cmluZy5mcm9tQ2hhckNvZGUoZSkpOmUudHlwZT09PSJrZXlkb3duInx8ZS50eXBlPT09ImtleXVwIj9qZFtlLmtleUNvZGVdfHwiVW5pZGVudGlmaWVkIjoiIn0sY29kZTowLGxvY2F0aW9uOjAsY3RybEtleTowLHNoaWZ0S2V5OjAsYWx0S2V5OjAsbWV0YUtleTowLHJlcGVhdDowLGxvY2FsZTowLGdldE1vZGlmaWVyU3RhdGU6Y28sY2hhckNvZGU6ZnVuY3Rpb24oZSl7cmV0dXJuIGUudHlwZT09PSJrZXlwcmVzcyI/VHIoZSk6MH0sa2V5Q29kZTpmdW5jdGlvbihlKXtyZXR1cm4gZS50eXBlPT09ImtleWRvd24ifHxlLnR5cGU9PT0ia2V5dXAiP2Uua2V5Q29kZTowfSx3aGljaDpmdW5jdGlvbihlKXtyZXR1cm4gZS50eXBlPT09ImtleXByZXNzIj9UcihlKTplLnR5cGU9PT0ia2V5ZG93biJ8fGUudHlwZT09PSJrZXl1cCI/ZS5rZXlDb2RlOjB9fSksX2Q9X2UoQ2QpLFBkPVgoe30sY2wse3BvaW50ZXJJZDowLHdpZHRoOjAsaGVpZ2h0OjAscHJlc3N1cmU6MCx0YW5nZW50aWFsUHJlc3N1cmU6MCx0aWx0WDowLHRpbHRZOjAsdHdpc3Q6MCxwb2ludGVyVHlwZTowLGlzUHJpbWFyeTowfSksc3M9X2UoUGQpLHpkPVgoe30sbHIse3RvdWNoZXM6MCx0YXJnZXRUb3VjaGVzOjAsY2hhbmdlZFRvdWNoZXM6MCxhbHRLZXk6MCxtZXRhS2V5OjAsY3RybEtleTowLHNoaWZ0S2V5OjAsZ2V0TW9kaWZpZXJTdGF0ZTpjb30pLFRkPV9lKHpkKSxMZD1YKHt9LG1uLHtwcm9wZXJ0eU5hbWU6MCxlbGFwc2VkVGltZTowLHBzZXVkb0VsZW1lbnQ6MH0pLFJkPV9lKExkKSxPZD1YKHt9LGNsLHtkZWx0YVg6ZnVuY3Rpb24oZSl7cmV0dXJuImRlbHRhWCJpbiBlP2UuZGVsdGFYOiJ3aGVlbERlbHRhWCJpbiBlPy1lLndoZWVsRGVsdGFYOjB9LGRlbHRhWTpmdW5jdGlvbihlKXtyZXR1cm4iZGVsdGFZImluIGU/ZS5kZWx0YVk6IndoZWVsRGVsdGFZImluIGU/LWUud2hlZWxEZWx0YVk6IndoZWVsRGVsdGEiaW4gZT8tZS53aGVlbERlbHRhOjB9LGRlbHRhWjowLGRlbHRhTW9kZTowfSksSWQ9X2UoT2QpLERkPVs5LDEzLDI3LDMyXSxmbz1KZSYmIkNvbXBvc2l0aW9uRXZlbnQiaW4gd2luZG93LFJuPW51bGw7SmUmJiJkb2N1bWVudE1vZGUiaW4gZG9jdW1lbnQmJihSbj1kb2N1bWVudC5kb2N1bWVudE1vZGUpO3ZhciBNZD1KZSYmIlRleHRFdmVudCJpbiB3aW5kb3cmJiFSbixLdT1KZSYmKCFmb3x8Um4mJjg8Um4mJjExPj1SbiksdXM9IiAiLGFzPSExO2Z1bmN0aW9uIFF1KGUsdCl7c3dpdGNoKGUpe2Nhc2Uia2V5dXAiOnJldHVybiBEZC5pbmRleE9mKHQua2V5Q29kZSkhPT0tMTtjYXNlImtleWRvd24iOnJldHVybiB0LmtleUNvZGUhPT0yMjk7Y2FzZSJrZXlwcmVzcyI6Y2FzZSJtb3VzZWRvd24iOmNhc2UiZm9jdXNvdXQiOnJldHVybiEwO2RlZmF1bHQ6cmV0dXJuITF9fWZ1bmN0aW9uIEd1KGUpe3JldHVybiBlPWUuZGV0YWlsLHR5cGVvZiBlPT0ib2JqZWN0IiYmImRhdGEiaW4gZT9lLmRhdGE6bnVsbH12YXIgV3Q9ITE7ZnVuY3Rpb24gRmQoZSx0KXtzd2l0Y2goZSl7Y2FzZSJjb21wb3NpdGlvbmVuZCI6cmV0dXJuIEd1KHQpO2Nhc2Uia2V5cHJlc3MiOnJldHVybiB0LndoaWNoIT09MzI/bnVsbDooYXM9ITAsdXMpO2Nhc2UidGV4dElucHV0IjpyZXR1cm4gZT10LmRhdGEsZT09PXVzJiZhcz9udWxsOmU7ZGVmYXVsdDpyZXR1cm4gbnVsbH19ZnVuY3Rpb24gJGQoZSx0KXtpZihXdClyZXR1cm4gZT09PSJjb21wb3NpdGlvbmVuZCJ8fCFmbyYmUXUoZSx0KT8oZT1XdSgpLHpyPXVvPXN0PW51bGwsV3Q9ITEsZSk6bnVsbDtzd2l0Y2goZSl7Y2FzZSJwYXN0ZSI6cmV0dXJuIG51bGw7Y2FzZSJrZXlwcmVzcyI6aWYoISh0LmN0cmxLZXl8fHQuYWx0S2V5fHx0Lm1ldGFLZXkpfHx0LmN0cmxLZXkmJnQuYWx0S2V5KXtpZih0LmNoYXImJjE8dC5jaGFyLmxlbmd0aClyZXR1cm4gdC5jaGFyO2lmKHQud2hpY2gpcmV0dXJuIFN0cmluZy5mcm9tQ2hhckNvZGUodC53aGljaCl9cmV0dXJuIG51bGw7Y2FzZSJjb21wb3NpdGlvbmVuZCI6cmV0dXJuIEt1JiZ0LmxvY2FsZSE9PSJrbyI/bnVsbDp0LmRhdGE7ZGVmYXVsdDpyZXR1cm4gbnVsbH19dmFyIEFkPXtjb2xvcjohMCxkYXRlOiEwLGRhdGV0aW1lOiEwLCJkYXRldGltZS1sb2NhbCI6ITAsZW1haWw6ITAsbW9udGg6ITAsbnVtYmVyOiEwLHBhc3N3b3JkOiEwLHJhbmdlOiEwLHNlYXJjaDohMCx0ZWw6ITAsdGV4dDohMCx0aW1lOiEwLHVybDohMCx3ZWVrOiEwfTtmdW5jdGlvbiBjcyhlKXt2YXIgdD1lJiZlLm5vZGVOYW1lJiZlLm5vZGVOYW1lLnRvTG93ZXJDYXNlKCk7cmV0dXJuIHQ9PT0iaW5wdXQiPyEhQWRbZS50eXBlXTp0PT09InRleHRhcmVhIn1mdW5jdGlvbiBZdShlLHQsbixyKXtFdShyKSx0PUtyKHQsIm9uQ2hhbmdlIiksMDx0Lmxlbmd0aCYmKG49bmV3IGFvKCJvbkNoYW5nZSIsImNoYW5nZSIsbnVsbCxuLHIpLGUucHVzaCh7ZXZlbnQ6bixsaXN0ZW5lcnM6dH0pKX12YXIgT249bnVsbCxLbj1udWxsO2Z1bmN0aW9uIFVkKGUpe2lhKGUsMCl9ZnVuY3Rpb24gZGwoZSl7dmFyIHQ9R3QoZSk7aWYoZ3UodCkpcmV0dXJuIGV9ZnVuY3Rpb24gQmQoZSx0KXtpZihlPT09ImNoYW5nZSIpcmV0dXJuIHR9dmFyIFh1PSExO2lmKEplKXt2YXIgRGw7aWYoSmUpe3ZhciBNbD0ib25pbnB1dCJpbiBkb2N1bWVudDtpZighTWwpe3ZhciBkcz1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCJkaXYiKTtkcy5zZXRBdHRyaWJ1dGUoIm9uaW5wdXQiLCJyZXR1cm47IiksTWw9dHlwZW9mIGRzLm9uaW5wdXQ9PSJmdW5jdGlvbiJ9RGw9TWx9ZWxzZSBEbD0hMTtYdT1EbCYmKCFkb2N1bWVudC5kb2N1bWVudE1vZGV8fDk8ZG9jdW1lbnQuZG9jdW1lbnRNb2RlKX1mdW5jdGlvbiBmcygpe09uJiYoT24uZGV0YWNoRXZlbnQoIm9ucHJvcGVydHljaGFuZ2UiLFp1KSxLbj1Pbj1udWxsKX1mdW5jdGlvbiBadShlKXtpZihlLnByb3BlcnR5TmFtZT09PSJ2YWx1ZSImJmRsKEtuKSl7dmFyIHQ9W107WXUodCxLbixlLHJvKGUpKSx6dShVZCx0KX19ZnVuY3Rpb24gVmQoZSx0LG4pe2U9PT0iZm9jdXNpbiI/KGZzKCksT249dCxLbj1uLE9uLmF0dGFjaEV2ZW50KCJvbnByb3BlcnR5Y2hhbmdlIixadSkpOmU9PT0iZm9jdXNvdXQiJiZmcygpfWZ1bmN0aW9uIEhkKGUpe2lmKGU9PT0ic2VsZWN0aW9uY2hhbmdlInx8ZT09PSJrZXl1cCJ8fGU9PT0ia2V5ZG93biIpcmV0dXJuIGRsKEtuKX1mdW5jdGlvbiBXZChlLHQpe2lmKGU9PT0iY2xpY2siKXJldHVybiBkbCh0KX1mdW5jdGlvbiBLZChlLHQpe2lmKGU9PT0iaW5wdXQifHxlPT09ImNoYW5nZSIpcmV0dXJuIGRsKHQpfWZ1bmN0aW9uIFFkKGUsdCl7cmV0dXJuIGU9PT10JiYoZSE9PTB8fDEvZT09PTEvdCl8fGUhPT1lJiZ0IT09dH12YXIgVWU9dHlwZW9mIE9iamVjdC5pcz09ImZ1bmN0aW9uIj9PYmplY3QuaXM6UWQ7ZnVuY3Rpb24gUW4oZSx0KXtpZihVZShlLHQpKXJldHVybiEwO2lmKHR5cGVvZiBlIT0ib2JqZWN0Inx8ZT09PW51bGx8fHR5cGVvZiB0IT0ib2JqZWN0Inx8dD09PW51bGwpcmV0dXJuITE7dmFyIG49T2JqZWN0LmtleXMoZSkscj1PYmplY3Qua2V5cyh0KTtpZihuLmxlbmd0aCE9PXIubGVuZ3RoKXJldHVybiExO2ZvcihyPTA7cjxuLmxlbmd0aDtyKyspe3ZhciBsPW5bcl07aWYoIWJsLmNhbGwodCxsKXx8IVVlKGVbbF0sdFtsXSkpcmV0dXJuITF9cmV0dXJuITB9ZnVuY3Rpb24gcHMoZSl7Zm9yKDtlJiZlLmZpcnN0Q2hpbGQ7KWU9ZS5maXJzdENoaWxkO3JldHVybiBlfWZ1bmN0aW9uIGhzKGUsdCl7dmFyIG49cHMoZSk7ZT0wO2Zvcih2YXIgcjtuOyl7aWYobi5ub2RlVHlwZT09PTMpe2lmKHI9ZStuLnRleHRDb250ZW50Lmxlbmd0aCxlPD10JiZyPj10KXJldHVybntub2RlOm4sb2Zmc2V0OnQtZX07ZT1yfWU6e2Zvcig7bjspe2lmKG4ubmV4dFNpYmxpbmcpe249bi5uZXh0U2libGluZzticmVhayBlfW49bi5wYXJlbnROb2RlfW49dm9pZCAwfW49cHMobil9fWZ1bmN0aW9uIEp1KGUsdCl7cmV0dXJuIGUmJnQ/ZT09PXQ/ITA6ZSYmZS5ub2RlVHlwZT09PTM/ITE6dCYmdC5ub2RlVHlwZT09PTM/SnUoZSx0LnBhcmVudE5vZGUpOiJjb250YWlucyJpbiBlP2UuY29udGFpbnModCk6ZS5jb21wYXJlRG9jdW1lbnRQb3NpdGlvbj8hIShlLmNvbXBhcmVEb2N1bWVudFBvc2l0aW9uKHQpJjE2KTohMTohMX1mdW5jdGlvbiBxdSgpe2Zvcih2YXIgZT13aW5kb3csdD0kcigpO3QgaW5zdGFuY2VvZiBlLkhUTUxJRnJhbWVFbGVtZW50Oyl7dHJ5e3ZhciBuPXR5cGVvZiB0LmNvbnRlbnRXaW5kb3cubG9jYXRpb24uaHJlZj09InN0cmluZyJ9Y2F0Y2h7bj0hMX1pZihuKWU9dC5jb250ZW50V2luZG93O2Vsc2UgYnJlYWs7dD0kcihlLmRvY3VtZW50KX1yZXR1cm4gdH1mdW5jdGlvbiBwbyhlKXt2YXIgdD1lJiZlLm5vZGVOYW1lJiZlLm5vZGVOYW1lLnRvTG93ZXJDYXNlKCk7cmV0dXJuIHQmJih0PT09ImlucHV0IiYmKGUudHlwZT09PSJ0ZXh0Inx8ZS50eXBlPT09InNlYXJjaCJ8fGUudHlwZT09PSJ0ZWwifHxlLnR5cGU9PT0idXJsInx8ZS50eXBlPT09InBhc3N3b3JkIil8fHQ9PT0idGV4dGFyZWEifHxlLmNvbnRlbnRFZGl0YWJsZT09PSJ0cnVlIil9ZnVuY3Rpb24gR2QoZSl7dmFyIHQ9cXUoKSxuPWUuZm9jdXNlZEVsZW0scj1lLnNlbGVjdGlvblJhbmdlO2lmKHQhPT1uJiZuJiZuLm93bmVyRG9jdW1lbnQmJkp1KG4ub3duZXJEb2N1bWVudC5kb2N1bWVudEVsZW1lbnQsbikpe2lmKHIhPT1udWxsJiZwbyhuKSl7aWYodD1yLnN0YXJ0LGU9ci5lbmQsZT09PXZvaWQgMCYmKGU9dCksInNlbGVjdGlvblN0YXJ0ImluIG4pbi5zZWxlY3Rpb25TdGFydD10LG4uc2VsZWN0aW9uRW5kPU1hdGgubWluKGUsbi52YWx1ZS5sZW5ndGgpO2Vsc2UgaWYoZT0odD1uLm93bmVyRG9jdW1lbnR8fGRvY3VtZW50KSYmdC5kZWZhdWx0Vmlld3x8d2luZG93LGUuZ2V0U2VsZWN0aW9uKXtlPWUuZ2V0U2VsZWN0aW9uKCk7dmFyIGw9bi50ZXh0Q29udGVudC5sZW5ndGgsaT1NYXRoLm1pbihyLnN0YXJ0LGwpO3I9ci5lbmQ9PT12b2lkIDA/aTpNYXRoLm1pbihyLmVuZCxsKSwhZS5leHRlbmQmJmk+ciYmKGw9cixyPWksaT1sKSxsPWhzKG4saSk7dmFyIG89aHMobixyKTtsJiZvJiYoZS5yYW5nZUNvdW50IT09MXx8ZS5hbmNob3JOb2RlIT09bC5ub2RlfHxlLmFuY2hvck9mZnNldCE9PWwub2Zmc2V0fHxlLmZvY3VzTm9kZSE9PW8ubm9kZXx8ZS5mb2N1c09mZnNldCE9PW8ub2Zmc2V0KSYmKHQ9dC5jcmVhdGVSYW5nZSgpLHQuc2V0U3RhcnQobC5ub2RlLGwub2Zmc2V0KSxlLnJlbW92ZUFsbFJhbmdlcygpLGk+cj8oZS5hZGRSYW5nZSh0KSxlLmV4dGVuZChvLm5vZGUsby5vZmZzZXQpKToodC5zZXRFbmQoby5ub2RlLG8ub2Zmc2V0KSxlLmFkZFJhbmdlKHQpKSl9fWZvcih0PVtdLGU9bjtlPWUucGFyZW50Tm9kZTspZS5ub2RlVHlwZT09PTEmJnQucHVzaCh7ZWxlbWVudDplLGxlZnQ6ZS5zY3JvbGxMZWZ0LHRvcDplLnNjcm9sbFRvcH0pO2Zvcih0eXBlb2Ygbi5mb2N1cz09ImZ1bmN0aW9uIiYmbi5mb2N1cygpLG49MDtuPHQubGVuZ3RoO24rKyllPXRbbl0sZS5lbGVtZW50LnNjcm9sbExlZnQ9ZS5sZWZ0LGUuZWxlbWVudC5zY3JvbGxUb3A9ZS50b3B9fXZhciBZZD1KZSYmImRvY3VtZW50TW9kZSJpbiBkb2N1bWVudCYmMTE+PWRvY3VtZW50LmRvY3VtZW50TW9kZSxLdD1udWxsLGdpPW51bGwsSW49bnVsbCx3aT0hMTtmdW5jdGlvbiBtcyhlLHQsbil7dmFyIHI9bi53aW5kb3c9PT1uP24uZG9jdW1lbnQ6bi5ub2RlVHlwZT09PTk/bjpuLm93bmVyRG9jdW1lbnQ7d2l8fEt0PT1udWxsfHxLdCE9PSRyKHIpfHwocj1LdCwic2VsZWN0aW9uU3RhcnQiaW4gciYmcG8ocik/cj17c3RhcnQ6ci5zZWxlY3Rpb25TdGFydCxlbmQ6ci5zZWxlY3Rpb25FbmR9OihyPShyLm93bmVyRG9jdW1lbnQmJnIub3duZXJEb2N1bWVudC5kZWZhdWx0Vmlld3x8d2luZG93KS5nZXRTZWxlY3Rpb24oKSxyPXthbmNob3JOb2RlOnIuYW5jaG9yTm9kZSxhbmNob3JPZmZzZXQ6ci5hbmNob3JPZmZzZXQsZm9jdXNOb2RlOnIuZm9jdXNOb2RlLGZvY3VzT2Zmc2V0OnIuZm9jdXNPZmZzZXR9KSxJbiYmUW4oSW4scil8fChJbj1yLHI9S3IoZ2ksIm9uU2VsZWN0IiksMDxyLmxlbmd0aCYmKHQ9bmV3IGFvKCJvblNlbGVjdCIsInNlbGVjdCIsbnVsbCx0LG4pLGUucHVzaCh7ZXZlbnQ6dCxsaXN0ZW5lcnM6cn0pLHQudGFyZ2V0PUt0KSkpfWZ1bmN0aW9uIHlyKGUsdCl7dmFyIG49e307cmV0dXJuIG5bZS50b0xvd2VyQ2FzZSgpXT10LnRvTG93ZXJDYXNlKCksblsiV2Via2l0IitlXT0id2Via2l0Iit0LG5bIk1veiIrZV09Im1veiIrdCxufXZhciBRdD17YW5pbWF0aW9uZW5kOnlyKCJBbmltYXRpb24iLCJBbmltYXRpb25FbmQiKSxhbmltYXRpb25pdGVyYXRpb246eXIoIkFuaW1hdGlvbiIsIkFuaW1hdGlvbkl0ZXJhdGlvbiIpLGFuaW1hdGlvbnN0YXJ0OnlyKCJBbmltYXRpb24iLCJBbmltYXRpb25TdGFydCIpLHRyYW5zaXRpb25lbmQ6eXIoIlRyYW5zaXRpb24iLCJUcmFuc2l0aW9uRW5kIil9LEZsPXt9LGJ1PXt9O0plJiYoYnU9ZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgiZGl2Iikuc3R5bGUsIkFuaW1hdGlvbkV2ZW50ImluIHdpbmRvd3x8KGRlbGV0ZSBRdC5hbmltYXRpb25lbmQuYW5pbWF0aW9uLGRlbGV0ZSBRdC5hbmltYXRpb25pdGVyYXRpb24uYW5pbWF0aW9uLGRlbGV0ZSBRdC5hbmltYXRpb25zdGFydC5hbmltYXRpb24pLCJUcmFuc2l0aW9uRXZlbnQiaW4gd2luZG93fHxkZWxldGUgUXQudHJhbnNpdGlvbmVuZC50cmFuc2l0aW9uKTtmdW5jdGlvbiBmbChlKXtpZihGbFtlXSlyZXR1cm4gRmxbZV07aWYoIVF0W2VdKXJldHVybiBlO3ZhciB0PVF0W2VdLG47Zm9yKG4gaW4gdClpZih0Lmhhc093blByb3BlcnR5KG4pJiZuIGluIGJ1KXJldHVybiBGbFtlXT10W25dO3JldHVybiBlfXZhciBlYT1mbCgiYW5pbWF0aW9uZW5kIiksdGE9ZmwoImFuaW1hdGlvbml0ZXJhdGlvbiIpLG5hPWZsKCJhbmltYXRpb25zdGFydCIpLHJhPWZsKCJ0cmFuc2l0aW9uZW5kIiksbGE9bmV3IE1hcCx2cz0iYWJvcnQgYXV4Q2xpY2sgY2FuY2VsIGNhblBsYXkgY2FuUGxheVRocm91Z2ggY2xpY2sgY2xvc2UgY29udGV4dE1lbnUgY29weSBjdXQgZHJhZyBkcmFnRW5kIGRyYWdFbnRlciBkcmFnRXhpdCBkcmFnTGVhdmUgZHJhZ092ZXIgZHJhZ1N0YXJ0IGRyb3AgZHVyYXRpb25DaGFuZ2UgZW1wdGllZCBlbmNyeXB0ZWQgZW5kZWQgZXJyb3IgZ290UG9pbnRlckNhcHR1cmUgaW5wdXQgaW52YWxpZCBrZXlEb3duIGtleVByZXNzIGtleVVwIGxvYWQgbG9hZGVkRGF0YSBsb2FkZWRNZXRhZGF0YSBsb2FkU3RhcnQgbG9zdFBvaW50ZXJDYXB0dXJlIG1vdXNlRG93biBtb3VzZU1vdmUgbW91c2VPdXQgbW91c2VPdmVyIG1vdXNlVXAgcGFzdGUgcGF1c2UgcGxheSBwbGF5aW5nIHBvaW50ZXJDYW5jZWwgcG9pbnRlckRvd24gcG9pbnRlck1vdmUgcG9pbnRlck91dCBwb2ludGVyT3ZlciBwb2ludGVyVXAgcHJvZ3Jlc3MgcmF0ZUNoYW5nZSByZXNldCByZXNpemUgc2Vla2VkIHNlZWtpbmcgc3RhbGxlZCBzdWJtaXQgc3VzcGVuZCB0aW1lVXBkYXRlIHRvdWNoQ2FuY2VsIHRvdWNoRW5kIHRvdWNoU3RhcnQgdm9sdW1lQ2hhbmdlIHNjcm9sbCB0b2dnbGUgdG91Y2hNb3ZlIHdhaXRpbmcgd2hlZWwiLnNwbGl0KCIgIik7ZnVuY3Rpb24gd3QoZSx0KXtsYS5zZXQoZSx0KSwkdCh0LFtlXSl9Zm9yKHZhciAkbD0wOyRsPHZzLmxlbmd0aDskbCsrKXt2YXIgQWw9dnNbJGxdLFhkPUFsLnRvTG93ZXJDYXNlKCksWmQ9QWxbMF0udG9VcHBlckNhc2UoKStBbC5zbGljZSgxKTt3dChYZCwib24iK1pkKX13dChlYSwib25BbmltYXRpb25FbmQiKTt3dCh0YSwib25BbmltYXRpb25JdGVyYXRpb24iKTt3dChuYSwib25BbmltYXRpb25TdGFydCIpO3d0KCJkYmxjbGljayIsIm9uRG91YmxlQ2xpY2siKTt3dCgiZm9jdXNpbiIsIm9uRm9jdXMiKTt3dCgiZm9jdXNvdXQiLCJvbkJsdXIiKTt3dChyYSwib25UcmFuc2l0aW9uRW5kIik7c24oIm9uTW91c2VFbnRlciIsWyJtb3VzZW91dCIsIm1vdXNlb3ZlciJdKTtzbigib25Nb3VzZUxlYXZlIixbIm1vdXNlb3V0IiwibW91c2VvdmVyIl0pO3NuKCJvblBvaW50ZXJFbnRlciIsWyJwb2ludGVyb3V0IiwicG9pbnRlcm92ZXIiXSk7c24oIm9uUG9pbnRlckxlYXZlIixbInBvaW50ZXJvdXQiLCJwb2ludGVyb3ZlciJdKTskdCgib25DaGFuZ2UiLCJjaGFuZ2UgY2xpY2sgZm9jdXNpbiBmb2N1c291dCBpbnB1dCBrZXlkb3duIGtleXVwIHNlbGVjdGlvbmNoYW5nZSIuc3BsaXQoIiAiKSk7JHQoIm9uU2VsZWN0IiwiZm9jdXNvdXQgY29udGV4dG1lbnUgZHJhZ2VuZCBmb2N1c2luIGtleWRvd24ga2V5dXAgbW91c2Vkb3duIG1vdXNldXAgc2VsZWN0aW9uY2hhbmdlIi5zcGxpdCgiICIpKTskdCgib25CZWZvcmVJbnB1dCIsWyJjb21wb3NpdGlvbmVuZCIsImtleXByZXNzIiwidGV4dElucHV0IiwicGFzdGUiXSk7JHQoIm9uQ29tcG9zaXRpb25FbmQiLCJjb21wb3NpdGlvbmVuZCBmb2N1c291dCBrZXlkb3duIGtleXByZXNzIGtleXVwIG1vdXNlZG93biIuc3BsaXQoIiAiKSk7JHQoIm9uQ29tcG9zaXRpb25TdGFydCIsImNvbXBvc2l0aW9uc3RhcnQgZm9jdXNvdXQga2V5ZG93biBrZXlwcmVzcyBrZXl1cCBtb3VzZWRvd24iLnNwbGl0KCIgIikpOyR0KCJvbkNvbXBvc2l0aW9uVXBkYXRlIiwiY29tcG9zaXRpb251cGRhdGUgZm9jdXNvdXQga2V5ZG93biBrZXlwcmVzcyBrZXl1cCBtb3VzZWRvd24iLnNwbGl0KCIgIikpO3ZhciB6bj0iYWJvcnQgY2FucGxheSBjYW5wbGF5dGhyb3VnaCBkdXJhdGlvbmNoYW5nZSBlbXB0aWVkIGVuY3J5cHRlZCBlbmRlZCBlcnJvciBsb2FkZWRkYXRhIGxvYWRlZG1ldGFkYXRhIGxvYWRzdGFydCBwYXVzZSBwbGF5IHBsYXlpbmcgcHJvZ3Jlc3MgcmF0ZWNoYW5nZSByZXNpemUgc2Vla2VkIHNlZWtpbmcgc3RhbGxlZCBzdXNwZW5kIHRpbWV1cGRhdGUgdm9sdW1lY2hhbmdlIHdhaXRpbmciLnNwbGl0KCIgIiksSmQ9bmV3IFNldCgiY2FuY2VsIGNsb3NlIGludmFsaWQgbG9hZCBzY3JvbGwgdG9nZ2xlIi5zcGxpdCgiICIpLmNvbmNhdCh6bikpO2Z1bmN0aW9uIHlzKGUsdCxuKXt2YXIgcj1lLnR5cGV8fCJ1bmtub3duLWV2ZW50IjtlLmN1cnJlbnRUYXJnZXQ9bixYYyhyLHQsdm9pZCAwLGUpLGUuY3VycmVudFRhcmdldD1udWxsfWZ1bmN0aW9uIGlhKGUsdCl7dD0odCY0KSE9PTA7Zm9yKHZhciBuPTA7bjxlLmxlbmd0aDtuKyspe3ZhciByPWVbbl0sbD1yLmV2ZW50O3I9ci5saXN0ZW5lcnM7ZTp7dmFyIGk9dm9pZCAwO2lmKHQpZm9yKHZhciBvPXIubGVuZ3RoLTE7MDw9bztvLS0pe3ZhciB1PXJbb10sYT11Lmluc3RhbmNlLGY9dS5jdXJyZW50VGFyZ2V0O2lmKHU9dS5saXN0ZW5lcixhIT09aSYmbC5pc1Byb3BhZ2F0aW9uU3RvcHBlZCgpKWJyZWFrIGU7eXMobCx1LGYpLGk9YX1lbHNlIGZvcihvPTA7bzxyLmxlbmd0aDtvKyspe2lmKHU9cltvXSxhPXUuaW5zdGFuY2UsZj11LmN1cnJlbnRUYXJnZXQsdT11Lmxpc3RlbmVyLGEhPT1pJiZsLmlzUHJvcGFnYXRpb25TdG9wcGVkKCkpYnJlYWsgZTt5cyhsLHUsZiksaT1hfX19aWYoVXIpdGhyb3cgZT1oaSxVcj0hMSxoaT1udWxsLGV9ZnVuY3Rpb24gVyhlLHQpe3ZhciBuPXRbTmldO249PT12b2lkIDAmJihuPXRbTmldPW5ldyBTZXQpO3ZhciByPWUrIl9fYnViYmxlIjtuLmhhcyhyKXx8KG9hKHQsZSwyLCExKSxuLmFkZChyKSl9ZnVuY3Rpb24gVWwoZSx0LG4pe3ZhciByPTA7dCYmKHJ8PTQpLG9hKG4sZSxyLHQpfXZhciBncj0iX3JlYWN0TGlzdGVuaW5nIitNYXRoLnJhbmRvbSgpLnRvU3RyaW5nKDM2KS5zbGljZSgyKTtmdW5jdGlvbiBHbihlKXtpZighZVtncl0pe2VbZ3JdPSEwLHB1LmZvckVhY2goZnVuY3Rpb24obil7biE9PSJzZWxlY3Rpb25jaGFuZ2UiJiYoSmQuaGFzKG4pfHxVbChuLCExLGUpLFVsKG4sITAsZSkpfSk7dmFyIHQ9ZS5ub2RlVHlwZT09PTk/ZTplLm93bmVyRG9jdW1lbnQ7dD09PW51bGx8fHRbZ3JdfHwodFtncl09ITAsVWwoInNlbGVjdGlvbmNoYW5nZSIsITEsdCkpfX1mdW5jdGlvbiBvYShlLHQsbixyKXtzd2l0Y2goSHUodCkpe2Nhc2UgMTp2YXIgbD1kZDticmVhaztjYXNlIDQ6bD1mZDticmVhaztkZWZhdWx0Omw9c299bj1sLmJpbmQobnVsbCx0LG4sZSksbD12b2lkIDAsIXBpfHx0IT09InRvdWNoc3RhcnQiJiZ0IT09InRvdWNobW92ZSImJnQhPT0id2hlZWwifHwobD0hMCkscj9sIT09dm9pZCAwP2UuYWRkRXZlbnRMaXN0ZW5lcih0LG4se2NhcHR1cmU6ITAscGFzc2l2ZTpsfSk6ZS5hZGRFdmVudExpc3RlbmVyKHQsbiwhMCk6bCE9PXZvaWQgMD9lLmFkZEV2ZW50TGlzdGVuZXIodCxuLHtwYXNzaXZlOmx9KTplLmFkZEV2ZW50TGlzdGVuZXIodCxuLCExKX1mdW5jdGlvbiBCbChlLHQsbixyLGwpe3ZhciBpPXI7aWYoISh0JjEpJiYhKHQmMikmJnIhPT1udWxsKWU6Zm9yKDs7KXtpZihyPT09bnVsbClyZXR1cm47dmFyIG89ci50YWc7aWYobz09PTN8fG89PT00KXt2YXIgdT1yLnN0YXRlTm9kZS5jb250YWluZXJJbmZvO2lmKHU9PT1sfHx1Lm5vZGVUeXBlPT09OCYmdS5wYXJlbnROb2RlPT09bClicmVhaztpZihvPT09NClmb3Iobz1yLnJldHVybjtvIT09bnVsbDspe3ZhciBhPW8udGFnO2lmKChhPT09M3x8YT09PTQpJiYoYT1vLnN0YXRlTm9kZS5jb250YWluZXJJbmZvLGE9PT1sfHxhLm5vZGVUeXBlPT09OCYmYS5wYXJlbnROb2RlPT09bCkpcmV0dXJuO289by5yZXR1cm59Zm9yKDt1IT09bnVsbDspe2lmKG89UHQodSksbz09PW51bGwpcmV0dXJuO2lmKGE9by50YWcsYT09PTV8fGE9PT02KXtyPWk9bztjb250aW51ZSBlfXU9dS5wYXJlbnROb2RlfX1yPXIucmV0dXJufXp1KGZ1bmN0aW9uKCl7dmFyIGY9aSxoPXJvKG4pLHY9W107ZTp7dmFyIG09bGEuZ2V0KGUpO2lmKG0hPT12b2lkIDApe3ZhciB3PWFvLFM9ZTtzd2l0Y2goZSl7Y2FzZSJrZXlwcmVzcyI6aWYoVHIobik9PT0wKWJyZWFrIGU7Y2FzZSJrZXlkb3duIjpjYXNlImtleXVwIjp3PV9kO2JyZWFrO2Nhc2UiZm9jdXNpbiI6Uz0iZm9jdXMiLHc9SWw7YnJlYWs7Y2FzZSJmb2N1c291dCI6Uz0iYmx1ciIsdz1JbDticmVhaztjYXNlImJlZm9yZWJsdXIiOmNhc2UiYWZ0ZXJibHVyIjp3PUlsO2JyZWFrO2Nhc2UiY2xpY2siOmlmKG4uYnV0dG9uPT09MilicmVhayBlO2Nhc2UiYXV4Y2xpY2siOmNhc2UiZGJsY2xpY2siOmNhc2UibW91c2Vkb3duIjpjYXNlIm1vdXNlbW92ZSI6Y2FzZSJtb3VzZXVwIjpjYXNlIm1vdXNlb3V0IjpjYXNlIm1vdXNlb3ZlciI6Y2FzZSJjb250ZXh0bWVudSI6dz1pczticmVhaztjYXNlImRyYWciOmNhc2UiZHJhZ2VuZCI6Y2FzZSJkcmFnZW50ZXIiOmNhc2UiZHJhZ2V4aXQiOmNhc2UiZHJhZ2xlYXZlIjpjYXNlImRyYWdvdmVyIjpjYXNlImRyYWdzdGFydCI6Y2FzZSJkcm9wIjp3PW1kO2JyZWFrO2Nhc2UidG91Y2hjYW5jZWwiOmNhc2UidG91Y2hlbmQiOmNhc2UidG91Y2htb3ZlIjpjYXNlInRvdWNoc3RhcnQiOnc9VGQ7YnJlYWs7Y2FzZSBlYTpjYXNlIHRhOmNhc2UgbmE6dz1nZDticmVhaztjYXNlIHJhOnc9UmQ7YnJlYWs7Y2FzZSJzY3JvbGwiOnc9cGQ7YnJlYWs7Y2FzZSJ3aGVlbCI6dz1JZDticmVhaztjYXNlImNvcHkiOmNhc2UiY3V0IjpjYXNlInBhc3RlIjp3PXhkO2JyZWFrO2Nhc2UiZ290cG9pbnRlcmNhcHR1cmUiOmNhc2UibG9zdHBvaW50ZXJjYXB0dXJlIjpjYXNlInBvaW50ZXJjYW5jZWwiOmNhc2UicG9pbnRlcmRvd24iOmNhc2UicG9pbnRlcm1vdmUiOmNhc2UicG9pbnRlcm91dCI6Y2FzZSJwb2ludGVyb3ZlciI6Y2FzZSJwb2ludGVydXAiOnc9c3N9dmFyIGs9KHQmNCkhPT0wLEk9IWsmJmU9PT0ic2Nyb2xsIixkPWs/bSE9PW51bGw/bSsiQ2FwdHVyZSI6bnVsbDptO2s9W107Zm9yKHZhciBjPWYscDtjIT09bnVsbDspe3A9Yzt2YXIgZz1wLnN0YXRlTm9kZTtpZihwLnRhZz09PTUmJmchPT1udWxsJiYocD1nLGQhPT1udWxsJiYoZz1CbihjLGQpLGchPW51bGwmJmsucHVzaChZbihjLGcscCkpKSksSSlicmVhaztjPWMucmV0dXJufTA8ay5sZW5ndGgmJihtPW5ldyB3KG0sUyxudWxsLG4saCksdi5wdXNoKHtldmVudDptLGxpc3RlbmVyczprfSkpfX1pZighKHQmNykpe2U6e2lmKG09ZT09PSJtb3VzZW92ZXIifHxlPT09InBvaW50ZXJvdmVyIix3PWU9PT0ibW91c2VvdXQifHxlPT09InBvaW50ZXJvdXQiLG0mJm4hPT1kaSYmKFM9bi5yZWxhdGVkVGFyZ2V0fHxuLmZyb21FbGVtZW50KSYmKFB0KFMpfHxTW3FlXSkpYnJlYWsgZTtpZigod3x8bSkmJihtPWgud2luZG93PT09aD9oOihtPWgub3duZXJEb2N1bWVudCk/bS5kZWZhdWx0Vmlld3x8bS5wYXJlbnRXaW5kb3c6d2luZG93LHc/KFM9bi5yZWxhdGVkVGFyZ2V0fHxuLnRvRWxlbWVudCx3PWYsUz1TP1B0KFMpOm51bGwsUyE9PW51bGwmJihJPUF0KFMpLFMhPT1JfHxTLnRhZyE9PTUmJlMudGFnIT09NikmJihTPW51bGwpKToodz1udWxsLFM9ZiksdyE9PVMpKXtpZihrPWlzLGc9Im9uTW91c2VMZWF2ZSIsZD0ib25Nb3VzZUVudGVyIixjPSJtb3VzZSIsKGU9PT0icG9pbnRlcm91dCJ8fGU9PT0icG9pbnRlcm92ZXIiKSYmKGs9c3MsZz0ib25Qb2ludGVyTGVhdmUiLGQ9Im9uUG9pbnRlckVudGVyIixjPSJwb2ludGVyIiksST13PT1udWxsP206R3QodykscD1TPT1udWxsP206R3QoUyksbT1uZXcgayhnLGMrImxlYXZlIix3LG4saCksbS50YXJnZXQ9SSxtLnJlbGF0ZWRUYXJnZXQ9cCxnPW51bGwsUHQoaCk9PT1mJiYoaz1uZXcgayhkLGMrImVudGVyIixTLG4saCksay50YXJnZXQ9cCxrLnJlbGF0ZWRUYXJnZXQ9SSxnPWspLEk9Zyx3JiZTKXQ6e2ZvcihrPXcsZD1TLGM9MCxwPWs7cDtwPUJ0KHApKWMrKztmb3IocD0wLGc9ZDtnO2c9QnQoZykpcCsrO2Zvcig7MDxjLXA7KWs9QnQoayksYy0tO2Zvcig7MDxwLWM7KWQ9QnQoZCkscC0tO2Zvcig7Yy0tOyl7aWYoaz09PWR8fGQhPT1udWxsJiZrPT09ZC5hbHRlcm5hdGUpYnJlYWsgdDtrPUJ0KGspLGQ9QnQoZCl9az1udWxsfWVsc2Ugaz1udWxsO3chPT1udWxsJiZncyh2LG0sdyxrLCExKSxTIT09bnVsbCYmSSE9PW51bGwmJmdzKHYsSSxTLGssITApfX1lOntpZihtPWY/R3QoZik6d2luZG93LHc9bS5ub2RlTmFtZSYmbS5ub2RlTmFtZS50b0xvd2VyQ2FzZSgpLHc9PT0ic2VsZWN0Inx8dz09PSJpbnB1dCImJm0udHlwZT09PSJmaWxlIil2YXIgQz1CZDtlbHNlIGlmKGNzKG0pKWlmKFh1KUM9S2Q7ZWxzZXtDPUhkO3ZhciB6PVZkfWVsc2Uodz1tLm5vZGVOYW1lKSYmdy50b0xvd2VyQ2FzZSgpPT09ImlucHV0IiYmKG0udHlwZT09PSJjaGVja2JveCJ8fG0udHlwZT09PSJyYWRpbyIpJiYoQz1XZCk7aWYoQyYmKEM9QyhlLGYpKSl7WXUodixDLG4saCk7YnJlYWsgZX16JiZ6KGUsbSxmKSxlPT09ImZvY3Vzb3V0IiYmKHo9bS5fd3JhcHBlclN0YXRlKSYmei5jb250cm9sbGVkJiZtLnR5cGU9PT0ibnVtYmVyIiYmb2kobSwibnVtYmVyIixtLnZhbHVlKX1zd2l0Y2goej1mP0d0KGYpOndpbmRvdyxlKXtjYXNlImZvY3VzaW4iOihjcyh6KXx8ei5jb250ZW50RWRpdGFibGU9PT0idHJ1ZSIpJiYoS3Q9eixnaT1mLEluPW51bGwpO2JyZWFrO2Nhc2UiZm9jdXNvdXQiOkluPWdpPUt0PW51bGw7YnJlYWs7Y2FzZSJtb3VzZWRvd24iOndpPSEwO2JyZWFrO2Nhc2UiY29udGV4dG1lbnUiOmNhc2UibW91c2V1cCI6Y2FzZSJkcmFnZW5kIjp3aT0hMSxtcyh2LG4saCk7YnJlYWs7Y2FzZSJzZWxlY3Rpb25jaGFuZ2UiOmlmKFlkKWJyZWFrO2Nhc2Uia2V5ZG93biI6Y2FzZSJrZXl1cCI6bXModixuLGgpfXZhciBUO2lmKGZvKWU6e3N3aXRjaChlKXtjYXNlImNvbXBvc2l0aW9uc3RhcnQiOnZhciBSPSJvbkNvbXBvc2l0aW9uU3RhcnQiO2JyZWFrIGU7Y2FzZSJjb21wb3NpdGlvbmVuZCI6Uj0ib25Db21wb3NpdGlvbkVuZCI7YnJlYWsgZTtjYXNlImNvbXBvc2l0aW9udXBkYXRlIjpSPSJvbkNvbXBvc2l0aW9uVXBkYXRlIjticmVhayBlfVI9dm9pZCAwfWVsc2UgV3Q/UXUoZSxuKSYmKFI9Im9uQ29tcG9zaXRpb25FbmQiKTplPT09ImtleWRvd24iJiZuLmtleUNvZGU9PT0yMjkmJihSPSJvbkNvbXBvc2l0aW9uU3RhcnQiKTtSJiYoS3UmJm4ubG9jYWxlIT09ImtvIiYmKFd0fHxSIT09Im9uQ29tcG9zaXRpb25TdGFydCI/Uj09PSJvbkNvbXBvc2l0aW9uRW5kIiYmV3QmJihUPVd1KCkpOihzdD1oLHVvPSJ2YWx1ZSJpbiBzdD9zdC52YWx1ZTpzdC50ZXh0Q29udGVudCxXdD0hMCkpLHo9S3IoZixSKSwwPHoubGVuZ3RoJiYoUj1uZXcgb3MoUixlLG51bGwsbixoKSx2LnB1c2goe2V2ZW50OlIsbGlzdGVuZXJzOnp9KSxUP1IuZGF0YT1UOihUPUd1KG4pLFQhPT1udWxsJiYoUi5kYXRhPVQpKSkpLChUPU1kP0ZkKGUsbik6JGQoZSxuKSkmJihmPUtyKGYsIm9uQmVmb3JlSW5wdXQiKSwwPGYubGVuZ3RoJiYoaD1uZXcgb3MoIm9uQmVmb3JlSW5wdXQiLCJiZWZvcmVpbnB1dCIsbnVsbCxuLGgpLHYucHVzaCh7ZXZlbnQ6aCxsaXN0ZW5lcnM6Zn0pLGguZGF0YT1UKSl9aWEodix0KX0pfWZ1bmN0aW9uIFluKGUsdCxuKXtyZXR1cm57aW5zdGFuY2U6ZSxsaXN0ZW5lcjp0LGN1cnJlbnRUYXJnZXQ6bn19ZnVuY3Rpb24gS3IoZSx0KXtmb3IodmFyIG49dCsiQ2FwdHVyZSIscj1bXTtlIT09bnVsbDspe3ZhciBsPWUsaT1sLnN0YXRlTm9kZTtsLnRhZz09PTUmJmkhPT1udWxsJiYobD1pLGk9Qm4oZSxuKSxpIT1udWxsJiZyLnVuc2hpZnQoWW4oZSxpLGwpKSxpPUJuKGUsdCksaSE9bnVsbCYmci5wdXNoKFluKGUsaSxsKSkpLGU9ZS5yZXR1cm59cmV0dXJuIHJ9ZnVuY3Rpb24gQnQoZSl7aWYoZT09PW51bGwpcmV0dXJuIG51bGw7ZG8gZT1lLnJldHVybjt3aGlsZShlJiZlLnRhZyE9PTUpO3JldHVybiBlfHxudWxsfWZ1bmN0aW9uIGdzKGUsdCxuLHIsbCl7Zm9yKHZhciBpPXQuX3JlYWN0TmFtZSxvPVtdO24hPT1udWxsJiZuIT09cjspe3ZhciB1PW4sYT11LmFsdGVybmF0ZSxmPXUuc3RhdGVOb2RlO2lmKGEhPT1udWxsJiZhPT09cilicmVhazt1LnRhZz09PTUmJmYhPT1udWxsJiYodT1mLGw/KGE9Qm4obixpKSxhIT1udWxsJiZvLnVuc2hpZnQoWW4obixhLHUpKSk6bHx8KGE9Qm4obixpKSxhIT1udWxsJiZvLnB1c2goWW4obixhLHUpKSkpLG49bi5yZXR1cm59by5sZW5ndGghPT0wJiZlLnB1c2goe2V2ZW50OnQsbGlzdGVuZXJzOm99KX12YXIgcWQ9L1xyXG4/L2csYmQ9L1x1MDAwMHxcdUZGRkQvZztmdW5jdGlvbiB3cyhlKXtyZXR1cm4odHlwZW9mIGU9PSJzdHJpbmciP2U6IiIrZSkucmVwbGFjZShxZCxgCmApLnJlcGxhY2UoYmQsIiIpfWZ1bmN0aW9uIHdyKGUsdCxuKXtpZih0PXdzKHQpLHdzKGUpIT09dCYmbil0aHJvdyBFcnJvcih4KDQyNSkpfWZ1bmN0aW9uIFFyKCl7fXZhciB4aT1udWxsLFNpPW51bGw7ZnVuY3Rpb24ga2koZSx0KXtyZXR1cm4gZT09PSJ0ZXh0YXJlYSJ8fGU9PT0ibm9zY3JpcHQifHx0eXBlb2YgdC5jaGlsZHJlbj09InN0cmluZyJ8fHR5cGVvZiB0LmNoaWxkcmVuPT0ibnVtYmVyInx8dHlwZW9mIHQuZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUw9PSJvYmplY3QiJiZ0LmRhbmdlcm91c2x5U2V0SW5uZXJIVE1MIT09bnVsbCYmdC5kYW5nZXJvdXNseVNldElubmVySFRNTC5fX2h0bWwhPW51bGx9dmFyIGppPXR5cGVvZiBzZXRUaW1lb3V0PT0iZnVuY3Rpb24iP3NldFRpbWVvdXQ6dm9pZCAwLGVmPXR5cGVvZiBjbGVhclRpbWVvdXQ9PSJmdW5jdGlvbiI/Y2xlYXJUaW1lb3V0OnZvaWQgMCx4cz10eXBlb2YgUHJvbWlzZT09ImZ1bmN0aW9uIj9Qcm9taXNlOnZvaWQgMCx0Zj10eXBlb2YgcXVldWVNaWNyb3Rhc2s9PSJmdW5jdGlvbiI/cXVldWVNaWNyb3Rhc2s6dHlwZW9mIHhzPCJ1Ij9mdW5jdGlvbihlKXtyZXR1cm4geHMucmVzb2x2ZShudWxsKS50aGVuKGUpLmNhdGNoKG5mKX06amk7ZnVuY3Rpb24gbmYoZSl7c2V0VGltZW91dChmdW5jdGlvbigpe3Rocm93IGV9KX1mdW5jdGlvbiBWbChlLHQpe3ZhciBuPXQscj0wO2Rve3ZhciBsPW4ubmV4dFNpYmxpbmc7aWYoZS5yZW1vdmVDaGlsZChuKSxsJiZsLm5vZGVUeXBlPT09OClpZihuPWwuZGF0YSxuPT09Ii8kIil7aWYocj09PTApe2UucmVtb3ZlQ2hpbGQobCksV24odCk7cmV0dXJufXItLX1lbHNlIG4hPT0iJCImJm4hPT0iJD8iJiZuIT09IiQhInx8cisrO249bH13aGlsZShuKTtXbih0KX1mdW5jdGlvbiBmdChlKXtmb3IoO2UhPW51bGw7ZT1lLm5leHRTaWJsaW5nKXt2YXIgdD1lLm5vZGVUeXBlO2lmKHQ9PT0xfHx0PT09MylicmVhaztpZih0PT09OCl7aWYodD1lLmRhdGEsdD09PSIkInx8dD09PSIkISJ8fHQ9PT0iJD8iKWJyZWFrO2lmKHQ9PT0iLyQiKXJldHVybiBudWxsfX1yZXR1cm4gZX1mdW5jdGlvbiBTcyhlKXtlPWUucHJldmlvdXNTaWJsaW5nO2Zvcih2YXIgdD0wO2U7KXtpZihlLm5vZGVUeXBlPT09OCl7dmFyIG49ZS5kYXRhO2lmKG49PT0iJCJ8fG49PT0iJCEifHxuPT09IiQ/Iil7aWYodD09PTApcmV0dXJuIGU7dC0tfWVsc2Ugbj09PSIvJCImJnQrK31lPWUucHJldmlvdXNTaWJsaW5nfXJldHVybiBudWxsfXZhciB2bj1NYXRoLnJhbmRvbSgpLnRvU3RyaW5nKDM2KS5zbGljZSgyKSxIZT0iX19yZWFjdEZpYmVyJCIrdm4sWG49Il9fcmVhY3RQcm9wcyQiK3ZuLHFlPSJfX3JlYWN0Q29udGFpbmVyJCIrdm4sTmk9Il9fcmVhY3RFdmVudHMkIit2bixyZj0iX19yZWFjdExpc3RlbmVycyQiK3ZuLGxmPSJfX3JlYWN0SGFuZGxlcyQiK3ZuO2Z1bmN0aW9uIFB0KGUpe3ZhciB0PWVbSGVdO2lmKHQpcmV0dXJuIHQ7Zm9yKHZhciBuPWUucGFyZW50Tm9kZTtuOyl7aWYodD1uW3FlXXx8bltIZV0pe2lmKG49dC5hbHRlcm5hdGUsdC5jaGlsZCE9PW51bGx8fG4hPT1udWxsJiZuLmNoaWxkIT09bnVsbClmb3IoZT1TcyhlKTtlIT09bnVsbDspe2lmKG49ZVtIZV0pcmV0dXJuIG47ZT1TcyhlKX1yZXR1cm4gdH1lPW4sbj1lLnBhcmVudE5vZGV9cmV0dXJuIG51bGx9ZnVuY3Rpb24gaXIoZSl7cmV0dXJuIGU9ZVtIZV18fGVbcWVdLCFlfHxlLnRhZyE9PTUmJmUudGFnIT09NiYmZS50YWchPT0xMyYmZS50YWchPT0zP251bGw6ZX1mdW5jdGlvbiBHdChlKXtpZihlLnRhZz09PTV8fGUudGFnPT09NilyZXR1cm4gZS5zdGF0ZU5vZGU7dGhyb3cgRXJyb3IoeCgzMykpfWZ1bmN0aW9uIHBsKGUpe3JldHVybiBlW1huXXx8bnVsbH12YXIgRWk9W10sWXQ9LTE7ZnVuY3Rpb24geHQoZSl7cmV0dXJue2N1cnJlbnQ6ZX19ZnVuY3Rpb24gSyhlKXswPll0fHwoZS5jdXJyZW50PUVpW1l0XSxFaVtZdF09bnVsbCxZdC0tKX1mdW5jdGlvbiBIKGUsdCl7WXQrKyxFaVtZdF09ZS5jdXJyZW50LGUuY3VycmVudD10fXZhciBndD17fSxmZT14dChndCksd2U9eHQoITEpLE90PWd0O2Z1bmN0aW9uIHVuKGUsdCl7dmFyIG49ZS50eXBlLmNvbnRleHRUeXBlcztpZighbilyZXR1cm4gZ3Q7dmFyIHI9ZS5zdGF0ZU5vZGU7aWYociYmci5fX3JlYWN0SW50ZXJuYWxNZW1vaXplZFVubWFza2VkQ2hpbGRDb250ZXh0PT09dClyZXR1cm4gci5fX3JlYWN0SW50ZXJuYWxNZW1vaXplZE1hc2tlZENoaWxkQ29udGV4dDt2YXIgbD17fSxpO2ZvcihpIGluIG4pbFtpXT10W2ldO3JldHVybiByJiYoZT1lLnN0YXRlTm9kZSxlLl9fcmVhY3RJbnRlcm5hbE1lbW9pemVkVW5tYXNrZWRDaGlsZENvbnRleHQ9dCxlLl9fcmVhY3RJbnRlcm5hbE1lbW9pemVkTWFza2VkQ2hpbGRDb250ZXh0PWwpLGx9ZnVuY3Rpb24geGUoZSl7cmV0dXJuIGU9ZS5jaGlsZENvbnRleHRUeXBlcyxlIT1udWxsfWZ1bmN0aW9uIEdyKCl7Syh3ZSksSyhmZSl9ZnVuY3Rpb24ga3MoZSx0LG4pe2lmKGZlLmN1cnJlbnQhPT1ndCl0aHJvdyBFcnJvcih4KDE2OCkpO0goZmUsdCksSCh3ZSxuKX1mdW5jdGlvbiBzYShlLHQsbil7dmFyIHI9ZS5zdGF0ZU5vZGU7aWYodD10LmNoaWxkQ29udGV4dFR5cGVzLHR5cGVvZiByLmdldENoaWxkQ29udGV4dCE9ImZ1bmN0aW9uIilyZXR1cm4gbjtyPXIuZ2V0Q2hpbGRDb250ZXh0KCk7Zm9yKHZhciBsIGluIHIpaWYoIShsIGluIHQpKXRocm93IEVycm9yKHgoMTA4LFZjKGUpfHwiVW5rbm93biIsbCkpO3JldHVybiBYKHt9LG4scil9ZnVuY3Rpb24gWXIoZSl7cmV0dXJuIGU9KGU9ZS5zdGF0ZU5vZGUpJiZlLl9fcmVhY3RJbnRlcm5hbE1lbW9pemVkTWVyZ2VkQ2hpbGRDb250ZXh0fHxndCxPdD1mZS5jdXJyZW50LEgoZmUsZSksSCh3ZSx3ZS5jdXJyZW50KSwhMH1mdW5jdGlvbiBqcyhlLHQsbil7dmFyIHI9ZS5zdGF0ZU5vZGU7aWYoIXIpdGhyb3cgRXJyb3IoeCgxNjkpKTtuPyhlPXNhKGUsdCxPdCksci5fX3JlYWN0SW50ZXJuYWxNZW1vaXplZE1lcmdlZENoaWxkQ29udGV4dD1lLEsod2UpLEsoZmUpLEgoZmUsZSkpOksod2UpLEgod2Usbil9dmFyIEdlPW51bGwsaGw9ITEsSGw9ITE7ZnVuY3Rpb24gdWEoZSl7R2U9PT1udWxsP0dlPVtlXTpHZS5wdXNoKGUpfWZ1bmN0aW9uIG9mKGUpe2hsPSEwLHVhKGUpfWZ1bmN0aW9uIFN0KCl7aWYoIUhsJiZHZSE9PW51bGwpe0hsPSEwO3ZhciBlPTAsdD1CO3RyeXt2YXIgbj1HZTtmb3IoQj0xO2U8bi5sZW5ndGg7ZSsrKXt2YXIgcj1uW2VdO2RvIHI9cighMCk7d2hpbGUociE9PW51bGwpfUdlPW51bGwsaGw9ITF9Y2F0Y2gobCl7dGhyb3cgR2UhPT1udWxsJiYoR2U9R2Uuc2xpY2UoZSsxKSksT3UobG8sU3QpLGx9ZmluYWxseXtCPXQsSGw9ITF9fXJldHVybiBudWxsfXZhciBYdD1bXSxadD0wLFhyPW51bGwsWnI9MCxQZT1bXSx6ZT0wLEl0PW51bGwsWWU9MSxYZT0iIjtmdW5jdGlvbiBDdChlLHQpe1h0W1p0KytdPVpyLFh0W1p0KytdPVhyLFhyPWUsWnI9dH1mdW5jdGlvbiBhYShlLHQsbil7UGVbemUrK109WWUsUGVbemUrK109WGUsUGVbemUrK109SXQsSXQ9ZTt2YXIgcj1ZZTtlPVhlO3ZhciBsPTMyLSRlKHIpLTE7ciY9figxPDxsKSxuKz0xO3ZhciBpPTMyLSRlKHQpK2w7aWYoMzA8aSl7dmFyIG89bC1sJTU7aT0ociYoMTw8byktMSkudG9TdHJpbmcoMzIpLHI+Pj1vLGwtPW8sWWU9MTw8MzItJGUodCkrbHxuPDxsfHIsWGU9aStlfWVsc2UgWWU9MTw8aXxuPDxsfHIsWGU9ZX1mdW5jdGlvbiBobyhlKXtlLnJldHVybiE9PW51bGwmJihDdChlLDEpLGFhKGUsMSwwKSl9ZnVuY3Rpb24gbW8oZSl7Zm9yKDtlPT09WHI7KVhyPVh0Wy0tWnRdLFh0W1p0XT1udWxsLFpyPVh0Wy0tWnRdLFh0W1p0XT1udWxsO2Zvcig7ZT09PUl0OylJdD1QZVstLXplXSxQZVt6ZV09bnVsbCxYZT1QZVstLXplXSxQZVt6ZV09bnVsbCxZZT1QZVstLXplXSxQZVt6ZV09bnVsbH12YXIgTmU9bnVsbCxqZT1udWxsLFE9ITEsRmU9bnVsbDtmdW5jdGlvbiBjYShlLHQpe3ZhciBuPVRlKDUsbnVsbCxudWxsLDApO24uZWxlbWVudFR5cGU9IkRFTEVURUQiLG4uc3RhdGVOb2RlPXQsbi5yZXR1cm49ZSx0PWUuZGVsZXRpb25zLHQ9PT1udWxsPyhlLmRlbGV0aW9ucz1bbl0sZS5mbGFnc3w9MTYpOnQucHVzaChuKX1mdW5jdGlvbiBOcyhlLHQpe3N3aXRjaChlLnRhZyl7Y2FzZSA1OnZhciBuPWUudHlwZTtyZXR1cm4gdD10Lm5vZGVUeXBlIT09MXx8bi50b0xvd2VyQ2FzZSgpIT09dC5ub2RlTmFtZS50b0xvd2VyQ2FzZSgpP251bGw6dCx0IT09bnVsbD8oZS5zdGF0ZU5vZGU9dCxOZT1lLGplPWZ0KHQuZmlyc3RDaGlsZCksITApOiExO2Nhc2UgNjpyZXR1cm4gdD1lLnBlbmRpbmdQcm9wcz09PSIifHx0Lm5vZGVUeXBlIT09Mz9udWxsOnQsdCE9PW51bGw/KGUuc3RhdGVOb2RlPXQsTmU9ZSxqZT1udWxsLCEwKTohMTtjYXNlIDEzOnJldHVybiB0PXQubm9kZVR5cGUhPT04P251bGw6dCx0IT09bnVsbD8obj1JdCE9PW51bGw/e2lkOlllLG92ZXJmbG93OlhlfTpudWxsLGUubWVtb2l6ZWRTdGF0ZT17ZGVoeWRyYXRlZDp0LHRyZWVDb250ZXh0Om4scmV0cnlMYW5lOjEwNzM3NDE4MjR9LG49VGUoMTgsbnVsbCxudWxsLDApLG4uc3RhdGVOb2RlPXQsbi5yZXR1cm49ZSxlLmNoaWxkPW4sTmU9ZSxqZT1udWxsLCEwKTohMTtkZWZhdWx0OnJldHVybiExfX1mdW5jdGlvbiBDaShlKXtyZXR1cm4oZS5tb2RlJjEpIT09MCYmKGUuZmxhZ3MmMTI4KT09PTB9ZnVuY3Rpb24gX2koZSl7aWYoUSl7dmFyIHQ9amU7aWYodCl7dmFyIG49dDtpZighTnMoZSx0KSl7aWYoQ2koZSkpdGhyb3cgRXJyb3IoeCg0MTgpKTt0PWZ0KG4ubmV4dFNpYmxpbmcpO3ZhciByPU5lO3QmJk5zKGUsdCk/Y2EocixuKTooZS5mbGFncz1lLmZsYWdzJi00MDk3fDIsUT0hMSxOZT1lKX19ZWxzZXtpZihDaShlKSl0aHJvdyBFcnJvcih4KDQxOCkpO2UuZmxhZ3M9ZS5mbGFncyYtNDA5N3wyLFE9ITEsTmU9ZX19fWZ1bmN0aW9uIEVzKGUpe2ZvcihlPWUucmV0dXJuO2UhPT1udWxsJiZlLnRhZyE9PTUmJmUudGFnIT09MyYmZS50YWchPT0xMzspZT1lLnJldHVybjtOZT1lfWZ1bmN0aW9uIHhyKGUpe2lmKGUhPT1OZSlyZXR1cm4hMTtpZighUSlyZXR1cm4gRXMoZSksUT0hMCwhMTt2YXIgdDtpZigodD1lLnRhZyE9PTMpJiYhKHQ9ZS50YWchPT01KSYmKHQ9ZS50eXBlLHQ9dCE9PSJoZWFkIiYmdCE9PSJib2R5IiYmIWtpKGUudHlwZSxlLm1lbW9pemVkUHJvcHMpKSx0JiYodD1qZSkpe2lmKENpKGUpKXRocm93IGRhKCksRXJyb3IoeCg0MTgpKTtmb3IoO3Q7KWNhKGUsdCksdD1mdCh0Lm5leHRTaWJsaW5nKX1pZihFcyhlKSxlLnRhZz09PTEzKXtpZihlPWUubWVtb2l6ZWRTdGF0ZSxlPWUhPT1udWxsP2UuZGVoeWRyYXRlZDpudWxsLCFlKXRocm93IEVycm9yKHgoMzE3KSk7ZTp7Zm9yKGU9ZS5uZXh0U2libGluZyx0PTA7ZTspe2lmKGUubm9kZVR5cGU9PT04KXt2YXIgbj1lLmRhdGE7aWYobj09PSIvJCIpe2lmKHQ9PT0wKXtqZT1mdChlLm5leHRTaWJsaW5nKTticmVhayBlfXQtLX1lbHNlIG4hPT0iJCImJm4hPT0iJCEiJiZuIT09IiQ/Inx8dCsrfWU9ZS5uZXh0U2libGluZ31qZT1udWxsfX1lbHNlIGplPU5lP2Z0KGUuc3RhdGVOb2RlLm5leHRTaWJsaW5nKTpudWxsO3JldHVybiEwfWZ1bmN0aW9uIGRhKCl7Zm9yKHZhciBlPWplO2U7KWU9ZnQoZS5uZXh0U2libGluZyl9ZnVuY3Rpb24gYW4oKXtqZT1OZT1udWxsLFE9ITF9ZnVuY3Rpb24gdm8oZSl7RmU9PT1udWxsP0ZlPVtlXTpGZS5wdXNoKGUpfXZhciBzZj10dC5SZWFjdEN1cnJlbnRCYXRjaENvbmZpZztmdW5jdGlvbiBrbihlLHQsbil7aWYoZT1uLnJlZixlIT09bnVsbCYmdHlwZW9mIGUhPSJmdW5jdGlvbiImJnR5cGVvZiBlIT0ib2JqZWN0Iil7aWYobi5fb3duZXIpe2lmKG49bi5fb3duZXIsbil7aWYobi50YWchPT0xKXRocm93IEVycm9yKHgoMzA5KSk7dmFyIHI9bi5zdGF0ZU5vZGV9aWYoIXIpdGhyb3cgRXJyb3IoeCgxNDcsZSkpO3ZhciBsPXIsaT0iIitlO3JldHVybiB0IT09bnVsbCYmdC5yZWYhPT1udWxsJiZ0eXBlb2YgdC5yZWY9PSJmdW5jdGlvbiImJnQucmVmLl9zdHJpbmdSZWY9PT1pP3QucmVmOih0PWZ1bmN0aW9uKG8pe3ZhciB1PWwucmVmcztvPT09bnVsbD9kZWxldGUgdVtpXTp1W2ldPW99LHQuX3N0cmluZ1JlZj1pLHQpfWlmKHR5cGVvZiBlIT0ic3RyaW5nIil0aHJvdyBFcnJvcih4KDI4NCkpO2lmKCFuLl9vd25lcil0aHJvdyBFcnJvcih4KDI5MCxlKSl9cmV0dXJuIGV9ZnVuY3Rpb24gU3IoZSx0KXt0aHJvdyBlPU9iamVjdC5wcm90b3R5cGUudG9TdHJpbmcuY2FsbCh0KSxFcnJvcih4KDMxLGU9PT0iW29iamVjdCBPYmplY3RdIj8ib2JqZWN0IHdpdGgga2V5cyB7IitPYmplY3Qua2V5cyh0KS5qb2luKCIsICIpKyJ9IjplKSl9ZnVuY3Rpb24gQ3MoZSl7dmFyIHQ9ZS5faW5pdDtyZXR1cm4gdChlLl9wYXlsb2FkKX1mdW5jdGlvbiBmYShlKXtmdW5jdGlvbiB0KGQsYyl7aWYoZSl7dmFyIHA9ZC5kZWxldGlvbnM7cD09PW51bGw/KGQuZGVsZXRpb25zPVtjXSxkLmZsYWdzfD0xNik6cC5wdXNoKGMpfX1mdW5jdGlvbiBuKGQsYyl7aWYoIWUpcmV0dXJuIG51bGw7Zm9yKDtjIT09bnVsbDspdChkLGMpLGM9Yy5zaWJsaW5nO3JldHVybiBudWxsfWZ1bmN0aW9uIHIoZCxjKXtmb3IoZD1uZXcgTWFwO2MhPT1udWxsOyljLmtleSE9PW51bGw/ZC5zZXQoYy5rZXksYyk6ZC5zZXQoYy5pbmRleCxjKSxjPWMuc2libGluZztyZXR1cm4gZH1mdW5jdGlvbiBsKGQsYyl7cmV0dXJuIGQ9dnQoZCxjKSxkLmluZGV4PTAsZC5zaWJsaW5nPW51bGwsZH1mdW5jdGlvbiBpKGQsYyxwKXtyZXR1cm4gZC5pbmRleD1wLGU/KHA9ZC5hbHRlcm5hdGUscCE9PW51bGw/KHA9cC5pbmRleCxwPGM/KGQuZmxhZ3N8PTIsYyk6cCk6KGQuZmxhZ3N8PTIsYykpOihkLmZsYWdzfD0xMDQ4NTc2LGMpfWZ1bmN0aW9uIG8oZCl7cmV0dXJuIGUmJmQuYWx0ZXJuYXRlPT09bnVsbCYmKGQuZmxhZ3N8PTIpLGR9ZnVuY3Rpb24gdShkLGMscCxnKXtyZXR1cm4gYz09PW51bGx8fGMudGFnIT09Nj8oYz1abChwLGQubW9kZSxnKSxjLnJldHVybj1kLGMpOihjPWwoYyxwKSxjLnJldHVybj1kLGMpfWZ1bmN0aW9uIGEoZCxjLHAsZyl7dmFyIEM9cC50eXBlO3JldHVybiBDPT09SHQ/aChkLGMscC5wcm9wcy5jaGlsZHJlbixnLHAua2V5KTpjIT09bnVsbCYmKGMuZWxlbWVudFR5cGU9PT1DfHx0eXBlb2YgQz09Im9iamVjdCImJkMhPT1udWxsJiZDLiQkdHlwZW9mPT09cnQmJkNzKEMpPT09Yy50eXBlKT8oZz1sKGMscC5wcm9wcyksZy5yZWY9a24oZCxjLHApLGcucmV0dXJuPWQsZyk6KGc9RnIocC50eXBlLHAua2V5LHAucHJvcHMsbnVsbCxkLm1vZGUsZyksZy5yZWY9a24oZCxjLHApLGcucmV0dXJuPWQsZyl9ZnVuY3Rpb24gZihkLGMscCxnKXtyZXR1cm4gYz09PW51bGx8fGMudGFnIT09NHx8Yy5zdGF0ZU5vZGUuY29udGFpbmVySW5mbyE9PXAuY29udGFpbmVySW5mb3x8Yy5zdGF0ZU5vZGUuaW1wbGVtZW50YXRpb24hPT1wLmltcGxlbWVudGF0aW9uPyhjPUpsKHAsZC5tb2RlLGcpLGMucmV0dXJuPWQsYyk6KGM9bChjLHAuY2hpbGRyZW58fFtdKSxjLnJldHVybj1kLGMpfWZ1bmN0aW9uIGgoZCxjLHAsZyxDKXtyZXR1cm4gYz09PW51bGx8fGMudGFnIT09Nz8oYz1SdChwLGQubW9kZSxnLEMpLGMucmV0dXJuPWQsYyk6KGM9bChjLHApLGMucmV0dXJuPWQsYyl9ZnVuY3Rpb24gdihkLGMscCl7aWYodHlwZW9mIGM9PSJzdHJpbmciJiZjIT09IiJ8fHR5cGVvZiBjPT0ibnVtYmVyIilyZXR1cm4gYz1abCgiIitjLGQubW9kZSxwKSxjLnJldHVybj1kLGM7aWYodHlwZW9mIGM9PSJvYmplY3QiJiZjIT09bnVsbCl7c3dpdGNoKGMuJCR0eXBlb2Ype2Nhc2UgY3I6cmV0dXJuIHA9RnIoYy50eXBlLGMua2V5LGMucHJvcHMsbnVsbCxkLm1vZGUscCkscC5yZWY9a24oZCxudWxsLGMpLHAucmV0dXJuPWQscDtjYXNlIFZ0OnJldHVybiBjPUpsKGMsZC5tb2RlLHApLGMucmV0dXJuPWQsYztjYXNlIHJ0OnZhciBnPWMuX2luaXQ7cmV0dXJuIHYoZCxnKGMuX3BheWxvYWQpLHApfWlmKF9uKGMpfHx5bihjKSlyZXR1cm4gYz1SdChjLGQubW9kZSxwLG51bGwpLGMucmV0dXJuPWQsYztTcihkLGMpfXJldHVybiBudWxsfWZ1bmN0aW9uIG0oZCxjLHAsZyl7dmFyIEM9YyE9PW51bGw/Yy5rZXk6bnVsbDtpZih0eXBlb2YgcD09InN0cmluZyImJnAhPT0iInx8dHlwZW9mIHA9PSJudW1iZXIiKXJldHVybiBDIT09bnVsbD9udWxsOnUoZCxjLCIiK3AsZyk7aWYodHlwZW9mIHA9PSJvYmplY3QiJiZwIT09bnVsbCl7c3dpdGNoKHAuJCR0eXBlb2Ype2Nhc2UgY3I6cmV0dXJuIHAua2V5PT09Qz9hKGQsYyxwLGcpOm51bGw7Y2FzZSBWdDpyZXR1cm4gcC5rZXk9PT1DP2YoZCxjLHAsZyk6bnVsbDtjYXNlIHJ0OnJldHVybiBDPXAuX2luaXQsbShkLGMsQyhwLl9wYXlsb2FkKSxnKX1pZihfbihwKXx8eW4ocCkpcmV0dXJuIEMhPT1udWxsP251bGw6aChkLGMscCxnLG51bGwpO1NyKGQscCl9cmV0dXJuIG51bGx9ZnVuY3Rpb24gdyhkLGMscCxnLEMpe2lmKHR5cGVvZiBnPT0ic3RyaW5nIiYmZyE9PSIifHx0eXBlb2YgZz09Im51bWJlciIpcmV0dXJuIGQ9ZC5nZXQocCl8fG51bGwsdShjLGQsIiIrZyxDKTtpZih0eXBlb2YgZz09Im9iamVjdCImJmchPT1udWxsKXtzd2l0Y2goZy4kJHR5cGVvZil7Y2FzZSBjcjpyZXR1cm4gZD1kLmdldChnLmtleT09PW51bGw/cDpnLmtleSl8fG51bGwsYShjLGQsZyxDKTtjYXNlIFZ0OnJldHVybiBkPWQuZ2V0KGcua2V5PT09bnVsbD9wOmcua2V5KXx8bnVsbCxmKGMsZCxnLEMpO2Nhc2UgcnQ6dmFyIHo9Zy5faW5pdDtyZXR1cm4gdyhkLGMscCx6KGcuX3BheWxvYWQpLEMpfWlmKF9uKGcpfHx5bihnKSlyZXR1cm4gZD1kLmdldChwKXx8bnVsbCxoKGMsZCxnLEMsbnVsbCk7U3IoYyxnKX1yZXR1cm4gbnVsbH1mdW5jdGlvbiBTKGQsYyxwLGcpe2Zvcih2YXIgQz1udWxsLHo9bnVsbCxUPWMsUj1jPTAsJD1udWxsO1QhPT1udWxsJiZSPHAubGVuZ3RoO1IrKyl7VC5pbmRleD5SPygkPVQsVD1udWxsKTokPVQuc2libGluZzt2YXIgXz1tKGQsVCxwW1JdLGcpO2lmKF89PT1udWxsKXtUPT09bnVsbCYmKFQ9JCk7YnJlYWt9ZSYmVCYmXy5hbHRlcm5hdGU9PT1udWxsJiZ0KGQsVCksYz1pKF8sYyxSKSx6PT09bnVsbD9DPV86ei5zaWJsaW5nPV8sej1fLFQ9JH1pZihSPT09cC5sZW5ndGgpcmV0dXJuIG4oZCxUKSxRJiZDdChkLFIpLEM7aWYoVD09PW51bGwpe2Zvcig7UjxwLmxlbmd0aDtSKyspVD12KGQscFtSXSxnKSxUIT09bnVsbCYmKGM9aShULGMsUiksej09PW51bGw/Qz1UOnouc2libGluZz1ULHo9VCk7cmV0dXJuIFEmJkN0KGQsUiksQ31mb3IoVD1yKGQsVCk7UjxwLmxlbmd0aDtSKyspJD13KFQsZCxSLHBbUl0sZyksJCE9PW51bGwmJihlJiYkLmFsdGVybmF0ZSE9PW51bGwmJlQuZGVsZXRlKCQua2V5PT09bnVsbD9SOiQua2V5KSxjPWkoJCxjLFIpLHo9PT1udWxsP0M9JDp6LnNpYmxpbmc9JCx6PSQpO3JldHVybiBlJiZULmZvckVhY2goZnVuY3Rpb24oWil7cmV0dXJuIHQoZCxaKX0pLFEmJkN0KGQsUiksQ31mdW5jdGlvbiBrKGQsYyxwLGcpe3ZhciBDPXluKHApO2lmKHR5cGVvZiBDIT0iZnVuY3Rpb24iKXRocm93IEVycm9yKHgoMTUwKSk7aWYocD1DLmNhbGwocCkscD09bnVsbCl0aHJvdyBFcnJvcih4KDE1MSkpO2Zvcih2YXIgej1DPW51bGwsVD1jLFI9Yz0wLCQ9bnVsbCxfPXAubmV4dCgpO1QhPT1udWxsJiYhXy5kb25lO1IrKyxfPXAubmV4dCgpKXtULmluZGV4PlI/KCQ9VCxUPW51bGwpOiQ9VC5zaWJsaW5nO3ZhciBaPW0oZCxULF8udmFsdWUsZyk7aWYoWj09PW51bGwpe1Q9PT1udWxsJiYoVD0kKTticmVha31lJiZUJiZaLmFsdGVybmF0ZT09PW51bGwmJnQoZCxUKSxjPWkoWixjLFIpLHo9PT1udWxsP0M9Wjp6LnNpYmxpbmc9Wix6PVosVD0kfWlmKF8uZG9uZSlyZXR1cm4gbihkLFQpLFEmJkN0KGQsUiksQztpZihUPT09bnVsbCl7Zm9yKDshXy5kb25lO1IrKyxfPXAubmV4dCgpKV89dihkLF8udmFsdWUsZyksXyE9PW51bGwmJihjPWkoXyxjLFIpLHo9PT1udWxsP0M9Xzp6LnNpYmxpbmc9Xyx6PV8pO3JldHVybiBRJiZDdChkLFIpLEN9Zm9yKFQ9cihkLFQpOyFfLmRvbmU7UisrLF89cC5uZXh0KCkpXz13KFQsZCxSLF8udmFsdWUsZyksXyE9PW51bGwmJihlJiZfLmFsdGVybmF0ZSE9PW51bGwmJlQuZGVsZXRlKF8ua2V5PT09bnVsbD9SOl8ua2V5KSxjPWkoXyxjLFIpLHo9PT1udWxsP0M9Xzp6LnNpYmxpbmc9Xyx6PV8pO3JldHVybiBlJiZULmZvckVhY2goZnVuY3Rpb24oRCl7cmV0dXJuIHQoZCxEKX0pLFEmJkN0KGQsUiksQ31mdW5jdGlvbiBJKGQsYyxwLGcpe2lmKHR5cGVvZiBwPT0ib2JqZWN0IiYmcCE9PW51bGwmJnAudHlwZT09PUh0JiZwLmtleT09PW51bGwmJihwPXAucHJvcHMuY2hpbGRyZW4pLHR5cGVvZiBwPT0ib2JqZWN0IiYmcCE9PW51bGwpe3N3aXRjaChwLiQkdHlwZW9mKXtjYXNlIGNyOmU6e2Zvcih2YXIgQz1wLmtleSx6PWM7eiE9PW51bGw7KXtpZih6LmtleT09PUMpe2lmKEM9cC50eXBlLEM9PT1IdCl7aWYoei50YWc9PT03KXtuKGQsei5zaWJsaW5nKSxjPWwoeixwLnByb3BzLmNoaWxkcmVuKSxjLnJldHVybj1kLGQ9YzticmVhayBlfX1lbHNlIGlmKHouZWxlbWVudFR5cGU9PT1DfHx0eXBlb2YgQz09Im9iamVjdCImJkMhPT1udWxsJiZDLiQkdHlwZW9mPT09cnQmJkNzKEMpPT09ei50eXBlKXtuKGQsei5zaWJsaW5nKSxjPWwoeixwLnByb3BzKSxjLnJlZj1rbihkLHoscCksYy5yZXR1cm49ZCxkPWM7YnJlYWsgZX1uKGQseik7YnJlYWt9ZWxzZSB0KGQseik7ej16LnNpYmxpbmd9cC50eXBlPT09SHQ/KGM9UnQocC5wcm9wcy5jaGlsZHJlbixkLm1vZGUsZyxwLmtleSksYy5yZXR1cm49ZCxkPWMpOihnPUZyKHAudHlwZSxwLmtleSxwLnByb3BzLG51bGwsZC5tb2RlLGcpLGcucmVmPWtuKGQsYyxwKSxnLnJldHVybj1kLGQ9Zyl9cmV0dXJuIG8oZCk7Y2FzZSBWdDplOntmb3Ioej1wLmtleTtjIT09bnVsbDspe2lmKGMua2V5PT09eilpZihjLnRhZz09PTQmJmMuc3RhdGVOb2RlLmNvbnRhaW5lckluZm89PT1wLmNvbnRhaW5lckluZm8mJmMuc3RhdGVOb2RlLmltcGxlbWVudGF0aW9uPT09cC5pbXBsZW1lbnRhdGlvbil7bihkLGMuc2libGluZyksYz1sKGMscC5jaGlsZHJlbnx8W10pLGMucmV0dXJuPWQsZD1jO2JyZWFrIGV9ZWxzZXtuKGQsYyk7YnJlYWt9ZWxzZSB0KGQsYyk7Yz1jLnNpYmxpbmd9Yz1KbChwLGQubW9kZSxnKSxjLnJldHVybj1kLGQ9Y31yZXR1cm4gbyhkKTtjYXNlIHJ0OnJldHVybiB6PXAuX2luaXQsSShkLGMseihwLl9wYXlsb2FkKSxnKX1pZihfbihwKSlyZXR1cm4gUyhkLGMscCxnKTtpZih5bihwKSlyZXR1cm4gayhkLGMscCxnKTtTcihkLHApfXJldHVybiB0eXBlb2YgcD09InN0cmluZyImJnAhPT0iInx8dHlwZW9mIHA9PSJudW1iZXIiPyhwPSIiK3AsYyE9PW51bGwmJmMudGFnPT09Nj8obihkLGMuc2libGluZyksYz1sKGMscCksYy5yZXR1cm49ZCxkPWMpOihuKGQsYyksYz1abChwLGQubW9kZSxnKSxjLnJldHVybj1kLGQ9YyksbyhkKSk6bihkLGMpfXJldHVybiBJfXZhciBjbj1mYSghMCkscGE9ZmEoITEpLEpyPXh0KG51bGwpLHFyPW51bGwsSnQ9bnVsbCx5bz1udWxsO2Z1bmN0aW9uIGdvKCl7eW89SnQ9cXI9bnVsbH1mdW5jdGlvbiB3byhlKXt2YXIgdD1Kci5jdXJyZW50O0soSnIpLGUuX2N1cnJlbnRWYWx1ZT10fWZ1bmN0aW9uIFBpKGUsdCxuKXtmb3IoO2UhPT1udWxsOyl7dmFyIHI9ZS5hbHRlcm5hdGU7aWYoKGUuY2hpbGRMYW5lcyZ0KSE9PXQ/KGUuY2hpbGRMYW5lc3w9dCxyIT09bnVsbCYmKHIuY2hpbGRMYW5lc3w9dCkpOnIhPT1udWxsJiYoci5jaGlsZExhbmVzJnQpIT09dCYmKHIuY2hpbGRMYW5lc3w9dCksZT09PW4pYnJlYWs7ZT1lLnJldHVybn19ZnVuY3Rpb24gbG4oZSx0KXtxcj1lLHlvPUp0PW51bGwsZT1lLmRlcGVuZGVuY2llcyxlIT09bnVsbCYmZS5maXJzdENvbnRleHQhPT1udWxsJiYoZS5sYW5lcyZ0JiYoZ2U9ITApLGUuZmlyc3RDb250ZXh0PW51bGwpfWZ1bmN0aW9uIFJlKGUpe3ZhciB0PWUuX2N1cnJlbnRWYWx1ZTtpZih5byE9PWUpaWYoZT17Y29udGV4dDplLG1lbW9pemVkVmFsdWU6dCxuZXh0Om51bGx9LEp0PT09bnVsbCl7aWYocXI9PT1udWxsKXRocm93IEVycm9yKHgoMzA4KSk7SnQ9ZSxxci5kZXBlbmRlbmNpZXM9e2xhbmVzOjAsZmlyc3RDb250ZXh0OmV9fWVsc2UgSnQ9SnQubmV4dD1lO3JldHVybiB0fXZhciB6dD1udWxsO2Z1bmN0aW9uIHhvKGUpe3p0PT09bnVsbD96dD1bZV06enQucHVzaChlKX1mdW5jdGlvbiBoYShlLHQsbixyKXt2YXIgbD10LmludGVybGVhdmVkO3JldHVybiBsPT09bnVsbD8obi5uZXh0PW4seG8odCkpOihuLm5leHQ9bC5uZXh0LGwubmV4dD1uKSx0LmludGVybGVhdmVkPW4sYmUoZSxyKX1mdW5jdGlvbiBiZShlLHQpe2UubGFuZXN8PXQ7dmFyIG49ZS5hbHRlcm5hdGU7Zm9yKG4hPT1udWxsJiYobi5sYW5lc3w9dCksbj1lLGU9ZS5yZXR1cm47ZSE9PW51bGw7KWUuY2hpbGRMYW5lc3w9dCxuPWUuYWx0ZXJuYXRlLG4hPT1udWxsJiYobi5jaGlsZExhbmVzfD10KSxuPWUsZT1lLnJldHVybjtyZXR1cm4gbi50YWc9PT0zP24uc3RhdGVOb2RlOm51bGx9dmFyIGx0PSExO2Z1bmN0aW9uIFNvKGUpe2UudXBkYXRlUXVldWU9e2Jhc2VTdGF0ZTplLm1lbW9pemVkU3RhdGUsZmlyc3RCYXNlVXBkYXRlOm51bGwsbGFzdEJhc2VVcGRhdGU6bnVsbCxzaGFyZWQ6e3BlbmRpbmc6bnVsbCxpbnRlcmxlYXZlZDpudWxsLGxhbmVzOjB9LGVmZmVjdHM6bnVsbH19ZnVuY3Rpb24gbWEoZSx0KXtlPWUudXBkYXRlUXVldWUsdC51cGRhdGVRdWV1ZT09PWUmJih0LnVwZGF0ZVF1ZXVlPXtiYXNlU3RhdGU6ZS5iYXNlU3RhdGUsZmlyc3RCYXNlVXBkYXRlOmUuZmlyc3RCYXNlVXBkYXRlLGxhc3RCYXNlVXBkYXRlOmUubGFzdEJhc2VVcGRhdGUsc2hhcmVkOmUuc2hhcmVkLGVmZmVjdHM6ZS5lZmZlY3RzfSl9ZnVuY3Rpb24gWmUoZSx0KXtyZXR1cm57ZXZlbnRUaW1lOmUsbGFuZTp0LHRhZzowLHBheWxvYWQ6bnVsbCxjYWxsYmFjazpudWxsLG5leHQ6bnVsbH19ZnVuY3Rpb24gcHQoZSx0LG4pe3ZhciByPWUudXBkYXRlUXVldWU7aWYocj09PW51bGwpcmV0dXJuIG51bGw7aWYocj1yLnNoYXJlZCxBJjIpe3ZhciBsPXIucGVuZGluZztyZXR1cm4gbD09PW51bGw/dC5uZXh0PXQ6KHQubmV4dD1sLm5leHQsbC5uZXh0PXQpLHIucGVuZGluZz10LGJlKGUsbil9cmV0dXJuIGw9ci5pbnRlcmxlYXZlZCxsPT09bnVsbD8odC5uZXh0PXQseG8ocikpOih0Lm5leHQ9bC5uZXh0LGwubmV4dD10KSxyLmludGVybGVhdmVkPXQsYmUoZSxuKX1mdW5jdGlvbiBMcihlLHQsbil7aWYodD10LnVwZGF0ZVF1ZXVlLHQhPT1udWxsJiYodD10LnNoYXJlZCwobiY0MTk0MjQwKSE9PTApKXt2YXIgcj10LmxhbmVzO3ImPWUucGVuZGluZ0xhbmVzLG58PXIsdC5sYW5lcz1uLGlvKGUsbil9fWZ1bmN0aW9uIF9zKGUsdCl7dmFyIG49ZS51cGRhdGVRdWV1ZSxyPWUuYWx0ZXJuYXRlO2lmKHIhPT1udWxsJiYocj1yLnVwZGF0ZVF1ZXVlLG49PT1yKSl7dmFyIGw9bnVsbCxpPW51bGw7aWYobj1uLmZpcnN0QmFzZVVwZGF0ZSxuIT09bnVsbCl7ZG97dmFyIG89e2V2ZW50VGltZTpuLmV2ZW50VGltZSxsYW5lOm4ubGFuZSx0YWc6bi50YWcscGF5bG9hZDpuLnBheWxvYWQsY2FsbGJhY2s6bi5jYWxsYmFjayxuZXh0Om51bGx9O2k9PT1udWxsP2w9aT1vOmk9aS5uZXh0PW8sbj1uLm5leHR9d2hpbGUobiE9PW51bGwpO2k9PT1udWxsP2w9aT10Omk9aS5uZXh0PXR9ZWxzZSBsPWk9dDtuPXtiYXNlU3RhdGU6ci5iYXNlU3RhdGUsZmlyc3RCYXNlVXBkYXRlOmwsbGFzdEJhc2VVcGRhdGU6aSxzaGFyZWQ6ci5zaGFyZWQsZWZmZWN0czpyLmVmZmVjdHN9LGUudXBkYXRlUXVldWU9bjtyZXR1cm59ZT1uLmxhc3RCYXNlVXBkYXRlLGU9PT1udWxsP24uZmlyc3RCYXNlVXBkYXRlPXQ6ZS5uZXh0PXQsbi5sYXN0QmFzZVVwZGF0ZT10fWZ1bmN0aW9uIGJyKGUsdCxuLHIpe3ZhciBsPWUudXBkYXRlUXVldWU7bHQ9ITE7dmFyIGk9bC5maXJzdEJhc2VVcGRhdGUsbz1sLmxhc3RCYXNlVXBkYXRlLHU9bC5zaGFyZWQucGVuZGluZztpZih1IT09bnVsbCl7bC5zaGFyZWQucGVuZGluZz1udWxsO3ZhciBhPXUsZj1hLm5leHQ7YS5uZXh0PW51bGwsbz09PW51bGw/aT1mOm8ubmV4dD1mLG89YTt2YXIgaD1lLmFsdGVybmF0ZTtoIT09bnVsbCYmKGg9aC51cGRhdGVRdWV1ZSx1PWgubGFzdEJhc2VVcGRhdGUsdSE9PW8mJih1PT09bnVsbD9oLmZpcnN0QmFzZVVwZGF0ZT1mOnUubmV4dD1mLGgubGFzdEJhc2VVcGRhdGU9YSkpfWlmKGkhPT1udWxsKXt2YXIgdj1sLmJhc2VTdGF0ZTtvPTAsaD1mPWE9bnVsbCx1PWk7ZG97dmFyIG09dS5sYW5lLHc9dS5ldmVudFRpbWU7aWYoKHImbSk9PT1tKXtoIT09bnVsbCYmKGg9aC5uZXh0PXtldmVudFRpbWU6dyxsYW5lOjAsdGFnOnUudGFnLHBheWxvYWQ6dS5wYXlsb2FkLGNhbGxiYWNrOnUuY2FsbGJhY2ssbmV4dDpudWxsfSk7ZTp7dmFyIFM9ZSxrPXU7c3dpdGNoKG09dCx3PW4say50YWcpe2Nhc2UgMTppZihTPWsucGF5bG9hZCx0eXBlb2YgUz09ImZ1bmN0aW9uIil7dj1TLmNhbGwodyx2LG0pO2JyZWFrIGV9dj1TO2JyZWFrIGU7Y2FzZSAzOlMuZmxhZ3M9Uy5mbGFncyYtNjU1Mzd8MTI4O2Nhc2UgMDppZihTPWsucGF5bG9hZCxtPXR5cGVvZiBTPT0iZnVuY3Rpb24iP1MuY2FsbCh3LHYsbSk6UyxtPT1udWxsKWJyZWFrIGU7dj1YKHt9LHYsbSk7YnJlYWsgZTtjYXNlIDI6bHQ9ITB9fXUuY2FsbGJhY2shPT1udWxsJiZ1LmxhbmUhPT0wJiYoZS5mbGFnc3w9NjQsbT1sLmVmZmVjdHMsbT09PW51bGw/bC5lZmZlY3RzPVt1XTptLnB1c2godSkpfWVsc2Ugdz17ZXZlbnRUaW1lOncsbGFuZTptLHRhZzp1LnRhZyxwYXlsb2FkOnUucGF5bG9hZCxjYWxsYmFjazp1LmNhbGxiYWNrLG5leHQ6bnVsbH0saD09PW51bGw/KGY9aD13LGE9dik6aD1oLm5leHQ9dyxvfD1tO2lmKHU9dS5uZXh0LHU9PT1udWxsKXtpZih1PWwuc2hhcmVkLnBlbmRpbmcsdT09PW51bGwpYnJlYWs7bT11LHU9bS5uZXh0LG0ubmV4dD1udWxsLGwubGFzdEJhc2VVcGRhdGU9bSxsLnNoYXJlZC5wZW5kaW5nPW51bGx9fXdoaWxlKCEwKTtpZihoPT09bnVsbCYmKGE9diksbC5iYXNlU3RhdGU9YSxsLmZpcnN0QmFzZVVwZGF0ZT1mLGwubGFzdEJhc2VVcGRhdGU9aCx0PWwuc2hhcmVkLmludGVybGVhdmVkLHQhPT1udWxsKXtsPXQ7ZG8gb3w9bC5sYW5lLGw9bC5uZXh0O3doaWxlKGwhPT10KX1lbHNlIGk9PT1udWxsJiYobC5zaGFyZWQubGFuZXM9MCk7TXR8PW8sZS5sYW5lcz1vLGUubWVtb2l6ZWRTdGF0ZT12fX1mdW5jdGlvbiBQcyhlLHQsbil7aWYoZT10LmVmZmVjdHMsdC5lZmZlY3RzPW51bGwsZSE9PW51bGwpZm9yKHQ9MDt0PGUubGVuZ3RoO3QrKyl7dmFyIHI9ZVt0XSxsPXIuY2FsbGJhY2s7aWYobCE9PW51bGwpe2lmKHIuY2FsbGJhY2s9bnVsbCxyPW4sdHlwZW9mIGwhPSJmdW5jdGlvbiIpdGhyb3cgRXJyb3IoeCgxOTEsbCkpO2wuY2FsbChyKX19fXZhciBvcj17fSxLZT14dChvciksWm49eHQob3IpLEpuPXh0KG9yKTtmdW5jdGlvbiBUdChlKXtpZihlPT09b3IpdGhyb3cgRXJyb3IoeCgxNzQpKTtyZXR1cm4gZX1mdW5jdGlvbiBrbyhlLHQpe3N3aXRjaChIKEpuLHQpLEgoWm4sZSksSChLZSxvciksZT10Lm5vZGVUeXBlLGUpe2Nhc2UgOTpjYXNlIDExOnQ9KHQ9dC5kb2N1bWVudEVsZW1lbnQpP3QubmFtZXNwYWNlVVJJOnVpKG51bGwsIiIpO2JyZWFrO2RlZmF1bHQ6ZT1lPT09OD90LnBhcmVudE5vZGU6dCx0PWUubmFtZXNwYWNlVVJJfHxudWxsLGU9ZS50YWdOYW1lLHQ9dWkodCxlKX1LKEtlKSxIKEtlLHQpfWZ1bmN0aW9uIGRuKCl7SyhLZSksSyhabiksSyhKbil9ZnVuY3Rpb24gdmEoZSl7VHQoSm4uY3VycmVudCk7dmFyIHQ9VHQoS2UuY3VycmVudCksbj11aSh0LGUudHlwZSk7dCE9PW4mJihIKFpuLGUpLEgoS2UsbikpfWZ1bmN0aW9uIGpvKGUpe1puLmN1cnJlbnQ9PT1lJiYoSyhLZSksSyhabikpfXZhciBHPXh0KDApO2Z1bmN0aW9uIGVsKGUpe2Zvcih2YXIgdD1lO3QhPT1udWxsOyl7aWYodC50YWc9PT0xMyl7dmFyIG49dC5tZW1vaXplZFN0YXRlO2lmKG4hPT1udWxsJiYobj1uLmRlaHlkcmF0ZWQsbj09PW51bGx8fG4uZGF0YT09PSIkPyJ8fG4uZGF0YT09PSIkISIpKXJldHVybiB0fWVsc2UgaWYodC50YWc9PT0xOSYmdC5tZW1vaXplZFByb3BzLnJldmVhbE9yZGVyIT09dm9pZCAwKXtpZih0LmZsYWdzJjEyOClyZXR1cm4gdH1lbHNlIGlmKHQuY2hpbGQhPT1udWxsKXt0LmNoaWxkLnJldHVybj10LHQ9dC5jaGlsZDtjb250aW51ZX1pZih0PT09ZSlicmVhaztmb3IoO3Quc2libGluZz09PW51bGw7KXtpZih0LnJldHVybj09PW51bGx8fHQucmV0dXJuPT09ZSlyZXR1cm4gbnVsbDt0PXQucmV0dXJufXQuc2libGluZy5yZXR1cm49dC5yZXR1cm4sdD10LnNpYmxpbmd9cmV0dXJuIG51bGx9dmFyIFdsPVtdO2Z1bmN0aW9uIE5vKCl7Zm9yKHZhciBlPTA7ZTxXbC5sZW5ndGg7ZSsrKVdsW2VdLl93b3JrSW5Qcm9ncmVzc1ZlcnNpb25QcmltYXJ5PW51bGw7V2wubGVuZ3RoPTB9dmFyIFJyPXR0LlJlYWN0Q3VycmVudERpc3BhdGNoZXIsS2w9dHQuUmVhY3RDdXJyZW50QmF0Y2hDb25maWcsRHQ9MCxZPW51bGwsdGU9bnVsbCxyZT1udWxsLHRsPSExLERuPSExLHFuPTAsdWY9MDtmdW5jdGlvbiBhZSgpe3Rocm93IEVycm9yKHgoMzIxKSl9ZnVuY3Rpb24gRW8oZSx0KXtpZih0PT09bnVsbClyZXR1cm4hMTtmb3IodmFyIG49MDtuPHQubGVuZ3RoJiZuPGUubGVuZ3RoO24rKylpZighVWUoZVtuXSx0W25dKSlyZXR1cm4hMTtyZXR1cm4hMH1mdW5jdGlvbiBDbyhlLHQsbixyLGwsaSl7aWYoRHQ9aSxZPXQsdC5tZW1vaXplZFN0YXRlPW51bGwsdC51cGRhdGVRdWV1ZT1udWxsLHQubGFuZXM9MCxSci5jdXJyZW50PWU9PT1udWxsfHxlLm1lbW9pemVkU3RhdGU9PT1udWxsP2ZmOnBmLGU9bihyLGwpLERuKXtpPTA7ZG97aWYoRG49ITEscW49MCwyNTw9aSl0aHJvdyBFcnJvcih4KDMwMSkpO2krPTEscmU9dGU9bnVsbCx0LnVwZGF0ZVF1ZXVlPW51bGwsUnIuY3VycmVudD1oZixlPW4ocixsKX13aGlsZShEbil9aWYoUnIuY3VycmVudD1ubCx0PXRlIT09bnVsbCYmdGUubmV4dCE9PW51bGwsRHQ9MCxyZT10ZT1ZPW51bGwsdGw9ITEsdCl0aHJvdyBFcnJvcih4KDMwMCkpO3JldHVybiBlfWZ1bmN0aW9uIF9vKCl7dmFyIGU9cW4hPT0wO3JldHVybiBxbj0wLGV9ZnVuY3Rpb24gVmUoKXt2YXIgZT17bWVtb2l6ZWRTdGF0ZTpudWxsLGJhc2VTdGF0ZTpudWxsLGJhc2VRdWV1ZTpudWxsLHF1ZXVlOm51bGwsbmV4dDpudWxsfTtyZXR1cm4gcmU9PT1udWxsP1kubWVtb2l6ZWRTdGF0ZT1yZT1lOnJlPXJlLm5leHQ9ZSxyZX1mdW5jdGlvbiBPZSgpe2lmKHRlPT09bnVsbCl7dmFyIGU9WS5hbHRlcm5hdGU7ZT1lIT09bnVsbD9lLm1lbW9pemVkU3RhdGU6bnVsbH1lbHNlIGU9dGUubmV4dDt2YXIgdD1yZT09PW51bGw/WS5tZW1vaXplZFN0YXRlOnJlLm5leHQ7aWYodCE9PW51bGwpcmU9dCx0ZT1lO2Vsc2V7aWYoZT09PW51bGwpdGhyb3cgRXJyb3IoeCgzMTApKTt0ZT1lLGU9e21lbW9pemVkU3RhdGU6dGUubWVtb2l6ZWRTdGF0ZSxiYXNlU3RhdGU6dGUuYmFzZVN0YXRlLGJhc2VRdWV1ZTp0ZS5iYXNlUXVldWUscXVldWU6dGUucXVldWUsbmV4dDpudWxsfSxyZT09PW51bGw/WS5tZW1vaXplZFN0YXRlPXJlPWU6cmU9cmUubmV4dD1lfXJldHVybiByZX1mdW5jdGlvbiBibihlLHQpe3JldHVybiB0eXBlb2YgdD09ImZ1bmN0aW9uIj90KGUpOnR9ZnVuY3Rpb24gUWwoZSl7dmFyIHQ9T2UoKSxuPXQucXVldWU7aWYobj09PW51bGwpdGhyb3cgRXJyb3IoeCgzMTEpKTtuLmxhc3RSZW5kZXJlZFJlZHVjZXI9ZTt2YXIgcj10ZSxsPXIuYmFzZVF1ZXVlLGk9bi5wZW5kaW5nO2lmKGkhPT1udWxsKXtpZihsIT09bnVsbCl7dmFyIG89bC5uZXh0O2wubmV4dD1pLm5leHQsaS5uZXh0PW99ci5iYXNlUXVldWU9bD1pLG4ucGVuZGluZz1udWxsfWlmKGwhPT1udWxsKXtpPWwubmV4dCxyPXIuYmFzZVN0YXRlO3ZhciB1PW89bnVsbCxhPW51bGwsZj1pO2Rve3ZhciBoPWYubGFuZTtpZigoRHQmaCk9PT1oKWEhPT1udWxsJiYoYT1hLm5leHQ9e2xhbmU6MCxhY3Rpb246Zi5hY3Rpb24saGFzRWFnZXJTdGF0ZTpmLmhhc0VhZ2VyU3RhdGUsZWFnZXJTdGF0ZTpmLmVhZ2VyU3RhdGUsbmV4dDpudWxsfSkscj1mLmhhc0VhZ2VyU3RhdGU/Zi5lYWdlclN0YXRlOmUocixmLmFjdGlvbik7ZWxzZXt2YXIgdj17bGFuZTpoLGFjdGlvbjpmLmFjdGlvbixoYXNFYWdlclN0YXRlOmYuaGFzRWFnZXJTdGF0ZSxlYWdlclN0YXRlOmYuZWFnZXJTdGF0ZSxuZXh0Om51bGx9O2E9PT1udWxsPyh1PWE9dixvPXIpOmE9YS5uZXh0PXYsWS5sYW5lc3w9aCxNdHw9aH1mPWYubmV4dH13aGlsZShmIT09bnVsbCYmZiE9PWkpO2E9PT1udWxsP289cjphLm5leHQ9dSxVZShyLHQubWVtb2l6ZWRTdGF0ZSl8fChnZT0hMCksdC5tZW1vaXplZFN0YXRlPXIsdC5iYXNlU3RhdGU9byx0LmJhc2VRdWV1ZT1hLG4ubGFzdFJlbmRlcmVkU3RhdGU9cn1pZihlPW4uaW50ZXJsZWF2ZWQsZSE9PW51bGwpe2w9ZTtkbyBpPWwubGFuZSxZLmxhbmVzfD1pLE10fD1pLGw9bC5uZXh0O3doaWxlKGwhPT1lKX1lbHNlIGw9PT1udWxsJiYobi5sYW5lcz0wKTtyZXR1cm5bdC5tZW1vaXplZFN0YXRlLG4uZGlzcGF0Y2hdfWZ1bmN0aW9uIEdsKGUpe3ZhciB0PU9lKCksbj10LnF1ZXVlO2lmKG49PT1udWxsKXRocm93IEVycm9yKHgoMzExKSk7bi5sYXN0UmVuZGVyZWRSZWR1Y2VyPWU7dmFyIHI9bi5kaXNwYXRjaCxsPW4ucGVuZGluZyxpPXQubWVtb2l6ZWRTdGF0ZTtpZihsIT09bnVsbCl7bi5wZW5kaW5nPW51bGw7dmFyIG89bD1sLm5leHQ7ZG8gaT1lKGksby5hY3Rpb24pLG89by5uZXh0O3doaWxlKG8hPT1sKTtVZShpLHQubWVtb2l6ZWRTdGF0ZSl8fChnZT0hMCksdC5tZW1vaXplZFN0YXRlPWksdC5iYXNlUXVldWU9PT1udWxsJiYodC5iYXNlU3RhdGU9aSksbi5sYXN0UmVuZGVyZWRTdGF0ZT1pfXJldHVybltpLHJdfWZ1bmN0aW9uIHlhKCl7fWZ1bmN0aW9uIGdhKGUsdCl7dmFyIG49WSxyPU9lKCksbD10KCksaT0hVWUoci5tZW1vaXplZFN0YXRlLGwpO2lmKGkmJihyLm1lbW9pemVkU3RhdGU9bCxnZT0hMCkscj1yLnF1ZXVlLFBvKFNhLmJpbmQobnVsbCxuLHIsZSksW2VdKSxyLmdldFNuYXBzaG90IT09dHx8aXx8cmUhPT1udWxsJiZyZS5tZW1vaXplZFN0YXRlLnRhZyYxKXtpZihuLmZsYWdzfD0yMDQ4LGVyKDkseGEuYmluZChudWxsLG4scixsLHQpLHZvaWQgMCxudWxsKSxsZT09PW51bGwpdGhyb3cgRXJyb3IoeCgzNDkpKTtEdCYzMHx8d2Eobix0LGwpfXJldHVybiBsfWZ1bmN0aW9uIHdhKGUsdCxuKXtlLmZsYWdzfD0xNjM4NCxlPXtnZXRTbmFwc2hvdDp0LHZhbHVlOm59LHQ9WS51cGRhdGVRdWV1ZSx0PT09bnVsbD8odD17bGFzdEVmZmVjdDpudWxsLHN0b3JlczpudWxsfSxZLnVwZGF0ZVF1ZXVlPXQsdC5zdG9yZXM9W2VdKToobj10LnN0b3JlcyxuPT09bnVsbD90LnN0b3Jlcz1bZV06bi5wdXNoKGUpKX1mdW5jdGlvbiB4YShlLHQsbixyKXt0LnZhbHVlPW4sdC5nZXRTbmFwc2hvdD1yLGthKHQpJiZqYShlKX1mdW5jdGlvbiBTYShlLHQsbil7cmV0dXJuIG4oZnVuY3Rpb24oKXtrYSh0KSYmamEoZSl9KX1mdW5jdGlvbiBrYShlKXt2YXIgdD1lLmdldFNuYXBzaG90O2U9ZS52YWx1ZTt0cnl7dmFyIG49dCgpO3JldHVybiFVZShlLG4pfWNhdGNoe3JldHVybiEwfX1mdW5jdGlvbiBqYShlKXt2YXIgdD1iZShlLDEpO3QhPT1udWxsJiZBZSh0LGUsMSwtMSl9ZnVuY3Rpb24genMoZSl7dmFyIHQ9VmUoKTtyZXR1cm4gdHlwZW9mIGU9PSJmdW5jdGlvbiImJihlPWUoKSksdC5tZW1vaXplZFN0YXRlPXQuYmFzZVN0YXRlPWUsZT17cGVuZGluZzpudWxsLGludGVybGVhdmVkOm51bGwsbGFuZXM6MCxkaXNwYXRjaDpudWxsLGxhc3RSZW5kZXJlZFJlZHVjZXI6Ym4sbGFzdFJlbmRlcmVkU3RhdGU6ZX0sdC5xdWV1ZT1lLGU9ZS5kaXNwYXRjaD1kZi5iaW5kKG51bGwsWSxlKSxbdC5tZW1vaXplZFN0YXRlLGVdfWZ1bmN0aW9uIGVyKGUsdCxuLHIpe3JldHVybiBlPXt0YWc6ZSxjcmVhdGU6dCxkZXN0cm95Om4sZGVwczpyLG5leHQ6bnVsbH0sdD1ZLnVwZGF0ZVF1ZXVlLHQ9PT1udWxsPyh0PXtsYXN0RWZmZWN0Om51bGwsc3RvcmVzOm51bGx9LFkudXBkYXRlUXVldWU9dCx0Lmxhc3RFZmZlY3Q9ZS5uZXh0PWUpOihuPXQubGFzdEVmZmVjdCxuPT09bnVsbD90Lmxhc3RFZmZlY3Q9ZS5uZXh0PWU6KHI9bi5uZXh0LG4ubmV4dD1lLGUubmV4dD1yLHQubGFzdEVmZmVjdD1lKSksZX1mdW5jdGlvbiBOYSgpe3JldHVybiBPZSgpLm1lbW9pemVkU3RhdGV9ZnVuY3Rpb24gT3IoZSx0LG4scil7dmFyIGw9VmUoKTtZLmZsYWdzfD1lLGwubWVtb2l6ZWRTdGF0ZT1lcigxfHQsbix2b2lkIDAscj09PXZvaWQgMD9udWxsOnIpfWZ1bmN0aW9uIG1sKGUsdCxuLHIpe3ZhciBsPU9lKCk7cj1yPT09dm9pZCAwP251bGw6cjt2YXIgaT12b2lkIDA7aWYodGUhPT1udWxsKXt2YXIgbz10ZS5tZW1vaXplZFN0YXRlO2lmKGk9by5kZXN0cm95LHIhPT1udWxsJiZFbyhyLG8uZGVwcykpe2wubWVtb2l6ZWRTdGF0ZT1lcih0LG4saSxyKTtyZXR1cm59fVkuZmxhZ3N8PWUsbC5tZW1vaXplZFN0YXRlPWVyKDF8dCxuLGkscil9ZnVuY3Rpb24gVHMoZSx0KXtyZXR1cm4gT3IoODM5MDY1Niw4LGUsdCl9ZnVuY3Rpb24gUG8oZSx0KXtyZXR1cm4gbWwoMjA0OCw4LGUsdCl9ZnVuY3Rpb24gRWEoZSx0KXtyZXR1cm4gbWwoNCwyLGUsdCl9ZnVuY3Rpb24gQ2EoZSx0KXtyZXR1cm4gbWwoNCw0LGUsdCl9ZnVuY3Rpb24gX2EoZSx0KXtpZih0eXBlb2YgdD09ImZ1bmN0aW9uIilyZXR1cm4gZT1lKCksdChlKSxmdW5jdGlvbigpe3QobnVsbCl9O2lmKHQhPW51bGwpcmV0dXJuIGU9ZSgpLHQuY3VycmVudD1lLGZ1bmN0aW9uKCl7dC5jdXJyZW50PW51bGx9fWZ1bmN0aW9uIFBhKGUsdCxuKXtyZXR1cm4gbj1uIT1udWxsP24uY29uY2F0KFtlXSk6bnVsbCxtbCg0LDQsX2EuYmluZChudWxsLHQsZSksbil9ZnVuY3Rpb24gem8oKXt9ZnVuY3Rpb24gemEoZSx0KXt2YXIgbj1PZSgpO3Q9dD09PXZvaWQgMD9udWxsOnQ7dmFyIHI9bi5tZW1vaXplZFN0YXRlO3JldHVybiByIT09bnVsbCYmdCE9PW51bGwmJkVvKHQsclsxXSk/clswXToobi5tZW1vaXplZFN0YXRlPVtlLHRdLGUpfWZ1bmN0aW9uIFRhKGUsdCl7dmFyIG49T2UoKTt0PXQ9PT12b2lkIDA/bnVsbDp0O3ZhciByPW4ubWVtb2l6ZWRTdGF0ZTtyZXR1cm4gciE9PW51bGwmJnQhPT1udWxsJiZFbyh0LHJbMV0pP3JbMF06KGU9ZSgpLG4ubWVtb2l6ZWRTdGF0ZT1bZSx0XSxlKX1mdW5jdGlvbiBMYShlLHQsbil7cmV0dXJuIER0JjIxPyhVZShuLHQpfHwobj1NdSgpLFkubGFuZXN8PW4sTXR8PW4sZS5iYXNlU3RhdGU9ITApLHQpOihlLmJhc2VTdGF0ZSYmKGUuYmFzZVN0YXRlPSExLGdlPSEwKSxlLm1lbW9pemVkU3RhdGU9bil9ZnVuY3Rpb24gYWYoZSx0KXt2YXIgbj1CO0I9biE9PTAmJjQ+bj9uOjQsZSghMCk7dmFyIHI9S2wudHJhbnNpdGlvbjtLbC50cmFuc2l0aW9uPXt9O3RyeXtlKCExKSx0KCl9ZmluYWxseXtCPW4sS2wudHJhbnNpdGlvbj1yfX1mdW5jdGlvbiBSYSgpe3JldHVybiBPZSgpLm1lbW9pemVkU3RhdGV9ZnVuY3Rpb24gY2YoZSx0LG4pe3ZhciByPW10KGUpO2lmKG49e2xhbmU6cixhY3Rpb246bixoYXNFYWdlclN0YXRlOiExLGVhZ2VyU3RhdGU6bnVsbCxuZXh0Om51bGx9LE9hKGUpKUlhKHQsbik7ZWxzZSBpZihuPWhhKGUsdCxuLHIpLG4hPT1udWxsKXt2YXIgbD1oZSgpO0FlKG4sZSxyLGwpLERhKG4sdCxyKX19ZnVuY3Rpb24gZGYoZSx0LG4pe3ZhciByPW10KGUpLGw9e2xhbmU6cixhY3Rpb246bixoYXNFYWdlclN0YXRlOiExLGVhZ2VyU3RhdGU6bnVsbCxuZXh0Om51bGx9O2lmKE9hKGUpKUlhKHQsbCk7ZWxzZXt2YXIgaT1lLmFsdGVybmF0ZTtpZihlLmxhbmVzPT09MCYmKGk9PT1udWxsfHxpLmxhbmVzPT09MCkmJihpPXQubGFzdFJlbmRlcmVkUmVkdWNlcixpIT09bnVsbCkpdHJ5e3ZhciBvPXQubGFzdFJlbmRlcmVkU3RhdGUsdT1pKG8sbik7aWYobC5oYXNFYWdlclN0YXRlPSEwLGwuZWFnZXJTdGF0ZT11LFVlKHUsbykpe3ZhciBhPXQuaW50ZXJsZWF2ZWQ7YT09PW51bGw/KGwubmV4dD1sLHhvKHQpKToobC5uZXh0PWEubmV4dCxhLm5leHQ9bCksdC5pbnRlcmxlYXZlZD1sO3JldHVybn19Y2F0Y2h7fWZpbmFsbHl7fW49aGEoZSx0LGwsciksbiE9PW51bGwmJihsPWhlKCksQWUobixlLHIsbCksRGEobix0LHIpKX19ZnVuY3Rpb24gT2EoZSl7dmFyIHQ9ZS5hbHRlcm5hdGU7cmV0dXJuIGU9PT1ZfHx0IT09bnVsbCYmdD09PVl9ZnVuY3Rpb24gSWEoZSx0KXtEbj10bD0hMDt2YXIgbj1lLnBlbmRpbmc7bj09PW51bGw/dC5uZXh0PXQ6KHQubmV4dD1uLm5leHQsbi5uZXh0PXQpLGUucGVuZGluZz10fWZ1bmN0aW9uIERhKGUsdCxuKXtpZihuJjQxOTQyNDApe3ZhciByPXQubGFuZXM7ciY9ZS5wZW5kaW5nTGFuZXMsbnw9cix0LmxhbmVzPW4saW8oZSxuKX19dmFyIG5sPXtyZWFkQ29udGV4dDpSZSx1c2VDYWxsYmFjazphZSx1c2VDb250ZXh0OmFlLHVzZUVmZmVjdDphZSx1c2VJbXBlcmF0aXZlSGFuZGxlOmFlLHVzZUluc2VydGlvbkVmZmVjdDphZSx1c2VMYXlvdXRFZmZlY3Q6YWUsdXNlTWVtbzphZSx1c2VSZWR1Y2VyOmFlLHVzZVJlZjphZSx1c2VTdGF0ZTphZSx1c2VEZWJ1Z1ZhbHVlOmFlLHVzZURlZmVycmVkVmFsdWU6YWUsdXNlVHJhbnNpdGlvbjphZSx1c2VNdXRhYmxlU291cmNlOmFlLHVzZVN5bmNFeHRlcm5hbFN0b3JlOmFlLHVzZUlkOmFlLHVuc3RhYmxlX2lzTmV3UmVjb25jaWxlcjohMX0sZmY9e3JlYWRDb250ZXh0OlJlLHVzZUNhbGxiYWNrOmZ1bmN0aW9uKGUsdCl7cmV0dXJuIFZlKCkubWVtb2l6ZWRTdGF0ZT1bZSx0PT09dm9pZCAwP251bGw6dF0sZX0sdXNlQ29udGV4dDpSZSx1c2VFZmZlY3Q6VHMsdXNlSW1wZXJhdGl2ZUhhbmRsZTpmdW5jdGlvbihlLHQsbil7cmV0dXJuIG49biE9bnVsbD9uLmNvbmNhdChbZV0pOm51bGwsT3IoNDE5NDMwOCw0LF9hLmJpbmQobnVsbCx0LGUpLG4pfSx1c2VMYXlvdXRFZmZlY3Q6ZnVuY3Rpb24oZSx0KXtyZXR1cm4gT3IoNDE5NDMwOCw0LGUsdCl9LHVzZUluc2VydGlvbkVmZmVjdDpmdW5jdGlvbihlLHQpe3JldHVybiBPcig0LDIsZSx0KX0sdXNlTWVtbzpmdW5jdGlvbihlLHQpe3ZhciBuPVZlKCk7cmV0dXJuIHQ9dD09PXZvaWQgMD9udWxsOnQsZT1lKCksbi5tZW1vaXplZFN0YXRlPVtlLHRdLGV9LHVzZVJlZHVjZXI6ZnVuY3Rpb24oZSx0LG4pe3ZhciByPVZlKCk7cmV0dXJuIHQ9biE9PXZvaWQgMD9uKHQpOnQsci5tZW1vaXplZFN0YXRlPXIuYmFzZVN0YXRlPXQsZT17cGVuZGluZzpudWxsLGludGVybGVhdmVkOm51bGwsbGFuZXM6MCxkaXNwYXRjaDpudWxsLGxhc3RSZW5kZXJlZFJlZHVjZXI6ZSxsYXN0UmVuZGVyZWRTdGF0ZTp0fSxyLnF1ZXVlPWUsZT1lLmRpc3BhdGNoPWNmLmJpbmQobnVsbCxZLGUpLFtyLm1lbW9pemVkU3RhdGUsZV19LHVzZVJlZjpmdW5jdGlvbihlKXt2YXIgdD1WZSgpO3JldHVybiBlPXtjdXJyZW50OmV9LHQubWVtb2l6ZWRTdGF0ZT1lfSx1c2VTdGF0ZTp6cyx1c2VEZWJ1Z1ZhbHVlOnpvLHVzZURlZmVycmVkVmFsdWU6ZnVuY3Rpb24oZSl7cmV0dXJuIFZlKCkubWVtb2l6ZWRTdGF0ZT1lfSx1c2VUcmFuc2l0aW9uOmZ1bmN0aW9uKCl7dmFyIGU9enMoITEpLHQ9ZVswXTtyZXR1cm4gZT1hZi5iaW5kKG51bGwsZVsxXSksVmUoKS5tZW1vaXplZFN0YXRlPWUsW3QsZV19LHVzZU11dGFibGVTb3VyY2U6ZnVuY3Rpb24oKXt9LHVzZVN5bmNFeHRlcm5hbFN0b3JlOmZ1bmN0aW9uKGUsdCxuKXt2YXIgcj1ZLGw9VmUoKTtpZihRKXtpZihuPT09dm9pZCAwKXRocm93IEVycm9yKHgoNDA3KSk7bj1uKCl9ZWxzZXtpZihuPXQoKSxsZT09PW51bGwpdGhyb3cgRXJyb3IoeCgzNDkpKTtEdCYzMHx8d2Eocix0LG4pfWwubWVtb2l6ZWRTdGF0ZT1uO3ZhciBpPXt2YWx1ZTpuLGdldFNuYXBzaG90OnR9O3JldHVybiBsLnF1ZXVlPWksVHMoU2EuYmluZChudWxsLHIsaSxlKSxbZV0pLHIuZmxhZ3N8PTIwNDgsZXIoOSx4YS5iaW5kKG51bGwscixpLG4sdCksdm9pZCAwLG51bGwpLG59LHVzZUlkOmZ1bmN0aW9uKCl7dmFyIGU9VmUoKSx0PWxlLmlkZW50aWZpZXJQcmVmaXg7aWYoUSl7dmFyIG49WGUscj1ZZTtuPShyJn4oMTw8MzItJGUociktMSkpLnRvU3RyaW5nKDMyKStuLHQ9IjoiK3QrIlIiK24sbj1xbisrLDA8biYmKHQrPSJIIituLnRvU3RyaW5nKDMyKSksdCs9IjoifWVsc2Ugbj11ZisrLHQ9IjoiK3QrInIiK24udG9TdHJpbmcoMzIpKyI6IjtyZXR1cm4gZS5tZW1vaXplZFN0YXRlPXR9LHVuc3RhYmxlX2lzTmV3UmVjb25jaWxlcjohMX0scGY9e3JlYWRDb250ZXh0OlJlLHVzZUNhbGxiYWNrOnphLHVzZUNvbnRleHQ6UmUsdXNlRWZmZWN0OlBvLHVzZUltcGVyYXRpdmVIYW5kbGU6UGEsdXNlSW5zZXJ0aW9uRWZmZWN0OkVhLHVzZUxheW91dEVmZmVjdDpDYSx1c2VNZW1vOlRhLHVzZVJlZHVjZXI6UWwsdXNlUmVmOk5hLHVzZVN0YXRlOmZ1bmN0aW9uKCl7cmV0dXJuIFFsKGJuKX0sdXNlRGVidWdWYWx1ZTp6byx1c2VEZWZlcnJlZFZhbHVlOmZ1bmN0aW9uKGUpe3ZhciB0PU9lKCk7cmV0dXJuIExhKHQsdGUubWVtb2l6ZWRTdGF0ZSxlKX0sdXNlVHJhbnNpdGlvbjpmdW5jdGlvbigpe3ZhciBlPVFsKGJuKVswXSx0PU9lKCkubWVtb2l6ZWRTdGF0ZTtyZXR1cm5bZSx0XX0sdXNlTXV0YWJsZVNvdXJjZTp5YSx1c2VTeW5jRXh0ZXJuYWxTdG9yZTpnYSx1c2VJZDpSYSx1bnN0YWJsZV9pc05ld1JlY29uY2lsZXI6ITF9LGhmPXtyZWFkQ29udGV4dDpSZSx1c2VDYWxsYmFjazp6YSx1c2VDb250ZXh0OlJlLHVzZUVmZmVjdDpQbyx1c2VJbXBlcmF0aXZlSGFuZGxlOlBhLHVzZUluc2VydGlvbkVmZmVjdDpFYSx1c2VMYXlvdXRFZmZlY3Q6Q2EsdXNlTWVtbzpUYSx1c2VSZWR1Y2VyOkdsLHVzZVJlZjpOYSx1c2VTdGF0ZTpmdW5jdGlvbigpe3JldHVybiBHbChibil9LHVzZURlYnVnVmFsdWU6em8sdXNlRGVmZXJyZWRWYWx1ZTpmdW5jdGlvbihlKXt2YXIgdD1PZSgpO3JldHVybiB0ZT09PW51bGw/dC5tZW1vaXplZFN0YXRlPWU6TGEodCx0ZS5tZW1vaXplZFN0YXRlLGUpfSx1c2VUcmFuc2l0aW9uOmZ1bmN0aW9uKCl7dmFyIGU9R2woYm4pWzBdLHQ9T2UoKS5tZW1vaXplZFN0YXRlO3JldHVybltlLHRdfSx1c2VNdXRhYmxlU291cmNlOnlhLHVzZVN5bmNFeHRlcm5hbFN0b3JlOmdhLHVzZUlkOlJhLHVuc3RhYmxlX2lzTmV3UmVjb25jaWxlcjohMX07ZnVuY3Rpb24gRGUoZSx0KXtpZihlJiZlLmRlZmF1bHRQcm9wcyl7dD1YKHt9LHQpLGU9ZS5kZWZhdWx0UHJvcHM7Zm9yKHZhciBuIGluIGUpdFtuXT09PXZvaWQgMCYmKHRbbl09ZVtuXSk7cmV0dXJuIHR9cmV0dXJuIHR9ZnVuY3Rpb24gemkoZSx0LG4scil7dD1lLm1lbW9pemVkU3RhdGUsbj1uKHIsdCksbj1uPT1udWxsP3Q6WCh7fSx0LG4pLGUubWVtb2l6ZWRTdGF0ZT1uLGUubGFuZXM9PT0wJiYoZS51cGRhdGVRdWV1ZS5iYXNlU3RhdGU9bil9dmFyIHZsPXtpc01vdW50ZWQ6ZnVuY3Rpb24oZSl7cmV0dXJuKGU9ZS5fcmVhY3RJbnRlcm5hbHMpP0F0KGUpPT09ZTohMX0sZW5xdWV1ZVNldFN0YXRlOmZ1bmN0aW9uKGUsdCxuKXtlPWUuX3JlYWN0SW50ZXJuYWxzO3ZhciByPWhlKCksbD1tdChlKSxpPVplKHIsbCk7aS5wYXlsb2FkPXQsbiE9bnVsbCYmKGkuY2FsbGJhY2s9biksdD1wdChlLGksbCksdCE9PW51bGwmJihBZSh0LGUsbCxyKSxMcih0LGUsbCkpfSxlbnF1ZXVlUmVwbGFjZVN0YXRlOmZ1bmN0aW9uKGUsdCxuKXtlPWUuX3JlYWN0SW50ZXJuYWxzO3ZhciByPWhlKCksbD1tdChlKSxpPVplKHIsbCk7aS50YWc9MSxpLnBheWxvYWQ9dCxuIT1udWxsJiYoaS5jYWxsYmFjaz1uKSx0PXB0KGUsaSxsKSx0IT09bnVsbCYmKEFlKHQsZSxsLHIpLExyKHQsZSxsKSl9LGVucXVldWVGb3JjZVVwZGF0ZTpmdW5jdGlvbihlLHQpe2U9ZS5fcmVhY3RJbnRlcm5hbHM7dmFyIG49aGUoKSxyPW10KGUpLGw9WmUobixyKTtsLnRhZz0yLHQhPW51bGwmJihsLmNhbGxiYWNrPXQpLHQ9cHQoZSxsLHIpLHQhPT1udWxsJiYoQWUodCxlLHIsbiksTHIodCxlLHIpKX19O2Z1bmN0aW9uIExzKGUsdCxuLHIsbCxpLG8pe3JldHVybiBlPWUuc3RhdGVOb2RlLHR5cGVvZiBlLnNob3VsZENvbXBvbmVudFVwZGF0ZT09ImZ1bmN0aW9uIj9lLnNob3VsZENvbXBvbmVudFVwZGF0ZShyLGksbyk6dC5wcm90b3R5cGUmJnQucHJvdG90eXBlLmlzUHVyZVJlYWN0Q29tcG9uZW50PyFRbihuLHIpfHwhUW4obCxpKTohMH1mdW5jdGlvbiBNYShlLHQsbil7dmFyIHI9ITEsbD1ndCxpPXQuY29udGV4dFR5cGU7cmV0dXJuIHR5cGVvZiBpPT0ib2JqZWN0IiYmaSE9PW51bGw/aT1SZShpKToobD14ZSh0KT9PdDpmZS5jdXJyZW50LHI9dC5jb250ZXh0VHlwZXMsaT0ocj1yIT1udWxsKT91bihlLGwpOmd0KSx0PW5ldyB0KG4saSksZS5tZW1vaXplZFN0YXRlPXQuc3RhdGUhPT1udWxsJiZ0LnN0YXRlIT09dm9pZCAwP3Quc3RhdGU6bnVsbCx0LnVwZGF0ZXI9dmwsZS5zdGF0ZU5vZGU9dCx0Ll9yZWFjdEludGVybmFscz1lLHImJihlPWUuc3RhdGVOb2RlLGUuX19yZWFjdEludGVybmFsTWVtb2l6ZWRVbm1hc2tlZENoaWxkQ29udGV4dD1sLGUuX19yZWFjdEludGVybmFsTWVtb2l6ZWRNYXNrZWRDaGlsZENvbnRleHQ9aSksdH1mdW5jdGlvbiBScyhlLHQsbixyKXtlPXQuc3RhdGUsdHlwZW9mIHQuY29tcG9uZW50V2lsbFJlY2VpdmVQcm9wcz09ImZ1bmN0aW9uIiYmdC5jb21wb25lbnRXaWxsUmVjZWl2ZVByb3BzKG4sciksdHlwZW9mIHQuVU5TQUZFX2NvbXBvbmVudFdpbGxSZWNlaXZlUHJvcHM9PSJmdW5jdGlvbiImJnQuVU5TQUZFX2NvbXBvbmVudFdpbGxSZWNlaXZlUHJvcHMobixyKSx0LnN0YXRlIT09ZSYmdmwuZW5xdWV1ZVJlcGxhY2VTdGF0ZSh0LHQuc3RhdGUsbnVsbCl9ZnVuY3Rpb24gVGkoZSx0LG4scil7dmFyIGw9ZS5zdGF0ZU5vZGU7bC5wcm9wcz1uLGwuc3RhdGU9ZS5tZW1vaXplZFN0YXRlLGwucmVmcz17fSxTbyhlKTt2YXIgaT10LmNvbnRleHRUeXBlO3R5cGVvZiBpPT0ib2JqZWN0IiYmaSE9PW51bGw/bC5jb250ZXh0PVJlKGkpOihpPXhlKHQpP090OmZlLmN1cnJlbnQsbC5jb250ZXh0PXVuKGUsaSkpLGwuc3RhdGU9ZS5tZW1vaXplZFN0YXRlLGk9dC5nZXREZXJpdmVkU3RhdGVGcm9tUHJvcHMsdHlwZW9mIGk9PSJmdW5jdGlvbiImJih6aShlLHQsaSxuKSxsLnN0YXRlPWUubWVtb2l6ZWRTdGF0ZSksdHlwZW9mIHQuZ2V0RGVyaXZlZFN0YXRlRnJvbVByb3BzPT0iZnVuY3Rpb24ifHx0eXBlb2YgbC5nZXRTbmFwc2hvdEJlZm9yZVVwZGF0ZT09ImZ1bmN0aW9uInx8dHlwZW9mIGwuVU5TQUZFX2NvbXBvbmVudFdpbGxNb3VudCE9ImZ1bmN0aW9uIiYmdHlwZW9mIGwuY29tcG9uZW50V2lsbE1vdW50IT0iZnVuY3Rpb24ifHwodD1sLnN0YXRlLHR5cGVvZiBsLmNvbXBvbmVudFdpbGxNb3VudD09ImZ1bmN0aW9uIiYmbC5jb21wb25lbnRXaWxsTW91bnQoKSx0eXBlb2YgbC5VTlNBRkVfY29tcG9uZW50V2lsbE1vdW50PT0iZnVuY3Rpb24iJiZsLlVOU0FGRV9jb21wb25lbnRXaWxsTW91bnQoKSx0IT09bC5zdGF0ZSYmdmwuZW5xdWV1ZVJlcGxhY2VTdGF0ZShsLGwuc3RhdGUsbnVsbCksYnIoZSxuLGwsciksbC5zdGF0ZT1lLm1lbW9pemVkU3RhdGUpLHR5cGVvZiBsLmNvbXBvbmVudERpZE1vdW50PT0iZnVuY3Rpb24iJiYoZS5mbGFnc3w9NDE5NDMwOCl9ZnVuY3Rpb24gZm4oZSx0KXt0cnl7dmFyIG49IiIscj10O2RvIG4rPUJjKHIpLHI9ci5yZXR1cm47d2hpbGUocik7dmFyIGw9bn1jYXRjaChpKXtsPWAKRXJyb3IgZ2VuZXJhdGluZyBzdGFjazogYCtpLm1lc3NhZ2UrYApgK2kuc3RhY2t9cmV0dXJue3ZhbHVlOmUsc291cmNlOnQsc3RhY2s6bCxkaWdlc3Q6bnVsbH19ZnVuY3Rpb24gWWwoZSx0LG4pe3JldHVybnt2YWx1ZTplLHNvdXJjZTpudWxsLHN0YWNrOm4/P251bGwsZGlnZXN0OnQ/P251bGx9fWZ1bmN0aW9uIExpKGUsdCl7dHJ5e2NvbnNvbGUuZXJyb3IodC52YWx1ZSl9Y2F0Y2gobil7c2V0VGltZW91dChmdW5jdGlvbigpe3Rocm93IG59KX19dmFyIG1mPXR5cGVvZiBXZWFrTWFwPT0iZnVuY3Rpb24iP1dlYWtNYXA6TWFwO2Z1bmN0aW9uIEZhKGUsdCxuKXtuPVplKC0xLG4pLG4udGFnPTMsbi5wYXlsb2FkPXtlbGVtZW50Om51bGx9O3ZhciByPXQudmFsdWU7cmV0dXJuIG4uY2FsbGJhY2s9ZnVuY3Rpb24oKXtsbHx8KGxsPSEwLEJpPXIpLExpKGUsdCl9LG59ZnVuY3Rpb24gJGEoZSx0LG4pe249WmUoLTEsbiksbi50YWc9Mzt2YXIgcj1lLnR5cGUuZ2V0RGVyaXZlZFN0YXRlRnJvbUVycm9yO2lmKHR5cGVvZiByPT0iZnVuY3Rpb24iKXt2YXIgbD10LnZhbHVlO24ucGF5bG9hZD1mdW5jdGlvbigpe3JldHVybiByKGwpfSxuLmNhbGxiYWNrPWZ1bmN0aW9uKCl7TGkoZSx0KX19dmFyIGk9ZS5zdGF0ZU5vZGU7cmV0dXJuIGkhPT1udWxsJiZ0eXBlb2YgaS5jb21wb25lbnREaWRDYXRjaD09ImZ1bmN0aW9uIiYmKG4uY2FsbGJhY2s9ZnVuY3Rpb24oKXtMaShlLHQpLHR5cGVvZiByIT0iZnVuY3Rpb24iJiYoaHQ9PT1udWxsP2h0PW5ldyBTZXQoW3RoaXNdKTpodC5hZGQodGhpcykpO3ZhciBvPXQuc3RhY2s7dGhpcy5jb21wb25lbnREaWRDYXRjaCh0LnZhbHVlLHtjb21wb25lbnRTdGFjazpvIT09bnVsbD9vOiIifSl9KSxufWZ1bmN0aW9uIE9zKGUsdCxuKXt2YXIgcj1lLnBpbmdDYWNoZTtpZihyPT09bnVsbCl7cj1lLnBpbmdDYWNoZT1uZXcgbWY7dmFyIGw9bmV3IFNldDtyLnNldCh0LGwpfWVsc2UgbD1yLmdldCh0KSxsPT09dm9pZCAwJiYobD1uZXcgU2V0LHIuc2V0KHQsbCkpO2wuaGFzKG4pfHwobC5hZGQobiksZT16Zi5iaW5kKG51bGwsZSx0LG4pLHQudGhlbihlLGUpKX1mdW5jdGlvbiBJcyhlKXtkb3t2YXIgdDtpZigodD1lLnRhZz09PTEzKSYmKHQ9ZS5tZW1vaXplZFN0YXRlLHQ9dCE9PW51bGw/dC5kZWh5ZHJhdGVkIT09bnVsbDohMCksdClyZXR1cm4gZTtlPWUucmV0dXJufXdoaWxlKGUhPT1udWxsKTtyZXR1cm4gbnVsbH1mdW5jdGlvbiBEcyhlLHQsbixyLGwpe3JldHVybiBlLm1vZGUmMT8oZS5mbGFnc3w9NjU1MzYsZS5sYW5lcz1sLGUpOihlPT09dD9lLmZsYWdzfD02NTUzNjooZS5mbGFnc3w9MTI4LG4uZmxhZ3N8PTEzMTA3MixuLmZsYWdzJj0tNTI4MDUsbi50YWc9PT0xJiYobi5hbHRlcm5hdGU9PT1udWxsP24udGFnPTE3Oih0PVplKC0xLDEpLHQudGFnPTIscHQobix0LDEpKSksbi5sYW5lc3w9MSksZSl9dmFyIHZmPXR0LlJlYWN0Q3VycmVudE93bmVyLGdlPSExO2Z1bmN0aW9uIHBlKGUsdCxuLHIpe3QuY2hpbGQ9ZT09PW51bGw/cGEodCxudWxsLG4scik6Y24odCxlLmNoaWxkLG4scil9ZnVuY3Rpb24gTXMoZSx0LG4scixsKXtuPW4ucmVuZGVyO3ZhciBpPXQucmVmO3JldHVybiBsbih0LGwpLHI9Q28oZSx0LG4scixpLGwpLG49X28oKSxlIT09bnVsbCYmIWdlPyh0LnVwZGF0ZVF1ZXVlPWUudXBkYXRlUXVldWUsdC5mbGFncyY9LTIwNTMsZS5sYW5lcyY9fmwsZXQoZSx0LGwpKTooUSYmbiYmaG8odCksdC5mbGFnc3w9MSxwZShlLHQscixsKSx0LmNoaWxkKX1mdW5jdGlvbiBGcyhlLHQsbixyLGwpe2lmKGU9PT1udWxsKXt2YXIgaT1uLnR5cGU7cmV0dXJuIHR5cGVvZiBpPT0iZnVuY3Rpb24iJiYhRm8oaSkmJmkuZGVmYXVsdFByb3BzPT09dm9pZCAwJiZuLmNvbXBhcmU9PT1udWxsJiZuLmRlZmF1bHRQcm9wcz09PXZvaWQgMD8odC50YWc9MTUsdC50eXBlPWksQWEoZSx0LGkscixsKSk6KGU9RnIobi50eXBlLG51bGwscix0LHQubW9kZSxsKSxlLnJlZj10LnJlZixlLnJldHVybj10LHQuY2hpbGQ9ZSl9aWYoaT1lLmNoaWxkLCEoZS5sYW5lcyZsKSl7dmFyIG89aS5tZW1vaXplZFByb3BzO2lmKG49bi5jb21wYXJlLG49biE9PW51bGw/bjpRbixuKG8scikmJmUucmVmPT09dC5yZWYpcmV0dXJuIGV0KGUsdCxsKX1yZXR1cm4gdC5mbGFnc3w9MSxlPXZ0KGksciksZS5yZWY9dC5yZWYsZS5yZXR1cm49dCx0LmNoaWxkPWV9ZnVuY3Rpb24gQWEoZSx0LG4scixsKXtpZihlIT09bnVsbCl7dmFyIGk9ZS5tZW1vaXplZFByb3BzO2lmKFFuKGkscikmJmUucmVmPT09dC5yZWYpaWYoZ2U9ITEsdC5wZW5kaW5nUHJvcHM9cj1pLChlLmxhbmVzJmwpIT09MCllLmZsYWdzJjEzMTA3MiYmKGdlPSEwKTtlbHNlIHJldHVybiB0LmxhbmVzPWUubGFuZXMsZXQoZSx0LGwpfXJldHVybiBSaShlLHQsbixyLGwpfWZ1bmN0aW9uIFVhKGUsdCxuKXt2YXIgcj10LnBlbmRpbmdQcm9wcyxsPXIuY2hpbGRyZW4saT1lIT09bnVsbD9lLm1lbW9pemVkU3RhdGU6bnVsbDtpZihyLm1vZGU9PT0iaGlkZGVuIilpZighKHQubW9kZSYxKSl0Lm1lbW9pemVkU3RhdGU9e2Jhc2VMYW5lczowLGNhY2hlUG9vbDpudWxsLHRyYW5zaXRpb25zOm51bGx9LEgoYnQsa2UpLGtlfD1uO2Vsc2V7aWYoIShuJjEwNzM3NDE4MjQpKXJldHVybiBlPWkhPT1udWxsP2kuYmFzZUxhbmVzfG46bix0LmxhbmVzPXQuY2hpbGRMYW5lcz0xMDczNzQxODI0LHQubWVtb2l6ZWRTdGF0ZT17YmFzZUxhbmVzOmUsY2FjaGVQb29sOm51bGwsdHJhbnNpdGlvbnM6bnVsbH0sdC51cGRhdGVRdWV1ZT1udWxsLEgoYnQsa2UpLGtlfD1lLG51bGw7dC5tZW1vaXplZFN0YXRlPXtiYXNlTGFuZXM6MCxjYWNoZVBvb2w6bnVsbCx0cmFuc2l0aW9uczpudWxsfSxyPWkhPT1udWxsP2kuYmFzZUxhbmVzOm4sSChidCxrZSksa2V8PXJ9ZWxzZSBpIT09bnVsbD8ocj1pLmJhc2VMYW5lc3xuLHQubWVtb2l6ZWRTdGF0ZT1udWxsKTpyPW4sSChidCxrZSksa2V8PXI7cmV0dXJuIHBlKGUsdCxsLG4pLHQuY2hpbGR9ZnVuY3Rpb24gQmEoZSx0KXt2YXIgbj10LnJlZjsoZT09PW51bGwmJm4hPT1udWxsfHxlIT09bnVsbCYmZS5yZWYhPT1uKSYmKHQuZmxhZ3N8PTUxMix0LmZsYWdzfD0yMDk3MTUyKX1mdW5jdGlvbiBSaShlLHQsbixyLGwpe3ZhciBpPXhlKG4pP090OmZlLmN1cnJlbnQ7cmV0dXJuIGk9dW4odCxpKSxsbih0LGwpLG49Q28oZSx0LG4scixpLGwpLHI9X28oKSxlIT09bnVsbCYmIWdlPyh0LnVwZGF0ZVF1ZXVlPWUudXBkYXRlUXVldWUsdC5mbGFncyY9LTIwNTMsZS5sYW5lcyY9fmwsZXQoZSx0LGwpKTooUSYmciYmaG8odCksdC5mbGFnc3w9MSxwZShlLHQsbixsKSx0LmNoaWxkKX1mdW5jdGlvbiAkcyhlLHQsbixyLGwpe2lmKHhlKG4pKXt2YXIgaT0hMDtZcih0KX1lbHNlIGk9ITE7aWYobG4odCxsKSx0LnN0YXRlTm9kZT09PW51bGwpSXIoZSx0KSxNYSh0LG4sciksVGkodCxuLHIsbCkscj0hMDtlbHNlIGlmKGU9PT1udWxsKXt2YXIgbz10LnN0YXRlTm9kZSx1PXQubWVtb2l6ZWRQcm9wcztvLnByb3BzPXU7dmFyIGE9by5jb250ZXh0LGY9bi5jb250ZXh0VHlwZTt0eXBlb2YgZj09Im9iamVjdCImJmYhPT1udWxsP2Y9UmUoZik6KGY9eGUobik/T3Q6ZmUuY3VycmVudCxmPXVuKHQsZikpO3ZhciBoPW4uZ2V0RGVyaXZlZFN0YXRlRnJvbVByb3BzLHY9dHlwZW9mIGg9PSJmdW5jdGlvbiJ8fHR5cGVvZiBvLmdldFNuYXBzaG90QmVmb3JlVXBkYXRlPT0iZnVuY3Rpb24iO3Z8fHR5cGVvZiBvLlVOU0FGRV9jb21wb25lbnRXaWxsUmVjZWl2ZVByb3BzIT0iZnVuY3Rpb24iJiZ0eXBlb2Ygby5jb21wb25lbnRXaWxsUmVjZWl2ZVByb3BzIT0iZnVuY3Rpb24ifHwodSE9PXJ8fGEhPT1mKSYmUnModCxvLHIsZiksbHQ9ITE7dmFyIG09dC5tZW1vaXplZFN0YXRlO28uc3RhdGU9bSxicih0LHIsbyxsKSxhPXQubWVtb2l6ZWRTdGF0ZSx1IT09cnx8bSE9PWF8fHdlLmN1cnJlbnR8fGx0Pyh0eXBlb2YgaD09ImZ1bmN0aW9uIiYmKHppKHQsbixoLHIpLGE9dC5tZW1vaXplZFN0YXRlKSwodT1sdHx8THModCxuLHUscixtLGEsZikpPyh2fHx0eXBlb2Ygby5VTlNBRkVfY29tcG9uZW50V2lsbE1vdW50IT0iZnVuY3Rpb24iJiZ0eXBlb2Ygby5jb21wb25lbnRXaWxsTW91bnQhPSJmdW5jdGlvbiJ8fCh0eXBlb2Ygby5jb21wb25lbnRXaWxsTW91bnQ9PSJmdW5jdGlvbiImJm8uY29tcG9uZW50V2lsbE1vdW50KCksdHlwZW9mIG8uVU5TQUZFX2NvbXBvbmVudFdpbGxNb3VudD09ImZ1bmN0aW9uIiYmby5VTlNBRkVfY29tcG9uZW50V2lsbE1vdW50KCkpLHR5cGVvZiBvLmNvbXBvbmVudERpZE1vdW50PT0iZnVuY3Rpb24iJiYodC5mbGFnc3w9NDE5NDMwOCkpOih0eXBlb2Ygby5jb21wb25lbnREaWRNb3VudD09ImZ1bmN0aW9uIiYmKHQuZmxhZ3N8PTQxOTQzMDgpLHQubWVtb2l6ZWRQcm9wcz1yLHQubWVtb2l6ZWRTdGF0ZT1hKSxvLnByb3BzPXIsby5zdGF0ZT1hLG8uY29udGV4dD1mLHI9dSk6KHR5cGVvZiBvLmNvbXBvbmVudERpZE1vdW50PT0iZnVuY3Rpb24iJiYodC5mbGFnc3w9NDE5NDMwOCkscj0hMSl9ZWxzZXtvPXQuc3RhdGVOb2RlLG1hKGUsdCksdT10Lm1lbW9pemVkUHJvcHMsZj10LnR5cGU9PT10LmVsZW1lbnRUeXBlP3U6RGUodC50eXBlLHUpLG8ucHJvcHM9Zix2PXQucGVuZGluZ1Byb3BzLG09by5jb250ZXh0LGE9bi5jb250ZXh0VHlwZSx0eXBlb2YgYT09Im9iamVjdCImJmEhPT1udWxsP2E9UmUoYSk6KGE9eGUobik/T3Q6ZmUuY3VycmVudCxhPXVuKHQsYSkpO3ZhciB3PW4uZ2V0RGVyaXZlZFN0YXRlRnJvbVByb3BzOyhoPXR5cGVvZiB3PT0iZnVuY3Rpb24ifHx0eXBlb2Ygby5nZXRTbmFwc2hvdEJlZm9yZVVwZGF0ZT09ImZ1bmN0aW9uIil8fHR5cGVvZiBvLlVOU0FGRV9jb21wb25lbnRXaWxsUmVjZWl2ZVByb3BzIT0iZnVuY3Rpb24iJiZ0eXBlb2Ygby5jb21wb25lbnRXaWxsUmVjZWl2ZVByb3BzIT0iZnVuY3Rpb24ifHwodSE9PXZ8fG0hPT1hKSYmUnModCxvLHIsYSksbHQ9ITEsbT10Lm1lbW9pemVkU3RhdGUsby5zdGF0ZT1tLGJyKHQscixvLGwpO3ZhciBTPXQubWVtb2l6ZWRTdGF0ZTt1IT09dnx8bSE9PVN8fHdlLmN1cnJlbnR8fGx0Pyh0eXBlb2Ygdz09ImZ1bmN0aW9uIiYmKHppKHQsbix3LHIpLFM9dC5tZW1vaXplZFN0YXRlKSwoZj1sdHx8THModCxuLGYscixtLFMsYSl8fCExKT8oaHx8dHlwZW9mIG8uVU5TQUZFX2NvbXBvbmVudFdpbGxVcGRhdGUhPSJmdW5jdGlvbiImJnR5cGVvZiBvLmNvbXBvbmVudFdpbGxVcGRhdGUhPSJmdW5jdGlvbiJ8fCh0eXBlb2Ygby5jb21wb25lbnRXaWxsVXBkYXRlPT0iZnVuY3Rpb24iJiZvLmNvbXBvbmVudFdpbGxVcGRhdGUocixTLGEpLHR5cGVvZiBvLlVOU0FGRV9jb21wb25lbnRXaWxsVXBkYXRlPT0iZnVuY3Rpb24iJiZvLlVOU0FGRV9jb21wb25lbnRXaWxsVXBkYXRlKHIsUyxhKSksdHlwZW9mIG8uY29tcG9uZW50RGlkVXBkYXRlPT0iZnVuY3Rpb24iJiYodC5mbGFnc3w9NCksdHlwZW9mIG8uZ2V0U25hcHNob3RCZWZvcmVVcGRhdGU9PSJmdW5jdGlvbiImJih0LmZsYWdzfD0xMDI0KSk6KHR5cGVvZiBvLmNvbXBvbmVudERpZFVwZGF0ZSE9ImZ1bmN0aW9uInx8dT09PWUubWVtb2l6ZWRQcm9wcyYmbT09PWUubWVtb2l6ZWRTdGF0ZXx8KHQuZmxhZ3N8PTQpLHR5cGVvZiBvLmdldFNuYXBzaG90QmVmb3JlVXBkYXRlIT0iZnVuY3Rpb24ifHx1PT09ZS5tZW1vaXplZFByb3BzJiZtPT09ZS5tZW1vaXplZFN0YXRlfHwodC5mbGFnc3w9MTAyNCksdC5tZW1vaXplZFByb3BzPXIsdC5tZW1vaXplZFN0YXRlPVMpLG8ucHJvcHM9cixvLnN0YXRlPVMsby5jb250ZXh0PWEscj1mKToodHlwZW9mIG8uY29tcG9uZW50RGlkVXBkYXRlIT0iZnVuY3Rpb24ifHx1PT09ZS5tZW1vaXplZFByb3BzJiZtPT09ZS5tZW1vaXplZFN0YXRlfHwodC5mbGFnc3w9NCksdHlwZW9mIG8uZ2V0U25hcHNob3RCZWZvcmVVcGRhdGUhPSJmdW5jdGlvbiJ8fHU9PT1lLm1lbW9pemVkUHJvcHMmJm09PT1lLm1lbW9pemVkU3RhdGV8fCh0LmZsYWdzfD0xMDI0KSxyPSExKX1yZXR1cm4gT2koZSx0LG4scixpLGwpfWZ1bmN0aW9uIE9pKGUsdCxuLHIsbCxpKXtCYShlLHQpO3ZhciBvPSh0LmZsYWdzJjEyOCkhPT0wO2lmKCFyJiYhbylyZXR1cm4gbCYmanModCxuLCExKSxldChlLHQsaSk7cj10LnN0YXRlTm9kZSx2Zi5jdXJyZW50PXQ7dmFyIHU9byYmdHlwZW9mIG4uZ2V0RGVyaXZlZFN0YXRlRnJvbUVycm9yIT0iZnVuY3Rpb24iP251bGw6ci5yZW5kZXIoKTtyZXR1cm4gdC5mbGFnc3w9MSxlIT09bnVsbCYmbz8odC5jaGlsZD1jbih0LGUuY2hpbGQsbnVsbCxpKSx0LmNoaWxkPWNuKHQsbnVsbCx1LGkpKTpwZShlLHQsdSxpKSx0Lm1lbW9pemVkU3RhdGU9ci5zdGF0ZSxsJiZqcyh0LG4sITApLHQuY2hpbGR9ZnVuY3Rpb24gVmEoZSl7dmFyIHQ9ZS5zdGF0ZU5vZGU7dC5wZW5kaW5nQ29udGV4dD9rcyhlLHQucGVuZGluZ0NvbnRleHQsdC5wZW5kaW5nQ29udGV4dCE9PXQuY29udGV4dCk6dC5jb250ZXh0JiZrcyhlLHQuY29udGV4dCwhMSksa28oZSx0LmNvbnRhaW5lckluZm8pfWZ1bmN0aW9uIEFzKGUsdCxuLHIsbCl7cmV0dXJuIGFuKCksdm8obCksdC5mbGFnc3w9MjU2LHBlKGUsdCxuLHIpLHQuY2hpbGR9dmFyIElpPXtkZWh5ZHJhdGVkOm51bGwsdHJlZUNvbnRleHQ6bnVsbCxyZXRyeUxhbmU6MH07ZnVuY3Rpb24gRGkoZSl7cmV0dXJue2Jhc2VMYW5lczplLGNhY2hlUG9vbDpudWxsLHRyYW5zaXRpb25zOm51bGx9fWZ1bmN0aW9uIEhhKGUsdCxuKXt2YXIgcj10LnBlbmRpbmdQcm9wcyxsPUcuY3VycmVudCxpPSExLG89KHQuZmxhZ3MmMTI4KSE9PTAsdTtpZigodT1vKXx8KHU9ZSE9PW51bGwmJmUubWVtb2l6ZWRTdGF0ZT09PW51bGw/ITE6KGwmMikhPT0wKSx1PyhpPSEwLHQuZmxhZ3MmPS0xMjkpOihlPT09bnVsbHx8ZS5tZW1vaXplZFN0YXRlIT09bnVsbCkmJihsfD0xKSxIKEcsbCYxKSxlPT09bnVsbClyZXR1cm4gX2kodCksZT10Lm1lbW9pemVkU3RhdGUsZSE9PW51bGwmJihlPWUuZGVoeWRyYXRlZCxlIT09bnVsbCk/KHQubW9kZSYxP2UuZGF0YT09PSIkISI/dC5sYW5lcz04OnQubGFuZXM9MTA3Mzc0MTgyNDp0LmxhbmVzPTEsbnVsbCk6KG89ci5jaGlsZHJlbixlPXIuZmFsbGJhY2ssaT8ocj10Lm1vZGUsaT10LmNoaWxkLG89e21vZGU6ImhpZGRlbiIsY2hpbGRyZW46b30sIShyJjEpJiZpIT09bnVsbD8oaS5jaGlsZExhbmVzPTAsaS5wZW5kaW5nUHJvcHM9byk6aT13bChvLHIsMCxudWxsKSxlPVJ0KGUscixuLG51bGwpLGkucmV0dXJuPXQsZS5yZXR1cm49dCxpLnNpYmxpbmc9ZSx0LmNoaWxkPWksdC5jaGlsZC5tZW1vaXplZFN0YXRlPURpKG4pLHQubWVtb2l6ZWRTdGF0ZT1JaSxlKTpUbyh0LG8pKTtpZihsPWUubWVtb2l6ZWRTdGF0ZSxsIT09bnVsbCYmKHU9bC5kZWh5ZHJhdGVkLHUhPT1udWxsKSlyZXR1cm4geWYoZSx0LG8scix1LGwsbik7aWYoaSl7aT1yLmZhbGxiYWNrLG89dC5tb2RlLGw9ZS5jaGlsZCx1PWwuc2libGluZzt2YXIgYT17bW9kZToiaGlkZGVuIixjaGlsZHJlbjpyLmNoaWxkcmVufTtyZXR1cm4hKG8mMSkmJnQuY2hpbGQhPT1sPyhyPXQuY2hpbGQsci5jaGlsZExhbmVzPTAsci5wZW5kaW5nUHJvcHM9YSx0LmRlbGV0aW9ucz1udWxsKToocj12dChsLGEpLHIuc3VidHJlZUZsYWdzPWwuc3VidHJlZUZsYWdzJjE0NjgwMDY0KSx1IT09bnVsbD9pPXZ0KHUsaSk6KGk9UnQoaSxvLG4sbnVsbCksaS5mbGFnc3w9MiksaS5yZXR1cm49dCxyLnJldHVybj10LHIuc2libGluZz1pLHQuY2hpbGQ9cixyPWksaT10LmNoaWxkLG89ZS5jaGlsZC5tZW1vaXplZFN0YXRlLG89bz09PW51bGw/RGkobik6e2Jhc2VMYW5lczpvLmJhc2VMYW5lc3xuLGNhY2hlUG9vbDpudWxsLHRyYW5zaXRpb25zOm8udHJhbnNpdGlvbnN9LGkubWVtb2l6ZWRTdGF0ZT1vLGkuY2hpbGRMYW5lcz1lLmNoaWxkTGFuZXMmfm4sdC5tZW1vaXplZFN0YXRlPUlpLHJ9cmV0dXJuIGk9ZS5jaGlsZCxlPWkuc2libGluZyxyPXZ0KGkse21vZGU6InZpc2libGUiLGNoaWxkcmVuOnIuY2hpbGRyZW59KSwhKHQubW9kZSYxKSYmKHIubGFuZXM9biksci5yZXR1cm49dCxyLnNpYmxpbmc9bnVsbCxlIT09bnVsbCYmKG49dC5kZWxldGlvbnMsbj09PW51bGw/KHQuZGVsZXRpb25zPVtlXSx0LmZsYWdzfD0xNik6bi5wdXNoKGUpKSx0LmNoaWxkPXIsdC5tZW1vaXplZFN0YXRlPW51bGwscn1mdW5jdGlvbiBUbyhlLHQpe3JldHVybiB0PXdsKHttb2RlOiJ2aXNpYmxlIixjaGlsZHJlbjp0fSxlLm1vZGUsMCxudWxsKSx0LnJldHVybj1lLGUuY2hpbGQ9dH1mdW5jdGlvbiBrcihlLHQsbixyKXtyZXR1cm4gciE9PW51bGwmJnZvKHIpLGNuKHQsZS5jaGlsZCxudWxsLG4pLGU9VG8odCx0LnBlbmRpbmdQcm9wcy5jaGlsZHJlbiksZS5mbGFnc3w9Mix0Lm1lbW9pemVkU3RhdGU9bnVsbCxlfWZ1bmN0aW9uIHlmKGUsdCxuLHIsbCxpLG8pe2lmKG4pcmV0dXJuIHQuZmxhZ3MmMjU2Pyh0LmZsYWdzJj0tMjU3LHI9WWwoRXJyb3IoeCg0MjIpKSksa3IoZSx0LG8scikpOnQubWVtb2l6ZWRTdGF0ZSE9PW51bGw/KHQuY2hpbGQ9ZS5jaGlsZCx0LmZsYWdzfD0xMjgsbnVsbCk6KGk9ci5mYWxsYmFjayxsPXQubW9kZSxyPXdsKHttb2RlOiJ2aXNpYmxlIixjaGlsZHJlbjpyLmNoaWxkcmVufSxsLDAsbnVsbCksaT1SdChpLGwsbyxudWxsKSxpLmZsYWdzfD0yLHIucmV0dXJuPXQsaS5yZXR1cm49dCxyLnNpYmxpbmc9aSx0LmNoaWxkPXIsdC5tb2RlJjEmJmNuKHQsZS5jaGlsZCxudWxsLG8pLHQuY2hpbGQubWVtb2l6ZWRTdGF0ZT1EaShvKSx0Lm1lbW9pemVkU3RhdGU9SWksaSk7aWYoISh0Lm1vZGUmMSkpcmV0dXJuIGtyKGUsdCxvLG51bGwpO2lmKGwuZGF0YT09PSIkISIpe2lmKHI9bC5uZXh0U2libGluZyYmbC5uZXh0U2libGluZy5kYXRhc2V0LHIpdmFyIHU9ci5kZ3N0O3JldHVybiByPXUsaT1FcnJvcih4KDQxOSkpLHI9WWwoaSxyLHZvaWQgMCksa3IoZSx0LG8scil9aWYodT0obyZlLmNoaWxkTGFuZXMpIT09MCxnZXx8dSl7aWYocj1sZSxyIT09bnVsbCl7c3dpdGNoKG8mLW8pe2Nhc2UgNDpsPTI7YnJlYWs7Y2FzZSAxNjpsPTg7YnJlYWs7Y2FzZSA2NDpjYXNlIDEyODpjYXNlIDI1NjpjYXNlIDUxMjpjYXNlIDEwMjQ6Y2FzZSAyMDQ4OmNhc2UgNDA5NjpjYXNlIDgxOTI6Y2FzZSAxNjM4NDpjYXNlIDMyNzY4OmNhc2UgNjU1MzY6Y2FzZSAxMzEwNzI6Y2FzZSAyNjIxNDQ6Y2FzZSA1MjQyODg6Y2FzZSAxMDQ4NTc2OmNhc2UgMjA5NzE1MjpjYXNlIDQxOTQzMDQ6Y2FzZSA4Mzg4NjA4OmNhc2UgMTY3NzcyMTY6Y2FzZSAzMzU1NDQzMjpjYXNlIDY3MTA4ODY0Omw9MzI7YnJlYWs7Y2FzZSA1MzY4NzA5MTI6bD0yNjg0MzU0NTY7YnJlYWs7ZGVmYXVsdDpsPTB9bD1sJihyLnN1c3BlbmRlZExhbmVzfG8pPzA6bCxsIT09MCYmbCE9PWkucmV0cnlMYW5lJiYoaS5yZXRyeUxhbmU9bCxiZShlLGwpLEFlKHIsZSxsLC0xKSl9cmV0dXJuIE1vKCkscj1ZbChFcnJvcih4KDQyMSkpKSxrcihlLHQsbyxyKX1yZXR1cm4gbC5kYXRhPT09IiQ/Ij8odC5mbGFnc3w9MTI4LHQuY2hpbGQ9ZS5jaGlsZCx0PVRmLmJpbmQobnVsbCxlKSxsLl9yZWFjdFJldHJ5PXQsbnVsbCk6KGU9aS50cmVlQ29udGV4dCxqZT1mdChsLm5leHRTaWJsaW5nKSxOZT10LFE9ITAsRmU9bnVsbCxlIT09bnVsbCYmKFBlW3plKytdPVllLFBlW3plKytdPVhlLFBlW3plKytdPUl0LFllPWUuaWQsWGU9ZS5vdmVyZmxvdyxJdD10KSx0PVRvKHQsci5jaGlsZHJlbiksdC5mbGFnc3w9NDA5Nix0KX1mdW5jdGlvbiBVcyhlLHQsbil7ZS5sYW5lc3w9dDt2YXIgcj1lLmFsdGVybmF0ZTtyIT09bnVsbCYmKHIubGFuZXN8PXQpLFBpKGUucmV0dXJuLHQsbil9ZnVuY3Rpb24gWGwoZSx0LG4scixsKXt2YXIgaT1lLm1lbW9pemVkU3RhdGU7aT09PW51bGw/ZS5tZW1vaXplZFN0YXRlPXtpc0JhY2t3YXJkczp0LHJlbmRlcmluZzpudWxsLHJlbmRlcmluZ1N0YXJ0VGltZTowLGxhc3Q6cix0YWlsOm4sdGFpbE1vZGU6bH06KGkuaXNCYWNrd2FyZHM9dCxpLnJlbmRlcmluZz1udWxsLGkucmVuZGVyaW5nU3RhcnRUaW1lPTAsaS5sYXN0PXIsaS50YWlsPW4saS50YWlsTW9kZT1sKX1mdW5jdGlvbiBXYShlLHQsbil7dmFyIHI9dC5wZW5kaW5nUHJvcHMsbD1yLnJldmVhbE9yZGVyLGk9ci50YWlsO2lmKHBlKGUsdCxyLmNoaWxkcmVuLG4pLHI9Ry5jdXJyZW50LHImMilyPXImMXwyLHQuZmxhZ3N8PTEyODtlbHNle2lmKGUhPT1udWxsJiZlLmZsYWdzJjEyOCllOmZvcihlPXQuY2hpbGQ7ZSE9PW51bGw7KXtpZihlLnRhZz09PTEzKWUubWVtb2l6ZWRTdGF0ZSE9PW51bGwmJlVzKGUsbix0KTtlbHNlIGlmKGUudGFnPT09MTkpVXMoZSxuLHQpO2Vsc2UgaWYoZS5jaGlsZCE9PW51bGwpe2UuY2hpbGQucmV0dXJuPWUsZT1lLmNoaWxkO2NvbnRpbnVlfWlmKGU9PT10KWJyZWFrIGU7Zm9yKDtlLnNpYmxpbmc9PT1udWxsOyl7aWYoZS5yZXR1cm49PT1udWxsfHxlLnJldHVybj09PXQpYnJlYWsgZTtlPWUucmV0dXJufWUuc2libGluZy5yZXR1cm49ZS5yZXR1cm4sZT1lLnNpYmxpbmd9ciY9MX1pZihIKEcsciksISh0Lm1vZGUmMSkpdC5tZW1vaXplZFN0YXRlPW51bGw7ZWxzZSBzd2l0Y2gobCl7Y2FzZSJmb3J3YXJkcyI6Zm9yKG49dC5jaGlsZCxsPW51bGw7biE9PW51bGw7KWU9bi5hbHRlcm5hdGUsZSE9PW51bGwmJmVsKGUpPT09bnVsbCYmKGw9biksbj1uLnNpYmxpbmc7bj1sLG49PT1udWxsPyhsPXQuY2hpbGQsdC5jaGlsZD1udWxsKToobD1uLnNpYmxpbmcsbi5zaWJsaW5nPW51bGwpLFhsKHQsITEsbCxuLGkpO2JyZWFrO2Nhc2UiYmFja3dhcmRzIjpmb3Iobj1udWxsLGw9dC5jaGlsZCx0LmNoaWxkPW51bGw7bCE9PW51bGw7KXtpZihlPWwuYWx0ZXJuYXRlLGUhPT1udWxsJiZlbChlKT09PW51bGwpe3QuY2hpbGQ9bDticmVha31lPWwuc2libGluZyxsLnNpYmxpbmc9bixuPWwsbD1lfVhsKHQsITAsbixudWxsLGkpO2JyZWFrO2Nhc2UidG9nZXRoZXIiOlhsKHQsITEsbnVsbCxudWxsLHZvaWQgMCk7YnJlYWs7ZGVmYXVsdDp0Lm1lbW9pemVkU3RhdGU9bnVsbH1yZXR1cm4gdC5jaGlsZH1mdW5jdGlvbiBJcihlLHQpeyEodC5tb2RlJjEpJiZlIT09bnVsbCYmKGUuYWx0ZXJuYXRlPW51bGwsdC5hbHRlcm5hdGU9bnVsbCx0LmZsYWdzfD0yKX1mdW5jdGlvbiBldChlLHQsbil7aWYoZSE9PW51bGwmJih0LmRlcGVuZGVuY2llcz1lLmRlcGVuZGVuY2llcyksTXR8PXQubGFuZXMsIShuJnQuY2hpbGRMYW5lcykpcmV0dXJuIG51bGw7aWYoZSE9PW51bGwmJnQuY2hpbGQhPT1lLmNoaWxkKXRocm93IEVycm9yKHgoMTUzKSk7aWYodC5jaGlsZCE9PW51bGwpe2ZvcihlPXQuY2hpbGQsbj12dChlLGUucGVuZGluZ1Byb3BzKSx0LmNoaWxkPW4sbi5yZXR1cm49dDtlLnNpYmxpbmchPT1udWxsOyllPWUuc2libGluZyxuPW4uc2libGluZz12dChlLGUucGVuZGluZ1Byb3BzKSxuLnJldHVybj10O24uc2libGluZz1udWxsfXJldHVybiB0LmNoaWxkfWZ1bmN0aW9uIGdmKGUsdCxuKXtzd2l0Y2godC50YWcpe2Nhc2UgMzpWYSh0KSxhbigpO2JyZWFrO2Nhc2UgNTp2YSh0KTticmVhaztjYXNlIDE6eGUodC50eXBlKSYmWXIodCk7YnJlYWs7Y2FzZSA0OmtvKHQsdC5zdGF0ZU5vZGUuY29udGFpbmVySW5mbyk7YnJlYWs7Y2FzZSAxMDp2YXIgcj10LnR5cGUuX2NvbnRleHQsbD10Lm1lbW9pemVkUHJvcHMudmFsdWU7SChKcixyLl9jdXJyZW50VmFsdWUpLHIuX2N1cnJlbnRWYWx1ZT1sO2JyZWFrO2Nhc2UgMTM6aWYocj10Lm1lbW9pemVkU3RhdGUsciE9PW51bGwpcmV0dXJuIHIuZGVoeWRyYXRlZCE9PW51bGw/KEgoRyxHLmN1cnJlbnQmMSksdC5mbGFnc3w9MTI4LG51bGwpOm4mdC5jaGlsZC5jaGlsZExhbmVzP0hhKGUsdCxuKTooSChHLEcuY3VycmVudCYxKSxlPWV0KGUsdCxuKSxlIT09bnVsbD9lLnNpYmxpbmc6bnVsbCk7SChHLEcuY3VycmVudCYxKTticmVhaztjYXNlIDE5OmlmKHI9KG4mdC5jaGlsZExhbmVzKSE9PTAsZS5mbGFncyYxMjgpe2lmKHIpcmV0dXJuIFdhKGUsdCxuKTt0LmZsYWdzfD0xMjh9aWYobD10Lm1lbW9pemVkU3RhdGUsbCE9PW51bGwmJihsLnJlbmRlcmluZz1udWxsLGwudGFpbD1udWxsLGwubGFzdEVmZmVjdD1udWxsKSxIKEcsRy5jdXJyZW50KSxyKWJyZWFrO3JldHVybiBudWxsO2Nhc2UgMjI6Y2FzZSAyMzpyZXR1cm4gdC5sYW5lcz0wLFVhKGUsdCxuKX1yZXR1cm4gZXQoZSx0LG4pfXZhciBLYSxNaSxRYSxHYTtLYT1mdW5jdGlvbihlLHQpe2Zvcih2YXIgbj10LmNoaWxkO24hPT1udWxsOyl7aWYobi50YWc9PT01fHxuLnRhZz09PTYpZS5hcHBlbmRDaGlsZChuLnN0YXRlTm9kZSk7ZWxzZSBpZihuLnRhZyE9PTQmJm4uY2hpbGQhPT1udWxsKXtuLmNoaWxkLnJldHVybj1uLG49bi5jaGlsZDtjb250aW51ZX1pZihuPT09dClicmVhaztmb3IoO24uc2libGluZz09PW51bGw7KXtpZihuLnJldHVybj09PW51bGx8fG4ucmV0dXJuPT09dClyZXR1cm47bj1uLnJldHVybn1uLnNpYmxpbmcucmV0dXJuPW4ucmV0dXJuLG49bi5zaWJsaW5nfX07TWk9ZnVuY3Rpb24oKXt9O1FhPWZ1bmN0aW9uKGUsdCxuLHIpe3ZhciBsPWUubWVtb2l6ZWRQcm9wcztpZihsIT09cil7ZT10LnN0YXRlTm9kZSxUdChLZS5jdXJyZW50KTt2YXIgaT1udWxsO3N3aXRjaChuKXtjYXNlImlucHV0IjpsPWxpKGUsbCkscj1saShlLHIpLGk9W107YnJlYWs7Y2FzZSJzZWxlY3QiOmw9WCh7fSxsLHt2YWx1ZTp2b2lkIDB9KSxyPVgoe30scix7dmFsdWU6dm9pZCAwfSksaT1bXTticmVhaztjYXNlInRleHRhcmVhIjpsPXNpKGUsbCkscj1zaShlLHIpLGk9W107YnJlYWs7ZGVmYXVsdDp0eXBlb2YgbC5vbkNsaWNrIT0iZnVuY3Rpb24iJiZ0eXBlb2Ygci5vbkNsaWNrPT0iZnVuY3Rpb24iJiYoZS5vbmNsaWNrPVFyKX1haShuLHIpO3ZhciBvO249bnVsbDtmb3IoZiBpbiBsKWlmKCFyLmhhc093blByb3BlcnR5KGYpJiZsLmhhc093blByb3BlcnR5KGYpJiZsW2ZdIT1udWxsKWlmKGY9PT0ic3R5bGUiKXt2YXIgdT1sW2ZdO2ZvcihvIGluIHUpdS5oYXNPd25Qcm9wZXJ0eShvKSYmKG58fChuPXt9KSxuW29dPSIiKX1lbHNlIGYhPT0iZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwiJiZmIT09ImNoaWxkcmVuIiYmZiE9PSJzdXBwcmVzc0NvbnRlbnRFZGl0YWJsZVdhcm5pbmciJiZmIT09InN1cHByZXNzSHlkcmF0aW9uV2FybmluZyImJmYhPT0iYXV0b0ZvY3VzIiYmKEFuLmhhc093blByb3BlcnR5KGYpP2l8fChpPVtdKTooaT1pfHxbXSkucHVzaChmLG51bGwpKTtmb3IoZiBpbiByKXt2YXIgYT1yW2ZdO2lmKHU9bCE9bnVsbD9sW2ZdOnZvaWQgMCxyLmhhc093blByb3BlcnR5KGYpJiZhIT09dSYmKGEhPW51bGx8fHUhPW51bGwpKWlmKGY9PT0ic3R5bGUiKWlmKHUpe2ZvcihvIGluIHUpIXUuaGFzT3duUHJvcGVydHkobyl8fGEmJmEuaGFzT3duUHJvcGVydHkobyl8fChufHwobj17fSksbltvXT0iIik7Zm9yKG8gaW4gYSlhLmhhc093blByb3BlcnR5KG8pJiZ1W29dIT09YVtvXSYmKG58fChuPXt9KSxuW29dPWFbb10pfWVsc2Ugbnx8KGl8fChpPVtdKSxpLnB1c2goZixuKSksbj1hO2Vsc2UgZj09PSJkYW5nZXJvdXNseVNldElubmVySFRNTCI/KGE9YT9hLl9faHRtbDp2b2lkIDAsdT11P3UuX19odG1sOnZvaWQgMCxhIT1udWxsJiZ1IT09YSYmKGk9aXx8W10pLnB1c2goZixhKSk6Zj09PSJjaGlsZHJlbiI/dHlwZW9mIGEhPSJzdHJpbmciJiZ0eXBlb2YgYSE9Im51bWJlciJ8fChpPWl8fFtdKS5wdXNoKGYsIiIrYSk6ZiE9PSJzdXBwcmVzc0NvbnRlbnRFZGl0YWJsZVdhcm5pbmciJiZmIT09InN1cHByZXNzSHlkcmF0aW9uV2FybmluZyImJihBbi5oYXNPd25Qcm9wZXJ0eShmKT8oYSE9bnVsbCYmZj09PSJvblNjcm9sbCImJlcoInNjcm9sbCIsZSksaXx8dT09PWF8fChpPVtdKSk6KGk9aXx8W10pLnB1c2goZixhKSl9biYmKGk9aXx8W10pLnB1c2goInN0eWxlIixuKTt2YXIgZj1pOyh0LnVwZGF0ZVF1ZXVlPWYpJiYodC5mbGFnc3w9NCl9fTtHYT1mdW5jdGlvbihlLHQsbixyKXtuIT09ciYmKHQuZmxhZ3N8PTQpfTtmdW5jdGlvbiBqbihlLHQpe2lmKCFRKXN3aXRjaChlLnRhaWxNb2RlKXtjYXNlImhpZGRlbiI6dD1lLnRhaWw7Zm9yKHZhciBuPW51bGw7dCE9PW51bGw7KXQuYWx0ZXJuYXRlIT09bnVsbCYmKG49dCksdD10LnNpYmxpbmc7bj09PW51bGw/ZS50YWlsPW51bGw6bi5zaWJsaW5nPW51bGw7YnJlYWs7Y2FzZSJjb2xsYXBzZWQiOm49ZS50YWlsO2Zvcih2YXIgcj1udWxsO24hPT1udWxsOyluLmFsdGVybmF0ZSE9PW51bGwmJihyPW4pLG49bi5zaWJsaW5nO3I9PT1udWxsP3R8fGUudGFpbD09PW51bGw/ZS50YWlsPW51bGw6ZS50YWlsLnNpYmxpbmc9bnVsbDpyLnNpYmxpbmc9bnVsbH19ZnVuY3Rpb24gY2UoZSl7dmFyIHQ9ZS5hbHRlcm5hdGUhPT1udWxsJiZlLmFsdGVybmF0ZS5jaGlsZD09PWUuY2hpbGQsbj0wLHI9MDtpZih0KWZvcih2YXIgbD1lLmNoaWxkO2whPT1udWxsOylufD1sLmxhbmVzfGwuY2hpbGRMYW5lcyxyfD1sLnN1YnRyZWVGbGFncyYxNDY4MDA2NCxyfD1sLmZsYWdzJjE0NjgwMDY0LGwucmV0dXJuPWUsbD1sLnNpYmxpbmc7ZWxzZSBmb3IobD1lLmNoaWxkO2whPT1udWxsOylufD1sLmxhbmVzfGwuY2hpbGRMYW5lcyxyfD1sLnN1YnRyZWVGbGFncyxyfD1sLmZsYWdzLGwucmV0dXJuPWUsbD1sLnNpYmxpbmc7cmV0dXJuIGUuc3VidHJlZUZsYWdzfD1yLGUuY2hpbGRMYW5lcz1uLHR9ZnVuY3Rpb24gd2YoZSx0LG4pe3ZhciByPXQucGVuZGluZ1Byb3BzO3N3aXRjaChtbyh0KSx0LnRhZyl7Y2FzZSAyOmNhc2UgMTY6Y2FzZSAxNTpjYXNlIDA6Y2FzZSAxMTpjYXNlIDc6Y2FzZSA4OmNhc2UgMTI6Y2FzZSA5OmNhc2UgMTQ6cmV0dXJuIGNlKHQpLG51bGw7Y2FzZSAxOnJldHVybiB4ZSh0LnR5cGUpJiZHcigpLGNlKHQpLG51bGw7Y2FzZSAzOnJldHVybiByPXQuc3RhdGVOb2RlLGRuKCksSyh3ZSksSyhmZSksTm8oKSxyLnBlbmRpbmdDb250ZXh0JiYoci5jb250ZXh0PXIucGVuZGluZ0NvbnRleHQsci5wZW5kaW5nQ29udGV4dD1udWxsKSwoZT09PW51bGx8fGUuY2hpbGQ9PT1udWxsKSYmKHhyKHQpP3QuZmxhZ3N8PTQ6ZT09PW51bGx8fGUubWVtb2l6ZWRTdGF0ZS5pc0RlaHlkcmF0ZWQmJiEodC5mbGFncyYyNTYpfHwodC5mbGFnc3w9MTAyNCxGZSE9PW51bGwmJihXaShGZSksRmU9bnVsbCkpKSxNaShlLHQpLGNlKHQpLG51bGw7Y2FzZSA1OmpvKHQpO3ZhciBsPVR0KEpuLmN1cnJlbnQpO2lmKG49dC50eXBlLGUhPT1udWxsJiZ0LnN0YXRlTm9kZSE9bnVsbClRYShlLHQsbixyLGwpLGUucmVmIT09dC5yZWYmJih0LmZsYWdzfD01MTIsdC5mbGFnc3w9MjA5NzE1Mik7ZWxzZXtpZighcil7aWYodC5zdGF0ZU5vZGU9PT1udWxsKXRocm93IEVycm9yKHgoMTY2KSk7cmV0dXJuIGNlKHQpLG51bGx9aWYoZT1UdChLZS5jdXJyZW50KSx4cih0KSl7cj10LnN0YXRlTm9kZSxuPXQudHlwZTt2YXIgaT10Lm1lbW9pemVkUHJvcHM7c3dpdGNoKHJbSGVdPXQscltYbl09aSxlPSh0Lm1vZGUmMSkhPT0wLG4pe2Nhc2UiZGlhbG9nIjpXKCJjYW5jZWwiLHIpLFcoImNsb3NlIixyKTticmVhaztjYXNlImlmcmFtZSI6Y2FzZSJvYmplY3QiOmNhc2UiZW1iZWQiOlcoImxvYWQiLHIpO2JyZWFrO2Nhc2UidmlkZW8iOmNhc2UiYXVkaW8iOmZvcihsPTA7bDx6bi5sZW5ndGg7bCsrKVcoem5bbF0scik7YnJlYWs7Y2FzZSJzb3VyY2UiOlcoImVycm9yIixyKTticmVhaztjYXNlImltZyI6Y2FzZSJpbWFnZSI6Y2FzZSJsaW5rIjpXKCJlcnJvciIsciksVygibG9hZCIscik7YnJlYWs7Y2FzZSJkZXRhaWxzIjpXKCJ0b2dnbGUiLHIpO2JyZWFrO2Nhc2UiaW5wdXQiOlhvKHIsaSksVygiaW52YWxpZCIscik7YnJlYWs7Y2FzZSJzZWxlY3QiOnIuX3dyYXBwZXJTdGF0ZT17d2FzTXVsdGlwbGU6ISFpLm11bHRpcGxlfSxXKCJpbnZhbGlkIixyKTticmVhaztjYXNlInRleHRhcmVhIjpKbyhyLGkpLFcoImludmFsaWQiLHIpfWFpKG4saSksbD1udWxsO2Zvcih2YXIgbyBpbiBpKWlmKGkuaGFzT3duUHJvcGVydHkobykpe3ZhciB1PWlbb107bz09PSJjaGlsZHJlbiI/dHlwZW9mIHU9PSJzdHJpbmciP3IudGV4dENvbnRlbnQhPT11JiYoaS5zdXBwcmVzc0h5ZHJhdGlvbldhcm5pbmchPT0hMCYmd3Ioci50ZXh0Q29udGVudCx1LGUpLGw9WyJjaGlsZHJlbiIsdV0pOnR5cGVvZiB1PT0ibnVtYmVyIiYmci50ZXh0Q29udGVudCE9PSIiK3UmJihpLnN1cHByZXNzSHlkcmF0aW9uV2FybmluZyE9PSEwJiZ3cihyLnRleHRDb250ZW50LHUsZSksbD1bImNoaWxkcmVuIiwiIit1XSk6QW4uaGFzT3duUHJvcGVydHkobykmJnUhPW51bGwmJm89PT0ib25TY3JvbGwiJiZXKCJzY3JvbGwiLHIpfXN3aXRjaChuKXtjYXNlImlucHV0IjpkcihyKSxabyhyLGksITApO2JyZWFrO2Nhc2UidGV4dGFyZWEiOmRyKHIpLHFvKHIpO2JyZWFrO2Nhc2Uic2VsZWN0IjpjYXNlIm9wdGlvbiI6YnJlYWs7ZGVmYXVsdDp0eXBlb2YgaS5vbkNsaWNrPT0iZnVuY3Rpb24iJiYoci5vbmNsaWNrPVFyKX1yPWwsdC51cGRhdGVRdWV1ZT1yLHIhPT1udWxsJiYodC5mbGFnc3w9NCl9ZWxzZXtvPWwubm9kZVR5cGU9PT05P2w6bC5vd25lckRvY3VtZW50LGU9PT0iaHR0cDovL3d3dy53My5vcmcvMTk5OS94aHRtbCImJihlPVN1KG4pKSxlPT09Imh0dHA6Ly93d3cudzMub3JnLzE5OTkveGh0bWwiP249PT0ic2NyaXB0Ij8oZT1vLmNyZWF0ZUVsZW1lbnQoImRpdiIpLGUuaW5uZXJIVE1MPSI8c2NyaXB0PjxcL3NjcmlwdD4iLGU9ZS5yZW1vdmVDaGlsZChlLmZpcnN0Q2hpbGQpKTp0eXBlb2Ygci5pcz09InN0cmluZyI/ZT1vLmNyZWF0ZUVsZW1lbnQobix7aXM6ci5pc30pOihlPW8uY3JlYXRlRWxlbWVudChuKSxuPT09InNlbGVjdCImJihvPWUsci5tdWx0aXBsZT9vLm11bHRpcGxlPSEwOnIuc2l6ZSYmKG8uc2l6ZT1yLnNpemUpKSk6ZT1vLmNyZWF0ZUVsZW1lbnROUyhlLG4pLGVbSGVdPXQsZVtYbl09cixLYShlLHQsITEsITEpLHQuc3RhdGVOb2RlPWU7ZTp7c3dpdGNoKG89Y2kobixyKSxuKXtjYXNlImRpYWxvZyI6VygiY2FuY2VsIixlKSxXKCJjbG9zZSIsZSksbD1yO2JyZWFrO2Nhc2UiaWZyYW1lIjpjYXNlIm9iamVjdCI6Y2FzZSJlbWJlZCI6VygibG9hZCIsZSksbD1yO2JyZWFrO2Nhc2UidmlkZW8iOmNhc2UiYXVkaW8iOmZvcihsPTA7bDx6bi5sZW5ndGg7bCsrKVcoem5bbF0sZSk7bD1yO2JyZWFrO2Nhc2Uic291cmNlIjpXKCJlcnJvciIsZSksbD1yO2JyZWFrO2Nhc2UiaW1nIjpjYXNlImltYWdlIjpjYXNlImxpbmsiOlcoImVycm9yIixlKSxXKCJsb2FkIixlKSxsPXI7YnJlYWs7Y2FzZSJkZXRhaWxzIjpXKCJ0b2dnbGUiLGUpLGw9cjticmVhaztjYXNlImlucHV0IjpYbyhlLHIpLGw9bGkoZSxyKSxXKCJpbnZhbGlkIixlKTticmVhaztjYXNlIm9wdGlvbiI6bD1yO2JyZWFrO2Nhc2Uic2VsZWN0IjplLl93cmFwcGVyU3RhdGU9e3dhc011bHRpcGxlOiEhci5tdWx0aXBsZX0sbD1YKHt9LHIse3ZhbHVlOnZvaWQgMH0pLFcoImludmFsaWQiLGUpO2JyZWFrO2Nhc2UidGV4dGFyZWEiOkpvKGUsciksbD1zaShlLHIpLFcoImludmFsaWQiLGUpO2JyZWFrO2RlZmF1bHQ6bD1yfWFpKG4sbCksdT1sO2ZvcihpIGluIHUpaWYodS5oYXNPd25Qcm9wZXJ0eShpKSl7dmFyIGE9dVtpXTtpPT09InN0eWxlIj9OdShlLGEpOmk9PT0iZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwiPyhhPWE/YS5fX2h0bWw6dm9pZCAwLGEhPW51bGwmJmt1KGUsYSkpOmk9PT0iY2hpbGRyZW4iP3R5cGVvZiBhPT0ic3RyaW5nIj8obiE9PSJ0ZXh0YXJlYSJ8fGEhPT0iIikmJlVuKGUsYSk6dHlwZW9mIGE9PSJudW1iZXIiJiZVbihlLCIiK2EpOmkhPT0ic3VwcHJlc3NDb250ZW50RWRpdGFibGVXYXJuaW5nIiYmaSE9PSJzdXBwcmVzc0h5ZHJhdGlvbldhcm5pbmciJiZpIT09ImF1dG9Gb2N1cyImJihBbi5oYXNPd25Qcm9wZXJ0eShpKT9hIT1udWxsJiZpPT09Im9uU2Nyb2xsIiYmVygic2Nyb2xsIixlKTphIT1udWxsJiZiaShlLGksYSxvKSl9c3dpdGNoKG4pe2Nhc2UiaW5wdXQiOmRyKGUpLFpvKGUsciwhMSk7YnJlYWs7Y2FzZSJ0ZXh0YXJlYSI6ZHIoZSkscW8oZSk7YnJlYWs7Y2FzZSJvcHRpb24iOnIudmFsdWUhPW51bGwmJmUuc2V0QXR0cmlidXRlKCJ2YWx1ZSIsIiIreXQoci52YWx1ZSkpO2JyZWFrO2Nhc2Uic2VsZWN0IjplLm11bHRpcGxlPSEhci5tdWx0aXBsZSxpPXIudmFsdWUsaSE9bnVsbD9lbihlLCEhci5tdWx0aXBsZSxpLCExKTpyLmRlZmF1bHRWYWx1ZSE9bnVsbCYmZW4oZSwhIXIubXVsdGlwbGUsci5kZWZhdWx0VmFsdWUsITApO2JyZWFrO2RlZmF1bHQ6dHlwZW9mIGwub25DbGljaz09ImZ1bmN0aW9uIiYmKGUub25jbGljaz1Rcil9c3dpdGNoKG4pe2Nhc2UiYnV0dG9uIjpjYXNlImlucHV0IjpjYXNlInNlbGVjdCI6Y2FzZSJ0ZXh0YXJlYSI6cj0hIXIuYXV0b0ZvY3VzO2JyZWFrIGU7Y2FzZSJpbWciOnI9ITA7YnJlYWsgZTtkZWZhdWx0OnI9ITF9fXImJih0LmZsYWdzfD00KX10LnJlZiE9PW51bGwmJih0LmZsYWdzfD01MTIsdC5mbGFnc3w9MjA5NzE1Mil9cmV0dXJuIGNlKHQpLG51bGw7Y2FzZSA2OmlmKGUmJnQuc3RhdGVOb2RlIT1udWxsKUdhKGUsdCxlLm1lbW9pemVkUHJvcHMscik7ZWxzZXtpZih0eXBlb2YgciE9InN0cmluZyImJnQuc3RhdGVOb2RlPT09bnVsbCl0aHJvdyBFcnJvcih4KDE2NikpO2lmKG49VHQoSm4uY3VycmVudCksVHQoS2UuY3VycmVudCkseHIodCkpe2lmKHI9dC5zdGF0ZU5vZGUsbj10Lm1lbW9pemVkUHJvcHMscltIZV09dCwoaT1yLm5vZGVWYWx1ZSE9PW4pJiYoZT1OZSxlIT09bnVsbCkpc3dpdGNoKGUudGFnKXtjYXNlIDM6d3Ioci5ub2RlVmFsdWUsbiwoZS5tb2RlJjEpIT09MCk7YnJlYWs7Y2FzZSA1OmUubWVtb2l6ZWRQcm9wcy5zdXBwcmVzc0h5ZHJhdGlvbldhcm5pbmchPT0hMCYmd3Ioci5ub2RlVmFsdWUsbiwoZS5tb2RlJjEpIT09MCl9aSYmKHQuZmxhZ3N8PTQpfWVsc2Ugcj0obi5ub2RlVHlwZT09PTk/bjpuLm93bmVyRG9jdW1lbnQpLmNyZWF0ZVRleHROb2RlKHIpLHJbSGVdPXQsdC5zdGF0ZU5vZGU9cn1yZXR1cm4gY2UodCksbnVsbDtjYXNlIDEzOmlmKEsoRykscj10Lm1lbW9pemVkU3RhdGUsZT09PW51bGx8fGUubWVtb2l6ZWRTdGF0ZSE9PW51bGwmJmUubWVtb2l6ZWRTdGF0ZS5kZWh5ZHJhdGVkIT09bnVsbCl7aWYoUSYmamUhPT1udWxsJiZ0Lm1vZGUmMSYmISh0LmZsYWdzJjEyOCkpZGEoKSxhbigpLHQuZmxhZ3N8PTk4NTYwLGk9ITE7ZWxzZSBpZihpPXhyKHQpLHIhPT1udWxsJiZyLmRlaHlkcmF0ZWQhPT1udWxsKXtpZihlPT09bnVsbCl7aWYoIWkpdGhyb3cgRXJyb3IoeCgzMTgpKTtpZihpPXQubWVtb2l6ZWRTdGF0ZSxpPWkhPT1udWxsP2kuZGVoeWRyYXRlZDpudWxsLCFpKXRocm93IEVycm9yKHgoMzE3KSk7aVtIZV09dH1lbHNlIGFuKCksISh0LmZsYWdzJjEyOCkmJih0Lm1lbW9pemVkU3RhdGU9bnVsbCksdC5mbGFnc3w9NDtjZSh0KSxpPSExfWVsc2UgRmUhPT1udWxsJiYoV2koRmUpLEZlPW51bGwpLGk9ITA7aWYoIWkpcmV0dXJuIHQuZmxhZ3MmNjU1MzY/dDpudWxsfXJldHVybiB0LmZsYWdzJjEyOD8odC5sYW5lcz1uLHQpOihyPXIhPT1udWxsLHIhPT0oZSE9PW51bGwmJmUubWVtb2l6ZWRTdGF0ZSE9PW51bGwpJiZyJiYodC5jaGlsZC5mbGFnc3w9ODE5Mix0Lm1vZGUmMSYmKGU9PT1udWxsfHxHLmN1cnJlbnQmMT9uZT09PTAmJihuZT0zKTpNbygpKSksdC51cGRhdGVRdWV1ZSE9PW51bGwmJih0LmZsYWdzfD00KSxjZSh0KSxudWxsKTtjYXNlIDQ6cmV0dXJuIGRuKCksTWkoZSx0KSxlPT09bnVsbCYmR24odC5zdGF0ZU5vZGUuY29udGFpbmVySW5mbyksY2UodCksbnVsbDtjYXNlIDEwOnJldHVybiB3byh0LnR5cGUuX2NvbnRleHQpLGNlKHQpLG51bGw7Y2FzZSAxNzpyZXR1cm4geGUodC50eXBlKSYmR3IoKSxjZSh0KSxudWxsO2Nhc2UgMTk6aWYoSyhHKSxpPXQubWVtb2l6ZWRTdGF0ZSxpPT09bnVsbClyZXR1cm4gY2UodCksbnVsbDtpZihyPSh0LmZsYWdzJjEyOCkhPT0wLG89aS5yZW5kZXJpbmcsbz09PW51bGwpaWYocilqbihpLCExKTtlbHNle2lmKG5lIT09MHx8ZSE9PW51bGwmJmUuZmxhZ3MmMTI4KWZvcihlPXQuY2hpbGQ7ZSE9PW51bGw7KXtpZihvPWVsKGUpLG8hPT1udWxsKXtmb3IodC5mbGFnc3w9MTI4LGpuKGksITEpLHI9by51cGRhdGVRdWV1ZSxyIT09bnVsbCYmKHQudXBkYXRlUXVldWU9cix0LmZsYWdzfD00KSx0LnN1YnRyZWVGbGFncz0wLHI9bixuPXQuY2hpbGQ7biE9PW51bGw7KWk9bixlPXIsaS5mbGFncyY9MTQ2ODAwNjYsbz1pLmFsdGVybmF0ZSxvPT09bnVsbD8oaS5jaGlsZExhbmVzPTAsaS5sYW5lcz1lLGkuY2hpbGQ9bnVsbCxpLnN1YnRyZWVGbGFncz0wLGkubWVtb2l6ZWRQcm9wcz1udWxsLGkubWVtb2l6ZWRTdGF0ZT1udWxsLGkudXBkYXRlUXVldWU9bnVsbCxpLmRlcGVuZGVuY2llcz1udWxsLGkuc3RhdGVOb2RlPW51bGwpOihpLmNoaWxkTGFuZXM9by5jaGlsZExhbmVzLGkubGFuZXM9by5sYW5lcyxpLmNoaWxkPW8uY2hpbGQsaS5zdWJ0cmVlRmxhZ3M9MCxpLmRlbGV0aW9ucz1udWxsLGkubWVtb2l6ZWRQcm9wcz1vLm1lbW9pemVkUHJvcHMsaS5tZW1vaXplZFN0YXRlPW8ubWVtb2l6ZWRTdGF0ZSxpLnVwZGF0ZVF1ZXVlPW8udXBkYXRlUXVldWUsaS50eXBlPW8udHlwZSxlPW8uZGVwZW5kZW5jaWVzLGkuZGVwZW5kZW5jaWVzPWU9PT1udWxsP251bGw6e2xhbmVzOmUubGFuZXMsZmlyc3RDb250ZXh0OmUuZmlyc3RDb250ZXh0fSksbj1uLnNpYmxpbmc7cmV0dXJuIEgoRyxHLmN1cnJlbnQmMXwyKSx0LmNoaWxkfWU9ZS5zaWJsaW5nfWkudGFpbCE9PW51bGwmJmIoKT5wbiYmKHQuZmxhZ3N8PTEyOCxyPSEwLGpuKGksITEpLHQubGFuZXM9NDE5NDMwNCl9ZWxzZXtpZighcilpZihlPWVsKG8pLGUhPT1udWxsKXtpZih0LmZsYWdzfD0xMjgscj0hMCxuPWUudXBkYXRlUXVldWUsbiE9PW51bGwmJih0LnVwZGF0ZVF1ZXVlPW4sdC5mbGFnc3w9NCksam4oaSwhMCksaS50YWlsPT09bnVsbCYmaS50YWlsTW9kZT09PSJoaWRkZW4iJiYhby5hbHRlcm5hdGUmJiFRKXJldHVybiBjZSh0KSxudWxsfWVsc2UgMipiKCktaS5yZW5kZXJpbmdTdGFydFRpbWU+cG4mJm4hPT0xMDczNzQxODI0JiYodC5mbGFnc3w9MTI4LHI9ITAsam4oaSwhMSksdC5sYW5lcz00MTk0MzA0KTtpLmlzQmFja3dhcmRzPyhvLnNpYmxpbmc9dC5jaGlsZCx0LmNoaWxkPW8pOihuPWkubGFzdCxuIT09bnVsbD9uLnNpYmxpbmc9bzp0LmNoaWxkPW8saS5sYXN0PW8pfXJldHVybiBpLnRhaWwhPT1udWxsPyh0PWkudGFpbCxpLnJlbmRlcmluZz10LGkudGFpbD10LnNpYmxpbmcsaS5yZW5kZXJpbmdTdGFydFRpbWU9YigpLHQuc2libGluZz1udWxsLG49Ry5jdXJyZW50LEgoRyxyP24mMXwyOm4mMSksdCk6KGNlKHQpLG51bGwpO2Nhc2UgMjI6Y2FzZSAyMzpyZXR1cm4gRG8oKSxyPXQubWVtb2l6ZWRTdGF0ZSE9PW51bGwsZSE9PW51bGwmJmUubWVtb2l6ZWRTdGF0ZSE9PW51bGwhPT1yJiYodC5mbGFnc3w9ODE5MiksciYmdC5tb2RlJjE/a2UmMTA3Mzc0MTgyNCYmKGNlKHQpLHQuc3VidHJlZUZsYWdzJjYmJih0LmZsYWdzfD04MTkyKSk6Y2UodCksbnVsbDtjYXNlIDI0OnJldHVybiBudWxsO2Nhc2UgMjU6cmV0dXJuIG51bGx9dGhyb3cgRXJyb3IoeCgxNTYsdC50YWcpKX1mdW5jdGlvbiB4ZihlLHQpe3N3aXRjaChtbyh0KSx0LnRhZyl7Y2FzZSAxOnJldHVybiB4ZSh0LnR5cGUpJiZHcigpLGU9dC5mbGFncyxlJjY1NTM2Pyh0LmZsYWdzPWUmLTY1NTM3fDEyOCx0KTpudWxsO2Nhc2UgMzpyZXR1cm4gZG4oKSxLKHdlKSxLKGZlKSxObygpLGU9dC5mbGFncyxlJjY1NTM2JiYhKGUmMTI4KT8odC5mbGFncz1lJi02NTUzN3wxMjgsdCk6bnVsbDtjYXNlIDU6cmV0dXJuIGpvKHQpLG51bGw7Y2FzZSAxMzppZihLKEcpLGU9dC5tZW1vaXplZFN0YXRlLGUhPT1udWxsJiZlLmRlaHlkcmF0ZWQhPT1udWxsKXtpZih0LmFsdGVybmF0ZT09PW51bGwpdGhyb3cgRXJyb3IoeCgzNDApKTthbigpfXJldHVybiBlPXQuZmxhZ3MsZSY2NTUzNj8odC5mbGFncz1lJi02NTUzN3wxMjgsdCk6bnVsbDtjYXNlIDE5OnJldHVybiBLKEcpLG51bGw7Y2FzZSA0OnJldHVybiBkbigpLG51bGw7Y2FzZSAxMDpyZXR1cm4gd28odC50eXBlLl9jb250ZXh0KSxudWxsO2Nhc2UgMjI6Y2FzZSAyMzpyZXR1cm4gRG8oKSxudWxsO2Nhc2UgMjQ6cmV0dXJuIG51bGw7ZGVmYXVsdDpyZXR1cm4gbnVsbH19dmFyIGpyPSExLGRlPSExLFNmPXR5cGVvZiBXZWFrU2V0PT0iZnVuY3Rpb24iP1dlYWtTZXQ6U2V0LEw9bnVsbDtmdW5jdGlvbiBxdChlLHQpe3ZhciBuPWUucmVmO2lmKG4hPT1udWxsKWlmKHR5cGVvZiBuPT0iZnVuY3Rpb24iKXRyeXtuKG51bGwpfWNhdGNoKHIpe3EoZSx0LHIpfWVsc2Ugbi5jdXJyZW50PW51bGx9ZnVuY3Rpb24gRmkoZSx0LG4pe3RyeXtuKCl9Y2F0Y2gocil7cShlLHQscil9fXZhciBCcz0hMTtmdW5jdGlvbiBrZihlLHQpe2lmKHhpPUhyLGU9cXUoKSxwbyhlKSl7aWYoInNlbGVjdGlvblN0YXJ0ImluIGUpdmFyIG49e3N0YXJ0OmUuc2VsZWN0aW9uU3RhcnQsZW5kOmUuc2VsZWN0aW9uRW5kfTtlbHNlIGU6e249KG49ZS5vd25lckRvY3VtZW50KSYmbi5kZWZhdWx0Vmlld3x8d2luZG93O3ZhciByPW4uZ2V0U2VsZWN0aW9uJiZuLmdldFNlbGVjdGlvbigpO2lmKHImJnIucmFuZ2VDb3VudCE9PTApe249ci5hbmNob3JOb2RlO3ZhciBsPXIuYW5jaG9yT2Zmc2V0LGk9ci5mb2N1c05vZGU7cj1yLmZvY3VzT2Zmc2V0O3RyeXtuLm5vZGVUeXBlLGkubm9kZVR5cGV9Y2F0Y2h7bj1udWxsO2JyZWFrIGV9dmFyIG89MCx1PS0xLGE9LTEsZj0wLGg9MCx2PWUsbT1udWxsO3Q6Zm9yKDs7KXtmb3IodmFyIHc7diE9PW58fGwhPT0wJiZ2Lm5vZGVUeXBlIT09M3x8KHU9bytsKSx2IT09aXx8ciE9PTAmJnYubm9kZVR5cGUhPT0zfHwoYT1vK3IpLHYubm9kZVR5cGU9PT0zJiYobys9di5ub2RlVmFsdWUubGVuZ3RoKSwodz12LmZpcnN0Q2hpbGQpIT09bnVsbDspbT12LHY9dztmb3IoOzspe2lmKHY9PT1lKWJyZWFrIHQ7aWYobT09PW4mJisrZj09PWwmJih1PW8pLG09PT1pJiYrK2g9PT1yJiYoYT1vKSwodz12Lm5leHRTaWJsaW5nKSE9PW51bGwpYnJlYWs7dj1tLG09di5wYXJlbnROb2RlfXY9d31uPXU9PT0tMXx8YT09PS0xP251bGw6e3N0YXJ0OnUsZW5kOmF9fWVsc2Ugbj1udWxsfW49bnx8e3N0YXJ0OjAsZW5kOjB9fWVsc2Ugbj1udWxsO2ZvcihTaT17Zm9jdXNlZEVsZW06ZSxzZWxlY3Rpb25SYW5nZTpufSxIcj0hMSxMPXQ7TCE9PW51bGw7KWlmKHQ9TCxlPXQuY2hpbGQsKHQuc3VidHJlZUZsYWdzJjEwMjgpIT09MCYmZSE9PW51bGwpZS5yZXR1cm49dCxMPWU7ZWxzZSBmb3IoO0whPT1udWxsOyl7dD1MO3RyeXt2YXIgUz10LmFsdGVybmF0ZTtpZih0LmZsYWdzJjEwMjQpc3dpdGNoKHQudGFnKXtjYXNlIDA6Y2FzZSAxMTpjYXNlIDE1OmJyZWFrO2Nhc2UgMTppZihTIT09bnVsbCl7dmFyIGs9Uy5tZW1vaXplZFByb3BzLEk9Uy5tZW1vaXplZFN0YXRlLGQ9dC5zdGF0ZU5vZGUsYz1kLmdldFNuYXBzaG90QmVmb3JlVXBkYXRlKHQuZWxlbWVudFR5cGU9PT10LnR5cGU/azpEZSh0LnR5cGUsayksSSk7ZC5fX3JlYWN0SW50ZXJuYWxTbmFwc2hvdEJlZm9yZVVwZGF0ZT1jfWJyZWFrO2Nhc2UgMzp2YXIgcD10LnN0YXRlTm9kZS5jb250YWluZXJJbmZvO3Aubm9kZVR5cGU9PT0xP3AudGV4dENvbnRlbnQ9IiI6cC5ub2RlVHlwZT09PTkmJnAuZG9jdW1lbnRFbGVtZW50JiZwLnJlbW92ZUNoaWxkKHAuZG9jdW1lbnRFbGVtZW50KTticmVhaztjYXNlIDU6Y2FzZSA2OmNhc2UgNDpjYXNlIDE3OmJyZWFrO2RlZmF1bHQ6dGhyb3cgRXJyb3IoeCgxNjMpKX19Y2F0Y2goZyl7cSh0LHQucmV0dXJuLGcpfWlmKGU9dC5zaWJsaW5nLGUhPT1udWxsKXtlLnJldHVybj10LnJldHVybixMPWU7YnJlYWt9TD10LnJldHVybn1yZXR1cm4gUz1CcyxCcz0hMSxTfWZ1bmN0aW9uIE1uKGUsdCxuKXt2YXIgcj10LnVwZGF0ZVF1ZXVlO2lmKHI9ciE9PW51bGw/ci5sYXN0RWZmZWN0Om51bGwsciE9PW51bGwpe3ZhciBsPXI9ci5uZXh0O2Rve2lmKChsLnRhZyZlKT09PWUpe3ZhciBpPWwuZGVzdHJveTtsLmRlc3Ryb3k9dm9pZCAwLGkhPT12b2lkIDAmJkZpKHQsbixpKX1sPWwubmV4dH13aGlsZShsIT09cil9fWZ1bmN0aW9uIHlsKGUsdCl7aWYodD10LnVwZGF0ZVF1ZXVlLHQ9dCE9PW51bGw/dC5sYXN0RWZmZWN0Om51bGwsdCE9PW51bGwpe3ZhciBuPXQ9dC5uZXh0O2Rve2lmKChuLnRhZyZlKT09PWUpe3ZhciByPW4uY3JlYXRlO24uZGVzdHJveT1yKCl9bj1uLm5leHR9d2hpbGUobiE9PXQpfX1mdW5jdGlvbiAkaShlKXt2YXIgdD1lLnJlZjtpZih0IT09bnVsbCl7dmFyIG49ZS5zdGF0ZU5vZGU7c3dpdGNoKGUudGFnKXtjYXNlIDU6ZT1uO2JyZWFrO2RlZmF1bHQ6ZT1ufXR5cGVvZiB0PT0iZnVuY3Rpb24iP3QoZSk6dC5jdXJyZW50PWV9fWZ1bmN0aW9uIFlhKGUpe3ZhciB0PWUuYWx0ZXJuYXRlO3QhPT1udWxsJiYoZS5hbHRlcm5hdGU9bnVsbCxZYSh0KSksZS5jaGlsZD1udWxsLGUuZGVsZXRpb25zPW51bGwsZS5zaWJsaW5nPW51bGwsZS50YWc9PT01JiYodD1lLnN0YXRlTm9kZSx0IT09bnVsbCYmKGRlbGV0ZSB0W0hlXSxkZWxldGUgdFtYbl0sZGVsZXRlIHRbTmldLGRlbGV0ZSB0W3JmXSxkZWxldGUgdFtsZl0pKSxlLnN0YXRlTm9kZT1udWxsLGUucmV0dXJuPW51bGwsZS5kZXBlbmRlbmNpZXM9bnVsbCxlLm1lbW9pemVkUHJvcHM9bnVsbCxlLm1lbW9pemVkU3RhdGU9bnVsbCxlLnBlbmRpbmdQcm9wcz1udWxsLGUuc3RhdGVOb2RlPW51bGwsZS51cGRhdGVRdWV1ZT1udWxsfWZ1bmN0aW9uIFhhKGUpe3JldHVybiBlLnRhZz09PTV8fGUudGFnPT09M3x8ZS50YWc9PT00fWZ1bmN0aW9uIFZzKGUpe2U6Zm9yKDs7KXtmb3IoO2Uuc2libGluZz09PW51bGw7KXtpZihlLnJldHVybj09PW51bGx8fFhhKGUucmV0dXJuKSlyZXR1cm4gbnVsbDtlPWUucmV0dXJufWZvcihlLnNpYmxpbmcucmV0dXJuPWUucmV0dXJuLGU9ZS5zaWJsaW5nO2UudGFnIT09NSYmZS50YWchPT02JiZlLnRhZyE9PTE4Oyl7aWYoZS5mbGFncyYyfHxlLmNoaWxkPT09bnVsbHx8ZS50YWc9PT00KWNvbnRpbnVlIGU7ZS5jaGlsZC5yZXR1cm49ZSxlPWUuY2hpbGR9aWYoIShlLmZsYWdzJjIpKXJldHVybiBlLnN0YXRlTm9kZX19ZnVuY3Rpb24gQWkoZSx0LG4pe3ZhciByPWUudGFnO2lmKHI9PT01fHxyPT09NillPWUuc3RhdGVOb2RlLHQ/bi5ub2RlVHlwZT09PTg/bi5wYXJlbnROb2RlLmluc2VydEJlZm9yZShlLHQpOm4uaW5zZXJ0QmVmb3JlKGUsdCk6KG4ubm9kZVR5cGU9PT04Pyh0PW4ucGFyZW50Tm9kZSx0Lmluc2VydEJlZm9yZShlLG4pKToodD1uLHQuYXBwZW5kQ2hpbGQoZSkpLG49bi5fcmVhY3RSb290Q29udGFpbmVyLG4hPW51bGx8fHQub25jbGljayE9PW51bGx8fCh0Lm9uY2xpY2s9UXIpKTtlbHNlIGlmKHIhPT00JiYoZT1lLmNoaWxkLGUhPT1udWxsKSlmb3IoQWkoZSx0LG4pLGU9ZS5zaWJsaW5nO2UhPT1udWxsOylBaShlLHQsbiksZT1lLnNpYmxpbmd9ZnVuY3Rpb24gVWkoZSx0LG4pe3ZhciByPWUudGFnO2lmKHI9PT01fHxyPT09NillPWUuc3RhdGVOb2RlLHQ/bi5pbnNlcnRCZWZvcmUoZSx0KTpuLmFwcGVuZENoaWxkKGUpO2Vsc2UgaWYociE9PTQmJihlPWUuY2hpbGQsZSE9PW51bGwpKWZvcihVaShlLHQsbiksZT1lLnNpYmxpbmc7ZSE9PW51bGw7KVVpKGUsdCxuKSxlPWUuc2libGluZ312YXIgaWU9bnVsbCxNZT0hMTtmdW5jdGlvbiBudChlLHQsbil7Zm9yKG49bi5jaGlsZDtuIT09bnVsbDspWmEoZSx0LG4pLG49bi5zaWJsaW5nfWZ1bmN0aW9uIFphKGUsdCxuKXtpZihXZSYmdHlwZW9mIFdlLm9uQ29tbWl0RmliZXJVbm1vdW50PT0iZnVuY3Rpb24iKXRyeXtXZS5vbkNvbW1pdEZpYmVyVW5tb3VudChhbCxuKX1jYXRjaHt9c3dpdGNoKG4udGFnKXtjYXNlIDU6ZGV8fHF0KG4sdCk7Y2FzZSA2OnZhciByPWllLGw9TWU7aWU9bnVsbCxudChlLHQsbiksaWU9cixNZT1sLGllIT09bnVsbCYmKE1lPyhlPWllLG49bi5zdGF0ZU5vZGUsZS5ub2RlVHlwZT09PTg/ZS5wYXJlbnROb2RlLnJlbW92ZUNoaWxkKG4pOmUucmVtb3ZlQ2hpbGQobikpOmllLnJlbW92ZUNoaWxkKG4uc3RhdGVOb2RlKSk7YnJlYWs7Y2FzZSAxODppZSE9PW51bGwmJihNZT8oZT1pZSxuPW4uc3RhdGVOb2RlLGUubm9kZVR5cGU9PT04P1ZsKGUucGFyZW50Tm9kZSxuKTplLm5vZGVUeXBlPT09MSYmVmwoZSxuKSxXbihlKSk6VmwoaWUsbi5zdGF0ZU5vZGUpKTticmVhaztjYXNlIDQ6cj1pZSxsPU1lLGllPW4uc3RhdGVOb2RlLmNvbnRhaW5lckluZm8sTWU9ITAsbnQoZSx0LG4pLGllPXIsTWU9bDticmVhaztjYXNlIDA6Y2FzZSAxMTpjYXNlIDE0OmNhc2UgMTU6aWYoIWRlJiYocj1uLnVwZGF0ZVF1ZXVlLHIhPT1udWxsJiYocj1yLmxhc3RFZmZlY3QsciE9PW51bGwpKSl7bD1yPXIubmV4dDtkb3t2YXIgaT1sLG89aS5kZXN0cm95O2k9aS50YWcsbyE9PXZvaWQgMCYmKGkmMnx8aSY0KSYmRmkobix0LG8pLGw9bC5uZXh0fXdoaWxlKGwhPT1yKX1udChlLHQsbik7YnJlYWs7Y2FzZSAxOmlmKCFkZSYmKHF0KG4sdCkscj1uLnN0YXRlTm9kZSx0eXBlb2Ygci5jb21wb25lbnRXaWxsVW5tb3VudD09ImZ1bmN0aW9uIikpdHJ5e3IucHJvcHM9bi5tZW1vaXplZFByb3BzLHIuc3RhdGU9bi5tZW1vaXplZFN0YXRlLHIuY29tcG9uZW50V2lsbFVubW91bnQoKX1jYXRjaCh1KXtxKG4sdCx1KX1udChlLHQsbik7YnJlYWs7Y2FzZSAyMTpudChlLHQsbik7YnJlYWs7Y2FzZSAyMjpuLm1vZGUmMT8oZGU9KHI9ZGUpfHxuLm1lbW9pemVkU3RhdGUhPT1udWxsLG50KGUsdCxuKSxkZT1yKTpudChlLHQsbik7YnJlYWs7ZGVmYXVsdDpudChlLHQsbil9fWZ1bmN0aW9uIEhzKGUpe3ZhciB0PWUudXBkYXRlUXVldWU7aWYodCE9PW51bGwpe2UudXBkYXRlUXVldWU9bnVsbDt2YXIgbj1lLnN0YXRlTm9kZTtuPT09bnVsbCYmKG49ZS5zdGF0ZU5vZGU9bmV3IFNmKSx0LmZvckVhY2goZnVuY3Rpb24ocil7dmFyIGw9TGYuYmluZChudWxsLGUscik7bi5oYXMocil8fChuLmFkZChyKSxyLnRoZW4obCxsKSl9KX19ZnVuY3Rpb24gSWUoZSx0KXt2YXIgbj10LmRlbGV0aW9ucztpZihuIT09bnVsbClmb3IodmFyIHI9MDtyPG4ubGVuZ3RoO3IrKyl7dmFyIGw9bltyXTt0cnl7dmFyIGk9ZSxvPXQsdT1vO2U6Zm9yKDt1IT09bnVsbDspe3N3aXRjaCh1LnRhZyl7Y2FzZSA1OmllPXUuc3RhdGVOb2RlLE1lPSExO2JyZWFrIGU7Y2FzZSAzOmllPXUuc3RhdGVOb2RlLmNvbnRhaW5lckluZm8sTWU9ITA7YnJlYWsgZTtjYXNlIDQ6aWU9dS5zdGF0ZU5vZGUuY29udGFpbmVySW5mbyxNZT0hMDticmVhayBlfXU9dS5yZXR1cm59aWYoaWU9PT1udWxsKXRocm93IEVycm9yKHgoMTYwKSk7WmEoaSxvLGwpLGllPW51bGwsTWU9ITE7dmFyIGE9bC5hbHRlcm5hdGU7YSE9PW51bGwmJihhLnJldHVybj1udWxsKSxsLnJldHVybj1udWxsfWNhdGNoKGYpe3EobCx0LGYpfX1pZih0LnN1YnRyZWVGbGFncyYxMjg1NClmb3IodD10LmNoaWxkO3QhPT1udWxsOylKYSh0LGUpLHQ9dC5zaWJsaW5nfWZ1bmN0aW9uIEphKGUsdCl7dmFyIG49ZS5hbHRlcm5hdGUscj1lLmZsYWdzO3N3aXRjaChlLnRhZyl7Y2FzZSAwOmNhc2UgMTE6Y2FzZSAxNDpjYXNlIDE1OmlmKEllKHQsZSksQmUoZSksciY0KXt0cnl7TW4oMyxlLGUucmV0dXJuKSx5bCgzLGUpfWNhdGNoKGspe3EoZSxlLnJldHVybixrKX10cnl7TW4oNSxlLGUucmV0dXJuKX1jYXRjaChrKXtxKGUsZS5yZXR1cm4sayl9fWJyZWFrO2Nhc2UgMTpJZSh0LGUpLEJlKGUpLHImNTEyJiZuIT09bnVsbCYmcXQobixuLnJldHVybik7YnJlYWs7Y2FzZSA1OmlmKEllKHQsZSksQmUoZSksciY1MTImJm4hPT1udWxsJiZxdChuLG4ucmV0dXJuKSxlLmZsYWdzJjMyKXt2YXIgbD1lLnN0YXRlTm9kZTt0cnl7VW4obCwiIil9Y2F0Y2goayl7cShlLGUucmV0dXJuLGspfX1pZihyJjQmJihsPWUuc3RhdGVOb2RlLGwhPW51bGwpKXt2YXIgaT1lLm1lbW9pemVkUHJvcHMsbz1uIT09bnVsbD9uLm1lbW9pemVkUHJvcHM6aSx1PWUudHlwZSxhPWUudXBkYXRlUXVldWU7aWYoZS51cGRhdGVRdWV1ZT1udWxsLGEhPT1udWxsKXRyeXt1PT09ImlucHV0IiYmaS50eXBlPT09InJhZGlvIiYmaS5uYW1lIT1udWxsJiZ3dShsLGkpLGNpKHUsbyk7dmFyIGY9Y2kodSxpKTtmb3Iobz0wO288YS5sZW5ndGg7bys9Mil7dmFyIGg9YVtvXSx2PWFbbysxXTtoPT09InN0eWxlIj9OdShsLHYpOmg9PT0iZGFuZ2Vyb3VzbHlTZXRJbm5lckhUTUwiP2t1KGwsdik6aD09PSJjaGlsZHJlbiI/VW4obCx2KTpiaShsLGgsdixmKX1zd2l0Y2godSl7Y2FzZSJpbnB1dCI6aWkobCxpKTticmVhaztjYXNlInRleHRhcmVhIjp4dShsLGkpO2JyZWFrO2Nhc2Uic2VsZWN0Ijp2YXIgbT1sLl93cmFwcGVyU3RhdGUud2FzTXVsdGlwbGU7bC5fd3JhcHBlclN0YXRlLndhc011bHRpcGxlPSEhaS5tdWx0aXBsZTt2YXIgdz1pLnZhbHVlO3chPW51bGw/ZW4obCwhIWkubXVsdGlwbGUsdywhMSk6bSE9PSEhaS5tdWx0aXBsZSYmKGkuZGVmYXVsdFZhbHVlIT1udWxsP2VuKGwsISFpLm11bHRpcGxlLGkuZGVmYXVsdFZhbHVlLCEwKTplbihsLCEhaS5tdWx0aXBsZSxpLm11bHRpcGxlP1tdOiIiLCExKSl9bFtYbl09aX1jYXRjaChrKXtxKGUsZS5yZXR1cm4sayl9fWJyZWFrO2Nhc2UgNjppZihJZSh0LGUpLEJlKGUpLHImNCl7aWYoZS5zdGF0ZU5vZGU9PT1udWxsKXRocm93IEVycm9yKHgoMTYyKSk7bD1lLnN0YXRlTm9kZSxpPWUubWVtb2l6ZWRQcm9wczt0cnl7bC5ub2RlVmFsdWU9aX1jYXRjaChrKXtxKGUsZS5yZXR1cm4sayl9fWJyZWFrO2Nhc2UgMzppZihJZSh0LGUpLEJlKGUpLHImNCYmbiE9PW51bGwmJm4ubWVtb2l6ZWRTdGF0ZS5pc0RlaHlkcmF0ZWQpdHJ5e1duKHQuY29udGFpbmVySW5mbyl9Y2F0Y2goayl7cShlLGUucmV0dXJuLGspfWJyZWFrO2Nhc2UgNDpJZSh0LGUpLEJlKGUpO2JyZWFrO2Nhc2UgMTM6SWUodCxlKSxCZShlKSxsPWUuY2hpbGQsbC5mbGFncyY4MTkyJiYoaT1sLm1lbW9pemVkU3RhdGUhPT1udWxsLGwuc3RhdGVOb2RlLmlzSGlkZGVuPWksIWl8fGwuYWx0ZXJuYXRlIT09bnVsbCYmbC5hbHRlcm5hdGUubWVtb2l6ZWRTdGF0ZSE9PW51bGx8fChPbz1iKCkpKSxyJjQmJkhzKGUpO2JyZWFrO2Nhc2UgMjI6aWYoaD1uIT09bnVsbCYmbi5tZW1vaXplZFN0YXRlIT09bnVsbCxlLm1vZGUmMT8oZGU9KGY9ZGUpfHxoLEllKHQsZSksZGU9Zik6SWUodCxlKSxCZShlKSxyJjgxOTIpe2lmKGY9ZS5tZW1vaXplZFN0YXRlIT09bnVsbCwoZS5zdGF0ZU5vZGUuaXNIaWRkZW49ZikmJiFoJiZlLm1vZGUmMSlmb3IoTD1lLGg9ZS5jaGlsZDtoIT09bnVsbDspe2Zvcih2PUw9aDtMIT09bnVsbDspe3N3aXRjaChtPUwsdz1tLmNoaWxkLG0udGFnKXtjYXNlIDA6Y2FzZSAxMTpjYXNlIDE0OmNhc2UgMTU6TW4oNCxtLG0ucmV0dXJuKTticmVhaztjYXNlIDE6cXQobSxtLnJldHVybik7dmFyIFM9bS5zdGF0ZU5vZGU7aWYodHlwZW9mIFMuY29tcG9uZW50V2lsbFVubW91bnQ9PSJmdW5jdGlvbiIpe3I9bSxuPW0ucmV0dXJuO3RyeXt0PXIsUy5wcm9wcz10Lm1lbW9pemVkUHJvcHMsUy5zdGF0ZT10Lm1lbW9pemVkU3RhdGUsUy5jb21wb25lbnRXaWxsVW5tb3VudCgpfWNhdGNoKGspe3EocixuLGspfX1icmVhaztjYXNlIDU6cXQobSxtLnJldHVybik7YnJlYWs7Y2FzZSAyMjppZihtLm1lbW9pemVkU3RhdGUhPT1udWxsKXtLcyh2KTtjb250aW51ZX19dyE9PW51bGw/KHcucmV0dXJuPW0sTD13KTpLcyh2KX1oPWguc2libGluZ31lOmZvcihoPW51bGwsdj1lOzspe2lmKHYudGFnPT09NSl7aWYoaD09PW51bGwpe2g9djt0cnl7bD12LnN0YXRlTm9kZSxmPyhpPWwuc3R5bGUsdHlwZW9mIGkuc2V0UHJvcGVydHk9PSJmdW5jdGlvbiI/aS5zZXRQcm9wZXJ0eSgiZGlzcGxheSIsIm5vbmUiLCJpbXBvcnRhbnQiKTppLmRpc3BsYXk9Im5vbmUiKToodT12LnN0YXRlTm9kZSxhPXYubWVtb2l6ZWRQcm9wcy5zdHlsZSxvPWEhPW51bGwmJmEuaGFzT3duUHJvcGVydHkoImRpc3BsYXkiKT9hLmRpc3BsYXk6bnVsbCx1LnN0eWxlLmRpc3BsYXk9anUoImRpc3BsYXkiLG8pKX1jYXRjaChrKXtxKGUsZS5yZXR1cm4sayl9fX1lbHNlIGlmKHYudGFnPT09Nil7aWYoaD09PW51bGwpdHJ5e3Yuc3RhdGVOb2RlLm5vZGVWYWx1ZT1mPyIiOnYubWVtb2l6ZWRQcm9wc31jYXRjaChrKXtxKGUsZS5yZXR1cm4sayl9fWVsc2UgaWYoKHYudGFnIT09MjImJnYudGFnIT09MjN8fHYubWVtb2l6ZWRTdGF0ZT09PW51bGx8fHY9PT1lKSYmdi5jaGlsZCE9PW51bGwpe3YuY2hpbGQucmV0dXJuPXYsdj12LmNoaWxkO2NvbnRpbnVlfWlmKHY9PT1lKWJyZWFrIGU7Zm9yKDt2LnNpYmxpbmc9PT1udWxsOyl7aWYodi5yZXR1cm49PT1udWxsfHx2LnJldHVybj09PWUpYnJlYWsgZTtoPT09diYmKGg9bnVsbCksdj12LnJldHVybn1oPT09diYmKGg9bnVsbCksdi5zaWJsaW5nLnJldHVybj12LnJldHVybix2PXYuc2libGluZ319YnJlYWs7Y2FzZSAxOTpJZSh0LGUpLEJlKGUpLHImNCYmSHMoZSk7YnJlYWs7Y2FzZSAyMTpicmVhaztkZWZhdWx0OkllKHQsZSksQmUoZSl9fWZ1bmN0aW9uIEJlKGUpe3ZhciB0PWUuZmxhZ3M7aWYodCYyKXt0cnl7ZTp7Zm9yKHZhciBuPWUucmV0dXJuO24hPT1udWxsOyl7aWYoWGEobikpe3ZhciByPW47YnJlYWsgZX1uPW4ucmV0dXJufXRocm93IEVycm9yKHgoMTYwKSl9c3dpdGNoKHIudGFnKXtjYXNlIDU6dmFyIGw9ci5zdGF0ZU5vZGU7ci5mbGFncyYzMiYmKFVuKGwsIiIpLHIuZmxhZ3MmPS0zMyk7dmFyIGk9VnMoZSk7VWkoZSxpLGwpO2JyZWFrO2Nhc2UgMzpjYXNlIDQ6dmFyIG89ci5zdGF0ZU5vZGUuY29udGFpbmVySW5mbyx1PVZzKGUpO0FpKGUsdSxvKTticmVhaztkZWZhdWx0OnRocm93IEVycm9yKHgoMTYxKSl9fWNhdGNoKGEpe3EoZSxlLnJldHVybixhKX1lLmZsYWdzJj0tM310JjQwOTYmJihlLmZsYWdzJj0tNDA5Nyl9ZnVuY3Rpb24gamYoZSx0LG4pe0w9ZSxxYShlKX1mdW5jdGlvbiBxYShlLHQsbil7Zm9yKHZhciByPShlLm1vZGUmMSkhPT0wO0whPT1udWxsOyl7dmFyIGw9TCxpPWwuY2hpbGQ7aWYobC50YWc9PT0yMiYmcil7dmFyIG89bC5tZW1vaXplZFN0YXRlIT09bnVsbHx8anI7aWYoIW8pe3ZhciB1PWwuYWx0ZXJuYXRlLGE9dSE9PW51bGwmJnUubWVtb2l6ZWRTdGF0ZSE9PW51bGx8fGRlO3U9anI7dmFyIGY9ZGU7aWYoanI9bywoZGU9YSkmJiFmKWZvcihMPWw7TCE9PW51bGw7KW89TCxhPW8uY2hpbGQsby50YWc9PT0yMiYmby5tZW1vaXplZFN0YXRlIT09bnVsbD9RcyhsKTphIT09bnVsbD8oYS5yZXR1cm49byxMPWEpOlFzKGwpO2Zvcig7aSE9PW51bGw7KUw9aSxxYShpKSxpPWkuc2libGluZztMPWwsanI9dSxkZT1mfVdzKGUpfWVsc2UgbC5zdWJ0cmVlRmxhZ3MmODc3MiYmaSE9PW51bGw/KGkucmV0dXJuPWwsTD1pKTpXcyhlKX19ZnVuY3Rpb24gV3MoZSl7Zm9yKDtMIT09bnVsbDspe3ZhciB0PUw7aWYodC5mbGFncyY4NzcyKXt2YXIgbj10LmFsdGVybmF0ZTt0cnl7aWYodC5mbGFncyY4NzcyKXN3aXRjaCh0LnRhZyl7Y2FzZSAwOmNhc2UgMTE6Y2FzZSAxNTpkZXx8eWwoNSx0KTticmVhaztjYXNlIDE6dmFyIHI9dC5zdGF0ZU5vZGU7aWYodC5mbGFncyY0JiYhZGUpaWYobj09PW51bGwpci5jb21wb25lbnREaWRNb3VudCgpO2Vsc2V7dmFyIGw9dC5lbGVtZW50VHlwZT09PXQudHlwZT9uLm1lbW9pemVkUHJvcHM6RGUodC50eXBlLG4ubWVtb2l6ZWRQcm9wcyk7ci5jb21wb25lbnREaWRVcGRhdGUobCxuLm1lbW9pemVkU3RhdGUsci5fX3JlYWN0SW50ZXJuYWxTbmFwc2hvdEJlZm9yZVVwZGF0ZSl9dmFyIGk9dC51cGRhdGVRdWV1ZTtpIT09bnVsbCYmUHModCxpLHIpO2JyZWFrO2Nhc2UgMzp2YXIgbz10LnVwZGF0ZVF1ZXVlO2lmKG8hPT1udWxsKXtpZihuPW51bGwsdC5jaGlsZCE9PW51bGwpc3dpdGNoKHQuY2hpbGQudGFnKXtjYXNlIDU6bj10LmNoaWxkLnN0YXRlTm9kZTticmVhaztjYXNlIDE6bj10LmNoaWxkLnN0YXRlTm9kZX1Qcyh0LG8sbil9YnJlYWs7Y2FzZSA1OnZhciB1PXQuc3RhdGVOb2RlO2lmKG49PT1udWxsJiZ0LmZsYWdzJjQpe249dTt2YXIgYT10Lm1lbW9pemVkUHJvcHM7c3dpdGNoKHQudHlwZSl7Y2FzZSJidXR0b24iOmNhc2UiaW5wdXQiOmNhc2Uic2VsZWN0IjpjYXNlInRleHRhcmVhIjphLmF1dG9Gb2N1cyYmbi5mb2N1cygpO2JyZWFrO2Nhc2UiaW1nIjphLnNyYyYmKG4uc3JjPWEuc3JjKX19YnJlYWs7Y2FzZSA2OmJyZWFrO2Nhc2UgNDpicmVhaztjYXNlIDEyOmJyZWFrO2Nhc2UgMTM6aWYodC5tZW1vaXplZFN0YXRlPT09bnVsbCl7dmFyIGY9dC5hbHRlcm5hdGU7aWYoZiE9PW51bGwpe3ZhciBoPWYubWVtb2l6ZWRTdGF0ZTtpZihoIT09bnVsbCl7dmFyIHY9aC5kZWh5ZHJhdGVkO3YhPT1udWxsJiZXbih2KX19fWJyZWFrO2Nhc2UgMTk6Y2FzZSAxNzpjYXNlIDIxOmNhc2UgMjI6Y2FzZSAyMzpjYXNlIDI1OmJyZWFrO2RlZmF1bHQ6dGhyb3cgRXJyb3IoeCgxNjMpKX1kZXx8dC5mbGFncyY1MTImJiRpKHQpfWNhdGNoKG0pe3EodCx0LnJldHVybixtKX19aWYodD09PWUpe0w9bnVsbDticmVha31pZihuPXQuc2libGluZyxuIT09bnVsbCl7bi5yZXR1cm49dC5yZXR1cm4sTD1uO2JyZWFrfUw9dC5yZXR1cm59fWZ1bmN0aW9uIEtzKGUpe2Zvcig7TCE9PW51bGw7KXt2YXIgdD1MO2lmKHQ9PT1lKXtMPW51bGw7YnJlYWt9dmFyIG49dC5zaWJsaW5nO2lmKG4hPT1udWxsKXtuLnJldHVybj10LnJldHVybixMPW47YnJlYWt9TD10LnJldHVybn19ZnVuY3Rpb24gUXMoZSl7Zm9yKDtMIT09bnVsbDspe3ZhciB0PUw7dHJ5e3N3aXRjaCh0LnRhZyl7Y2FzZSAwOmNhc2UgMTE6Y2FzZSAxNTp2YXIgbj10LnJldHVybjt0cnl7eWwoNCx0KX1jYXRjaChhKXtxKHQsbixhKX1icmVhaztjYXNlIDE6dmFyIHI9dC5zdGF0ZU5vZGU7aWYodHlwZW9mIHIuY29tcG9uZW50RGlkTW91bnQ9PSJmdW5jdGlvbiIpe3ZhciBsPXQucmV0dXJuO3RyeXtyLmNvbXBvbmVudERpZE1vdW50KCl9Y2F0Y2goYSl7cSh0LGwsYSl9fXZhciBpPXQucmV0dXJuO3RyeXskaSh0KX1jYXRjaChhKXtxKHQsaSxhKX1icmVhaztjYXNlIDU6dmFyIG89dC5yZXR1cm47dHJ5eyRpKHQpfWNhdGNoKGEpe3EodCxvLGEpfX19Y2F0Y2goYSl7cSh0LHQucmV0dXJuLGEpfWlmKHQ9PT1lKXtMPW51bGw7YnJlYWt9dmFyIHU9dC5zaWJsaW5nO2lmKHUhPT1udWxsKXt1LnJldHVybj10LnJldHVybixMPXU7YnJlYWt9TD10LnJldHVybn19dmFyIE5mPU1hdGguY2VpbCxybD10dC5SZWFjdEN1cnJlbnREaXNwYXRjaGVyLExvPXR0LlJlYWN0Q3VycmVudE93bmVyLExlPXR0LlJlYWN0Q3VycmVudEJhdGNoQ29uZmlnLEE9MCxsZT1udWxsLGVlPW51bGwsb2U9MCxrZT0wLGJ0PXh0KDApLG5lPTAsdHI9bnVsbCxNdD0wLGdsPTAsUm89MCxGbj1udWxsLHllPW51bGwsT289MCxwbj0xLzAsUWU9bnVsbCxsbD0hMSxCaT1udWxsLGh0PW51bGwsTnI9ITEsdXQ9bnVsbCxpbD0wLCRuPTAsVmk9bnVsbCxEcj0tMSxNcj0wO2Z1bmN0aW9uIGhlKCl7cmV0dXJuIEEmNj9iKCk6RHIhPT0tMT9EcjpEcj1iKCl9ZnVuY3Rpb24gbXQoZSl7cmV0dXJuIGUubW9kZSYxP0EmMiYmb2UhPT0wP29lJi1vZTpzZi50cmFuc2l0aW9uIT09bnVsbD8oTXI9PT0wJiYoTXI9TXUoKSksTXIpOihlPUIsZSE9PTB8fChlPXdpbmRvdy5ldmVudCxlPWU9PT12b2lkIDA/MTY6SHUoZS50eXBlKSksZSk6MX1mdW5jdGlvbiBBZShlLHQsbixyKXtpZig1MDwkbil0aHJvdyAkbj0wLFZpPW51bGwsRXJyb3IoeCgxODUpKTtycihlLG4sciksKCEoQSYyKXx8ZSE9PWxlKSYmKGU9PT1sZSYmKCEoQSYyKSYmKGdsfD1uKSxuZT09PTQmJm90KGUsb2UpKSxTZShlLHIpLG49PT0xJiZBPT09MCYmISh0Lm1vZGUmMSkmJihwbj1iKCkrNTAwLGhsJiZTdCgpKSl9ZnVuY3Rpb24gU2UoZSx0KXt2YXIgbj1lLmNhbGxiYWNrTm9kZTtvZChlLHQpO3ZhciByPVZyKGUsZT09PWxlP29lOjApO2lmKHI9PT0wKW4hPT1udWxsJiZ0cyhuKSxlLmNhbGxiYWNrTm9kZT1udWxsLGUuY2FsbGJhY2tQcmlvcml0eT0wO2Vsc2UgaWYodD1yJi1yLGUuY2FsbGJhY2tQcmlvcml0eSE9PXQpe2lmKG4hPW51bGwmJnRzKG4pLHQ9PT0xKWUudGFnPT09MD9vZihHcy5iaW5kKG51bGwsZSkpOnVhKEdzLmJpbmQobnVsbCxlKSksdGYoZnVuY3Rpb24oKXshKEEmNikmJlN0KCl9KSxuPW51bGw7ZWxzZXtzd2l0Y2goRnUocikpe2Nhc2UgMTpuPWxvO2JyZWFrO2Nhc2UgNDpuPUl1O2JyZWFrO2Nhc2UgMTY6bj1CcjticmVhaztjYXNlIDUzNjg3MDkxMjpuPUR1O2JyZWFrO2RlZmF1bHQ6bj1Ccn1uPW9jKG4sYmEuYmluZChudWxsLGUpKX1lLmNhbGxiYWNrUHJpb3JpdHk9dCxlLmNhbGxiYWNrTm9kZT1ufX1mdW5jdGlvbiBiYShlLHQpe2lmKERyPS0xLE1yPTAsQSY2KXRocm93IEVycm9yKHgoMzI3KSk7dmFyIG49ZS5jYWxsYmFja05vZGU7aWYob24oKSYmZS5jYWxsYmFja05vZGUhPT1uKXJldHVybiBudWxsO3ZhciByPVZyKGUsZT09PWxlP29lOjApO2lmKHI9PT0wKXJldHVybiBudWxsO2lmKHImMzB8fHImZS5leHBpcmVkTGFuZXN8fHQpdD1vbChlLHIpO2Vsc2V7dD1yO3ZhciBsPUE7QXw9Mjt2YXIgaT10YygpOyhsZSE9PWV8fG9lIT09dCkmJihRZT1udWxsLHBuPWIoKSs1MDAsTHQoZSx0KSk7ZG8gdHJ5e19mKCk7YnJlYWt9Y2F0Y2godSl7ZWMoZSx1KX13aGlsZSghMCk7Z28oKSxybC5jdXJyZW50PWksQT1sLGVlIT09bnVsbD90PTA6KGxlPW51bGwsb2U9MCx0PW5lKX1pZih0IT09MCl7aWYodD09PTImJihsPW1pKGUpLGwhPT0wJiYocj1sLHQ9SGkoZSxsKSkpLHQ9PT0xKXRocm93IG49dHIsTHQoZSwwKSxvdChlLHIpLFNlKGUsYigpKSxuO2lmKHQ9PT02KW90KGUscik7ZWxzZXtpZihsPWUuY3VycmVudC5hbHRlcm5hdGUsIShyJjMwKSYmIUVmKGwpJiYodD1vbChlLHIpLHQ9PT0yJiYoaT1taShlKSxpIT09MCYmKHI9aSx0PUhpKGUsaSkpKSx0PT09MSkpdGhyb3cgbj10cixMdChlLDApLG90KGUsciksU2UoZSxiKCkpLG47c3dpdGNoKGUuZmluaXNoZWRXb3JrPWwsZS5maW5pc2hlZExhbmVzPXIsdCl7Y2FzZSAwOmNhc2UgMTp0aHJvdyBFcnJvcih4KDM0NSkpO2Nhc2UgMjpfdChlLHllLFFlKTticmVhaztjYXNlIDM6aWYob3QoZSxyKSwociYxMzAwMjM0MjQpPT09ciYmKHQ9T28rNTAwLWIoKSwxMDx0KSl7aWYoVnIoZSwwKSE9PTApYnJlYWs7aWYobD1lLnN1c3BlbmRlZExhbmVzLChsJnIpIT09cil7aGUoKSxlLnBpbmdlZExhbmVzfD1lLnN1c3BlbmRlZExhbmVzJmw7YnJlYWt9ZS50aW1lb3V0SGFuZGxlPWppKF90LmJpbmQobnVsbCxlLHllLFFlKSx0KTticmVha31fdChlLHllLFFlKTticmVhaztjYXNlIDQ6aWYob3QoZSxyKSwociY0MTk0MjQwKT09PXIpYnJlYWs7Zm9yKHQ9ZS5ldmVudFRpbWVzLGw9LTE7MDxyOyl7dmFyIG89MzEtJGUocik7aT0xPDxvLG89dFtvXSxvPmwmJihsPW8pLHImPX5pfWlmKHI9bCxyPWIoKS1yLHI9KDEyMD5yPzEyMDo0ODA+cj80ODA6MTA4MD5yPzEwODA6MTkyMD5yPzE5MjA6M2UzPnI/M2UzOjQzMjA+cj80MzIwOjE5NjAqTmYoci8xOTYwKSktciwxMDxyKXtlLnRpbWVvdXRIYW5kbGU9amkoX3QuYmluZChudWxsLGUseWUsUWUpLHIpO2JyZWFrfV90KGUseWUsUWUpO2JyZWFrO2Nhc2UgNTpfdChlLHllLFFlKTticmVhaztkZWZhdWx0OnRocm93IEVycm9yKHgoMzI5KSl9fX1yZXR1cm4gU2UoZSxiKCkpLGUuY2FsbGJhY2tOb2RlPT09bj9iYS5iaW5kKG51bGwsZSk6bnVsbH1mdW5jdGlvbiBIaShlLHQpe3ZhciBuPUZuO3JldHVybiBlLmN1cnJlbnQubWVtb2l6ZWRTdGF0ZS5pc0RlaHlkcmF0ZWQmJihMdChlLHQpLmZsYWdzfD0yNTYpLGU9b2woZSx0KSxlIT09MiYmKHQ9eWUseWU9bix0IT09bnVsbCYmV2kodCkpLGV9ZnVuY3Rpb24gV2koZSl7eWU9PT1udWxsP3llPWU6eWUucHVzaC5hcHBseSh5ZSxlKX1mdW5jdGlvbiBFZihlKXtmb3IodmFyIHQ9ZTs7KXtpZih0LmZsYWdzJjE2Mzg0KXt2YXIgbj10LnVwZGF0ZVF1ZXVlO2lmKG4hPT1udWxsJiYobj1uLnN0b3JlcyxuIT09bnVsbCkpZm9yKHZhciByPTA7cjxuLmxlbmd0aDtyKyspe3ZhciBsPW5bcl0saT1sLmdldFNuYXBzaG90O2w9bC52YWx1ZTt0cnl7aWYoIVVlKGkoKSxsKSlyZXR1cm4hMX1jYXRjaHtyZXR1cm4hMX19fWlmKG49dC5jaGlsZCx0LnN1YnRyZWVGbGFncyYxNjM4NCYmbiE9PW51bGwpbi5yZXR1cm49dCx0PW47ZWxzZXtpZih0PT09ZSlicmVhaztmb3IoO3Quc2libGluZz09PW51bGw7KXtpZih0LnJldHVybj09PW51bGx8fHQucmV0dXJuPT09ZSlyZXR1cm4hMDt0PXQucmV0dXJufXQuc2libGluZy5yZXR1cm49dC5yZXR1cm4sdD10LnNpYmxpbmd9fXJldHVybiEwfWZ1bmN0aW9uIG90KGUsdCl7Zm9yKHQmPX5Sbyx0Jj1+Z2wsZS5zdXNwZW5kZWRMYW5lc3w9dCxlLnBpbmdlZExhbmVzJj1+dCxlPWUuZXhwaXJhdGlvblRpbWVzOzA8dDspe3ZhciBuPTMxLSRlKHQpLHI9MTw8bjtlW25dPS0xLHQmPX5yfX1mdW5jdGlvbiBHcyhlKXtpZihBJjYpdGhyb3cgRXJyb3IoeCgzMjcpKTtvbigpO3ZhciB0PVZyKGUsMCk7aWYoISh0JjEpKXJldHVybiBTZShlLGIoKSksbnVsbDt2YXIgbj1vbChlLHQpO2lmKGUudGFnIT09MCYmbj09PTIpe3ZhciByPW1pKGUpO3IhPT0wJiYodD1yLG49SGkoZSxyKSl9aWYobj09PTEpdGhyb3cgbj10cixMdChlLDApLG90KGUsdCksU2UoZSxiKCkpLG47aWYobj09PTYpdGhyb3cgRXJyb3IoeCgzNDUpKTtyZXR1cm4gZS5maW5pc2hlZFdvcms9ZS5jdXJyZW50LmFsdGVybmF0ZSxlLmZpbmlzaGVkTGFuZXM9dCxfdChlLHllLFFlKSxTZShlLGIoKSksbnVsbH1mdW5jdGlvbiBJbyhlLHQpe3ZhciBuPUE7QXw9MTt0cnl7cmV0dXJuIGUodCl9ZmluYWxseXtBPW4sQT09PTAmJihwbj1iKCkrNTAwLGhsJiZTdCgpKX19ZnVuY3Rpb24gRnQoZSl7dXQhPT1udWxsJiZ1dC50YWc9PT0wJiYhKEEmNikmJm9uKCk7dmFyIHQ9QTtBfD0xO3ZhciBuPUxlLnRyYW5zaXRpb24scj1CO3RyeXtpZihMZS50cmFuc2l0aW9uPW51bGwsQj0xLGUpcmV0dXJuIGUoKX1maW5hbGx5e0I9cixMZS50cmFuc2l0aW9uPW4sQT10LCEoQSY2KSYmU3QoKX19ZnVuY3Rpb24gRG8oKXtrZT1idC5jdXJyZW50LEsoYnQpfWZ1bmN0aW9uIEx0KGUsdCl7ZS5maW5pc2hlZFdvcms9bnVsbCxlLmZpbmlzaGVkTGFuZXM9MDt2YXIgbj1lLnRpbWVvdXRIYW5kbGU7aWYobiE9PS0xJiYoZS50aW1lb3V0SGFuZGxlPS0xLGVmKG4pKSxlZSE9PW51bGwpZm9yKG49ZWUucmV0dXJuO24hPT1udWxsOyl7dmFyIHI9bjtzd2l0Y2gobW8ociksci50YWcpe2Nhc2UgMTpyPXIudHlwZS5jaGlsZENvbnRleHRUeXBlcyxyIT1udWxsJiZHcigpO2JyZWFrO2Nhc2UgMzpkbigpLEsod2UpLEsoZmUpLE5vKCk7YnJlYWs7Y2FzZSA1OmpvKHIpO2JyZWFrO2Nhc2UgNDpkbigpO2JyZWFrO2Nhc2UgMTM6SyhHKTticmVhaztjYXNlIDE5OksoRyk7YnJlYWs7Y2FzZSAxMDp3byhyLnR5cGUuX2NvbnRleHQpO2JyZWFrO2Nhc2UgMjI6Y2FzZSAyMzpEbygpfW49bi5yZXR1cm59aWYobGU9ZSxlZT1lPXZ0KGUuY3VycmVudCxudWxsKSxvZT1rZT10LG5lPTAsdHI9bnVsbCxSbz1nbD1NdD0wLHllPUZuPW51bGwsenQhPT1udWxsKXtmb3IodD0wO3Q8enQubGVuZ3RoO3QrKylpZihuPXp0W3RdLHI9bi5pbnRlcmxlYXZlZCxyIT09bnVsbCl7bi5pbnRlcmxlYXZlZD1udWxsO3ZhciBsPXIubmV4dCxpPW4ucGVuZGluZztpZihpIT09bnVsbCl7dmFyIG89aS5uZXh0O2kubmV4dD1sLHIubmV4dD1vfW4ucGVuZGluZz1yfXp0PW51bGx9cmV0dXJuIGV9ZnVuY3Rpb24gZWMoZSx0KXtkb3t2YXIgbj1lZTt0cnl7aWYoZ28oKSxSci5jdXJyZW50PW5sLHRsKXtmb3IodmFyIHI9WS5tZW1vaXplZFN0YXRlO3IhPT1udWxsOyl7dmFyIGw9ci5xdWV1ZTtsIT09bnVsbCYmKGwucGVuZGluZz1udWxsKSxyPXIubmV4dH10bD0hMX1pZihEdD0wLHJlPXRlPVk9bnVsbCxEbj0hMSxxbj0wLExvLmN1cnJlbnQ9bnVsbCxuPT09bnVsbHx8bi5yZXR1cm49PT1udWxsKXtuZT0xLHRyPXQsZWU9bnVsbDticmVha31lOnt2YXIgaT1lLG89bi5yZXR1cm4sdT1uLGE9dDtpZih0PW9lLHUuZmxhZ3N8PTMyNzY4LGEhPT1udWxsJiZ0eXBlb2YgYT09Im9iamVjdCImJnR5cGVvZiBhLnRoZW49PSJmdW5jdGlvbiIpe3ZhciBmPWEsaD11LHY9aC50YWc7aWYoIShoLm1vZGUmMSkmJih2PT09MHx8dj09PTExfHx2PT09MTUpKXt2YXIgbT1oLmFsdGVybmF0ZTttPyhoLnVwZGF0ZVF1ZXVlPW0udXBkYXRlUXVldWUsaC5tZW1vaXplZFN0YXRlPW0ubWVtb2l6ZWRTdGF0ZSxoLmxhbmVzPW0ubGFuZXMpOihoLnVwZGF0ZVF1ZXVlPW51bGwsaC5tZW1vaXplZFN0YXRlPW51bGwpfXZhciB3PUlzKG8pO2lmKHchPT1udWxsKXt3LmZsYWdzJj0tMjU3LERzKHcsbyx1LGksdCksdy5tb2RlJjEmJk9zKGksZix0KSx0PXcsYT1mO3ZhciBTPXQudXBkYXRlUXVldWU7aWYoUz09PW51bGwpe3ZhciBrPW5ldyBTZXQ7ay5hZGQoYSksdC51cGRhdGVRdWV1ZT1rfWVsc2UgUy5hZGQoYSk7YnJlYWsgZX1lbHNle2lmKCEodCYxKSl7T3MoaSxmLHQpLE1vKCk7YnJlYWsgZX1hPUVycm9yKHgoNDI2KSl9fWVsc2UgaWYoUSYmdS5tb2RlJjEpe3ZhciBJPUlzKG8pO2lmKEkhPT1udWxsKXshKEkuZmxhZ3MmNjU1MzYpJiYoSS5mbGFnc3w9MjU2KSxEcyhJLG8sdSxpLHQpLHZvKGZuKGEsdSkpO2JyZWFrIGV9fWk9YT1mbihhLHUpLG5lIT09NCYmKG5lPTIpLEZuPT09bnVsbD9Gbj1baV06Rm4ucHVzaChpKSxpPW87ZG97c3dpdGNoKGkudGFnKXtjYXNlIDM6aS5mbGFnc3w9NjU1MzYsdCY9LXQsaS5sYW5lc3w9dDt2YXIgZD1GYShpLGEsdCk7X3MoaSxkKTticmVhayBlO2Nhc2UgMTp1PWE7dmFyIGM9aS50eXBlLHA9aS5zdGF0ZU5vZGU7aWYoIShpLmZsYWdzJjEyOCkmJih0eXBlb2YgYy5nZXREZXJpdmVkU3RhdGVGcm9tRXJyb3I9PSJmdW5jdGlvbiJ8fHAhPT1udWxsJiZ0eXBlb2YgcC5jb21wb25lbnREaWRDYXRjaD09ImZ1bmN0aW9uIiYmKGh0PT09bnVsbHx8IWh0LmhhcyhwKSkpKXtpLmZsYWdzfD02NTUzNix0Jj0tdCxpLmxhbmVzfD10O3ZhciBnPSRhKGksdSx0KTtfcyhpLGcpO2JyZWFrIGV9fWk9aS5yZXR1cm59d2hpbGUoaSE9PW51bGwpfXJjKG4pfWNhdGNoKEMpe3Q9QyxlZT09PW4mJm4hPT1udWxsJiYoZWU9bj1uLnJldHVybik7Y29udGludWV9YnJlYWt9d2hpbGUoITApfWZ1bmN0aW9uIHRjKCl7dmFyIGU9cmwuY3VycmVudDtyZXR1cm4gcmwuY3VycmVudD1ubCxlPT09bnVsbD9ubDplfWZ1bmN0aW9uIE1vKCl7KG5lPT09MHx8bmU9PT0zfHxuZT09PTIpJiYobmU9NCksbGU9PT1udWxsfHwhKE10JjI2ODQzNTQ1NSkmJiEoZ2wmMjY4NDM1NDU1KXx8b3QobGUsb2UpfWZ1bmN0aW9uIG9sKGUsdCl7dmFyIG49QTtBfD0yO3ZhciByPXRjKCk7KGxlIT09ZXx8b2UhPT10KSYmKFFlPW51bGwsTHQoZSx0KSk7ZG8gdHJ5e0NmKCk7YnJlYWt9Y2F0Y2gobCl7ZWMoZSxsKX13aGlsZSghMCk7aWYoZ28oKSxBPW4scmwuY3VycmVudD1yLGVlIT09bnVsbCl0aHJvdyBFcnJvcih4KDI2MSkpO3JldHVybiBsZT1udWxsLG9lPTAsbmV9ZnVuY3Rpb24gQ2YoKXtmb3IoO2VlIT09bnVsbDspbmMoZWUpfWZ1bmN0aW9uIF9mKCl7Zm9yKDtlZSE9PW51bGwmJiFKYygpOyluYyhlZSl9ZnVuY3Rpb24gbmMoZSl7dmFyIHQ9aWMoZS5hbHRlcm5hdGUsZSxrZSk7ZS5tZW1vaXplZFByb3BzPWUucGVuZGluZ1Byb3BzLHQ9PT1udWxsP3JjKGUpOmVlPXQsTG8uY3VycmVudD1udWxsfWZ1bmN0aW9uIHJjKGUpe3ZhciB0PWU7ZG97dmFyIG49dC5hbHRlcm5hdGU7aWYoZT10LnJldHVybix0LmZsYWdzJjMyNzY4KXtpZihuPXhmKG4sdCksbiE9PW51bGwpe24uZmxhZ3MmPTMyNzY3LGVlPW47cmV0dXJufWlmKGUhPT1udWxsKWUuZmxhZ3N8PTMyNzY4LGUuc3VidHJlZUZsYWdzPTAsZS5kZWxldGlvbnM9bnVsbDtlbHNle25lPTYsZWU9bnVsbDtyZXR1cm59fWVsc2UgaWYobj13ZihuLHQsa2UpLG4hPT1udWxsKXtlZT1uO3JldHVybn1pZih0PXQuc2libGluZyx0IT09bnVsbCl7ZWU9dDtyZXR1cm59ZWU9dD1lfXdoaWxlKHQhPT1udWxsKTtuZT09PTAmJihuZT01KX1mdW5jdGlvbiBfdChlLHQsbil7dmFyIHI9QixsPUxlLnRyYW5zaXRpb247dHJ5e0xlLnRyYW5zaXRpb249bnVsbCxCPTEsUGYoZSx0LG4scil9ZmluYWxseXtMZS50cmFuc2l0aW9uPWwsQj1yfXJldHVybiBudWxsfWZ1bmN0aW9uIFBmKGUsdCxuLHIpe2RvIG9uKCk7d2hpbGUodXQhPT1udWxsKTtpZihBJjYpdGhyb3cgRXJyb3IoeCgzMjcpKTtuPWUuZmluaXNoZWRXb3JrO3ZhciBsPWUuZmluaXNoZWRMYW5lcztpZihuPT09bnVsbClyZXR1cm4gbnVsbDtpZihlLmZpbmlzaGVkV29yaz1udWxsLGUuZmluaXNoZWRMYW5lcz0wLG49PT1lLmN1cnJlbnQpdGhyb3cgRXJyb3IoeCgxNzcpKTtlLmNhbGxiYWNrTm9kZT1udWxsLGUuY2FsbGJhY2tQcmlvcml0eT0wO3ZhciBpPW4ubGFuZXN8bi5jaGlsZExhbmVzO2lmKHNkKGUsaSksZT09PWxlJiYoZWU9bGU9bnVsbCxvZT0wKSwhKG4uc3VidHJlZUZsYWdzJjIwNjQpJiYhKG4uZmxhZ3MmMjA2NCl8fE5yfHwoTnI9ITAsb2MoQnIsZnVuY3Rpb24oKXtyZXR1cm4gb24oKSxudWxsfSkpLGk9KG4uZmxhZ3MmMTU5OTApIT09MCxuLnN1YnRyZWVGbGFncyYxNTk5MHx8aSl7aT1MZS50cmFuc2l0aW9uLExlLnRyYW5zaXRpb249bnVsbDt2YXIgbz1CO0I9MTt2YXIgdT1BO0F8PTQsTG8uY3VycmVudD1udWxsLGtmKGUsbiksSmEobixlKSxHZChTaSksSHI9ISF4aSxTaT14aT1udWxsLGUuY3VycmVudD1uLGpmKG4pLHFjKCksQT11LEI9byxMZS50cmFuc2l0aW9uPWl9ZWxzZSBlLmN1cnJlbnQ9bjtpZihOciYmKE5yPSExLHV0PWUsaWw9bCksaT1lLnBlbmRpbmdMYW5lcyxpPT09MCYmKGh0PW51bGwpLHRkKG4uc3RhdGVOb2RlKSxTZShlLGIoKSksdCE9PW51bGwpZm9yKHI9ZS5vblJlY292ZXJhYmxlRXJyb3Isbj0wO248dC5sZW5ndGg7bisrKWw9dFtuXSxyKGwudmFsdWUse2NvbXBvbmVudFN0YWNrOmwuc3RhY2ssZGlnZXN0OmwuZGlnZXN0fSk7aWYobGwpdGhyb3cgbGw9ITEsZT1CaSxCaT1udWxsLGU7cmV0dXJuIGlsJjEmJmUudGFnIT09MCYmb24oKSxpPWUucGVuZGluZ0xhbmVzLGkmMT9lPT09Vmk/JG4rKzooJG49MCxWaT1lKTokbj0wLFN0KCksbnVsbH1mdW5jdGlvbiBvbigpe2lmKHV0IT09bnVsbCl7dmFyIGU9RnUoaWwpLHQ9TGUudHJhbnNpdGlvbixuPUI7dHJ5e2lmKExlLnRyYW5zaXRpb249bnVsbCxCPTE2PmU/MTY6ZSx1dD09PW51bGwpdmFyIHI9ITE7ZWxzZXtpZihlPXV0LHV0PW51bGwsaWw9MCxBJjYpdGhyb3cgRXJyb3IoeCgzMzEpKTt2YXIgbD1BO2ZvcihBfD00LEw9ZS5jdXJyZW50O0whPT1udWxsOyl7dmFyIGk9TCxvPWkuY2hpbGQ7aWYoTC5mbGFncyYxNil7dmFyIHU9aS5kZWxldGlvbnM7aWYodSE9PW51bGwpe2Zvcih2YXIgYT0wO2E8dS5sZW5ndGg7YSsrKXt2YXIgZj11W2FdO2ZvcihMPWY7TCE9PW51bGw7KXt2YXIgaD1MO3N3aXRjaChoLnRhZyl7Y2FzZSAwOmNhc2UgMTE6Y2FzZSAxNTpNbig4LGgsaSl9dmFyIHY9aC5jaGlsZDtpZih2IT09bnVsbCl2LnJldHVybj1oLEw9djtlbHNlIGZvcig7TCE9PW51bGw7KXtoPUw7dmFyIG09aC5zaWJsaW5nLHc9aC5yZXR1cm47aWYoWWEoaCksaD09PWYpe0w9bnVsbDticmVha31pZihtIT09bnVsbCl7bS5yZXR1cm49dyxMPW07YnJlYWt9TD13fX19dmFyIFM9aS5hbHRlcm5hdGU7aWYoUyE9PW51bGwpe3ZhciBrPVMuY2hpbGQ7aWYoayE9PW51bGwpe1MuY2hpbGQ9bnVsbDtkb3t2YXIgST1rLnNpYmxpbmc7ay5zaWJsaW5nPW51bGwsaz1JfXdoaWxlKGshPT1udWxsKX19TD1pfX1pZihpLnN1YnRyZWVGbGFncyYyMDY0JiZvIT09bnVsbClvLnJldHVybj1pLEw9bztlbHNlIGU6Zm9yKDtMIT09bnVsbDspe2lmKGk9TCxpLmZsYWdzJjIwNDgpc3dpdGNoKGkudGFnKXtjYXNlIDA6Y2FzZSAxMTpjYXNlIDE1Ok1uKDksaSxpLnJldHVybil9dmFyIGQ9aS5zaWJsaW5nO2lmKGQhPT1udWxsKXtkLnJldHVybj1pLnJldHVybixMPWQ7YnJlYWsgZX1MPWkucmV0dXJufX12YXIgYz1lLmN1cnJlbnQ7Zm9yKEw9YztMIT09bnVsbDspe289TDt2YXIgcD1vLmNoaWxkO2lmKG8uc3VidHJlZUZsYWdzJjIwNjQmJnAhPT1udWxsKXAucmV0dXJuPW8sTD1wO2Vsc2UgZTpmb3Iobz1jO0whPT1udWxsOyl7aWYodT1MLHUuZmxhZ3MmMjA0OCl0cnl7c3dpdGNoKHUudGFnKXtjYXNlIDA6Y2FzZSAxMTpjYXNlIDE1OnlsKDksdSl9fWNhdGNoKEMpe3EodSx1LnJldHVybixDKX1pZih1PT09byl7TD1udWxsO2JyZWFrIGV9dmFyIGc9dS5zaWJsaW5nO2lmKGchPT1udWxsKXtnLnJldHVybj11LnJldHVybixMPWc7YnJlYWsgZX1MPXUucmV0dXJufX1pZihBPWwsU3QoKSxXZSYmdHlwZW9mIFdlLm9uUG9zdENvbW1pdEZpYmVyUm9vdD09ImZ1bmN0aW9uIil0cnl7V2Uub25Qb3N0Q29tbWl0RmliZXJSb290KGFsLGUpfWNhdGNoe31yPSEwfXJldHVybiByfWZpbmFsbHl7Qj1uLExlLnRyYW5zaXRpb249dH19cmV0dXJuITF9ZnVuY3Rpb24gWXMoZSx0LG4pe3Q9Zm4obix0KSx0PUZhKGUsdCwxKSxlPXB0KGUsdCwxKSx0PWhlKCksZSE9PW51bGwmJihycihlLDEsdCksU2UoZSx0KSl9ZnVuY3Rpb24gcShlLHQsbil7aWYoZS50YWc9PT0zKVlzKGUsZSxuKTtlbHNlIGZvcig7dCE9PW51bGw7KXtpZih0LnRhZz09PTMpe1lzKHQsZSxuKTticmVha31lbHNlIGlmKHQudGFnPT09MSl7dmFyIHI9dC5zdGF0ZU5vZGU7aWYodHlwZW9mIHQudHlwZS5nZXREZXJpdmVkU3RhdGVGcm9tRXJyb3I9PSJmdW5jdGlvbiJ8fHR5cGVvZiByLmNvbXBvbmVudERpZENhdGNoPT0iZnVuY3Rpb24iJiYoaHQ9PT1udWxsfHwhaHQuaGFzKHIpKSl7ZT1mbihuLGUpLGU9JGEodCxlLDEpLHQ9cHQodCxlLDEpLGU9aGUoKSx0IT09bnVsbCYmKHJyKHQsMSxlKSxTZSh0LGUpKTticmVha319dD10LnJldHVybn19ZnVuY3Rpb24gemYoZSx0LG4pe3ZhciByPWUucGluZ0NhY2hlO3IhPT1udWxsJiZyLmRlbGV0ZSh0KSx0PWhlKCksZS5waW5nZWRMYW5lc3w9ZS5zdXNwZW5kZWRMYW5lcyZuLGxlPT09ZSYmKG9lJm4pPT09biYmKG5lPT09NHx8bmU9PT0zJiYob2UmMTMwMDIzNDI0KT09PW9lJiY1MDA+YigpLU9vP0x0KGUsMCk6Um98PW4pLFNlKGUsdCl9ZnVuY3Rpb24gbGMoZSx0KXt0PT09MCYmKGUubW9kZSYxPyh0PWhyLGhyPDw9MSwhKGhyJjEzMDAyMzQyNCkmJihocj00MTk0MzA0KSk6dD0xKTt2YXIgbj1oZSgpO2U9YmUoZSx0KSxlIT09bnVsbCYmKHJyKGUsdCxuKSxTZShlLG4pKX1mdW5jdGlvbiBUZihlKXt2YXIgdD1lLm1lbW9pemVkU3RhdGUsbj0wO3QhPT1udWxsJiYobj10LnJldHJ5TGFuZSksbGMoZSxuKX1mdW5jdGlvbiBMZihlLHQpe3ZhciBuPTA7c3dpdGNoKGUudGFnKXtjYXNlIDEzOnZhciByPWUuc3RhdGVOb2RlLGw9ZS5tZW1vaXplZFN0YXRlO2whPT1udWxsJiYobj1sLnJldHJ5TGFuZSk7YnJlYWs7Y2FzZSAxOTpyPWUuc3RhdGVOb2RlO2JyZWFrO2RlZmF1bHQ6dGhyb3cgRXJyb3IoeCgzMTQpKX1yIT09bnVsbCYmci5kZWxldGUodCksbGMoZSxuKX12YXIgaWM7aWM9ZnVuY3Rpb24oZSx0LG4pe2lmKGUhPT1udWxsKWlmKGUubWVtb2l6ZWRQcm9wcyE9PXQucGVuZGluZ1Byb3BzfHx3ZS5jdXJyZW50KWdlPSEwO2Vsc2V7aWYoIShlLmxhbmVzJm4pJiYhKHQuZmxhZ3MmMTI4KSlyZXR1cm4gZ2U9ITEsZ2YoZSx0LG4pO2dlPSEhKGUuZmxhZ3MmMTMxMDcyKX1lbHNlIGdlPSExLFEmJnQuZmxhZ3MmMTA0ODU3NiYmYWEodCxacix0LmluZGV4KTtzd2l0Y2godC5sYW5lcz0wLHQudGFnKXtjYXNlIDI6dmFyIHI9dC50eXBlO0lyKGUsdCksZT10LnBlbmRpbmdQcm9wczt2YXIgbD11bih0LGZlLmN1cnJlbnQpO2xuKHQsbiksbD1DbyhudWxsLHQscixlLGwsbik7dmFyIGk9X28oKTtyZXR1cm4gdC5mbGFnc3w9MSx0eXBlb2YgbD09Im9iamVjdCImJmwhPT1udWxsJiZ0eXBlb2YgbC5yZW5kZXI9PSJmdW5jdGlvbiImJmwuJCR0eXBlb2Y9PT12b2lkIDA/KHQudGFnPTEsdC5tZW1vaXplZFN0YXRlPW51bGwsdC51cGRhdGVRdWV1ZT1udWxsLHhlKHIpPyhpPSEwLFlyKHQpKTppPSExLHQubWVtb2l6ZWRTdGF0ZT1sLnN0YXRlIT09bnVsbCYmbC5zdGF0ZSE9PXZvaWQgMD9sLnN0YXRlOm51bGwsU28odCksbC51cGRhdGVyPXZsLHQuc3RhdGVOb2RlPWwsbC5fcmVhY3RJbnRlcm5hbHM9dCxUaSh0LHIsZSxuKSx0PU9pKG51bGwsdCxyLCEwLGksbikpOih0LnRhZz0wLFEmJmkmJmhvKHQpLHBlKG51bGwsdCxsLG4pLHQ9dC5jaGlsZCksdDtjYXNlIDE2OnI9dC5lbGVtZW50VHlwZTtlOntzd2l0Y2goSXIoZSx0KSxlPXQucGVuZGluZ1Byb3BzLGw9ci5faW5pdCxyPWwoci5fcGF5bG9hZCksdC50eXBlPXIsbD10LnRhZz1PZihyKSxlPURlKHIsZSksbCl7Y2FzZSAwOnQ9UmkobnVsbCx0LHIsZSxuKTticmVhayBlO2Nhc2UgMTp0PSRzKG51bGwsdCxyLGUsbik7YnJlYWsgZTtjYXNlIDExOnQ9TXMobnVsbCx0LHIsZSxuKTticmVhayBlO2Nhc2UgMTQ6dD1GcyhudWxsLHQscixEZShyLnR5cGUsZSksbik7YnJlYWsgZX10aHJvdyBFcnJvcih4KDMwNixyLCIiKSl9cmV0dXJuIHQ7Y2FzZSAwOnJldHVybiByPXQudHlwZSxsPXQucGVuZGluZ1Byb3BzLGw9dC5lbGVtZW50VHlwZT09PXI/bDpEZShyLGwpLFJpKGUsdCxyLGwsbik7Y2FzZSAxOnJldHVybiByPXQudHlwZSxsPXQucGVuZGluZ1Byb3BzLGw9dC5lbGVtZW50VHlwZT09PXI/bDpEZShyLGwpLCRzKGUsdCxyLGwsbik7Y2FzZSAzOmU6e2lmKFZhKHQpLGU9PT1udWxsKXRocm93IEVycm9yKHgoMzg3KSk7cj10LnBlbmRpbmdQcm9wcyxpPXQubWVtb2l6ZWRTdGF0ZSxsPWkuZWxlbWVudCxtYShlLHQpLGJyKHQscixudWxsLG4pO3ZhciBvPXQubWVtb2l6ZWRTdGF0ZTtpZihyPW8uZWxlbWVudCxpLmlzRGVoeWRyYXRlZClpZihpPXtlbGVtZW50OnIsaXNEZWh5ZHJhdGVkOiExLGNhY2hlOm8uY2FjaGUscGVuZGluZ1N1c3BlbnNlQm91bmRhcmllczpvLnBlbmRpbmdTdXNwZW5zZUJvdW5kYXJpZXMsdHJhbnNpdGlvbnM6by50cmFuc2l0aW9uc30sdC51cGRhdGVRdWV1ZS5iYXNlU3RhdGU9aSx0Lm1lbW9pemVkU3RhdGU9aSx0LmZsYWdzJjI1Nil7bD1mbihFcnJvcih4KDQyMykpLHQpLHQ9QXMoZSx0LHIsbixsKTticmVhayBlfWVsc2UgaWYociE9PWwpe2w9Zm4oRXJyb3IoeCg0MjQpKSx0KSx0PUFzKGUsdCxyLG4sbCk7YnJlYWsgZX1lbHNlIGZvcihqZT1mdCh0LnN0YXRlTm9kZS5jb250YWluZXJJbmZvLmZpcnN0Q2hpbGQpLE5lPXQsUT0hMCxGZT1udWxsLG49cGEodCxudWxsLHIsbiksdC5jaGlsZD1uO247KW4uZmxhZ3M9bi5mbGFncyYtM3w0MDk2LG49bi5zaWJsaW5nO2Vsc2V7aWYoYW4oKSxyPT09bCl7dD1ldChlLHQsbik7YnJlYWsgZX1wZShlLHQscixuKX10PXQuY2hpbGR9cmV0dXJuIHQ7Y2FzZSA1OnJldHVybiB2YSh0KSxlPT09bnVsbCYmX2kodCkscj10LnR5cGUsbD10LnBlbmRpbmdQcm9wcyxpPWUhPT1udWxsP2UubWVtb2l6ZWRQcm9wczpudWxsLG89bC5jaGlsZHJlbixraShyLGwpP289bnVsbDppIT09bnVsbCYma2kocixpKSYmKHQuZmxhZ3N8PTMyKSxCYShlLHQpLHBlKGUsdCxvLG4pLHQuY2hpbGQ7Y2FzZSA2OnJldHVybiBlPT09bnVsbCYmX2kodCksbnVsbDtjYXNlIDEzOnJldHVybiBIYShlLHQsbik7Y2FzZSA0OnJldHVybiBrbyh0LHQuc3RhdGVOb2RlLmNvbnRhaW5lckluZm8pLHI9dC5wZW5kaW5nUHJvcHMsZT09PW51bGw/dC5jaGlsZD1jbih0LG51bGwscixuKTpwZShlLHQscixuKSx0LmNoaWxkO2Nhc2UgMTE6cmV0dXJuIHI9dC50eXBlLGw9dC5wZW5kaW5nUHJvcHMsbD10LmVsZW1lbnRUeXBlPT09cj9sOkRlKHIsbCksTXMoZSx0LHIsbCxuKTtjYXNlIDc6cmV0dXJuIHBlKGUsdCx0LnBlbmRpbmdQcm9wcyxuKSx0LmNoaWxkO2Nhc2UgODpyZXR1cm4gcGUoZSx0LHQucGVuZGluZ1Byb3BzLmNoaWxkcmVuLG4pLHQuY2hpbGQ7Y2FzZSAxMjpyZXR1cm4gcGUoZSx0LHQucGVuZGluZ1Byb3BzLmNoaWxkcmVuLG4pLHQuY2hpbGQ7Y2FzZSAxMDplOntpZihyPXQudHlwZS5fY29udGV4dCxsPXQucGVuZGluZ1Byb3BzLGk9dC5tZW1vaXplZFByb3BzLG89bC52YWx1ZSxIKEpyLHIuX2N1cnJlbnRWYWx1ZSksci5fY3VycmVudFZhbHVlPW8saSE9PW51bGwpaWYoVWUoaS52YWx1ZSxvKSl7aWYoaS5jaGlsZHJlbj09PWwuY2hpbGRyZW4mJiF3ZS5jdXJyZW50KXt0PWV0KGUsdCxuKTticmVhayBlfX1lbHNlIGZvcihpPXQuY2hpbGQsaSE9PW51bGwmJihpLnJldHVybj10KTtpIT09bnVsbDspe3ZhciB1PWkuZGVwZW5kZW5jaWVzO2lmKHUhPT1udWxsKXtvPWkuY2hpbGQ7Zm9yKHZhciBhPXUuZmlyc3RDb250ZXh0O2EhPT1udWxsOyl7aWYoYS5jb250ZXh0PT09cil7aWYoaS50YWc9PT0xKXthPVplKC0xLG4mLW4pLGEudGFnPTI7dmFyIGY9aS51cGRhdGVRdWV1ZTtpZihmIT09bnVsbCl7Zj1mLnNoYXJlZDt2YXIgaD1mLnBlbmRpbmc7aD09PW51bGw/YS5uZXh0PWE6KGEubmV4dD1oLm5leHQsaC5uZXh0PWEpLGYucGVuZGluZz1hfX1pLmxhbmVzfD1uLGE9aS5hbHRlcm5hdGUsYSE9PW51bGwmJihhLmxhbmVzfD1uKSxQaShpLnJldHVybixuLHQpLHUubGFuZXN8PW47YnJlYWt9YT1hLm5leHR9fWVsc2UgaWYoaS50YWc9PT0xMClvPWkudHlwZT09PXQudHlwZT9udWxsOmkuY2hpbGQ7ZWxzZSBpZihpLnRhZz09PTE4KXtpZihvPWkucmV0dXJuLG89PT1udWxsKXRocm93IEVycm9yKHgoMzQxKSk7by5sYW5lc3w9bix1PW8uYWx0ZXJuYXRlLHUhPT1udWxsJiYodS5sYW5lc3w9biksUGkobyxuLHQpLG89aS5zaWJsaW5nfWVsc2Ugbz1pLmNoaWxkO2lmKG8hPT1udWxsKW8ucmV0dXJuPWk7ZWxzZSBmb3Iobz1pO28hPT1udWxsOyl7aWYobz09PXQpe289bnVsbDticmVha31pZihpPW8uc2libGluZyxpIT09bnVsbCl7aS5yZXR1cm49by5yZXR1cm4sbz1pO2JyZWFrfW89by5yZXR1cm59aT1vfXBlKGUsdCxsLmNoaWxkcmVuLG4pLHQ9dC5jaGlsZH1yZXR1cm4gdDtjYXNlIDk6cmV0dXJuIGw9dC50eXBlLHI9dC5wZW5kaW5nUHJvcHMuY2hpbGRyZW4sbG4odCxuKSxsPVJlKGwpLHI9cihsKSx0LmZsYWdzfD0xLHBlKGUsdCxyLG4pLHQuY2hpbGQ7Y2FzZSAxNDpyZXR1cm4gcj10LnR5cGUsbD1EZShyLHQucGVuZGluZ1Byb3BzKSxsPURlKHIudHlwZSxsKSxGcyhlLHQscixsLG4pO2Nhc2UgMTU6cmV0dXJuIEFhKGUsdCx0LnR5cGUsdC5wZW5kaW5nUHJvcHMsbik7Y2FzZSAxNzpyZXR1cm4gcj10LnR5cGUsbD10LnBlbmRpbmdQcm9wcyxsPXQuZWxlbWVudFR5cGU9PT1yP2w6RGUocixsKSxJcihlLHQpLHQudGFnPTEseGUocik/KGU9ITAsWXIodCkpOmU9ITEsbG4odCxuKSxNYSh0LHIsbCksVGkodCxyLGwsbiksT2kobnVsbCx0LHIsITAsZSxuKTtjYXNlIDE5OnJldHVybiBXYShlLHQsbik7Y2FzZSAyMjpyZXR1cm4gVWEoZSx0LG4pfXRocm93IEVycm9yKHgoMTU2LHQudGFnKSl9O2Z1bmN0aW9uIG9jKGUsdCl7cmV0dXJuIE91KGUsdCl9ZnVuY3Rpb24gUmYoZSx0LG4scil7dGhpcy50YWc9ZSx0aGlzLmtleT1uLHRoaXMuc2libGluZz10aGlzLmNoaWxkPXRoaXMucmV0dXJuPXRoaXMuc3RhdGVOb2RlPXRoaXMudHlwZT10aGlzLmVsZW1lbnRUeXBlPW51bGwsdGhpcy5pbmRleD0wLHRoaXMucmVmPW51bGwsdGhpcy5wZW5kaW5nUHJvcHM9dCx0aGlzLmRlcGVuZGVuY2llcz10aGlzLm1lbW9pemVkU3RhdGU9dGhpcy51cGRhdGVRdWV1ZT10aGlzLm1lbW9pemVkUHJvcHM9bnVsbCx0aGlzLm1vZGU9cix0aGlzLnN1YnRyZWVGbGFncz10aGlzLmZsYWdzPTAsdGhpcy5kZWxldGlvbnM9bnVsbCx0aGlzLmNoaWxkTGFuZXM9dGhpcy5sYW5lcz0wLHRoaXMuYWx0ZXJuYXRlPW51bGx9ZnVuY3Rpb24gVGUoZSx0LG4scil7cmV0dXJuIG5ldyBSZihlLHQsbixyKX1mdW5jdGlvbiBGbyhlKXtyZXR1cm4gZT1lLnByb3RvdHlwZSwhKCFlfHwhZS5pc1JlYWN0Q29tcG9uZW50KX1mdW5jdGlvbiBPZihlKXtpZih0eXBlb2YgZT09ImZ1bmN0aW9uIilyZXR1cm4gRm8oZSk/MTowO2lmKGUhPW51bGwpe2lmKGU9ZS4kJHR5cGVvZixlPT09dG8pcmV0dXJuIDExO2lmKGU9PT1ubylyZXR1cm4gMTR9cmV0dXJuIDJ9ZnVuY3Rpb24gdnQoZSx0KXt2YXIgbj1lLmFsdGVybmF0ZTtyZXR1cm4gbj09PW51bGw/KG49VGUoZS50YWcsdCxlLmtleSxlLm1vZGUpLG4uZWxlbWVudFR5cGU9ZS5lbGVtZW50VHlwZSxuLnR5cGU9ZS50eXBlLG4uc3RhdGVOb2RlPWUuc3RhdGVOb2RlLG4uYWx0ZXJuYXRlPWUsZS5hbHRlcm5hdGU9bik6KG4ucGVuZGluZ1Byb3BzPXQsbi50eXBlPWUudHlwZSxuLmZsYWdzPTAsbi5zdWJ0cmVlRmxhZ3M9MCxuLmRlbGV0aW9ucz1udWxsKSxuLmZsYWdzPWUuZmxhZ3MmMTQ2ODAwNjQsbi5jaGlsZExhbmVzPWUuY2hpbGRMYW5lcyxuLmxhbmVzPWUubGFuZXMsbi5jaGlsZD1lLmNoaWxkLG4ubWVtb2l6ZWRQcm9wcz1lLm1lbW9pemVkUHJvcHMsbi5tZW1vaXplZFN0YXRlPWUubWVtb2l6ZWRTdGF0ZSxuLnVwZGF0ZVF1ZXVlPWUudXBkYXRlUXVldWUsdD1lLmRlcGVuZGVuY2llcyxuLmRlcGVuZGVuY2llcz10PT09bnVsbD9udWxsOntsYW5lczp0LmxhbmVzLGZpcnN0Q29udGV4dDp0LmZpcnN0Q29udGV4dH0sbi5zaWJsaW5nPWUuc2libGluZyxuLmluZGV4PWUuaW5kZXgsbi5yZWY9ZS5yZWYsbn1mdW5jdGlvbiBGcihlLHQsbixyLGwsaSl7dmFyIG89MjtpZihyPWUsdHlwZW9mIGU9PSJmdW5jdGlvbiIpRm8oZSkmJihvPTEpO2Vsc2UgaWYodHlwZW9mIGU9PSJzdHJpbmciKW89NTtlbHNlIGU6c3dpdGNoKGUpe2Nhc2UgSHQ6cmV0dXJuIFJ0KG4uY2hpbGRyZW4sbCxpLHQpO2Nhc2UgZW86bz04LGx8PTg7YnJlYWs7Y2FzZSBlaTpyZXR1cm4gZT1UZSgxMixuLHQsbHwyKSxlLmVsZW1lbnRUeXBlPWVpLGUubGFuZXM9aSxlO2Nhc2UgdGk6cmV0dXJuIGU9VGUoMTMsbix0LGwpLGUuZWxlbWVudFR5cGU9dGksZS5sYW5lcz1pLGU7Y2FzZSBuaTpyZXR1cm4gZT1UZSgxOSxuLHQsbCksZS5lbGVtZW50VHlwZT1uaSxlLmxhbmVzPWksZTtjYXNlIHZ1OnJldHVybiB3bChuLGwsaSx0KTtkZWZhdWx0OmlmKHR5cGVvZiBlPT0ib2JqZWN0IiYmZSE9PW51bGwpc3dpdGNoKGUuJCR0eXBlb2Ype2Nhc2UgaHU6bz0xMDticmVhayBlO2Nhc2UgbXU6bz05O2JyZWFrIGU7Y2FzZSB0bzpvPTExO2JyZWFrIGU7Y2FzZSBubzpvPTE0O2JyZWFrIGU7Y2FzZSBydDpvPTE2LHI9bnVsbDticmVhayBlfXRocm93IEVycm9yKHgoMTMwLGU9PW51bGw/ZTp0eXBlb2YgZSwiIikpfXJldHVybiB0PVRlKG8sbix0LGwpLHQuZWxlbWVudFR5cGU9ZSx0LnR5cGU9cix0LmxhbmVzPWksdH1mdW5jdGlvbiBSdChlLHQsbixyKXtyZXR1cm4gZT1UZSg3LGUscix0KSxlLmxhbmVzPW4sZX1mdW5jdGlvbiB3bChlLHQsbixyKXtyZXR1cm4gZT1UZSgyMixlLHIsdCksZS5lbGVtZW50VHlwZT12dSxlLmxhbmVzPW4sZS5zdGF0ZU5vZGU9e2lzSGlkZGVuOiExfSxlfWZ1bmN0aW9uIFpsKGUsdCxuKXtyZXR1cm4gZT1UZSg2LGUsbnVsbCx0KSxlLmxhbmVzPW4sZX1mdW5jdGlvbiBKbChlLHQsbil7cmV0dXJuIHQ9VGUoNCxlLmNoaWxkcmVuIT09bnVsbD9lLmNoaWxkcmVuOltdLGUua2V5LHQpLHQubGFuZXM9bix0LnN0YXRlTm9kZT17Y29udGFpbmVySW5mbzplLmNvbnRhaW5lckluZm8scGVuZGluZ0NoaWxkcmVuOm51bGwsaW1wbGVtZW50YXRpb246ZS5pbXBsZW1lbnRhdGlvbn0sdH1mdW5jdGlvbiBJZihlLHQsbixyLGwpe3RoaXMudGFnPXQsdGhpcy5jb250YWluZXJJbmZvPWUsdGhpcy5maW5pc2hlZFdvcms9dGhpcy5waW5nQ2FjaGU9dGhpcy5jdXJyZW50PXRoaXMucGVuZGluZ0NoaWxkcmVuPW51bGwsdGhpcy50aW1lb3V0SGFuZGxlPS0xLHRoaXMuY2FsbGJhY2tOb2RlPXRoaXMucGVuZGluZ0NvbnRleHQ9dGhpcy5jb250ZXh0PW51bGwsdGhpcy5jYWxsYmFja1ByaW9yaXR5PTAsdGhpcy5ldmVudFRpbWVzPUxsKDApLHRoaXMuZXhwaXJhdGlvblRpbWVzPUxsKC0xKSx0aGlzLmVudGFuZ2xlZExhbmVzPXRoaXMuZmluaXNoZWRMYW5lcz10aGlzLm11dGFibGVSZWFkTGFuZXM9dGhpcy5leHBpcmVkTGFuZXM9dGhpcy5waW5nZWRMYW5lcz10aGlzLnN1c3BlbmRlZExhbmVzPXRoaXMucGVuZGluZ0xhbmVzPTAsdGhpcy5lbnRhbmdsZW1lbnRzPUxsKDApLHRoaXMuaWRlbnRpZmllclByZWZpeD1yLHRoaXMub25SZWNvdmVyYWJsZUVycm9yPWwsdGhpcy5tdXRhYmxlU291cmNlRWFnZXJIeWRyYXRpb25EYXRhPW51bGx9ZnVuY3Rpb24gJG8oZSx0LG4scixsLGksbyx1LGEpe3JldHVybiBlPW5ldyBJZihlLHQsbix1LGEpLHQ9PT0xPyh0PTEsaT09PSEwJiYodHw9OCkpOnQ9MCxpPVRlKDMsbnVsbCxudWxsLHQpLGUuY3VycmVudD1pLGkuc3RhdGVOb2RlPWUsaS5tZW1vaXplZFN0YXRlPXtlbGVtZW50OnIsaXNEZWh5ZHJhdGVkOm4sY2FjaGU6bnVsbCx0cmFuc2l0aW9uczpudWxsLHBlbmRpbmdTdXNwZW5zZUJvdW5kYXJpZXM6bnVsbH0sU28oaSksZX1mdW5jdGlvbiBEZihlLHQsbil7dmFyIHI9Mzxhcmd1bWVudHMubGVuZ3RoJiZhcmd1bWVudHNbM10hPT12b2lkIDA/YXJndW1lbnRzWzNdOm51bGw7cmV0dXJueyQkdHlwZW9mOlZ0LGtleTpyPT1udWxsP251bGw6IiIrcixjaGlsZHJlbjplLGNvbnRhaW5lckluZm86dCxpbXBsZW1lbnRhdGlvbjpufX1mdW5jdGlvbiBzYyhlKXtpZighZSlyZXR1cm4gZ3Q7ZT1lLl9yZWFjdEludGVybmFscztlOntpZihBdChlKSE9PWV8fGUudGFnIT09MSl0aHJvdyBFcnJvcih4KDE3MCkpO3ZhciB0PWU7ZG97c3dpdGNoKHQudGFnKXtjYXNlIDM6dD10LnN0YXRlTm9kZS5jb250ZXh0O2JyZWFrIGU7Y2FzZSAxOmlmKHhlKHQudHlwZSkpe3Q9dC5zdGF0ZU5vZGUuX19yZWFjdEludGVybmFsTWVtb2l6ZWRNZXJnZWRDaGlsZENvbnRleHQ7YnJlYWsgZX19dD10LnJldHVybn13aGlsZSh0IT09bnVsbCk7dGhyb3cgRXJyb3IoeCgxNzEpKX1pZihlLnRhZz09PTEpe3ZhciBuPWUudHlwZTtpZih4ZShuKSlyZXR1cm4gc2EoZSxuLHQpfXJldHVybiB0fWZ1bmN0aW9uIHVjKGUsdCxuLHIsbCxpLG8sdSxhKXtyZXR1cm4gZT0kbyhuLHIsITAsZSxsLGksbyx1LGEpLGUuY29udGV4dD1zYyhudWxsKSxuPWUuY3VycmVudCxyPWhlKCksbD1tdChuKSxpPVplKHIsbCksaS5jYWxsYmFjaz10Pz9udWxsLHB0KG4saSxsKSxlLmN1cnJlbnQubGFuZXM9bCxycihlLGwsciksU2UoZSxyKSxlfWZ1bmN0aW9uIHhsKGUsdCxuLHIpe3ZhciBsPXQuY3VycmVudCxpPWhlKCksbz1tdChsKTtyZXR1cm4gbj1zYyhuKSx0LmNvbnRleHQ9PT1udWxsP3QuY29udGV4dD1uOnQucGVuZGluZ0NvbnRleHQ9bix0PVplKGksbyksdC5wYXlsb2FkPXtlbGVtZW50OmV9LHI9cj09PXZvaWQgMD9udWxsOnIsciE9PW51bGwmJih0LmNhbGxiYWNrPXIpLGU9cHQobCx0LG8pLGUhPT1udWxsJiYoQWUoZSxsLG8saSksTHIoZSxsLG8pKSxvfWZ1bmN0aW9uIHNsKGUpe2lmKGU9ZS5jdXJyZW50LCFlLmNoaWxkKXJldHVybiBudWxsO3N3aXRjaChlLmNoaWxkLnRhZyl7Y2FzZSA1OnJldHVybiBlLmNoaWxkLnN0YXRlTm9kZTtkZWZhdWx0OnJldHVybiBlLmNoaWxkLnN0YXRlTm9kZX19ZnVuY3Rpb24gWHMoZSx0KXtpZihlPWUubWVtb2l6ZWRTdGF0ZSxlIT09bnVsbCYmZS5kZWh5ZHJhdGVkIT09bnVsbCl7dmFyIG49ZS5yZXRyeUxhbmU7ZS5yZXRyeUxhbmU9biE9PTAmJm48dD9uOnR9fWZ1bmN0aW9uIEFvKGUsdCl7WHMoZSx0KSwoZT1lLmFsdGVybmF0ZSkmJlhzKGUsdCl9ZnVuY3Rpb24gTWYoKXtyZXR1cm4gbnVsbH12YXIgYWM9dHlwZW9mIHJlcG9ydEVycm9yPT0iZnVuY3Rpb24iP3JlcG9ydEVycm9yOmZ1bmN0aW9uKGUpe2NvbnNvbGUuZXJyb3IoZSl9O2Z1bmN0aW9uIFVvKGUpe3RoaXMuX2ludGVybmFsUm9vdD1lfVNsLnByb3RvdHlwZS5yZW5kZXI9VW8ucHJvdG90eXBlLnJlbmRlcj1mdW5jdGlvbihlKXt2YXIgdD10aGlzLl9pbnRlcm5hbFJvb3Q7aWYodD09PW51bGwpdGhyb3cgRXJyb3IoeCg0MDkpKTt4bChlLHQsbnVsbCxudWxsKX07U2wucHJvdG90eXBlLnVubW91bnQ9VW8ucHJvdG90eXBlLnVubW91bnQ9ZnVuY3Rpb24oKXt2YXIgZT10aGlzLl9pbnRlcm5hbFJvb3Q7aWYoZSE9PW51bGwpe3RoaXMuX2ludGVybmFsUm9vdD1udWxsO3ZhciB0PWUuY29udGFpbmVySW5mbztGdChmdW5jdGlvbigpe3hsKG51bGwsZSxudWxsLG51bGwpfSksdFtxZV09bnVsbH19O2Z1bmN0aW9uIFNsKGUpe3RoaXMuX2ludGVybmFsUm9vdD1lfVNsLnByb3RvdHlwZS51bnN0YWJsZV9zY2hlZHVsZUh5ZHJhdGlvbj1mdW5jdGlvbihlKXtpZihlKXt2YXIgdD1VdSgpO2U9e2Jsb2NrZWRPbjpudWxsLHRhcmdldDplLHByaW9yaXR5OnR9O2Zvcih2YXIgbj0wO248aXQubGVuZ3RoJiZ0IT09MCYmdDxpdFtuXS5wcmlvcml0eTtuKyspO2l0LnNwbGljZShuLDAsZSksbj09PTAmJlZ1KGUpfX07ZnVuY3Rpb24gQm8oZSl7cmV0dXJuISghZXx8ZS5ub2RlVHlwZSE9PTEmJmUubm9kZVR5cGUhPT05JiZlLm5vZGVUeXBlIT09MTEpfWZ1bmN0aW9uIGtsKGUpe3JldHVybiEoIWV8fGUubm9kZVR5cGUhPT0xJiZlLm5vZGVUeXBlIT09OSYmZS5ub2RlVHlwZSE9PTExJiYoZS5ub2RlVHlwZSE9PTh8fGUubm9kZVZhbHVlIT09IiByZWFjdC1tb3VudC1wb2ludC11bnN0YWJsZSAiKSl9ZnVuY3Rpb24gWnMoKXt9ZnVuY3Rpb24gRmYoZSx0LG4scixsKXtpZihsKXtpZih0eXBlb2Ygcj09ImZ1bmN0aW9uIil7dmFyIGk9cjtyPWZ1bmN0aW9uKCl7dmFyIGY9c2wobyk7aS5jYWxsKGYpfX12YXIgbz11Yyh0LHIsZSwwLG51bGwsITEsITEsIiIsWnMpO3JldHVybiBlLl9yZWFjdFJvb3RDb250YWluZXI9byxlW3FlXT1vLmN1cnJlbnQsR24oZS5ub2RlVHlwZT09PTg/ZS5wYXJlbnROb2RlOmUpLEZ0KCksb31mb3IoO2w9ZS5sYXN0Q2hpbGQ7KWUucmVtb3ZlQ2hpbGQobCk7aWYodHlwZW9mIHI9PSJmdW5jdGlvbiIpe3ZhciB1PXI7cj1mdW5jdGlvbigpe3ZhciBmPXNsKGEpO3UuY2FsbChmKX19dmFyIGE9JG8oZSwwLCExLG51bGwsbnVsbCwhMSwhMSwiIixacyk7cmV0dXJuIGUuX3JlYWN0Um9vdENvbnRhaW5lcj1hLGVbcWVdPWEuY3VycmVudCxHbihlLm5vZGVUeXBlPT09OD9lLnBhcmVudE5vZGU6ZSksRnQoZnVuY3Rpb24oKXt4bCh0LGEsbixyKX0pLGF9ZnVuY3Rpb24gamwoZSx0LG4scixsKXt2YXIgaT1uLl9yZWFjdFJvb3RDb250YWluZXI7aWYoaSl7dmFyIG89aTtpZih0eXBlb2YgbD09ImZ1bmN0aW9uIil7dmFyIHU9bDtsPWZ1bmN0aW9uKCl7dmFyIGE9c2wobyk7dS5jYWxsKGEpfX14bCh0LG8sZSxsKX1lbHNlIG89RmYobix0LGUsbCxyKTtyZXR1cm4gc2wobyl9JHU9ZnVuY3Rpb24oZSl7c3dpdGNoKGUudGFnKXtjYXNlIDM6dmFyIHQ9ZS5zdGF0ZU5vZGU7aWYodC5jdXJyZW50Lm1lbW9pemVkU3RhdGUuaXNEZWh5ZHJhdGVkKXt2YXIgbj1Qbih0LnBlbmRpbmdMYW5lcyk7biE9PTAmJihpbyh0LG58MSksU2UodCxiKCkpLCEoQSY2KSYmKHBuPWIoKSs1MDAsU3QoKSkpfWJyZWFrO2Nhc2UgMTM6RnQoZnVuY3Rpb24oKXt2YXIgcj1iZShlLDEpO2lmKHIhPT1udWxsKXt2YXIgbD1oZSgpO0FlKHIsZSwxLGwpfX0pLEFvKGUsMSl9fTtvbz1mdW5jdGlvbihlKXtpZihlLnRhZz09PTEzKXt2YXIgdD1iZShlLDEzNDIxNzcyOCk7aWYodCE9PW51bGwpe3ZhciBuPWhlKCk7QWUodCxlLDEzNDIxNzcyOCxuKX1BbyhlLDEzNDIxNzcyOCl9fTtBdT1mdW5jdGlvbihlKXtpZihlLnRhZz09PTEzKXt2YXIgdD1tdChlKSxuPWJlKGUsdCk7aWYobiE9PW51bGwpe3ZhciByPWhlKCk7QWUobixlLHQscil9QW8oZSx0KX19O1V1PWZ1bmN0aW9uKCl7cmV0dXJuIEJ9O0J1PWZ1bmN0aW9uKGUsdCl7dmFyIG49Qjt0cnl7cmV0dXJuIEI9ZSx0KCl9ZmluYWxseXtCPW59fTtmaT1mdW5jdGlvbihlLHQsbil7c3dpdGNoKHQpe2Nhc2UiaW5wdXQiOmlmKGlpKGUsbiksdD1uLm5hbWUsbi50eXBlPT09InJhZGlvIiYmdCE9bnVsbCl7Zm9yKG49ZTtuLnBhcmVudE5vZGU7KW49bi5wYXJlbnROb2RlO2ZvcihuPW4ucXVlcnlTZWxlY3RvckFsbCgiaW5wdXRbbmFtZT0iK0pTT04uc3RyaW5naWZ5KCIiK3QpKyddW3R5cGU9InJhZGlvIl0nKSx0PTA7dDxuLmxlbmd0aDt0Kyspe3ZhciByPW5bdF07aWYociE9PWUmJnIuZm9ybT09PWUuZm9ybSl7dmFyIGw9cGwocik7aWYoIWwpdGhyb3cgRXJyb3IoeCg5MCkpO2d1KHIpLGlpKHIsbCl9fX1icmVhaztjYXNlInRleHRhcmVhIjp4dShlLG4pO2JyZWFrO2Nhc2Uic2VsZWN0Ijp0PW4udmFsdWUsdCE9bnVsbCYmZW4oZSwhIW4ubXVsdGlwbGUsdCwhMSl9fTtfdT1JbztQdT1GdDt2YXIgJGY9e3VzaW5nQ2xpZW50RW50cnlQb2ludDohMSxFdmVudHM6W2lyLEd0LHBsLEV1LEN1LElvXX0sTm49e2ZpbmRGaWJlckJ5SG9zdEluc3RhbmNlOlB0LGJ1bmRsZVR5cGU6MCx2ZXJzaW9uOiIxOC4zLjEiLHJlbmRlcmVyUGFja2FnZU5hbWU6InJlYWN0LWRvbSJ9LEFmPXtidW5kbGVUeXBlOk5uLmJ1bmRsZVR5cGUsdmVyc2lvbjpObi52ZXJzaW9uLHJlbmRlcmVyUGFja2FnZU5hbWU6Tm4ucmVuZGVyZXJQYWNrYWdlTmFtZSxyZW5kZXJlckNvbmZpZzpObi5yZW5kZXJlckNvbmZpZyxvdmVycmlkZUhvb2tTdGF0ZTpudWxsLG92ZXJyaWRlSG9va1N0YXRlRGVsZXRlUGF0aDpudWxsLG92ZXJyaWRlSG9va1N0YXRlUmVuYW1lUGF0aDpudWxsLG92ZXJyaWRlUHJvcHM6bnVsbCxvdmVycmlkZVByb3BzRGVsZXRlUGF0aDpudWxsLG92ZXJyaWRlUHJvcHNSZW5hbWVQYXRoOm51bGwsc2V0RXJyb3JIYW5kbGVyOm51bGwsc2V0U3VzcGVuc2VIYW5kbGVyOm51bGwsc2NoZWR1bGVVcGRhdGU6bnVsbCxjdXJyZW50RGlzcGF0Y2hlclJlZjp0dC5SZWFjdEN1cnJlbnREaXNwYXRjaGVyLGZpbmRIb3N0SW5zdGFuY2VCeUZpYmVyOmZ1bmN0aW9uKGUpe3JldHVybiBlPUx1KGUpLGU9PT1udWxsP251bGw6ZS5zdGF0ZU5vZGV9LGZpbmRGaWJlckJ5SG9zdEluc3RhbmNlOk5uLmZpbmRGaWJlckJ5SG9zdEluc3RhbmNlfHxNZixmaW5kSG9zdEluc3RhbmNlc0ZvclJlZnJlc2g6bnVsbCxzY2hlZHVsZVJlZnJlc2g6bnVsbCxzY2hlZHVsZVJvb3Q6bnVsbCxzZXRSZWZyZXNoSGFuZGxlcjpudWxsLGdldEN1cnJlbnRGaWJlcjpudWxsLHJlY29uY2lsZXJWZXJzaW9uOiIxOC4zLjEtbmV4dC1mMTMzOGY4MDgwLTIwMjQwNDI2In07aWYodHlwZW9mIF9fUkVBQ1RfREVWVE9PTFNfR0xPQkFMX0hPT0tfXzwidSIpe3ZhciBFcj1fX1JFQUNUX0RFVlRPT0xTX0dMT0JBTF9IT09LX187aWYoIUVyLmlzRGlzYWJsZWQmJkVyLnN1cHBvcnRzRmliZXIpdHJ5e2FsPUVyLmluamVjdChBZiksV2U9RXJ9Y2F0Y2h7fX1DZS5fX1NFQ1JFVF9JTlRFUk5BTFNfRE9fTk9UX1VTRV9PUl9ZT1VfV0lMTF9CRV9GSVJFRD0kZjtDZS5jcmVhdGVQb3J0YWw9ZnVuY3Rpb24oZSx0KXt2YXIgbj0yPGFyZ3VtZW50cy5sZW5ndGgmJmFyZ3VtZW50c1syXSE9PXZvaWQgMD9hcmd1bWVudHNbMl06bnVsbDtpZighQm8odCkpdGhyb3cgRXJyb3IoeCgyMDApKTtyZXR1cm4gRGYoZSx0LG51bGwsbil9O0NlLmNyZWF0ZVJvb3Q9ZnVuY3Rpb24oZSx0KXtpZighQm8oZSkpdGhyb3cgRXJyb3IoeCgyOTkpKTt2YXIgbj0hMSxyPSIiLGw9YWM7cmV0dXJuIHQhPW51bGwmJih0LnVuc3RhYmxlX3N0cmljdE1vZGU9PT0hMCYmKG49ITApLHQuaWRlbnRpZmllclByZWZpeCE9PXZvaWQgMCYmKHI9dC5pZGVudGlmaWVyUHJlZml4KSx0Lm9uUmVjb3ZlcmFibGVFcnJvciE9PXZvaWQgMCYmKGw9dC5vblJlY292ZXJhYmxlRXJyb3IpKSx0PSRvKGUsMSwhMSxudWxsLG51bGwsbiwhMSxyLGwpLGVbcWVdPXQuY3VycmVudCxHbihlLm5vZGVUeXBlPT09OD9lLnBhcmVudE5vZGU6ZSksbmV3IFVvKHQpfTtDZS5maW5kRE9NTm9kZT1mdW5jdGlvbihlKXtpZihlPT1udWxsKXJldHVybiBudWxsO2lmKGUubm9kZVR5cGU9PT0xKXJldHVybiBlO3ZhciB0PWUuX3JlYWN0SW50ZXJuYWxzO2lmKHQ9PT12b2lkIDApdGhyb3cgdHlwZW9mIGUucmVuZGVyPT0iZnVuY3Rpb24iP0Vycm9yKHgoMTg4KSk6KGU9T2JqZWN0LmtleXMoZSkuam9pbigiLCIpLEVycm9yKHgoMjY4LGUpKSk7cmV0dXJuIGU9THUodCksZT1lPT09bnVsbD9udWxsOmUuc3RhdGVOb2RlLGV9O0NlLmZsdXNoU3luYz1mdW5jdGlvbihlKXtyZXR1cm4gRnQoZSl9O0NlLmh5ZHJhdGU9ZnVuY3Rpb24oZSx0LG4pe2lmKCFrbCh0KSl0aHJvdyBFcnJvcih4KDIwMCkpO3JldHVybiBqbChudWxsLGUsdCwhMCxuKX07Q2UuaHlkcmF0ZVJvb3Q9ZnVuY3Rpb24oZSx0LG4pe2lmKCFCbyhlKSl0aHJvdyBFcnJvcih4KDQwNSkpO3ZhciByPW4hPW51bGwmJm4uaHlkcmF0ZWRTb3VyY2VzfHxudWxsLGw9ITEsaT0iIixvPWFjO2lmKG4hPW51bGwmJihuLnVuc3RhYmxlX3N0cmljdE1vZGU9PT0hMCYmKGw9ITApLG4uaWRlbnRpZmllclByZWZpeCE9PXZvaWQgMCYmKGk9bi5pZGVudGlmaWVyUHJlZml4KSxuLm9uUmVjb3ZlcmFibGVFcnJvciE9PXZvaWQgMCYmKG89bi5vblJlY292ZXJhYmxlRXJyb3IpKSx0PXVjKHQsbnVsbCxlLDEsbj8/bnVsbCxsLCExLGksbyksZVtxZV09dC5jdXJyZW50LEduKGUpLHIpZm9yKGU9MDtlPHIubGVuZ3RoO2UrKyluPXJbZV0sbD1uLl9nZXRWZXJzaW9uLGw9bChuLl9zb3VyY2UpLHQubXV0YWJsZVNvdXJjZUVhZ2VySHlkcmF0aW9uRGF0YT09bnVsbD90Lm11dGFibGVTb3VyY2VFYWdlckh5ZHJhdGlvbkRhdGE9W24sbF06dC5tdXRhYmxlU291cmNlRWFnZXJIeWRyYXRpb25EYXRhLnB1c2gobixsKTtyZXR1cm4gbmV3IFNsKHQpfTtDZS5yZW5kZXI9ZnVuY3Rpb24oZSx0LG4pe2lmKCFrbCh0KSl0aHJvdyBFcnJvcih4KDIwMCkpO3JldHVybiBqbChudWxsLGUsdCwhMSxuKX07Q2UudW5tb3VudENvbXBvbmVudEF0Tm9kZT1mdW5jdGlvbihlKXtpZigha2woZSkpdGhyb3cgRXJyb3IoeCg0MCkpO3JldHVybiBlLl9yZWFjdFJvb3RDb250YWluZXI/KEZ0KGZ1bmN0aW9uKCl7amwobnVsbCxudWxsLGUsITEsZnVuY3Rpb24oKXtlLl9yZWFjdFJvb3RDb250YWluZXI9bnVsbCxlW3FlXT1udWxsfSl9KSwhMCk6ITF9O0NlLnVuc3RhYmxlX2JhdGNoZWRVcGRhdGVzPUlvO0NlLnVuc3RhYmxlX3JlbmRlclN1YnRyZWVJbnRvQ29udGFpbmVyPWZ1bmN0aW9uKGUsdCxuLHIpe2lmKCFrbChuKSl0aHJvdyBFcnJvcih4KDIwMCkpO2lmKGU9PW51bGx8fGUuX3JlYWN0SW50ZXJuYWxzPT09dm9pZCAwKXRocm93IEVycm9yKHgoMzgpKTtyZXR1cm4gamwoZSx0LG4sITEscil9O0NlLnZlcnNpb249IjE4LjMuMS1uZXh0LWYxMzM4ZjgwODAtMjAyNDA0MjYiO2Z1bmN0aW9uIGNjKCl7aWYoISh0eXBlb2YgX19SRUFDVF9ERVZUT09MU19HTE9CQUxfSE9PS19fPiJ1Inx8dHlwZW9mIF9fUkVBQ1RfREVWVE9PTFNfR0xPQkFMX0hPT0tfXy5jaGVja0RDRSE9ImZ1bmN0aW9uIikpdHJ5e19fUkVBQ1RfREVWVE9PTFNfR0xPQkFMX0hPT0tfXy5jaGVja0RDRShjYyl9Y2F0Y2goZSl7Y29uc29sZS5lcnJvcihlKX19Y2MoKSxjdS5leHBvcnRzPUNlO3ZhciBVZj1jdS5leHBvcnRzLEpzPVVmO3FsLmNyZWF0ZVJvb3Q9SnMuY3JlYXRlUm9vdCxxbC5oeWRyYXRlUm9vdD1Kcy5oeWRyYXRlUm9vdDtjb25zdCBLaT0iZGFwX3Rva2VuIixkYz0iZGFwX2xhbmciO2Z1bmN0aW9uIE5sKCl7cmV0dXJuIGxvY2FsU3RvcmFnZS5nZXRJdGVtKEtpKX1mdW5jdGlvbiBRaShlKXtlP2xvY2FsU3RvcmFnZS5zZXRJdGVtKEtpLGUpOmxvY2FsU3RvcmFnZS5yZW1vdmVJdGVtKEtpKX1mdW5jdGlvbiBCZigpe3JldHVybiBsb2NhbFN0b3JhZ2UuZ2V0SXRlbShkYyl8fCJhciJ9ZnVuY3Rpb24gVmYoZSl7bG9jYWxTdG9yYWdlLnNldEl0ZW0oZGMsZSksZG9jdW1lbnQuZG9jdW1lbnRFbGVtZW50Lmxhbmc9ZSxkb2N1bWVudC5kb2N1bWVudEVsZW1lbnQuZGlyPWU9PT0iYXIiPyJydGwiOiJsdHIifWNvbnN0IFZvPSIiO2NsYXNzIEhmIGV4dGVuZHMgRXJyb3J7Y29uc3RydWN0b3IodCxuLHIpe3N1cGVyKG4pLHRoaXMuY29kZT10LHRoaXMuc3RhdHVzPXJ9fWFzeW5jIGZ1bmN0aW9uIEVuKGUsdD17fSl7Y29uc3Qgbj1ObCgpLHI9ey4uLnQuaGVhZGVyc3x8e319O24mJihyLmF1dGhvcml6YXRpb249YEJlYXJlciAke259YCk7bGV0IGw7dC5yYXc/bD10LnJhdzp0LmJvZHkhPT12b2lkIDAmJihyWyJjb250ZW50LXR5cGUiXT0iYXBwbGljYXRpb24vanNvbiIsbD1KU09OLnN0cmluZ2lmeSh0LmJvZHkpKTtjb25zdCBpPWF3YWl0IGZldGNoKGAke1ZvfSR7ZX1gLHttZXRob2Q6dC5tZXRob2R8fCJHRVQiLGhlYWRlcnM6cixib2R5Omx9KSxvPWF3YWl0IGkudGV4dCgpO2xldCB1PW51bGw7dHJ5e3U9bz9KU09OLnBhcnNlKG8pOm51bGx9Y2F0Y2h7dT1udWxsfWlmKCFpLm9rKXRocm93IG5ldyBIZigodT09bnVsbD92b2lkIDA6dS5lcnJvcil8fCJodHRwX2Vycm9yIiwodT09bnVsbD92b2lkIDA6dS5tZXNzYWdlKXx8YEhUVFAgJHtpLnN0YXR1c31gLGkuc3RhdHVzKTtyZXR1cm4gdX1jb25zdCBWPXtnZXQ6ZT0+RW4oZSkscG9zdDooZSx0KT0+RW4oZSx7bWV0aG9kOiJQT1NUIixib2R5OnR9KSxwYXRjaDooZSx0KT0+RW4oZSx7bWV0aG9kOiJQQVRDSCIsYm9keTp0fSksZGVsOmU9PkVuKGUse21ldGhvZDoiREVMRVRFIn0pLHJhdzooZSx0LG4pPT5FbihlLHttZXRob2Q6IlBPU1QiLHJhdzp0LGhlYWRlcnM6bn0pfTtmdW5jdGlvbiBxcyhlLHQpe2NvbnN0IG49TmwoKTtmZXRjaChgJHtWb30ke2V9YCx7aGVhZGVyczpuP3thdXRob3JpemF0aW9uOmBCZWFyZXIgJHtufWB9Ont9fSkudGhlbihyPT5yLmJsb2IoKSkudGhlbihyPT57Y29uc3QgbD1VUkwuY3JlYXRlT2JqZWN0VVJMKHIpLGk9ZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgiYSIpO2kuaHJlZj1sLGkuZG93bmxvYWQ9dCxpLmNsaWNrKCksVVJMLnJldm9rZU9iamVjdFVSTChsKX0pfWNvbnN0IFdmPXthcjp7YXBwTmFtZToiREFSSyBBSSBQUk8iLHRhZ2xpbmU6ItmF2YbYtdipINiw2YPYp9ihINin2LXYt9mG2KfYudmKINmI2YXYsdmD2LIg2KPZhdmGINiz2YrYqNix2KfZhtmKIixsb2dpbjoi2K/YrtmI2YQiLHJlZ2lzdGVyOiLYrdiz2KfYqCDYrNiv2YrYryIsZW1haWw6Itin2YTYqNix2YrYryDYp9mE2KXZhNmD2KrYsdmI2YbZiiIscGFzc3dvcmQ6ItmD2YTZhdipINin2YTZhdix2YjYsSIsbmFtZToi2KfZhNin2LPZhSIsc2lnbkluOiLYqtiz2KzZitmEINin2YTYr9iu2YjZhCIsc2lnblVwOiLYpdmG2LTYp9ihINin2YTYrdiz2KfYqCIsc2lnbk91dDoi2K7YsdmI2KwiLG5lZWRBY2NvdW50OiLZhNmK2LMg2LnZhtiv2YMg2K3Ys9in2KjYnyDYo9mG2LTYpiDZiNin2K3YryIsaGF2ZUFjY291bnQ6Iti52YbYr9mDINit2LPYp9io2J8g2LPYrNmR2YQg2KfZhNiv2K7ZiNmEIixjaGF0OiLYp9mE2YXYrdin2K/Yq9ipIixzZWN1cml0eToi2YXYsdmD2LIg2KfZhNij2YXZhiIscHJvZ3JhbW1pbmc6ItmF2LHZg9iyINin2YTYqNix2YXYrNipIixhZG1pbjoi2YTZiNit2Kkg2KfZhNiq2K3Zg9mFIixzZXR0aW5nczoi2KfZhNil2LnYr9in2K/Yp9iqIixuZXdDaGF0OiLZhdit2KfYr9ir2Kkg2KzYr9mK2K/YqSIsY29udmVyc2F0aW9uczoi2KfZhNmF2K3Yp9iv2KvYp9iqIix0eXBlTWVzc2FnZToi2KfZg9iq2Kgg2LHYs9in2YTYqtmD4oCmIixzZW5kOiLYpdix2LPYp9mEIixhdHRhY2g6Itil2LHZgdin2YIg2YXZhNmBIixtb2RlOiLYp9mE2YjYtti5IixnZW5lcmFsOiLYudin2YUiLGNvZGVNb2RlOiLYqNix2YXYrNipIixzZWN1cml0eU1vZGU6Itij2YXZhiIsZW1wdHlDaGF0OiLYp9io2K/YoyDZhdit2KfYr9ir2Kkg2KzYr9mK2K/YqSIsdGhpbmtpbmc6ItmK2YHZg9ix4oCmIix3ZWJzaXRlOiLZgdit2LUg2YXZiNmC2LkiLGFwaVNjYW46ItmB2K3YtSBBUEkiLGNvZGVTY2FuOiLZgdit2LUg2YPZiNivIixhcGtTY2FuOiLZgdit2LUgQVBLIix0YXJnZXQ6Itin2YTZh9iv2YEiLHNjb3BlVGl0bGU6Itiq2KPZg9mK2K8g2YbYt9in2YIg2KfZhNmB2K3YtSIsc2NvcGVUZXh0OiLYo9ik2YPYryDYo9mG2YbZiiDZhdin2YTZgyDZh9iw2Kcg2KfZhNmH2K/ZgSDYo9mIINit2KfYtdmEINi52YTZiSDYqti12LHZititINmD2KrYp9io2Yog2KjZgdit2LXZhy4g2KfZhNmB2K3YtSDYs9mE2KjZiiDZiNmE2Kcg2YrYs9iq2LrZhCDYp9mE2KvYutix2KfYqi4iLHNjb3BlTm90ZToi2YjYtdmBINin2YTZhti32KfZgiAo2YXYq9in2YQ6INmF2YjZgti52YogY29tcGFueS5jb20pIixydW5TY2FuOiLYp9io2K/YoyDYp9mE2YHYrdi1IixzY29yZToi2KfZhNiq2YLZitmK2YUiLGZpbmRpbmdzOiLYp9mE2YXZhNin2K3YuNin2KoiLGZpeDoi2KfZhNil2LXZhNin2K0g2KfZhNmF2YLYqtix2K0iLGhpc3Rvcnk6Itin2YTZgdit2YjYtdin2Kog2KfZhNiz2KfYqNmC2KkiLHJlcG9ydDoi2KfZhNiq2YLYsdmK2LEiLGFpUmV2aWV3OiLZhdix2KfYrNi52Kkg2KjYp9mE2LDZg9in2KEg2KfZhNin2LXYt9mG2KfYudmKIixnZW5lcmF0ZToi2KrZiNmE2YrYryDYp9mE2YXYtNix2YjYuSIscHJvamVjdEtpbmQ6ItmG2YjYuSDYp9mE2YXYtNix2YjYuSIscHJvamVjdE5hbWU6Itin2LPZhSDYp9mE2YXYtNix2YjYuSIsZGVzY3JpcHRpb246Itin2YTZiNi12YEiLGZlYXR1cmVzOiLYp9mE2YXYstin2YrYpyAo2LPYt9ixINmE2YPZhCDZhdmK2LLYqSkiLGVudGl0aWVzOiLYp9mE2YPZitin2YbYp9iqL9in2YTYrNiv2KfZiNmEICjYs9i32LEg2YTZg9mEINmI2KfYrdivKSIscHJvamVjdHM6ItmF2LTYp9ix2YrYudmDIixkb3dubG9hZDoi2KrYrdmF2YrZhCIsdXNlcnM6Itin2YTZhdiz2KrYrtiv2YXZiNmGIixzdGF0czoi2KXYrdi12KfYptmK2KfYqiIsYXVkaXRMb2c6Itiz2KzZhCDYp9mE2LnZhdmE2YrYp9iqIixhcGlLZXk6ItmF2YHYqtin2K0g2KfZhNmG2YXZiNiw2KwiLHByb3ZpZGVyOiLYp9mE2YXYstmI2K8iLG1vZGVsOiLYp9mE2YXZiNiv2YrZhCAo2KfYrtiq2YrYp9ix2YopIix0ZXN0S2V5OiLYp9iu2KrYqNin2LEg2KfZhNmF2YHYqtin2K0iLHNhdmU6Itit2YHYuCIsa2V5U2F2ZWQ6Itiq2YUg2KfZhNit2YHYuCIsa2V5SGludDoi2KfZhNmF2YHYqtin2K0g2YrZj9iu2LLZjtmR2YYg2YXYtNmB2ZHYsdmL2Kcg2LnZhNmJINin2YTYrtin2K/ZhSDZiNmE2Kcg2YrYuNmH2LEg2KPYqNiv2YvYpyDYqNi52K8g2KfZhNit2YHYuC4iLHBsYW46Itin2YTYrti32KkiLHJvbGU6Itin2YTYr9mI2LEiLHNhdmVDaGFuZ2VzOiLYrdmB2Lgg2KfZhNiq2LrZitmK2LHYp9iqIixub0RhdGE6ItmE2Kcg2YrZiNis2K8g2LTZitihINio2LnYryIsZXJyb3I6Itiu2LfYoyIsY29waWVkOiLYqtmFINin2YTZhtiz2K4iLGNvcHk6ItmG2LPYriIsbGFuZ3VhZ2U6Itin2YTZhNi62KkiLHN0YXR1czoi2KfZhNit2KfZhNipIixjcml0aWNhbDoi2K3YsdisIixoaWdoOiLYudin2YTZiiIsbWVkaXVtOiLZhdiq2YjYs9i3Iixsb3c6ItmF2YbYrtmB2LYiLGluZm86ItmF2LnZhNmI2YXYqSIsdXBsb2FkQXBrOiLYp9iu2KrYsSDZhdmE2YEgQVBLIix1cGxvYWRDb2RlOiLYp9iu2KrYsSDZhdmE2YHYp9iqINin2YTZg9mI2K8gKNij2Ygg2KfZhNi12YIg2YHZiiDYp9mE2LXZhtiv2YjZgikiLHBhc3RlQ29kZToi2KfZhNi12YIg2KfZhNmD2YjYryDZh9mG2KcgKNmF2YTZgSDZiNin2K3YrykiLG9yUGFzdGU6Itij2Ygg2KfZhNi12YIiLHNjYW5uaW5nOiLYrNin2LHZjSDYp9mE2YHYrdi14oCmIixvcGVuUmVwb3J0OiLZgdiq2K0g2KfZhNiq2YLYsdmK2LEiLG5lZWRLZXk6Itij2LbZgSDZhdmB2KrYp9itINin2YTZhtmF2YjYsNisINmF2YYg2KfZhNil2LnYr9in2K/Yp9iqINmE2KrYtNi62YrZhCDYp9mE2YXYrdin2K/Yq9ipLiJ9LGVuOnthcHBOYW1lOiJEQVJLIEFJIFBSTyIsdGFnbGluZToiQUkgcGxhdGZvcm0gYW5kIGN5YmVyLXNlY3VyaXR5IGNlbnRlciIsbG9naW46IlNpZ24gaW4iLHJlZ2lzdGVyOiJDcmVhdGUgYWNjb3VudCIsZW1haWw6IkVtYWlsIixwYXNzd29yZDoiUGFzc3dvcmQiLG5hbWU6Ik5hbWUiLHNpZ25JbjoiU2lnbiBpbiIsc2lnblVwOiJDcmVhdGUgYWNjb3VudCIsc2lnbk91dDoiU2lnbiBvdXQiLG5lZWRBY2NvdW50OiJObyBhY2NvdW50PyBDcmVhdGUgb25lIixoYXZlQWNjb3VudDoiSGF2ZSBhbiBhY2NvdW50PyBTaWduIGluIixjaGF0OiJDaGF0IixzZWN1cml0eToiU2VjdXJpdHkgY2VudGVyIixwcm9ncmFtbWluZzoiUHJvZ3JhbW1pbmcgY2VudGVyIixhZG1pbjoiQWRtaW4iLHNldHRpbmdzOiJTZXR0aW5ncyIsbmV3Q2hhdDoiTmV3IGNoYXQiLGNvbnZlcnNhdGlvbnM6IkNvbnZlcnNhdGlvbnMiLHR5cGVNZXNzYWdlOiJUeXBlIHlvdXIgbWVzc2FnZeKApiIsc2VuZDoiU2VuZCIsYXR0YWNoOiJBdHRhY2ggZmlsZSIsbW9kZToiTW9kZSIsZ2VuZXJhbDoiR2VuZXJhbCIsY29kZU1vZGU6IkNvZGUiLHNlY3VyaXR5TW9kZToiU2VjdXJpdHkiLGVtcHR5Q2hhdDoiU3RhcnQgYSBuZXcgY29udmVyc2F0aW9uIix0aGlua2luZzoiVGhpbmtpbmfigKYiLHdlYnNpdGU6IldlYnNpdGUgc2NhbiIsYXBpU2NhbjoiQVBJIHNjYW4iLGNvZGVTY2FuOiJDb2RlIHNjYW4iLGFwa1NjYW46IkFQSyBzY2FuIix0YXJnZXQ6IlRhcmdldCIsc2NvcGVUaXRsZToiU2NhbiBzY29wZSBjb25maXJtYXRpb24iLHNjb3BlVGV4dDoiSSBjb25maXJtIEkgb3duIHRoaXMgdGFyZ2V0IG9yIGhhdmUgd3JpdHRlbiBhdXRob3Jpc2F0aW9uIHRvIHRlc3QgaXQuIFRoZSBzY2FuIGlzIHBhc3NpdmUgYW5kIGRvZXMgbm90IGV4cGxvaXQgdnVsbmVyYWJpbGl0aWVzLiIsc2NvcGVOb3RlOiJTY29wZSBub3RlIChlLmcuIG15IHNpdGUgY29tcGFueS5jb20pIixydW5TY2FuOiJSdW4gc2NhbiIsc2NvcmU6IlNjb3JlIixmaW5kaW5nczoiRmluZGluZ3MiLGZpeDoiUmVjb21tZW5kZWQgZml4IixoaXN0b3J5OiJQcmV2aW91cyBzY2FucyIscmVwb3J0OiJSZXBvcnQiLGFpUmV2aWV3OiJBSSByZXZpZXciLGdlbmVyYXRlOiJHZW5lcmF0ZSBwcm9qZWN0Iixwcm9qZWN0S2luZDoiUHJvamVjdCBraW5kIixwcm9qZWN0TmFtZToiUHJvamVjdCBuYW1lIixkZXNjcmlwdGlvbjoiRGVzY3JpcHRpb24iLGZlYXR1cmVzOiJGZWF0dXJlcyAob25lIHBlciBsaW5lKSIsZW50aXRpZXM6IkVudGl0aWVzL3RhYmxlcyAob25lIHBlciBsaW5lKSIscHJvamVjdHM6IllvdXIgcHJvamVjdHMiLGRvd25sb2FkOiJEb3dubG9hZCIsdXNlcnM6IlVzZXJzIixzdGF0czoiU3RhdHMiLGF1ZGl0TG9nOiJBdWRpdCBsb2ciLGFwaUtleToiTW9kZWwgQVBJIGtleSIscHJvdmlkZXI6IlByb3ZpZGVyIixtb2RlbDoiTW9kZWwgKG9wdGlvbmFsKSIsdGVzdEtleToiVGVzdCBrZXkiLHNhdmU6IlNhdmUiLGtleVNhdmVkOiJTYXZlZCIsa2V5SGludDoiVGhlIGtleSBpcyBlbmNyeXB0ZWQgb24gdGhlIHNlcnZlciBhbmQgbmV2ZXIgc2hvd24gYWdhaW4gYWZ0ZXIgc2F2aW5nLiIscGxhbjoiUGxhbiIscm9sZToiUm9sZSIsc2F2ZUNoYW5nZXM6IlNhdmUgY2hhbmdlcyIsbm9EYXRhOiJOb3RoaW5nIHlldCIsZXJyb3I6IkVycm9yIixjb3BpZWQ6IkNvcGllZCIsY29weToiQ29weSIsbGFuZ3VhZ2U6Ikxhbmd1YWdlIixzdGF0dXM6IlN0YXR1cyIsY3JpdGljYWw6IkNyaXRpY2FsIixoaWdoOiJIaWdoIixtZWRpdW06Ik1lZGl1bSIsbG93OiJMb3ciLGluZm86IkluZm8iLHVwbG9hZEFwazoiQ2hvb3NlIEFQSyBmaWxlIix1cGxvYWRDb2RlOiJDaG9vc2UgY29kZSBmaWxlcyAob3IgcGFzdGUgYmVsb3cpIixwYXN0ZUNvZGU6IlBhc3RlIGNvZGUgaGVyZSAoc2luZ2xlIGZpbGUpIixvclBhc3RlOiJvciBwYXN0ZSIsc2Nhbm5pbmc6IlNjYW5uaW5n4oCmIixvcGVuUmVwb3J0OiJPcGVuIHJlcG9ydCIsbmVlZEtleToiQWRkIHlvdXIgbW9kZWwgQVBJIGtleSBpbiBTZXR0aW5ncyB0byB1c2UgY2hhdC4ifX07ZnVuY3Rpb24gaihlLHQpe3JldHVybiBXZltlXVt0XXx8U3RyaW5nKHQpfWZ1bmN0aW9uIEtmKHtsYW5nOmUsb25MYW5nOnQsb25BdXRoOm59KXtjb25zdFtyLGxdPVAudXNlU3RhdGUoImxvZ2luIiksW2ksb109UC51c2VTdGF0ZSgiIiksW3UsYV09UC51c2VTdGF0ZSgiIiksW2YsaF09UC51c2VTdGF0ZSgiIiksW3YsbV09UC51c2VTdGF0ZSgiIiksW3csU109UC51c2VTdGF0ZSghMSk7YXN5bmMgZnVuY3Rpb24gayhJKXtJLnByZXZlbnREZWZhdWx0KCksUyghMCksbSgiIik7dHJ5e2NvbnN0IGQ9cj09PSJsb2dpbiI/Ii9hcGkvYXV0aC9sb2dpbiI6Ii9hcGkvYXV0aC9yZWdpc3RlciIsYz1yPT09ImxvZ2luIj97ZW1haWw6aSxwYXNzd29yZDp1fTp7ZW1haWw6aSxwYXNzd29yZDp1LG5hbWU6ZixsYW5nOmV9LHA9YXdhaXQgVi5wb3N0KGQsYyk7UWkocC50b2tlbiksbihwLnVzZXIpfWNhdGNoKGQpe20oZC5tZXNzYWdlfHwiZXJyb3IiKX1maW5hbGx5e1MoITEpfX1yZXR1cm4gcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImF1dGgtd3JhcCIsY2hpbGRyZW46W3MuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJhdXRoLXNpZGUiLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NsYXNzTmFtZToibG9nbyBiaWciLGNoaWxkcmVuOlsiREFSSyIscy5qc3goInNwYW4iLHtjaGlsZHJlbjoiQUkifSksIlBSTyJdfSkscy5qc3goInAiLHtjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjpqKGUsInRhZ2xpbmUiKX0pLHMuanN4cygidWwiLHtjbGFzc05hbWU6ImF1dGgtbGlzdCIsY2hpbGRyZW46W3MuanN4KCJsaSIse2NoaWxkcmVuOiLZhdit2KfYr9ir2Kkg2LDZg9in2KEg2KfYtdi32YbYp9i52Yog2KjZhdmB2KrYp9it2YMg2KfZhNiu2KfYtSJ9KSxzLmpzeCgibGkiLHtjaGlsZHJlbjoi2YHYrdi1INij2YXZhtmKINiz2YTYqNmKINmE2YXZiNin2YLYudmDINmIQVBJc9mDINmI2KPZg9mI2KfYr9mDINmI2KrYt9io2YrZgtin2KrZgyJ9KSxzLmpzeCgibGkiLHtjaGlsZHJlbjoi2KrZiNmE2YrYryDZhdi02KfYsdmK2Lkg2YPYp9mF2YTYqTog2YXZiNin2YLYudiMIEFQSXPYjCDZgtmI2KfYudivINio2YrYp9mG2KfYqtiMINiq2LfYqNmK2YLYp9iqINij2YbYr9ix2YjZitivIn0pXX0pLHMuanN4KCJkaXYiLHtjbGFzc05hbWU6InNjYW5saW5lIn0pXX0pLHMuanN4cygiZm9ybSIse2NsYXNzTmFtZToiYXV0aC1jYXJkIixvblN1Ym1pdDprLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NsYXNzTmFtZToicm93IGJldHdlZW4iLGNoaWxkcmVuOltzLmpzeCgiaDIiLHtjaGlsZHJlbjpyPT09ImxvZ2luIj9qKGUsInNpZ25JbiIpOmooZSwic2lnblVwIil9KSxzLmpzeCgiYnV0dG9uIix7dHlwZToiYnV0dG9uIixjbGFzc05hbWU6Imdob3N0IHNtIixvbkNsaWNrOigpPT50KGU9PT0iYXIiPyJlbiI6ImFyIiksY2hpbGRyZW46ZT09PSJhciI/IkVOIjoi2LkifSldfSkscj09PSJyZWdpc3RlciImJnMuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJuYW1lIikscy5qc3goImlucHV0Iix7dmFsdWU6ZixvbkNoYW5nZTpJPT5oKEkudGFyZ2V0LnZhbHVlKSxwbGFjZWhvbGRlcjoi2YXYrdmF2K8iLGF1dG9Db21wbGV0ZToibmFtZSJ9KV19KSxzLmpzeHMoImxhYmVsIix7Y2hpbGRyZW46W2ooZSwiZW1haWwiKSxzLmpzeCgiaW5wdXQiLHt0eXBlOiJlbWFpbCIscmVxdWlyZWQ6ITAsdmFsdWU6aSxvbkNoYW5nZTpJPT5vKEkudGFyZ2V0LnZhbHVlKSxwbGFjZWhvbGRlcjoieW91QGV4YW1wbGUuY29tIixhdXRvQ29tcGxldGU6ImVtYWlsIn0pXX0pLHMuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJwYXNzd29yZCIpLHMuanN4KCJpbnB1dCIse3R5cGU6InBhc3N3b3JkIixyZXF1aXJlZDohMCxtaW5MZW5ndGg6OCx2YWx1ZTp1LG9uQ2hhbmdlOkk9PmEoSS50YXJnZXQudmFsdWUpLHBsYWNlaG9sZGVyOiLigKLigKLigKLigKLigKLigKLigKLigKIiLGF1dG9Db21wbGV0ZTpyPT09ImxvZ2luIj8iY3VycmVudC1wYXNzd29yZCI6Im5ldy1wYXNzd29yZCJ9KV19KSx2JiZzLmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJhbGVydCIsY2hpbGRyZW46dn0pLHMuanN4KCJidXR0b24iLHtjbGFzc05hbWU6InByaW1hcnkiLGRpc2FibGVkOncsY2hpbGRyZW46dz8i4oCmIjpyPT09ImxvZ2luIj9qKGUsInNpZ25JbiIpOmooZSwic2lnblVwIil9KSxzLmpzeCgiYnV0dG9uIix7dHlwZToiYnV0dG9uIixjbGFzc05hbWU6ImxpbmsiLG9uQ2xpY2s6KCk9Pmwocj09PSJsb2dpbiI/InJlZ2lzdGVyIjoibG9naW4iKSxjaGlsZHJlbjpyPT09ImxvZ2luIj9qKGUsIm5lZWRBY2NvdW50Iik6aihlLCJoYXZlQWNjb3VudCIpfSldfSldfSl9ZnVuY3Rpb24gUWYoZSl7cmV0dXJuIGUuc3BsaXQoL2BgYC8pLm1hcCgobixyKT0+e2lmKHIlMj09PTEpe2NvbnN0IGw9bi5yZXBsYWNlKC9eW2EtekEtWjAtOSsjLi1dKlxuLywiIik7cmV0dXJuIHMuanN4cygicHJlIix7Y2xhc3NOYW1lOiJjb2RlIixjaGlsZHJlbjpbcy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToiY29weSIsb25DbGljazooKT0+bmF2aWdhdG9yLmNsaXBib2FyZC53cml0ZVRleHQobCksY2hpbGRyZW46ImNvcHkifSksbF19LHIpfXJldHVybiBzLmpzeCgicCIse2NsYXNzTmFtZToidGV4dCIsY2hpbGRyZW46bn0scil9KX1mdW5jdGlvbiBHZih7bGFuZzplLHVzZXI6dH0pe3ZhciBOO2NvbnN0W24scl09UC51c2VTdGF0ZShbXSksW2wsaV09UC51c2VTdGF0ZShudWxsKSxbbyx1XT1QLnVzZVN0YXRlKFtdKSxbYSxmXT1QLnVzZVN0YXRlKCIiKSxbaCx2XT1QLnVzZVN0YXRlKCJnZW5lcmFsIiksW20sd109UC51c2VTdGF0ZSghMSksW1Msa109UC51c2VTdGF0ZSgiIiksW0ksZF09UC51c2VTdGF0ZShbXSksW2MscF09UC51c2VTdGF0ZSgiIiksW2csQ109UC51c2VTdGF0ZShudWxsKSxbeixUXT1QLnVzZVN0YXRlKCIiKSxSPVAudXNlUmVmKG51bGwpO1AudXNlRWZmZWN0KCgpPT57JCgpfSxbXSksUC51c2VFZmZlY3QoKCk9Pnt2YXIgRTsoRT1SLmN1cnJlbnQpPT1udWxsfHxFLnNjcm9sbEludG9WaWV3KHtiZWhhdmlvcjoic21vb3RoIn0pfSxbbyxtXSk7YXN5bmMgZnVuY3Rpb24gJChFPSIiKXtjb25zdCB5PWF3YWl0IFYuZ2V0KGAvYXBpL2NvbnZlcnNhdGlvbnMke0U/YD9xPSR7ZW5jb2RlVVJJQ29tcG9uZW50KEUpfWA6IiJ9YCkuY2F0Y2goKCk9Pih7Y29udmVyc2F0aW9uczpbXX0pKTtyKHkuY29udmVyc2F0aW9ucykseS5jb252ZXJzYXRpb25zWzBdJiYhbCYmXyh5LmNvbnZlcnNhdGlvbnNbMF0uaWQpfWFzeW5jIGZ1bmN0aW9uIF8oRSl7aShFKSxrKCIiKTtjb25zdCB5PWF3YWl0IFYuZ2V0KGAvYXBpL2NvbnZlcnNhdGlvbnMvJHtFfWApLmNhdGNoKCgpPT5udWxsKTt5JiYodSh5Lm1lc3NhZ2VzKSx2KHkuY29udmVyc2F0aW9uLm1vZGUpKX1hc3luYyBmdW5jdGlvbiBaKCl7Y29uc3QgRT1hd2FpdCBWLnBvc3QoIi9hcGkvY29udmVyc2F0aW9ucyIse3RpdGxlOiLZhdit2KfYr9ir2Kkg2KzYr9mK2K/YqSIsbW9kZTpofSk7cihbRS5jb252ZXJzYXRpb24sLi4ubl0pLGkoRS5jb252ZXJzYXRpb24uaWQpLHUoW10pLGQoW10pfWFzeW5jIGZ1bmN0aW9uIEQoRSl7Y29uc3QgeT16LnRyaW0oKTtpZigheSlyZXR1cm4gQyhudWxsKTthd2FpdCBWLnBhdGNoKGAvYXBpL2NvbnZlcnNhdGlvbnMvJHtFfWAse3RpdGxlOnl9KS5jYXRjaCgoKT0+bnVsbCksQyhudWxsKSxyKG4ubWFwKE89Pk8uaWQ9PT1FP3suLi5PLHRpdGxlOnl9Ok8pKX1hc3luYyBmdW5jdGlvbiB1ZShFKXthd2FpdCBWLmRlbChgL2FwaS9jb252ZXJzYXRpb25zLyR7RX1gKS5jYXRjaCgoKT0+bnVsbCkscihuLmZpbHRlcih5PT55LmlkIT09RSkpLGw9PT1FJiYoaShudWxsKSx1KFtdKSl9YXN5bmMgZnVuY3Rpb24ga3QoRSl7dHJ5e2NvbnN0IHk9YXdhaXQgVi5yYXcoYC9hcGkvZmlsZXM/ZmlsZW5hbWU9JHtlbmNvZGVVUklDb21wb25lbnQoRS5uYW1lKX1gLEUseyJjb250ZW50LXR5cGUiOkUudHlwZXx8ImFwcGxpY2F0aW9uL29jdGV0LXN0cmVhbSJ9KTtkKE89PlsuLi5PLHkuZmlsZV0pLHkuZmlsZS5leHRyYWN0ZWR8fGsoItiq2YUg2LHZgdi5INin2YTZhdmE2YEg2YTZg9mGINmE2Kcg2YrZhdmD2YYg2KfYs9iq2K7Ysdin2Kwg2YbYtSDZhdmG2YcgKNmG2YjYuSDYutmK2LEg2YXYr9i52YjZhSkuIil9Y2F0Y2goeSl7ayh5Lm1lc3NhZ2UpfX1hc3luYyBmdW5jdGlvbiBVdCgpe2NvbnN0IEU9YS50cmltKCk7aWYoIUV8fG0pcmV0dXJuO2xldCB5PWw7aWYoIXkpe2NvbnN0IE89YXdhaXQgVi5wb3N0KCIvYXBpL2NvbnZlcnNhdGlvbnMiLHt0aXRsZTpFLnNsaWNlKDAsNTApLG1vZGU6aH0pO3k9Ty5jb252ZXJzYXRpb24uaWQscihbTy5jb252ZXJzYXRpb24sLi4ubl0pLGkoeSl9dyghMCksaygiIiksZigiIiksdShPPT5bLi4uTyx7aWQ6YHRtcC0ke0RhdGUubm93KCl9YCxyb2xlOiJ1c2VyIixjb250ZW50OkUsY3JlYXRlZF9hdDpuZXcgRGF0ZSgpLnRvSVNPU3RyaW5nKCl9XSk7dHJ5e2NvbnN0IE89YXdhaXQgVi5wb3N0KGAvYXBpL2NvbnZlcnNhdGlvbnMvJHt5fS9tZXNzYWdlc2Ase2NvbnRlbnQ6RSxmaWxlSWRzOkkubWFwKFU9PlUuaWQpLG1vZGU6aH0pO3UoVT0+Wy4uLlUsTy5tZXNzYWdlXSksZChbXSk7Y29uc3QgTT1hd2FpdCBWLmdldCgiL2FwaS9jb252ZXJzYXRpb25zIik7cihNLmNvbnZlcnNhdGlvbnMpfWNhdGNoKE8pe2soTy5tZXNzYWdlKSxmKEUpfWZpbmFsbHl7dyghMSl9fXJldHVybiBzLmpzeHMoImRpdiIse2NsYXNzTmFtZToiY2hhdC1sYXlvdXQiLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NsYXNzTmFtZToiY29udi1saXN0IixjaGlsZHJlbjpbcy5qc3hzKCJidXR0b24iLHtjbGFzc05hbWU6InByaW1hcnkgc20gZnVsbCIsb25DbGljazpaLGNoaWxkcmVuOlsiKyAiLGooZSwibmV3Q2hhdCIpXX0pLHMuanN4KCJpbnB1dCIse2NsYXNzTmFtZToic2VhcmNoIixwbGFjZWhvbGRlcjoi2KfYqNit2Ksg2YHZiiDYp9mE2YXYrdin2K/Yq9in2KrigKYiLHZhbHVlOmMsb25DaGFuZ2U6RT0+e3AoRS50YXJnZXQudmFsdWUpLCQoRS50YXJnZXQudmFsdWUpfX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJjb252LXNjcm9sbCIsY2hpbGRyZW46W24ubWFwKEU9PnMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOkUuaWQ9PT1sPyJjb252IGFjdGl2ZSI6ImNvbnYiLG9uQ2xpY2s6KCk9Pl8oRS5pZCksY2hpbGRyZW46W3MuanN4cygiZGl2Iix7Y2hpbGRyZW46W2c9PT1FLmlkP3MuanN4KCJpbnB1dCIse2F1dG9Gb2N1czohMCx2YWx1ZTp6LG9uQ2xpY2s6eT0+eS5zdG9wUHJvcGFnYXRpb24oKSxvbkNoYW5nZTp5PT5UKHkudGFyZ2V0LnZhbHVlKSxvbkJsdXI6KCk9PkQoRS5pZCksb25LZXlEb3duOnk9Pnt5LmtleT09PSJFbnRlciImJkQoRS5pZCkseS5rZXk9PT0iRXNjYXBlIiYmQyhudWxsKX19KTpzLmpzeCgic3Ryb25nIix7Y2hpbGRyZW46RS50aXRsZX0pLHMuanN4KCJzbWFsbCIse2NoaWxkcmVuOm5ldyBEYXRlKEUudXBkYXRlZF9hdCkudG9Mb2NhbGVTdHJpbmcoZT09PSJhciI/ImFyLUVHIjoiZW4tR0IiKX0pXX0pLHMuanN4cygic3BhbiIse2NsYXNzTmFtZToiY29udi1hY3Rpb25zIixjaGlsZHJlbjpbcy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToieCIsdGl0bGU6Itiq2LnYr9mK2YQg2KfZhNin2LPZhSIsb25DbGljazp5PT57eS5zdG9wUHJvcGFnYXRpb24oKSxDKEUuaWQpLFQoRS50aXRsZSl9LGNoaWxkcmVuOiLinI4ifSkscy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToieCIsdGl0bGU6Itit2LDZgSIsb25DbGljazp5PT57eS5zdG9wUHJvcGFnYXRpb24oKSx1ZShFLmlkKX0sY2hpbGRyZW46IsOXIn0pXX0pXX0sRS5pZCkpLCFuLmxlbmd0aCYmcy5qc3goInAiLHtjbGFzc05hbWU6Im11dGVkIHNtYWxsIixjaGlsZHJlbjpqKGUsIm5vRGF0YSIpfSldfSldfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImNoYXQtbWFpbiIsY2hpbGRyZW46W3MuanN4cygiaGVhZGVyIix7Y2xhc3NOYW1lOiJjaGF0LWhlYWQiLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NoaWxkcmVuOltzLmpzeCgic3Ryb25nIix7Y2hpbGRyZW46KChOPW4uZmluZChFPT5FLmlkPT09bCkpPT1udWxsP3ZvaWQgMDpOLnRpdGxlKXx8aihlLCJjaGF0Iil9KSxzLmpzeCgic21hbGwiLHtjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjp0Lmhhc19rZXk/YCR7dC5wcm92aWRlcn0ke3QubW9kZWw/IiDCtyAiK3QubW9kZWw6IiJ9YDpqKGUsIm5lZWRLZXkiKX0pXX0pLHMuanN4cygic2VsZWN0Iix7dmFsdWU6aCxvbkNoYW5nZTpFPT52KEUudGFyZ2V0LnZhbHVlKSxjbGFzc05hbWU6InNlbGVjdCIsY2hpbGRyZW46W3MuanN4KCJvcHRpb24iLHt2YWx1ZToiZ2VuZXJhbCIsY2hpbGRyZW46aihlLCJnZW5lcmFsIil9KSxzLmpzeCgib3B0aW9uIix7dmFsdWU6ImNvZGUiLGNoaWxkcmVuOmooZSwiY29kZU1vZGUiKX0pLHMuanN4KCJvcHRpb24iLHt2YWx1ZToic2VjdXJpdHkiLGNoaWxkcmVuOmooZSwic2VjdXJpdHlNb2RlIil9KV19KV19KSxzLmpzeHMoImRpdiIse2NsYXNzTmFtZToibWVzc2FnZXMiLGNoaWxkcmVuOlshby5sZW5ndGgmJnMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJlbXB0eSIsY2hpbGRyZW46W3MuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJsb2dvIixjaGlsZHJlbjpbIkRBUksiLHMuanN4KCJzcGFuIix7Y2hpbGRyZW46IkFJIn0pLCJQUk8iXX0pLHMuanN4KCJwIix7Y2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46aihlLCJlbXB0eUNoYXQiKX0pXX0pLG8ubWFwKEU9PnMuanN4KCJkaXYiLHtjbGFzc05hbWU6YG1zZyAke0Uucm9sZX1gLGNoaWxkcmVuOnMuanN4KCJkaXYiLHtjbGFzc05hbWU6ImJ1YmJsZSIsY2hpbGRyZW46UWYoRS5jb250ZW50KX0pfSxFLmlkKSksbSYmcy5qc3goImRpdiIse2NsYXNzTmFtZToibXNnIGFzc2lzdGFudCIsY2hpbGRyZW46cy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImJ1YmJsZSB0eXBpbmciLGNoaWxkcmVuOltzLmpzeCgic3BhbiIse30pLHMuanN4KCJzcGFuIix7fSkscy5qc3goInNwYW4iLHt9KV19KX0pLHMuanN4KCJkaXYiLHtyZWY6Un0pXX0pLFMmJnMuanN4KCJkaXYiLHtjbGFzc05hbWU6ImFsZXJ0IGlubGluZSIsY2hpbGRyZW46U30pLEkubGVuZ3RoPjAmJnMuanN4KCJkaXYiLHtjbGFzc05hbWU6ImNoaXBzIixjaGlsZHJlbjpJLm1hcChFPT5zLmpzeHMoInNwYW4iLHtjbGFzc05hbWU6ImNoaXAiLGNoaWxkcmVuOltFLmZpbGVuYW1lLHMuanN4KCJidXR0b24iLHtvbkNsaWNrOigpPT5kKEkuZmlsdGVyKHk9PnkuaWQhPT1FLmlkKSksY2hpbGRyZW46IsOXIn0pXX0sRS5pZCkpfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImNvbXBvc2VyIixjaGlsZHJlbjpbcy5qc3hzKCJsYWJlbCIse2NsYXNzTmFtZToiYXR0YWNoIix0aXRsZTpqKGUsImF0dGFjaCIpLGNoaWxkcmVuOlsi8J+TjiIscy5qc3goImlucHV0Iix7dHlwZToiZmlsZSIsaGlkZGVuOiEwLG9uQ2hhbmdlOkU9Pnt2YXIgeTtyZXR1cm4oKHk9RS50YXJnZXQuZmlsZXMpPT1udWxsP3ZvaWQgMDp5WzBdKSYma3QoRS50YXJnZXQuZmlsZXNbMF0pfX0pXX0pLHMuanN4KCJ0ZXh0YXJlYSIse3ZhbHVlOmEscGxhY2Vob2xkZXI6aihlLCJ0eXBlTWVzc2FnZSIpLG9uQ2hhbmdlOkU9PmYoRS50YXJnZXQudmFsdWUpLG9uS2V5RG93bjpFPT57RS5rZXk9PT0iRW50ZXIiJiYhRS5zaGlmdEtleSYmKEUucHJldmVudERlZmF1bHQoKSxVdCgpKX0scm93czoxfSkscy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToicHJpbWFyeSIsb25DbGljazpVdCxkaXNhYmxlZDptfHwhYS50cmltKCksY2hpbGRyZW46aihlLCJzZW5kIil9KV19KV19KV19KX1jb25zdCBFdD17Y3JpdGljYWw6IiNmZjJkNTUiLGhpZ2g6IiNmZjZiMzUiLG1lZGl1bToiI2ZmYjAyMCIsbG93OiIjM2JhN2ZmIixpbmZvOiIjOGE4Zjk4In07ZnVuY3Rpb24gWWYoe2xhbmc6ZX0pe2NvbnN0W3Qsbl09UC51c2VTdGF0ZSgid2Vic2l0ZSIpLFtyLGxdPVAudXNlU3RhdGUoIiIpLFtpLG9dPVAudXNlU3RhdGUoIkdFVCIpLFt1LGFdPVAudXNlU3RhdGUoITEpLFtmLGhdPVAudXNlU3RhdGUoIiIpLFt2LG1dPVAudXNlU3RhdGUoW10pLFt3LFNdPVAudXNlU3RhdGUoIiIpLFtrLEldPVAudXNlU3RhdGUobnVsbCksW2QsY109UC51c2VTdGF0ZShudWxsKSxbcCxnXT1QLnVzZVN0YXRlKFtdKSxbQyx6XT1QLnVzZVN0YXRlKCExKSxbVCxSXT1QLnVzZVN0YXRlKCIiKSxbJCxfXT1QLnVzZVN0YXRlKCIiKTtQLnVzZUVmZmVjdCgoKT0+e1ooKX0sW10pO2FzeW5jIGZ1bmN0aW9uIFooKXtjb25zdCBOPWF3YWl0IFYuZ2V0KCIvYXBpL3NlY3VyaXR5L3NjYW5zIikuY2F0Y2goKCk9Pih7c2NhbnM6W119KSk7ZyhOLnNjYW5zKX1hc3luYyBmdW5jdGlvbiBEKE4pe2lmKCFOKXJldHVybjtjb25zdCBFPVtdO2Zvcihjb25zdCB5IG9mIEFycmF5LmZyb20oTikuc2xpY2UoMCw0MCkpeS5zaXplPjRlNXx8RS5wdXNoKHtuYW1lOnkubmFtZSxjb250ZW50OmF3YWl0IHkudGV4dCgpfSk7bShFKX1hc3luYyBmdW5jdGlvbiB1ZSgpe3ooITApLFIoIiIpLF8oIiIpLGMobnVsbCk7dHJ5e2xldCBOO2lmKHQ9PT0id2Vic2l0ZSIpTj1hd2FpdCBWLnBvc3QoIi9hcGkvc2VjdXJpdHkvd2Vic2l0ZSIse3VybDpyLGF1dGhvcml6ZWQ6dSxzY29wZV9ub3RlOmZ9KTtlbHNlIGlmKHQ9PT0iYXBpIilOPWF3YWl0IFYucG9zdCgiL2FwaS9zZWN1cml0eS9hcGkiLHt1cmw6cixtZXRob2Q6aSxhdXRob3JpemVkOnUsc2NvcGVfbm90ZTpmfSk7ZWxzZSBpZih0PT09ImNvZGUiKXtjb25zdCBFPXYubGVuZ3RoP3Y6dy50cmltKCk/W3tuYW1lOiJwYXN0ZWQudHh0Iixjb250ZW50Ond9XTpbXTtpZighRS5sZW5ndGgpdGhyb3cgbmV3IEVycm9yKCLYp9ix2YHYuSDZhdmE2YHYp9iqINij2Ygg2KfZhNi12YIg2YPZiNiv2YvYpyIpO049YXdhaXQgVi5wb3N0KCIvYXBpL3NlY3VyaXR5L2NvZGUiLHtmaWxlczpFLGF1dGhvcml6ZWQ6dSxzY29wZV9ub3RlOmZ9KX1lbHNle2lmKCFrKXRocm93IG5ldyBFcnJvcigi2KfYrtiq2LEg2YXZhNmBIEFQSyIpO049YXdhaXQgVi5yYXcoYC9hcGkvc2VjdXJpdHkvYXBrP2F1dGhvcml6ZWQ9JHt1fSZzY29wZV9ub3RlPSR7ZW5jb2RlVVJJQ29tcG9uZW50KGYpfSZmaWxlbmFtZT0ke2VuY29kZVVSSUNvbXBvbmVudChrLm5hbWUpfWAsayx7ImNvbnRlbnQtdHlwZSI6ImFwcGxpY2F0aW9uL29jdGV0LXN0cmVhbSJ9KX1jKE4uc2NhbiksWigpfWNhdGNoKE4pe1IoTi5tZXNzYWdlKX1maW5hbGx5e3ooITEpfX1hc3luYyBmdW5jdGlvbiBrdChOLEU9ITEpe2NvbnN0IHk9TmwoKSxNPWF3YWl0KGF3YWl0IGZldGNoKGAke1ZvfS9hcGkvc2VjdXJpdHkvc2NhbnMvJHtOfS9yZXBvcnQke0U/Ij9mb3JtYXQ9bWQiOiIifWAse2hlYWRlcnM6eT97YXV0aG9yaXphdGlvbjpgQmVhcmVyICR7eX1gfTp7fX0pKS5ibG9iKCksVT1VUkwuY3JlYXRlT2JqZWN0VVJMKE0pO2lmKEUpe2NvbnN0IEo9ZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgiYSIpO0ouaHJlZj1VLEouZG93bmxvYWQ9YGRhcmstYWktcHJvLXJlcG9ydC0ke059Lm1kYCxKLmNsaWNrKCl9ZWxzZSB3aW5kb3cub3BlbihVLCJfYmxhbmsiKTtzZXRUaW1lb3V0KCgpPT5VUkwucmV2b2tlT2JqZWN0VVJMKFUpLDZlNCl9YXN5bmMgZnVuY3Rpb24gVXQoKXtpZihkIT1udWxsJiZkLmlkKXtfKCLigKYiKTt0cnl7Y29uc3QgTj1hd2FpdCBWLnBvc3QoYC9hcGkvc2VjdXJpdHkvc2NhbnMvJHtkLmlkfS9haS1yZXZpZXdgLHt9KTtfKE4ucmV2aWV3KX1jYXRjaChOKXtfKGDimqAgJHtOLm1lc3NhZ2V9YCl9fX1yZXR1cm4gcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhZ2UiLGNoaWxkcmVuOltzLmpzeCgiaGVhZGVyIix7Y2xhc3NOYW1lOiJwYWdlLWhlYWQiLGNoaWxkcmVuOnMuanN4cygiZGl2Iix7Y2hpbGRyZW46W3MuanN4KCJoMSIse2NoaWxkcmVuOmooZSwic2VjdXJpdHkiKX0pLHMuanN4KCJwIix7Y2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46ItmB2K3YtSDYs9mE2KjZiiDYudmE2Ykg2KPYtdmI2YQg2KrZhdmE2YPZh9inINij2Ygg2YXYtdix2ZHYrSDZhNmDINio2YHYrdi12YfYpyDigJQg2KjYr9mI2YYg2KfYs9iq2LrZhNin2YQg2KvYutix2KfYqi4ifSldfSl9KSxzLmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJ0YWJzIixjaGlsZHJlbjpbIndlYnNpdGUiLCJhcGkiLCJjb2RlIiwiYXBrIl0ubWFwKE49PnMuanN4KCJidXR0b24iLHtjbGFzc05hbWU6dD09PU4/InRhYiBhY3RpdmUiOiJ0YWIiLG9uQ2xpY2s6KCk9PntuKE4pLGMobnVsbCl9LGNoaWxkcmVuOk49PT0id2Vic2l0ZSI/aihlLCJ3ZWJzaXRlIik6Tj09PSJhcGkiP2ooZSwiYXBpU2NhbiIpOk49PT0iY29kZSI/aihlLCJjb2RlU2NhbiIpOmooZSwiYXBrU2NhbiIpfSxOKSl9KSxzLmpzeHMoImRpdiIse2NsYXNzTmFtZToicGFuZWwiLGNoaWxkcmVuOlsodD09PSJ3ZWJzaXRlInx8dD09PSJhcGkiKSYmcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InJvdyBnYXAgd3JhcCIsY2hpbGRyZW46W3MuanN4KCJpbnB1dCIse2NsYXNzTmFtZToiZ3JvdyIscGxhY2Vob2xkZXI6Imh0dHBzOi8vZXhhbXBsZS5jb20iLHZhbHVlOnIsb25DaGFuZ2U6Tj0+bChOLnRhcmdldC52YWx1ZSl9KSx0PT09ImFwaSImJnMuanN4KCJzZWxlY3QiLHtjbGFzc05hbWU6InNlbGVjdCIsdmFsdWU6aSxvbkNoYW5nZTpOPT5vKE4udGFyZ2V0LnZhbHVlKSxjaGlsZHJlbjpbIkdFVCIsIlBPU1QiLCJQVVQiLCJQQVRDSCIsIkRFTEVURSIsIk9QVElPTlMiXS5tYXAoTj0+cy5qc3goIm9wdGlvbiIse2NoaWxkcmVuOk59LE4pKX0pXX0pLHQ9PT0iY29kZSImJnMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJzdGFjayIsY2hpbGRyZW46W3MuanN4KCJpbnB1dCIse3R5cGU6ImZpbGUiLG11bHRpcGxlOiEwLG9uQ2hhbmdlOk49PkQoTi50YXJnZXQuZmlsZXMpLGFjY2VwdDoiLmpzLC5qc3gsLnRzLC50c3gsLnB5LC5qYXZhLC5rdCwuYywuY3BwLC5oLC5waHAsLnNxbCwuanNvbiwuZW52LC50eHQifSkscy5qc3goInRleHRhcmVhIix7Y2xhc3NOYW1lOiJjb2RlLWlucHV0Iixyb3dzOjYscGxhY2Vob2xkZXI6aihlLCJwYXN0ZUNvZGUiKSx2YWx1ZTp3LG9uQ2hhbmdlOk49PlMoTi50YXJnZXQudmFsdWUpfSksdi5sZW5ndGg+MCYmcy5qc3hzKCJzbWFsbCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOlt2Lmxlbmd0aCwiINmF2YTZgTogIix2Lm1hcChOPT5OLm5hbWUpLmpvaW4oIiwgIildfSldfSksdD09PSJhcGsiJiZzLmpzeCgiaW5wdXQiLHt0eXBlOiJmaWxlIixhY2NlcHQ6Ii5hcGsiLG9uQ2hhbmdlOk49Pnt2YXIgRTtyZXR1cm4gSSgoKEU9Ti50YXJnZXQuZmlsZXMpPT1udWxsP3ZvaWQgMDpFWzBdKXx8bnVsbCl9fSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InNjb3BlIixjaGlsZHJlbjpbcy5qc3hzKCJsYWJlbCIse2NsYXNzTmFtZToiY2hlY2siLGNoaWxkcmVuOltzLmpzeCgiaW5wdXQiLHt0eXBlOiJjaGVja2JveCIsY2hlY2tlZDp1LG9uQ2hhbmdlOk49PmEoTi50YXJnZXQuY2hlY2tlZCl9KSxzLmpzeCgic3BhbiIse2NoaWxkcmVuOmooZSwic2NvcGVUZXh0Iil9KV19KSxzLmpzeCgiaW5wdXQiLHtwbGFjZWhvbGRlcjpqKGUsInNjb3BlTm90ZSIpLHZhbHVlOmYsb25DaGFuZ2U6Tj0+aChOLnRhcmdldC52YWx1ZSl9KV19KSxzLmpzeHMoImRpdiIse2NsYXNzTmFtZToicm93IGdhcCIsY2hpbGRyZW46W3MuanN4KCJidXR0b24iLHtjbGFzc05hbWU6InByaW1hcnkiLG9uQ2xpY2s6dWUsZGlzYWJsZWQ6Q3x8IXV8fGYudHJpbSgpLmxlbmd0aDw4LGNoaWxkcmVuOkM/aihlLCJzY2FubmluZyIpOmooZSwicnVuU2NhbiIpfSksKGQ9PW51bGw/dm9pZCAwOmQuaWQpJiZzLmpzeHMocy5GcmFnbWVudCx7Y2hpbGRyZW46W3MuanN4KCJidXR0b24iLHtjbGFzc05hbWU6Imdob3N0IixvbkNsaWNrOigpPT5rdChkLmlkKSxjaGlsZHJlbjpqKGUsIm9wZW5SZXBvcnQiKX0pLHMuanN4KCJidXR0b24iLHtjbGFzc05hbWU6Imdob3N0IixvbkNsaWNrOlV0LGNoaWxkcmVuOmooZSwiYWlSZXZpZXciKX0pXX0pXX0pLFQmJnMuanN4KCJkaXYiLHtjbGFzc05hbWU6ImFsZXJ0IixjaGlsZHJlbjpUfSldfSksZCYmcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhbmVsIHJlc3VsdCIsY2hpbGRyZW46W3MuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJzY29yZS1saW5lIixjaGlsZHJlbjpbcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InNjb3JlLWJhZGdlIixzdHlsZTp7Y29sb3I6ZC5zY29yZT49NzU/IiMyOGQxN2MiOmQuc2NvcmU+PTUwPyIjZmZiMDIwIjoiI2ZmMmQ1NSJ9LGNoaWxkcmVuOltkLnNjb3JlLHMuanN4KCJzbWFsbCIse2NoaWxkcmVuOiIvMTAwIn0pXX0pLHMuanN4cygiZGl2Iix7Y2hpbGRyZW46W3MuanN4KCJzdHJvbmciLHtjaGlsZHJlbjpkLnRhcmdldH0pLHMuanN4KCJkaXYiLHtjbGFzc05hbWU6InNldi1yb3ciLGNoaWxkcmVuOk9iamVjdC5lbnRyaWVzKGQuY291bnRzfHx7fSkubWFwKChbTixFXSk9PnMuanN4cygic3BhbiIse2NsYXNzTmFtZToic2V2IixzdHlsZTp7Y29sb3I6RXRbTl0sYm9yZGVyQ29sb3I6YCR7RXRbTl19NTVgLGJhY2tncm91bmQ6YCR7RXRbTl19MThgfSxjaGlsZHJlbjpbaihlLE4pLCI6ICIsRV19LE4pKX0pXX0pXX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJmaW5kaW5ncyIsY2hpbGRyZW46W2QuZmluZGluZ3MubWFwKE49PnMuanN4cygiYXJ0aWNsZSIse2NsYXNzTmFtZToiZmluZGluZyIsc3R5bGU6e2JvcmRlcklubGluZVN0YXJ0Q29sb3I6RXRbTi5zZXZlcml0eV19LGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NsYXNzTmFtZToicm93IGJldHdlZW4iLGNoaWxkcmVuOltzLmpzeCgic3Ryb25nIix7Y2hpbGRyZW46Ti50aXRsZX0pLHMuanN4KCJzcGFuIix7Y2xhc3NOYW1lOiJzZXYiLHN0eWxlOntjb2xvcjpFdFtOLnNldmVyaXR5XSxib3JkZXJDb2xvcjpgJHtFdFtOLnNldmVyaXR5XX01NWAsYmFja2dyb3VuZDpgJHtFdFtOLnNldmVyaXR5XX0xOGB9LGNoaWxkcmVuOmooZSxOLnNldmVyaXR5KX0pXX0pLHMuanN4KCJwIix7Y2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46Ti5kZXRhaWx9KSxOLmZpbGUmJnMuanN4cygiY29kZSIse2NsYXNzTmFtZToicGF0aCIsY2hpbGRyZW46W04uZmlsZSxOLmxpbmU/YDoke04ubGluZX1gOiIiXX0pLE4uc25pcHBldCYmcy5qc3goInByZSIse2NsYXNzTmFtZToiY29kZSIsY2hpbGRyZW46Ti5zbmlwcGV0fSkscy5qc3hzKCJwIix7Y2xhc3NOYW1lOiJmaXgiLGNoaWxkcmVuOltzLmpzeHMoInN0cm9uZyIse2NoaWxkcmVuOltqKGUsImZpeCIpLCI6ICJdfSksTi5maXhdfSldfSxgJHtOLmlkfS0ke04ubGluZXx8IiJ9YCkpLCFkLmZpbmRpbmdzLmxlbmd0aCYmcy5qc3goInAiLHtjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjpqKGUsIm5vRGF0YSIpfSldfSksJCYmcy5qc3goInByZSIse2NsYXNzTmFtZToiY29kZSByZXZpZXciLGNoaWxkcmVuOiR9KV19KSxzLmpzeHMoImRpdiIse2NsYXNzTmFtZToicGFuZWwiLGNoaWxkcmVuOltzLmpzeCgiaDMiLHtjaGlsZHJlbjpqKGUsImhpc3RvcnkiKX0pLHMuanN4cygidGFibGUiLHtjbGFzc05hbWU6InRhYmxlIixjaGlsZHJlbjpbcy5qc3goInRoZWFkIix7Y2hpbGRyZW46cy5qc3hzKCJ0ciIse2NoaWxkcmVuOltzLmpzeCgidGgiLHtjaGlsZHJlbjoi2KfZhNmG2YjYuSJ9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjoi2KfZhNmH2K/ZgSJ9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjpqKGUsInNjb3JlIil9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjoi2KfZhNiq2KfYsdmK2K4ifSkscy5qc3goInRoIix7fSldfSl9KSxzLmpzeHMoInRib2R5Iix7Y2hpbGRyZW46W3AubWFwKE49PnMuanN4cygidHIiLHtjaGlsZHJlbjpbcy5qc3goInRkIix7Y2hpbGRyZW46Ti5raW5kfSkscy5qc3goInRkIix7Y2xhc3NOYW1lOiJlbGxpcHNpcyIsY2hpbGRyZW46Ti50YXJnZXR9KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpOLnNjb3JlfSkscy5qc3goInRkIix7Y2hpbGRyZW46bmV3IERhdGUoTi5jcmVhdGVkX2F0KS50b0xvY2FsZVN0cmluZyhlPT09ImFyIj8iYXItRUciOiJlbi1HQiIpfSkscy5qc3goInRkIix7Y2hpbGRyZW46cy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToibGluayIsb25DbGljazooKT0+a3QoTi5pZCksY2hpbGRyZW46aihlLCJyZXBvcnQiKX0pfSldfSxOLmlkKSksIXAubGVuZ3RoJiZzLmpzeCgidHIiLHtjaGlsZHJlbjpzLmpzeCgidGQiLHtjb2xTcGFuOjUsY2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46aihlLCJub0RhdGEiKX0pfSldfSldfSldfSldfSl9ZnVuY3Rpb24gWGYoe2xhbmc6ZX0pe3ZhciAkO2NvbnN0W3Qsbl09UC51c2VTdGF0ZShbXSksW3IsbF09UC51c2VTdGF0ZSgid2Vic2l0ZSIpLFtpLG9dPVAudXNlU3RhdGUoIiIpLFt1LGFdPVAudXNlU3RhdGUoIiIpLFtmLGhdPVAudXNlU3RhdGUoIiIpLFt2LG1dPVAudXNlU3RhdGUoIiIpLFt3LFNdPVAudXNlU3RhdGUoIiIpLFtrLEldPVAudXNlU3RhdGUoW10pLFtkLGNdPVAudXNlU3RhdGUoITEpLFtwLGddPVAudXNlU3RhdGUoIiIpLFtDLHpdPVAudXNlU3RhdGUobnVsbCk7UC51c2VFZmZlY3QoKCk9PntWLmdldCgiL2FwaS9wcm9ncmFtbWluZy9raW5kcyIpLnRoZW4oXz0+bihfLmtpbmRzKSkuY2F0Y2goKCk9Pnt9KSxUKCl9LFtdKTthc3luYyBmdW5jdGlvbiBUKCl7Y29uc3QgXz1hd2FpdCBWLmdldCgiL2FwaS9wcm9ncmFtbWluZy9wcm9qZWN0cyIpLmNhdGNoKCgpPT4oe3Byb2plY3RzOltdfSkpO0koXy5wcm9qZWN0cyl9YXN5bmMgZnVuY3Rpb24gUigpe2MoITApLGcoIiIpLHoobnVsbCk7dHJ5e2NvbnN0IF89YXdhaXQgVi5wb3N0KCIvYXBpL3Byb2dyYW1taW5nL2dlbmVyYXRlIix7a2luZDpyLG5hbWU6aXx8ItmF2LTYsdmI2LnZiiIsZGVzY3JpcHRpb246dSxmZWF0dXJlczpmLnNwbGl0KGAKYCkubWFwKFo9PloudHJpbSgpKS5maWx0ZXIoQm9vbGVhbiksZW50aXRpZXM6di5zcGxpdChgCmApLm1hcChaPT5aLnRyaW0oKSkuZmlsdGVyKEJvb2xlYW4pLHVybDp3fHx2b2lkIDB9KTt6KF8ucHJvamVjdCksVCgpfWNhdGNoKF8pe2coXy5tZXNzYWdlKX1maW5hbGx5e2MoITEpfX1yZXR1cm4gcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhZ2UiLGNoaWxkcmVuOltzLmpzeCgiaGVhZGVyIix7Y2xhc3NOYW1lOiJwYWdlLWhlYWQiLGNoaWxkcmVuOnMuanN4cygiZGl2Iix7Y2hpbGRyZW46W3MuanN4KCJoMSIse2NoaWxkcmVuOmooZSwicHJvZ3JhbW1pbmciKX0pLHMuanN4KCJwIix7Y2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46ItmI2YTZkdivINmF2LTYsdmI2LnZi9inINmD2KfZhdmE2YvYpyDYqNmF2YTZgdin2Kog2K3ZgtmK2YLZitipINis2KfZh9iy2Kkg2YTZhNiq2LTYutmK2YQg2YjYp9mE2KrYrdmF2YrZhCDZg9mAWklQLiJ9KV19KX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCIsY2hpbGRyZW46W3MuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJncmlkMiIsY2hpbGRyZW46W3MuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJwcm9qZWN0S2luZCIpLHMuanN4KCJzZWxlY3QiLHtjbGFzc05hbWU6InNlbGVjdCIsdmFsdWU6cixvbkNoYW5nZTpfPT5sKF8udGFyZ2V0LnZhbHVlKSxjaGlsZHJlbjoodC5sZW5ndGg/dDpbe2lkOiJ3ZWJzaXRlIixsYWJlbDoi2YXZiNmC2LkifV0pLm1hcChfPT5zLmpzeCgib3B0aW9uIix7dmFsdWU6Xy5pZCxjaGlsZHJlbjpfLmxhYmVsfSxfLmlkKSl9KV19KSxzLmpzeHMoImxhYmVsIix7Y2hpbGRyZW46W2ooZSwicHJvamVjdE5hbWUiKSxzLmpzeCgiaW5wdXQiLHt2YWx1ZTppLG9uQ2hhbmdlOl89Pm8oXy50YXJnZXQudmFsdWUpLHBsYWNlaG9sZGVyOiLZhdiq2KzYsdmKIn0pXX0pXX0pLHMuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJkZXNjcmlwdGlvbiIpLHMuanN4KCJpbnB1dCIse3ZhbHVlOnUsb25DaGFuZ2U6Xz0+YShfLnRhcmdldC52YWx1ZSkscGxhY2Vob2xkZXI6ItmF2KrYrNixINil2YTZg9iq2LHZiNmG2Yog2LPYsdmK2LkifSldfSksKHI9PT0id2Vic2l0ZSJ8fHI9PT0icmVhY3QiKSYmcy5qc3hzKCJsYWJlbCIse2NoaWxkcmVuOltqKGUsImZlYXR1cmVzIikscy5qc3goInRleHRhcmVhIix7cm93czozLHZhbHVlOmYsb25DaGFuZ2U6Xz0+aChfLnRhcmdldC52YWx1ZSkscGxhY2Vob2xkZXI6YNiz2LHYudipCtiq2LXZhdmK2YUg2YXYqtis2KfZiNioCtiv2LnZhSDYudix2KjZimB9KV19KSwocj09PSJhcGkifHxyPT09ImRhdGFiYXNlIikmJnMuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJlbnRpdGllcyIpLHMuanN4KCJ0ZXh0YXJlYSIse3Jvd3M6Myx2YWx1ZTp2LG9uQ2hhbmdlOl89Pm0oXy50YXJnZXQudmFsdWUpLHBsYWNlaG9sZGVyOmBwcm9kdWN0Cm9yZGVyCmN1c3RvbWVyYH0pXX0pLHI9PT0iYW5kcm9pZCImJnMuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbItix2KfYqNi3INin2YTZhdmI2YLYuSDYr9in2K7ZhCDYp9mE2KrYt9io2YrZgiIscy5qc3goImlucHV0Iix7dmFsdWU6dyxvbkNoYW5nZTpfPT5TKF8udGFyZ2V0LnZhbHVlKSxwbGFjZWhvbGRlcjoiaHR0cHM6Ly9leGFtcGxlLmNvbSJ9KV19KSxzLmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJwcmltYXJ5IixvbkNsaWNrOlIsZGlzYWJsZWQ6ZCxjaGlsZHJlbjpkPyLigKYiOmooZSwiZ2VuZXJhdGUiKX0pLHAmJnMuanN4KCJkaXYiLHtjbGFzc05hbWU6ImFsZXJ0IixjaGlsZHJlbjpwfSksQyYmcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6Im1hZGUiLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NoaWxkcmVuOltzLmpzeCgic3Ryb25nIix7Y2hpbGRyZW46Qy5uYW1lfSkscy5qc3hzKCJzbWFsbCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOlsoKCQ9Qy5maWxlcyk9PW51bGw/dm9pZCAwOiQubGVuZ3RoKXx8MCwiINmF2YTZgSJdfSldfSkscy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToiZ2hvc3QiLG9uQ2xpY2s6KCk9PnFzKGAvYXBpL3Byb2dyYW1taW5nL3Byb2plY3RzLyR7Qy5pZH0vZG93bmxvYWRgLGAke0MubmFtZX0uemlwYCksY2hpbGRyZW46aihlLCJkb3dubG9hZCIpfSldfSldfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhbmVsIixjaGlsZHJlbjpbcy5qc3goImgzIix7Y2hpbGRyZW46aihlLCJwcm9qZWN0cyIpfSkscy5qc3hzKCJ0YWJsZSIse2NsYXNzTmFtZToidGFibGUiLGNoaWxkcmVuOltzLmpzeCgidGhlYWQiLHtjaGlsZHJlbjpzLmpzeHMoInRyIix7Y2hpbGRyZW46W3MuanN4KCJ0aCIse2NoaWxkcmVuOmooZSwicHJvamVjdE5hbWUiKX0pLHMuanN4KCJ0aCIse2NoaWxkcmVuOmooZSwicHJvamVjdEtpbmQiKX0pLHMuanN4KCJ0aCIse2NoaWxkcmVuOiLYp9mE2KrYp9ix2YrYriJ9KSxzLmpzeCgidGgiLHt9KV19KX0pLHMuanN4cygidGJvZHkiLHtjaGlsZHJlbjpbay5tYXAoXz0+cy5qc3hzKCJ0ciIse2NoaWxkcmVuOltzLmpzeCgidGQiLHtjaGlsZHJlbjpfLm5hbWV9KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpfLmtpbmR9KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpuZXcgRGF0ZShfLmNyZWF0ZWRfYXQpLnRvTG9jYWxlU3RyaW5nKGU9PT0iYXIiPyJhci1FRyI6ImVuLUdCIil9KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpzLmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJsaW5rIixvbkNsaWNrOigpPT5xcyhgL2FwaS9wcm9ncmFtbWluZy9wcm9qZWN0cy8ke18uaWR9L2Rvd25sb2FkYCxgJHtfLm5hbWV9LnppcGApLGNoaWxkcmVuOmooZSwiZG93bmxvYWQiKX0pfSldfSxfLmlkKSksIWsubGVuZ3RoJiZzLmpzeCgidHIiLHtjaGlsZHJlbjpzLmpzeCgidGQiLHtjb2xTcGFuOjQsY2xhc3NOYW1lOiJtdXRlZCIsY2hpbGRyZW46aihlLCJub0RhdGEiKX0pfSldfSldfSldfSldfSl9ZnVuY3Rpb24gWmYoe2xhbmc6ZX0pe2NvbnN0W3Qsbl09UC51c2VTdGF0ZShudWxsKSxbcixsXT1QLnVzZVN0YXRlKFtdKSxbaSxvXT1QLnVzZVN0YXRlKFtdKSxbdSxhXT1QLnVzZVN0YXRlKCIiKTtQLnVzZUVmZmVjdCgoKT0+e1YuZ2V0KCIvYXBpL2FkbWluL3N0YXRzIikudGhlbihoPT5uKGguc3RhdHMpKS5jYXRjaChoPT5hKGgubWVzc2FnZSkpLFYuZ2V0KCIvYXBpL2FkbWluL3VzZXJzIikudGhlbihoPT5sKGgudXNlcnMpKS5jYXRjaCgoKT0+e30pLFYuZ2V0KCIvYXBpL2FkbWluL2F1ZGl0IikudGhlbihoPT5vKGguYXVkaXQpKS5jYXRjaCgoKT0+e30pfSxbXSk7YXN5bmMgZnVuY3Rpb24gZihoLHYpe2NvbnN0IG09YXdhaXQgVi5wYXRjaChgL2FwaS9hZG1pbi91c2Vycy8ke2h9YCx2KS5jYXRjaCh3PT4oYSh3Lm1lc3NhZ2UpLG51bGwpKTttJiZsKHIubWFwKHc9PncuaWQ9PT1oP20udXNlcjp3KSl9cmV0dXJuIHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYWdlIixjaGlsZHJlbjpbcy5qc3goImhlYWRlciIse2NsYXNzTmFtZToicGFnZS1oZWFkIixjaGlsZHJlbjpzLmpzeHMoImRpdiIse2NoaWxkcmVuOltzLmpzeCgiaDEiLHtjaGlsZHJlbjpqKGUsImFkbWluIil9KSxzLmpzeCgicCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOiLYpdiv2KfYsdipINin2YTZhdiz2KrYrtiv2YXZitmGINmI2KfZhNmF2YHYp9iq2YrYrSDZiNin2YTYp9i02KrYsdin2YPYp9iqINmI2LPYrNmEINin2YTYudmF2YTZitin2KouIn0pXX0pfSksdSYmcy5qc3goImRpdiIse2NsYXNzTmFtZToiYWxlcnQiLGNoaWxkcmVuOnV9KSx0JiZzLmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJjYXJkcyIsY2hpbGRyZW46W1tqKGUsInVzZXJzIiksdC51c2Vyc10sWyLYp9mE2YXYrdin2K/Yq9in2KoiLHQuY29udmVyc2F0aW9uc10sWyLYp9mE2LHYs9in2KbZhCIsdC5tZXNzYWdlc10sWyLYp9mE2YHYrdmI2LXYp9iqIix0LnNjYW5zXSxbItin2YTZhdi02KfYsdmK2LkiLHQucHJvamVjdHNdLFsi2YXZgdin2KrZititINmF2LbYqNmI2LfYqSIsdC51c2Vyc193aXRoX2tleV0sWyLZgtin2LnYr9ipINin2YTYqNmK2KfZhtin2KoiLHQuZGJdXS5tYXAoKFtoLHZdKT0+cy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6ImNhcmQiLGNoaWxkcmVuOltzLmpzeCgic3BhbiIse2NoaWxkcmVuOmh9KSxzLmpzeCgiYiIse2NoaWxkcmVuOlN0cmluZyh2KX0pXX0sU3RyaW5nKGgpKSl9KSxzLmpzeHMoImRpdiIse2NsYXNzTmFtZToicGFuZWwiLGNoaWxkcmVuOltzLmpzeCgiaDMiLHtjaGlsZHJlbjpqKGUsInVzZXJzIil9KSxzLmpzeHMoInRhYmxlIix7Y2xhc3NOYW1lOiJ0YWJsZSIsY2hpbGRyZW46W3MuanN4KCJ0aGVhZCIse2NoaWxkcmVuOnMuanN4cygidHIiLHtjaGlsZHJlbjpbcy5qc3goInRoIix7Y2hpbGRyZW46aihlLCJuYW1lIil9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjpqKGUsImVtYWlsIil9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjpqKGUsInJvbGUiKX0pLHMuanN4KCJ0aCIse2NoaWxkcmVuOmooZSwicGxhbiIpfSkscy5qc3goInRoIix7Y2hpbGRyZW46aihlLCJhcGlLZXkiKX0pXX0pfSkscy5qc3goInRib2R5Iix7Y2hpbGRyZW46ci5tYXAoaD0+cy5qc3hzKCJ0ciIse2NoaWxkcmVuOltzLmpzeCgidGQiLHtjaGlsZHJlbjpoLm5hbWV9KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpoLmVtYWlsfSkscy5qc3goInRkIix7Y2hpbGRyZW46cy5qc3hzKCJzZWxlY3QiLHtjbGFzc05hbWU6InNlbGVjdCBzbSIsdmFsdWU6aC5yb2xlLG9uQ2hhbmdlOnY9PmYoaC5pZCx7cm9sZTp2LnRhcmdldC52YWx1ZX0pLGNoaWxkcmVuOltzLmpzeCgib3B0aW9uIix7dmFsdWU6InVzZXIiLGNoaWxkcmVuOiJ1c2VyIn0pLHMuanN4KCJvcHRpb24iLHt2YWx1ZToiYWRtaW4iLGNoaWxkcmVuOiJhZG1pbiJ9KV19KX0pLHMuanN4KCJ0ZCIse2NoaWxkcmVuOnMuanN4cygic2VsZWN0Iix7Y2xhc3NOYW1lOiJzZWxlY3Qgc20iLHZhbHVlOmgucGxhbixvbkNoYW5nZTp2PT5mKGguaWQse3BsYW46di50YXJnZXQudmFsdWV9KSxjaGlsZHJlbjpbcy5qc3goIm9wdGlvbiIse3ZhbHVlOiJmcmVlIixjaGlsZHJlbjoiZnJlZSJ9KSxzLmpzeCgib3B0aW9uIix7dmFsdWU6InBybyIsY2hpbGRyZW46InBybyJ9KSxzLmpzeCgib3B0aW9uIix7dmFsdWU6ImFkbWluIixjaGlsZHJlbjoiYWRtaW4ifSldfSl9KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpoLmhhc19rZXk/IuKckyI6IuKAlCJ9KV19LGguaWQpKX0pXX0pXX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCIsY2hpbGRyZW46W3MuanN4KCJoMyIse2NoaWxkcmVuOmooZSwiYXVkaXRMb2ciKX0pLHMuanN4cygidGFibGUiLHtjbGFzc05hbWU6InRhYmxlIixjaGlsZHJlbjpbcy5qc3goInRoZWFkIix7Y2hpbGRyZW46cy5qc3hzKCJ0ciIse2NoaWxkcmVuOltzLmpzeCgidGgiLHtjaGlsZHJlbjoi2KfZhNmI2YLYqiJ9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjoi2KfZhNmF2LPYqtiu2K/ZhSJ9KSxzLmpzeCgidGgiLHtjaGlsZHJlbjoi2KfZhNi52YXZhNmK2KkifSkscy5qc3goInRoIix7Y2hpbGRyZW46IklQIn0pXX0pfSkscy5qc3hzKCJ0Ym9keSIse2NoaWxkcmVuOltpLm1hcChoPT5zLmpzeHMoInRyIix7Y2hpbGRyZW46W3MuanN4KCJ0ZCIse2NoaWxkcmVuOm5ldyBEYXRlKGguY3JlYXRlZF9hdCkudG9Mb2NhbGVTdHJpbmcoZT09PSJhciI/ImFyLUVHIjoiZW4tR0IiKX0pLHMuanN4KCJ0ZCIse2NoaWxkcmVuOmguZW1haWx8fCLigJQifSkscy5qc3goInRkIix7Y2hpbGRyZW46aC5hY3Rpb259KSxzLmpzeCgidGQiLHtjaGlsZHJlbjpoLmlwfHwi4oCUIn0pXX0saC5pZCkpLCFpLmxlbmd0aCYmcy5qc3goInRyIix7Y2hpbGRyZW46cy5qc3goInRkIix7Y29sU3Bhbjo0LGNsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOmooZSwibm9EYXRhIil9KX0pXX0pXX0pXX0pXX0pfWZ1bmN0aW9uIEpmKHtsYW5nOmUsdXNlcjp0LG9uVXNlcjpufSl7Y29uc3RbcixsXT1QLnVzZVN0YXRlKHQubmFtZSksW2ksb109UC51c2VTdGF0ZSh0LnByb3ZpZGVyKSxbdSxhXT1QLnVzZVN0YXRlKHQubW9kZWx8fCIiKSxbZixoXT1QLnVzZVN0YXRlKCIiKSxbdixtXT1QLnVzZVN0YXRlKCIiKSxbdyxTXT1QLnVzZVN0YXRlKCIiKSxbayxJXT1QLnVzZVN0YXRlKCExKSxbZCxjXT1QLnVzZVN0YXRlKFtdKSxbcCxnXT1QLnVzZVN0YXRlKCIiKSxbQyx6XT1QLnVzZVN0YXRlKCIiKSxbVCxSXT1QLnVzZVN0YXRlKCIiKTtQLnVzZUVmZmVjdCgoKT0+e3QuaGFzX2tleSYmJCgpfSxbXSk7YXN5bmMgZnVuY3Rpb24gJCgpe3ooIuKApiIpO3RyeXtjb25zdCBEPWF3YWl0IFYuZ2V0KCIvYXBpL21vZGVscyIpO2MoRC5tb2RlbHMpLGcoRC5kZWZhdWx0X21vZGVsfHwiIikseihELm1vZGVscy5sZW5ndGg/YCR7RC5tb2RlbHMubGVuZ3RofSDZhdmI2K/ZitmEINmF2KrYp9itINmE2YXZgdiq2KfYrdmDYDoi2KfZhNmC2KfYptmF2Kkg2YHYp9i22YrYqSIpfWNhdGNoKEQpe3ooRC5tZXNzYWdlKX19YXN5bmMgZnVuY3Rpb24gXygpe0koITApLFMoIiIpLG0oIiIpO3RyeXtjb25zdCBEPXtuYW1lOnIscHJvdmlkZXI6aSxtb2RlbDp1fTtmLnRyaW0oKSYmKEQuYXBpX2tleT1mLnRyaW0oKSk7Y29uc3QgdWU9YXdhaXQgVi5wYXRjaCgiL2FwaS9tZSIsRCk7bih1ZS51c2VyKSxoKCIiKSxtKGAke2ooZSwia2V5U2F2ZWQiKX0g4oCUICR7dWUudXNlci5wcm92aWRlcn0ke3VlLnVzZXIubW9kZWw/IiDCtyAiK3VlLnVzZXIubW9kZWw6IiDCtyDYp9mB2KrYsdin2LbZiiJ9YCksUih1ZS53YXJuaW5nfHwiIiksdWUudXNlci5oYXNfa2V5JiYkKCl9Y2F0Y2goRCl7UyhELm1lc3NhZ2UpfWZpbmFsbHl7SSghMSl9fWFzeW5jIGZ1bmN0aW9uIFooKXttKCIiKSxTKCIiKTt0cnl7Y29uc3QgRD1hd2FpdCBWLnBvc3QoIi9hcGkvbWUvdGVzdC1rZXkiLHt9KTttKGDinJMgJHtELnByb3ZpZGVyfHxpfSDCtyAke0QubW9kZWx9IOKAlCAke0QucmVwbHl9YCl9Y2F0Y2goRCl7UyhELm1lc3NhZ2UpfX1yZXR1cm4gcy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InBhZ2UgbmFycm93IixjaGlsZHJlbjpbcy5qc3goImhlYWRlciIse2NsYXNzTmFtZToicGFnZS1oZWFkIixjaGlsZHJlbjpzLmpzeHMoImRpdiIse2NoaWxkcmVuOltzLmpzeCgiaDEiLHtjaGlsZHJlbjpqKGUsInNldHRpbmdzIil9KSxzLmpzeCgicCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOiLYqNmK2KfZhtin2KrZg9iMINmF2YHYqtin2K0g2KfZhNmG2YXZiNiw2KzYjCDZiNiu2LfYqtmDLiJ9KV19KX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCIsY2hpbGRyZW46W3MuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJuYW1lIikscy5qc3goImlucHV0Iix7dmFsdWU6cixvbkNoYW5nZTpEPT5sKEQudGFyZ2V0LnZhbHVlKX0pXX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJncmlkMiIsY2hpbGRyZW46W3MuanN4cygibGFiZWwiLHtjaGlsZHJlbjpbaihlLCJwcm92aWRlciIpLHMuanN4cygic2VsZWN0Iix7Y2xhc3NOYW1lOiJzZWxlY3QiLHZhbHVlOmksb25DaGFuZ2U6RD0+e28oRC50YXJnZXQudmFsdWUpLGEoIiIpLGMoW10pLHooIiIpfSxjaGlsZHJlbjpbcy5qc3goIm9wdGlvbiIse3ZhbHVlOiJnZW1pbmkiLGNoaWxkcmVuOiJHb29nbGUgR2VtaW5pIn0pLHMuanN4KCJvcHRpb24iLHt2YWx1ZToib3BlbmFpIixjaGlsZHJlbjoiT3BlbkFJIn0pLHMuanN4KCJvcHRpb24iLHt2YWx1ZToib3BlbnJvdXRlciIsY2hpbGRyZW46Ik9wZW5Sb3V0ZXIifSkscy5qc3goIm9wdGlvbiIse3ZhbHVlOiJncm9xIixjaGlsZHJlbjoiR3JvcSJ9KV19KV19KSxzLmpzeHMoImxhYmVsIix7Y2hpbGRyZW46W2ooZSwibW9kZWwiKSxzLmpzeHMoImRpdiIse2NsYXNzTmFtZToicm93IGdhcCIsY2hpbGRyZW46W3MuanN4cygic2VsZWN0Iix7Y2xhc3NOYW1lOiJzZWxlY3QgZ3JvdyIsdmFsdWU6dSxvbkNoYW5nZTpEPT5hKEQudGFyZ2V0LnZhbHVlKSxjaGlsZHJlbjpbcy5qc3goIm9wdGlvbiIse3ZhbHVlOiIiLGNoaWxkcmVuOnA/YNin2YHYqtix2KfYttmKIOKAlCAke3B9YDoi2KfZgdiq2LHYp9i22YoifSksZC5tYXAoRD0+cy5qc3goIm9wdGlvbiIse3ZhbHVlOkQuaWQsY2hpbGRyZW46RC5pZH0sRC5pZCkpLHUmJiFkLnNvbWUoRD0+RC5pZD09PXUpJiZzLmpzeCgib3B0aW9uIix7dmFsdWU6dSxjaGlsZHJlbjp1fSldfSkscy5qc3goImJ1dHRvbiIse3R5cGU6ImJ1dHRvbiIsY2xhc3NOYW1lOiJnaG9zdCBzbSIsb25DbGljazokLGRpc2FibGVkOiF0Lmhhc19rZXksY2hpbGRyZW46Itiq2K3Yr9mK2Ksg2KfZhNmC2KfYptmF2KkifSldfSldfSldfSkscy5qc3hzKCJzbWFsbCIse2NsYXNzTmFtZToibXV0ZWQiLGNoaWxkcmVuOlsi2KfZhNmF2YjYr9mK2YQg2YTYp9iy2YUg2YrZg9mI2YYg2YXYudix2ZHZgSDYstmKICIscHx8ImdlbWluaS00LW5lb24iLCIg2YXZhiDYutmK2LEg2YXYs9in2YHYp9iqLiDZhNmIINmF2LQg2YXYqtij2YPYryDYs9mK2Kgg2KfZhNiu2KfZhtipINi52YTZiSDCq9in2YHYqtix2KfYttmKwrsuIixDJiZzLmpzeHMocy5GcmFnbWVudCx7Y2hpbGRyZW46WyIg4oCUICIsQ119KV19KSxzLmpzeHMoImxhYmVsIix7Y2hpbGRyZW46W2ooZSwiYXBpS2V5Iikscy5qc3goImlucHV0Iix7dHlwZToicGFzc3dvcmQiLHZhbHVlOmYsb25DaGFuZ2U6RD0+aChELnRhcmdldC52YWx1ZSkscGxhY2Vob2xkZXI6dC5oYXNfa2V5PyLigKLigKLigKLigKLigKLigKLigKLigKIgKNmF2K3ZgdmI2LgpIjoi2KPZhNi12YIg2KfZhNmF2YHYqtin2K0g2YfZhtinIixhdXRvQ29tcGxldGU6Im9mZiJ9KV19KSxzLmpzeCgic21hbGwiLHtjbGFzc05hbWU6Im11dGVkIixjaGlsZHJlbjpqKGUsImtleUhpbnQiKX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJyb3cgZ2FwIixjaGlsZHJlbjpbcy5qc3goImJ1dHRvbiIse2NsYXNzTmFtZToicHJpbWFyeSIsb25DbGljazpfLGRpc2FibGVkOmssY2hpbGRyZW46az8i4oCmIjpqKGUsInNhdmUiKX0pLHMuanN4KCJidXR0b24iLHtjbGFzc05hbWU6Imdob3N0IixvbkNsaWNrOlosZGlzYWJsZWQ6IXQuaGFzX2tleSxjaGlsZHJlbjpqKGUsInRlc3RLZXkiKX0pXX0pLHYmJnMuanN4KCJkaXYiLHtjbGFzc05hbWU6Im9rIixjaGlsZHJlbjp2fSksVCYmcy5qc3goImRpdiIse2NsYXNzTmFtZToiYWxlcnQiLGNoaWxkcmVuOlR9KSx3JiZzLmpzeCgiZGl2Iix7Y2xhc3NOYW1lOiJhbGVydCIsY2hpbGRyZW46d30pXX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJwYW5lbCIsY2hpbGRyZW46W3MuanN4KCJoMyIse2NoaWxkcmVuOiLYp9mE2K3Ys9in2KgifSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6Imt2IixjaGlsZHJlbjpbcy5qc3goInNwYW4iLHtjaGlsZHJlbjpqKGUsInBsYW4iKX0pLHMuanN4KCJiIix7Y2hpbGRyZW46dC5wbGFufSldfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6Imt2IixjaGlsZHJlbjpbcy5qc3goInNwYW4iLHtjaGlsZHJlbjpqKGUsInJvbGUiKX0pLHMuanN4KCJiIix7Y2hpbGRyZW46dC5yb2xlfSldfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6Imt2IixjaGlsZHJlbjpbcy5qc3goInNwYW4iLHtjaGlsZHJlbjpqKGUsImVtYWlsIil9KSxzLmpzeCgiYiIse2NoaWxkcmVuOnQuZW1haWx9KV19KSxzLmpzeHMoImRpdiIse2NsYXNzTmFtZToia3YiLGNoaWxkcmVuOltzLmpzeCgic3BhbiIse2NoaWxkcmVuOiLYqtin2LHZitiuINin2YTYpdmG2LTYp9ihIn0pLHMuanN4KCJiIix7Y2hpbGRyZW46bmV3IERhdGUodC5jcmVhdGVkX2F0KS50b0xvY2FsZURhdGVTdHJpbmcoZT09PSJhciI/ImFyLUVHIjoiZW4tR0IiKX0pXX0pXX0pXX0pfWZ1bmN0aW9uIHFmKCl7Y29uc3RbZSx0XT1QLnVzZVN0YXRlKG51bGwpLFtuLHJdPVAudXNlU3RhdGUoITApLFtsLGldPVAudXNlU3RhdGUoImNoYXQiKSxbbyx1XT1QLnVzZVN0YXRlKEJmKCkpO1AudXNlRWZmZWN0KCgpPT57VmYobyl9LFtvXSksUC51c2VFZmZlY3QoKCk9PntpZighTmwoKSl7cighMSk7cmV0dXJufVYuZ2V0KCIvYXBpL21lIikudGhlbihoPT50KGgudXNlcikpLmNhdGNoKCgpPT5RaShudWxsKSkuZmluYWxseSgoKT0+cighMSkpfSxbXSk7ZnVuY3Rpb24gYSgpe1YucG9zdCgiL2FwaS9hdXRoL2xvZ291dCIpLmNhdGNoKCgpPT57fSksUWkobnVsbCksdChudWxsKX1pZihuKXJldHVybiBzLmpzeHMoImRpdiIse2NsYXNzTmFtZToiYm9vdCIsY2hpbGRyZW46W3MuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJsb2dvIixjaGlsZHJlbjpbIkRBUksiLHMuanN4KCJzcGFuIix7Y2hpbGRyZW46IkFJIn0pLCJQUk8iXX0pLHMuanN4KCJkaXYiLHtjbGFzc05hbWU6ImJvb3QtYmFyIixjaGlsZHJlbjpzLmpzeCgic3BhbiIse30pfSldfSk7aWYoIWUpcmV0dXJuIHMuanN4KEtmLHtsYW5nOm8sb25MYW5nOnUsb25BdXRoOmg9PnQoaCl9KTtjb25zdCBmPVt7aWQ6ImNoYXQiLGxhYmVsOmoobywiY2hhdCIpLGljb246IuKXiCJ9LHtpZDoic2VjdXJpdHkiLGxhYmVsOmoobywic2VjdXJpdHkiKSxpY29uOiLim6gifSx7aWQ6InByb2dyYW1taW5nIixsYWJlbDpqKG8sInByb2dyYW1taW5nIiksaWNvbjoi4oyYIn0se2lkOiJhZG1pbiIsbGFiZWw6aihvLCJhZG1pbiIpLGljb246IuKWpCIsYWRtaW46ITB9LHtpZDoic2V0dGluZ3MiLGxhYmVsOmoobywic2V0dGluZ3MiKSxpY29uOiLimpkifV07cmV0dXJuIHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJzaGVsbCIsY2hpbGRyZW46W3MuanN4cygiYXNpZGUiLHtjbGFzc05hbWU6InJhaWwiLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NsYXNzTmFtZToiYnJhbmQiLGNoaWxkcmVuOltzLmpzeCgic3BhbiIse2NsYXNzTmFtZToiZG90In0pLHMuanN4cygiZGl2Iix7Y2hpbGRyZW46W3MuanN4cygic3Ryb25nIix7Y2hpbGRyZW46WyJEQVJLIixzLmpzeCgic3BhbiIse2NoaWxkcmVuOiJBSSJ9KSwiUFJPIl19KSxzLmpzeCgic21hbGwiLHtjaGlsZHJlbjpqKG8sInRhZ2xpbmUiKX0pXX0pXX0pLHMuanN4KCJuYXYiLHtjaGlsZHJlbjpmLmZpbHRlcihoPT4haC5hZG1pbnx8ZS5yb2xlPT09ImFkbWluIikubWFwKGg9PnMuanN4cygiYnV0dG9uIix7Y2xhc3NOYW1lOmw9PT1oLmlkPyJuYXYtaXRlbSBhY3RpdmUiOiJuYXYtaXRlbSIsb25DbGljazooKT0+aShoLmlkKSxjaGlsZHJlbjpbcy5qc3goInNwYW4iLHtjbGFzc05hbWU6ImljbyIsY2hpbGRyZW46aC5pY29ufSksaC5sYWJlbF19LGguaWQpKX0pLHMuanN4cygiZGl2Iix7Y2xhc3NOYW1lOiJyYWlsLWZvb3QiLGNoaWxkcmVuOltzLmpzeHMoImRpdiIse2NsYXNzTmFtZToid2hvIixjaGlsZHJlbjpbcy5qc3goInNwYW4iLHtjbGFzc05hbWU6ImF2YXRhciIsY2hpbGRyZW46ZS5uYW1lLnNsaWNlKDAsMSkudG9VcHBlckNhc2UoKX0pLHMuanN4cygiZGl2Iix7Y2hpbGRyZW46W3MuanN4KCJzdHJvbmciLHtjaGlsZHJlbjplLm5hbWV9KSxzLmpzeCgic21hbGwiLHtjaGlsZHJlbjplLmVtYWlsfSldfSldfSkscy5qc3hzKCJkaXYiLHtjbGFzc05hbWU6InJvdyBnYXAiLGNoaWxkcmVuOltzLmpzeCgiYnV0dG9uIix7Y2xhc3NOYW1lOiJnaG9zdCBzbSIsb25DbGljazooKT0+dShvPT09ImFyIj8iZW4iOiJhciIpLGNoaWxkcmVuOm89PT0iYXIiPyJFTiI6Iti5In0pLHMuanN4KCJidXR0b24iLHtjbGFzc05hbWU6Imdob3N0IHNtIixvbkNsaWNrOmEsY2hpbGRyZW46aihvLCJzaWduT3V0Iil9KV19KV19KV19KSxzLmpzeHMoIm1haW4iLHtjbGFzc05hbWU6Im1haW4iLGNoaWxkcmVuOltsPT09ImNoYXQiJiZzLmpzeChHZix7bGFuZzpvLHVzZXI6ZX0pLGw9PT0ic2VjdXJpdHkiJiZzLmpzeChZZix7bGFuZzpvfSksbD09PSJwcm9ncmFtbWluZyImJnMuanN4KFhmLHtsYW5nOm99KSxsPT09ImFkbWluIiYmcy5qc3goWmYse2xhbmc6b30pLGw9PT0ic2V0dGluZ3MiJiZzLmpzeChKZix7bGFuZzpvLHVzZXI6ZSxvblVzZXI6aD0+dChoKX0pXX0pXX0pfXFsLmNyZWF0ZVJvb3QoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoInJvb3QiKSkucmVuZGVyKHMuanN4KFBjLlN0cmljdE1vZGUse2NoaWxkcmVuOnMuanN4KHFmLHt9KX0pKTsK" },
  "/assets/index-NrsRjkBH.css": { type: "text/css; charset=utf-8", b64: "OnJvb3R7Y29sb3Itc2NoZW1lOmRhcms7LS1iZzogIzA2MDcwOTstLWJnMjogIzBiMGQxMTstLXBhbmVsOiAjMGUxMDE1Oy0tcGFuZWwyOiAjMTIxNTFiOy0tbGluZTogIzFiMWYyNzstLWxpbmUyOiAjMjYyYjM1Oy0tdGV4dDogI2U5ZWNmMTstLW11dGVkOiAjOGI5MjllOy0tYWNjZW50OiAjZmYyZDU1Oy0tYWNjZW50MjogIzAwZTBmZjstLW9rOiAjMjhkMTdjOy0tcmFkaXVzOiAxNHB4Oy0tbW9ubzogdWktbW9ub3NwYWNlLCAiU0YgTW9ubyIsICJKZXRCcmFpbnMgTW9ubyIsIE1lbmxvLCBtb25vc3BhY2V9Kntib3gtc2l6aW5nOmJvcmRlci1ib3h9aHRtbCxib2R5LCNyb290e2hlaWdodDoxMDAlfWJvZHl7bWFyZ2luOjA7YmFja2dyb3VuZDpyYWRpYWwtZ3JhZGllbnQoMTIwMHB4IDYwMHB4IGF0IDgwJSAtMTAlLCNmZjJkNTUxNCx0cmFuc3BhcmVudCA2MCUpLHJhZGlhbC1ncmFkaWVudCg5MDBweCA1MDBweCBhdCAwJSAxMDAlLCMwMGUwZmYxMCx0cmFuc3BhcmVudCA2MCUpLHZhcigtLWJnKTtjb2xvcjp2YXIoLS10ZXh0KTtmb250LWZhbWlseTpTZWdvZSBVSSxUYWhvbWEsc3lzdGVtLXVpLC1hcHBsZS1zeXN0ZW0sc2Fucy1zZXJpZjtmb250LXNpemU6MTVweDtsaW5lLWhlaWdodDoxLjY1Oy13ZWJraXQtZm9udC1zbW9vdGhpbmc6YW50aWFsaWFzZWR9YnV0dG9uLGlucHV0LHNlbGVjdCx0ZXh0YXJlYXtmb250OmluaGVyaXQ7Y29sb3I6aW5oZXJpdH1he2NvbG9yOnZhcigtLWFjY2VudDIpfWgxe2ZvbnQtc2l6ZToyMnB4O21hcmdpbjowIDAgNHB4O2xldHRlci1zcGFjaW5nOi4ycHh9aDJ7Zm9udC1zaXplOjIwcHg7bWFyZ2luOjB9aDN7Zm9udC1zaXplOjE2cHg7bWFyZ2luOjAgMCAxMnB4fXB7bWFyZ2luOjB9Lm11dGVke2NvbG9yOnZhcigtLW11dGVkKX0uc21hbGx7Zm9udC1zaXplOjEzcHh9LnJvd3tkaXNwbGF5OmZsZXg7YWxpZ24taXRlbXM6Y2VudGVyfS5yb3cuYmV0d2VlbntqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2Vlbn0ucm93LmdhcHtnYXA6MTBweH0ucm93LndyYXB7ZmxleC13cmFwOndyYXB9Lmdyb3d7ZmxleDoxfS5zdGFja3tkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMHB4fS5ib290e2hlaWdodDoxMDAlO2Rpc3BsYXk6Z3JpZDtwbGFjZS1jb250ZW50OmNlbnRlcjtnYXA6MjBweDt0ZXh0LWFsaWduOmNlbnRlcn0uYm9vdC1iYXJ7d2lkdGg6MTgwcHg7aGVpZ2h0OjNweDtiYWNrZ3JvdW5kOnZhcigtLWxpbmUpO2JvcmRlci1yYWRpdXM6M3B4O292ZXJmbG93OmhpZGRlbjttYXJnaW46MCBhdXRvfS5ib290LWJhciBzcGFue2Rpc3BsYXk6YmxvY2s7aGVpZ2h0OjEwMCU7d2lkdGg6NDAlO2JhY2tncm91bmQ6dmFyKC0tYWNjZW50KTthbmltYXRpb246c2xpZGUgMS4xcyBpbmZpbml0ZSBlYXNlLWluLW91dH1Aa2V5ZnJhbWVzIHNsaWRlezAle3RyYW5zZm9ybTp0cmFuc2xhdGUoLTEwMCUpfXRve3RyYW5zZm9ybTp0cmFuc2xhdGUoMjUwJSl9fS5sb2dve2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtd2VpZ2h0OjcwMDtsZXR0ZXItc3BhY2luZzoxcHh9LmxvZ28gc3Bhbntjb2xvcjp2YXIoLS1hY2NlbnQpfS5sb2dvLmJpZ3tmb250LXNpemU6MzRweH0uYXV0aC13cmFwe21pbi1oZWlnaHQ6MTAwJTtkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjEuMWZyIC45ZnJ9LmF1dGgtc2lkZXtwYWRkaW5nOjU2cHg7ZGlzcGxheTpmbGV4O2ZsZXgtZGlyZWN0aW9uOmNvbHVtbjtqdXN0aWZ5LWNvbnRlbnQ6Y2VudGVyO2dhcDoxOHB4O2JvcmRlci1pbmxpbmUtZW5kOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwb3NpdGlvbjpyZWxhdGl2ZTtvdmVyZmxvdzpoaWRkZW59LmF1dGgtbGlzdHtsaXN0LXN0eWxlOm5vbmU7cGFkZGluZzowO21hcmdpbjoxMHB4IDAgMDtkaXNwbGF5OmdyaWQ7Z2FwOjEwcHg7Y29sb3I6dmFyKC0tbXV0ZWQpO2ZvbnQtc2l6ZToxNHB4fS5hdXRoLWxpc3QgbGk6YmVmb3Jle2NvbnRlbnQ6IuKWuCAiO2NvbG9yOnZhcigtLWFjY2VudCl9LnNjYW5saW5le3Bvc2l0aW9uOmFic29sdXRlO3RvcDowO3JpZ2h0OjA7Ym90dG9tOjA7bGVmdDowO2JhY2tncm91bmQ6cmVwZWF0aW5nLWxpbmVhci1ncmFkaWVudCgwZGVnLCNmZmZmZmYwNSAwIDFweCx0cmFuc3BhcmVudCAxcHggM3B4KTtwb2ludGVyLWV2ZW50czpub25lO29wYWNpdHk6LjV9LmF1dGgtY2FyZHtwYWRkaW5nOjU2cHggNDRweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxNHB4O2p1c3RpZnktY29udGVudDpjZW50ZXI7bWF4LXdpZHRoOjQ2MHB4O3dpZHRoOjEwMCU7bWFyZ2luOjAgYXV0b31sYWJlbHtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDo2cHg7Zm9udC1zaXplOjEzLjVweDtjb2xvcjp2YXIoLS1tdXRlZCl9aW5wdXQsc2VsZWN0LHRleHRhcmVhe2JhY2tncm91bmQ6IzBhMGMxMDtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUyKTtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGluZzoxMXB4IDEzcHg7Y29sb3I6dmFyKC0tdGV4dCk7b3V0bGluZTpub25lO3RyYW5zaXRpb246Ym9yZGVyLWNvbG9yIC4xNXMsYm94LXNoYWRvdyAuMTVzfWlucHV0OmZvY3VzLHNlbGVjdDpmb2N1cyx0ZXh0YXJlYTpmb2N1c3tib3JkZXItY29sb3I6dmFyKC0tYWNjZW50KTtib3gtc2hhZG93OjAgMCAwIDNweCAjZmYyZDU1MjJ9dGV4dGFyZWF7cmVzaXplOnZlcnRpY2FsfWJ1dHRvbntjdXJzb3I6cG9pbnRlcjtib3JkZXI6MDtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGluZzoxMXB4IDE4cHg7YmFja2dyb3VuZDp0cmFuc3BhcmVudH0ucHJpbWFyeXtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxODBkZWcsI2ZmM2I2MSwjZTAxZTQ1KTtjb2xvcjojZmZmO2ZvbnQtd2VpZ2h0OjcwMDtsZXR0ZXItc3BhY2luZzouMnB4O2JveC1zaGFkb3c6MCA4cHggMjRweCAtMTJweCAjZmYyZDU1fS5wcmltYXJ5OmhvdmVye2ZpbHRlcjpicmlnaHRuZXNzKDEuMDcpfS5wcmltYXJ5OmRpc2FibGVke29wYWNpdHk6LjU1O2N1cnNvcjpub3QtYWxsb3dlZH0ucHJpbWFyeS5zbXtwYWRkaW5nOjlweCAxMnB4O2ZvbnQtc2l6ZToxMy41cHh9LnByaW1hcnkuZnVsbHt3aWR0aDoxMDAlfS5naG9zdHtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUyKTtiYWNrZ3JvdW5kOiMwZDEwMTU7Y29sb3I6dmFyKC0tdGV4dCl9Lmdob3N0OmhvdmVye2JvcmRlci1jb2xvcjp2YXIoLS1hY2NlbnQpO2NvbG9yOiNmZmZ9Lmdob3N0LnNte3BhZGRpbmc6NnB4IDEwcHg7Zm9udC1zaXplOjEzcHh9Lmxpbmt7YmFja2dyb3VuZDpub25lO2NvbG9yOnZhcigtLWFjY2VudDIpO3BhZGRpbmc6MDt0ZXh0LWFsaWduOnN0YXJ0O2ZvbnQtc2l6ZToxMy41cHh9LmFsZXJ0e2JhY2tncm91bmQ6I2ZmMmQ1NTE1O2JvcmRlcjoxcHggc29saWQgI2ZmMmQ1NTQ0O2NvbG9yOiNmZjlkYjA7cGFkZGluZzoxMHB4IDEycHg7Ym9yZGVyLXJhZGl1czoxMHB4O2ZvbnQtc2l6ZToxMy41cHh9LmFsZXJ0LmlubGluZXttYXJnaW46MCAxNnB4IDhweH0ub2t7YmFja2dyb3VuZDojMjhkMTdjMTg7Ym9yZGVyOjFweCBzb2xpZCAjMjhkMTdjNDQ7Y29sb3I6IzdmZjBiNTtwYWRkaW5nOjEwcHggMTJweDtib3JkZXItcmFkaXVzOjEwcHg7Zm9udC1zaXplOjEzLjVweH0uc2hlbGx7ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczoyNjRweCAxZnI7aGVpZ2h0OjEwMCV9LnJhaWx7Ym9yZGVyLWlubGluZS1lbmQ6MXB4IHNvbGlkIHZhcigtLWxpbmUpO2JhY2tncm91bmQ6bGluZWFyLWdyYWRpZW50KDE4MGRlZywjMGEwYzEwLCMwNjA3MDkpO2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47cGFkZGluZzoxOHB4IDE0cHg7Z2FwOjE4cHh9LmJyYW5ke2Rpc3BsYXk6ZmxleDtnYXA6MTBweDthbGlnbi1pdGVtczpjZW50ZXI7cGFkZGluZzo0cHggNnB4IDEycHg7Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tbGluZSl9LmJyYW5kIC5kb3R7d2lkdGg6MTBweDtoZWlnaHQ6MTBweDtib3JkZXItcmFkaXVzOjUwJTtiYWNrZ3JvdW5kOnZhcigtLWFjY2VudCk7Ym94LXNoYWRvdzowIDAgMTRweCB2YXIoLS1hY2NlbnQpfS5icmFuZCBzdHJvbmd7Zm9udC1mYW1pbHk6dmFyKC0tbW9ubyk7Zm9udC1zaXplOjE1cHg7bGV0dGVyLXNwYWNpbmc6LjZweDtkaXNwbGF5OmJsb2NrfS5icmFuZCBzdHJvbmcgc3Bhbntjb2xvcjp2YXIoLS1hY2NlbnQpfS5icmFuZCBzbWFsbHtjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOjExcHh9bmF2e2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47Z2FwOjRweDtmbGV4OjF9Lm5hdi1pdGVte2Rpc3BsYXk6ZmxleDthbGlnbi1pdGVtczpjZW50ZXI7Z2FwOjEwcHg7cGFkZGluZzoxMXB4IDEycHg7Ym9yZGVyLXJhZGl1czoxMHB4O2NvbG9yOnZhcigtLW11dGVkKTt0ZXh0LWFsaWduOnN0YXJ0fS5uYXYtaXRlbSAuaWNve3dpZHRoOjE4cHg7dGV4dC1hbGlnbjpjZW50ZXI7Y29sb3I6dmFyKC0tbGluZTIpfS5uYXYtaXRlbTpob3ZlcntiYWNrZ3JvdW5kOiMxMDEzMWE7Y29sb3I6dmFyKC0tdGV4dCl9Lm5hdi1pdGVtLmFjdGl2ZXtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCg5MGRlZywjZmYyZDU1MTgsdHJhbnNwYXJlbnQpO2NvbG9yOiNmZmY7Ym94LXNoYWRvdzppbnNldCAycHggMCAwIHZhcigtLWFjY2VudCl9Lm5hdi1pdGVtLmFjdGl2ZSAuaWNve2NvbG9yOnZhcigtLWFjY2VudCl9LnJhaWwtZm9vdHtib3JkZXItdG9wOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwYWRkaW5nLXRvcDoxMnB4O2Rpc3BsYXk6Z3JpZDtnYXA6MTBweH0ud2hve2Rpc3BsYXk6ZmxleDtnYXA6MTBweDthbGlnbi1pdGVtczpjZW50ZXJ9LndobyBzbWFsbHtkaXNwbGF5OmJsb2NrO2NvbG9yOnZhcigtLW11dGVkKTtmb250LXNpemU6MTFweDttYXgtd2lkdGg6MTUwcHg7b3ZlcmZsb3c6aGlkZGVuO3RleHQtb3ZlcmZsb3c6ZWxsaXBzaXN9LmF2YXRhcnt3aWR0aDozNHB4O2hlaWdodDozNHB4O2JvcmRlci1yYWRpdXM6MTBweDtiYWNrZ3JvdW5kOiNmZjJkNTUyMjtib3JkZXI6MXB4IHNvbGlkICNmZjJkNTU0NDtkaXNwbGF5OmdyaWQ7cGxhY2UtaXRlbXM6Y2VudGVyO2ZvbnQtd2VpZ2h0OjcwMDtjb2xvcjojZmY3ZDk3fS5tYWlue292ZXJmbG93OmF1dG87bWluLXdpZHRoOjB9LnBhZ2V7cGFkZGluZzoyNnB4IDMwcHggNjBweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxOHB4O21heC13aWR0aDoxMDgwcHh9LnBhZ2UubmFycm93e21heC13aWR0aDo2MjBweH0ucGFnZS1oZWFke2Rpc3BsYXk6ZmxleDtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjthbGlnbi1pdGVtczpmbGV4LXN0YXJ0O2dhcDoxMnB4fS5wYW5lbHtiYWNrZ3JvdW5kOmxpbmVhci1ncmFkaWVudCgxODBkZWcsdmFyKC0tcGFuZWwpLCMwYTBjMTApO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Ym9yZGVyLXJhZGl1czp2YXIoLS1yYWRpdXMpO3BhZGRpbmc6MThweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMnB4fS50YWJze2Rpc3BsYXk6ZmxleDtnYXA6NnB4O2ZsZXgtd3JhcDp3cmFwfS50YWJ7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtiYWNrZ3JvdW5kOiMwYTBjMTA7Y29sb3I6dmFyKC0tbXV0ZWQpO3BhZGRpbmc6OXB4IDE2cHg7Ym9yZGVyLXJhZGl1czo5OTlweDtmb250LXNpemU6MTMuNXB4fS50YWIuYWN0aXZle2NvbG9yOiNmZmY7Ym9yZGVyLWNvbG9yOiNmZjJkNTU2NjtiYWNrZ3JvdW5kOiNmZjJkNTUxNH0uc2NvcGV7Ym9yZGVyOjFweCBkYXNoZWQgdmFyKC0tbGluZTIpO2JvcmRlci1yYWRpdXM6MTJweDtwYWRkaW5nOjEycHg7ZGlzcGxheTpncmlkO2dhcDoxMHB4fS5jaGVja3tmbGV4LWRpcmVjdGlvbjpyb3c7YWxpZ24taXRlbXM6ZmxleC1zdGFydDtnYXA6MTBweDtjb2xvcjp2YXIoLS10ZXh0KTtmb250LXNpemU6MTMuNXB4fS5jaGVjayBpbnB1dHt3aWR0aDoxOHB4O2hlaWdodDoxOHB4O2FjY2VudC1jb2xvcjp2YXIoLS1hY2NlbnQpO21hcmdpbi10b3A6M3B4fS5jb2RlLWlucHV0e2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxMi41cHg7ZGlyZWN0aW9uOmx0cjt0ZXh0LWFsaWduOmxlZnR9LnJlc3VsdHtnYXA6MTZweH0uc2NvcmUtbGluZXtkaXNwbGF5OmZsZXg7Z2FwOjE4cHg7YWxpZ24taXRlbXM6Y2VudGVyfS5zY29yZS1iYWRnZXtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6NDBweDtmb250LXdlaWdodDo3MDA7bGluZS1oZWlnaHQ6MX0uc2NvcmUtYmFkZ2Ugc21hbGx7Zm9udC1zaXplOjEzcHg7Y29sb3I6dmFyKC0tbXV0ZWQpO21hcmdpbi1pbmxpbmUtc3RhcnQ6NHB4fS5zZXYtcm93e2Rpc3BsYXk6ZmxleDtnYXA6NnB4O2ZsZXgtd3JhcDp3cmFwO21hcmdpbi10b3A6OHB4fS5zZXZ7Ym9yZGVyOjFweCBzb2xpZDtib3JkZXItcmFkaXVzOjk5OXB4O3BhZGRpbmc6MnB4IDEwcHg7Zm9udC1zaXplOjEycHg7d2hpdGUtc3BhY2U6bm93cmFwfS5maW5kaW5nc3tkaXNwbGF5OmdyaWQ7Z2FwOjEwcHh9LmZpbmRpbmd7YmFja2dyb3VuZDojMGEwYzEwO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Ym9yZGVyLWlubGluZS1zdGFydDozcHggc29saWQgdmFyKC0tYWNjZW50KTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzoxNHB4O2Rpc3BsYXk6Z3JpZDtnYXA6NnB4fS5maW5kaW5nIHB7Zm9udC1zaXplOjEzLjVweH0ucGF0aHtmb250LWZhbWlseTp2YXIoLS1tb25vKTtmb250LXNpemU6MTJweDtjb2xvcjp2YXIoLS1hY2NlbnQyKX0uZml4e2NvbG9yOiNiOWY1ZDN9cHJlLmNvZGV7YmFja2dyb3VuZDojMDcwODA5O2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7Ym9yZGVyLXJhZGl1czoxMHB4O3BhZGRpbmc6MTJweDtvdmVyZmxvdzphdXRvO2ZvbnQtZmFtaWx5OnZhcigtLW1vbm8pO2ZvbnQtc2l6ZToxMi41cHg7ZGlyZWN0aW9uOmx0cjt0ZXh0LWFsaWduOmxlZnQ7d2hpdGUtc3BhY2U6cHJlLXdyYXA7d29yZC1icmVhazpicmVhay13b3JkO3Bvc2l0aW9uOnJlbGF0aXZlfXByZS5yZXZpZXd7Ym9yZGVyLWNvbG9yOiMwMGUwZmYzM30uY29weXtwb3NpdGlvbjphYnNvbHV0ZTtpbnNldC1pbmxpbmUtZW5kOjhweDt0b3A6OHB4O2ZvbnQtc2l6ZToxMXB4O2NvbG9yOnZhcigtLW11dGVkKTtiYWNrZ3JvdW5kOiMwZTEwMTU7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwYWRkaW5nOjJweCA4cHg7Ym9yZGVyLXJhZGl1czo2cHh9LnRhYmxle3dpZHRoOjEwMCU7Ym9yZGVyLWNvbGxhcHNlOmNvbGxhcHNlO2ZvbnQtc2l6ZToxMy41cHh9LnRhYmxlIHRoe3RleHQtYWxpZ246c3RhcnQ7Y29sb3I6dmFyKC0tbXV0ZWQpO2ZvbnQtd2VpZ2h0OjYwMDtwYWRkaW5nOjhweCAxMHB4O2JvcmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWxpbmUpfS50YWJsZSB0ZHtwYWRkaW5nOjlweCAxMHB4O2JvcmRlci1ib3R0b206MXB4IHNvbGlkICMxNDE3MWR9LmVsbGlwc2lze21heC13aWR0aDozMjBweDtvdmVyZmxvdzpoaWRkZW47dGV4dC1vdmVyZmxvdzplbGxpcHNpczt3aGl0ZS1zcGFjZTpub3dyYXB9LmNhcmRze2Rpc3BsYXk6Z3JpZDtncmlkLXRlbXBsYXRlLWNvbHVtbnM6cmVwZWF0KGF1dG8tZml0LG1pbm1heCgxNDBweCwxZnIpKTtnYXA6MTBweH0uY2FyZHtiYWNrZ3JvdW5kOiMwYTBjMTA7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzoxNHB4fS5jYXJkIHNwYW57ZGlzcGxheTpibG9jaztjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOjEycHg7bWFyZ2luLWJvdHRvbTo0cHh9LmNhcmQgYntmb250LXNpemU6MjBweDtmb250LWZhbWlseTp2YXIoLS1tb25vKX0uZ3JpZDJ7ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnIgMWZyO2dhcDoxMnB4fS5rdntkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47cGFkZGluZzo4cHggMDtib3JkZXItYm90dG9tOjFweCBzb2xpZCAjMTQxNzFkO2ZvbnQtc2l6ZToxNHB4fS5rdiBzcGFue2NvbG9yOnZhcigtLW11dGVkKX0ubWFkZXtkaXNwbGF5OmZsZXg7anVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47YWxpZ24taXRlbXM6Y2VudGVyO2dhcDoxMHB4O2JhY2tncm91bmQ6IzBhMGMxMDtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUyKTtib3JkZXItcmFkaXVzOjEycHg7cGFkZGluZzoxMnB4fS5zZWxlY3R7YmFja2dyb3VuZDojMGEwYzEwfS5zZWxlY3Quc217cGFkZGluZzo1cHggOHB4O2ZvbnQtc2l6ZToxM3B4fS5jaGF0LWxheW91dHtkaXNwbGF5OmdyaWQ7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjI4MHB4IDFmcjtoZWlnaHQ6MTAwJX0uY29udi1saXN0e2JvcmRlci1pbmxpbmUtZW5kOjFweCBzb2xpZCB2YXIoLS1saW5lKTtwYWRkaW5nOjE2cHggMTJweDtkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDoxMHB4O21pbi1oZWlnaHQ6MH0uY29udi1zY3JvbGx7b3ZlcmZsb3c6YXV0bztkaXNwbGF5OmZsZXg7ZmxleC1kaXJlY3Rpb246Y29sdW1uO2dhcDo0cHh9LmNvbnZ7ZGlzcGxheTpmbGV4O2p1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuO2FsaWduLWl0ZW1zOmNlbnRlcjtnYXA6NnB4O3BhZGRpbmc6MTBweDtib3JkZXItcmFkaXVzOjEwcHg7Y3Vyc29yOnBvaW50ZXI7Ym9yZGVyOjFweCBzb2xpZCB0cmFuc3BhcmVudH0uY29udjpob3ZlcntiYWNrZ3JvdW5kOiMxMDEzMWF9LmNvbnYuYWN0aXZle2JhY2tncm91bmQ6I2ZmMmQ1NTEwO2JvcmRlci1jb2xvcjojZmYyZDU1MzN9LmNvbnYgc3Ryb25ne2Rpc3BsYXk6YmxvY2s7Zm9udC1zaXplOjEzLjVweDtmb250LXdlaWdodDo2MDA7bWF4LXdpZHRoOjE5MHB4O292ZXJmbG93OmhpZGRlbjt0ZXh0LW92ZXJmbG93OmVsbGlwc2lzO3doaXRlLXNwYWNlOm5vd3JhcH0uY29udiBzbWFsbHtjb2xvcjp2YXIoLS1tdXRlZCk7Zm9udC1zaXplOjExcHh9LmNvbnYgLnh7Y29sb3I6dmFyKC0tbXV0ZWQpO3BhZGRpbmc6MnB4IDZweH0uY29udiAueDpob3Zlcntjb2xvcjp2YXIoLS1hY2NlbnQpfS5jaGF0LW1haW57ZGlzcGxheTpncmlkO2dyaWQtdGVtcGxhdGUtcm93czphdXRvIDFmciBhdXRvO21pbi1oZWlnaHQ6MH0uY2hhdC1oZWFke2Rpc3BsYXk6ZmxleDtqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjthbGlnbi1pdGVtczpjZW50ZXI7cGFkZGluZzoxNHB4IDIwcHg7Ym9yZGVyLWJvdHRvbToxcHggc29saWQgdmFyKC0tbGluZSk7Z2FwOjEwcHh9LmNoYXQtaGVhZCBzbWFsbHtkaXNwbGF5OmJsb2NrO2ZvbnQtc2l6ZToxMS41cHh9Lm1lc3NhZ2Vze292ZXJmbG93OmF1dG87cGFkZGluZzoyMnB4O2Rpc3BsYXk6ZmxleDtmbGV4LWRpcmVjdGlvbjpjb2x1bW47Z2FwOjE0cHh9LmVtcHR5e21hcmdpbjphdXRvO3RleHQtYWxpZ246Y2VudGVyO2Rpc3BsYXk6Z3JpZDtnYXA6OHB4O29wYWNpdHk6Ljl9Lm1zZ3tkaXNwbGF5OmZsZXh9Lm1zZy51c2Vye2p1c3RpZnktY29udGVudDpmbGV4LXN0YXJ0fS5tc2cuYXNzaXN0YW50e2p1c3RpZnktY29udGVudDpmbGV4LWVuZH0uYnViYmxle21heC13aWR0aDo3NiU7cGFkZGluZzoxM3B4IDE2cHg7Ym9yZGVyLXJhZGl1czoxNnB4O2JhY2tncm91bmQ6dmFyKC0tcGFuZWwpO2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSl9Lm1zZy51c2VyIC5idWJibGV7YmFja2dyb3VuZDojMTIxNjFkO2JvcmRlci1jb2xvcjojMjAyNDJkO2JvcmRlci1zdGFydC1zdGFydC1yYWRpdXM6NnB4fS5tc2cuYXNzaXN0YW50IC5idWJibGV7YmFja2dyb3VuZDpsaW5lYXItZ3JhZGllbnQoMTgwZGVnLCMxYTBkMTMsIzEyMGEwZSk7Ym9yZGVyLWNvbG9yOiMzYTE2MjI7Ym9yZGVyLXN0YXJ0LWVuZC1yYWRpdXM6NnB4fS5idWJibGUgLnRleHR7d2hpdGUtc3BhY2U6cHJlLXdyYXA7Zm9udC1zaXplOjE0LjVweH0uYnViYmxlIC50ZXh0Ky50ZXh0e21hcmdpbi10b3A6OHB4fS50eXBpbmd7ZGlzcGxheTpmbGV4O2dhcDo1cHg7cGFkZGluZzoxNnB4fS50eXBpbmcgc3Bhbnt3aWR0aDo3cHg7aGVpZ2h0OjdweDtib3JkZXItcmFkaXVzOjUwJTtiYWNrZ3JvdW5kOnZhcigtLWFjY2VudCk7YW5pbWF0aW9uOmJsaW5rIDEuMnMgaW5maW5pdGV9LnR5cGluZyBzcGFuOm50aC1jaGlsZCgyKXthbmltYXRpb24tZGVsYXk6LjJzfS50eXBpbmcgc3BhbjpudGgtY2hpbGQoMyl7YW5pbWF0aW9uLWRlbGF5Oi40c31Aa2V5ZnJhbWVzIGJsaW5rezAlLDYwJSx0b3tvcGFjaXR5Oi4yNX0zMCV7b3BhY2l0eToxfX0uY29tcG9zZXJ7ZGlzcGxheTpmbGV4O2dhcDoxMHB4O2FsaWduLWl0ZW1zOmZsZXgtZW5kO3BhZGRpbmc6MTRweCAxOHB4IDIwcHg7Ym9yZGVyLXRvcDoxcHggc29saWQgdmFyKC0tbGluZSl9LmNvbXBvc2VyIHRleHRhcmVhe2ZsZXg6MTttYXgtaGVpZ2h0OjE2MHB4fS5hdHRhY2h7Y3Vyc29yOnBvaW50ZXI7cGFkZGluZzoxMXB4O2JvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZTIpO2JvcmRlci1yYWRpdXM6MTBweDtiYWNrZ3JvdW5kOiMwYTBjMTB9LmNoaXBze2Rpc3BsYXk6ZmxleDtnYXA6NnB4O3BhZGRpbmc6MCAxOHB4IDhweDtmbGV4LXdyYXA6d3JhcH0uY2hpcHtiYWNrZ3JvdW5kOiMwZTEwMTU7Ym9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lMik7Ym9yZGVyLXJhZGl1czo5OTlweDtwYWRkaW5nOjNweCAxMHB4O2ZvbnQtc2l6ZToxMnB4O2Rpc3BsYXk6ZmxleDtnYXA6NnB4O2FsaWduLWl0ZW1zOmNlbnRlcn0uY2hpcCBidXR0b257cGFkZGluZzowO2NvbG9yOnZhcigtLW11dGVkKX1AbWVkaWEgKG1heC13aWR0aDogOTAwcHgpey5zaGVsbHtncmlkLXRlbXBsYXRlLWNvbHVtbnM6MWZyO2dyaWQtdGVtcGxhdGUtcm93czphdXRvIDFmcn0ucmFpbHtmbGV4LWRpcmVjdGlvbjpyb3c7YWxpZ24taXRlbXM6Y2VudGVyO292ZXJmbG93LXg6YXV0bztwYWRkaW5nOjEwcHg7Z2FwOjEwcHg7Ym9yZGVyLWlubGluZS1lbmQ6MDtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1saW5lKX0uYnJhbmR7Ym9yZGVyOjA7cGFkZGluZzowfS5icmFuZCBzbWFsbHtkaXNwbGF5Om5vbmV9bmF2e2ZsZXgtZGlyZWN0aW9uOnJvdztmbGV4OjAgMCBhdXRvfS5uYXYtaXRlbXt3aGl0ZS1zcGFjZTpub3dyYXA7cGFkZGluZzo4cHggMTBweH0ucmFpbC1mb290e2JvcmRlcjowO3BhZGRpbmc6MDtkaXNwbGF5OmZsZXh9Lndob3tkaXNwbGF5Om5vbmV9LmNoYXQtbGF5b3V0e2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnI7Z3JpZC10ZW1wbGF0ZS1yb3dzOmF1dG8gMWZyfS5jb252LWxpc3R7Ym9yZGVyLWlubGluZS1lbmQ6MDtib3JkZXItYm90dG9tOjFweCBzb2xpZCB2YXIoLS1saW5lKTttYXgtaGVpZ2h0OjE2OHB4fS5jb252LXNjcm9sbHtmbGV4LWRpcmVjdGlvbjpyb3d9LmNvbnZ7bWluLXdpZHRoOjE4MHB4fS5hdXRoLXdyYXB7Z3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjFmcn0uYXV0aC1zaWRle2Rpc3BsYXk6bm9uZX0uYXV0aC1jYXJke3BhZGRpbmc6MzJweCAyMHB4fS5wYWdle3BhZGRpbmc6MThweCAxNnB4IDUwcHh9LmdyaWQye2dyaWQtdGVtcGxhdGUtY29sdW1uczoxZnJ9LmJ1YmJsZXttYXgtd2lkdGg6OTIlfX0uc2VhcmNoe2JhY2tncm91bmQ6IzBhMGMxMDtib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUyKTtib3JkZXItcmFkaXVzOjEwcHg7cGFkZGluZzo4cHggMTJweDtmb250LXNpemU6MTNweH0uY29udi1hY3Rpb25ze2Rpc3BsYXk6ZmxleDtnYXA6MnB4O29wYWNpdHk6LjY1fS5jb252OmhvdmVyIC5jb252LWFjdGlvbnN7b3BhY2l0eToxfS5jb252IGlucHV0e3dpZHRoOjEwMCU7cGFkZGluZzo0cHggOHB4O2ZvbnQtc2l6ZToxM3B4fQo=" },
  "/index.html": { type: "text/html; charset=utf-8", b64: "PCFkb2N0eXBlIGh0bWw+CjxodG1sIGxhbmc9ImFyIiBkaXI9InJ0bCI+CiAgPGhlYWQ+CiAgICA8bWV0YSBjaGFyc2V0PSJVVEYtOCIgLz4KICAgIDxtZXRhIG5hbWU9InZpZXdwb3J0IiBjb250ZW50PSJ3aWR0aD1kZXZpY2Utd2lkdGgsIGluaXRpYWwtc2NhbGU9MS4wLCB2aWV3cG9ydC1maXQ9Y292ZXIiIC8+CiAgICA8bWV0YSBuYW1lPSJ0aGVtZS1jb2xvciIgY29udGVudD0iIzA3MDgwYiIgLz4KICAgIDx0aXRsZT5EQVJLIEFJIFBSTzwvdGl0bGU+CiAgICA8bWV0YSBuYW1lPSJkZXNjcmlwdGlvbiIgY29udGVudD0iREFSSyBBSSBQUk8g4oCUINmF2YbYtdipINiw2YPYp9ihINin2LXYt9mG2KfYudmKINmI2YXYsdmD2LIg2KPZhdmGINiz2YrYqNix2KfZhtmKIiAvPgogICAgPHNjcmlwdCB0eXBlPSJtb2R1bGUiIGNyb3Nzb3JpZ2luIHNyYz0iLi9hc3NldHMvaW5kZXgtRDF5a1pSMGouanMiPjwvc2NyaXB0PgogICAgPGxpbmsgcmVsPSJzdHlsZXNoZWV0IiBjcm9zc29yaWdpbiBocmVmPSIuL2Fzc2V0cy9pbmRleC1OcnNSamtCSC5jc3MiPgogIDwvaGVhZD4KICA8Ym9keT4KICAgIDxkaXYgaWQ9InJvb3QiPjwvZGl2PgogIDwvYm9keT4KPC9odG1sPgo=" }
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
