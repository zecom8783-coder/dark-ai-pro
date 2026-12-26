// DARK AI PRO - standalone core: local storage, Gemini client, code scanner, report.
// No server, no account. Everything lives in this browser.

/* ------------------------------------------------------------------ storage */

const DB_NAME = 'darkai-pro-static';
const DB_VERSION = 1;
let dbPromise = null;

function openDb() {
  if (dbPromise) return dbPromise;
  dbPromise = new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains('convos')) {
        const s = db.createObjectStore('convos', { keyPath: 'id' });
        s.createIndex('updatedAt', 'updatedAt');
      }
      if (!db.objectStoreNames.contains('msgs')) {
        const s = db.createObjectStore('msgs', { keyPath: 'id' });
        s.createIndex('convoId', 'convoId');
      }
      if (!db.objectStoreNames.contains('settings')) {
        db.createObjectStore('settings', { keyPath: 'k' });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
  return dbPromise;
}

async function tx(store, mode, fn) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const t = db.transaction(store, mode);
    const s = t.objectStore(store);
    let out;
    try {
      out = fn(s);
    } catch (e) {
      reject(e);
      return;
    }
    t.oncomplete = () => resolve(out && out.result !== undefined ? out.result : out);
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error);
  });
}

const store = {
  async setting(key, value) {
    if (value === undefined) {
      const row = await tx('settings', 'readonly', (s) => s.get(key));
      return row ? row.v : null;
    }
    await tx('settings', 'readwrite', (s) => s.put({ k: key, v: value }));
    return value;
  },
  async listConvos() {
    const rows = await tx('convos', 'readonly', (s) => s.getAll());
    return (rows || []).sort((a, b) => (b.updatedAt || '').localeCompare(a.updatedAt || ''));
  },
  async getConvo(id) {
    return tx('convos', 'readonly', (s) => s.get(id));
  },
  async putConvo(convo) {
    await tx('convos', 'readwrite', (s) => s.put(convo));
    return convo;
  },
  async deleteConvo(id) {
    await tx('convos', 'readwrite', (s) => s.delete(id));
    const msgs = await store.messages(id);
    await tx('msgs', 'readwrite', (s) => {
      for (const m of msgs) s.delete(m.id);
    });
  },
  async messages(convoId) {
    const db = await openDb();
    return new Promise((resolve, reject) => {
      const t = db.transaction('msgs', 'readonly');
      const idx = t.objectStore('msgs').index('convoId');
      const req = idx.getAll(convoId);
      req.onsuccess = () => resolve((req.result || []).sort((a, b) => (a.createdAt || '').localeCompare(b.createdAt || '')));
      req.onerror = () => reject(req.error);
    });
  },
  async putMessage(msg) {
    await tx('msgs', 'readwrite', (s) => s.put(msg));
    return msg;
  },
  async clearAll() {
    await tx('convos', 'readwrite', (s) => s.clear());
    await tx('msgs', 'readwrite', (s) => s.clear());
  }
};

/* ------------------------------------------------------------------ gemini */

const GEMINI = 'https://generativelanguage.googleapis.com/v1beta';

export async function listModels(key) {
  const res = await fetch(`${GEMINI}/models?key=${encodeURIComponent(key)}`);
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body?.error?.message || `HTTP ${res.status}`);
  const models = (body.models || [])
    .filter((m) => (m.supportedGenerationMethods || []).includes('generateContent'))
    .map((m) => ({ id: String(m.name || '').replace(/^models\//, ''), label: m.displayName || m.name }));
  return models.sort((a, b) => a.id.localeCompare(b.id));
}

function toGeminiContents(messages) {
  const out = [];
  for (const m of messages) {
    const role = m.role === 'assistant' ? 'model' : 'user';
    const parts = [];
    if (m.text) parts.push({ text: m.text });
    for (const f of m.files || []) {
      if (f.kind === 'image') parts.push({ inline_data: { mime_type: f.mime, data: f.data } });
      else if (f.text) parts.push({ text: `\n\n[ملف: ${f.name}]\n${f.text}` });
    }
    if (!parts.length) continue;
    out.push({ role, parts });
  }
  return out;
}

// Streams a reply. onDelta gets text chunks; resolves with the full text.
export async function streamChat({ key, model, messages, system, temperature = 0.6, onDelta, signal }) {
  const url = `${GEMINI}/models/${encodeURIComponent(model)}:streamGenerateContent?alt=sse&key=${encodeURIComponent(key)}`;
  const body = {
    contents: toGeminiContents(messages),
    generationConfig: { temperature, maxOutputTokens: 4096 }
  };
  if (system) body.systemInstruction = { parts: [{ text: system }] };

  const res = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
    signal
  });
  if (!res.ok || !res.body) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err?.error?.message || `HTTP ${res.status}`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let full = '';
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let cut;
    while ((cut = buffer.indexOf('\n')) >= 0) {
      const line = buffer.slice(0, cut).trim();
      buffer = buffer.slice(cut + 1);
      if (!line.startsWith('data:')) continue;
      const payload = line.slice(5).trim();
      if (!payload || payload === '[DONE]') continue;
      let json;
      try {
        json = JSON.parse(payload);
      } catch {
        continue;
      }
      const parts = json?.candidates?.[0]?.content?.parts || [];
      for (const p of parts) {
        if (p.text) {
          full += p.text;
          if (onDelta) onDelta(p.text);
        }
      }
      const blocked = json?.promptFeedback?.blockReason;
      if (blocked) throw new Error(`تم حجب الطلب: ${blocked}`);
    }
  }
  return full;
}

/* ------------------------------------------------------------------ scanner */

const LANGS = {
  js: ['js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs'],
  py: ['py'],
  java: ['java', 'kt'],
  cpp: ['c', 'cc', 'cpp', 'h', 'hpp'],
  php: ['php'],
  sql: ['sql']
};

export function langOf(name) {
  const ext = String(name || '').toLowerCase().split('.').pop();
  for (const [lang, exts] of Object.entries(LANGS)) if (exts.includes(ext)) return lang;
  return null;
}

export const RULES = [
  { id: 'js-eval', langs: ['js'], severity: 'high', re: /\beval\s*\(/g, title: 'استخدام eval', detail: 'تنفيذ نص ككود يفتح باب تنفيذ أوامر عن بعد إذا وصل النص من المستخدم.', fix: 'استبدل eval بمحلل JSON أو خريطة دوال مسموحة.' },
  { id: 'js-innerhtml', langs: ['js'], severity: 'medium', re: /\.innerHTML\s*=/g, title: 'إسناد إلى innerHTML', detail: 'إدراج HTML غير موثوق يسبب XSS.', fix: 'استخدم textContent أو DOMPurify قبل الإدراج.' },
  { id: 'js-child-process', langs: ['js'], severity: 'high', re: /\b(?:exec|execSync|spawnSync)\s*\(/g, title: 'تنفيذ أوامر نظام', detail: 'تمرير مدخلات المستخدم إلى exec يسبب Command Injection.', fix: 'استخدم execFile بقائمة وسائط ثابتة، ولا تمرّر نص المستخدم إلى الصدفة.' },
  { id: 'js-sql-concat', langs: ['js'], severity: 'high', re: /(?:query|execute)\s*\(\s*[`'"][^`'"]*(?:\+|\$\{)/g, title: 'استعلام SQL مبني بالدمج', detail: 'دمج مدخلات في نص الاستعلام يسبب SQL Injection.', fix: 'استخدم استعلامات مُعاملة (placeholders).' },
  { id: 'js-jwt-none', langs: ['js'], severity: 'high', re: /algorithms?\s*:\s*\[\s*['"]none['"]/gi, title: 'خوارزمية JWT = none', detail: 'السماح بخوارزمية none يلغي التوقيع.', fix: 'اقصر الخوارزميات على HS256/RS256 فقط.' },
  { id: 'js-disable-tls', langs: ['js'], severity: 'high', re: /rejectUnauthorized\s*:\s*false/g, title: 'تعطيل التحقق من شهادة TLS', detail: 'يقبل شهادات مزوّرة ويفتح باب هجوم الوسيط.', fix: 'أزل rejectUnauthorized:false.' },
  { id: 'js-cors-all', langs: ['js'], severity: 'medium', re: /origin\s*:\s*['"]\*['"]/g, title: 'CORS مفتوح للجميع', detail: 'أي موقع يستطيع استدعاء الواجهة البرمجية.', fix: 'استخدم قائمة أصول محددة.' },
  { id: 'js-localstorage-token', langs: ['js'], severity: 'low', re: /localStorage\.setItem\(\s*['"][^'"]*(?:token|jwt|auth)/gi, title: 'تخزين توكن في localStorage', detail: 'أي XSS يستطيع قراءته.', fix: 'استخدم كوكي HttpOnly + SameSite.' },
  { id: 'hash-weak', langs: ['js', 'py', 'java', 'php'], severity: 'medium', re: /\b(?:md5|sha1)\b\s*\(/gi, title: 'دالة تجزئة ضعيفة (MD5/SHA1)', detail: 'غير صالحة لكلمات المرور أو التوقيعات.', fix: 'استخدم bcrypt/argon2 لكلمات المرور و SHA-256+ للتوقيع.' },
  { id: 'py-eval', langs: ['py'], severity: 'high', re: /\b(?:eval|exec)\s*\(/g, title: 'eval/exec في بايثون', detail: 'تنفيذ كود من نص، خطير مع أي مدخل خارجي.', fix: 'استخدم ast.literal_eval أو منطقًا صريحًا.' },
  { id: 'py-pickle', langs: ['py'], severity: 'high', re: /\bpickle\.loads?\s*\(/g, title: 'تحميل pickle غير موثوق', detail: 'pickle ينفّذ كودًا عند التحميل.', fix: 'استخدم JSON أو تنسيقًا آمنًا.' },
  { id: 'py-os-system', langs: ['py'], severity: 'high', re: /\bos\.(?:system|popen)\s*\(/g, title: 'تنفيذ أوامر عبر os.system', detail: 'قابل لـCommand Injection.', fix: 'استخدم subprocess.run بقائمة وسائط و shell=False.' },
  { id: 'py-subprocess-shell', langs: ['py'], severity: 'high', re: /subprocess\.\w+\([^)]*shell\s*=\s*True/g, title: 'subprocess مع shell=True', detail: 'تمرير نص المستخدم إلى الصدفة.', fix: 'استخدم shell=False وقائمة وسائط.' },
  { id: 'py-sql-fstring', langs: ['py'], severity: 'high', re: /(?:execute|executemany)\s*\(\s*f?["'][^"']*(?:\{|\+)/g, title: 'SQL مبني بـf-string', detail: 'SQL Injection مباشر.', fix: 'استخدم معاملات الاستعلام.' },
  { id: 'py-debug', langs: ['py'], severity: 'medium', re: /\bdebug\s*=\s*True\b/g, title: 'وضع التصحيح مفعّل', detail: 'يفتح تعرّضًا لتنفيذ كود وتسريب تفاصيل.', fix: 'اجعل debug=False في الإنتاج.' },
  { id: 'py-yaml-load', langs: ['py'], severity: 'medium', re: /yaml\.load\s*\((?![^)]*Loader)/g, title: 'yaml.load بدون Loader آمن', detail: 'يمكن أن ينفّذ كائنات.', fix: 'استخدم yaml.safe_load.' },
  { id: 'java-sql-concat', langs: ['java'], severity: 'high', re: /createStatement\s*\(\s*\)|executeQuery\s*\(\s*"[^"]*"\s*\+/g, title: 'Statement مع دمج نص', detail: 'SQL Injection.', fix: 'استخدم PreparedStatement مع ?.' },
  { id: 'java-random', langs: ['java'], severity: 'low', re: /new\s+Random\s*\(/g, title: 'Random غير آمن للتشفير', detail: 'قابل للتنبؤ.', fix: 'استخدم SecureRandom.' },
  { id: 'java-runtime-exec', langs: ['java'], severity: 'high', re: /Runtime\.getRuntime\(\)\.exec\s*\(/g, title: 'Runtime.exec', detail: 'تنفيذ أوامر نظام قابل للحقن.', fix: 'استخدم ProcessBuilder بقائمة وسائط ثابتة.' },
  { id: 'cpp-gets', langs: ['cpp'], severity: 'high', re: /\bgets\s*\(/g, title: 'استخدام gets()', detail: 'تجاوز مخزن مؤكد (buffer overflow).', fix: 'استخدم fgets أو std::getline بحدود واضحة.' },
  { id: 'cpp-strcpy', langs: ['cpp'], severity: 'medium', re: /\bstrcpy\s*\(/g, title: 'strcpy بدون حدود', detail: 'قد يسبب تجاوز مخزن.', fix: 'استخدم strncpy أو std::string.' },
  { id: 'cpp-sprintf', langs: ['cpp'], severity: 'medium', re: /\bsprintf\s*\(/g, title: 'sprintf بدون حدود', detail: 'قد يسبب تجاوز مخزن.', fix: 'استخدم snprintf بحجم محدد.' },
  { id: 'cpp-system', langs: ['cpp'], severity: 'high', re: /\bsystem\s*\(/g, title: 'system() لتنفيذ أوامر', detail: 'Command Injection.', fix: 'استخدم execve بقائمة وسائط ثابتة.' },
  { id: 'php-exec', langs: ['php'], severity: 'high', re: /\b(?:eval|system|shell_exec|passthru)\s*\(/g, title: 'تنفيذ كود/أوامر في PHP', detail: 'خطر تنفيذ عن بعد.', fix: 'تجنّب هذه الدوال في مسارات الإدخال.' },
  { id: 'sql-grant-all', langs: ['sql'], severity: 'medium', re: /GRANT\s+ALL\s+PRIVILEGES/gi, title: 'منح كل الصلاحيات', detail: 'مبدأ أقل صلاحية مكسور.', fix: 'امنح الصلاحيات اللازمة فقط.' },
  { id: 'sql-drop', langs: ['sql'], severity: 'low', re: /\bDROP\s+TABLE\b/gi, title: 'أمر DROP TABLE', detail: 'حذف كامل للبيانات إن نُفّذ بالخطأ.', fix: 'راجع السكربت قبل التشغيل.' }
];

export const SECRETS = [
  { id: 'secret-aws', severity: 'critical', re: /AKIA[0-9A-Z]{16}/g, title: 'مفتاح AWS ظاهر في الكود' },
  { id: 'secret-google', severity: 'critical', re: /AIza[0-9A-Za-z\-_]{35}/g, title: 'مفتاح Google API ظاهر في الكود' },
  { id: 'secret-openai', severity: 'critical', re: /sk-[A-Za-z0-9]{20,}/g, title: 'مفتاح OpenAI/Groq ظاهر في الكود' },
  { id: 'secret-private-key', severity: 'critical', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, title: 'مفتاح خاص مضمّن' },
  { id: 'secret-github', severity: 'critical', re: /gh[pousr]_[A-Za-z0-9]{30,}/g, title: 'توكن GitHub ظاهر' },
  { id: 'secret-slack', severity: 'critical', re: /xox[baprs]-[A-Za-z0-9-]{10,}/g, title: 'توكن Slack ظاهر' },
  { id: 'secret-jwt', severity: 'high', re: /eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/g, title: 'JWT مضمّن في الكود' },
  { id: 'secret-generic', severity: 'high', re: /(?:api[_-]?key|apikey|secret|password|passwd|token)\s*[:=]\s*['"][^'"\s]{12,}['"]/gi, title: 'قيمة سرية مكتوبة في الكود' }
];

const SEV_LABEL = { critical: 'حرج', high: 'عالي', medium: 'متوسط', low: 'منخفض', info: 'معلومة' };
const SEV_WEIGHT = { critical: 25, high: 12, medium: 5, low: 2, info: 0 };
export { SEV_LABEL, SEV_WEIGHT };

function lineAt(text, index) {
  return String(text).slice(0, index).split('\n').length;
}

export function scanFiles(files) {
  const findings = [];
  for (const file of files) {
    const lang = langOf(file.name);
    const text = String(file.content || '');
    if (!text) continue;
    for (const rule of RULES) {
      if (!rule.langs.includes(lang)) continue;
      rule.re.lastIndex = 0;
      let m;
      let hits = 0;
      while ((m = rule.re.exec(text)) && hits < 5) {
        hits += 1;
        findings.push({
          id: rule.id,
          severity: rule.severity,
          title: rule.title,
          detail: rule.detail,
          fix: rule.fix,
          file: file.name,
          line: lineAt(text, m.index)
        });
      }
    }
    for (const secret of SECRETS) {
      secret.re.lastIndex = 0;
      let m;
      while ((m = secret.re.exec(text))) {
        findings.push({
          id: secret.id,
          severity: secret.severity,
          title: secret.title,
          detail: 'أسرار مكتوبة داخل الكود تنتقل مع أي نسخة من الملف أو المستودع.',
          fix: 'انقل القيمة إلى متغير بيئة، وبدّل المفتاح الحالي لأنه أصبح مكشوفًا.',
          file: file.name,
          line: lineAt(text, m.index)
        });
      }
    }
  }
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let penalty = 0;
  for (const f of findings) {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
    penalty += SEV_WEIGHT[f.severity] || 0;
  }
  const score = Math.max(0, Math.min(100, 100 - penalty));
  return { findings, counts, score, files: files.length, created_at: new Date().toISOString() };
}

/* ------------------------------------------------------------------ report */

export function buildReportHtml({ title, meta, result }) {
  const rows = result.findings
    .map((f) => `
      <tr>
        <td class="sev sev-${f.severity}">${SEV_LABEL[f.severity] || f.severity}</td>
        <td><b>${escapeHtml(f.title)}</b><div class="muted">${escapeHtml(f.detail)}</div>
          <div class="fix">الإصلاح: ${escapeHtml(f.fix)}</div>
          ${f.file ? `<div class="loc">${escapeHtml(f.file)}${f.line ? ':' + f.line : ''}</div>` : ''}
        </td>
      </tr>`)
    .join('');
  const counts = Object.entries(result.counts)
    .filter(([, v]) => v > 0)
    .map(([k, v]) => `${SEV_LABEL[k]} ${v}`)
    .join(' · ') || 'لا ملاحظات';
  return `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>${escapeHtml(title)}</title>
<style>
  body{font-family:"Segoe UI",Tahoma,sans-serif;background:#fff;color:#111;margin:32px;line-height:1.7}
  header{background:#0b0d11;color:#fff;padding:18px 22px;border-radius:10px}
  header h1{margin:0;font-size:20px;color:#ff2d55;letter-spacing:.5px}
  header p{margin:4px 0 0;color:#c9ccd1;font-size:13px}
  .score{display:flex;justify-content:space-between;align-items:center;background:#f4f5f7;border-radius:10px;padding:14px 18px;margin:18px 0}
  .score b{font-size:30px}
  table{width:100%;border-collapse:collapse;font-size:13px}
  td{border-bottom:1px solid #e3e5e8;padding:10px 8px;vertical-align:top}
  .sev{white-space:nowrap;font-weight:700}
  .sev-critical{color:#c1121f}.sev-high{color:#d9480f}.sev-medium{color:#b8860b}.sev-low{color:#1f6feb}
  .muted{color:#444;font-size:12px}.fix{color:#0b5d2a;font-size:12px}.loc{color:#1f6feb;font-size:11px;direction:ltr;text-align:left}
  footer{margin-top:24px;color:#777;font-size:11px}
  @media print{ body{margin:12mm} header{-webkit-print-color-adjust:exact;print-color-adjust:exact} }
</style></head><body>
<header><h1>DARK AI PRO</h1><p>تقرير فحص أمني — نسخة المتصفح (بدون خادم)</p></header>
<div class="score"><div><div class="muted">${escapeHtml(meta)}</div><div>${counts}</div></div><b>${result.score}</b></div>
<table>${rows || '<tr><td class="muted">لا ملاحظات.</td></tr>'}</table>
<footer>فحص سلبي بدون استغلال ثغرات، على ملفات يملكها المستخدم. النتائج استرشادية ولا تغني عن مراجعة بشرية. التاريخ: ${new Date(result.created_at).toISOString().slice(0, 16).replace('T', ' ')} UTC</footer>
</body></html>`;
}

export function escapeHtml(s) {
  return String(s == null ? '' : s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export { store };
