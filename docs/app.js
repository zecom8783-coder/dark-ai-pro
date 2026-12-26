import { store, listModels, streamChat, scanFiles, buildReportHtml, escapeHtml, SEV_LABEL } from './core.js';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
const uid = (p = 'id') => `${p}_${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;

const state = {
  key: '', model: '', models: [], temperature: 0.6,
  convos: [], convo: null, messages: [], files: [], streaming: null, view: 'chat'
};

function toast(text, kind = 'info') {
  const el = $('#toast');
  el.textContent = text;
  el.className = `toast show ${kind}`;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.className = 'toast'; }, 4000);
}

function fmtTime(iso) {
  try {
    return new Date(iso).toLocaleString('ar-EG', { hour: '2-digit', minute: '2-digit', day: '2-digit', month: '2-digit' });
  } catch { return ''; }
}

async function loadConvos() {
  state.convos = await store.listConvos();
  renderConvoList();
}

function renderConvoList() {
  const q = ($('#search').value || '').trim().toLowerCase();
  const list = $('#convos');
  list.innerHTML = '';
  const items = state.convos.filter((c) => !q || (c.title || '').toLowerCase().includes(q));
  if (!items.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-small';
    empty.textContent = q ? 'لا نتائج' : 'لا محادثات بعد';
    list.appendChild(empty);
    return;
  }
  for (const convo of items) {
    const row = document.createElement('div');
    row.className = `convo${state.convo && state.convo.id === convo.id ? ' active' : ''}`;

    const title = document.createElement('button');
    title.className = 'convo-title';
    title.textContent = convo.title || 'محادثة';
    title.onclick = () => openConvo(convo.id);

    const actions = document.createElement('div');
    actions.className = 'convo-actions';

    const rename = document.createElement('button');
    rename.textContent = '✎';
    rename.title = 'إعادة تسمية';
    rename.onclick = async (e) => {
      e.stopPropagation();
      const next = prompt('اسم المحادثة', convo.title || '');
      if (!next) return;
      convo.title = next.slice(0, 120);
      convo.updatedAt = new Date().toISOString();
      await store.putConvo(convo);
      await loadConvos();
      if (state.convo && state.convo.id === convo.id) {
        state.convo = convo;
        $('#chat-title').textContent = convo.title;
      }
    };

    const del = document.createElement('button');
    del.textContent = '🗑';
    del.title = 'حذف';
    del.onclick = async (e) => {
      e.stopPropagation();
      if (!confirm(`حذف "${convo.title || 'محادثة'}"؟ لا يمكن الرجوع.`)) return;
      await store.deleteConvo(convo.id);
      if (state.convo && state.convo.id === convo.id) {
        state.convo = null;
        state.messages = [];
        renderMessages();
      }
      await loadConvos();
      toast('تم حذف المحادثة');
    };

    actions.append(rename, del);
    row.append(title, actions);
    list.appendChild(row);
  }
}

async function newConvo() {
  const convo = {
    id: uid('cnv'), title: 'محادثة جديدة',
    createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
    model: state.model || ''
  };
  await store.putConvo(convo);
  state.convo = convo;
  state.messages = [];
  await loadConvos();
  renderMessages();
  $('#chat-title').textContent = convo.title;
  switchView('chat');
  $('#input').focus();
}

async function openConvo(id) {
  const convo = await store.getConvo(id);
  if (!convo) return;
  state.convo = convo;
  state.messages = await store.messages(id);
  $('#chat-title').textContent = convo.title || 'محادثة';
  renderMessages();
  renderConvoList();
  switchView('chat');
}

function messageEl(msg) {
  const wrap = document.createElement('div');
  wrap.className = `msg ${msg.role}`;
  const bubble = document.createElement('div');
  bubble.className = 'bubble';
  bubble.textContent = msg.text || '';
  if (msg.files && msg.files.length) {
    const chips = document.createElement('div');
    chips.className = 'chips';
    for (const f of msg.files) {
      const chip = document.createElement('span');
      chip.className = 'chip';
      chip.textContent = f.name;
      chips.appendChild(chip);
    }
    bubble.appendChild(chips);
  }
  const meta = document.createElement('div');
  meta.className = 'msg-meta';
  meta.textContent = fmtTime(msg.createdAt);
  wrap.append(bubble, meta);
  return wrap;
}

function renderMessages() {
  const box = $('#messages');
  box.innerHTML = '';
  if (!state.messages.length) {
    const hint = document.createElement('div');
    hint.className = 'chat-empty';
    hint.innerHTML = state.key
      ? '<h2>ابدأ محادثة</h2><p>اكتب سؤالك بالعربية أو الإنجليزية. المحادثات تُحفظ في هذا الجهاز فقط.</p>'
      : '<h2>أضف مفتاحك أولًا</h2><p>البرنامج يعمل بمفتاح Gemini الخاص بك. افتح الإعدادات وأضف المفتاح، ثم ابدأ المحادثة.</p>';
    box.appendChild(hint);
  }
  for (const m of state.messages) box.appendChild(messageEl(m));
  box.scrollTop = box.scrollHeight;
}

async function sendMessage() {
  const input = $('#input');
  const text = input.value.trim();
  if (!text && !state.files.length) return;
  if (!state.key) { toast('أضف مفتاح Gemini من الإعدادات أولًا', 'error'); switchView('settings'); return; }
  if (!state.model) { toast('اختر نموذجًا من الإعدادات', 'error'); switchView('settings'); return; }
  if (!state.convo) await newConvo();

  const userMsg = {
    id: uid('msg'), convoId: state.convo.id, role: 'user',
    text, files: state.files.slice(), createdAt: new Date().toISOString()
  };
  await store.putMessage(userMsg);
  state.messages.push(userMsg);
  state.files = [];
  renderAttachments();
  input.value = '';
  input.style.height = 'auto';
  renderMessages();

  if ((state.convo.title || 'محادثة جديدة') === 'محادثة جديدة' && text) {
    state.convo.title = text.slice(0, 60);
    state.convo.updatedAt = new Date().toISOString();
    await store.putConvo(state.convo);
    $('#chat-title').textContent = state.convo.title;
    await loadConvos();
  }

  const assistant = {
    id: uid('msg'), convoId: state.convo.id, role: 'assistant', text: '',
    createdAt: new Date().toISOString()
  };
  state.messages.push(assistant);
  const el = messageEl(assistant);
  $('#messages').appendChild(el);
  const bubble = $('.bubble', el);
  bubble.textContent = '…';
  $('#messages').scrollTop = $('#messages').scrollHeight;

  const controller = new AbortController();
  state.streaming = controller;
  setSending(true);

  try {
    const full = await streamChat({
      key: state.key,
      model: state.model,
      system: 'أنت مساعد داخل تطبيق DARK AI PRO. أجب بنفس لغة المستخدم، بإيجاز ووضوح. لو طُلب كود فاكتبه كاملًا وقابلًا للتشغيل.',
      messages: state.messages.map((m) => ({ role: m.role, text: m.text, files: m.files })),
      temperature: Number(state.temperature) || 0.6,
      signal: controller.signal,
      onDelta: (chunk) => {
        assistant.text += chunk;
        bubble.textContent = assistant.text;
        $('#messages').scrollTop = $('#messages').scrollHeight;
      }
    });
    assistant.text = full || assistant.text;
    await store.putMessage(assistant);
    state.convo.updatedAt = new Date().toISOString();
    await store.putConvo(state.convo);
  } catch (err) {
    if (err.name === 'AbortError') {
      assistant.text += '\n\n[تم الإيقاف]';
    } else {
      assistant.text = `تعذّر إكمال الطلب: ${err.message}`;
      toast(err.message, 'error');
    }
    bubble.textContent = assistant.text;
    await store.putMessage(assistant);
  } finally {
    state.streaming = null;
    setSending(false);
    await loadConvos();
  }
}

function setSending(on) {
  $('#send').disabled = on;
  $('#stop').hidden = !on;
  $('#input').disabled = on;
}

async function readFile(file) {
  const isImage = /^image\//.test(file.type);
  if (isImage) {
    const buf = await file.arrayBuffer();
    const bytes = new Uint8Array(buf);
    let bin = '';
    for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
    return { name: file.name, mime: file.type, kind: 'image', data: btoa(bin) };
  }
  const text = await file.text();
  return { name: file.name, mime: file.type || 'text/plain', kind: 'text', text: text.slice(0, 200000) };
}

async function addFiles(fileList) {
  for (const file of Array.from(fileList)) {
    if (file.size > 8 * 1024 * 1024) { toast(`${file.name}: أكبر من 8 ميجابايت`, 'error'); continue; }
    if (/\.pdf$/i.test(file.name)) {
      toast('PDF: انسخ النص والصقه في المحادثة — استخراج PDF داخل المتصفح غير مضاف.', 'error');
      continue;
    }
    try {
      state.files.push(await readFile(file));
    } catch (err) {
      toast(`${file.name}: ${err.message}`, 'error');
    }
  }
  renderAttachments();
}

function renderAttachments() {
  const box = $('#attachments');
  box.innerHTML = '';
  state.files.forEach((f, i) => {
    const chip = document.createElement('span');
    chip.className = 'chip';
    chip.textContent = `${f.name} ✕`;
    chip.title = 'إزالة';
    chip.onclick = () => { state.files.splice(i, 1); renderAttachments(); };
    box.appendChild(chip);
  });
}

let lastScan = null;

async function runScan() {
  const pasted = $('#scan-code').value;
  const files = Array.from($('#scan-files').files || []);
  const targets = [];
  if (pasted.trim()) targets.push({ name: $('#scan-name').value.trim() || 'snippet.js', content: pasted });
  for (const f of files) targets.push({ name: f.name, content: await f.text() });
  if (!targets.length) { toast('الصق كودًا أو ارفع ملفات أولًا', 'error'); return; }
  const result = scanFiles(targets);
  lastScan = { result, meta: `${targets.length} ملف · ${targets.map((t) => t.name).join(', ').slice(0, 120)}` };
  renderFindings(result);
}

function renderFindings(result) {
  const box = $('#findings');
  box.innerHTML = '';
  const head = document.createElement('div');
  head.className = 'scan-head';
  const counts = Object.entries(result.counts).filter(([, v]) => v > 0).map(([k, v]) => `${SEV_LABEL[k]} ${v}`).join(' · ') || 'لا ملاحظات';
  head.innerHTML = `<b class="score">${result.score}</b><span>التقييم من 100 — ${counts}</span>`;
  box.appendChild(head);
  if (!result.findings.length) {
    const ok = document.createElement('p');
    ok.className = 'muted';
    ok.textContent = 'لم تُطابق أي قاعدة معروفة. هذا لا يعني أن الكود آمن.';
    box.appendChild(ok);
    return;
  }
  for (const f of result.findings) {
    const row = document.createElement('div');
    row.className = `finding sev-${f.severity}`;
    row.innerHTML = `<div class="f-head"><span class="sev">${SEV_LABEL[f.severity]}</span><b>${escapeHtml(f.title)}</b></div>
      <div class="muted">${escapeHtml(f.detail)}</div>
      <div class="fix">الإصلاح: ${escapeHtml(f.fix)}</div>
      <div class="loc">${escapeHtml(f.file)}${f.line ? ':' + f.line : ''}</div>`;
    box.appendChild(row);
  }
}

function openReport() {
  if (!lastScan) { toast('اعمل فحصًا أولًا', 'error'); return; }
  const html = buildReportHtml({ title: 'تقرير فحص أمني', meta: lastScan.meta, result: lastScan.result });
  const w = window.open('', '_blank');
  if (!w) { toast('المتصفح منع فتح نافذة التقرير', 'error'); return; }
  w.document.write(html);
  w.document.close();
  setTimeout(() => w.print(), 600);
}

async function loadSettings() {
  state.key = (await store.setting('key')) || '';
  state.model = (await store.setting('model')) || '';
  state.temperature = (await store.setting('temperature')) ?? 0.6;
  state.models = (await store.setting('models')) || [];
  $('#api-key').value = state.key;
  $('#temperature').value = state.temperature;
  renderModelSelect();
}

function renderModelSelect() {
  const sel = $('#model');
  sel.innerHTML = '';
  const options = state.models.length ? state.models : [{ id: state.model || '', label: state.model || 'لم يتم تحميل النماذج — اضغط تحقق' }];
  for (const m of options) {
    const opt = document.createElement('option');
    opt.value = m.id;
    opt.textContent = m.label || m.id;
    if (m.id === state.model) opt.selected = true;
    sel.appendChild(opt);
  }
}

async function saveSettings() {
  state.key = $('#api-key').value.trim();
  state.model = $('#model').value;
  state.temperature = Number($('#temperature').value) || 0.6;
  await store.setting('key', state.key);
  await store.setting('model', state.model);
  await store.setting('temperature', state.temperature);
  await store.setting('models', state.models);
  toast('تم الحفظ في هذا الجهاز');
  renderMessages();
}

async function testKey() {
  const key = $('#api-key').value.trim();
  if (!key) { toast('الصق المفتاح أولًا', 'error'); return; }
  toast('جاري التحقق من المفتاح…');
  try {
    const models = await listModels(key);
    if (!models.length) { toast('المفتاح يعمل لكن لا توجد نماذج متاحة', 'error'); return; }
    state.models = models;
    const preferred = models.find((m) => /flash/i.test(m.id)) || models[0];
    if (!models.some((m) => m.id === state.model)) state.model = preferred.id;
    renderModelSelect();
    await store.setting('models', models);
    toast(`المفتاح يعمل — ${models.length} نموذج متاح`, 'ok');
  } catch (err) {
    toast(`المفتاح غير صالح: ${err.message}`, 'error');
  }
}

async function exportData() {
  const convos = await store.listConvos();
  const data = { exportedAt: new Date().toISOString(), convos: [] };
  for (const c of convos) data.convos.push({ convo: c, messages: await store.messages(c.id) });
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `dark-ai-pro-backup-${new Date().toISOString().slice(0, 10)}.json`;
  a.click();
  URL.revokeObjectURL(a.href);
}

async function clearData() {
  if (!confirm('حذف كل المحادثات من هذا الجهاز؟ لا يمكن الرجوع.')) return;
  await store.clearAll();
  state.convos = [];
  state.messages = [];
  state.convo = null;
  await loadConvos();
  renderMessages();
  toast('تم حذف كل المحادثات');
}

function switchView(view) {
  state.view = view;
  $$('.view').forEach((el) => { el.hidden = el.dataset.view !== view; });
  $$('.nav button').forEach((b) => b.classList.toggle('active', b.dataset.go === view));
}

function wire() {
  $$('.nav button').forEach((b) => { b.onclick = () => switchView(b.dataset.go); });
  $('#new-chat').onclick = newConvo;
  $('#search').oninput = renderConvoList;
  $('#send').onclick = sendMessage;
  $('#stop').onclick = () => state.streaming && state.streaming.abort();
  $('#attach').onclick = () => $('#file-input').click();
  $('#file-input').onchange = (e) => { addFiles(e.target.files); e.target.value = ''; };

  const input = $('#input');
  input.addEventListener('input', () => {
    input.style.height = 'auto';
    input.style.height = `${Math.min(input.scrollHeight, 180)}px`;
  });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMessage(); }
  });

  $('#save-settings').onclick = saveSettings;
  $('#test-key').onclick = testKey;
  $('#export').onclick = exportData;
  $('#clear').onclick = clearData;

  $('#scan-run').onclick = runScan;
  $('#scan-report').onclick = openReport;
  $('#scan-clear').onclick = () => {
    $('#scan-code').value = '';
    $('#scan-files').value = '';
    $('#findings').innerHTML = '';
    lastScan = null;
  };
}

async function boot() {
  wire();
  await loadSettings();
  await loadConvos();
  renderMessages();
  switchView('chat');
  if (!state.key) setTimeout(() => toast('البرنامج يعمل بمفتاحك: أضفه من الإعدادات'), 800);
}

boot();
