/* 背稿小幫手：純前端，不連線到任何外部服務。
 * 資料以 AES-GCM 加密後存在 localStorage，金鑰由使用者密碼經 PBKDF2 推導，只留在記憶體。 */
'use strict';
(function () {
  const STORE_KEY = 'reciteHelper.vault.v1';
  const ITER = 600000;
  const $ = (id) => document.getElementById(id);
  const te = new TextEncoder();
  const td = new TextDecoder();

  const DEFAULT_SETTINGS = {
    voiceURI: '', rate: 1, pitch: 1, repeat: 1, gap: '0.3',
    fontSize: 20, splitMode: 'sentence',
    hideMode: 'none', hideRatio: 40, seed: 1, stepMode: false
  };
  const SAMPLE = '歡迎使用背稿小幫手。先到「編輯」把你的稿子貼上來，選取要特別記住的地方，按「標記重點」。\n' +
    '練習時可以==遮住重點==、隨機遮字，或用==逐句背誦==一句一句考自己。按下朗讀，頁面會用==瀏覽器內建的朗讀功能==念給你聽。\n' +
    '點一下灰色的格子就能看到答案。記住的句子會算進進度裡，加油！';

  // ---------- 小工具 ----------
  const b64 = {
    enc(buf) {
      const b = new Uint8Array(buf); let s = '';
      for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
      return btoa(s);
    },
    dec(str) {
      const s = atob(str); const b = new Uint8Array(s.length);
      for (let i = 0; i < s.length; i++) b[i] = s.charCodeAt(i);
      return b;
    }
  };
  function uid() {
    const a = crypto.getRandomValues(new Uint8Array(8));
    return Array.from(a, (x) => x.toString(16).padStart(2, '0')).join('');
  }
  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }
  let toastTimer = null;
  function toast(msg, ms) {
    const t = $('toast');
    t.textContent = msg; t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, ms || 2200);
  }

  // ---------- 加密 ----------
  async function deriveKey(pass, salt, iter) {
    const base = await crypto.subtle.importKey('raw', te.encode(pass.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function sealState(sess, obj) {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, sess.key, te.encode(JSON.stringify(obj)));
    return { v: 1, kdf: 'PBKDF2-SHA256', cipher: 'AES-256-GCM', iter: sess.iter, salt: b64.enc(sess.salt), iv: b64.enc(iv), ct: b64.enc(ct) };
  }
  async function openVault(key, vault) {
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64.dec(vault.iv) }, key, b64.dec(vault.ct));
    return JSON.parse(td.decode(pt));
  }
  function validVault(v) {
    return v && v.v === 1 && typeof v.salt === 'string' && typeof v.iv === 'string' && typeof v.ct === 'string' &&
      Number.isInteger(v.iter) && v.iter >= 100000 && v.iter <= 10000000;
  }
  function readVault() {
    try {
      const raw = localStorage.getItem(STORE_KEY);
      if (!raw) return null;
      const v = JSON.parse(raw);
      return validVault(v) ? v : null;
    } catch (e) { return null; }
  }

  // ---------- 狀態 ----------
  let session = null;   // { key, salt, iter }
  let state = null;     // 解密後的資料
  let tab = 'practice';
  let model = null;     // 目前稿子的斷句結果
  let curIdx = 0;       // 目前選到的句子
  let stepRevealed = false;
  let peek = false;

  function newScript(title, text) {
    return { id: uid(), title: title || '新稿子', text: text || '', mastered: {}, stepIdx: 0, updated: Date.now() };
  }
  function defaultState() {
    const s = newScript('範例稿子', SAMPLE);
    return { scripts: [s], currentId: s.id, settings: Object.assign({}, DEFAULT_SETTINGS) };
  }
  function normalizeState(st) {
    if (!st || typeof st !== 'object') st = {};
    if (!Array.isArray(st.scripts)) st.scripts = [];
    st.scripts = st.scripts.filter((s) => s && typeof s === 'object').map((s) => ({
      id: typeof s.id === 'string' ? s.id : uid(),
      title: typeof s.title === 'string' ? s.title : '未命名',
      text: typeof s.text === 'string' ? s.text : '',
      mastered: s.mastered && typeof s.mastered === 'object' ? s.mastered : {},
      stepIdx: Number.isInteger(s.stepIdx) ? s.stepIdx : 0,
      updated: Number(s.updated) || Date.now()
    }));
    if (!st.scripts.length) st.scripts.push(newScript());
    st.settings = Object.assign({}, DEFAULT_SETTINGS, st.settings || {});
    if (!st.scripts.some((s) => s.id === st.currentId)) st.currentId = st.scripts[0].id;
    return st;
  }
  const cur = () => state.scripts.find((s) => s.id === state.currentId);
  const S = () => state.settings;

  // ---------- 儲存 ----------
  let saveTimer = null;
  let saveChain = Promise.resolve();
  function setSaveState(msg) { const c = $('charCount'); if (c) c.dataset.save = msg; renderCharCount(); }
  function scheduleSave() {
    setSaveState('儲存中…');
    clearTimeout(saveTimer);
    saveTimer = setTimeout(saveNow, 500);
  }
  function saveNow() {
    clearTimeout(saveTimer); saveTimer = null;
    if (!session || !state) return saveChain;
    const sess = session; const snapshot = JSON.parse(JSON.stringify(state));
    saveChain = saveChain.then(async () => {
      try {
        const vault = await sealState(sess, snapshot);
        localStorage.setItem(STORE_KEY, JSON.stringify(vault));
        setSaveState('已加密儲存 ✓');
      } catch (e) {
        const full = e && (e.name === 'QuotaExceededError' || e.code === 22);
        setSaveState(full ? '儲存失敗：瀏覽器空間不足' : '儲存失敗');
        toast(full ? '儲存失敗：瀏覽器空間不足，請刪掉不用的稿子' : '儲存失敗，請再試一次', 4000);
      }
    });
    return saveChain;
  }
  window.addEventListener('pagehide', () => { if (saveTimer) saveNow(); });
  document.addEventListener('visibilitychange', () => { if (document.hidden && saveTimer) saveNow(); });

  // ---------- 解鎖畫面 ----------
  function showLock(msg) {
    const vault = readVault();
    const creating = !vault;
    $('lock').hidden = false; $('app').hidden = true;
    $('pass2').hidden = !creating;
    $('pass1').autocomplete = creating ? 'new-password' : 'current-password';
    $('unlockBtn').textContent = creating ? '設定密碼並開始' : '解鎖';
    $('lockLead').textContent = creating
      ? '第一次使用：請設定一組密碼。你的稿子會用它加密，只存在這台裝置上。'
      : '請輸入密碼解鎖你的稿子。';
    $('resetFold').hidden = creating;
    $('lockHint').textContent = msg || '';
    $('pass1').value = ''; $('pass2').value = '';
    setTimeout(() => $('pass1').focus(), 50);
  }

  async function onLockSubmit(ev) {
    ev.preventDefault();
    const p1 = $('pass1').value;
    const hint = $('lockHint');
    if (!window.crypto || !crypto.subtle) {
      hint.textContent = '這個瀏覽器不支援加密功能（需要 https 網址和新版瀏覽器）。';
      return;
    }
    const vault = readVault();
    const btn = $('unlockBtn');
    if (!vault) {
      if (p1.length < 6) { hint.textContent = '密碼至少要 6 個字，建議用一句好記的短句。'; return; }
      if (p1 !== $('pass2').value) { hint.textContent = '兩次輸入的密碼不一樣。'; return; }
      btn.disabled = true; hint.textContent = '正在建立加密金鑰…';
      try {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const key = await deriveKey(p1, salt, ITER);
        session = { key, salt, iter: ITER };
        state = defaultState();
        await saveNow();
        openApp();
      } catch (e) {
        hint.textContent = '建立失敗：' + (e && e.message ? e.message : e);
      } finally { btn.disabled = false; }
      return;
    }
    if (!p1) { hint.textContent = '請輸入密碼。'; return; }
    btn.disabled = true; hint.textContent = '解鎖中…';
    try {
      const salt = b64.dec(vault.salt);
      const key = await deriveKey(p1, salt, vault.iter);
      const data = await openVault(key, vault);
      session = { key, salt, iter: vault.iter };
      state = normalizeState(data);
      openApp();
    } catch (e) {
      hint.textContent = '密碼不對，請再試一次。';
      $('pass1').select();
    } finally { btn.disabled = false; }
  }

  function lockNow() {
    stopSpeech();
    if (saveTimer) saveNow();
    saveChain.then(() => {
      session = null; state = null; model = null;
      $('reader').textContent = ''; $('textInput').value = ''; $('titleInput').value = '';
      showLock('已上鎖。');
    });
  }

  function openApp() {
    $('lock').hidden = true; $('app').hidden = false;
    $('pass1').value = ''; $('pass2').value = '';
    $('lockHint').textContent = '';
    applySettingsUI();
    renderScriptSel();
    loadScript();
    switchTab(cur().text.trim() ? 'practice' : 'edit');
  }

  // ---------- 重點標記（==文字==） ----------
  // 解析原始文字，回傳逐字（以碼點為單位）的字元與是否為重點，以及原始索引 → 字元索引的對照。
  function parseMarks(raw) {
    const toks = [];
    for (let i = 0; i < raw.length - 1; i++) {
      if (raw[i] === '=' && raw[i + 1] === '=') { toks.push(i); i++; }
    }
    if (toks.length % 2) toks.pop();
    const tokSet = new Set(toks);
    const chars = []; const marks = []; const map = new Array(raw.length + 1);
    let inMark = false;
    for (let i = 0; i < raw.length;) {
      map[i] = chars.length;
      if (tokSet.has(i)) { map[i + 1] = chars.length; inMark = !inMark; i += 2; continue; }
      const cp = raw.codePointAt(i);
      const len = cp > 0xffff ? 2 : 1;
      if (len === 2) map[i + 1] = chars.length;
      chars.push(raw.slice(i, i + len)); marks.push(inMark);
      i += len;
    }
    map[raw.length] = chars.length;
    return { chars, marks, map };
  }
  // 把字元與重點旗標組回原始文字；同時回傳每個字元在新文字中的起點。
  function serializeMarks(chars, marks) {
    let out = ''; let open = false; const pos = [];
    for (let k = 0; k < chars.length; k++) {
      const m = marks[k] && chars[k] !== '\n';
      if (m && !open) { out += '=='; open = true; }
      if (!m && open) { out += '=='; open = false; }
      pos.push(out.length);
      out += chars[k];
    }
    if (open) out += '==';
    pos.push(out.length);
    return { text: out, pos };
  }
  function setMarks(on) {
    const ta = $('textInput');
    const raw = ta.value;
    const { chars, marks, map } = parseMarks(raw);
    let s = map[ta.selectionStart]; let e = map[ta.selectionEnd];
    if (s == null || e == null) return;
    if (s === e) {
      if (on) { toast('先在稿子裡選取要標記的文字'); return; }
      // 沒有選取時，取消游標所在的那段重點
      let k = Math.min(s, chars.length - 1);
      if (k >= 0 && !marks[k] && k > 0 && marks[k - 1]) k--;
      if (k < 0 || !marks[k]) { toast('游標不在重點裡；可先選取要取消的範圍'); return; }
      s = k; e = k + 1;
      while (s > 0 && marks[s - 1]) s--;
      while (e < chars.length && marks[e]) e++;
    }
    if (on) { // 去掉選取範圍頭尾的空白
      while (s < e && /\s/.test(chars[s])) s++;
      while (e > s && /\s/.test(chars[e - 1])) e--;
      if (s === e) { toast('選取的範圍只有空白'); return; }
    }
    for (let k = s; k < e; k++) marks[k] = on;
    const out = serializeMarks(chars, marks);
    ta.value = out.text;
    ta.focus();
    ta.setSelectionRange(out.pos[s], out.pos[e]);
    onTextChanged();
    toast(on ? '已標記重點' : '已取消標記', 1200);
  }

  // ---------- 斷句 ----------
  const END_SENT = /[。！？!?；;…]/;
  const END_CLAUSE = /[。！？!?；;…，,、：:]/;
  const CLOSERS = /[」』"'”’）)\]】》〉]/;
  const SKIP = /[\s\p{P}\p{S}]/u;
  const WORDCH = /[\p{L}\p{N}]/u;
  const LATIN = /[A-Za-z0-9\u00C0-\u024F]/;

  function buildModel(raw, splitMode) {
    const { chars, marks } = parseMarks(raw);
    const enders = splitMode === 'clause' ? END_CLAUSE : END_SENT;
    const paras = []; const sentences = [];
    let para = { sents: [] }; let sent = null;
    const endSent = () => {
      if (sent && sent.glyphs.some((g) => !/\s/.test(g))) {
        while (sent.glyphs.length && /\s/.test(sent.glyphs[sent.glyphs.length - 1])) { sent.glyphs.pop(); sent.marks.pop(); }
        sent.idx = sentences.length;
        sent.text = sent.glyphs.join('');
        sentences.push(sent); para.sents.push(sent);
      }
      sent = null;
    };
    for (let i = 0; i < chars.length; i++) {
      const g = chars[i];
      if (g === '\n') { endSent(); paras.push(para); para = { sents: [] }; continue; }
      if (!sent) { if (/\s/.test(g)) continue; sent = { glyphs: [], marks: [] }; }
      sent.glyphs.push(g); sent.marks.push(marks[i]);
      const next = chars[i + 1];
      const isEnd = enders.test(g) ||
        (g === '.' && (next == null || /\s/.test(next) || CLOSERS.test(next)));
      if (isEnd) {
        while (i + 1 < chars.length && (enders.test(chars[i + 1]) || chars[i + 1] === '.' || CLOSERS.test(chars[i + 1]))) {
          i++; sent.glyphs.push(chars[i]); sent.marks.push(marks[i]);
        }
        endSent();
      }
    }
    endSent(); paras.push(para);
    return { paras, sentences };
  }

  // 可重現的亂數（同一個 seed 每次遮的位置一樣）
  function hash32(str) {
    let h = 2166136261;
    for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 16777619); }
    h ^= h >>> 13; h = Math.imul(h, 0x5bd1e995); h ^= h >>> 15;
    return (h >>> 0) / 4294967296;
  }

  function hiddenFor(mode, s, k) {
    const g = s.glyphs[k];
    if (SKIP.test(g)) return false;
    switch (mode) {
      case 'all': return true;
      case 'marks': return s.marks[k];
      case 'random': return hash32(S().seed + '|' + s.text + '|' + k) < S().hideRatio / 100;
      case 'first': {
        let firstWord = -1;
        for (let j = 0; j < s.glyphs.length; j++) if (WORDCH.test(s.glyphs[j])) { firstWord = j; break; }
        if (k === firstWord) return false;
        if (LATIN.test(g)) return k > 0 && LATIN.test(s.glyphs[k - 1]); // 英文留每個字的首字母
        return true;
      }
      default: return false;
    }
  }

  // ---------- 練習畫面 ----------
  function renderReader() {
    if (!state) return;
    const sc = cur();
    model = buildModel(sc.text, S().splitMode);
    const reader = $('reader');
    reader.textContent = '';
    const n = model.sentences.length;
    const step = S().stepMode;
    $('stepBar').hidden = !step || !n;
    if (!n) {
      reader.append(el('p', 'empty', '這份稿子還是空的，先到「編輯」貼上內容吧。'));
      updateProgress(); updateStepButtons();
      return;
    }
    if (curIdx >= n) curIdx = n - 1;
    if (sc.stepIdx > n) sc.stepIdx = n;
    if (sc.stepIdx < 0) sc.stepIdx = 0;

    if (step && sc.stepIdx >= n) {
      const box = el('div', 'finish');
      box.append(el('p', null, '🎉 整份稿子都走過一遍了！'));
      const again = el('button', 'primary', '從頭再來一次');
      again.type = 'button';
      again.addEventListener('click', () => { sc.stepIdx = 0; stepRevealed = false; scheduleSave(); renderReader(); });
      box.append(again);
      reader.append(box);
    } else {
      for (const p of model.paras) {
        const pe = el('p', 'para');
        for (const s of p.sents) {
          if (step && s.idx > sc.stepIdx) break;
          pe.append(renderSentence(s, sc));
        }
        if (pe.childNodes.length) reader.append(pe);
        if (step && p.sents.length && p.sents[p.sents.length - 1].idx >= sc.stepIdx) break;
      }
      if (step) {
        const left = n - sc.stepIdx - 1;
        reader.append(el('p', 'remain', `第 ${sc.stepIdx + 1} / ${n} 句` + (left > 0 ? `，後面還有 ${left} 句` : '，這是最後一句')));
      }
    }
    updateProgress(); updateStepButtons();
    markSpeaking(speech.speakingIdx);
  }

  function renderSentence(s, sc) {
    const span = el('span', 'sent');
    span.dataset.idx = String(s.idx);
    if (sc.mastered[s.text]) span.classList.add('mastered');
    let mode = S().hideMode;
    if (S().stepMode) {
      if (s.idx < sc.stepIdx) { mode = 'none'; span.classList.add('done'); }
      else if (s.idx === sc.stepIdx) {
        span.classList.add('current');
        mode = stepRevealed ? 'none' : (mode === 'none' ? 'all' : mode);
      }
    } else if (s.idx === curIdx) span.classList.add('current');
    if (peek) mode = 'none';

    let group = null; let gHidden = null; let gMark = null;
    for (let k = 0; k < s.glyphs.length; k++) {
      const hid = mode !== 'none' && hiddenFor(mode, s, k);
      const mk = s.marks[k];
      if (!group || hid !== gHidden || mk !== gMark) {
        if (group) span.append(group);
        group = (hid || mk) ? el('span', (mk ? 'mk' : '') + (hid ? ' blank' : '')) : document.createTextNode('');
        if (hid) { group.setAttribute('role', 'button'); group.setAttribute('aria-label', '被遮住的文字，點一下顯示'); }
        gHidden = hid; gMark = mk;
      }
      if (group.nodeType === 3) group.data += s.glyphs[k];
      else group.textContent += s.glyphs[k];
    }
    if (group) span.append(group);
    return span;
  }

  function onReaderClick(ev) {
    const blank = ev.target.closest('.blank');
    if (blank) {
      blank.classList.remove('blank'); blank.classList.add('revealed');
      blank.removeAttribute('role'); blank.removeAttribute('aria-label');
      return;
    }
    const sp = ev.target.closest('.sent');
    if (!sp || S().stepMode) return;
    const sel = window.getSelection();
    if (sel && !sel.isCollapsed) return; // 正在選取文字時不切換句子
    curIdx = Number(sp.dataset.idx);
    document.querySelectorAll('#reader .sent.current').forEach((x) => x.classList.remove('current'));
    sp.classList.add('current');
  }

  function updateProgress() {
    const sc = cur();
    const n = model ? model.sentences.length : 0;
    const done = n ? model.sentences.filter((s) => sc.mastered[s.text]).length : 0;
    $('progBar').style.width = n ? (done / n * 100).toFixed(1) + '%' : '0';
    $('progText').textContent = n ? `已記住 ${done} / ${n} 句` : '';
    $('resetProgBtn').hidden = !done;
  }

  function updateStepButtons() {
    const sc = cur();
    const n = model ? model.sentences.length : 0;
    const atEnd = sc.stepIdx >= n;
    $('prevS').disabled = sc.stepIdx <= 0;
    $('nextS').disabled = atEnd;
    $('sayS').disabled = atEnd || !speech.ok;
    $('showS').hidden = stepRevealed || atEnd;
    $('okS').hidden = !stepRevealed || atEnd;
    $('againS').hidden = !stepRevealed || atEnd;
  }

  function stepGo(delta) {
    const sc = cur();
    const n = model.sentences.length;
    sc.stepIdx = Math.max(0, Math.min(n, sc.stepIdx + delta));
    stepRevealed = false;
    scheduleSave(); renderReader();
    const c = document.querySelector('#reader .sent.current') || document.querySelector('#reader .finish');
    if (c) c.scrollIntoView({ block: 'center', behavior: 'smooth' });
  }
  function stepJudge(ok) {
    const sc = cur();
    const s = model.sentences[sc.stepIdx];
    if (!s) return;
    if (ok) { sc.mastered[s.text] = true; stepGo(1); }
    else { delete sc.mastered[s.text]; stepRevealed = false; scheduleSave(); renderReader(); toast('再試一次，想不起來可以點格子偷看', 1800); }
  }

  // ---------- 朗讀（瀏覽器內建 speechSynthesis） ----------
  const speech = {
    ok: 'speechSynthesis' in window && 'SpeechSynthesisUtterance' in window,
    voices: [], queue: [], pos: 0, rep: 0, timer: null, utter: null,
    state: 'idle', speakingIdx: -1, token: 0
  };

  function langScore(v) {
    const l = (v.lang || '').replace('_', '-').toLowerCase();
    if (l === 'zh-tw' || l.startsWith('zh-hant') || l === 'cmn-hant-tw') return 4;
    if (l === 'zh-hk' || l === 'yue-hant-hk') return 3;
    if (l.startsWith('zh') || l.startsWith('cmn')) return 2;
    return 0;
  }
  // 聲音自然程度：Edge 的「Online (Natural)」、Apple 的「Premium/Enhanced」最自然，Google 線上語音次之
  function qualityScore(v) {
    const n = (v.name || '').toLowerCase();
    if (/natural|neural/.test(n)) return 3;
    if (/premium|enhanced|siri/.test(n)) return 2;
    if (/google/.test(n)) return 1;
    return 0;
  }
  const isOnlineVoice = (v) => !v.localService || /online|google/i.test(v.name || '');
  function loadVoices() {
    if (!speech.ok) return;
    const vs = speechSynthesis.getVoices().slice();
    vs.sort((a, b) => langScore(b) - langScore(a) || qualityScore(b) - qualityScore(a) || a.name.localeCompare(b.name));
    speech.voices = vs;
    const sel = $('voiceSel');
    sel.textContent = '';
    const best = vs[0];
    sel.append(new Option(best ? `自動（目前：${best.name}）` : '自動（系統預設）', ''));
    for (const v of vs) {
      const star = qualityScore(v) >= 2 ? '★ ' : '';
      sel.append(new Option(`${star}${v.name}（${v.lang}）`, v.voiceURI));
    }
    sel.value = state && vs.some((v) => v.voiceURI === S().voiceURI) ? S().voiceURI : '';
    renderVoiceHint();
  }
  function pickVoice() {
    if (!speech.voices.length) return null;
    const want = state && S().voiceURI;
    return (want && speech.voices.find((v) => v.voiceURI === want)) || speech.voices[0];
  }
  function renderVoiceHint() {
    const h = $('voiceHint');
    if (!h) return;
    const v = pickVoice();
    const zh = speech.voices.filter((x) => langScore(x) > 0);
    const bestZh = zh[0];
    let msg = '';
    if (!speech.voices.length) msg = '還沒讀到任何聲音，請稍等幾秒或重新整理頁面。';
    else if (!bestZh) msg = '這個瀏覽器沒有中文聲音。在 Windows 上建議改用 Microsoft Edge 開這個頁面。';
    else if (qualityScore(bestZh) >= 3) {
      msg = v && qualityScore(v) >= 3 ? `正在用自然語音「${v.name}」。` : `這個瀏覽器有自然語音，選標 ★ 的「${bestZh.name}」會比較自然。`;
    } else msg = '這個瀏覽器沒有提供自然語音，聽起來會比較機械。在 Windows 上用 Microsoft Edge 打開這個頁面，選「Microsoft HsiaoChen Online (Natural)」最自然。';
    if (v && isOnlineVoice(v)) msg += ' 這個聲音由瀏覽器連到 Microsoft 或 Google 的語音服務產生，朗讀的句子會傳給它們；想完全離線就選名稱沒有 Online、Google 的聲音。';
    h.textContent = msg;
  }

  function setSpeechButtons() {
    const active = speech.state !== 'idle';
    $('pauseBtn').disabled = !active;
    $('stopBtn').disabled = !active;
    $('pauseBtn').textContent = speech.state === 'paused' ? '▶ 繼續' : '⏸ 暫停';
    ['playAll', 'playFrom', 'playMarks', 'playSel', 'testVoice'].forEach((id) => { $(id).disabled = !speech.ok; });
  }

  function markSpeaking(idx) {
    document.querySelectorAll('#reader .sent.speaking').forEach((x) => x.classList.remove('speaking'));
    if (idx == null || idx < 0) return;
    const sp = document.querySelector(`#reader .sent[data-idx="${idx}"]`);
    if (sp) {
      sp.classList.add('speaking');
      const r = sp.getBoundingClientRect();
      if (r.top < 120 || r.bottom > window.innerHeight - 140) sp.scrollIntoView({ block: 'center', behavior: 'smooth' });
    }
  }

  function playQueue(items) {
    if (!speech.ok) { toast('這個瀏覽器不支援內建朗讀'); return; }
    items = items.filter((it) => it.text && /[\p{L}\p{N}]/u.test(it.text));
    if (!items.length) { toast('沒有可以朗讀的內容'); return; }
    stopSpeech();
    speech.queue = items; speech.pos = 0; speech.rep = 0;
    speech.state = 'playing';
    setSpeechButtons();
    speakCurrent();
  }

  function speakCurrent() {
    const token = ++speech.token;
    const item = speech.queue[speech.pos];
    if (!item) { finishSpeech(); return; }
    speech.speakingIdx = item.idx;
    markSpeaking(item.idx);
    const u = new SpeechSynthesisUtterance(speakable(item.text));
    const v = pickVoice();
    if (v) { u.voice = v; u.lang = v.lang; } else u.lang = 'zh-TW';
    u.rate = Number(S().rate) || 1;
    u.pitch = Number(S().pitch) || 1;
    u.onend = () => { if (token === speech.token) afterUtterance(item); };
    u.onerror = (e) => {
      if (token !== speech.token) return;
      if (e.error === 'interrupted' || e.error === 'canceled') return;
      afterUtterance(item);
    };
    speech.utter = u; // 保留參照，避免部分瀏覽器回收後不觸發 onend
    speechSynthesis.speak(u);
  }

  // 讓語音引擎念得順一點：去掉多餘空白和不必念的括號符號
  function speakable(t) {
    return t.replace(/[「」『』《》〈〉【】]/g, '').replace(/……|…/g, '，').replace(/\s+/g, ' ').trim();
  }

  function afterUtterance(item) {
    if (speech.state !== 'playing') return;
    speech.rep++;
    const reps = Number(S().repeat) || 1;
    let wait = 0;
    const g = S().gap;
    if (g === 'auto') wait = Math.min(15000, 800 + item.text.length * 260 / (Number(S().rate) || 1));
    else wait = (Number(g) || 0) * 1000;
    if (speech.rep < reps) {
      speech.timer = setTimeout(speakCurrent, Math.max(400, wait));
      return;
    }
    speech.rep = 0; speech.pos++;
    if (speech.pos >= speech.queue.length) { finishSpeech(); return; }
    speech.timer = setTimeout(speakCurrent, wait);
  }

  function finishSpeech() {
    speech.state = 'idle'; speech.speakingIdx = -1; speech.token++;
    clearTimeout(speech.timer);
    markSpeaking(-1); setSpeechButtons();
  }
  function stopSpeech() {
    speech.token++;
    clearTimeout(speech.timer);
    if (speech.ok) speechSynthesis.cancel();
    speech.state = 'idle'; speech.speakingIdx = -1; speech.queue = [];
    markSpeaking(-1); setSpeechButtons();
  }
  // 用「停止並記住位置」來實作暫停，各瀏覽器表現一致（Android Chrome 的 pause() 不可靠）
  function togglePause() {
    if (speech.state === 'playing') {
      speech.token++; clearTimeout(speech.timer);
      speechSynthesis.cancel();
      speech.state = 'paused'; speech.rep = 0;
    } else if (speech.state === 'paused') {
      speech.state = 'playing';
      speakCurrent();
    }
    setSpeechButtons();
  }

  function sentenceItems(from) {
    return model.sentences.slice(from).map((s) => ({ text: s.text, idx: s.idx }));
  }
  function markItems() {
    const items = [];
    for (const s of model.sentences) {
      let buf = '';
      for (let k = 0; k <= s.glyphs.length; k++) {
        if (k < s.glyphs.length && s.marks[k]) buf += s.glyphs[k];
        else if (buf) { items.push({ text: buf, idx: s.idx }); buf = ''; }
      }
    }
    return items;
  }
  function selectionText() {
    const sel = window.getSelection();
    if (!sel || sel.isCollapsed) return '';
    const reader = $('reader');
    if (!reader.contains(sel.anchorNode) || !reader.contains(sel.focusNode)) return '';
    return sel.toString().trim();
  }

  // ---------- 編輯 ----------
  function renderScriptSel() {
    const sel = $('scriptSel');
    sel.textContent = '';
    for (const s of state.scripts) sel.append(new Option(s.title.trim() || '未命名', s.id));
    sel.value = state.currentId;
  }
  function loadScript() {
    const sc = cur();
    $('titleInput').value = sc.title;
    $('textInput').value = sc.text;
    curIdx = 0; stepRevealed = false; peek = false;
    $('peekBtn').setAttribute('aria-pressed', 'false');
    renderCharCount();
    if (tab === 'practice') renderReader();
  }
  function renderCharCount() {
    const c = $('charCount');
    if (!c || !state) return;
    const n = Array.from(cur().text.replace(/==/g, '').replace(/\s/g, '')).length;
    c.textContent = ` 共 ${n} 字。` + (c.dataset.save ? ` ${c.dataset.save}` : '');
  }
  function onTextChanged() {
    const sc = cur();
    sc.text = $('textInput').value;
    sc.updated = Date.now();
    renderCharCount();
    scheduleSave();
  }

  function switchTab(name) {
    tab = name;
    document.querySelectorAll('.tabs button').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === name)));
    for (const t of ['edit', 'practice', 'settings']) $('tab-' + t).hidden = t !== name;
    if (name !== 'practice') stopSpeech();
    if (name === 'practice') renderReader();
    window.scrollTo(0, 0);
  }

  // ---------- 設定 ----------
  function applySettingsUI() {
    const st = S();
    $('hideMode').value = st.hideMode;
    $('hideRatio').value = st.hideRatio;
    $('ratioVal').textContent = st.hideRatio + '%';
    $('ratioWrap').hidden = st.hideMode !== 'random';
    $('reshuffleBtn').hidden = st.hideMode !== 'random';
    $('stepMode').checked = !!st.stepMode;
    $('rate').value = st.rate; $('rateVal').textContent = Number(st.rate).toFixed(1) + '×';
    $('pitch').value = st.pitch; $('pitchVal').textContent = Number(st.pitch).toFixed(1);
    $('repeat').value = String(st.repeat);
    $('gap').value = String(st.gap);
    $('fontSize').value = st.fontSize; $('fontVal').textContent = st.fontSize + 'px';
    $('splitMode').value = st.splitMode;
    document.documentElement.style.setProperty('--reader-size', st.fontSize + 'px');
    loadVoices();
    $('noSpeech').hidden = speech.ok;
    setSpeechButtons();
  }
  function setSetting(k, v, rerender) {
    S()[k] = v;
    applySettingsUI();
    scheduleSave();
    if (rerender && tab === 'practice') renderReader();
  }

  async function changePassword(ev) {
    ev.preventDefault();
    const a = $('newPass1').value; const b = $('newPass2').value;
    if (a.length < 6) { toast('新密碼至少要 6 個字'); return; }
    if (a !== b) { toast('兩次輸入的新密碼不一樣'); return; }
    toast('正在更換金鑰…', 5000);
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const key = await deriveKey(a, salt, ITER);
    await saveChain;
    session = { key, salt, iter: ITER };
    await saveNow();
    $('newPass1').value = ''; $('newPass2').value = '';
    $('passForm').closest('details').open = false;
    toast('密碼已更改，下次請用新密碼解鎖');
  }

  async function exportBackup() {
    await saveNow();
    const raw = localStorage.getItem(STORE_KEY);
    if (!raw) { toast('目前沒有資料可以匯出'); return; }
    const d = new Date();
    const name = `背稿備份-${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}.json`;
    const url = URL.createObjectURL(new Blob([raw], { type: 'application/json' }));
    const a = document.createElement('a');
    a.href = url; a.download = name;
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    toast('已匯出加密備份');
  }
  function importBackup(file) {
    if (!file) return;
    if (file.size > 5 * 1024 * 1024) { toast('檔案太大，不像是這個頁面的備份'); return; }
    const r = new FileReader();
    r.onload = () => {
      let v = null;
      try { v = JSON.parse(String(r.result)); } catch (e) { /* ignore */ }
      if (!validVault(v)) { toast('這不是背稿小幫手的備份檔'); return; }
      if (!confirm('匯入會取代這台裝置上目前的所有稿子，並請你用備份檔當時的密碼解鎖。確定要匯入嗎？')) return;
      stopSpeech();
      clearTimeout(saveTimer); saveTimer = null;
      saveChain.then(() => {
        localStorage.setItem(STORE_KEY, JSON.stringify(v));
        session = null; state = null; model = null;
        showLock('已匯入備份，請輸入備份的密碼解鎖。');
      });
    };
    r.readAsText(file);
  }
  function wipeAll(fromLock) {
    const msg = '確定要清除這台裝置上的所有稿子和設定嗎？這個動作無法復原。';
    if (!confirm(msg)) return;
    stopSpeech();
    clearTimeout(saveTimer); saveTimer = null;
    saveChain.then(() => {
      localStorage.removeItem(STORE_KEY);
      session = null; state = null; model = null;
      showLock(fromLock ? '資料已清除，請設定新密碼。' : '資料已清除。');
    });
  }

  // ---------- 事件 ----------
  function bind() {
    $('lockForm').addEventListener('submit', onLockSubmit);
    $('resetBtn').addEventListener('click', () => wipeAll(true));
    $('lockBtn').addEventListener('click', lockNow);
    document.querySelectorAll('.tabs button').forEach((b) => b.addEventListener('click', () => switchTab(b.dataset.tab)));

    $('scriptSel').addEventListener('change', (e) => {
      stopSpeech();
      state.currentId = e.target.value; scheduleSave(); loadScript();
    });
    $('newBtn').addEventListener('click', () => {
      const s = newScript('新稿子 ' + (state.scripts.length + 1));
      state.scripts.push(s); state.currentId = s.id;
      renderScriptSel(); loadScript(); scheduleSave(); switchTab('edit');
      $('textInput').focus();
    });
    $('titleInput').addEventListener('input', (e) => {
      cur().title = e.target.value; cur().updated = Date.now();
      const opt = $('scriptSel').selectedOptions[0];
      if (opt) opt.textContent = e.target.value.trim() || '未命名';
      scheduleSave();
    });
    $('textInput').addEventListener('input', onTextChanged);
    // 按鈕按下時不讓文字框失去選取範圍（桌機）
    ['markBtn', 'unmarkBtn'].forEach((id) => $(id).addEventListener('mousedown', (e) => e.preventDefault()));
    $('markBtn').addEventListener('click', () => setMarks(true));
    $('unmarkBtn').addEventListener('click', () => setMarks(false));
    $('clearMarksBtn').addEventListener('click', () => {
      const ta = $('textInput');
      if (!/==/.test(ta.value)) { toast('目前沒有標記'); return; }
      if (!confirm('要清除這份稿子裡的全部重點標記嗎？')) return;
      const { chars, marks } = parseMarks(ta.value);
      ta.value = serializeMarks(chars, marks.map(() => false)).text;
      onTextChanged();
    });
    $('deleteBtn').addEventListener('click', () => {
      const sc = cur();
      if (!confirm(`確定要刪除「${sc.title || '未命名'}」嗎？無法復原。`)) return;
      state.scripts = state.scripts.filter((s) => s.id !== sc.id);
      if (!state.scripts.length) state.scripts.push(newScript());
      state.currentId = state.scripts[0].id;
      renderScriptSel(); loadScript(); scheduleSave();
      toast('已刪除');
    });

    $('hideMode').addEventListener('change', (e) => setSetting('hideMode', e.target.value, true));
    $('hideRatio').addEventListener('input', (e) => setSetting('hideRatio', Number(e.target.value), true));
    $('reshuffleBtn').addEventListener('click', () => setSetting('seed', (S().seed || 1) + 1, true));
    $('stepMode').addEventListener('change', (e) => { stepRevealed = false; stopSpeech(); setSetting('stepMode', e.target.checked, true); });
    $('peekBtn').addEventListener('click', () => {
      peek = !peek;
      $('peekBtn').setAttribute('aria-pressed', String(peek));
      renderReader();
    });
    $('resetProgBtn').addEventListener('click', () => {
      if (!confirm('要清除這份稿子的背誦進度嗎？')) return;
      const sc = cur(); sc.mastered = {}; sc.stepIdx = 0; stepRevealed = false;
      scheduleSave(); renderReader();
    });
    $('reader').addEventListener('click', onReaderClick);

    $('prevS').addEventListener('click', () => stepGo(-1));
    $('nextS').addEventListener('click', () => stepGo(1));
    $('showS').addEventListener('click', () => { stepRevealed = true; renderReader(); });
    $('okS').addEventListener('click', () => stepJudge(true));
    $('againS').addEventListener('click', () => stepJudge(false));
    $('sayS').addEventListener('click', () => {
      const s = model && model.sentences[cur().stepIdx];
      if (s) playQueue([{ text: s.text, idx: s.idx }]);
    });

    $('playAll').addEventListener('click', () => { if (model) playQueue(sentenceItems(0)); });
    $('playFrom').addEventListener('click', () => {
      if (!model) return;
      playQueue(sentenceItems(S().stepMode ? cur().stepIdx : curIdx));
    });
    $('playMarks').addEventListener('click', () => {
      if (!model) return;
      const items = markItems();
      if (!items.length) { toast('這份稿子還沒有標記重點'); return; }
      playQueue(items);
    });
    // 先記下選取內容（手機上按按鈕可能清掉選取）
    let lastSel = '';
    document.addEventListener('selectionchange', () => { const t = selectionText(); if (t) lastSel = t; });
    $('playSel').addEventListener('pointerdown', () => { const t = selectionText(); if (t) lastSel = t; });
    $('playSel').addEventListener('click', () => {
      const t = selectionText() || lastSel;
      if (!t) { toast('先在稿子上選取（反白）要朗讀的文字'); return; }
      lastSel = '';
      playQueue([{ text: t, idx: -1 }]);
    });
    $('reader').addEventListener('pointerdown', () => { if (!selectionText()) lastSel = ''; });
    $('pauseBtn').addEventListener('click', togglePause);
    $('stopBtn').addEventListener('click', stopSpeech);

    $('voiceSel').addEventListener('change', (e) => { setSetting('voiceURI', e.target.value); renderVoiceHint(); });
    $('testVoice').addEventListener('click', () => playQueue([{ text: '你好，這是朗讀的試聽。今天也一起把稿子背熟吧。', idx: -1 }]));
    $('rate').addEventListener('input', (e) => setSetting('rate', Number(e.target.value)));
    $('pitch').addEventListener('input', (e) => setSetting('pitch', Number(e.target.value)));
    $('repeat').addEventListener('change', (e) => setSetting('repeat', Number(e.target.value)));
    $('gap').addEventListener('change', (e) => setSetting('gap', e.target.value));
    $('fontSize').addEventListener('input', (e) => setSetting('fontSize', Number(e.target.value)));
    $('splitMode').addEventListener('change', (e) => { curIdx = 0; setSetting('splitMode', e.target.value, true); });
    $('passForm').addEventListener('submit', (e) => { changePassword(e).catch(() => toast('更改失敗，請再試一次')); });
    $('exportBtn').addEventListener('click', exportBackup);
    $('importBtn').addEventListener('click', () => $('importFile').click());
    $('importFile').addEventListener('change', (e) => { importBackup(e.target.files[0]); e.target.value = ''; });
    $('wipeBtn').addEventListener('click', () => wipeAll(false));

    if (speech.ok) {
      loadVoices();
      if (typeof speechSynthesis.addEventListener === 'function') speechSynthesis.addEventListener('voiceschanged', loadVoices);
      else speechSynthesis.onvoiceschanged = loadVoices;
    }
  }

  // 供測試使用的純函式
  window.__recite = { parseMarks, serializeMarks, buildModel };

  bind();
  showLock();
})();
