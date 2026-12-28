// syncroh web UI: keyboard, command palette, confirm dialogs and live refresh. The daemon
// renders every page; this file only moves the selection, opens dialogs, and swaps the
// page's [data-block] parts when the daemon reports a change. It never builds HTML from
// strings, so page text cannot become markup here.
(() => {
  'use strict';
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const app = $('.app');
  if (!app) return; // the signed-out and refusal pages have no shell
  const joining = app.dataset.page === 'join';
  const GO = { o: '/', f: '/folders', d: '/devices', p: '/proposals', c: '/conflicts', t: '/trash', s: '/cluster' };
  const ACTION_KEYS = 'sixrodwauc';
  let offline = false;
  let dataAt = Number(app.dataset.at) * 1000 || Date.now();
  const clockSkew = Date.now() - dataAt;

  const el = (tag, attrs = {}, ...children) => {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs)) {
      if (key === 'class') node.className = value; else node.setAttribute(key, value);
    }
    node.append(...children);
    return node;
  };

  // ----- Toasts -----
  function toast(text) {
    if (!text) return;
    const box = $('.toasts');
    const item = el('div', { class: 'toast' }, text);
    box.append(item);
    setTimeout(() => item.remove(), 4000);
  }

  // ----- Selection and key bar -----
  const page = () => $('main');
  const rows = () => $$('[data-row]', page());
  const selected = () => $('[data-row].sel', page());

  function keyItems(spec) {
    return (spec || '').split('|').filter(Boolean).map(part => {
      const cut = part.indexOf(' ');
      if (cut < 0 || part.length > 28) return el('span', {}, part);
      return el('span', { class: 'k' }, el('kbd', {}, part.slice(0, cut)), part.slice(cut + 1));
    });
  }

  function select(row, focus) {
    for (const r of rows()) {
      r.classList.toggle('sel', r === row);
      r.tabIndex = r === row ? 0 : -1;
    }
    if (row && focus) row.focus({ preventScroll: false });
    const spec = [row && row.dataset.keys, page().dataset.keys].filter(Boolean).join('|');
    $('.keys .ctx').replaceChildren(...keyItems(spec));
  }

  function move(step) {
    const list = rows();
    if (!list.length) return;
    const at = list.indexOf(selected());
    const next = list[Math.max(0, Math.min(list.length - 1, at < 0 ? 0 : at + step))];
    select(next, true);
    next.scrollIntoView({ block: 'nearest' });
  }

  function initialSelection() {
    const target = location.hash && document.getElementById(location.hash.slice(1));
    const row = target && target.matches('[data-row]') ? target : rows()[0];
    rowKeys(row);
  }

  function rowKeys(row) {
    select(row, false);
    $('.keys .glob').replaceChildren(...keyItems(page().dataset.glob));
  }

  // While a dialog is open the key bar shows its keys, not the row's behind it.
  const DIALOG_KEYS = {
    confirm: 'Esc Cancel',
    palette: '↑↓ Move|Enter Run|Esc Close',
    help: 'Esc Close',
  };

  function showModal(dialog) {
    dialog.showModal();
    $('.keys .ctx').replaceChildren(...keyItems(DIALOG_KEYS[dialog.id]));
    $('.keys .glob').replaceChildren();
  }

  // ----- Actions -----
  // The control for `key`: on the selected row first, then on the page, then the global ones.
  function control(key) {
    const sel = selected();
    const inRow = sel && $(`[data-key="${key}"]`, sel);
    if (inRow) return inRow;
    const onPage = $$(`[data-key="${key}"]`, page()).find(node => !node.closest('[data-row]'));
    return onPage || $(`.global [data-key="${key}"]`);
  }

  function blocked() {
    if (!offline) return false;
    toast('Actions are off until the daemon answers again.');
    return true;
  }

  function run(node) {
    if (node.getAttribute('aria-disabled') === 'true') { toast(node.dataset.tip); return; }
    if (node.dataset.copy) { copy(node); return; }
    if (node.dataset.confirm) { if (!blocked()) openConfirm(node.dataset.confirm); return; }
    if (node.type === 'submit' && blocked()) return;
    node.click();
  }

  function copy(node) {
    const source = document.getElementById(node.dataset.copy);
    if (!source) return;
    const text = source.tagName === 'OL' ? $$('li', source).map(li => li.textContent).join(' ') : source.textContent;
    navigator.clipboard.writeText(text).then(
      () => toast(node.dataset.copy === 'invite-words' ? 'Copied the 12 words.' : 'Copied the link.'),
      () => toast('Could not copy; select the text instead.'));
  }

  // ----- Dialogs -----
  function openDialog(dialog) {
    showModal(dialog);
    const first = $('[autofocus]', dialog) || $('[data-close]', dialog);
    if (first) first.focus();
  }

  function openConfirm(id) {
    const template = document.getElementById(id);
    if (!template) return;
    const dialog = $('#confirm');
    dialog.replaceChildren(template.content.cloneNode(true));
    dialog.classList.toggle('wide', !!$('.checks', dialog));
    openDialog(dialog);
  }

  // ----- Command palette -----
  let paletteItems = [];
  let paletteAt = 0;

  function paletteSources() {
    const go = [...$('#palette-go').content.querySelectorAll('a')].map(a => ({
      group: 'Go to', label: a.textContent.replace(/g [a-z]$/, '').trim(), key: $('kbd', a)?.textContent || '',
      run: () => { location.href = a.getAttribute('href'); } }));
    const seen = new Set();
    const actions = [];
    for (const node of [...$$('[data-label]', page()), ...$$('.global [data-label]')]) {
      const label = node.dataset.label;
      if (seen.has(label)) continue;
      seen.add(label);
      const off = node.getAttribute('aria-disabled') === 'true';
      actions.push({ group: 'Actions', label, key: off ? '' : node.dataset.key || '', why: off ? node.dataset.tip : '',
        run: () => run(node) });
    }
    // Disabled actions last: they only say why they are off.
    return go.concat(actions.filter(a => !a.why), actions.filter(a => a.why));
  }

  // Characters of `query` in order inside `label`: the matched positions, or null.
  function match(label, query) {
    if (!query) return [];
    const text = label.toLowerCase();
    const direct = text.indexOf(query);
    if (direct >= 0) return [...query].map((_, i) => direct + i);
    const at = [];
    let from = 0;
    for (const ch of query) {
      const found = text.indexOf(ch, from);
      if (found < 0) return null;
      at.push(found);
      from = found + 1;
    }
    return at;
  }

  function marked(label, positions) {
    const parts = [];
    let plain = '';
    [...label].forEach((ch, i) => {
      if (positions.includes(i)) {
        if (plain) { parts.push(plain); plain = ''; }
        parts.push(el('mark', {}, ch));
      } else plain += ch;
    });
    if (plain) parts.push(plain);
    return parts;
  }

  function renderPalette() {
    const dialog = $('#palette');
    const query = $('input', dialog).value.trim().toLowerCase();
    paletteItems = [];
    const list = $('.list', dialog);
    const out = [];
    let group = '';
    for (const item of paletteSources()) {
      const at = match(item.label, query);
      if (at === null) continue;
      if (item.group !== group) { group = item.group; out.push(el('div', { class: 'pg' }, group)); }
      const index = paletteItems.length;
      const row = el('div', { class: 'pi' + (item.why ? ' off' : ''), role: 'option', 'data-index': String(index) },
        el('span', {}, ...marked(item.label, at)),
        item.why ? el('span', { class: 'why' }, item.why) : (item.key ? el('kbd', {}, item.key) : el('span')));
      row.addEventListener('click', () => { paletteAt = index; runPalette(); });
      paletteItems.push({ item, row });
      out.push(row);
    }
    list.replaceChildren(...out);
    paletteAt = Math.min(paletteAt, Math.max(0, paletteItems.length - 1));
    highlight();
    $('[data-results]', dialog).textContent = `${paletteItems.length} result${paletteItems.length === 1 ? '' : 's'}`;
  }

  function highlight() {
    paletteItems.forEach(({ row }, i) => row.classList.toggle('sel', i === paletteAt));
    paletteItems[paletteAt]?.row.scrollIntoView({ block: 'nearest' });
  }

  function runPalette() {
    const entry = paletteItems[paletteAt];
    if (!entry) return;
    $('#palette').close();
    if (entry.item.why) { toast(entry.item.why); return; }
    entry.item.run();
  }

  function openPalette() {
    const dialog = $('#palette');
    if (dialog.open) return;
    $('input', dialog).value = '';
    paletteAt = 0;
    renderPalette();
    showModal(dialog);
    $('input', dialog).focus();
  }

  $('#palette input').addEventListener('input', () => { paletteAt = 0; renderPalette(); });
  $('#palette').addEventListener('keydown', e => {
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault();
      paletteAt = Math.max(0, Math.min(paletteItems.length - 1, paletteAt + (e.key === 'ArrowDown' ? 1 : -1)));
      highlight();
    } else if (e.key === 'Enter') { e.preventDefault(); runPalette(); }
  });

  // ----- Keyboard -----
  let chord = false;
  addEventListener('keydown', e => {
    if (e.defaultPrevented || e.isComposing) return;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') { e.preventDefault(); openPalette(); return; }
    if ($('dialog[open]')) return; // a native dialog handles Esc and its own fields
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)) {
      if (e.key === 'Escape') e.target.blur();
      return;
    }
    if (chord) {
      chord = false;
      const to = GO[e.key];
      if (to && !joining) { e.preventDefault(); location.href = to; }
      return;
    }
    if (e.key === '?') { e.preventDefault(); openDialog($('#help')); return; }
    if (e.key === '/') { e.preventDefault(); openPalette(); return; }
    if (joining) return;
    switch (e.key) {
      case 'g': chord = true; e.preventDefault(); return;
      case 'j': case 'ArrowDown': e.preventDefault(); move(1); return;
      case 'k': case 'ArrowUp': e.preventDefault(); move(-1); return;
      case 'Escape': if (page().dataset.up) location.href = page().dataset.up; return;
      case 'Enter': {
        const row = selected();
        const onRow = e.target === document.body || e.target.matches('[data-row]');
        if (row && onRow && row.dataset.href) { e.preventDefault(); location.href = row.dataset.href; }
        return;
      }
    }
    if (e.key.length === 1 && ACTION_KEYS.includes(e.key)) {
      const node = control(e.key);
      if (node) { e.preventDefault(); run(node); }
    }
  });

  // ----- Clicks -----
  document.addEventListener('click', e => {
    const target = e.target;
    const close = target.closest('[data-close]');
    if (close) { close.closest('dialog').close(); return; }
    if (target.closest('[data-palette]')) { openPalette(); return; }
    if (target.closest('[data-retry]')) { probe(); return; }
    const action = target.closest('[aria-disabled="true"], [data-confirm], [data-copy]');
    if (action) { e.preventDefault(); run(action); return; }
    const row = target.closest('[data-row]');
    if (row) select(row, !target.closest('a, button, input'));
  });
  document.addEventListener('submit', e => { if (blocked()) e.preventDefault(); }, true);

  // ----- Join: one word per field -----
  for (const input of $$('.join .words input')) {
    input.addEventListener('keydown', e => {
      if (e.key === ' ') {
        e.preventDefault();
        const next = input.closest('label').nextElementSibling;
        if (next) $('input', next).focus();
      }
    });
    input.addEventListener('paste', e => {
      const words = (e.clipboardData.getData('text') || '').trim().split(/\s+/);
      if (words.length < 2) return;
      e.preventDefault();
      const inputs = $$('.join .words input');
      const start = inputs.indexOf(input);
      words.forEach((word, i) => { if (inputs[start + i]) inputs[start + i].value = word; });
    });
  }

  // ----- Invite countdown: the daemon sends the expiry; this only repaints it -----
  const timer = $('[data-expires]');
  if (timer) {
    const expires = Number(timer.dataset.expires) * 1000;
    const lifetime = Number(timer.dataset.lifetime) * 1000;
    const bar = $('.ttl .bar i');
    const tick = () => {
      const left = Math.max(0, expires - (Date.now() - clockSkew));
      const s = Math.ceil(left / 1000);
      $('b', timer).textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
      if (bar) bar.style.width = `${Math.min(100, (left / lifetime) * 100)}%`;
      if (left <= 0) {
        timer.closest('.ttl').classList.add('expired');
        timer.replaceChildren('Expired. Make a new invite.');
        clearInterval(handle);
      }
    };
    const handle = setInterval(tick, 1000);
    tick();
  }

  // ----- Live refresh -----
  const live = $('[data-live]');
  const updated = $('[data-updated]');
  const banner = $('.banner');
  let refreshTimer = null;
  let swapWaiting = false;
  let retryTimer = null;

  function ago(ms) {
    const s = Math.max(0, Math.round(ms / 1000));
    if (s < 5) return 'now';
    if (s < 60) return `${s} s ago`;
    if (s < 3600) return `${Math.floor(s / 60)} min ago`;
    return `${Math.floor(s / 3600)} h ago`;
  }
  setInterval(() => { if (updated) updated.textContent = 'updated ' + ago(Date.now() - clockSkew - dataAt); }, 1000);

  function setLive(state) {
    if (!live) return;
    const [cls, glyph, word] = state === 'live' ? ['st ok', '●', 'live'] : ['st off', '○', 'offline'];
    live.className = cls;
    live.replaceChildren(el('i', { 'aria-hidden': 'true' }, glyph), word);
  }

  function goOffline() {
    if (offline) return;
    offline = true;
    app.classList.add('offline');
    setLive('offline');
    const at = new Date(dataAt).toLocaleTimeString();
    $('[data-lost]', banner).textContent = `This is the state at ${at}. Actions are off until it is back.`;
    banner.hidden = false;
  }

  function goOnline() {
    if (!offline) return;
    offline = false;
    app.classList.remove('offline');
    setLive('live');
    banner.hidden = true;
  }

  function swap(html) {
    const next = new DOMParser().parseFromString(html, 'text/html');
    const nextApp = next.querySelector('.app');
    if (!nextApp) return;
    const keep = selected()?.dataset.id;
    for (const block of $$('[data-block]', nextApp)) {
      const current = $(`[data-block="${block.dataset.block}"]`);
      if (current) current.replaceWith(document.adoptNode(block));
    }
    for (const template of $$('template[id^="t-"]', nextApp)) {
      const current = document.getElementById(template.id);
      if (current) current.replaceWith(document.adoptNode(template)); else page().append(document.adoptNode(template));
    }
    const header = $('main > .top');
    const nextHeader = nextApp.querySelector('main > .top');
    if (header && nextHeader && $('[data-block]', page())) header.replaceWith(document.adoptNode(nextHeader));
    dataAt = Number(nextApp.dataset.at) * 1000 || Date.now();
    const row = (keep && rows().find(r => r.dataset.id === keep)) || rows()[0];
    select(row, false);
  }

  async function refresh() {
    if ($('dialog[open]')) { swapWaiting = true; return; }
    let response;
    try {
      response = await fetch(location.pathname + location.search, { credentials: 'same-origin', cache: 'no-store' });
    } catch {
      goOffline();
      return;
    }
    if (response.status === 401) { location.reload(); return; }
    if (response.redirected) { location.href = response.url; return; }
    if (!response.ok) return;
    goOnline();
    swap(await response.text());
  }

  function schedule() {
    clearTimeout(refreshTimer);
    refreshTimer = setTimeout(refresh, 300);
  }

  for (const dialog of $$('dialog')) {
    dialog.addEventListener('close', () => {
      if (!$('dialog[open]')) rowKeys(selected());
      if (swapWaiting) { swapWaiting = false; schedule(); }
    });
  }

  // After the stream fails: a 401 means the daemon restarted (sign in again), anything else
  // that the daemon is away. Tries again every few seconds.
  async function probe() {
    clearTimeout(retryTimer);
    try {
      const response = await fetch(location.pathname + location.search, { credentials: 'same-origin', cache: 'no-store' });
      if (response.status === 401) { location.reload(); return; }
      if (response.ok) { goOnline(); swap(await response.text()); connect(); return; }
    } catch { /* still away */ }
    goOffline();
    retryTimer = setTimeout(probe, 4000);
  }

  let stream = null;
  function connect() {
    if (stream) stream.close();
    stream = new EventSource('/events');
    stream.onopen = () => { if (offline) { goOnline(); schedule(); } };
    stream.onmessage = () => schedule();
    stream.onerror = () => {
      if (stream.readyState === EventSource.CLOSED) { stream.close(); stream = null; probe(); } else goOffline();
    };
  }

  initialSelection();
  if (!joining) connect();
  const flash = $('.flash');
  if (flash && flash.classList.contains('ok')) setTimeout(() => flash.remove(), 6000);
})();
