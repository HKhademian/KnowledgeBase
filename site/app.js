(() => {
  'use strict';
  const KB = './kb';
  const FALLBACK_URI = 'https://hkhademian.github.io/knowledgebase/kb';
  const S = { pack: null, entries: [], tags: new Map(), allTags: [], tag: null, q: '', id: null, cache: new Map() };
  const $ = (id) => document.getElementById(id);
  const parseJsonl = (t) => t.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => JSON.parse(l));
  const el = (tag, cls, txt) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (txt !== undefined) n.textContent = txt;
    return n;
  };
  const clear = (n) => { while (n.firstChild) n.removeChild(n.firstChild); };

  function inline(parent, text, onKb) {
    const re = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\([^)]+\))/g;
    let cur = 0, m;
    while ((m = re.exec(text)) !== null) {
      if (m.index > cur) parent.appendChild(document.createTextNode(text.slice(cur, m.index)));
      const tok = m[0];
      if (tok[0] === '*') parent.appendChild(el('strong', '', tok.slice(2, -2)));
      else if (tok[0] === '`') parent.appendChild(el('code', '', tok.slice(1, -1)));
      else {
        const sep = tok.indexOf('](');
        const label = tok.slice(1, sep);
        const href = tok.slice(sep + 2, -1).trim();
        if (href.startsWith('kb://entry/')) {
          const target = href.slice(11).split(/[@#]/)[0];
          const a = el('a', '', label);
          a.href = '#explore';
          a.addEventListener('click', (e) => { e.preventDefault(); onKb(target); });
          parent.appendChild(a);
        } else if (/^https?:\/\//.test(href)) {
          const a = el('a', '', label);
          a.href = href; a.target = '_blank'; a.rel = 'noopener noreferrer';
          parent.appendChild(a);
        } else {
          parent.appendChild(document.createTextNode(label));
        }
      }
      cur = m.index + tok.length;
    }
    if (cur < text.length) parent.appendChild(document.createTextNode(text.slice(cur)));
  }

  function renderMd(box, md, onKb) {
    clear(box);
    const lines = md.replace(/\r\n/g, '\n').split('\n');
    if (lines.length && /^<!--\s*kb:\s*\{.*\}\s*-->$/.test(lines[0].trim())) lines.shift();
    for (let i = 0; i < lines.length; ) {
      const line = lines[i];
      if (!line.trim()) { i += 1; continue; }
      if (line.startsWith('```')) {
        const buf = [];
        for (i += 1; i < lines.length && !lines[i].startsWith('```'); i += 1) buf.push(lines[i]);
        i += 1;
        const pre = el('pre');
        pre.appendChild(el('code', '', buf.join('\n')));
        box.appendChild(pre);
        continue;
      }
      const h = /^(#{1,3})\s+(.*)$/.exec(line);
      if (h) {
        const n = el('h' + h[1].length);
        inline(n, h[2].trim(), onKb);
        box.appendChild(n);
        i += 1;
        continue;
      }
      if (/^([-*]|\d+\.)\s+/.test(line)) {
        const ord = /^\d+\.\s+/.test(line);
        const re = ord ? /^\d+\.\s+/ : /^[-*]\s+/;
        const list = el(ord ? 'ol' : 'ul');
        while (i < lines.length && re.test(lines[i])) {
          const li = el('li');
          inline(li, lines[i].replace(re, ''), onKb);
          list.appendChild(li);
          i += 1;
        }
        box.appendChild(list);
        continue;
      }
      const para = [];
      while (i < lines.length && lines[i].trim() && !lines[i].startsWith('```') && !/^(#{1,3}|[-*]|\d+\.)\s+/.test(lines[i])) {
        para.push(lines[i].trim());
        i += 1;
      }
      const p = el('p');
      inline(p, para.join(' '), onKb);
      box.appendChild(p);
    }
  }

  function renderTags() {
    const bar = $('kb-tags');
    if (!bar) return;
    clear(bar);
    const add = (label, val, active) => {
      const b = el('button', 'tag-pill' + (active ? ' active' : ''), label);
      b.type = 'button';
      b.addEventListener('click', () => { S.tag = active && val !== null ? null : val; renderTags(); renderList(); });
      bar.appendChild(b);
    };
    add('all', null, S.tag === null);
    for (const r of S.allTags) add(`${r.tag} (${r.count})`, r.tag, S.tag === r.tag);
  }

  function renderList() {
    const list = $('kb-list');
    if (!list) return;
    clear(list);
    const q = S.q.trim().toLowerCase();
    const hits = S.entries.filter((e) => {
      const t = S.tags.get(e.id) || [];
      if (S.tag && !t.includes(S.tag)) return false;
      return !q || `${e.id} ${e.title} ${e.category} ${t.join(' ')}`.toLowerCase().includes(q);
    });
    if (!hits.length) {
      const li = el('li', 'entry-item');
      li.appendChild(el('div', 'entry-btn', 'No matching entries.'));
      list.appendChild(li);
      return;
    }
    for (const e of hits) {
      const li = el('li', 'entry-item');
      const b = el('button', 'entry-btn' + (S.id === e.id ? ' active' : ''));
      b.type = 'button';
      b.appendChild(el('span', 'entry-title', e.title));
      b.appendChild(el('span', 'entry-sub', `${e.id} \u00b7 ${e.category}`));
      b.addEventListener('click', () => openEntry(e.id));
      li.appendChild(b);
      list.appendChild(li);
    }
  }

  async function openEntry(id) {
    const e = S.entries.find((x) => x.id === id);
    const meta = $('kb-reader-meta'), body = $('kb-reader-body');
    if (!e || !meta || !body) return;
    S.id = e.id;
    renderList();
    clear(meta);
    const t = S.tags.get(e.id) || [];
    meta.appendChild(el('span', 'badge', 'id: ' + e.id));
    meta.appendChild(el('span', 'badge', 'kind: ' + e.category));
    if (S.pack) meta.appendChild(el('span', 'badge', 'trust: ' + S.pack.trust));
    if (t.length) meta.appendChild(el('span', 'badge', 'tags: ' + t.join(', ')));
    clear(body);
    body.appendChild(el('p', 'reader-empty', 'Loading entry...'));
    try {
      let md = S.cache.get(e.path);
      if (md === undefined) {
        const res = await fetch(`${KB}/${e.path}`);
        if (!res.ok) throw new Error('HTTP ' + res.status);
        md = await res.text();
        S.cache.set(e.path, md);
      }
      renderMd(body, md, openEntry);
    } catch (err) {
      clear(body);
      body.appendChild(el('p', 'reader-empty', `Failed to load ${e.path}: ${err.message}`));
    }
  }

  function setupCopy() {
    const m = $('mount-snippet');
    if (m) {
      const uri = /^https?:$/.test(location.protocol) ? new URL('./kb', location.href).href.replace(/\/$/, '') : FALLBACK_URI;
      m.textContent = `kb source add kb-public \\\n  --backend static --transport static-http \\\n  --uri ${uri} \\\n  --trust official --mode ro --dry-run`;
    }
    for (const b of document.querySelectorAll('[data-copy-target]')) {
      b.addEventListener('click', async () => {
        const t = $(b.dataset.copyTarget);
        if (!t) return;
        try {
          await navigator.clipboard.writeText(t.textContent || '');
          b.textContent = 'Copied';
          setTimeout(() => { b.textContent = 'Copy'; }, 1400);
        } catch { b.textContent = 'Select'; }
      });
    }
  }

  async function init() {
    setupCopy();
    const meta = $('kb-pack-meta'), search = $('kb-search');
    if (!meta || !search) return;
    search.addEventListener('input', (e) => { S.q = e.target.value; renderList(); });
    try {
      const [pR, eR, tR] = await Promise.all([
        fetch(`${KB}/pack.jsonl`), fetch(`${KB}/index/entries.jsonl`), fetch(`${KB}/index/tags.jsonl`),
      ]);
      if (!pR.ok || !eR.ok || !tR.ok) throw new Error('index fetch failed');
      const [pRows, eRows, tRows] = await Promise.all([pR, eR, tR].map((r) => r.text().then(parseJsonl)));
      S.pack = pRows[0] || null; S.entries = eRows; S.allTags = tRows;
      for (const r of tRows) for (const id of r.ids || []) (S.tags.get(id) || S.tags.set(id, []).get(id)).push(r.tag);
      if (S.pack) meta.textContent = `${S.pack.packId} \u00b7 v${S.pack.version} \u00b7 trust=${S.pack.trust} \u00b7 ${S.entries.length} entries`;
      renderTags(); renderList();
    } catch (err) {
      meta.textContent = `Index unavailable (${err.message}). Serve over HTTP to explore ./kb/.`;
    }
  }
  document.addEventListener('DOMContentLoaded', init);
})();
