/* ===== Product list, price list and cost breakdown (frontend for the catalog backend) =====
 * Uses the page's own helpers: esc(), api(), jsonOpts(), toast(), state.
 *  - searchable dropdowns (brand -> model -> configuration) with "Other" for anything not in the list
 *  - priced issue list for service requests
 *  - cost breakdown for customers and price fields for technicians
 *  - admin editor for the product list and the service prices
 */
(function () {
  'use strict';
  const VC = window.VC = {};
  const $ = id => document.getElementById(id);
  const E = s => esc(s);
  const has = v => v !== null && v !== undefined;
  const isNum = v => has(v) && v !== '' && !isNaN(Number(v));
  const MAX_MONEY = 50000000;

  // ₹ with Indian digit grouping: 1234567 -> ₹12,34,567
  function inr(n) {
    if (!isNum(n)) return '—';
    const v = Math.round(Number(n)), s = String(Math.abs(v));
    const g = s.length > 3 ? s.slice(0, -3).replace(/\B(?=(\d{2})+(?!\d))/g, ',') + ',' + s.slice(-3) : s;
    return (v < 0 ? '-' : '') + '₹' + g;
  }
  VC.inr = inr;
  // "" -> null (not given), "1,500" -> 1500, anything else invalid -> NaN
  VC.parseMoney = function (raw) {
    const t = String(raw ?? '').replace(/[₹,\s]/g, '');
    if (t === '') return null;
    if (!/^\d+$/.test(t)) return NaN;
    const n = Number(t);
    return n > MAX_MONEY ? NaN : n;
  };
  const finePointer = () => !!(window.matchMedia && window.matchMedia('(pointer:fine)').matches);

  // ---------------------------------------------------------------- data caches
  const catCache = {};   // company -> { data, at, p }
  const issCache = {};   // query string -> { data, at }
  const issTried = new Set();
  async function getCatalog(company, force) {
    const c = catCache[company];
    if (!force && c && c.data && Date.now() - c.at < 15000) return c.data;
    if (c && c.p) return c.p;
    const entry = { data: c ? c.data : null, at: c ? c.at : 0, p: null };
    catCache[company] = entry;
    entry.p = (async () => {
      try {
        const r = await api('/api/catalog/models?company_id=' + encodeURIComponent(company));
        if (r.ok && r.data && Array.isArray(r.data.models)) { entry.data = r.data; entry.at = Date.now(); }
      } catch (e) { /* keep what we had */ }
      finally { entry.p = null; }
      return entry.data;
    })();
    return entry.p;
  }
  VC.getCatalog = getCatalog;
  async function getIssues(params, force) {
    const key = new URLSearchParams(params).toString();
    const c = issCache[key];
    if (!force && c && Date.now() - c.at < 15000) return c.data;
    const r = await api('/api/catalog/issues?' + key);
    if (!r.ok || !r.data) return null;
    issCache[key] = { data: r.data, at: Date.now() };
    return r.data;
  }
  VC.getIssues = getIssues;
  VC.loadIssues = async function (assetId, force) { return assetId ? getIssues({ asset_id: assetId }, force) : null; };
  VC.issuesCached = function (assetId) { const c = issCache['asset_id=' + assetId]; return c ? c.data : null; };
  // Loads the price list for a saved product once, then calls back (used to redraw a form when it arrives).
  VC.ensureIssues = function (assetId, cb) {
    if (!assetId || VC.issuesCached(assetId) || issTried.has(String(assetId))) return;
    issTried.add(String(assetId));
    VC.loadIssues(assetId).then(() => { try { cb && cb(); } catch (e) { /* ignore */ } });
  };
  const pfs = {};   // mounted product forms by host id
  VC.invalidate = function () { for (const k in catCache) delete catCache[k]; for (const k in issCache) delete issCache[k]; issTried.clear(); };
  VC.reset = function () { VC.invalidate(); for (const k in pfs) delete pfs[k]; closeList(); closeAdmModal(); A.seg = null; A.ov = null; A.list = null; A.q = ''; A.brand = ''; A.offset = 0; };

  // The price-list row for a complaint title (exact wording), or null.
  VC.priceFor = function (assetId, title) {
    const d = VC.issuesCached(assetId);
    if (!d || !d.matched) return null;
    const t = String(title || '').trim().toLowerCase();
    const byLabel = d.issues.find(r => r.label.toLowerCase() === t);
    if (byLabel) return byLabel;
    const same = d.issues.filter(r => r.issue.toLowerCase() === t);
    return same.length === 1 ? same[0] : null;
  };

  // ---------------------------------------------------------------- searchable dropdown
  // Click the field or start typing: the list narrows as you type. "Other" lets people type their own value.
  // cfg: { getOptions():[{value,label,sub,right,disabled}], allowOther, otherLabel, adder, placeholder, maxlength,
  //        inputId, disabled, onChange(state), onPick(opt), onEnterText(text) }
  let openCb = null, activeIdx = -1, listEl = null, shown = [];
  const LIMIT = 70;

  function closeList() {
    if (listEl) { listEl.remove(); listEl = null; }
    if (openCb) { openCb.input.setAttribute('aria-expanded', 'false'); openCb = null; }
    activeIdx = -1; shown = [];
  }
  window.addEventListener('resize', closeList);
  document.addEventListener('scroll', e => { if (listEl && !listEl.contains(e.target)) positionList(); }, true);

  function positionList() {
    if (!listEl || !openCb) return;
    const r = openCb.input.getBoundingClientRect();
    if (r.bottom < 0 || r.top > window.innerHeight) { closeList(); return; }
    const below = window.innerHeight - r.bottom - 10, above = r.top - 10;
    const flip = below < 170 && above > below;
    const maxH = Math.max(120, Math.min(330, flip ? above : below));
    listEl.style.left = Math.max(6, r.left) + 'px';
    listEl.style.width = Math.min(r.width, window.innerWidth - 12) + 'px';
    listEl.style.maxHeight = maxH + 'px';
    if (flip) { listEl.style.top = ''; listEl.style.bottom = (window.innerHeight - r.top + 4) + 'px'; }
    else { listEl.style.bottom = ''; listEl.style.top = (r.bottom + 4) + 'px'; }
  }

  function rank(o, q) {
    const l = o.label.toLowerCase();
    if (l.startsWith(q)) return 0;
    if (l.split(/[\s\-\/(),]+/).some(w => w.startsWith(q))) return 1;
    return 2;
  }
  function filterOptions(opts, text) {
    const q = text.trim().toLowerCase();
    if (!q) return opts;
    const toks = q.split(/\s+/);
    return opts.filter(o => { const h = (o.label + ' ' + (o.sub || '')).toLowerCase(); return toks.every(t => h.includes(t)); })
      .map((o, i) => ({ o, i, r: rank(o, q) })).sort((a, b) => a.r - b.r || a.i - b.i).map(x => x.o);
  }

  function makeCombo(host, cfg) {
    host.classList.add('cb');
    host.innerHTML = '<input class="cb-in" type="text" autocomplete="off" spellcheck="false" role="combobox" aria-autocomplete="list" aria-expanded="false">' +
      '<span class="cb-caret" aria-hidden="true">▾</span><button type="button" class="cb-back" style="display:none" title="Go back to the list">↩ List</button>';
    const input = host.querySelector('input'), back = host.querySelector('.cb-back'), caret = host.querySelector('.cb-caret');
    if (cfg.inputId) input.id = cfg.inputId;
    input.placeholder = cfg.placeholder || '';
    input.maxLength = cfg.maxlength || 80;
    if (cfg.adder) caret.style.display = 'none';
    const st = { value: '', custom: false };
    const self = { host, input, st, cfg };
    const opts = () => { try { return cfg.getOptions ? cfg.getOptions() : []; } catch (e) { return []; } };
    const notify = () => { if (cfg.onChange) cfg.onChange({ value: st.value, custom: st.custom }); };
    const labelOf = v => { const o = opts().find(x => x.value === v); return o ? o.label : v; };

    function setCustomUi(on) {
      host.classList.toggle('is-custom', on);
      back.style.display = on ? '' : 'none';
      caret.style.display = on || cfg.adder ? 'none' : '';
    }
    function pick(o) {
      if (o.disabled) return;
      closeList();
      if (cfg.adder) { input.value = ''; if (cfg.onPick) cfg.onPick(o); return; }
      st.value = o.value; st.custom = false; setCustomUi(false); input.value = o.label;
      if (cfg.onPick) cfg.onPick(o);
      notify();
    }
    function enterCustom(text, focus) {
      closeList();
      st.value = (text || '').trim(); st.custom = true; setCustomUi(true); input.value = text || '';
      if (focus) input.focus();
      notify();
    }
    function leaveCustom() {
      st.value = ''; st.custom = false; setCustomUi(false); input.value = '';
      notify(); input.focus(); openList();
    }
    function commitTyped() {
      if (cfg.adder || st.custom) return;
      const text = input.value.trim();
      if (!text) { if (st.value) { st.value = ''; notify(); } return; }
      const exact = opts().find(o => !o.disabled && o.label.toLowerCase() === text.toLowerCase());
      if (exact) { if (st.value !== exact.value || input.value !== exact.label) pick(exact); return; }
      if (cfg.allowOther) { enterCustom(text, false); return; }
      input.value = st.value ? labelOf(st.value) : '';   // not on the list and no "Other": go back to the last real choice
    }

    function renderList() {
      if (!listEl) return;
      const all = filterOptions(opts(), input.value);
      shown = all.slice(0, LIMIT);
      let html = shown.map((o, i) => `<div class="cb-opt${i === activeIdx ? ' act' : ''}${o.value === st.value && !st.custom ? ' sel' : ''}${o.disabled ? ' dis' : ''}" data-i="${i}" role="option">` +
        `<span class="cb-l"><b>${E(o.label)}</b>${o.sub ? `<small>${E(o.sub)}</small>` : ''}</span>${o.right ? `<span class="cb-r">${E(o.right)}</span>` : ''}</div>`).join('');
      if (!shown.length) html += `<div class="cb-empty">${opts().length ? 'Nothing matches “' + E(input.value.trim()) + '”.' : (cfg.emptyText || 'No list available.')}${cfg.allowOther && !cfg.adder ? ' Use “Other” below to type your own.' : ''}</div>`;
      if (all.length > LIMIT) html += `<div class="cb-more">${all.length - LIMIT} more: keep typing to narrow the list.</div>`;
      if (cfg.allowOther && !cfg.adder) {
        const typed = input.value.trim();
        html += `<div class="cb-opt other${activeIdx === shown.length ? ' act' : ''}" data-other="1"><span class="cb-l"><b>✏️ ${E(cfg.otherLabel || 'Other')}${typed ? ': use “' + E(typed.slice(0, 40)) + '”' : ' (type my own)'}</b></span></div>`;
      }
      listEl.innerHTML = html;
      const act = listEl.querySelector('.act'); if (act) act.scrollIntoView({ block: 'nearest' });
    }
    function openList() {
      if (cfg.disabled || input.disabled) return;
      if (openCb === self && listEl) { renderList(); return; }
      closeList();
      openCb = self; input.setAttribute('aria-expanded', 'true');
      listEl = document.createElement('div'); listEl.className = 'cb-list'; listEl.setAttribute('role', 'listbox');
      listEl.addEventListener('mousedown', e => {
        e.preventDefault();
        const row = e.target.closest('.cb-opt'); if (!row) return;
        if (row.dataset.other) { enterCustom(input.value.trim(), true); return; }
        const o = shown[Number(row.dataset.i)]; if (o) pick(o);
      });
      document.body.appendChild(listEl);
      activeIdx = -1;
      positionList(); renderList();
    }

    input.addEventListener('focus', () => { if (!st.custom) { if (finePointer()) input.select(); openList(); } });
    input.addEventListener('click', () => { if (!st.custom && !(openCb === self && listEl)) openList(); });
    input.addEventListener('input', () => {
      if (st.custom) { st.value = input.value.trim(); notify(); return; }
      if (!cfg.adder && st.value && input.value !== labelOf(st.value)) { st.value = ''; notify(); }
      activeIdx = -1; openList(); renderList();
    });
    input.addEventListener('keydown', e => {
      const total = shown.length + (cfg.allowOther && !cfg.adder ? 1 : 0);
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        if (st.custom) return;
        e.preventDefault();
        if (!listEl) { openList(); return; }
        if (!total) return;
        activeIdx = e.key === 'ArrowDown' ? (activeIdx + 1) % total : (activeIdx <= 0 ? total - 1 : activeIdx - 1);
        renderList();
      } else if (e.key === 'Enter') {
        if (listEl && activeIdx >= 0) {
          e.preventDefault();
          if (activeIdx < shown.length) pick(shown[activeIdx]); else enterCustom(input.value.trim(), true);
        } else if (cfg.adder) {
          e.preventDefault(); closeList();
          const t = input.value.trim();
          if (t && cfg.onEnterText) cfg.onEnterText(t);
        } else if (!st.custom && listEl) {
          e.preventDefault(); commitTyped(); closeList();
        }
      } else if (e.key === 'Escape') {
        if (listEl) { e.stopPropagation(); e.preventDefault(); closeList(); }
      } else if (e.key === 'Tab') { closeList(); }
    });
    input.addEventListener('blur', () => { setTimeout(() => { if (openCb === self) closeList(); }, 0); commitTyped(); });
    back.addEventListener('click', leaveCustom);

    self.get = () => { commitTyped(); return { value: st.value, custom: st.custom }; };
    self.set = (value, custom) => {
      st.value = value || ''; st.custom = !!custom && !!value;
      setCustomUi(st.custom);
      input.value = st.custom ? st.value : (st.value ? labelOf(st.value) : '');
    };
    self.setDisabled = on => { cfg.disabled = on; input.disabled = on; host.classList.toggle('is-off', on); if (on) closeList(); };
    self.focus = () => input.focus();
    if (cfg.disabled) self.setDisabled(true);
    return self;
  }
  VC.combo = makeCombo;

  // ---------------------------------------------------------------- product form (type -> brand -> model -> configuration -> serial)
  const ID_HINTS = {
    'Laptop': 'e.g. the serial number on the sticker under the laptop',
    'Network': 'e.g. subscriber / account ID, or the router serial number',
  };
  const VEHICLE_HINT = 'e.g. registration number like TS09AB1234, or the chassis / VIN number';

  // "16GB, 24GB, 32GB" -> three choices. Ranges ("24GB to 128GB") and notes stay as one choice.
  function specOptions(str) {
    const s = String(str || '').trim();
    if (!s) return [];
    if (/\bto\b/i.test(s)) return [s];
    return s.split(',').map(x => x.replace(/\s*\(fixed\)\s*/i, '').trim()).filter(Boolean)
      .filter((x, i, a) => a.findIndex(y => y.toLowerCase() === x.toLowerCase()) === i);
  }
  const specSummary = specs => Object.values(specs || {}).filter(Boolean).join(' · ');

  // Mounts the product fields into `host`. `draft` is kept up to date, so a redraw of the page never loses what was typed.
  // o: { company, draft, labels:{brand, model, id, extra}, onChange(draft), onEnter() }
  VC.mountProduct = async function (host, o) {
    if (!host) return null;
    const draft = o.draft;
    draft.specs = draft.specs || {};
    const labels = o.labels || {};
    host.classList.add('pf');
    host.innerHTML = '<div class="pf-load">Loading the product list…</div>';
    const cat = await getCatalog(o.company);
    if (!host.isConnected) return null;
    const segs = (cat && cat.segments) || [];
    const models = (cat && cat.models) || [];
    const loadFailed = !cat;
    if (segs.length === 1 && !draft.segment) draft.segment = segs[0].key;
    if (draft.segment && !segs.some(s => s.key === draft.segment)) draft.segment = segs.length === 1 ? segs[0].key : '';

    const uid = (host.id || 'pf') + '_';
    const multi = segs.length > 1;
    host.innerHTML = `
      ${loadFailed ? '<p class="pf-note warn">The product list could not be loaded, so please type your details. You can still continue.</p>' : ''}
      ${multi ? `<label class="flabel" for="${uid}type">Product type *</label>
        <select id="${uid}type"><option value="">Select the type…</option>${segs.map(s => `<option value="${E(s.key)}" ${s.key === draft.segment ? 'selected' : ''}>${E(s.label)}</option>`).join('')}</select>` : ''}
      <label class="flabel">${E(labels.brand || 'Brand')} *</label><div id="${uid}brand"></div>
      <label class="flabel">${E(labels.model || 'Model')} *</label><div id="${uid}model"></div>
      <div id="${uid}specs"></div>
      <label class="flabel" for="${uid}ident">${E(labels.id || 'Serial / ID number')} *</label>
      <input id="${uid}ident" maxlength="80" autocomplete="off" placeholder="Type it exactly as printed">
      <div class="pf-eg" id="${uid}eg"></div>
      <label class="flabel" for="${uid}extra">${E(labels.extra || 'Extra details')} (optional)</label>
      <input id="${uid}extra" maxlength="300" autocomplete="off">`;

    const segOf = () => segs.find(s => s.key === draft.segment) || null;
    const modelsOfSeg = () => models.filter(m => m.segment === draft.segment);
    const catalogModel = () => (draft.brandCustom || draft.modelCustom || !draft.brand || !draft.model) ? null
      : modelsOfSeg().find(m => m.brand.toLowerCase() === draft.brand.toLowerCase() && m.model.toLowerCase() === draft.model.toLowerCase()) || null;
    const changed = () => { if (o.onChange) o.onChange(draft); };

    const brandCb = makeCombo($(uid + 'brand'), {
      placeholder: 'Click, scroll or type the first letters…', maxlength: 60, allowOther: true, otherLabel: 'Other brand',
      emptyText: multi && !draft.segment ? 'Choose the product type first.' : 'No brands in the list yet.',
      getOptions: () => {
        const by = new Map();
        modelsOfSeg().forEach(m => { const k = m.brand.toLowerCase(); if (!by.has(k)) by.set(k, { value: m.brand, label: m.brand, n: 0 }); by.get(k).n++; });
        return [...by.values()].sort((a, b) => a.label.localeCompare(b.label)).map(b => ({ value: b.value, label: b.label, sub: b.n + (b.n === 1 ? ' model' : ' models') }));
      },
      onChange: s => {
        const same = s.value.toLowerCase() === (draft.brand || '').toLowerCase() && s.custom === !!draft.brandCustom;
        draft.brand = s.value; draft.brandCustom = s.custom;
        if (!same) { draft.model = ''; draft.modelCustom = false; draft.specs = {}; syncModel(); syncSpecs(); }
        changed();
      },
    });
    const modelCb = makeCombo($(uid + 'model'), {
      placeholder: 'Choose the brand first', maxlength: 80, allowOther: true, otherLabel: 'Other model',
      emptyText: 'No models listed for this brand.',
      getOptions: () => modelsOfSeg().filter(m => m.brand.toLowerCase() === (draft.brand || '').toLowerCase())
        .map(m => ({ value: m.model, label: m.model, sub: specSummary(m.specs) })),
      onChange: s => {
        const same = s.value === (draft.model || '') && s.custom === !!draft.modelCustom;
        draft.model = s.value; draft.modelCustom = s.custom;
        if (!same) { draft.specs = {}; syncSpecs(); }
        changed();
      },
    });

    function syncBrand() {
      brandCb.setDisabled(multi && !draft.segment);
      brandCb.input.placeholder = multi && !draft.segment ? 'Choose the product type first' : 'Click, scroll or type the first letters…';
      brandCb.set(draft.brand, draft.brandCustom);
    }
    function syncModel() {
      const brandOk = !!draft.brand;
      modelCb.setDisabled(!brandOk);
      modelCb.input.placeholder = brandOk ? (draft.brandCustom ? 'Type the model' : 'Click, scroll or type the first letters…') : 'Choose the brand first';
      if (draft.brandCustom && brandOk) draft.modelCustom = true;   // an own brand has no model list
      modelCb.set(draft.model, draft.modelCustom);
      if (draft.brandCustom && brandOk) {
        modelCb.host.classList.add('is-custom');
        const bk = modelCb.host.querySelector('.cb-back'); if (bk) bk.style.display = 'none';
      }
    }
    function syncSpecs() {
      const box = $(uid + 'specs'); if (!box) return;
      const seg = segOf(), cm = catalogModel();
      if (!seg || !draft.model) { box.innerHTML = ''; changed(); return; }
      let html = '';
      const infos = [];
      seg.specs.forEach((sp, i) => {
        const raw = cm ? (cm.specs || {})[sp.label] : '';
        const options = specOptions(raw);
        if (!sp.pick) { if (raw) infos.push(`<span>${E(sp.name)}: ${E(raw)}</span>`); return; }
        if (options.length) {
          if (options.length === 1 && !draft.specs[sp.label]) draft.specs[sp.label] = options[0];
          html += `<label class="flabel">${E(sp.name)} (choose yours)</label><div id="${uid}spec${i}"></div>`;
        } else {
          html += `<label class="flabel" for="${uid}spec${i}">${E(sp.name)} (optional)</label><input id="${uid}spec${i}" maxlength="60" autocomplete="off" value="${E(draft.specs[sp.label] || '')}" placeholder="${E(sp.name)}">`;
        }
      });
      box.innerHTML = (infos.length ? `<div class="pf-info">${infos.join('')}</div>` : '') + html;
      seg.specs.forEach((sp, i) => {
        if (!sp.pick) return;
        const raw = cm ? (cm.specs || {})[sp.label] : '';
        const options = specOptions(raw);
        if (options.length) {
          const cb = makeCombo($(uid + 'spec' + i), {
            placeholder: 'Click or type…', maxlength: 60, allowOther: true, otherLabel: 'Other',
            getOptions: () => options.map(v => ({ value: v, label: v })),
            onChange: s => { if (s.value) draft.specs[sp.label] = s.value; else delete draft.specs[sp.label]; changed(); },
          });
          cb.set(draft.specs[sp.label] || '', !!draft.specs[sp.label] && !options.includes(draft.specs[sp.label]));
        } else {
          const el = $(uid + 'spec' + i);
          el.addEventListener('input', () => { const v = el.value.trim(); if (v) draft.specs[sp.label] = v; else delete draft.specs[sp.label]; changed(); });
        }
      });
      changed();
    }
    function syncHint() {
      const eg = $(uid + 'eg'); if (!eg) return;
      const k = draft.segment || '';
      eg.textContent = ID_HINTS[k] || (k ? VEHICLE_HINT : '');
    }

    const typeSel = $(uid + 'type');
    if (typeSel) typeSel.addEventListener('change', () => {
      draft.segment = typeSel.value; draft.brand = ''; draft.brandCustom = false; draft.model = ''; draft.modelCustom = false; draft.specs = {};
      syncBrand(); syncModel(); syncSpecs(); syncHint(); changed();
    });
    const ident = $(uid + 'ident'), extra = $(uid + 'extra');
    ident.value = draft.identifier || ''; extra.value = draft.extra || '';
    ident.addEventListener('input', () => { draft.identifier = ident.value; changed(); });
    extra.addEventListener('input', () => { draft.extra = extra.value; changed(); });
    if (o.onEnter) extra.addEventListener('keydown', e => { if (e.key === 'Enter') o.onEnter(); });

    syncBrand(); syncModel(); syncSpecs(); syncHint();

    const read = () => {
        const seg = segOf();
        const variant = seg ? seg.specs.filter(s => s.pick && draft.specs[s.label]).map(s => `${s.name} ${draft.specs[s.label]}`).join(' · ') : '';
        const cm = catalogModel();
        return {
          segment: draft.segment || '', brand: (draft.brand || '').trim(), model: (draft.model || '').trim(),
          variant: variant.slice(0, 200), identifier: (draft.identifier || '').trim(), extra: (draft.extra || '').trim(),
          inCatalog: !!cm, modelId: cm ? cm.id : 0,
        };
    };
    const ctl = {
      draft,
      peek: read,   // what is chosen so far, without finishing a half-typed field
      get() { brandCb.get(); modelCb.get(); return read(); },
      validate() {
        const v = ctl.get();
        if (multi && !v.segment) return 'Choose the product type first.';
        if (!v.brand) return 'Choose or type the brand.';
        if (!v.model) return 'Choose or type the model.';
        if (!v.identifier) return 'Type the serial / registration number.';
        return '';
      },
      focusFirst() { (multi && !draft.segment ? typeSel : (draft.brand ? (draft.model ? ident : modelCb.input) : brandCb.input))?.focus(); },
    };
    pfs[host.id] = ctl;
    return ctl;
  };
  VC.form = id => pfs[id] || null;
  VC.unmount = id => { delete pfs[id]; };

  // ---------------------------------------------------------------- issue picker (priced list + own words)
  // Options for the combo, from a price-list response ({matched, issues}). `skip` hides issues already added.
  VC.issueOptions = function (data, skip) {
    if (!data || !data.issues) return [];
    const seen = new Set((skip || []).map(s => String(s).toLowerCase()));
    return data.issues.filter(r => !seen.has(r.label.toLowerCase())).map(r => ({
      value: r.label, label: r.label,
      sub: r.service && r.label.indexOf(r.service) < 0 ? r.service : '',
      right: has(r.amount) ? inr(r.amount) : 'quote after check',
      id: r.id, amount: r.amount,
    }));
  };
  // Small price tag shown next to an issue in the request form.
  VC.chipFor = function (assetId, title) {
    const d = VC.issuesCached(assetId);
    if (!d) return '';
    const row = VC.priceFor(assetId, title);
    return row ? `<span class="vc-chip" title="${E(row.service || '')}">${inr(row.amount)}</span>` : '<span class="vc-chip q">price after diagnosis</span>';
  };
  // Estimated total for the issues in the request form.
  VC.estimateHtml = function (assetId, titles) {
    const d = VC.issuesCached(assetId);
    if (!d || !titles.length) return '';
    let total = 0, priced = 0;
    titles.forEach(t => { const r = VC.priceFor(assetId, t); if (r && has(r.amount)) { total += r.amount; priced++; } });
    const left = titles.length - priced;
    return `<div class="vc-est"><span>🧾 Estimated price from our price list${left ? `<br><small style="color:#fcd34d">${left} issue${left > 1 ? 's' : ''} will be priced after diagnosis</small>` : ''}</span><b>${priced ? inr(total) : '—'}</b></div>
      <p class="pf-note">This is an estimate. If parts are needed you will see the price and approve it before any repair starts. The final charge is shown at delivery.</p>`;
  };

  // ---------------------------------------------------------------- customer: cost breakdown for one service request
  const KIND = { estimate: 'Estimate', quoted: 'Quoted', final: 'Final', pending: 'Not priced yet' };
  function stepOf(cost) {
    const items = cost.items || [];
    if (cost.is_final) return 3;
    if (items.length && items.every(i => i.kind === 'final')) return 3;
    if (items.some(i => i.kind === 'quoted' || i.kind === 'final')) return 2;
    return 1;
  }
  VC.costCardHtml = function (r) {
    const cost = r && r.cost;
    if (!cost || !(cost.items || []).length) return '';
    const fin = !!cost.is_final;
    const step = stepOf(cost);
    const steps = [['List price', 'Estimate when you register'], ['Parts / repair quote', 'You approve it first'], ['Final charge', 'Shown at delivery']];
    const rows = cost.items.map(i => {
      const trail = [];
      if (has(i.estimate)) trail.push(`List ${inr(i.estimate)}`);
      if (has(i.quote)) trail.push(`Quoted ${inr(i.quote)}`);
      if (has(i.final)) trail.push(i.final === 0 ? 'No charge' : `Final ${inr(i.final)}`);
      const amt = has(i.amount) ? (i.kind === 'final' && i.amount === 0 ? 'No charge' : inr(i.amount)) : '—';
      return `<div class="vc-row">
        <div class="vc-t"><b>${E(i.title)}</b><small>${i.service ? E(i.service) + ' · ' : ''}${E(i.status)}</small>${trail.length > 1 ? `<small class="vc-trail">${trail.map(E).join(' → ')}</small>` : ''}</div>
        <div class="vc-a"><span class="vc-amt">${amt}</span><span class="vc-k ${E(i.kind)}">${E(KIND[i.kind] || i.kind)}</span></div></div>`;
    }).join('');
    return `<div class="vc-cost${fin ? ' is-final' : ''}">
      <div class="vc-cost-h"><b>${fin ? '🧾 Your final bill' : '🧾 Cost breakdown'}</b><span class="vc-badge ${fin ? 'fin' : ''}">${fin ? 'Final amount' : 'Estimate, may change'}</span></div>
      <ol class="vc-steps">${steps.map((s, i) => { const done = i + 1 < step || (fin && i + 1 === step); return `<li class="${done ? 'done' : i + 1 === step ? 'cur' : ''}"><span>${done ? '✓' : i + 1}</span><div><b>${s[0]}</b><small>${s[1]}</small></div></li>`; }).join('')}</ol>
      <div class="vc-rows">${rows}</div>
      <div class="vc-total"><span>${fin ? 'Total amount to pay' : (cost.unpriced ? 'Total so far' : 'Estimated total')}</span><b>${inr(cost.total)}</b></div>
      ${cost.unpriced ? `<p class="pf-note" style="margin:8px 0 0">${cost.unpriced} issue${cost.unpriced > 1 ? 's are' : ' is'} not priced yet. ${fin ? 'Please ask the service centre about the remaining charge.' : 'The price is shared after diagnosis and added to this total.'}</p>` : ''}
    </div>`;
  };
  // One-line price tag for a complaint in the tracker.
  VC.complaintPriceHtml = function (c) {
    if (has(c.final_amount)) return `<span class="vc-chip">${c.final_amount === 0 ? 'No charge' : 'Final ' + inr(c.final_amount)}</span>`;
    if (has(c.parts_cost)) return `<span class="vc-chip">Quoted ${inr(c.parts_cost)}</span>`;
    if (has(c.est_amount)) return `<span class="vc-chip" title="${E(c.service_name || '')}">Estimate ${inr(c.est_amount)}</span>`;
    return '<span class="vc-chip q">Price after diagnosis</span>';
  };
  // Parts price total for the parts step of the roadmap.
  VC.partsTotal = function (r) {
    let t = 0, any = false;
    (r.complaints || []).forEach(c => { if ((c.parts_approval === 'Pending' || c.parts_approval === 'Approved') && has(c.parts_cost)) { t += c.parts_cost; any = true; } });
    return any ? t : null;
  };

  // ---------------------------------------------------------------- technician: price fields for one issue
  VC.techPriceHtml = function (c, r, dr, canWork) {
    const data = r.asset_id ? VC.issuesCached(r.asset_id) : null;
    const rows = data && data.matched ? data.issues : [];
    const dis = canWork ? '' : 'disabled';
    const cid = E(c.id);
    const curId = dr.pi !== undefined ? Number(dr.pi) : (c.price_id || 0);
    const pcVal = dr.pc !== undefined ? dr.pc : (has(c.parts_cost) ? c.parts_cost : '');
    const finVal = dr.fin !== undefined ? dr.fin : (has(c.final_amount) ? c.final_amount : '');
    const listSel = rows.length ? `<div style="flex:1.6;min-width:210px"><label class="flabel" for="pi-${cid}">Price-list item</label>
      <select id="pi-${cid}" data-cur="${c.price_id || 0}" style="margin:0" ${dis} onchange="techDraftSet('${cid}','pi',this.value)">
        <option value="0" ${curId ? '' : 'selected'}>${c.price_id ? 'Keep as registered' : 'No list item (own wording)'}</option>
        ${rows.map(x => `<option value="${x.id}" ${x.id === curId ? 'selected' : ''}>${E(x.label)} · ${inr(x.amount)}</option>`).join('')}
      </select></div>` : '';
    const est = has(c.est_amount) ? `List price <b>${inr(c.est_amount)}</b>${c.service_name ? ' · ' + E(c.service_name) : ''}` : 'No list price for this issue: enter the amount yourself.';
    return `<div class="vc-tech">
      <div class="vc-tech-h">💰 Price <span>${est}</span></div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end">
        ${listSel}
        <div style="flex:1;min-width:130px"><label class="flabel" for="pc-${cid}">Parts / repair price ₹</label>
          <input id="pc-${cid}" style="margin:0" inputmode="numeric" placeholder="${has(c.est_amount) ? 'list: ' + c.est_amount : 'amount'}" value="${E(pcVal)}" ${dis} oninput="techDraftSet('${cid}','pc',this.value)"></div>
        <div style="flex:1;min-width:130px"><label class="flabel" for="fin-${cid}">Final charge ₹</label>
          <input id="fin-${cid}" style="margin:0" inputmode="numeric" placeholder="auto" value="${E(finVal)}" ${dis} oninput="techDraftSet('${cid}','fin',this.value)"></div>
      </div>
      <div class="pf-eg" style="margin:6px 0 0">The parts price is what the customer approves before repair. The final charge defaults to it (or the list price) when you mark the work completed, and can never be more than the approved price.</div>
    </div>`;
  };
  // Reads the three price fields of one issue. Returns {pi, pc, fin} or {error}.
  VC.techPriceRead = function (cid) {
    const pcEl = document.getElementById(`pc-${cid}`), finEl = document.getElementById(`fin-${cid}`);
    if (!pcEl && !finEl) return { pi: 0, pc: null, fin: null };
    const pc = VC.parseMoney(pcEl ? pcEl.value : ''), fin = VC.parseMoney(finEl ? finEl.value : '');
    if (Number.isNaN(pc)) return { error: 'The parts price must be a whole number of rupees (for example 2500).' };
    if (Number.isNaN(fin)) return { error: 'The final charge must be a whole number of rupees (for example 2500).' };
    const selEl = document.getElementById(`pi-${cid}`);
    const sel = Number(selEl?.value || 0) || 0;
    return { pi: sel && sel !== (Number(selEl.dataset.cur) || 0) ? sel : 0, pc, fin };
  };

  // ---------------------------------------------------------------- technician walk-in: product + priced issue
  VC.mountWalkIn = async function (company) {
    const host = $('walkProd'); if (!host) return;
    const draft = state.walkDraft = state.walkDraft || {};
    if (state.walkCompany !== company) { state.walkCompany = company; Object.keys(draft).forEach(k => delete draft[k]); state.walkIssue = null; }
    let issueData = null, issueKey = '', ctl = null;
    const issueHost = $('walkIssueBox');
    const priceEl = $('walkPrice');
    const showPrice = () => {
      if (!priceEl) return;
      const w = state.walkIssue;
      const o = w && w.title && issueData && issueData.matched ? issueData.issues.find(x => x.label === w.title) : null;
      priceEl.innerHTML = o && has(o.amount) ? `<div class="pf-price"><span>Standard price: ${E(o.label)}<br><small>${E(o.service || '')}</small></span><b>${inr(o.amount)}</b></div>`
        : (w && w.title ? '<div class="pf-price none"><span>Not on the price list for this product</span><b>quote after diagnosis</b></div>' : '');
    };
    const issueCb = issueHost ? makeCombo(issueHost, {
      placeholder: 'Pick a common issue, or choose Other to type it', maxlength: 200, allowOther: true, otherLabel: 'Other issue', inputId: 'walkTitle',
      emptyText: 'Choose the product first to see its issues.',
      getOptions: () => VC.issueOptions(issueData),
      onChange: s => {
        const o = !s.custom && s.value ? VC.issueOptions(issueData).find(x => x.value === s.value) : null;
        state.walkIssue = s.value ? { title: s.value, custom: s.custom, priceId: o && issueData && issueData.matched ? (o.id || 0) : 0 } : null;
        showPrice();
      },
    }) : null;
    async function loadIssuesFor(v) {
      const key = v.modelId ? 'm' + v.modelId : (v.segment ? 's' + v.segment : '');
      if (key === issueKey) return;
      issueKey = key;
      if (!key) issueData = null;
      else {
        const d = await getIssues(v.modelId ? { model_id: v.modelId } : { segment: v.segment });
        if (key !== issueKey) return;
        issueData = d;
      }
      if (issueCb) issueCb.set(state.walkIssue ? state.walkIssue.title : '', state.walkIssue ? state.walkIssue.custom : false);
      showPrice();
    }
    ctl = await VC.mountProduct(host, {
      company, draft, labels: { brand: 'Brand', model: 'Model', id: 'Serial / registration number', extra: 'Extra details' },
      onChange: () => { if (ctl) loadIssuesFor(ctl.peek()); },
    });
    if (ctl) {
      if (issueCb && state.walkIssue) issueCb.set(state.walkIssue.title, state.walkIssue.custom);
      loadIssuesFor(ctl.get());
    }
  };
  // Everything the walk-in request needs from the product and issue fields.
  VC.walkRead = function () {
    const ctl = VC.form('walkProd');
    if (!ctl) return null;
    const err = ctl.validate();
    const v = ctl.get();
    const w = state.walkIssue || {};
    const title = (document.getElementById('walkTitle')?.value || '').trim();
    return { error: err || (title ? '' : 'Choose or type the issue.'), product: v, title, priceId: !w.custom && title === w.title ? (w.priceId || 0) : 0 };
  };
  VC.walkReset = function (company) { state.walkDraft = {}; state.walkIssue = null; state.walkCompany = ''; return VC.mountWalkIn(company); };

  // ---------------------------------------------------------------- admin: product list and prices
  const A = { seg: null, ov: null, list: null, q: '', brand: '', offset: 0, limit: 25, seq: 0, timer: null };
  const P = { model: null, rows: [], orig: {}, busy: false, copyOpen: false, copyRes: [], copyQ: '' };
  VC.adm = {};
  const admOn = () => state.user && state.user.role === 'admin' && state.adminTab === 'catalog';

  function closeAdmModal() { const o = $('vcAdmOv'); if (o) o.remove(); if (!document.querySelector('.svc-ov')) document.body.classList.remove('svc-lock'); }
  function admModal(html, wide) {
    closeAdmModal();
    const ov = document.createElement('div');
    ov.id = 'vcAdmOv'; ov.className = 'svc-ov'; ov.style.zIndex = '9300';
    ov.innerHTML = `<div class="svc-modal" role="dialog" aria-modal="true" style="width:min(${wide || 580}px,100%)">${html}</div>`;
    ov.addEventListener('mousedown', e => { if (e.target === ov && !P.busy) VC.adm.close(); });
    document.body.appendChild(ov); document.body.classList.add('svc-lock');
    return ov;
  }
  document.addEventListener('keydown', e => { if (e.key === 'Escape' && $('vcAdmOv') && !listEl && !P.busy) VC.adm.close(); });
  VC.adm.close = function () { if (P.busy) return; closeAdmModal(); P.model = null; };

  VC.adminRender = async function () {
    const el = $('mainContent'); if (!el) return;
    const seq = ++A.seq;
    if (!A.ov) el.innerHTML = '<div class="card">Loading the product list…</div>';
    const r = await api('/api/admin/catalog/overview');
    if (seq !== A.seq || !admOn()) return;
    if (!r.ok) { el.innerHTML = `<div class="card" style="color:#fca5a5"><b>Could not load the product list:</b> ${E(r.error)} <button class="btn" onclick="VC.adminRender()">Retry</button></div>`; return; }
    A.ov = r.data.segments || [];
    if (!A.seg || !A.ov.some(s => s.key === A.seg)) A.seg = A.ov.length ? A.ov[0].key : null;
    drawAdminShell();
    await loadAdminList();
  };

  function segInfo() { return (A.ov || []).find(s => s.key === A.seg) || null; }
  const segButtons = () => (A.ov || []).map(s => `<button class="vca-seg ${s.key === A.seg ? 'on' : ''}" onclick="VC.adm.pickSeg(this.dataset.k)" data-k="${E(s.key)}"><b>${E(s.label)}</b><small>${s.models.toLocaleString('en-IN')} models · ${s.prices.toLocaleString('en-IN')} prices</small></button>`).join('') || '<p class="pf-note">No product types found.</p>';
  function drawAdminShell() {
    if (!admOn()) return;
    const el = $('mainContent');
    const total = (A.ov || []).reduce((a, s) => ({ m: a.m + s.models, p: a.p + s.prices }), { m: 0, p: 0 });
    el.innerHTML = `
      <div class="vca">
        <div class="vca-head"><div><h3>🗂️ Product &amp; Price List</h3>
          <p>Edit the brands, models and service prices here. Customers and technicians see every change in their forms and price lists straight away. ${total.m.toLocaleString('en-IN')} models · ${total.p.toLocaleString('en-IN')} prices.</p></div>
          <button class="btn" onclick="VC.adminRender()">↻ Refresh</button></div>
        <div class="vca-segs">${segButtons()}</div>
        <div class="card vca-card">
          <div class="vca-bar">
            <input id="vcaQ" type="search" placeholder="Search brand or model…" value="${E(A.q)}" oninput="VC.adm.search(this.value)" aria-label="Search models">
            <select id="vcaBrand" onchange="VC.adm.pickBrand(this.value)" aria-label="Filter by brand"><option value="">All brands</option></select>
            <button class="btn btn-primary" onclick="VC.adm.editModel(0)">➕ Add model</button>
            <button class="btn" onclick="VC.adm.adjust()">％ Change prices</button>
          </div>
          <div id="vcaList"><div class="pf-load">Loading…</div></div>
        </div>
      </div>`;
  }

  async function loadAdminList() {
    if (!A.seg || !admOn()) return;
    const seq = ++A.seq;
    const qs = new URLSearchParams({ segment: A.seg, q: A.q, brand: A.brand, limit: A.limit, offset: A.offset });
    const r = await api('/api/admin/catalog/models?' + qs);
    if (seq !== A.seq || !admOn()) return;
    const box = $('vcaList'); if (!box) return;
    if (!r.ok) { box.innerHTML = `<p class="svc-err">${E(r.error)} <button class="btn" onclick="VC.adm.reload()">Retry</button></p>`; return; }
    A.list = r.data;
    const sel = $('vcaBrand');
    if (sel) sel.innerHTML = '<option value="">All brands</option>' + (r.data.brands || []).map(b => `<option value="${E(b)}" ${b.toLowerCase() === A.brand.toLowerCase() ? 'selected' : ''}>${E(b)}</option>`).join('');
    const sp = (r.data.segment && r.data.segment.specs) || [];
    const rows = r.data.models.map(m => `<tr>
      <td><b>${E(m.brand)}</b></td><td>${E(m.model)}</td>
      <td style="color:var(--muted)">${sp.map(s => m.specs[s.label] ? `${E(s.name)}: ${E(m.specs[s.label])}` : '').filter(Boolean).join('<br>') || '—'}</td>
      <td>${m.price_count ? `<span class="vc-chip">${m.price_count} prices</span>` : '<span class="vc-chip q">no prices</span>'}</td>
      <td style="white-space:nowrap"><button class="btn" style="padding:4px 10px;font-size:12px" onclick="VC.adm.prices(${m.id})">💲 Prices</button>
        <button class="btn" style="padding:4px 10px;font-size:12px" onclick="VC.adm.editModel(${m.id})">✏️ Edit</button>
        <button class="btn" style="padding:4px 10px;font-size:12px" onclick="VC.adm.askDelete(${m.id})" aria-label="Delete model">🗑</button></td></tr>`).join('');
    const from = r.data.total ? A.offset + 1 : 0, to = Math.min(A.offset + A.limit, r.data.total);
    box.innerHTML = `<div class="table-wrap" style="max-height:560px"><table class="adm-table">
        <thead><tr><th>Brand</th><th>Model</th><th>Configuration options</th><th>Price list</th><th>Actions</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:22px">No models match. Use “Add model” to create one.</td></tr>'}</tbody></table></div>
      <div class="vca-pager"><span>${from}–${to} of ${r.data.total.toLocaleString('en-IN')}</span>
        <span><button class="btn" ${A.offset <= 0 ? 'disabled' : ''} onclick="VC.adm.page(-1)">← Previous</button> <button class="btn" ${to >= r.data.total ? 'disabled' : ''} onclick="VC.adm.page(1)">Next →</button></span></div>`;
  }
  VC.adm.reload = loadAdminList;
  VC.adm.pickSeg = k => { A.seg = k; A.q = ''; A.brand = ''; A.offset = 0; drawAdminShell(); loadAdminList(); };
  VC.adm.pickBrand = b => { A.brand = b; A.offset = 0; loadAdminList(); };
  VC.adm.search = v => { A.q = v.trim(); A.offset = 0; clearTimeout(A.timer); A.timer = setTimeout(loadAdminList, 300); };
  VC.adm.page = d => { A.offset = Math.max(0, A.offset + d * A.limit); loadAdminList(); };
  async function refreshCounts() {
    const r = await api('/api/admin/catalog/overview');
    if (!r.ok) return;
    A.ov = r.data.segments || A.ov;
    const sg = document.querySelector('.vca-segs');
    if (admOn() && sg) sg.innerHTML = segButtons();
  }

  // ----- add / edit a model
  VC.adm.editModel = function (id) {
    const seg = segInfo(); if (!seg) return;
    const m = id && A.list ? (A.list.models.find(x => x.id === id) || null) : null;
    if (id && !m) return;
    const brands = (A.list && A.list.brands) || [];
    admModal(`
      <header><div><h3>${m ? '✏️ Edit model' : '➕ Add a model'}</h3><p>${E(seg.label)}. It appears in the brand and model lists straight after you save.</p></div><button class="svc-x" aria-label="Close" onclick="VC.adm.close()">✕</button></header>
      <div class="svc-body">
        <label class="flabel" for="vcmBrand">Brand *</label><input id="vcmBrand" list="vcmBrands" maxlength="60" value="${E(m ? m.brand : A.brand)}" autocomplete="off">
        <datalist id="vcmBrands">${brands.map(b => `<option value="${E(b)}">`).join('')}</datalist>
        <label class="flabel" for="vcmModel">Model *</label><input id="vcmModel" maxlength="80" value="${E(m ? m.model : '')}" autocomplete="off">
        ${seg.specs.map((s, i) => `<label class="flabel" for="vcmS${i}">${E(s.name)} options${s.pick ? ' (separate the choices with commas, e.g. 8GB, 16GB)' : ''}</label><input id="vcmS${i}" maxlength="200" value="${E(m ? (m.specs[s.label] || '') : '')}" autocomplete="off">`).join('')}
        <p class="svc-err" id="vcmErr" style="display:none"></p>
        ${m ? '' : '<p class="pf-note">After adding, the price editor opens so you can enter its service prices (or copy them from a similar model).</p>'}
      </div>
      <footer><button class="btn" onclick="VC.adm.close()">Cancel</button><button class="btn btn-primary" id="vcmSave" onclick="VC.adm.saveModel(${id || 0})">Save</button></footer>`);
    setTimeout(() => $(m ? 'vcmModel' : 'vcmBrand')?.focus(), 0);
  };
  VC.adm.saveModel = async function (id) {
    if (P.busy) return;
    const seg = segInfo(); if (!seg) return;
    const val = i => ($(i)?.value || '').trim();
    if (!val('vcmBrand') || !val('vcmModel')) { showErr('Brand and model are required.'); return; }
    const specs = {}; seg.specs.forEach((s, i) => { const v = val('vcmS' + i); if (v) specs[s.label] = v; });
    P.busy = true; const b = $('vcmSave'); if (b) b.disabled = true; showErr('');
    let newId = 0;
    try {
      const body = { segment: A.seg, brand: val('vcmBrand'), model: val('vcmModel'), specs };
      const r = id ? await api('/api/admin/catalog/models/' + id, jsonOpts('PUT', body)) : await api('/api/admin/catalog/models', jsonOpts('POST', body));
      if (!r.ok) { showErr(r.error); return; }
      newId = id ? 0 : (r.data.id || 0);
      VC.invalidate();
      closeAdmModal();
      toast(id ? 'Model updated ✓' : 'Model added ✓', 'ok');
      if (!id) { A.q = ''; A.brand = ''; A.offset = 0; }
    } finally { P.busy = false; const bb = $('vcmSave'); if (bb) bb.disabled = false; }
    await loadAdminList(); refreshCounts();
    if (newId) VC.adm.prices(newId, true);
  };

  // ----- delete a model
  VC.adm.askDelete = function (id) {
    const m = A.list && A.list.models.find(x => x.id === id); if (!m) return;
    admModal(`<header><div><h3>🗑 Delete this model?</h3><p>${E(m.brand)} ${E(m.model)}</p></div><button class="svc-x" aria-label="Close" onclick="VC.adm.close()">✕</button></header>
      <div class="svc-body"><p style="font-size:13.5px;line-height:1.6">This removes the model and its ${m.price_count} service price${m.price_count === 1 ? '' : 's'} from the lists. Customers who already saved this product keep it, but it will no longer have list prices. This cannot be undone.</p><p class="svc-err" id="vcmErr" style="display:none"></p></div>
      <footer><button class="btn" onclick="VC.adm.close()">Keep it</button><button class="btn btn-primary" style="background:#dc2626;border-color:#dc2626" id="vcmSave" onclick="VC.adm.doDelete(${id})">Delete</button></footer>`);
  };
  VC.adm.doDelete = async function (id) {
    if (P.busy) return; P.busy = true;
    const b = $('vcmSave'); if (b) b.disabled = true;
    try {
      const r = await api('/api/admin/catalog/models/' + id, { method: 'DELETE' });
      if (!r.ok) { showErr(r.error); return; }
      VC.invalidate(); closeAdmModal(); toast('Model deleted ✓', 'ok');
      if (A.list && A.list.models.length === 1 && A.offset > 0) A.offset = Math.max(0, A.offset - A.limit);
    } finally { P.busy = false; const bb = $('vcmSave'); if (bb) bb.disabled = false; }
    await loadAdminList(); refreshCounts();
  };

  // ----- edit the service prices of one model
  VC.adm.prices = async function (id, isNew) {
    if (P.busy) return;
    admModal('<header><div><h3>💲 Service prices</h3><p>Loading…</p></div><button class="svc-x" aria-label="Close" onclick="VC.adm.close()">✕</button></header><div class="svc-body"><div class="pf-load">Loading…</div></div>', 900);
    const r = await api(`/api/admin/catalog/models/${id}/prices`);
    if (!$('vcAdmOv')) return;
    if (!r.ok) { closeAdmModal(); toast(r.error); return; }
    P.model = r.data.model; P.copyOpen = false; P.copyRes = []; P.copyQ = '';
    P.rows = r.data.prices.map(p => ({ id: p.id, issue: p.issue, service: p.service, amount: String(p.amount), del: false }));
    P.orig = {}; r.data.prices.forEach(p => { P.orig[p.id] = { issue: p.issue, service: p.service, amount: String(p.amount) }; });
    drawPrices(isNew ? 'New model added. Enter its prices below, or copy them from a similar model.' : '');
  };
  function drawPrices(msg) {
    if (!$('vcAdmOv') || !P.model) return;
    const m = P.model, live = P.rows.filter(x => !x.del).length;
    admModal(`
      <header><div><h3>💲 Service prices</h3><p>${E(m.brand)} ${E(m.model)} · ${live} item${live === 1 ? '' : 's'}. Customers see these as their estimate. Amounts are whole rupees.</p></div><button class="svc-x" aria-label="Close" onclick="VC.adm.close()">✕</button></header>
      <div class="svc-body">
        ${msg ? `<p class="pf-note" style="color:#86efac">${E(msg)}</p>` : ''}
        <div class="vca-prices">
          <div class="vca-ph"><span>Issue the customer sees</span><span>Service / repair done</span><span>Price ₹</span><span></span></div>
          ${P.rows.map((x, i) => x.del ? '' : `<div class="vca-pr">
            <input aria-label="Issue" maxlength="200" value="${E(x.issue)}" oninput="VC.adm.pEdit(${i},'issue',this.value)" placeholder="e.g. Screen cracked">
            <input aria-label="Service" maxlength="200" value="${E(x.service)}" oninput="VC.adm.pEdit(${i},'service',this.value)" placeholder="e.g. Display replacement">
            <input aria-label="Price" inputmode="numeric" value="${E(x.amount)}" oninput="VC.adm.pEdit(${i},'amount',this.value)" placeholder="0">
            <button class="btn" style="padding:6px 9px" aria-label="Remove row" onclick="VC.adm.pDel(${i})">✕</button></div>`).join('') || '<p class="pf-note">No prices yet. Add a row below.</p>'}
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px"><button class="btn" onclick="VC.adm.pAdd()">➕ Add a price row</button><button class="btn" onclick="VC.adm.copyToggle()">📋 Copy prices from another model</button></div>
        ${P.copyOpen ? `<div class="vca-copy"><input id="vcaCopyQ" type="search" placeholder="Search the model to copy from…" value="${E(P.copyQ)}" oninput="VC.adm.copySearch(this.value)">
          <div>${copyRowsHtml()}</div></div>` : ''}
        <p class="svc-err" id="vcmErr" style="display:none"></p>
      </div>
      <footer><button class="btn" onclick="VC.adm.close()">Close</button><button class="btn btn-primary" id="vcmSave" onclick="VC.adm.savePrices()">💾 Save prices</button></footer>`, 900);
  }
  function copyRowsHtml() {
    return P.copyRes.map(x => `<div class="vca-cr"><span><b>${E(x.brand)}</b> ${E(x.model)} <small style="color:var(--muted)">${x.price_count} prices</small></span><button class="btn" style="padding:3px 10px;font-size:12px" onclick="VC.adm.copyFrom(${x.id})">Copy</button></div>`).join('')
      || (P.copyQ ? '<p class="pf-note">No match with prices.</p>' : '<p class="pf-note">Type a brand or model. Only rows this model does not have yet are added.</p>');
  }
  VC.adm.pEdit = (i, k, v) => { if (P.rows[i]) P.rows[i][k] = v; };
  VC.adm.pDel = i => { const x = P.rows[i]; if (!x) return; if (x.id) x.del = true; else P.rows.splice(i, 1); drawPrices(''); };
  VC.adm.pAdd = () => {
    P.rows.push({ id: 0, issue: '', service: '', amount: '', del: false }); drawPrices('');
    setTimeout(() => { const rows = document.querySelectorAll('.vca-pr'); const last = rows[rows.length - 1]; if (last) { last.scrollIntoView({ block: 'nearest' }); last.querySelector('input')?.focus(); } }, 0);
  };
  VC.adm.copyToggle = () => { P.copyOpen = !P.copyOpen; drawPrices(''); if (P.copyOpen) setTimeout(() => $('vcaCopyQ')?.focus(), 0); };
  let copyTimer = null;
  VC.adm.copySearch = q => {
    P.copyQ = q.trim(); clearTimeout(copyTimer);
    copyTimer = setTimeout(async () => {
      if (!P.model) return;
      if (!P.copyQ) P.copyRes = [];
      else {
        const r = await api('/api/admin/catalog/models?' + new URLSearchParams({ segment: P.model.segment, q: P.copyQ, limit: 8 }));
        P.copyRes = r.ok ? r.data.models.filter(x => x.id !== P.model.id && x.price_count > 0) : [];
      }
      const box = document.querySelector('.vca-copy > div'); if (box) box.innerHTML = copyRowsHtml();   // only the results, so the search box keeps focus
    }, 300);
  };
  function dirty() {
    return P.rows.some(x => x.del || (x.id ? (x.issue !== (P.orig[x.id] || {}).issue || x.service !== (P.orig[x.id] || {}).service || x.amount !== (P.orig[x.id] || {}).amount)
      : !!(x.issue || x.service || x.amount)));
  }
  VC.adm.copyFrom = async function (srcId) {
    if (P.busy || !P.model) return;
    if (dirty()) { showErr('Save your edits first, then copy.'); return; }
    P.busy = true;
    const id = P.model.id; let added = 0;
    try {
      const r = await api(`/api/admin/catalog/models/${id}/copy-prices`, jsonOpts('POST', { source_model_id: srcId }));
      if (!r.ok) { showErr(r.error); return; }
      VC.invalidate(); added = r.data.added || 0;
    } finally { P.busy = false; }
    toast(added ? `Copied ${added} price rows ✓` : 'Nothing new to copy: this model already has them.', added ? 'ok' : 'error');
    await VC.adm.prices(id); loadAdminList(); refreshCounts();
  };
  function showErr(t) { const e = $('vcmErr'); if (e) { e.textContent = t; e.style.display = t ? '' : 'none'; if (t) e.scrollIntoView({ block: 'nearest' }); } else if (t) toast(t); }
  VC.adm.savePrices = async function () {
    if (P.busy || !P.model) return;
    const norm = s => String(s || '').replace(/\s+/g, ' ').trim();
    const seen = new Set(), updates = [], adds = [], deletes = [];
    for (const x of P.rows.filter(r => !r.del)) {
      const issue = norm(x.issue), service = norm(x.service), amt = VC.parseMoney(x.amount);
      if (!x.id && !issue && !service && String(x.amount).trim() === '') continue;   // an untouched empty new row
      if (!issue) { showErr('Every row needs an issue.'); return; }
      if (!service) { showErr(`“${issue}” needs a service / repair name.`); return; }
      if (amt === null || Number.isNaN(amt)) { showErr(`“${issue}”: enter the price as a whole number of rupees (0 to ${MAX_MONEY.toLocaleString('en-IN')}).`); return; }
      const k = issue.toLowerCase() + '|' + service.toLowerCase();
      if (seen.has(k)) { showErr(`“${issue} — ${service}” appears twice. Change one of them.`); return; }
      seen.add(k);
      const row = { id: x.id || 0, issue, service, amount: amt };
      if (!x.id) adds.push(row);
      else { const o = P.orig[x.id] || {}; if (o.issue !== issue || o.service !== service || Number(o.amount) !== amt) updates.push(row); }
    }
    P.rows.filter(x => x.del && x.id).forEach(x => deletes.push(x.id));
    if (!updates.length && !adds.length && !deletes.length) { showErr(''); toast('No changes to save.', 'ok'); return; }
    P.busy = true; const b = $('vcmSave'); if (b) { b.disabled = true; b.textContent = 'Saving…'; } showErr('');
    const id = P.model.id; let ok = false;
    try {
      const r = await api(`/api/admin/catalog/models/${id}/prices`, jsonOpts('POST', { updates, adds, deletes }));
      if (!r.ok) { showErr(r.error); return; }
      VC.invalidate(); ok = true;
    } finally { P.busy = false; const bb = $('vcmSave'); if (bb) { bb.disabled = false; bb.textContent = '💾 Save prices'; } }
    if (ok) { toast('Prices saved ✓', 'ok'); await VC.adm.prices(id); loadAdminList(); refreshCounts(); }
  };

  // ----- change prices by a percentage
  VC.adm.adjust = function () {
    const seg = segInfo(); if (!seg) return;
    const brand = A.brand;
    admModal(`<header><div><h3>％ Change prices</h3><p>Raise or lower every service price in one go. Amounts are rounded to whole rupees.</p></div><button class="svc-x" aria-label="Close" onclick="VC.adm.close()">✕</button></header>
      <div class="svc-body">
        <label class="flabel" for="vcjScope">Apply to</label>
        <select id="vcjScope"><option value="seg">All ${E(seg.label)} models (${seg.models.toLocaleString('en-IN')})</option>${brand ? `<option value="brand" selected>All ${E(brand)} models in this type</option>` : ''}</select>
        <label class="flabel" for="vcjPct">Change by percent (for example 10 to raise by 10%, -5 to lower by 5%)</label>
        <input id="vcjPct" inputmode="decimal" placeholder="10" autocomplete="off">
        <p class="pf-note">Allowed from -90 to 500. This changes the list prices only. Requests that already have a price keep it.</p>
        <p class="svc-err" id="vcmErr" style="display:none"></p>
      </div>
      <footer><button class="btn" onclick="VC.adm.close()">Cancel</button><button class="btn btn-primary" id="vcmSave" onclick="VC.adm.doAdjust()">Apply</button></footer>`);
    setTimeout(() => $('vcjPct')?.focus(), 0);
  };
  VC.adm.doAdjust = async function () {
    if (P.busy) return;
    const raw = String($('vcjPct')?.value || '').replace(/,/g, '').trim();
    const pct = Number(raw);
    if (!raw || !isFinite(pct) || pct === 0 || pct < -90 || pct > 500) { showErr('Enter a percentage from -90 to 500 (not 0).'); return; }
    const scope = $('vcjScope')?.value;
    if (!window.confirm(`Change every price in this selection by ${pct > 0 ? '+' : ''}${pct}%?`)) return;
    P.busy = true; const b = $('vcmSave'); if (b) b.disabled = true;
    let changed = -1;
    try {
      const r = await api('/api/admin/catalog/prices/adjust', jsonOpts('POST', { segment: A.seg, brand: scope === 'brand' ? A.brand : '', percent: pct }));
      if (!r.ok) { showErr(r.error); return; }
      VC.invalidate(); changed = r.data.changed || 0; closeAdmModal();
    } finally { P.busy = false; const bb = $('vcmSave'); if (bb) bb.disabled = false; }
    if (changed >= 0) { toast(`${changed.toLocaleString('en-IN')} prices updated ✓`, 'ok'); loadAdminList(); }
  };
})();