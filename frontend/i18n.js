/* AgentRange presentation-only localization. No request, prompt or evidence mutation. */
(() => {
  'use strict';
  const KEY = 'agentrange.language', supported = new Set(['zh-CN', 'en']);
  const dictionary = window.AGENTRANGE_EN || {};
  const han = /[\u3400-\u9fff]/;
  const escapeRegex = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const phrases = Object.keys(dictionary).filter(k => k.length > 1).sort((a, b) => b.length - a.length);
  const pattern = phrases.length ? new RegExp(phrases.map(escapeRegex).join('|'), 'g') : null;
  const units = Object.keys(dictionary).filter(k => k.length === 1 && han.test(k));
  const unitPattern = units.length ? new RegExp('(?<![\\u3400-\\u9fff])(' + units.map(escapeRegex).join('|') + ')(?![\\u3400-\\u9fff])', 'g') : null;
  let language = 'zh-CN';
  try { const saved = localStorage.getItem(KEY); if (supported.has(saved)) language = saved; } catch {}
  const originals = new WeakMap(), attributes = new WeakMap();
  // Editable material, identities, code and raw evidence must remain byte-faithful.
  const skip = 'script,style,noscript,textarea,input,pre,code,[contenteditable]:not([contenteditable="false"]),[data-i18n-skip],.pill.user,#reply .q,#reply .a,#rag-answer.rag-answer,.rag-document p,.attack-in .code,#ops-output';
  const attrNames = ['title', 'placeholder', 'aria-label'];
  function translate(source) {
    if (language !== 'en' || typeof source !== 'string' || !han.test(source)) return source;
    const key = source.trim();
    if (Object.prototype.hasOwnProperty.call(dictionary, key)) {
      return source.slice(0, source.indexOf(key)) + dictionary[key] + source.slice(source.indexOf(key) + key.length);
    }
    const result = pattern ? source.replace(pattern, match => dictionary[match]) : source;
    return unitPattern ? result.replace(unitPattern, match => dictionary[match]) : result;
  }
  function text(node) {
    if (!node.parentElement || node.parentElement.closest(skip)) return;
    const current = node.nodeValue;
    let record = originals.get(node);
    if (!record || current !== record.painted) record = { source: current, painted: current };
    const value = translate(record.source);
    record.painted = value; originals.set(node, record);
    if (current !== value) node.nodeValue = value;
  }
  function attrs(element) {
    if (element.closest('[data-i18n-skip],script,style,[contenteditable]')) return;
    const records = attributes.get(element) || {};
    for (const name of attrNames) {
      const value = element.getAttribute(name); if (value === null) continue;
      let record = records[name];
      if (!record || value !== record.painted) record = {source: value, painted: value};
      record.painted = translate(record.source); records[name] = record;
      if (value !== record.painted) element.setAttribute(name, record.painted);
    }
    attributes.set(element, records);
  }
  function render(root = document.body) {
    if (!root) return;
    if (root.nodeType === Node.TEXT_NODE) { text(root); return; }
    if (root.nodeType === Node.ELEMENT_NODE) attrs(root);
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    let node;
    while ((node = walker.nextNode())) {
      if (node.nodeType === Node.TEXT_NODE) text(node); else attrs(node);
    }
  }
  const title = document.title;
  function updateControls() {
    document.documentElement.lang = language;
    document.title = translate(title);
    document.querySelectorAll('[data-language]').forEach(button => {
      button.setAttribute('aria-pressed', String(button.dataset.language === language));
    });
  }
  function setLanguage(next, persist = true) {
    if (!supported.has(next)) return false;
    language = next;
    if (persist) { try { localStorage.setItem(KEY, next); } catch {} }
    updateControls(); render();
    window.dispatchEvent(new CustomEvent('agentrange:languagechange', {detail: {language: next}}));
    return true;
  }
  let controls = null;
  function mountControls() {
    if (!controls) return;
    // Move the same live control, retaining its handlers, state and focus semantics.
    // An open lesson gets its own header slot, above the modal backdrop.
    const host = document.querySelector('#drawer [data-language-slot]') ||
                 document.querySelector('#app [data-language-slot]') || document.body;
    if (controls.parentNode !== host) {
      host.append(controls);
      updateControls();
    }
  }
  function boot() {
    controls = document.createElement('div');
    controls.id = 'language-switch'; controls.setAttribute('role', 'group');
    controls.setAttribute('aria-label', 'Language / 语言'); controls.setAttribute('data-i18n-skip', '');
    for (const [code, label] of [['zh-CN', '中文'], ['en', 'English']]) {
      const button = document.createElement('button'); button.type = 'button';
      button.dataset.language = code; button.textContent = label;
      button.lang = code; button.onclick = () => setLanguage(code);
      controls.append(button);
    }
    mountControls(); updateControls(); render();
    const observer = new MutationObserver(records => {
      for (const record of records) {
        if (record.type === 'characterData') text(record.target);
        else if (record.type === 'attributes') attrs(record.target);
        else record.addedNodes.forEach(node => render(node));
      }
      mountControls();
    });
    observer.observe(document.body, {subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: attrNames});
  }
  window.I18N = Object.freeze({get language() {return language;}, t: translate, setLanguage, render});
  window.addEventListener('storage', event => {
    if (event.key === KEY) setLanguage(supported.has(event.newValue) ? event.newValue : 'zh-CN', false);
  });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot, {once:true}); else boot();
})();
