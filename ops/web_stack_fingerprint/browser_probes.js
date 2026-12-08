// Read only signature-selected scalar values. Never evaluate database strings as code.
(technologies) => {
  const signals = []; let truncated = false;
  const scalar = value => typeof value === 'string' ? value.slice(0, 4096) : typeof value === 'number' ? value : !!value;
  const add = (name, type, key, value) => {
    if (signals.length >= 10000) { truncated = true; return; }
    signals.push({name, type, key, value: scalar(value)});
  };
  for (const [name, technology] of Object.entries(technologies)) {
    for (const chain of Object.keys(technology.js || {})) {
      const parts = chain.replace(/\[['"]?([^\]'"\[]+)['"]?\]/g, '.$1').split('.');
      if (parts.some(p => ['__proto__', 'prototype', 'constructor'].includes(p))) continue;
      try {
        let value = window;
        for (const p of parts) { if (value == null || !(p in Object(value))) { value = undefined; break; } value = value[p]; }
        if (value !== undefined) add(name, 'js', chain, value);
      } catch { /* Getters on the page may throw. */ }
    }
    const raw = technology.dom || {};
    const dom = typeof raw === 'string' || Array.isArray(raw) ? Object.fromEntries([raw].flat().map(s => [s, {exists: ''}])) : raw;
    for (const [selector, rules] of Object.entries(dom)) {
      let nodes;
      try { nodes = [...document.querySelectorAll(selector)]; } catch { continue; }
      if (nodes.length > 8) truncated = true;
      for (const rule of [rules].flat()) for (const node of nodes.slice(0, 8)) {
        if ('exists' in rule) add(name, 'dom.exists', selector, '');
        if ('text' in rule) add(name, 'dom.text', selector, (node.textContent || '').trim());
        for (const attribute of Object.keys(rule.attributes || {})) if (node.hasAttribute(attribute)) add(name, 'dom.attributes.' + attribute, selector, node.getAttribute(attribute));
        for (const property of Object.keys(rule.properties || {})) {
          try { if (property in node) add(name, 'dom.properties.' + property, selector, node[property]); } catch { /* Continue. */ }
        }
      }
    }
  }
  return {signals, truncated};
}
