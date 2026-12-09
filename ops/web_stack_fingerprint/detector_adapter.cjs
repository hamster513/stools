/* Offline adapter. Wappalyzer core / Enthec: GPL-3.0; Retire core: Apache-2.0.
 * No network, child processes, downloaded code execution, or remote DB updates.
 */
'use strict';
const fs = require('node:fs');
const crypto = require('node:crypto');
const path = require('node:path');
const W = require('./wappalyzer-core.cjs');
const retire = require('./retire-core.cjs');
const read = name => JSON.parse(fs.readFileSync(path.join(__dirname, name), 'utf8'));
const versions = read('detector-versions.json');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const output = {};
const safeUrl = value => { try { const u = new URL(value); u.username = ''; u.password = ''; u.search = ''; u.hash = ''; return u.href; } catch { return ''; } };
const arr = value => Array.isArray(value) ? value : value === undefined ? [] : [value];
let db;
function enthec() {
  db = read('enthec-technologies.json');
  W.setCategories(db.categories);
  W.setTechnologies(db.technologies);
  const all = [...new Map([...W.technologies, ...W.requires.flatMap(x => x.technologies), ...W.categoryRequires.flatMap(x => x.technologies)].map(t => [t.name, t])).values()];
  const byName = new Map(all.map(t => [t.name, t]));
  const observations = input.observations || {};
  const staticData = input.static || {};
  const detections = [];
  const seen = new Set();
  function scan(techs) {
    const selected = techs.filter(t => !seen.has(t.name));
    selected.forEach(t => seen.add(t.name));
    detections.push(...W.analyze(staticData, selected).map(d => ({...d, resource: staticData.url, kind: 'page_signature'})));
    for (const script of input.scripts || []) detections.push(...W.analyze({ scripts: Buffer.from(script.body_b64, 'base64').toString('utf8') }, selected).map(d => ({...d, resource: script.url, kind: 'file'})));
    for (const sample of observations.signals || []) {
      if (!selected.some(t => t.name === sample.name)) continue;
      if (!['js', 'dom.exists', 'dom.text'].includes(sample.type) && !/^dom\.(attributes|properties)\.[\w:-]+$/.test(sample.type)) continue;
      detections.push(...W.analyzeManyToMany(byName.get(sample.name), sample.type, { [sample.key]: [sample.value] }).map(d => ({...d, resource: staticData.url, kind: sample.type === 'js' ? 'runtime' : 'dom', pattern: {...d.pattern, type: sample.type, key: sample.key}})));
    }
  }
  scan(W.technologies);
  // Requirements may themselves depend on another detected technology/category.
  for (let step = 0; step < 20; step++) {
    const resolved = W.resolve(detections);
    const names = new Set(resolved.map(t => t.name));
    const cats = new Set(resolved.flatMap(t => t.categories.map(c => c.id)));
    const eligible = all.filter(t => !seen.has(t.name) && t.requires.every(r => names.has(r.name)) && t.requiresCategory.every(r => cats.has(Number(r.id))));
    if (!eligible.length) break;
    scan(eligible);
  }
  const technologies = W.resolve(detections).map(t => {
    const direct = detections.filter(d => d.technology.name === t.name);
    const versions = [...new Set(direct.map(d => d.version).filter(Boolean))].slice(0, 20);
    const evidence = [...new Map(direct.map(d => {
      const signal = d.pattern.type + (d.pattern.key ? ':' + d.pattern.key : '');
      return [[signal, d.version, d.resource].join('|'), { type: 'signature', source: 'enthec', signal, version: d.version || null, resource: safeUrl(d.resource || staticData.url), kind: d.kind }];
    })).values()].slice(0, 20);
    if (!direct.length) evidence.push({ type: 'inferred', source: 'enthec', signal: 'signature_dependency' });
    return { name: t.name, version: t.version || null, versions, confidence: t.confidence,
      categories: t.categories.map(c => c.name), inferred: !direct.length, evidence };
  });
  return { technologies, database: versions.enthec, engine: versions.wappalyzer,
    sha256: versions.sha256['enthec-technologies.json'],
    limitations: ['no_active_probes', 'no_dns_queries'],
    browser_observations: Boolean(observations.signals), observations_truncated: Boolean(observations.truncated) };
}
function retirejs() {
  const repo = JSON.parse(retire.replaceVersion(fs.readFileSync(path.join(__dirname, 'retire-db.json'), 'utf8')));
  const found = new Map();
  function add(matches, resource) {
    for (const m of matches) {
      const name = Object.keys(db?.technologies || {}).find(n => n.toLowerCase() === m.component.toLowerCase()) || m.component;
      const key = name.toLowerCase() + ':' + m.version;
      if (!found.has(key)) found.set(key, { name, version: m.version, categories: ['JavaScript libraries'], evidence: [] });
      const item = found.get(key);
      if (item.evidence.length < 20) item.evidence.push({ type: 'signature', source: 'retirejs', kind: 'file', signal: m.detection, resource: safeUrl(resource), version: m.version });
    }
  }
  for (const script of input.scripts || []) {
    const url = script.url;
    add(retire.scanUri(url, repo), url);
    add(retire.scanFileName(new URL(url).pathname, repo), url);
    add(retire.scanFileContent(Buffer.from(script.body_b64, 'base64').toString('utf8'), repo, { sha1: content => crypto.createHash('sha1').update(content).digest('hex') }), url);
  }
  for (const src of input.static?.scriptSrc || []) add(retire.scanUri(src, repo), src);
  if (input.static?.scripts) add(retire.scanFileContent(input.static.scripts, repo, { sha1: content => crypto.createHash('sha1').update(content).digest('hex') }), input.static.url);
  return { technologies: [...found.values()], engine: versions.retirejs, sha256: versions.sha256['retire-db.json'],
    matchers: ['uri', 'filename', 'filecontent', 'filecontentreplace', 'hash'], limitations: ['no_ast_or_function_execution'],
    vulnerabilities_imported: false };
}
for (const [name, run] of [['enthec', enthec], ['retirejs', retirejs]]) {
  if (!input[name]) continue;
  try { output[name] = run(); } catch (error) { output[name] = { error: 'detector_failed', detail: String(error.message).slice(0, 160) }; }
}
process.stdout.write(JSON.stringify(output));
