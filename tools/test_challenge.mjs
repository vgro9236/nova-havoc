// Attacks the challenge page's script (site/c.js) with hostile and normal addresses and checks that it only ever
// writes plain text into the page and sets the two links to one exact, safe shape. Needs nothing but Node:
//
//     node tools/test_challenge.mjs site/c.js
//
// The page is a stand-in that records every change the script makes; anything outside the allowed list fails.
import { readFileSync } from 'node:fs';
import vm from 'node:vm';

const code = readFileSync(process.argv[2] || 'site/c.js', 'utf8');
const ALLOWED = { 'c-title': ['textContent'], 'c-what': ['textContent'], 'c-code': ['textContent'], 'c-box': ['hidden'],
                  'c-play': ['href'], 'c-app': ['href'] };
let failures = 0, passes = 0;
const check = (name, cond, detail) => { if (cond) passes++; else { failures++; console.log('FAIL ' + name + (detail ? '  -> ' + detail : '')); } };

function run(search, hash = '') {
  const writes = [], els = {};
  for (const id of Object.keys(ALLOWED)) {
    const state = { id, textContent: 'ORIGINAL', hidden: true, href: 'ORIGINAL' };
    els[id] = new Proxy(state, {
      set(t, prop, value) { writes.push([id, String(prop), value]); t[prop] = value; return true; },
      get(t, prop) { if (['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'setAttribute', 'appendChild'].includes(prop)) writes.push([id, String(prop), 'READ']); return t[prop]; },
    });
  }
  const document = new Proxy({ title: 'ORIGINAL', getElementById: (id) => els[id] || null }, {
    set(t, prop, value) { writes.push(['document', String(prop), value]); t[prop] = value; return true; },
    get(t, prop) { if (!['getElementById', 'title'].includes(prop)) writes.push(['document', String(prop), 'READ']); return t[prop]; },
  });
  const ctx = vm.createContext({ location: { search, hash }, document, decodeURIComponent, String, Number, RegExp });
  const t0 = Date.now();
  let error = null;
  try { vm.runInContext(code, ctx, { timeout: 2000 }); } catch (e) { error = e; }
  return { writes, els, title: document.title, ms: Date.now() - t0, error };
}

const SAFE_TEXT = /^[A-Za-z0-9 ,.'?!*\-]+$/;
function checkSafe(name, r) {
  check(name + ': runs without an error', !r.error, r.error && r.error.message);
  for (const [id, prop, value] of r.writes) {
    if (id === 'document') { check(name + ': only the title changes on the document', prop === 'title' && SAFE_TEXT.test(value), prop + '=' + value); continue; }
    check(name + ': ' + id + '.' + prop + ' is an allowed change', (ALLOWED[id] || []).includes(prop) && value !== 'READ', id + '.' + prop);
    if (prop === 'textContent') check(name + ': ' + id + ' is plain safe text', SAFE_TEXT.test(value), JSON.stringify(value));
  }
  const play = r.els['c-play'].href, app = r.els['c-app'].href;
  check(name + ': play link is untouched or exact', play === 'ORIGINAL' || /^play\/\?c=NH(10|[1-9]|E)-[1-9]\d{0,6}$/.test(play), play);
  check(name + ': app link is untouched or exact', app === 'ORIGINAL' || /^novahavoc:\/\/challenge\?c=NH(10|[1-9]|E)-[1-9]\d{0,6}$/.test(app), app);
}
const untouched = (r) => r.writes.length === 0;

// normal codes
let r = run('?c=NH3-52310');
checkSafe('normal code', r);
check('normal code: title shows the score', r.els['c-title'].textContent === 'Can you beat 52,310?', r.els['c-title'].textContent);
check('normal code: names the chapter', r.els['c-what'].textContent.includes('Chapter 3, Jupiter Storm'), r.els['c-what'].textContent);
check('normal code: shows the code box', r.els['c-box'].hidden === false && r.els['c-code'].textContent === 'NH3-52310');
check('normal code: play link carries the code', r.els['c-play'].href === 'play/?c=NH3-52310', r.els['c-play'].href);
r = run('?c=NHE-1200'); checkSafe('endless code', r);
check('endless code: names The Beyond', r.els['c-what'].textContent.includes('The Beyond'));
r = run('?c=nh10-9999999'); checkSafe('lower case, 7 digits', r); check('lower case code is read', r.els['c-code'].textContent === 'NH10-9999999');
r = run('', '#NH5-777'); checkSafe('code in the fragment', r); check('code in the fragment is read', r.els['c-code'].textContent === 'NH5-777');
r = run('?c=NH3%E2%80%93400'); checkSafe('typographic dash', r); check('typographic dash is read', r.els['c-code'].textContent === 'NH3-400');
r = run('?c=NH 4 900'); checkSafe('spaces instead of a dash', r); check('spaces are read', r.els['c-code'].textContent === 'NH4-900');

// codes that must be ignored
for (const [name, q] of [['no code', ''], ['zero score', '?c=NH3-0'], ['chapter 11', '?c=NH11-500'], ['8 digits', '?c=NH3-12345678'],
                         ['chapter 0', '?c=NH0-500'], ['letters for a score', '?c=NH3-abc'], ['bad encoding', '?c=%E0%A4%A'],
                         ['script tag', '?c=<script>alert(1)</script>'], ['image attack', '?c=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E'],
                         ['javascript address', '?c=javascript:alert(1)'], ['quote break-out', '?c="><svg/onload=alert(1)>']]) {
  r = run(q); checkSafe(name, r); check(name + ': page left as it is', untouched(r), JSON.stringify(r.writes.slice(0, 3)));
}

// a hostile code wrapped around a real one: only the digits and chapter survive
r = run('?c=NH3-123<script>alert(1)</script>"onmouseover="x');
checkSafe('code with an attack after it', r);
check('only the clean code is used', r.els['c-code'].textContent === 'NH3-123' && r.els['c-play'].href === 'play/?c=NH3-123');
r = run('?c=%22%3E%3Cb%3ENH2-999');
checkSafe('code with an attack before it', r);
check('attack before the code is dropped', r.els['c-code'].textContent === 'NH2-999');

// very long and repetitive addresses finish quickly (no catastrophic regular expression backtracking)
for (const [name, q] of [['200k spaces', '?c=NH1' + ' '.repeat(200000) + 'x'], ['repeated prefixes', '?c=' + 'NH1 -'.repeat(40000)],
                         ['long digits', '?c=NH3-' + '9'.repeat(200000)], ['many dashes', '?c=NH3' + '\u2013'.repeat(200000)]]) {
  r = run(q); checkSafe(name, r); check(name + ': finishes in under half a second', r.ms < 500, r.ms + ' ms');
}

console.log(failures ? `${failures} challenge-page check(s) failed, ${passes} passed` : `All ${passes} challenge-page checks passed.`);
process.exit(failures ? 1 : 0);
