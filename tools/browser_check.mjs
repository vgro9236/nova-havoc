// Loads every page of the website in a real browser and checks what the browser actually ended up with, so nothing
// can pass tools/check_site.py by being read differently by a browser. Needs only Node 22+ and Chrome or Chromium:
//
//     node tools/browser_check.mjs site            (set CHROME to the browser's path if it is not found)
//
// For each page it checks: exactly one security policy, inside <head>, exactly as approved; exactly one referrer
// rule; no inline event handlers or javascript:/data: links anywhere in the live page (including what scripts build);
// no frames, forms, templates or similar; only the approved scripts; nothing requested from outside the site; no
// security policy violations or script errors; and no redirect away from the page.
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import { delimiter, extname, join, resolve, sep } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
const SITE = resolve(process.argv[2] || 'site');
const CFG = JSON.parse(readFileSync(join(ROOT, 'site-config.json'), 'utf8'));
const POL = JSON.parse(readFileSync(join(ROOT, 'tools', 'policies.json'), 'utf8'));
const BASE = CFG.base_path;
const TYPES = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.xml': 'application/xml', '.txt': 'text/plain; charset=utf-8', '.webp': 'image/webp', '.png': 'image/png',
  '.jpg': 'image/jpeg', '.woff2': 'font/woff2', '.zip': 'application/zip' };
const failures = [];
const fail = (where, msg) => failures.push(`${where}: ${msg}`);

// The game page's approved policy pins its one script by hash, so work the hash out from the file itself.
const gameHtml = readFileSync(join(SITE, 'play', 'index.html'), 'utf8');
const gameScript = (gameHtml.match(/<script>([\s\S]*?)<\/script>/) || [])[1] || '';
const EXPECTED = {
  page: POL.csp.page, challenge: POL.csp.challenge,
  game: POL.csp.game.replace('{sha}', 'sha256-' + createHash('sha256').update(gameScript, 'utf8').digest('base64')),
};
const LINK_RELS = new Set(['stylesheet', 'icon', 'apple-touch-icon', 'preload', 'canonical']);
const PAGES = [   // [address under the site, kind, what to check besides the common rules]
  ['', 'page'], ['index.html', 'page'], ['support.html', 'page'], ['press.html', 'page'], ['privacy.html', 'page'],
  ['no/such/page', 'page', { notFound: true }],
  ['c.html', 'challenge', { code: null }],
  ['c.html?c=NH3-52310', 'challenge', { code: 'NH3-52310' }],
  ['c.html?c=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E#%22%3E%3Csvg%20onload%3Dalert(1)%3E', 'challenge', { code: null }],
  ['play/', 'game'], ['play/?c=NH3-52310', 'game'],
];

// 1. Serve the site the way GitHub Pages does: under the base path, a folder gives its index.html, and any missing
//    address gets the site's 404 page with a 404 status.
const server = createServer((req, res) => {
  let file = null;
  try {
    const path = decodeURIComponent(new URL(req.url, 'http://local').pathname);
    if (path.startsWith(BASE)) {
      let f = resolve(SITE, '.' + sep + path.slice(BASE.length));
      if ((f === SITE || f.startsWith(SITE + sep)) && existsSync(f) && statSync(f).isDirectory()) f = join(f, 'index.html');
      if (f.startsWith(SITE + sep) && existsSync(f) && statSync(f).isFile()) file = f;
    }
  } catch { file = null; }
  const status = file ? 200 : 404;
  file = file || join(SITE, '404.html');
  res.writeHead(status, { 'Content-Type': TYPES[extname(file)] || 'application/octet-stream' });
  res.end(readFileSync(file));
});
await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
const ORIGIN = `http://127.0.0.1:${server.address().port}`;

// 2. Start the browser with a fresh, empty profile and nothing but a debugging connection.
function findChrome() {
  if (process.env.CHROME) return process.env.CHROME;
  for (const name of ['google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser']) {
    for (const dir of (process.env.PATH || '').split(delimiter)) if (dir && existsSync(join(dir, name))) return join(dir, name);
  }
  throw new Error('no Chrome or Chromium found: set CHROME to its path');
}
const profile = mkdtempSync(join(tmpdir(), 'nh-browser-check-'));
const sandboxOff = process.env.CI || (process.getuid && process.getuid() === 0) ? ['--no-sandbox'] : [];
const chrome = spawn(findChrome(), ['--headless=new', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run',
  '--no-default-browser-check', '--disable-extensions', '--disable-background-networking', '--disable-component-update',
  '--disable-sync', '--disable-default-apps', '--mute-audio', ...sandboxOff, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
const wsUrl = await new Promise((ok, no) => {
  let log = '';
  const timer = setTimeout(() => no(new Error('the browser did not start:\n' + log.slice(-800))), 30000);
  chrome.stderr.on('data', (d) => {
    log += d;
    const m = log.match(/DevTools listening on (ws:\/\/\S+)/);
    if (m) { clearTimeout(timer); ok(m[1]); }
  });
  chrome.on('exit', (code) => { clearTimeout(timer); no(new Error(`the browser stopped (${code}):\n` + log.slice(-800))); });
});

// 3. A small DevTools Protocol client over the browser's WebSocket (built into Node 22 and later).
const ws = new WebSocket(wsUrl);
await new Promise((ok, no) => { ws.onopen = ok; ws.onerror = () => no(new Error('could not connect to the browser')); });
let nextId = 0;
const pending = new Map(), listeners = [];
ws.onmessage = (event) => {
  const m = JSON.parse(event.data);
  if (m.id && pending.has(m.id)) {
    const { ok, no } = pending.get(m.id);
    pending.delete(m.id);
    if (m.error) no(new Error(m.error.message)); else ok(m.result);
  } else listeners.forEach((fn) => fn(m));
};
const send = (method, params = {}, sessionId) => new Promise((ok, no) => {
  const id = ++nextId;
  pending.set(id, { ok, no });
  ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
});
const withTimeout = (promise, ms, what) => Promise.race([promise, new Promise((_, no) => setTimeout(() => no(new Error(what)), ms))]);

const { targetId } = await send('Target.createTarget', { url: 'about:blank' });
const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
const S = (method, params) => send(method, params, sessionId);
let requests = [], problems = [], onLoad = null;
listeners.push((m) => {
  if (m.sessionId !== sessionId) return;
  const p = m.params || {};
  if (m.method === 'Network.requestWillBeSent') requests.push(p.request.url);
  if (m.method === 'Page.loadEventFired' && onLoad) onLoad();
  if (m.method === 'Runtime.exceptionThrown') problems.push('script error: ' + (p.exceptionDetails?.exception?.description || p.exceptionDetails?.text));
  if (m.method === 'Runtime.consoleAPICalled' && p.type === 'error') problems.push('console error: ' + p.args.map((a) => a.value ?? a.description).join(' '));
  if (m.method === 'Log.entryAdded' && p.entry.level === 'error') problems.push('browser: ' + p.entry.text);
});
await S('Page.enable'); await S('Network.enable'); await S('Runtime.enable'); await S('Log.enable');
await S('Network.setCacheDisabled', { cacheDisabled: true });
// Record security policy violations from the first moment of every page (this helper is not subject to the policy).
await S('Page.addScriptToEvaluateOnNewDocument', { source:
  "window.__violations = []; document.addEventListener('securitypolicyviolation', (e) => window.__violations.push(e.violatedDirective + ' ' + e.blockedURI));" });

// 4. What to read from each live page.
const INSPECT = `(() => {
  const all = [...document.querySelectorAll('*')];
  const handlers = [], badUrls = [];
  for (const el of all) for (const a of el.attributes) {
    if (a.name.startsWith('on')) handlers.push(el.tagName.toLowerCase() + ' ' + a.name);
    if (/^\\s*(javascript|vbscript|data):/i.test(a.value) && !(el.tagName === 'IMG' && a.name === 'src' && /^data:image\\//.test(a.value)))
      badUrls.push(el.tagName.toLowerCase() + ' ' + a.name);
  }
  const code = document.getElementById('c-code');
  return {
    href: location.href,
    policies: [...document.querySelectorAll('meta[http-equiv]')].map((m) => ({ equiv: m.httpEquiv.toLowerCase(), content: m.content, inHead: m.parentElement === document.head })),
    referrers: [...document.querySelectorAll('meta[name]')].filter((m) => m.name.toLowerCase() === 'referrer').map((m) => ({ content: m.content, inHead: m.parentElement === document.head })),
    handlers, badUrls,
    risky: [...document.querySelectorAll('iframe, frame, object, embed, form, base, template, noscript, portal')].map((e) => e.tagName.toLowerCase()),
    scripts: [...document.scripts].map((s) => s.src ? new URL(s.src).pathname : 'inline'),
    linkRels: [...document.querySelectorAll('link')].map((l) => l.rel.toLowerCase()),
    violations: window.__violations || [],
    codeShown: code && !document.getElementById('c-box').hidden ? code.textContent : null,
    playLink: document.getElementById('c-play') ? document.getElementById('c-play').getAttribute('href') : null,
  };
})()`;

for (const [path, kind, extra = {}] of PAGES) {
  const where = '/' + path;
  const url = ORIGIN + BASE + path;
  requests = []; problems = [];
  try {
    const loaded = new Promise((ok) => { onLoad = ok; });
    await S('Page.navigate', { url });
    await withTimeout(loaded, 20000, 'the page did not finish loading');
    await new Promise((ok) => setTimeout(ok, kind === 'game' ? 2500 : 800));
    const { result } = await S('Runtime.evaluate', { expression: INSPECT, returnByValue: true });
    const r = result.value;
    if (r.href !== url) fail(where, `the browser ended up at ${r.href}`);
    const csp = r.policies.filter((p) => p.equiv === 'content-security-policy');
    if (csp.length !== 1 || !csp[0].inHead) fail(where, `needs exactly one security policy inside <head> (found ${csp.length})`);
    else if (csp[0].content !== EXPECTED[kind]) fail(where, `the browser sees a different security policy:\n      ${csp[0].content}`);
    if (r.policies.length !== csp.length) fail(where, 'has other meta http-equiv rules: ' + r.policies.map((p) => p.equiv).join(', '));
    if (r.referrers.length !== 1 || !r.referrers[0].inHead || r.referrers[0].content !== POL.referrer) fail(where, 'needs exactly one referrer rule in <head>: ' + JSON.stringify(r.referrers));
    if (r.handlers.length) fail(where, 'inline event handlers in the live page: ' + r.handlers.slice(0, 5).join(', '));
    if (r.badUrls.length) fail(where, 'javascript:/data: addresses in the live page: ' + r.badUrls.slice(0, 5).join(', '));
    if (r.risky.length) fail(where, 'elements that should never be there: ' + r.risky.join(', '));
    const wantScripts = kind === 'game' ? ['inline'] : kind === 'challenge' ? [BASE + 'c.js'] : [];
    if (JSON.stringify(r.scripts) !== JSON.stringify(wantScripts)) fail(where, `scripts should be ${JSON.stringify(wantScripts)}, found ${JSON.stringify(r.scripts)}`);
    if (r.violations.length) fail(where, 'security policy violations: ' + r.violations.slice(0, 5).join('; '));
    const badRels = r.linkRels.filter((rel) => !rel.split(/\s+/).every((x) => LINK_RELS.has(x)));
    if (badRels.length) fail(where, 'link types the site does not use (they can contact other sites): ' + badRels.join(', '));
    const outside = requests.filter((u) => !u.startsWith(ORIGIN + '/') && !u.startsWith('data:') && !u.startsWith('blob:'));
    if (outside.length) fail(where, 'requested things from outside the site: ' + outside.slice(0, 5).join(', '));
    const real = problems.filter((p) => !(extra.notFound && /status of 404/.test(p)));
    if (real.length) fail(where, real.slice(0, 5).join('; '));
    if ('code' in extra) {
      if (r.codeShown !== extra.code) fail(where, `the challenge code shown should be ${extra.code}, found ${r.codeShown}`);
      if (extra.code && r.playLink !== 'play/?c=' + extra.code) fail(where, `the play link should carry the code, found ${r.playLink}`);
      if (!extra.code && r.playLink !== 'play/') fail(where, `the play link should be untouched, found ${r.playLink}`);
    }
  } catch (e) {
    fail(where, e.message);
  }
}

// The sitemap is XML, which a browser shows without any page's security policy: it must hold nothing but the sitemap.
try {
  const loaded = new Promise((ok) => { onLoad = ok; });
  requests = []; problems = [];
  await S('Page.navigate', { url: ORIGIN + BASE + 'sitemap.xml' });
  await withTimeout(loaded, 20000, 'the sitemap did not load');
  await new Promise((ok) => setTimeout(ok, 500));
  const { result } = await S('Runtime.evaluate', { returnByValue: true, expression:
    "(() => ({ scripts: ['http://www.w3.org/1999/xhtml', 'http://www.w3.org/2000/svg'].reduce((n, ns) => n + document.getElementsByTagNameNS(ns, 'script').length, 0),"
    + " stylesheets: [...document.childNodes].filter((n) => n.nodeType === 7).map((n) => n.target),"
    + " root: document.documentElement.localName }))()" });
  // Chrome shows plain XML in its own viewer (its page elements and one small built-in data: image are expected)
  if (result.value.scripts || result.value.stylesheets.length) fail('/sitemap.xml', 'holds more than the sitemap: ' + JSON.stringify(result.value));
  const outside = requests.filter((u) => !u.startsWith(ORIGIN + '/') && !u.startsWith('data:image/svg+xml'));
  if (outside.length) fail('/sitemap.xml', 'requested things from outside the site: ' + outside.join(', '));
} catch (e) { fail('/sitemap.xml', e.message); }

// 5. Tidy up and report.
try { await withTimeout(send('Browser.close'), 5000, 'close'); } catch { chrome.kill('SIGKILL'); }
ws.close();
server.close();
await new Promise((ok) => setTimeout(ok, 300));
try { rmSync(profile, { recursive: true, force: true }); } catch { /* the browser may still hold a file */ }
if (failures.length) {
  console.log(`${failures.length} problem(s) seen in the browser:`);
  failures.forEach((f) => console.log('  FAIL ' + f));
  process.exit(1);
}
console.log(`All ${PAGES.length} pages and the sitemap checked in a real browser: one approved policy in <head> each, nothing from outside the site, no violations or errors.`);
process.exit(0);
