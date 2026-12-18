#!/usr/bin/env python3
"""Checks every file of the Nova Havoc website before it is allowed to go live.

    python3 tools/check_site.py site [--skip-manifest]

Exit code 0 means every check passed. Anything else stops publishing (see .github/workflows/publish.yml).
It uses only Python's standard library, so the check itself pulls in nothing from outside.

How it works: it allows only what the site generator produces and refuses everything else. Each page must open
with exactly the approved <head> start (security policy and referrer rule included), may use only the generator's
tags and attributes, may load only this site's own files, may link only to approved sites, must carry the company
details UK law asks for, and must contain no secret, personal detail or internal path. Markup that a browser and a
checker could read differently (comments, CDATA, duplicate attributes, markup inside attribute values, raw-text
elements) is refused outright. The site must also match site-manifest.json, written by the publishing script, so a
file edited by hand outside the generator is caught. tools/browser_check.mjs then loads every page in a real
browser to confirm what the browser sees matches what this script approved.
"""
import base64, hashlib, html.parser, json, pathlib, re, sys, urllib.parse
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / 'site-config.json').read_text(encoding='utf-8'))
POL = json.loads((ROOT / 'tools' / 'policies.json').read_text(encoding='utf-8'))
SITE_URL, BASE = CFG['url'], CFG['base_path']

KIND = {'c.html': 'challenge', 'play/index.html': 'game'}          # every other page is a plain 'page'
REQUIRED = ['index.html', 'privacy.html', 'support.html', 'press.html', 'c.html', '404.html', 'play/index.html',
            'site.css', 'c.js', 'sitemap.xml', 'fonts/LICENSE-Lilita-One.txt', 'fonts/LICENSE-Nunito.txt']
SCRIPTS = {'c.js'}                                                  # the only script files allowed on the site
EXTENSIONS = {'.html', '.css', '.js', '.webp', '.png', '.jpg', '.woff2', '.txt', '.xml', '.zip'}
TEXT = {'.html', '.css', '.js', '.txt', '.xml'}
MAX_FILE, MAX_TOTAL = 8_000_000, 25_000_000
LINK_HOSTS = {'docs.github.com', 'ico.org.uk', 'apps.apple.com', 'play.google.com', 'testflight.apple.com'}

# The generator's whole vocabulary. Anything else is refused, so new markup has to be added here on purpose.
PAGE_TAGS = {'a', 'b', 'body', 'dd', 'details', 'div', 'dl', 'dt', 'footer', 'h1', 'h2', 'h3', 'head', 'header', 'html',
             'img', 'li', 'link', 'main', 'meta', 'nav', 'ol', 'p', 'script', 'section', 'span', 'summary', 'title', 'ul'}
PAGE_ATTRS = {'alt', 'aria-current', 'aria-label', 'aria-labelledby', 'as', 'charset', 'class', 'content', 'crossorigin',
              'download', 'height', 'hidden', 'href', 'http-equiv', 'id', 'lang', 'loading', 'name', 'open', 'property',
              'rel', 'src', 'type', 'width'}
GAME_TAGS = {'a', 'b', 'body', 'br', 'button', 'canvas', 'defs', 'div', 'em', 'g', 'h2', 'h3', 'head', 'header', 'html',
             'i', 'img', 'input', 'lineargradient', 'link', 'meta', 'nav', 'p', 'script', 'section', 'small', 'span',
             'stop', 'style', 'svg', 'text', 'title', 'ul'}
GAME_ATTRS = {'alt', 'aria-label', 'autocapitalize', 'autocomplete', 'autocorrect', 'charset', 'class', 'content',
              'hidden', 'href', 'http-equiv', 'id', 'lang', 'maxlength', 'name', 'offset', 'placeholder', 'rel', 'role',
              'spellcheck', 'stop-color', 'style', 'transform', 'type', 'viewbox', 'x', 'x1', 'x2', 'y', 'y1', 'y2'}  # and data-*
LINK_RELS = {'stylesheet', 'icon', 'apple-touch-icon', 'preload', 'canonical'}
LOADS = {('img', 'src'), ('script', 'src'), ('link', 'href')}
SECRETS = [
    (r'-----BEGIN [A-Z ]*PRIVATE KEY-----', 'a private key'),
    (r'\bghp_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{40,}', 'a GitHub token'),
    (r'\bAKIA[0-9A-Z]{16}\b', 'an AWS key'),
    (r'\bAIza[0-9A-Za-z_\-]{35}\b', 'a Google API key'),
    (r'\bsk_live_[0-9A-Za-z]{16,}|\bxox[abprs]-[0-9A-Za-z-]{10,}', 'a live service key'),
    (r'/home/claude|/root/|[A-Za-z]:\\Users\\|/Users/[A-Za-z]', 'an internal file path'),
]
EMAIL = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}')
PHONE = re.compile(r'(?<![\d.])(?:\+44\s?7\d{3}|07\d{3})\s?\d{3}\s?\d{3}(?!\d)')
POSTCODE = re.compile(r'\b[A-Z]{1,2}\d[A-Z\d]?\s*\d[A-Z]{2}\b')

failures, warnings, passed = [], [], [0]


def fail(where, msg):
    failures.append('%s: %s' % (where, msg))


def ok():
    passed[0] += 1


def head_start(kind, policy):
    """The exact text every page of this kind must start with."""
    return ('<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
            '<meta name="viewport" content="%s">\n<meta http-equiv="Content-Security-Policy" content="%s">\n'
            '<meta name="referrer" content="%s">\n' % (POL['viewport'][kind], policy, POL['referrer']))


class Page(html.parser.HTMLParser):
    """Collects the tags, attributes, scripts and visible text of one page, in order."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tags, self.scripts, self.text, self.dupes, self.order, self._script = [], [], [], [], [], None

    def handle_starttag(self, tag, attrs):
        names = [k for k, _ in attrs]
        if len(names) != len(set(names)):
            self.dupes.append((tag, self.getpos()[0]))   # a browser keeps the first copy, this parser the last
        self.tags.append((tag, dict((k, v if v is not None else '') for k, v in attrs), self.getpos()))
        self.order.append(('start', tag))
        if tag == 'script':
            self._script = []

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        self.order.append(('end', tag))
        if tag == 'script' and self._script is not None:
            src = [a for t, a, _ in self.tags if t == 'script'][-1].get('src')
            self.scripts.append((src, ''.join(self._script)))
            self._script = None

    def handle_data(self, data):
        if self._script is not None:
            self._script.append(data)
        else:
            self.text.append(data)


def local_target(rel, base_file, site):
    """The file a same-site address points to, or None if it leaves the site. Query strings and fragments are
    ignored; a folder means its index.html."""
    path = urllib.parse.urlsplit(rel).path
    if path.startswith(BASE):
        target = site / urllib.parse.unquote(path[len(BASE):])
    elif path.startswith('/'):
        return None
    else:
        target = (site / base_file).parent / urllib.parse.unquote(path)
    target = target.resolve()
    if site.resolve() not in target.parents and target != site.resolve():
        return None
    if path == '' or path.endswith('/') or target.is_dir():
        target = target / 'index.html'
    return target


def check_inventory(site):
    total, files = 0, []
    for p in sorted(site.rglob('*')):
        rel = p.relative_to(site).as_posix()
        if p.is_symlink():
            fail(rel, 'is a symbolic link; publish real files only')
            continue
        if any(part.startswith('.') for part in p.relative_to(site).parts):
            fail(rel, 'hidden files are not published by GitHub Pages actions and must not be here')
            continue
        if p.is_dir():
            continue
        if p.suffix.lower() not in EXTENSIONS:
            fail(rel, 'file type %r is not on the allowed list' % p.suffix)
        if p.suffix.lower() == '.js' and rel not in SCRIPTS:
            fail(rel, 'scripts must be reviewed before they go on the site (add them to SCRIPTS)')
        size = p.stat().st_size
        total += size
        if size > MAX_FILE:
            fail(rel, 'is %d bytes, over the %d limit' % (size, MAX_FILE))
        files.append(p)
    if total > MAX_TOTAL:
        fail('site', 'is %d bytes in all, over the %d limit' % (total, MAX_TOTAL))
    for r in REQUIRED:
        if not (site / r).is_file():
            fail(r, 'is missing')
    ok()
    return files


def check_page(rel, path, site):
    raw = path.read_bytes().decode('utf-8')
    kind = KIND.get(rel, 'page')
    p = Page()
    p.feed(raw)
    p.close()
    tags = p.tags

    # 1. the exact approved opening: doctype, charset, viewport, security policy and referrer rule
    if kind == 'game':
        inline = [s for src, s in p.scripts if src is None]
        if len(inline) != 1 or len(p.scripts) != 1:
            fail(rel, 'the game page must be exactly one inline script (found %d scripts)' % len(p.scripts))
            return
        code = inline[0]
        policy = POL['csp']['game'].format(sha='sha256-' + base64.b64encode(hashlib.sha256(code.encode('utf-8')).digest()).decode())
        if 'RELEASE = false' in code or 'HOOKS = true' in code or '__bb' in code:
            fail(rel, 'this is a development build of the game (tester tools or test hooks); publish the store build')
        if len(code) < 200_000 or code.count('\n') > 200:
            fail(rel, 'the game script does not look like the protected store build')
    else:
        policy = POL['csp'][kind]
    expected = head_start(kind, policy)
    if not raw.startswith(expected):
        got, want = raw[:len(expected) + 200].split('\n'), expected.split('\n')
        line = next((i for i, (a, b) in enumerate(zip(got, want)) if a != b), 0)
        fail(rel, 'must open with exactly the approved <head> start; line %d differs:\n      found    %s\n      expected %s'
             % (line + 1, got[line][:220], want[line][:220]))

    # 2. only one way to read the page
    outside = re.sub(r'<script\b[^>]*>.*?</script>', '', raw[len('<!DOCTYPE html>'):], flags=re.S)
    if '<!' in outside or '<?' in outside:
        fail(rel, 'comments, CDATA sections and other <! or <? markup are not allowed: browsers and checkers can read them differently')
    for tag, line in p.dupes:
        fail('%s line %d <%s>' % (rel, line, tag), 'has the same attribute twice')
    for tag, attrs, (line, _) in tags:
        if any('<' in v or '>' in v for v in attrs.values()):
            fail('%s line %d <%s>' % (rel, line, tag), 'attribute values must not contain < or >')
    for t in re.findall(r'<title>(.*?)</title>', raw, re.S):
        if '<' in t:
            fail(rel, 'the title must be plain text')
    starts = [t for k, t in p.order if k == 'start']
    if starts.count('head') != 1 or starts.count('body') != 1 or starts.count('html') != 1:
        fail(rel, 'needs exactly one <html>, <head> and <body>')
    csp = [a for t, a, _ in tags if t == 'meta' and a.get('http-equiv', '').lower() == 'content-security-policy']
    refs = [a for t, a, _ in tags if t == 'meta' and a.get('name', '').lower() == 'referrer']
    if len(csp) != 1 or len(refs) != 1:
        fail(rel, 'needs exactly one security policy and one referrer rule (found %d and %d)' % (len(csp), len(refs)))

    # 3. the generator's vocabulary only, and the rules for each element
    allowed_tags, allowed_attrs = (GAME_TAGS, GAME_ATTRS) if kind == 'game' else (PAGE_TAGS, PAGE_ATTRS)
    for tag, attrs, (line, _) in tags:
        at = '%s line %d <%s>' % (rel, line, tag)
        if tag not in allowed_tags:
            fail(at, 'this element is not one the site uses (allowed: see PAGE_TAGS / GAME_TAGS)')
        for name, value in attrs.items():
            if name not in allowed_attrs and not (kind == 'game' and name.startswith('data-')):
                fail(at, 'the %s attribute is not one the site uses' % name)
            if name.startswith('on'):
                fail(at, 'inline event handler %s= is not allowed' % name)
            if re.match(r'^(javascript|vbscript|file|filesystem|data):', re.sub(r'[\s\x00-\x1f]', '', value.lower())) and not (
                    kind == 'game' and name == 'src' and value.startswith('data:image/')):
                fail(at, '%s uses a forbidden kind of address' % name)
        if tag == 'meta' and 'http-equiv' in attrs and attrs['http-equiv'].lower() != 'content-security-policy':
            fail(at, 'meta http-equiv=%r is not allowed (only the security policy)' % attrs['http-equiv'])
        if tag == 'link' and not set(attrs.get('rel', '').lower().split()) <= LINK_RELS:
            fail(at, 'link rel=%r is not on the allowed list' % attrs.get('rel', ''))
        if tag == 'script' and set(attrs) - {'src'}:
            fail(at, 'a script tag may only have a src attribute')
        for t, n in LOADS:
            if t != tag or n not in attrs or (tag == 'link' and 'canonical' in attrs.get('rel', '')):
                continue
            one = attrs[n]
            if kind == 'game' and one.startswith('data:image/'):
                continue
            if urllib.parse.urlsplit(one).scheme or one.startswith('//'):
                fail(at, 'loads %r from outside the site' % one[:80])
                continue
            target = local_target(one, rel, site)
            if target is None or not target.is_file():
                fail(at, 'loads %r, which is not a file on the site' % one[:80])
            elif rel == '404.html' and not one.startswith(BASE):
                fail(at, 'the 404 page is served at any address, so it must use addresses that start with %s' % BASE)
        if tag == 'img' and kind != 'game':   # the game sizes its own pictures; pages must reserve their space
            for need in ('alt', 'width', 'height'):
                if need not in attrs:
                    fail(at, 'images need %s' % need)
        if tag == 'a' and 'href' in attrs:
            check_link(at, attrs['href'], rel, site)
        if tag == 'link' and attrs.get('rel') == 'canonical' and not attrs.get('href', '').startswith(SITE_URL):
            fail(at, 'canonical address must be on %s' % SITE_URL)
        if tag == 'meta' and attrs.get('property', '') in ('og:url', 'og:image') and not attrs.get('content', '').startswith(SITE_URL):
            fail(at, '%s must be on %s' % (attrs.get('property'), SITE_URL))

    # 4. scripts: only the approved ones
    if kind != 'game':
        if any(src is None for src, _ in p.scripts):
            fail(rel, 'inline scripts are not allowed on this page')
        if any(src is not None and body.strip() for src, body in p.scripts):
            fail(rel, 'a script with a src must be empty')
        srcs = [src for src, _ in p.scripts if src is not None]
        allowed_src = ['c.js'] if kind == 'challenge' else []
        if srcs != allowed_src:
            fail(rel, 'scripts on this page must be exactly %s (found %s)' % (allowed_src, srcs))

    # 5. the words on the page
    text = ' '.join(' '.join(p.text).split())
    check_legal(rel, text, tags)
    if kind != 'game':
        if re.search(r'\{[A-Za-z_]+\}', raw):
            fail(rel, 'still has a {PLACEHOLDER}')
        if not any(t == 'meta' and a.get('name') == 'description' and a.get('content') for t, a, _ in tags):
            fail(rel, 'needs a meta description')
        for m in PHONE.finditer(text):
            fail(rel, 'contains what looks like a phone number (%s)' % m.group(0))
    noindex = any(t == 'meta' and a.get('name') == 'robots' and 'noindex' in a.get('content', '') for t, a, _ in tags)
    if rel in ('c.html', '404.html') and not noindex:
        fail(rel, 'should not be indexed by search engines (robots noindex)')
    ok()


def check_link(at, href, rel, site):
    parts = urllib.parse.urlsplit(href)
    if parts.scheme == 'mailto':
        if urllib.parse.unquote(parts.path) != CFG['support_email'] or parts.query:
            fail(at, 'email links must go to %s, with nothing added' % CFG['support_email'])
    elif parts.scheme == 'novahavoc':
        if rel != 'c.html':
            fail(at, 'only the challenge page may open the app')
    elif parts.scheme == 'https':
        if parts.hostname not in LINK_HOSTS and not href.startswith(SITE_URL):
            fail(at, 'links to %s, which is not on the approved list of sites' % parts.hostname)
    elif parts.scheme or href.startswith('//'):
        fail(at, 'link %r uses a scheme that is not allowed' % href[:60])
    elif href.startswith('#'):
        pass
    else:
        target = local_target(href, rel, site)
        if target is None or not target.is_file():
            fail(at, 'links to %r, which does not exist on the site' % href[:80])
        elif rel == '404.html' and not href.startswith(BASE):
            fail(at, 'the 404 page must use addresses that start with %s' % BASE)


def check_legal(rel, text, tags):
    """UK company law: the registered name, where it is registered, its number and registered office address."""
    need = [CFG['company'], 'registered in ' + CFG['registered_in'], 'company number ' + CFG['company_number'],
            'Registered office: ' + CFG['registered_office']]
    for n in need:
        if n not in text:
            fail(rel, 'the company details must say %r' % n)
    if not any(t == 'a' and a.get('href') == 'mailto:' + CFG['support_email'] for t, a, _ in tags):
        fail(rel, 'needs a contact link to %s' % CFG['support_email'])
    if not POSTCODE.search(CFG['registered_office']):
        msg = 'the registered office "%s" has no postcode: UK law asks for the full address' % CFG['registered_office']
        if msg not in warnings:
            warnings.append(msg)


def css_as_browser_reads_it(text):
    text = re.sub(r'/\*.*?\*/', '', text, flags=re.S)
    text = re.sub(r'\\([0-9a-fA-F]{1,6})[ \t\n\r\f]?', lambda m: chr(int(m.group(1), 16)) if int(m.group(1), 16) < 0x110000 else '', text)
    return re.sub(r'\\(.)', r'\1', text, flags=re.S)


def check_text_files(files, site):
    for p in files:
        if p.suffix.lower() not in TEXT:
            continue
        rel = p.relative_to(site).as_posix()
        text = p.read_bytes().decode('utf-8', errors='replace')
        for pattern, what in SECRETS:
            if re.search(pattern, text):
                fail(rel, 'contains %s' % what)
        third_party_licence = rel.startswith('fonts/LICENSE-')   # licence texts stay word for word, author's address included
        for m in ([] if third_party_licence else EMAIL.finditer(text)):
            if m.group(0).lower() != CFG['support_email'] and not m.group(0).endswith(('.png', '.webp', '.jpg', '.woff2')):
                fail(rel, 'contains an email address other than the support address: %s' % m.group(0))
        if p.suffix == '.js' and rel != 'play/index.html':
            for bad in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'Function(',
                        'import(', 'fetch(', 'XMLHttpRequest', 'WebSocket', 'sendBeacon', 'postMessage', 'localStorage',
                        'document.cookie', 'setTimeout("', "setTimeout('", 'setAttribute', 'createElement'):
                if bad in text:
                    fail(rel, 'uses %s; site scripts may only write plain text and set links' % bad)
        if p.suffix == '.css':
            if '\\' in text:
                fail(rel, 'backslash escapes are not allowed in the stylesheet: write the character itself')
            text = css_as_browser_reads_it(text)
            for url in re.findall(r'url\(\s*([^)]*?)\s*\)', text, re.I):
                url = url.strip('\'"')
                target = local_target(url, rel, site)
                if urllib.parse.urlsplit(url).scheme or target is None or not target.is_file():
                    fail(rel, 'url(%s) must be a file on this site' % url[:60])
            for bad in ('@import', 'expression(', 'javascript:', 'behavior', '-moz-binding', 'http:', 'https:',
                        'image-set(', '@namespace', 'src(', '//'):
                if bad in text.lower():
                    fail(rel, 'contains %s' % bad)
    ok()


def check_sitemap(site):
    """XML files are shown by browsers without the pages' security policy, so the one XML file allowed is kept to
    the plain sitemap shape: no other elements or namespaces, no stylesheets, no declarations, nothing else."""
    for p in site.rglob('*.xml'):
        if p.relative_to(site).as_posix() != 'sitemap.xml':
            fail(p.relative_to(site).as_posix(), 'only sitemap.xml may be an XML file')
    raw = (site / 'sitemap.xml').read_bytes().decode('utf-8')
    body = re.sub(r'^<\?xml version="1\.0" encoding="UTF-8"\?>\n', '', raw)
    if '<!' in body or '<?' in body or 'xmlns:' in body or body.count('xmlns=') != 1:
        fail('sitemap.xml', 'may only hold the sitemap elements (no declarations, stylesheets or other namespaces)')
    try:
        root = ET.fromstring(raw.encode('utf-8'))
    except ET.ParseError as e:
        fail('sitemap.xml', 'is not valid XML (%s)' % e)
        return
    ns = '{http://www.sitemaps.org/schemas/sitemap/0.9}'
    if root.tag != ns + 'urlset' or any(e.tag not in {ns + 'urlset', ns + 'url', ns + 'loc'} or e.attrib for e in root.iter()):
        fail('sitemap.xml', 'may only contain urlset, url and loc elements with no attributes')
    for loc in root.iter(ns + 'loc'):
        url = (loc.text or '').strip()
        if not url.startswith(SITE_URL):
            fail('sitemap.xml', '%s is not on %s' % (url, SITE_URL))
            continue
        target = local_target(BASE + url[len(SITE_URL):], 'sitemap.xml', site)
        if target is None or not target.is_file():
            fail('sitemap.xml', '%s does not exist on the site' % url)
    ok()


def check_manifest(site):
    """site-manifest.json is written by the publishing script from the generator's output. Any file that differs
    from it was changed outside the generator, which is not allowed."""
    path = ROOT / 'site-manifest.json'
    if not path.is_file():
        fail('site-manifest.json', 'is missing: publish with launch/store/build-scripts/site_publish.py')
        return
    want = json.loads(path.read_text(encoding='utf-8')).get('files', {})
    have = {p.relative_to(site).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(site.rglob('*')) if p.is_file() and not p.is_symlink()}
    for rel in sorted(set(want) | set(have)):
        if rel not in have:
            fail(rel, 'is listed in site-manifest.json but missing from the site')
        elif rel not in want:
            fail(rel, 'is not in site-manifest.json: it was added outside the generator')
        elif have[rel] != want[rel]:
            fail(rel, 'differs from site-manifest.json: it was changed outside the generator')
    ok()


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    site = pathlib.Path(args[0] if args else 'site').resolve()
    if not site.is_dir():
        sys.exit('no site folder at %s' % site)
    files = check_inventory(site)
    for p in files:
        if p.suffix == '.html':
            check_page(p.relative_to(site).as_posix(), p, site)
    check_text_files(files, site)
    check_sitemap(site)
    if '--skip-manifest' not in sys.argv:
        check_manifest(site)
    for w in warnings:
        print('::warning title=Website check::' + w)
    if failures:
        print('%d problem%s found:' % (len(failures), '' if len(failures) == 1 else 's'))
        for f in failures:
            print('  FAIL ' + f)
        sys.exit(1)
    print('All website checks passed (%d files, %d check groups%s).'
          % (len(files), passed[0], ', %d warning%s' % (len(warnings), '' if len(warnings) == 1 else 's') if warnings else ''))


if __name__ == '__main__':
    main()
