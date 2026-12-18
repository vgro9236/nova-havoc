#!/usr/bin/env python3
"""Proves the website checks work: breaks a copy of the site in many different ways and confirms that
tools/check_site.py rejects every one of them (and still accepts the untouched site).

    python3 tools/test_checker.py site
"""
import pathlib, re, shutil, subprocess, sys, tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SITE = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / 'site').resolve()


def edit(path, old, new, count=1):
    def go(site):
        p = site / path
        text = p.read_text(encoding='utf-8')
        assert old in text, 'test setup: %r not found in %s' % (old[:40], path)
        p.write_text(text.replace(old, new, count), encoding='utf-8')
    return go


def regex(path, pattern, new):
    def go(site):
        p = site / path
        text = p.read_text(encoding='utf-8')
        out, n = re.subn(pattern, new, text, count=1, flags=re.S)
        assert n, 'test setup: pattern not found in %s' % path
        p.write_text(out, encoding='utf-8')
    return go


def write(path, text):
    def go(site):
        (site / path).write_text(text, encoding='utf-8')
    return go


def symlink(path, target):
    def go(site):
        (site / path).symlink_to(target)
    return go


BREAKS = [
    ('a script loaded from another site', edit('index.html', '</body>', '<script src="https://cdn.example.com/x.js"></script></body>')),
    ('an inline script on a page', edit('support.html', '</main>', '<script>alert(1)</script></main>')),
    ('a weaker security policy', edit('press.html', "default-src 'none'; img-src 'self'", "default-src 'none'; script-src 'unsafe-inline'; img-src 'self'")),
    ('the security policy removed', regex('privacy.html', r'<meta http-equiv="Content-Security-Policy"[^>]*>\n', '')),
    ('the policy after the stylesheet', regex('index.html', r'(<meta http-equiv="Content-Security-Policy"[^>]*>\n)(.*?)(<link rel="stylesheet"[^>]*>\n)', r'\2\3\1')),
    ('an inline event handler', edit('index.html', '<main class="wrap">', '<main class="wrap" onclick="steal()">')),
    ('a javascript: link', edit('support.html', 'href="privacy.html"', 'href="javascript:alert(1)"')),
    ('a link to an unapproved site', edit('press.html', '<h2>Features</h2>', '<h2>Features</h2><a href="https://evil.example/">x</a>')),
    ('a plain http link', edit('press.html', '<h2>Features</h2>', '<h2>Features</h2><a href="http://docs.github.com/">x</a>')),
    ('an iframe', edit('index.html', '</main>', '<iframe src="index.html" title="x"></iframe></main>')),
    ('a broken internal link', edit('support.html', 'href="privacy.html"', 'href="privacy-old.html"')),
    ('the company number missing', edit('index.html', 'company number ', 'company no. ')),
    ('a personal email address', edit('press.html', '<h2>Features</h2>', '<h2>Features</h2><p>someone@gmail.com</p>')),
    ('a leftover placeholder', edit('support.html', '</main>', '<p>{SUPPORT_EMAIL}</p></main>')),
    ('the game script changed (hash no longer matches)', regex('play/index.html', r'(<script>)(.)', r'\1 \2')),
    ('a development build of the game', regex('play/index.html', r'(<script>)', r'\1const RELEASE = false, HOOKS = true;')),
    ('the challenge script writing HTML', edit('c.js', "el.textContent = text", "el.innerHTML = text")),
    ('an outside font in the stylesheet', edit('site.css', '@font-face', "@import url(https://fonts.example.com/a.css);\n@font-face")),
    ('a token in a text file', write('notes.txt', 'token ghp_' + 'a1B2' * 9)),
    ('an internal path in a page', edit('press.html', '<h2>Features</h2>', '<h2>Features</h2><p>/home/claude/x</p>')),
    ('a hidden file', write('.env', 'SECRET=1')),
    ('an unreviewed script file', write('extra.js', 'console.log(1)')),
    ('a symbolic link', symlink('link.html', '/etc/hostname')),
    ('a DNS prefetch to another site', edit('index.html', '<link rel="stylesheet"', '<link rel="dns-prefetch" href="//evil.example">\n<link rel="stylesheet"')),
    ('a tracking ping on a link', edit('support.html', 'href="privacy.html"', 'href="privacy.html" ping="https://evil.example/t"')),
    ('a meta refresh redirect', edit('press.html', '<title>', '<meta http-equiv="refresh" content="0;url=https://evil.example">\n<title>')),
    ('inline SVG on a page', edit('index.html', '</main>', '<svg><a href="#"><text>x</text></a></svg></main>')),
    ('a remote image in the stylesheet', edit('site.css', '@font-face', "body{background:image-set('https://evil.example/x.png' 1x)}\n@font-face")),
    ('a duplicate attribute hiding a remote script', edit('c.html', '<script src="c.js">', '<script src="https://evil.example/x.js" src="c.js">')),
    ('markup hidden in noscript', edit('index.html', '</main>', '<noscript><p title="</noscript><img src=https://evil.example/x>"></p></noscript></main>')),
    ('the policy hidden in a template', regex('privacy.html', r'(<meta http-equiv="Content-Security-Policy"[^>]*>)', r'<template>\1</template>')),
    ('an image hidden by a comment trick', edit('press.html', '</main>', '<!--> <img src="https://evil.example/x" alt="" width="1" height="1"> --></main>')),
    ('an image hidden by a CDATA trick', edit('support.html', '</main>', '<![CDATA[ ]> <img src="https://evil.example/x"> ]]></main>')),
    ('the policy moved into the body', regex('index.html', r'(<meta http-equiv="Content-Security-Policy"[^>]*>\n)(.*?<body>\n)', r'\2\1')),
    ('a second referrer rule', edit('press.html', '<title>', '<meta name="referrer" content="unsafe-url">\n<title>')),
    ('a link that leaks the full address', edit('privacy.html', 'href="https://ico.org.uk/make-a-complaint/"', 'href="https://ico.org.uk/make-a-complaint/" referrerpolicy="unsafe-url"')),
    ('a CSS escape hiding an import', edit('site.css', '@font-face', '@\\69mport "https://evil.example/a.css";\n@font-face')),
    ('a script inside the sitemap', edit('sitemap.xml', '</urlset>', '<script xmlns="http://www.w3.org/1999/xhtml">alert(1)</script></urlset>')),
    ('a stylesheet instruction in the sitemap', edit('sitemap.xml', '<urlset', '<?xml-stylesheet type="text/xsl" href="https://evil.example/x.xsl"?>\n<urlset')),
    ('a preconnect to another site', edit('press.html', '<link rel="stylesheet"', '<link rel="preconnect" href="https://evil.example">\n<link rel="stylesheet"')),
    ('a stray element before the policy (ends the head early)', regex('support.html', r'(<meta name="viewport"[^>]*>\n)', r'\1<span></span>\n')),
    ('an image-map link to another site', edit('index.html', '</main>', '<map name="m"><area href="https://evil.example/" alt="x"></map></main>')),
    ('a new attribute the site never uses', edit('press.html', '<main class="page">', '<main class="page" contenteditable="true">')),
    ('the 404 page using a relative address', edit('404.html', 'href="/nova-havoc/site.css"', 'href="site.css"')),
]


def run(site, manifest=False):
    """Rule tests skip the manifest check, which would catch every edit and hide whether each rule works."""
    return subprocess.run([sys.executable, str(ROOT / 'tools' / 'check_site.py'), str(site)] + ([] if manifest else ['--skip-manifest']),
                          capture_output=True, text=True)


def retamper_game(site):
    """Changes the game's code and updates its pinned hash to match, as someone bypassing the generator would."""
    import base64, hashlib
    p = site / 'play/index.html'
    t = p.read_text(encoding='utf-8')
    old = re.search(r'<script>(.*?)</script>', t, re.S).group(1)
    new = old + ';window.extra=1'
    sha = lambda s: 'sha256-' + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode()
    p.write_text(t.replace(old, new).replace(sha(old), sha(new)), encoding='utf-8')


failed = 0
with tempfile.TemporaryDirectory() as tmp:
    base = pathlib.Path(tmp) / 'site'
    shutil.copytree(SITE, base, symlinks=True)
    r = run(base)
    if r.returncode != 0:
        print('FAIL the untouched site should pass:\n' + r.stdout[-2000:])
        sys.exit(1)
    print('PASS the untouched site passes')
    # the manifest: the untouched site matches it; a file changed outside the generator does not, even when every
    # other rule is satisfied (here: the game's code changed and its pinned hash updated to match)
    r = run(base, manifest=True)
    print(('PASS' if r.returncode == 0 else 'FAIL') + ' the untouched site matches site-manifest.json')
    failed += r.returncode != 0
    tampered = pathlib.Path(tmp) / 'tampered'
    shutil.copytree(base, tampered, symlinks=True)
    retamper_game(tampered)
    rules, man = run(tampered), run(tampered, manifest=True)
    caught = rules.returncode == 0 and man.returncode != 0
    print(('PASS' if caught else 'FAIL') + ' caught by the manifest only: the game changed with its hash updated to match')
    failed += not caught
    for name, breaker in BREAKS:
        site = pathlib.Path(tmp) / ('b%02d' % BREAKS.index((name, breaker)))
        shutil.copytree(base, site, symlinks=True)
        breaker(site)
        r = run(site)
        if r.returncode == 0:
            failed += 1
            print('FAIL not caught: ' + name)
        else:
            print('PASS caught: %s  (%s)' % (name, next((l.strip()[5:90] for l in r.stdout.splitlines() if l.strip().startswith('FAIL')), '')))
print(('%d break(s) were NOT caught' % failed) if failed else 'All %d breaks were caught.' % len(BREAKS))
sys.exit(1 if failed else 0)
