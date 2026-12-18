#!/usr/bin/env python3
"""Checks the live website against this repository: every file must be served exactly as it is here, over HTTPS.

    python3 tools/check_live.py site [--wait SECONDS]

GitHub Actions runs it right after each publish (waiting up to --wait seconds for the new files to reach GitHub's
servers) and once a week, to catch anything changed or broken without a change here. Standard library only.
"""
import hashlib, json, os, pathlib, secrets, sys, time, urllib.error, urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]
CFG = json.loads((ROOT / 'site-config.json').read_text(encoding='utf-8'))
URL = os.environ.get('SITE_LIVE_URL') or CFG['url']   # SITE_LIVE_URL only for testing against a local copy
UA = 'NovaHavocSiteCheck/1 (+%s)' % URL
TYPES = {'.html': 'text/html', '.css': 'text/css', '.js': ('application/javascript', 'text/javascript'),
         '.xml': ('application/xml', 'text/xml'), '.txt': 'text/plain', '.webp': 'image/webp', '.png': 'image/png',
         '.jpg': 'image/jpeg', '.woff2': 'font/woff2', '.zip': 'application/zip'}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def get(url, follow=True):
    req = urllib.request.Request(url, headers={'User-Agent': UA, 'Cache-Control': 'no-cache'})
    opener = urllib.request.build_opener() if follow else urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=30) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        return 0, {}, str(e).encode()


def main():
    site = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 and not sys.argv[1].startswith('--') else 'site').resolve()
    wait = int(sys.argv[sys.argv.index('--wait') + 1]) if '--wait' in sys.argv else 0
    files = {p.relative_to(site).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(site.rglob('*')) if p.is_file()}
    files_to_check = dict(files)
    files_to_check[''] = files['index.html']             # the address people type
    files_to_check['play/'] = files['play/index.html']    # the browser game's address
    problems, deadline = {}, time.time() + wait
    pending = list(files_to_check)
    while True:
        problems = {}
        for rel in pending:
            status, headers, body = get(URL + rel)
            if status != 200:
                problems[rel] = 'HTTP %s' % status
            elif hashlib.sha256(body).hexdigest() != files_to_check[rel]:
                problems[rel] = 'differs from the repository'
            else:
                want = TYPES.get(pathlib.Path(rel or 'index.html').suffix or '.html')
                got = (headers.get('Content-Type') or '').split(';')[0].strip()
                if want and got not in ((want,) if isinstance(want, str) else want):
                    problems[rel] = 'served as %r, expected %r' % (got, want)
        if not problems or time.time() > deadline:
            break
        pending = list(problems)
        print('%d file(s) not live yet; checking again in 20 s' % len(pending), flush=True)
        time.sleep(20)

    # plain http must send visitors to https
    status, headers, _ = get('http://' + URL[len('https://'):], follow=False)
    location = headers.get('Location', '') if headers else ''
    if status not in (301, 302, 307, 308) or not location.startswith('https://'):
        problems['http://'] = 'plain http did not redirect to https (status %s, Location %r)' % (status, location)

    # a missing address must show our own "not found" page with a 404 status
    status, _, body = get(URL + 'no-such-page-' + secrets.token_hex(4))
    if status != 404 or hashlib.sha256(body).hexdigest() != files['404.html']:
        problems['404'] = 'a missing page returned status %s and %s page' % (status, 'our' if hashlib.sha256(body).hexdigest() == files['404.html'] else 'not our')

    # GitHub controls the HTTP headers; record what it sends so a change shows up in the weekly log
    _, headers, _ = get(URL)
    hsts = headers.get('Strict-Transport-Security') if headers else None
    print('HTTPS: Strict-Transport-Security is %s' % (repr(hsts) if hsts else 'not sent'))
    if not hsts:
        print('::warning title=Live check::GitHub did not send Strict-Transport-Security for %s' % URL)

    if problems:
        print('%d live problem(s):' % len(problems))
        for rel, why in problems.items():
            print('  FAIL %s: %s' % (URL + rel if rel not in ('http://', '404') else rel, why))
        sys.exit(1)
    print('The live site matches this repository: %d addresses checked, http goes to https, missing pages show our 404 page.'
          % len(files_to_check))


if __name__ == '__main__':
    main()
