# Nova Havoc website

The public website for **Nova Havoc**, the one-thumb space slingshot arcade game by Celeste Aster Ltd:
<https://vgro9236.github.io/nova-havoc/>

## What is here

| Path | What it is |
|---|---|
| `site/` | The website exactly as it is published: the pages, the challenge page and its script (`c.js`), the browser version of the game (`play/`), images, fonts and press downloads. Only this folder is published. |
| `site-config.json` | Company and contact details shown on the site, and the site address. |
| `site-manifest.json` | Every published file's SHA-256 and the source commit it was built from. |
| `tools/policies.json` | The approved security policies and page openings, read by both checkers. |
| `tools/check_site.py` | The gate every file must pass before it can go live (see below). |
| `tools/browser_check.mjs` | Opens every page in a real browser and checks what the browser actually sees. |
| `tools/test_challenge.mjs` | Attacks the challenge page script with 175 hostile and normal addresses. |
| `tools/test_checker.py` | Breaks a copy of the site 44 ways (including every attack found in an independent review) and confirms the checks catch each one. |
| `tools/check_live.py` | Confirms the live site is byte for byte what this repository holds. |
| `.github/workflows/` | `publish.yml` checks and publishes every change to `main`; `monitor.yml` re-checks the live site weekly. |

The pages are generated, not written by hand: the generator and the game's source live in the private
`nova-havoc-game` repository (`launch/store/build-scripts/site_build.py`, then `site_publish.py`, which copies the
result here, writes the manifest and runs the checks). A file changed here by hand fails the manifest check.

## How a change goes live

1. A change is pushed to `main` (or proposed as a pull request, which only runs the checks).
2. **Check every file** (`check_site.py`): it allows only what the generator produces. Every page must open with
   exactly the approved `<head>` start, including its security policy and referrer rule; use only the generator's
   tags and attributes; load only this site's own files; link only to approved sites; carry the company details UK
   law asks for; and contain no secret, personal detail or internal path. Markup that a browser and a checker could
   read differently (comments, CDATA, duplicate attributes, markup inside attribute values, raw-text elements) is
   refused, and the site must match `site-manifest.json`.
3. **Check it in a real browser** (`browser_check.mjs`): each page, served the way GitHub Pages serves it, must show
   the browser exactly one approved policy inside `<head>`, request nothing from outside the site, raise no policy
   violation or script error, and stay on its own address. Then the challenge page is attacked with hostile
   addresses, and the checks are tested against 44 deliberate breaks.
4. **Publish**: only if every check passed, GitHub Pages publishes `site/`.
5. **Check the live site**: every live file must match this repository exactly, plain http must redirect to https,
   and missing pages must show the site's own 404 page. This repeats every Monday.

## Security model

- **Nothing to break into on the server.** No server code, database, accounts, forms, cookies, analytics or
  third-party code.
- **Strict policy on every page.** Pages load only this site's own files. Only `c.html` runs a script (`c.js`, which
  only writes plain text), and the browser game runs only its own script, pinned by its SHA-256 hash. Links to other
  sites send only this site's address (`strict-origin-when-cross-origin`).
- **Workflows.** Least permissions per job, GitHub's own actions pinned to exact commits, no secrets, and no
  `pull_request_target`, so a pull request from a fork can run the checks but can never publish. `actionlint` and
  `zizmor` (auditor level) report nothing.
- **What the checks cannot stop: someone who can push to this repository**, because they could change the checks
  too. That risk is covered by the GitHub account itself: two-factor sign-in on, and no one else with write access.
- **Shared address.** The site lives on `vgro9236.github.io`, which every GitHub Pages site of this account shares,
  so pages there could read each other's browser storage. Host no other GitHub Pages sites on this account while the
  game uses it. A custom domain (for example `novahavoc.celesteaster.com`) removes this and is recommended before launch.
- **Framing** cannot be blocked on GitHub Pages (it needs an HTTP header GitHub does not send). It is harmless here:
  browsers keep a framed page's storage separate, and no page has an action worth tricking someone into.

Found a security problem? See [SECURITY.md](SECURITY.md).

## Rights

Nova Havoc, its name, art, text and code are &copy; 2026 Celeste Aster Ltd. All rights reserved. The fonts in
`site/fonts/` are under the SIL Open Font License, which travels with them.
