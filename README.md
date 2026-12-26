# web-header-audit

**Audit the security headers, Content-Security-Policy and cookie flags of a site you own, from a saved `curl -sI`.** Offline by default, dependency-free Python; every finding shows what was seen and how to fix it.

[![tests](https://github.com/akshayaakkuz/web-header-audit/actions/workflows/tests.yml/badge.svg)](https://github.com/akshayaakkuz/web-header-audit/actions/workflows/tests.yml)

## Why it matters

Response headers are the cheapest hardening a web application has: one line of server config turns on HSTS, blocks framing, or keeps a session cookie away from JavaScript. They are also easy to get subtly wrong, and "the header is present" is not the same as "the header works":

- `Content-Security-Policy: script-src 'self' 'unsafe-inline' https:` is present and stops almost nothing;
- `X-Frame-Options: ALLOW-FROM ...` is ignored by current browsers, so the page is frameable;
- `Strict-Transport-Security: max-age=31536000; preload` is not eligible for the preload list without `includeSubDomains`;
- a `__Host-` cookie with a `Domain` attribute is silently dropped by the browser.

`headeraudit` parses the values and checks what they do, not only whether they exist. It reads saved response heads, so it works in CI, on staging behind a VPN, and on evidence you already collected. Cookie values are never printed.

**Intended use:** your own sites and systems you are authorised to test. The optional `--url` mode sends exactly one GET request.

## Quickstart

```bash
git clone https://github.com/akshayaakkuz/web-header-audit
cd web-header-audit
python -m pip install -e ".[dev]"

headeraudit examples/legacy-php-app.txt            # text report
headeraudit examples/*.txt --format md             # Markdown, one section per file
headeraudit examples/hardened.txt --fail-on low    # exit 1 on any finding at or above "low"

curl -sI https://your-site.example | headeraudit -   # audit a saved or piped response head
headeraudit --url https://your-site.example          # or let it make the single request

python -m pytest -q
python scripts/make_results.py                     # regenerate docs/results.md and the chart
```

Written for Python 3.9+; CI runs 3.11 and 3.13. Standard library only (pytest for the tests).

Example output (shortened):

```text
examples/spa-behind-cdn.txt: grade F (22/100)  high=2  medium=2  low=6  info=6
  [HIGH  ] CSP-BROAD-SCRIPT-SOURCE: CSP allows scripts from any host or from a whole scheme
           seen: default-src 'self' https:; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:; style-src 'self' 'unsafe-inline'
           fix:  Replace `*`, `https:`, `http:` or `data:` in script-src with nonces/hashes plus 'strict-dynamic', or with specific hosts.
  [HIGH  ] CSP-UNSAFE-INLINE: CSP allows inline scripts
  ...
```

Options: `--format text|md|json`, `--fail-on high|medium|low` (for CI gates), `--http` (the response was served over plain HTTP, so HSTS and `Secure` are not expected). Exit codes: `0` ok, `1` `--fail-on` threshold reached, `2` unreadable input. If the input holds a redirect chain (`curl -sIL`), the final response is audited.

## What it checks

| Area | Findings |
| --- | --- |
| HSTS | missing, invalid or zero `max-age`, under six months, no `includeSubDomains`, `preload` without meeting the preload requirements, sent over HTTP |
| CSP | missing, report-only, no script restriction, `'unsafe-inline'` (ignored when a nonce or hash is present, as browsers do), `'unsafe-eval'`, wildcard or scheme-wide script sources (ignored under nonce + `'strict-dynamic'`), `object-src`, `base-uri`, `form-action` |
| Framing | no `frame-ancestors` and no valid `X-Frame-Options`; obsolete `ALLOW-FROM` |
| Cookies | `Secure`, `HttpOnly` (medium for session-like names, info otherwise), `SameSite` missing or invalid, `SameSite=None` without `Secure`, `__Host-` / `__Secure-` prefix rules, cookie set on a `public` cacheable response |
| CORS | `Access-Control-Allow-Origin: null`, wildcard with credentials, plain wildcard (info) |
| Other | `X-Content-Type-Options`, `Referrer-Policy` (last recognised token wins), `Permissions-Policy`, `Cross-Origin-Opener-Policy`, version disclosure in `Server` / `X-Powered-By`, obsolete `X-XSS-Protection`, `Expect-CT`, `Public-Key-Pins` |

Document-only checks (CSP, framing, Referrer-Policy, Permissions-Policy, COOP) are skipped when `Content-Type` is not HTML, so a JSON API is not marked down for lacking a CSP. With several CSP headers, a gap is reported only if no policy closes it, because browsers enforce all of them.

**Score and grade.** Start at 100; subtract 20 per high, 10 per medium, 3 per low, 0 per info. A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, else F; any medium caps the grade at B and any high at C. This is a triage heuristic of this tool, not an industry standard.

## Results

Run on the six bundled profiles in `examples/`. These are hand-written response heads imitating common configurations, **not captures from real sites**; the numbers show what the tool reports, not how real-world sites score. Full output: [docs/results.md](docs/results.md).

| Profile | Grade | Score | High | Medium | Low | Info |
| --- | :-: | --: | --: | --: | --: | --: |
| `hardened` | A | 100 | 0 | 0 | 0 | 0 |
| `csp-rollout` | B | 90 | 0 | 1 | 0 | 2 |
| `json-api` | B | 80 | 0 | 2 | 0 | 1 |
| `nginx-default` | C | 61 | 0 | 3 | 3 | 2 |
| `spa-behind-cdn` | F | 22 | 2 | 2 | 6 | 6 |
| `legacy-php-app` | F | 19 | 0 | 6 | 7 | 4 |

![Findings per example profile](docs/findings_by_profile.svg)

The table and chart are generated by `scripts/make_results.py`; CI fails if the committed files differ from what the code produces. The test suite has 39 tests covering the parser, the CSP analysis, each check, and the CLI (including `--url` against a local test server).

## Limitations

- **One response, headers only.** It does not crawl, does not read the HTML (no `<meta>` CSP, no inline-script inventory), and cannot tell whether a nonce is really random per response.
- **Not a full CSP evaluator.** It covers the directives that decide script injection and framing. It does not know which allow-listed hosts serve JSONP or script gadgets, and it does not evaluate `require-trusted-types-for`.
- **CORS is static.** Origin reflection (the server echoing any `Origin`) needs several requests with different origins and is out of scope.
- **Severities are opinions.** They follow common guidance (OWASP Secure Headers Project, MDN) but the right level depends on the application; a static brochure site and a banking app should not be judged alike.
- **Session-cookie detection is by name** (`sess`, `auth`, `token`, ...), so an oddly named session cookie gets the lower severity.
- **No TLS checks.** Certificates, protocol versions and ciphers are a different tool's job.
- `--url` mode was tested against a local HTTP server only.

## Next steps

- Compare two responses (staging vs production) and report only the differences.
- SARIF output for GitHub code scanning.
- A config file to waive accepted findings with a reason and an expiry date.
- Parse `Report-To` / `Reporting-Endpoints` and check that CSP reporting has somewhere to go.

## License

MIT
