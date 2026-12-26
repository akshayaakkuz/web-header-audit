"""The checks. Each takes a Response and returns a list of Findings."""

from __future__ import annotations

import re
from typing import Callable, List

from . import csp as csp_mod
from .cookies import parse_set_cookie
from .model import SEVERITY_RANK, Finding, Response

SIX_MONTHS = 15552000
ONE_YEAR = 31536000

_CSP_FINDINGS = {
    "CSP-NO-SCRIPT-RESTRICTION": (
        "medium",
        "CSP does not restrict scripts",
        "Add `script-src` (or a `default-src` fallback), ideally nonce- or hash-based.",
    ),
    "CSP-UNSAFE-INLINE": (
        "high",
        "CSP allows inline scripts",
        "Remove 'unsafe-inline' from script-src; use nonces or hashes for inline scripts.",
    ),
    "CSP-UNSAFE-EVAL": (
        "medium",
        "CSP allows eval()",
        "Remove 'unsafe-eval' from script-src and replace eval-style code paths.",
    ),
    "CSP-BROAD-SCRIPT-SOURCE": (
        "high",
        "CSP allows scripts from any host or from a whole scheme",
        "Replace `*`, `https:`, `http:` or `data:` in script-src with nonces/hashes "
        "plus 'strict-dynamic', or with specific hosts.",
    ),
    "CSP-OBJECT-SRC": (
        "low",
        "CSP does not block plugins",
        "Add `object-src 'none'`.",
    ),
    "CSP-NO-BASE-URI": (
        "low",
        "CSP does not restrict <base>",
        "Add `base-uri 'self'` (or 'none'); it does not inherit from default-src.",
    ),
    "CSP-NO-FORM-ACTION": (
        "info",
        "CSP does not restrict form targets",
        "Consider `form-action 'self'`; it does not inherit from default-src.",
    ),
}

_WEAK_REFERRER = {"unsafe-url", "no-referrer-when-downgrade"}
_KNOWN_REFERRER = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}


def _hsts(resp: Response, https: bool) -> List[Finding]:
    name = "Strict-Transport-Security"
    values = resp.all(name)
    if not https:
        if values:
            return [Finding("HSTS-OVER-HTTP", "info", name, "HSTS sent over plain HTTP is ignored",
                            values[0], "Send HSTS on the HTTPS responses; redirect HTTP to HTTPS.")]
        return []
    if not values:
        return [Finding("HSTS-MISSING", "medium", name, "No HSTS header",
                        "header absent",
                        "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`.")]
    out: List[Finding] = []
    value = values[0]  # browsers only process the first HSTS header
    if len(values) > 1:
        out.append(Finding("HSTS-DUPLICATE", "info", name, "More than one HSTS header",
                           f"{len(values)} headers; only the first is used", "Send exactly one."))
    directives = [d.strip().lower() for d in value.split(";") if d.strip()]
    max_age = None
    for directive in directives:
        match = re.fullmatch(r"max-age\s*=\s*\"?(\d+)\"?", directive)
        if match:
            max_age = int(match.group(1))
            break
    if max_age is None:
        out.append(Finding("HSTS-INVALID", "medium", name, "HSTS has no valid max-age",
                           value, "Use `max-age=<seconds>`, for example max-age=31536000."))
        return out
    if max_age == 0:
        out.append(Finding("HSTS-DISABLED", "medium", name, "HSTS max-age=0 removes the policy",
                           value, "Use a max-age of at least six months unless you are rolling HSTS back."))
    elif max_age < SIX_MONTHS:
        out.append(Finding("HSTS-SHORT", "low", name, "HSTS max-age is under six months",
                           value, "Raise max-age to 31536000 once the HTTPS deployment is stable."))
    has_sub = "includesubdomains" in directives
    if not has_sub:
        out.append(Finding("HSTS-NO-SUBDOMAINS", "info", name, "HSTS does not cover subdomains",
                           value, "Add includeSubDomains if every subdomain serves HTTPS."))
    if "preload" in directives and not (has_sub and max_age >= ONE_YEAR):
        out.append(Finding("HSTS-PRELOAD-INELIGIBLE", "low", name,
                           "`preload` is set but the preload-list requirements are not met",
                           value, "Preloading needs max-age>=31536000 and includeSubDomains."))
    return out


def _csp(resp: Response, https: bool) -> List[Finding]:
    name = "Content-Security-Policy"
    enforced = [csp_mod.parse_policy(v) for v in resp.all(name)]
    enforced = [p for p in enforced if p]
    if not enforced:
        if resp.has("Content-Security-Policy-Report-Only"):
            return [Finding("CSP-REPORT-ONLY", "medium", name, "CSP is report-only; nothing is enforced",
                            "only Content-Security-Policy-Report-Only present",
                            "Promote the policy to Content-Security-Policy once reports are clean.")]
        return [Finding("CSP-MISSING", "medium", name, "No Content-Security-Policy",
                        "header absent",
                        "Start from `default-src 'self'; object-src 'none'; base-uri 'self'; "
                        "frame-ancestors 'none'` and tighten script-src with nonces.")]
    out: List[Finding] = []
    evidence = " || ".join(resp.all(name))
    if len(evidence) > 160:
        evidence = evidence[:157] + "..."
    for weakness in sorted(csp_mod.effective_weaknesses(enforced)):
        if weakness == "CSP-NO-FRAME-ANCESTORS":
            continue  # handled by the framing check, which also looks at X-Frame-Options
        severity, title, fix = _CSP_FINDINGS[weakness]
        out.append(Finding(weakness, severity, name, title, evidence, fix))
    return out


def _framing(resp: Response, https: bool) -> List[Finding]:
    policies = [csp_mod.parse_policy(v) for v in resp.all("Content-Security-Policy")]
    has_ancestors = any("frame-ancestors" in p for p in policies)
    xfo = resp.first("X-Frame-Options")
    out: List[Finding] = []
    xfo_ok = False
    if xfo is not None:
        if xfo.strip().lower() in ("deny", "sameorigin") and len(resp.all("X-Frame-Options")) == 1:
            xfo_ok = True
        else:
            out.append(Finding("XFO-INVALID", "low", "X-Frame-Options",
                               "X-Frame-Options value is not honoured by browsers",
                               "; ".join(resp.all("X-Frame-Options")),
                               "Use a single DENY or SAMEORIGIN (ALLOW-FROM is obsolete), "
                               "or CSP frame-ancestors."))
    if not has_ancestors and not xfo_ok:
        out.append(Finding("FRAMING-UNRESTRICTED", "medium", "Content-Security-Policy",
                           "Page can be framed by any site (clickjacking)",
                           "no CSP frame-ancestors and no valid X-Frame-Options",
                           "Add `frame-ancestors 'none'` (or 'self') to the CSP; "
                           "keep X-Frame-Options: DENY for old browsers."))
    return out


def _nosniff(resp: Response, https: bool) -> List[Finding]:
    name = "X-Content-Type-Options"
    value = resp.first(name)
    if value is None:
        return [Finding("NOSNIFF-MISSING", "low", name, "No X-Content-Type-Options",
                        "header absent", "Add `X-Content-Type-Options: nosniff`.")]
    if value.strip().lower() != "nosniff":
        return [Finding("NOSNIFF-INVALID", "low", name, "X-Content-Type-Options is not `nosniff`",
                        value, "The only valid value is `nosniff`.")]
    return []


def _referrer(resp: Response, https: bool) -> List[Finding]:
    name = "Referrer-Policy"
    values = resp.all(name)
    if not values:
        return [Finding("REFERRER-MISSING", "low", name, "No Referrer-Policy",
                        "header absent", "Add `Referrer-Policy: strict-origin-when-cross-origin` or stricter.")]
    tokens = [t.strip().lower() for t in ",".join(values).split(",") if t.strip()]
    known = [t for t in tokens if t in _KNOWN_REFERRER]
    if not known:
        return [Finding("REFERRER-INVALID", "low", name, "Referrer-Policy has no recognised value",
                        ", ".join(values), "Use a standard token such as strict-origin-when-cross-origin.")]
    if known[-1] in _WEAK_REFERRER:  # the last recognised token is the one applied
        return [Finding("REFERRER-LEAKY", "low", name, "Referrer-Policy sends full URLs cross-origin",
                        ", ".join(values), "Use strict-origin-when-cross-origin or stricter.")]
    return []


def _permissions(resp: Response, https: bool) -> List[Finding]:
    out: List[Finding] = []
    if not resp.has("Permissions-Policy"):
        out.append(Finding("PERMISSIONS-MISSING", "info", "Permissions-Policy", "No Permissions-Policy",
                           "header absent",
                           "Disable features you do not use, e.g. `camera=(), microphone=(), geolocation=()`."))
    if resp.has("Feature-Policy"):
        out.append(Finding("FEATURE-POLICY-DEPRECATED", "info", "Feature-Policy",
                           "Feature-Policy was replaced by Permissions-Policy",
                           resp.first("Feature-Policy") or "", "Send Permissions-Policy instead."))
    return out


def _isolation(resp: Response, https: bool) -> List[Finding]:
    if resp.has("Cross-Origin-Opener-Policy"):
        return []
    return [Finding("COOP-MISSING", "info", "Cross-Origin-Opener-Policy", "No Cross-Origin-Opener-Policy",
                    "header absent", "Consider `Cross-Origin-Opener-Policy: same-origin` for HTML documents.")]


def _cookies(resp: Response, https: bool) -> List[Finding]:
    out: List[Finding] = []
    name = "Set-Cookie"
    for raw in resp.all(name):
        cookie = parse_set_cookie(raw)
        if not cookie.name:
            continue
        evidence = cookie.redacted()
        if https and not cookie.secure:
            out.append(Finding("COOKIE-NO-SECURE", "medium", name,
                               f"Cookie `{cookie.name}` is not marked Secure", evidence,
                               "Add the Secure attribute so the cookie is never sent over HTTP."))
        if not cookie.http_only:
            session = cookie.looks_like_session
            out.append(Finding("COOKIE-NO-HTTPONLY", "medium" if session else "info", name,
                               f"Cookie `{cookie.name}` is readable by JavaScript"
                               + (" and looks like a session cookie" if session else ""),
                               evidence, "Add HttpOnly unless page scripts must read this cookie."))
        if not cookie.same_site:
            out.append(Finding("COOKIE-NO-SAMESITE", "low", name,
                               f"Cookie `{cookie.name}` has no SameSite attribute", evidence,
                               "Set SameSite=Lax or Strict explicitly instead of relying on browser defaults."))
        elif cookie.same_site == "none" and not cookie.secure:
            out.append(Finding("COOKIE-SAMESITE-NONE-INSECURE", "medium", name,
                               f"Cookie `{cookie.name}` uses SameSite=None without Secure", evidence,
                               "Browsers reject this cookie; add Secure or use Lax/Strict."))
        elif cookie.same_site not in ("lax", "strict", "none"):
            out.append(Finding("COOKIE-SAMESITE-INVALID", "low", name,
                               f"Cookie `{cookie.name}` has an unknown SameSite value", evidence,
                               "Use Lax, Strict or None."))
        if cookie.name.startswith("__Host-") and not (
            cookie.secure and cookie.attrs.get("path") == "/" and "domain" not in cookie.attrs
        ):
            out.append(Finding("COOKIE-PREFIX-VIOLATION", "medium", name,
                               f"Cookie `{cookie.name}` breaks the __Host- prefix rules", evidence,
                               "__Host- cookies need Secure, Path=/ and no Domain; browsers drop them otherwise."))
        elif cookie.name.startswith("__Secure-") and not cookie.secure:
            out.append(Finding("COOKIE-PREFIX-VIOLATION", "medium", name,
                               f"Cookie `{cookie.name}` breaks the __Secure- prefix rules", evidence,
                               "__Secure- cookies need the Secure attribute; browsers drop them otherwise."))
    if resp.has(name):
        cache = (resp.first("Cache-Control") or "").lower()
        if "public" in [t.strip() for t in cache.split(",")]:
            out.append(Finding("COOKIE-PUBLIC-CACHE", "low", "Cache-Control",
                               "Response sets a cookie but is marked cacheable by shared caches",
                               f"Cache-Control: {resp.first('Cache-Control')}",
                               "Use `Cache-Control: no-store` or `private` on responses that set cookies."))
    return out


def _cors(resp: Response, https: bool) -> List[Finding]:
    name = "Access-Control-Allow-Origin"
    origin = resp.first(name)
    if origin is None:
        return []
    origin = origin.strip()
    credentials = (resp.first("Access-Control-Allow-Credentials") or "").strip().lower() == "true"
    if origin == "null":
        return [Finding("CORS-NULL-ORIGIN", "medium", name, "CORS trusts the `null` origin",
                        f"{name}: null" + ("; credentials allowed" if credentials else ""),
                        "Sandboxed iframes and local files send Origin: null; allow specific origins only.")]
    if origin == "*" and credentials:
        return [Finding("CORS-WILDCARD-CREDENTIALS", "medium", name,
                        "CORS wildcard combined with credentials",
                        f"{name}: *; Access-Control-Allow-Credentials: true",
                        "Browsers refuse this pair; it usually means the CORS config is not what was "
                        "intended. Allow-list specific origins.")]
    if origin == "*":
        return [Finding("CORS-WILDCARD", "info", name, "Any origin may read this response",
                        f"{name}: *", "Fine for public, unauthenticated content; otherwise allow-list origins.")]
    return []


def _disclosure(resp: Response, https: bool) -> List[Finding]:
    out: List[Finding] = []
    server = resp.first("Server")
    if server and re.search(r"\d+\.\d+", server):
        out.append(Finding("SERVER-VERSION", "low", "Server", "Server header discloses a version",
                           server, "Hide the version (e.g. nginx `server_tokens off`)."))
    for header in ("X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"):
        value = resp.first(header)
        if value is not None:
            out.append(Finding("TECH-DISCLOSURE", "low", header, f"{header} discloses the technology stack",
                               value, f"Remove the {header} header."))
    return out


def _deprecated(resp: Response, https: bool) -> List[Finding]:
    out: List[Finding] = []
    xss = resp.first("X-XSS-Protection")
    if xss is not None and xss.strip() != "0":
        out.append(Finding("XSS-PROTECTION-ENABLED", "info", "X-XSS-Protection",
                           "X-XSS-Protection enables a removed, bypassable browser filter",
                           xss, "Send `X-XSS-Protection: 0` or drop the header; rely on CSP."))
    for header in ("Expect-CT", "Public-Key-Pins"):
        if resp.has(header):
            out.append(Finding("DEPRECATED-HEADER", "info", header, f"{header} is obsolete",
                               "header present", f"Remove {header}; browsers no longer support it."))
    return out


Check = Callable[[Response, bool], List[Finding]]
CHECKS: List[Check] = [_hsts, _nosniff, _cookies, _cors, _disclosure, _deprecated]
# These only matter for documents a browser renders, so they are skipped for
# JSON, images and other non-HTML responses.
DOCUMENT_CHECKS: List[Check] = [_csp, _framing, _referrer, _permissions, _isolation]


def is_document(resp: Response) -> bool:
    content_type = resp.first("Content-Type")
    if content_type is None:
        return True  # unknown: browsers may sniff it as HTML, so audit as a document
    return "html" in content_type.lower()


def audit(resp: Response, https: bool = True) -> List[Finding]:
    """Run every applicable check and return findings, most severe first."""
    findings: List[Finding] = []
    for check in CHECKS + (DOCUMENT_CHECKS if is_document(resp) else []):
        findings.extend(check(resp, https))
    findings.sort(key=lambda f: (SEVERITY_RANK[f.severity], f.id, f.title))
    return findings
