from headeraudit import audit
from headeraudit.model import Response, grade, score

GOOD = [
    ("Content-Type", "text/html"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy",
     "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
]


def run(extra=(), drop=(), https=True, base=GOOD):
    dropped = {d.lower() for d in drop}
    headers = [(k, v) for k, v in base if k.lower() not in dropped] + list(extra)
    return audit(Response(status=200, headers=headers), https=https)


def ids(findings):
    return {f.id for f in findings}


def test_good_baseline_is_clean():
    assert run() == []


def test_hsts_variants():
    assert "HSTS-MISSING" in ids(run(drop=["Strict-Transport-Security"]))
    hsts = lambda v: ids(run(extra=[("Strict-Transport-Security", v)], drop=["Strict-Transport-Security"]))
    assert "HSTS-INVALID" in hsts("includeSubDomains")
    assert "HSTS-DISABLED" in hsts("max-age=0")
    assert "HSTS-SHORT" in hsts("max-age=3600; includeSubDomains")
    assert hsts("max-age=31536000") == {"HSTS-NO-SUBDOMAINS"}
    assert "HSTS-PRELOAD-INELIGIBLE" in hsts("max-age=31536000; preload")
    assert hsts('max-age="63072000"; includeSubDomains; preload') == set()


def test_hsts_is_not_expected_over_plain_http():
    found = ids(run(drop=["Strict-Transport-Security"], https=False))
    assert "HSTS-MISSING" not in found
    assert "HSTS-OVER-HTTP" in ids(run(https=False))


def test_csp_missing_and_report_only():
    assert "CSP-MISSING" in ids(run(drop=["Content-Security-Policy"]))
    found = ids(run(extra=[("Content-Security-Policy-Report-Only", "default-src 'self'")],
                    drop=["Content-Security-Policy"]))
    assert "CSP-REPORT-ONLY" in found and "CSP-MISSING" not in found


def test_framing_needs_frame_ancestors_or_valid_xfo():
    weak_csp = [("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'self'")]
    assert "FRAMING-UNRESTRICTED" in ids(run(extra=weak_csp, drop=["Content-Security-Policy"]))
    with_xfo = weak_csp + [("X-Frame-Options", "SAMEORIGIN")]
    assert "FRAMING-UNRESTRICTED" not in ids(run(extra=with_xfo, drop=["Content-Security-Policy"]))
    obsolete = weak_csp + [("X-Frame-Options", "ALLOW-FROM https://a.test")]
    assert {"FRAMING-UNRESTRICTED", "XFO-INVALID"} <= ids(run(extra=obsolete, drop=["Content-Security-Policy"]))


def test_referrer_policy_uses_last_recognised_token():
    ref = lambda v: ids(run(extra=[("Referrer-Policy", v)], drop=["Referrer-Policy"]))
    assert "REFERRER-LEAKY" in ref("unsafe-url")
    assert ref("unsafe-url, strict-origin-when-cross-origin") == set()
    assert "REFERRER-INVALID" in ref("sometimes")


def test_cookie_flags_and_value_redaction():
    findings = run(extra=[("Set-Cookie", "sessionid=TOPSECRET123; Path=/")])
    assert {"COOKIE-NO-SECURE", "COOKIE-NO-HTTPONLY", "COOKIE-NO-SAMESITE"} <= ids(findings)
    httponly = [f for f in findings if f.id == "COOKIE-NO-HTTPONLY"][0]
    assert httponly.severity == "medium"  # session-like name
    assert all("TOPSECRET123" not in f.evidence + f.title for f in findings)


def test_non_session_cookie_without_httponly_is_informational():
    findings = run(extra=[("Set-Cookie", "theme=dark; Secure; SameSite=Lax")])
    assert [(f.id, f.severity) for f in findings] == [("COOKIE-NO-HTTPONLY", "info")]


def test_cookie_secure_not_required_over_plain_http():
    found = ids(run(extra=[("Set-Cookie", "a=1; HttpOnly; SameSite=Lax")], https=False))
    assert "COOKIE-NO-SECURE" not in found


def test_cookie_prefix_and_samesite_none_rules():
    bad_host = run(extra=[("Set-Cookie", "__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/; Domain=a.test")])
    assert ids(bad_host) == {"COOKIE-PREFIX-VIOLATION"}
    good_host = run(extra=[("Set-Cookie", "__Host-id=1; Secure; HttpOnly; SameSite=Lax; Path=/")])
    assert good_host == []
    none = run(extra=[("Set-Cookie", "a=1; HttpOnly; SameSite=None")], https=False)
    assert "COOKIE-SAMESITE-NONE-INSECURE" in ids(none)


def test_cors():
    assert "CORS-NULL-ORIGIN" in ids(run(extra=[("Access-Control-Allow-Origin", "null")]))
    both = [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")]
    assert "CORS-WILDCARD-CREDENTIALS" in ids(run(extra=both))
    wildcard = run(extra=[("Access-Control-Allow-Origin", "*")])
    assert [(f.id, f.severity) for f in wildcard] == [("CORS-WILDCARD", "info")]
    assert run(extra=[("Access-Control-Allow-Origin", "https://app.example.test")]) == []


def test_disclosure_and_deprecated_headers():
    assert "SERVER-VERSION" in ids(run(extra=[("Server", "nginx/1.18.0")]))
    assert run(extra=[("Server", "nginx")]) == []
    assert "TECH-DISCLOSURE" in ids(run(extra=[("X-Powered-By", "Express")]))
    assert "XSS-PROTECTION-ENABLED" in ids(run(extra=[("X-XSS-Protection", "1; mode=block")]))
    assert run(extra=[("X-XSS-Protection", "0")]) == []
    assert "DEPRECATED-HEADER" in ids(run(extra=[("Expect-CT", "max-age=0")]))


def test_document_only_checks_are_skipped_for_json():
    headers = [("Content-Type", "application/json"),
               ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
               ("X-Content-Type-Options", "nosniff")]
    assert audit(Response(status=200, headers=headers)) == []


def test_findings_are_sorted_most_severe_first():
    findings = run(extra=[("Server", "nginx/1.2.3")], drop=["Content-Security-Policy", "Permissions-Policy"])
    order = ["high", "medium", "low", "info"]
    ranks = [order.index(f.severity) for f in findings]
    assert ranks == sorted(ranks)


def test_score_and_grade_caps():
    assert score([]) == 100 and grade(100, []) == "A"
    medium = run(drop=["Strict-Transport-Security"])
    assert score(medium) == 90 and grade(score(medium), medium) == "B"  # a medium caps the grade at B
    high = run(extra=[("Content-Security-Policy", "script-src 'unsafe-inline'; frame-ancestors 'none'")],
               drop=["Content-Security-Policy"])
    assert any(f.severity == "high" for f in high)
    assert grade(score(high), high) in ("C", "D", "F")
    assert grade(0, high) == "F"
