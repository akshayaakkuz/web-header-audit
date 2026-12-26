from headeraudit.csp import effective_weaknesses, parse_policy, weaknesses


def w(value):
    return weaknesses(parse_policy(value))


def test_parse_keeps_first_duplicate_directive_and_lowercases_keywords():
    policy = parse_policy("Script-Src 'SELF' https://CDN.test; script-src *;; ")
    assert policy == {"script-src": ["'self'", "https://CDN.test"]}


def test_strict_policy_has_no_weaknesses():
    assert w(
        "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ) == set()


def test_unsafe_inline_is_flagged_only_without_nonce_or_hash():
    assert "CSP-UNSAFE-INLINE" in w("script-src 'self' 'unsafe-inline'")
    assert "CSP-UNSAFE-INLINE" not in w("script-src 'nonce-abc' 'unsafe-inline'")
    assert "CSP-UNSAFE-INLINE" not in w("script-src 'sha256-abc=' 'unsafe-inline'")


def test_script_src_falls_back_to_default_src():
    assert "CSP-UNSAFE-INLINE" in w("default-src 'self' 'unsafe-inline'")
    assert "CSP-NO-SCRIPT-RESTRICTION" in w("img-src 'self'")
    assert "CSP-NO-SCRIPT-RESTRICTION" not in w("default-src 'self'")


def test_broad_script_sources():
    for source in ("*", "https:", "data:"):
        assert "CSP-BROAD-SCRIPT-SOURCE" in w(f"script-src 'self' {source}")
    assert "CSP-BROAD-SCRIPT-SOURCE" not in w("script-src 'self' https://cdn.example.test")


def test_strict_dynamic_with_nonce_neutralises_scheme_fallbacks():
    assert "CSP-BROAD-SCRIPT-SOURCE" not in w("script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'")
    # without a nonce or hash 'strict-dynamic' trusts nothing, so the fallback still counts
    assert "CSP-BROAD-SCRIPT-SOURCE" in w("script-src 'strict-dynamic' https:")


def test_object_src_and_non_inherited_directives():
    assert "CSP-OBJECT-SRC" in w("script-src 'self'")
    assert "CSP-OBJECT-SRC" in w("default-src 'self'")
    assert "CSP-OBJECT-SRC" not in w("default-src 'none'")
    found = w("default-src 'none'")
    assert {"CSP-NO-BASE-URI", "CSP-NO-FRAME-ANCESTORS", "CSP-NO-FORM-ACTION"} <= found


def test_multiple_policies_only_report_gaps_that_no_policy_closes():
    loose = parse_policy("script-src 'self' 'unsafe-inline'")
    strict = parse_policy("script-src 'self'; object-src 'none'")
    assert "CSP-UNSAFE-INLINE" not in effective_weaknesses([loose, strict])
    assert "CSP-NO-BASE-URI" in effective_weaknesses([loose, strict])
