import pytest

from headeraudit.parse import ParseError, parse_responses


def test_single_response_and_case_insensitive_lookup():
    resp = parse_responses("HTTP/1.1 200 OK\r\nServer: nginx\r\nX-Frame-Options: DENY\r\n\r\n")[0]
    assert resp.status == 200
    assert resp.first("x-frame-options") == "DENY"
    assert resp.first("missing") is None


def test_redirect_chain_returns_every_response_in_order():
    text = (
        "HTTP/1.1 301 Moved Permanently\nLocation: https://a.test/\n\n"
        "HTTP/2 200\nserver: x\n\n"
    )
    responses = parse_responses(text)
    assert [r.status for r in responses] == [301, 200]
    assert responses[-1].first("Server") == "x"


def test_repeated_headers_are_kept_separately():
    resp = parse_responses("HTTP/1.1 200 OK\nSet-Cookie: a=1\nSet-Cookie: b=2\n")[0]
    assert resp.all("set-cookie") == ["a=1", "b=2"]


def test_body_after_blank_line_is_ignored():
    text = "HTTP/1.1 200 OK\nServer: x\n\n<html>\nX-Fake: injected-by-body\n</html>\n"
    resp = parse_responses(text)[0]
    assert not resp.has("X-Fake")


def test_curl_verbose_output():
    text = (
        "* Connected to a.test\n> GET / HTTP/2\n> Host: a.test\n>\n"
        "< HTTP/2 200\n< x-content-type-options: nosniff\n<\n{ [5 bytes data]\n"
    )
    resp = parse_responses(text)[0]
    assert resp.first("X-Content-Type-Options") == "nosniff"
    assert not resp.has("Host")


def test_folded_header_is_joined():
    resp = parse_responses("HTTP/1.1 200 OK\nContent-Security-Policy: default-src 'self';\n  object-src 'none'\n")[0]
    assert resp.first("Content-Security-Policy") == "default-src 'self'; object-src 'none'"


def test_input_without_status_line_is_rejected():
    with pytest.raises(ParseError):
        parse_responses("Server: nginx\n")
