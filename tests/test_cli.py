import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from headeraudit.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_hardened_example_is_clean(capsys):
    assert main([str(EXAMPLES / "hardened.txt"), "--fail-on", "low"]) == 0
    assert "grade A (100/100)" in capsys.readouterr().out


def test_fail_on_threshold(capsys):
    path = str(EXAMPLES / "csp-rollout.txt")  # worst finding is medium
    assert main([path, "--fail-on", "high"]) == 0
    assert main([path, "--fail-on", "medium"]) == 1
    capsys.readouterr()


def test_redirect_chain_audits_final_response(capsys):
    main([str(EXAMPLES / "legacy-php-app.txt"), "--format", "json"])
    result = json.loads(capsys.readouterr().out)[0]
    found = {f["id"] for f in result["findings"]}
    assert "TECH-DISCLOSURE" in found  # X-Powered-By only exists on the final 200
    assert result["grade"] == "F"


def test_json_output_never_contains_cookie_values(capsys):
    main([str(p) for p in sorted(EXAMPLES.glob("*.txt"))] + ["--format", "json"])
    out = capsys.readouterr().out
    assert len(json.loads(out)) == 6
    assert "EXAMPLEVALUE" not in out


def test_markdown_output(capsys):
    main([str(EXAMPLES / "nginx-default.txt"), "--format", "md"])
    out = capsys.readouterr().out
    assert out.startswith("### ") and "| Severity | Finding | Seen | Fix |" in out


def test_stdin_and_http_flag(capsys, monkeypatch):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO("HTTP/1.1 200 OK\nContent-Type: application/json\n"
                                                  "X-Content-Type-Options: nosniff\n"))
    assert main(["-", "--http", "--fail-on", "low"]) == 0
    assert "stdin: grade A" in capsys.readouterr().out


def test_bad_input_exits_2(tmp_path, capsys):
    bad = tmp_path / "bad.txt"
    bad.write_text("not an http response\n")
    assert main([str(bad)]) == 2
    assert main([str(tmp_path / "missing.txt")]) == 2
    assert main(["--url", "ftp://example.test/"]) == 2
    assert "headeraudit:" in capsys.readouterr().err


def test_no_arguments_is_a_usage_error():
    with pytest.raises(SystemExit):
        main([])


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("X-Powered-By", "unit-test")
        self.send_header("Set-Cookie", "sid=LOCALSECRET; Path=/")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


def test_url_mode_against_local_server(capsys, monkeypatch):
    for var in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        code = main(["--url", f"http://127.0.0.1:{server.server_port}/", "--format", "json"])
    finally:
        server.shutdown()
        server.server_close()
    out = capsys.readouterr().out
    assert code == 0
    found = {f["id"] for f in json.loads(out)[0]["findings"]}
    assert {"TECH-DISCLOSURE", "COOKIE-NO-HTTPONLY", "CSP-MISSING"} <= found
    assert "HSTS-MISSING" not in found and "COOKIE-NO-SECURE" not in found  # plain HTTP target
    assert "LOCALSECRET" not in out
