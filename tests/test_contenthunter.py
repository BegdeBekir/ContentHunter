"""ContentHunter against a deliberately leaky site on localhost."""
import http.server
import json
import threading

import pytest

from contenthunter import cli

AWS = "AKIA" + "QX7ZLABTESTKEY42"
FILES = {
    "/": ("text/html", '<html><head><title>Leaky</title><script src="/static/app.js"></script></head><body>'
                       '<!-- TODO remove test account admin / password Summer2026 --><a href="/about.php">About</a>'
                       '<form action="/login" method="post"></form></body></html>'),
    "/about.php": ("text/html", "<html>about</html>"),
    "/about.php.bak": ("text/plain", '<?php $db = "x"; ?>'),
    "/static/app.js": ("application/javascript", 'var a="/api/v1/users";var k="%s";fetch("/api/v2/orders?id=1");'
                                                 'var h="http://billing.corp.internal:8080/";var b="https://acme-media.s3.amazonaws.com/x";\n'
                                                 "//# sourceMappingURL=app.js.map\n" % AWS),
    "/static/app.js.map": ("application/json", '{"version":3,"sources":["src/app.ts"],"mappings":"AAAA"}'),
    "/.git/HEAD": ("text/plain", "ref: refs/heads/main\n"),
    "/.env": ("text/plain", "APP_ENV=production\nDB_PASSWORD=LabOnlyPassw0rd\n"),
    "/backup.sql": ("text/plain", "-- MySQL dump 10.13\nCREATE TABLE users (id int);\n"),
    "/files/": ("text/html", '<html><title>Index of /files</title><a href="id_rsa">id_rsa</a><a href="notes.txt">notes.txt</a></html>'),
    "/admin/": (403, "forbidden"),
}


class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        path = self.path.split("?")[0]
        f = FILES.get(path)
        if f is None:   # soft 404 for everything else
            status, ctype, body = 200, "text/html", "<html><title>Leaky</title>Not here, but 200 anyway</html>"
        elif isinstance(f[0], int):
            status, ctype, body = f[0], "text/plain", f[1]
        else:
            status, (ctype, body) = 200, f
        b = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


@pytest.fixture(scope="module")
def site():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d/" % s.server_address[1]
    s.shutdown()


def test_leaky_site(site, tmp_path):
    out, eps = tmp_path / "o.json", tmp_path / "e.txt"
    assert cli.main([site, "-q", "-o", str(out), "--format", "json", "--endpoints-out", str(eps), "-c", "4"]) == 0
    doc = json.loads(out.read_text())
    f = {}
    for x in doc["findings"]:
        f.setdefault(x["check"], []).append(x)
    assert f["content-env"][0]["severity"] == "critical"
    assert f["content-dump"][0]["severity"] == "critical"
    assert "content-git" in f and "content-backup-variant" in f
    assert f["content-listing"][0]["severity"] == "high" and "id_rsa" in f["content-listing"][0]["detail"]
    assert f["content-js-secret"][0]["severity"] == "high"
    assert "content-sourcemap" in f and "content-internal-hosts" in f and "content-comments" in f and "content-buckets" in f
    assert "LabOnlyPassw0rd" not in out.read_text() and AWS not in out.read_text()
    e = eps.read_text()
    assert "/api/v1/users" in e and "/api/v2/orders?id=1" in e
    # the soft-404 catch-all must not produce finds
    assert not any("phpinfo" in x["title"] or "server-status" in x["title"] for x in doc["findings"])


def test_no_discovery(site, tmp_path):
    out = tmp_path / "o.json"
    assert cli.main([site, "-q", "-o", str(out), "--format", "json", "--no-discovery", "-c", "4"]) == 0
    checks = {x["check"] for x in json.loads(out.read_text())["findings"]}
    assert "content-env" not in checks and "content-js-secret" in checks
