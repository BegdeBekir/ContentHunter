"""ContentHunter — what a web application exposes beyond its pages: a same-site crawl that collects links, forms and
scripts; JavaScript analysis for API endpoints, secrets (masked), internal hosts, cloud storage URLs and source maps;
content discovery of high-value files with soft-404 calibration (exposed .git / .svn, .env, backups and dumps,
config files, debug and status pages, Spring actuator, API docs, directory listings), backup variants of discovered
files, and HTML comments that talk about passwords or internals. Read-only GET requests."""
from __future__ import annotations

import concurrent.futures as cf
import html
import re
from urllib.parse import urlsplit

from . import __version__
from . import _core as core
from . import _sensitive as sensitive
from . import _web as web

# (path, check, severity, title, body regex that confirms it (bytes), negative regex)
EXPOSURES = [
    ("/.git/HEAD", "content-git", "high", "Git repository exposed", rb"^ref: refs/|^[0-9a-f]{40}\s*$", None),
    ("/.git/config", "content-git", "high", "Git repository exposed", rb"\[core\]", None),
    ("/.svn/entries", "content-svn", "high", "Subversion working copy exposed", rb"^(?:\d+\s*$|<\?xml.*wc-entries)", None),
    ("/.svn/wc.db", "content-svn", "high", "Subversion working copy exposed", rb"^SQLite format 3", None),
    ("/.hg/requires", "content-hg", "high", "Mercurial repository exposed", rb"revlogv1|store|fncache", None),
    ("/.env", "content-env", "critical", "Environment file (.env) exposed", rb"(?m)^[A-Z][A-Z0-9_]{2,}=", rb"<html|<!doctype"),
    ("/.env.local", "content-env", "critical", "Environment file (.env) exposed", rb"(?m)^[A-Z][A-Z0-9_]{2,}=", rb"<html|<!doctype"),
    ("/.env.production", "content-env", "critical", "Environment file (.env) exposed", rb"(?m)^[A-Z][A-Z0-9_]{2,}=", rb"<html|<!doctype"),
    ("/.env.bak", "content-env", "critical", "Environment file (.env) exposed", rb"(?m)^[A-Z][A-Z0-9_]{2,}=", rb"<html|<!doctype"),
    ("/config.json", "content-config", "medium", "Configuration file exposed", rb"^\s*[{\[]", rb"<html"),
    ("/config.yml", "content-config", "medium", "Configuration file exposed", rb"(?m)^\w[\w-]*:\s", rb"<html"),
    ("/appsettings.json", "content-config", "high", "ASP.NET appsettings.json exposed", rb"ConnectionStrings|Logging", rb"<html"),
    ("/web.config", "content-config", "high", "web.config exposed", rb"<configuration", None),
    ("/WEB-INF/web.xml", "content-config", "high", "WEB-INF/web.xml exposed", rb"<web-app", None),
    ("/wp-config.php.bak", "content-backup", "critical", "WordPress config backup exposed", rb"DB_PASSWORD", None),
    ("/wp-config.php~", "content-backup", "critical", "WordPress config backup exposed", rb"DB_PASSWORD", None),
    ("/config.php.bak", "content-backup", "high", "PHP config backup exposed", rb"<\?php", None),
    ("/config/config.inc.php.bak", "content-backup", "high", "PHP config backup exposed", rb"<\?php", None),
    ("/.htpasswd", "content-htpasswd", "high", ".htpasswd exposed", rb"(?m)^[\w.\-]+:(?:\$apr1\$|\$2[aby]\$|\{SHA\}|[./0-9A-Za-z]{13}$)", None),
    ("/.DS_Store", "content-dsstore", "low", ".DS_Store exposed (folder listing)", rb"^\x00\x00\x00\x01Bud1", None),
    ("/backup.zip", "content-backup", "high", "Backup archive exposed", rb"^PK\x03\x04", None),
    ("/backup.tar.gz", "content-backup", "high", "Backup archive exposed", rb"^\x1f\x8b", None),
    ("/site.zip", "content-backup", "high", "Backup archive exposed", rb"^PK\x03\x04", None),
    ("/www.zip", "content-backup", "high", "Backup archive exposed", rb"^PK\x03\x04", None),
    ("/backup.sql", "content-dump", "critical", "Database dump exposed", rb"(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump", None),
    ("/dump.sql", "content-dump", "critical", "Database dump exposed", rb"(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump", None),
    ("/db.sql", "content-dump", "critical", "Database dump exposed", rb"(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump", None),
    ("/database.sql", "content-dump", "critical", "Database dump exposed", rb"(?i)CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump", None),
    ("/phpinfo.php", "content-phpinfo", "medium", "phpinfo() page exposed", rb"PHP Version|phpinfo\(\)", None),
    ("/info.php", "content-phpinfo", "medium", "phpinfo() page exposed", rb"PHP Version|phpinfo\(\)", None),
    ("/server-status", "content-server-status", "medium", "Apache server-status exposed", rb"Apache Server Status", None),
    ("/server-info", "content-server-status", "medium", "Apache server-info exposed", rb"Apache Server Information", None),
    ("/nginx_status", "content-server-status", "low", "nginx status exposed", rb"Active connections:", None),
    ("/actuator", "content-actuator", "medium", "Spring Boot actuator exposed", rb"\"_links\"", None),
    ("/actuator/env", "content-actuator", "high", "Spring Boot actuator /env exposed", rb"activeProfiles|propertySources", None),
    ("/actuator/heapdump", "content-actuator", "critical", "Spring Boot heap dump downloadable", rb"^JAVA PROFILE", None),
    ("/env", "content-actuator", "high", "Spring Boot /env exposed", rb"activeProfiles|propertySources", None),
    ("/elmah.axd", "content-debug", "high", "ELMAH error log exposed", rb"Error Log for", None),
    ("/trace.axd", "content-debug", "high", "ASP.NET trace exposed", rb"Application Trace", None),
    ("/_profiler/phpinfo", "content-debug", "high", "Symfony profiler exposed", rb"PHP Version|Symfony Profiler", None),
    ("/debug/pprof/", "content-debug", "medium", "Go pprof exposed", rb"Types of profiles available", None),
    ("/console", "content-debug", "high", "Werkzeug / framework console exposed", rb"Werkzeug|Interactive Console", None),
    ("/swagger.json", "content-apidoc", "info", "API description exposed", rb"\"(?:swagger|openapi)\"\s*:", None),
    ("/openapi.json", "content-apidoc", "info", "API description exposed", rb"\"(?:swagger|openapi)\"\s*:", None),
    ("/v2/api-docs", "content-apidoc", "info", "API description exposed", rb"\"(?:swagger|openapi)\"\s*:", None),
    ("/v3/api-docs", "content-apidoc", "info", "API description exposed", rb"\"(?:swagger|openapi)\"\s*:", None),
    ("/api-docs", "content-apidoc", "info", "API description exposed", rb"\"(?:swagger|openapi)\"\s*:|swagger-ui", None),
    ("/swagger-ui.html", "content-apidoc", "info", "Swagger UI exposed", rb"swagger-ui", None),
    ("/swagger-ui/", "content-apidoc", "info", "Swagger UI exposed", rb"swagger-ui", None),
    ("/graphql", "content-graphql", "info", "GraphQL endpoint", rb"\"errors\"|GraphQL|graphiql", None),
    ("/.well-known/security.txt", "content-securitytxt", "info", "security.txt present", rb"(?i)Contact:", None),
    ("/robots.txt", "content-robots", "info", "robots.txt", rb"(?i)(?:dis)?allow:", None),
    ("/sitemap.xml", "content-sitemap", "info", "sitemap.xml", rb"<urlset|<sitemapindex", None),
    ("/crossdomain.xml", "content-crossdomain", "low", "Flash crossdomain.xml allows any domain", rb"allow-access-from\s+domain=\"\*\"", None),
    ("/clientaccesspolicy.xml", "content-crossdomain", "low", "Silverlight policy allows any domain", rb"<domain uri=\"\*\"", None),
    ("/.idea/workspace.xml", "content-ide", "low", "IDE project files exposed", rb"<project", None),
    ("/.vscode/settings.json", "content-ide", "low", "IDE project files exposed", rb"^\s*\{", rb"<html"),
    ("/composer.json", "content-manifest", "info", "Dependency manifest exposed", rb"\"require\"", None),
    ("/package.json", "content-manifest", "info", "Dependency manifest exposed", rb"\"dependencies\"|\"name\"", rb"<html"),
    ("/Dockerfile", "content-manifest", "low", "Dockerfile exposed", rb"(?m)^FROM\s", None),
    ("/docker-compose.yml", "content-config", "high", "docker-compose.yml exposed", rb"services:", None),
    ("/.travis.yml", "content-ci", "low", "CI configuration exposed", rb"(?m)^(?:language|script|install):", None),
    ("/.gitlab-ci.yml", "content-ci", "low", "CI configuration exposed", rb"(?m)^\w[\w-]*:\s*$|stages:", None),
    ("/id_rsa", "content-key", "critical", "SSH private key exposed", rb"BEGIN (?:RSA |OPENSSH )?PRIVATE KEY", None),
    ("/.ssh/id_rsa", "content-key", "critical", "SSH private key exposed", rb"BEGIN (?:RSA |OPENSSH )?PRIVATE KEY", None),
    ("/.aws/credentials", "content-key", "critical", "AWS credentials file exposed", rb"aws_access_key_id", None),
    ("/.bash_history", "content-history", "high", "Shell history exposed", rb"(?m)^(?:cd|ls|sudo|cat|ssh|mysql|vi|git)\b", rb"<html"),
    ("/error_log", "content-log", "medium", "Error log exposed", rb"PHP (?:Warning|Fatal|Notice)|\[error\]", None),
    ("/debug.log", "content-log", "medium", "Debug log exposed", rb"(?i)error|warning|debug", rb"<html"),
    ("/logs/", "content-listing", "medium", "Directory listing", rb"<title>Index of /|Directory listing for|\[To Parent Directory\]", None),
    ("/backup/", "content-listing", "medium", "Directory listing", rb"<title>Index of /|Directory listing for|\[To Parent Directory\]", None),
    ("/uploads/", "content-listing", "medium", "Directory listing", rb"<title>Index of /|Directory listing for|\[To Parent Directory\]", None),
    ("/ftp/", "content-listing", "medium", "Directory listing", rb"<title>Index of /|Directory listing for|listing directory /ftp", None),
    ("/metrics", "content-metrics", "medium", "Prometheus metrics exposed", rb"(?m)^# (?:HELP|TYPE) \w+", None),
    ("/files/", "content-listing", "medium", "Directory listing", rb"<title>Index of /|Directory listing for|\[To Parent Directory\]", None),
    ("/data/", "content-listing", "medium", "Directory listing", rb"<title>Index of /|Directory listing for|\[To Parent Directory\]", None),
    ("/export/", "content-listing", "medium", "Directory listing", rb"<title>Index of /|Directory listing for|\[To Parent Directory\]", None),
    ("/keys/", "content-listing", "medium", "Directory listing", rb"<title>Index of /|Directory listing for|\[To Parent Directory\]", None),
    ("/private/", "content-listing", "medium", "Directory listing", rb"<title>Index of /|Directory listing for|\[To Parent Directory\]", None),
    ("/tmp/", "content-listing", "medium", "Directory listing", rb"<title>Index of /|Directory listing for|\[To Parent Directory\]", None),
    ("/admin/", "content-admin", "info", "Admin area", rb"(?i)<form|login|password|admin", None),
    ("/administrator/", "content-admin", "info", "Admin area", rb"(?i)<form|login|password|admin", None),
    ("/phpmyadmin/", "content-admin", "medium", "phpMyAdmin reachable", rb"phpMyAdmin|pma_", None),
    ("/adminer.php", "content-admin", "medium", "Adminer reachable", rb"Adminer", None),
    ("/manager/html", "content-admin", "medium", "Tomcat manager reachable", rb"Tomcat|401", None),
    ("/jenkins/", "content-admin", "low", "Jenkins reachable", rb"Jenkins", None),
    ("/wp-login.php", "content-admin", "info", "WordPress login", rb"wp-submit|user_login", None),
    ("/wp-json/wp/v2/users", "content-wp-users", "low", "WordPress user list exposed", rb"\"slug\"\s*:", None),
    ("/xmlrpc.php", "content-wp-xmlrpc", "low", "WordPress XML-RPC enabled", rb"XML-RPC server accepts POST requests only", None),
]
BACKUP_SUFFIXES = [".bak", ".old", ".orig", ".save", ".swp", "~", ".txt", ".zip", ".1", ".backup", ".copy"]
LISTING_RX = re.compile(rb"<title>Index of /|Directory listing for /|\[To Parent Directory\]|<h1>Index of /", re.I)
STATIC = re.compile(r"\.(?:png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|otf|mp4|mp3|webm|pdf|css)(?:$|\?)", re.I)
ATTR_RX = re.compile(rb"""(?:href|src|action|data-src|data-url)\s*=\s*["']([^"'<>\s]{1,500})["']""", re.I)
JS_STR_RX = re.compile(r"""["'`]((?:https?://[a-zA-Z0-9.\-]+(?::\d+)?)?/(?:[a-zA-Z0-9_\-.~%]+/)*[a-zA-Z0-9_\-.~%{}:]*(?:\?[^"'`\s]{0,200})?)["'`]""")
API_HINT = re.compile(r"/(?:api|rest|graphql|gql|v\d+|auth|oauth|admin|internal|private|user|users|account|accounts|order|orders|"
                      r"payment|upload|file|files|export|import|config|settings|token|login|logout|register|reset|search)(?:/|$|\?)", re.I)
INTERNAL_HOST = re.compile(r"\b((?:[a-z0-9-]+\.)+(?:internal|intranet|corp|local|lan|private|svc|cluster\.local|consul)|"
                           r"(?:10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b", re.I)
BUCKET_RX = re.compile(r"\b([a-z0-9.\-]+\.s3[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com|s3[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com/[a-z0-9.\-]+|"
                       r"storage\.googleapis\.com/[a-z0-9.\-_]+|[a-z0-9]+\.blob\.core\.windows\.net)", re.I)
COMMENT_RX = re.compile(rb"<!--(.*?)-->", re.S)
COMMENT_HINT = re.compile(r"(?i)password|passwd|secret|api[_ -]?key|token|todo|fixme|hack|debug|internal|admin|staging|test account|credentials")
SOURCEMAP_RX = re.compile(rb"//[#@]\s*sourceMappingURL=([^\s'\"]+)")
COLUMNS = [("url", "URL"), ("kind", "KIND"), ("status", "STATUS"), ("detail", "DETAIL")]


class Site:
    def __init__(self, base: web.URL, args):
        self.base, self.args = base, args
        self.hdr = web.headers_from(args)
        self.rows: list = []
        self.findings: list = []
        self.pages: dict = {}
        self.scripts: set = set()
        self.endpoints: dict = {}
        self.forms: list = []
        self.secrets: list = []
        self.internal: dict = {}
        self.buckets: set = set()
        self.maps: list = []
        self.comments: list = []

    def get(self, url, limit=None):
        return web.try_fetch(url, headers=dict(self.hdr), timeout=self.args.timeout, follow=0, limit=limit or self.args.max_size)

    def in_scope(self, u: web.URL) -> bool:
        if self.args.same_host:
            return u.host == self.base.host and u.port == self.base.port
        return web.same_site(u, self.base)

    # ------------------------------------------------------------------ crawl
    def crawl(self):
        queue = [(str(self.base), 0)]
        for extra in self.args.seed_urls:
            queue.append((extra, 1))
        seen = set()
        while queue and len(self.pages) < self.args.max_pages:
            batch = []
            while queue and len(batch) < self.args.concurrency:
                url, depth = queue.pop(0)
                key = url.split("#")[0]
                if key in seen:
                    continue
                seen.add(key)
                batch.append((key, depth))
            with cf.ThreadPoolExecutor(max_workers=self.args.concurrency) as ex:
                results = list(ex.map(lambda x: (x, self.get_follow(x[0])), batch))
            for (url, depth), r in results:
                if r is None:
                    continue
                self.pages[url] = r.status
                ctype = r.header("content-type").lower()
                if "javascript" in ctype or url.split("?")[0].endswith((".js", ".mjs")):
                    self.scripts.add(url)
                    continue
                if "html" not in ctype:
                    continue
                for ref in self.links(r):
                    try:
                        u = web.parse_url(str(web.parse_url(r.url).join(html.unescape(ref))))
                    except ValueError:
                        continue
                    if not self.in_scope(u) or STATIC.search(u.path):
                        continue
                    if u.path.split("?")[0].endswith((".js", ".mjs")):
                        self.scripts.add(str(u))
                    elif depth < self.args.depth:
                        queue.append((str(u), depth + 1))
                self.html_extras(url, r)

    def get_follow(self, url):
        return web.try_fetch(url, headers=dict(self.hdr), timeout=self.args.timeout, follow=3, limit=self.args.max_size)

    def links(self, r):
        return [m.decode("utf-8", "replace") for m in ATTR_RX.findall(r.body) if not m.startswith((b"mailto:", b"javascript:", b"data:", b"tel:", b"#"))]

    def html_extras(self, url, r):
        for m in re.finditer(rb"<form[^>]*>", r.body[:500000], re.I):
            tag = m.group(0).decode("utf-8", "replace")
            act = re.search(r"action\s*=\s*[\"']([^\"']*)", tag, re.I)
            meth = re.search(r"method\s*=\s*[\"']?(\w+)", tag, re.I)
            self.forms.append({"page": url, "action": act.group(1) if act else "", "method": (meth.group(1) if meth else "GET").upper()})
        for c in COMMENT_RX.findall(r.body[:500000]):
            text = c.decode("utf-8", "replace").strip()
            if COMMENT_HINT.search(text) and len(text) < 2000 and not text.startswith(("[if", "<![endif")):
                self.comments.append({"page": url, "comment": web.mask_text(re.sub(r"\s+", " ", text))[:200]})
        self.scan_text(url, r.body.decode("utf-8", "replace"), inline=True)

    # ------------------------------------------------------------------ JavaScript
    def analyse_scripts(self):
        todo = sorted(self.scripts)[:self.args.max_scripts]
        with cf.ThreadPoolExecutor(max_workers=self.args.concurrency) as ex:
            got = list(ex.map(lambda u: (u, self.get_follow(u)), todo))
        for url, r in got:
            if r is None or r.status != 200:
                continue
            text = r.body.decode("utf-8", "replace")
            self.scan_text(url, text)
            m = SOURCEMAP_RX.search(r.body[-4096:]) or (None if not r.header("sourcemap") else re.match(rb"(.*)", r.header("sourcemap").encode()))
            cand = [m.group(1).decode("utf-8", "replace")] if m else []
            cand.append(url.split("?")[0] + ".map")
            for c in dict.fromkeys(cand):
                if c.startswith("data:"):
                    self.maps.append({"script": url, "map": "inline (data: URL)"})
                    break
                mu = str(web.parse_url(url).join(c))
                mr = self.get(mu, limit=256 << 10)
                if mr is not None and mr.status == 200 and b'"mappings"' in mr.body[:262144] and b'"sources"' in mr.body[:262144]:
                    self.maps.append({"script": url, "map": mu, "sources": len(re.findall(rb'"sources"\s*:\s*\[', mr.body))})
                    break

    def scan_text(self, url, text, inline=False):
        for m in JS_STR_RX.finditer(text):
            ep = m.group(1)
            if STATIC.search(ep) or len(ep) < 3 or ep.startswith("//") or " " in ep or re.match(r"^/[\d.]+/?$", ep):
                continue
            if inline and not API_HINT.search(ep):
                continue
            if ep.startswith("http"):
                try:
                    u = web.parse_url(ep)
                except ValueError:
                    continue
                if not web.same_site(u, self.base):
                    continue
            if API_HINT.search(ep) or not inline:
                self.endpoints.setdefault(ep, set()).add(url)
        for sid, sev, what, masked, ctx in web.find_secrets(text):
            if sid in web._WEAK and not self.args.weak_secrets:
                continue
            self.secrets.append({"file": url, "type": what, "severity": sev, "value": masked, "context": ctx, "id": sid})
        for m in INTERNAL_HOST.finditer(text):
            h = m.group(1).lower()
            if h not in ("127.0.0.1",) and not re.match(r"^\d+\.\d+\.\d+\.\d+$", h) or self.args.ips:
                self.internal.setdefault(h, set()).add(url)
        for m in BUCKET_RX.finditer(text):
            self.buckets.add(m.group(1).lower())

    # ------------------------------------------------------------------ discovery
    def discover(self):
        base = self.base
        bl = web.Baseline(web.parse_url(base.origin + "/"), self.args.timeout, self.hdr)
        jobs = [(p, c, s, t, ok, bad) for p, c, s, t, ok, bad in EXPOSURES]
        prefix = base.path.split("?")[0].rstrip("/")
        if prefix and not self.args.root_only:
            jobs += [(prefix + p, c, s, t, ok, bad) for p, c, s, t, ok, bad in EXPOSURES]
        for w in self.args.words:
            jobs.append(("/" + w.lstrip("/"), "content-found", "info", "Found by wordlist", None, None))
        pages = [urlsplit(u).path for u in self.pages if re.search(r"\.(?:php|aspx?|jsp|html?|js|json|config|xml|ya?ml|conf|ini)$",
                                                                    urlsplit(u).path, re.I)]
        for p in sorted(set(pages))[:self.args.max_backup_files]:
            for suf in BACKUP_SUFFIXES:
                jobs.append((p + suf, "content-backup-variant", "high", "Backup copy of a page", None, None))

        def one(job):
            path, check, sev, title, ok, bad = job
            url = base.origin + path
            r = self.get(url, limit=256 << 10)
            if r is None or bl.is_miss(r, path):
                return None
            if r.status in (401, 403):
                return (job, r, "protected")
            if r.status != 200:
                return None
            body = r.body
            if ok is not None and not re.search(ok, body[:262144], re.M):
                return None
            if bad is not None and re.search(bad, body[:4096], re.I):
                return None
            if ok is None and re.search(rb"(?i)<html", body[:2048]) and check == "content-backup-variant":
                return None  # a backup copy is source, not a rendered page
            return (job, r, "found")
        with cf.ThreadPoolExecutor(max_workers=self.args.concurrency) as ex:
            hits = [h for h in ex.map(one, jobs) if h]
        for (path, check, sev, title, ok, bad), r, state in hits:
            url = base.origin + path
            if state == "protected":
                if check in ("content-admin", "content-actuator", "content-git", "content-env", "content-debug"):
                    self.rows.append({"url": url, "kind": "protected", "status": r.status, "detail": title, "host": base.host})
                continue
            detail = title
            sec = web.find_secrets(r.body[:262144].decode("utf-8", "replace"))
            if sec:
                detail += "; %d secret(s): %s" % (len(sec), ", ".join(sorted({s[2] for s in sec}))[:80])
            self.rows.append({"url": url, "kind": check.replace("content-", ""), "status": r.status, "detail": detail, "host": base.host,
                              "size": len(r.body), "secrets": [{"type": s[2], "value": s[3]} for s in sec[:10]]})
            listed = []
            if LISTING_RX.search(r.body[:65536]) or check == "content-listing":
                for ref in ATTR_RX.findall(r.body[:1 << 20]):
                    name = html.unescape(ref.decode("utf-8", "replace")).rstrip("/").split("/")[-1].split("?")[0]
                    why = sensitive.classify(name) if name and not ref.startswith((b"?", b"#")) else None
                    if why:
                        listed.append("%s (%s)" % (name, why))
                listed = list(dict.fromkeys(listed))
                if check != "content-listing":
                    self.rows[-1]["detail"] += "; directory listing"
                if listed:
                    self.rows[-1]["detail"] += "; %d sensitive file(s)" % len(listed)
                    self.rows[-1]["sensitive_files"] = listed[:50]
                    detail += "; lists %s" % ", ".join(listed[:8])
                    sev = "high"
            if sev == "info" and check not in ("content-wp-users",):
                continue
            if sec and sev in ("medium", "low"):
                sev = "high"
            self.findings.append(core.Finding(
                base.host, base.port, check, "%s: %s" % (title, url), sev,
                "%s answers %d with %d bytes that match the expected content%s%s." % (url, r.status, len(r.body),
                                                                                   "; it lists %s" % ", ".join(listed[:10]) if listed else "",
                                                                                   "; it contains %s" % ", ".join("%s %s" % (s[2], s[3]) for s in sec[:5]) if sec else ""),
                {"url": url, "status": r.status, "size": len(r.body), "secrets": [{"type": s[2], "value": s[3]} for s in sec[:10]],
                 "sensitive_files": listed[:50]},
                remediation_for(check)))

    def judge(self):
        b = self.base
        for ep, srcs in sorted(self.endpoints.items()):
            self.rows.append({"url": ep, "kind": "endpoint", "status": "", "detail": "from %s" % (web.parse_url(sorted(srcs)[0]).path.split("?")[0][-60:]), "host": b.host})
        for f in self.forms:
            self.rows.append({"url": f["action"] or f["page"], "kind": "form", "status": "", "detail": "%s form on %s" % (f["method"], f["page"]), "host": b.host})
        by = {}
        for s in self.secrets:
            by.setdefault((s["id"], s["value"]), s)
        for (sid, val), s in by.items():
            sev = s["severity"] if s["severity"] in ("critical", "high") else "medium"
            if sid in ("jwt", "google-api-key"):
                sev = "low" if sid == "google-api-key" else "medium"
            self.findings.append(core.Finding(
                b.host, b.port, "content-js-secret", "%s in %s" % (s["type"], s["file"].rsplit("/", 1)[-1][:60]), sev,
                "%s contains a %s (%s). Context: %s" % (s["file"], s["type"], s["value"], s["context"]),
                {"file": s["file"], "type": s["type"], "value": s["value"], "context": s["context"]},
                "Remove secrets from client-side code: anything shipped to the browser is public. Revoke and rotate the key; keep "
                "server-side keys on the server and restrict browser keys (e.g. Google API keys) by referrer and API."))
        if self.maps:
            self.findings.append(core.Finding(
                b.host, b.port, "content-sourcemap", "%d JavaScript source map(s) downloadable" % len(self.maps), "low",
                "Source maps give the original, commented source code of the front end: %s." % ", ".join(m["map"] for m in self.maps[:5]),
                {"maps": self.maps[:20]}, "Do not deploy .map files to production (or restrict them to internal networks)."))
        if self.internal:
            self.findings.append(core.Finding(
                b.host, b.port, "content-internal-hosts", "%d internal host name(s) / address(es) in client-side code" % len(self.internal), "low",
                "%s." % "; ".join("%s (in %s)" % (h, sorted(s)[0].rsplit("/", 1)[-1][:40]) for h, s in list(self.internal.items())[:15]),
                {"hosts": {h: sorted(s)[:5] for h, s in self.internal.items()}},
                "Keep internal names out of public code; they map the internal network for attackers."))
        if self.buckets:
            self.findings.append(core.Finding(
                b.host, b.port, "content-buckets", "%d cloud storage reference(s) in pages / scripts" % len(self.buckets), "info",
                ", ".join(sorted(self.buckets)[:20]) + ". Check them with CloudBucketHunt --names.", {"buckets": sorted(self.buckets)}, ""))
        if self.comments:
            self.findings.append(core.Finding(
                b.host, b.port, "content-comments", "%d HTML comment(s) mention credentials or internals" % len(self.comments), "low",
                "; ".join("%s: %s" % (c["page"].rsplit("/", 1)[-1] or "/", c["comment"][:100]) for c in self.comments[:6]),
                {"comments": self.comments[:30]}, "Strip developer comments from production HTML."))
        api = [e for e in self.endpoints if API_HINT.search(e)]
        self.findings.append(core.Finding(
            b.host, b.port, "content-summary", "%s: %d page(s), %d script(s), %d endpoint(s) (%d API-like), %d form(s)" % (
                b.origin, len(self.pages), len(self.scripts), len(self.endpoints), len(api), len(self.forms)), "info",
            "API-like endpoints: %s." % (", ".join(sorted(api)[:40]) or "none"), {"endpoints": sorted(self.endpoints)[:500], "scripts": sorted(self.scripts)[:200]},
            "Feed the endpoints to APIAuthz (--endpoints) for authorisation tests."))


def remediation_for(check: str) -> str:
    return {
        "content-git": "Block /.git (and other VCS folders) on the web server and deploy without them; treat everything in the repository "
                       "history — credentials included — as leaked.",
        "content-svn": "Block /.svn on the web server and deploy without it; rotate secrets in the working copy.",
        "content-hg": "Block /.hg on the web server and deploy without it.",
        "content-env": "Remove the .env file from the web root, deny dot-files on the server and rotate every secret it holds.",
        "content-backup": "Remove backups and archives from the web root; rotate secrets they contain.",
        "content-backup-variant": "Remove editor / backup copies from the web root: they are served as source code.",
        "content-dump": "Remove the dump from the web root immediately; treat its data as breached.",
        "content-config": "Move configuration out of the web root or deny it in the server configuration; rotate secrets in it.",
        "content-key": "Remove the key from the web root and revoke / rotate it now.",
        "content-actuator": "Expose only health / info actuator endpoints, behind authentication (management.endpoints.web.exposure.include).",
        "content-debug": "Disable debug, profiler and trace endpoints in production.",
        "content-phpinfo": "Delete phpinfo() pages.",
        "content-server-status": "Restrict server-status / server-info to localhost or admin networks.",
        "content-listing": "Disable directory listing (Options -Indexes / autoindex off) and remove files that should not be public.",
        "content-htpasswd": "Deny access to .ht* files; change the passwords in it.",
        "content-history": "Remove the file from the web root; rotate any credential typed in it.",
        "content-log": "Move logs out of the web root.",
        "content-metrics": "Restrict the metrics endpoint to the monitoring network.",
        "content-admin": "Restrict administration interfaces to admin networks / VPN and require strong authentication.",
        "content-wp-users": "Restrict the REST users endpoint to authenticated users.",
        "content-wp-xmlrpc": "Disable XML-RPC unless needed (it allows password guessing in bulk and pingback SSRF).",
        "content-crossdomain": "Restrict the policy to trusted domains or remove it.",
    }.get(check, "Remove the file from the web root or restrict access to it.")


def scan(base: web.URL, args):
    s = Site(base, args)
    if not args.no_crawl:
        s.crawl()
        s.analyse_scripts()
    if not args.no_discovery:
        s.discover()
    s.judge()
    return s


async def run(args) -> int:
    web.setup(args)
    bases = web.load_urls(args)
    if not bases:
        raise core.TargetError("no URLs given")
    args.words = [w for f in (args.wordlist or []) for w in core.read_lines(f) if w.strip() and not w.startswith("#")]
    args.seed_urls = [u.strip() for f in (args.urls or []) for u in core.read_lines(f) if u.strip().startswith("http")]
    report = core.Report("contenthunter", __version__, targets=len(bases))
    sites = await core.run_all(bases, lambda b: scan(b, args), max(1, args.sites), 0, not args.quiet, "sites")
    eps = []
    for s in sites:
        if s is None:
            continue
        report.results += s.rows
        report.findings += s.findings
        eps += ["%s%s" % (s.base.origin, e) if e.startswith("/") else e for e in s.endpoints]
    if args.endpoints_out:
        with open(args.endpoints_out, "w", encoding="utf-8") as fh:
            fh.write("\n".join(dict.fromkeys(eps)) + "\n")
        core.info("wrote %s (%d endpoints)" % (args.endpoints_out, len(eps)), args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("contenthunter", "Web content discovery and client-side analysis: same-site crawl, JavaScript endpoints / secrets / "
                         "internal hosts / source maps, %d high-value files with soft-404 calibration (VCS folders, .env, backups, dumps, "
                         "configs, debug and status pages, actuator, API docs, listings), backup variants of found pages." % len(EXPOSURES),
                         __version__, epilog="examples:\n  contenthunter https://www.example.com -o content.json --endpoints-out endpoints.txt\n"
                                             "  contenthunter --from subdomainhunt.json --no-crawl\n"
                                             "  contenthunter https://app.example.com -H 'Cookie: session=...' --urls urls.txt -w words.txt")
    web.add_web_args(p)
    g = p.add_argument_group("crawl")
    g.add_argument("--depth", type=int, default=3, help="link depth (default 3)")
    g.add_argument("--max-pages", type=int, default=300, help="pages per site (default 300)")
    g.add_argument("--max-scripts", type=int, default=200, help="scripts analysed per site (default 200)")
    g.add_argument("--max-size", type=int, default=8 << 20, help="bytes read per response (default 8 MiB)")
    g.add_argument("--same-host", action="store_true", help="stay on the exact host (default: the site and its subdomains)")
    g.add_argument("--urls", action="append", metavar="FILE", help="extra start URLs (e.g. URLHarvest --urls-out)")
    g.add_argument("--no-crawl", action="store_true", help="skip crawling and JavaScript analysis")
    g.add_argument("--weak-secrets", action="store_true", help="also report generic 'password = ...' assignments in scripts")
    g.add_argument("--ips", action="store_true", help="also report private IP addresses found in scripts")
    g = p.add_argument_group("discovery")
    g.add_argument("--no-discovery", action="store_true", help="skip the high-value file checks")
    g.add_argument("-w", "--wordlist", action="append", metavar="FILE", help="extra paths to try (repeatable)")
    g.add_argument("--root-only", action="store_true", help="try the files at the site root only, not under the given path")
    g.add_argument("--max-backup-files", type=int, default=40, help="found pages whose backup copies are tried (default 40)")
    g.add_argument("--sites", type=int, default=4, help="sites scanned in parallel (default 4)")
    g.add_argument("--endpoints-out", metavar="FILE", help="write the endpoints found, one URL per line (for APIAuthz)")
    p.set_defaults(timeout=10.0, concurrency=16)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
