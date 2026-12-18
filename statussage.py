"""Small operator-only HTTPS uptime monitor."""
import argparse
import concurrent.futures
import html
import http.client
import ipaddress
import json
import re
import socket
import sqlite3
import ssl
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

SCHEMA = """CREATE TABLE IF NOT EXISTS checks (
    url TEXT NOT NULL, checked_at INTEGER NOT NULL, status INTEGER,
    milliseconds INTEGER NOT NULL, outcome TEXT NOT NULL
)"""
TLS = ssl.create_default_context()


def read_targets(path):
    with open(path, encoding="utf-8") as f:
        config = json.load(f)
    urls = config.get("targets")
    if not isinstance(urls, list) or not 1 <= len(urls) <= 12:
        raise ValueError("Configure 1 to 12 distinct HTTPS targets.")
    result = {}
    for url in urls:
        if not isinstance(url, str) or len(url) > 512 or not url.isascii() or any(
            ord(c) <= 32 or ord(c) == 127 or c in "\\" for c in url
        ):
            raise ValueError("Invalid target URL.")
        parts = urlsplit(url)
        host = parts.hostname or ""
        if (parts.scheme != "https" or host != parts.netloc or not re.fullmatch(
            r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}", host
        ) or "?" in url or "#" in url):
            raise ValueError("Targets must use a public DNS hostname and HTTPS, without credentials, ports, queries, or fragments.")
        result[url] = (host, parts.path or "/")
    if len(result) != len(urls):
        raise ValueError("Configure distinct targets.")
    return result


def public_addresses(host):
    answers = socket.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    if not answers:
        raise ValueError("No DNS answers.")
    addresses = []
    for family, kind, proto, _, sockaddr in answers:
        ip = ipaddress.ip_address(sockaddr[0])
        if (family != socket.AF_INET or not ip.is_global
                or ip.is_multicast or ip.is_reserved or ip.is_loopback
                or getattr(ip, "ipv4_mapped", None) is not None
                or getattr(ip, "scope_id", None) is not None):
            raise ValueError("DNS returned a non-public address.")
        addresses.append((family, kind, proto, sockaddr))
    return addresses


class PinnedHTTPS(http.client.HTTPSConnection):
    def connect(self):
        family, kind, proto, address = public_addresses(self.host)[0]
        with closing(socket.socket(family, kind, proto)) as raw:
            raw.settimeout(self.timeout)
            raw.connect(address)
            self.sock = TLS.wrap_socket(raw, server_hostname=self.host)


def check(host, path):
    start = time.monotonic()
    status = None
    outcome = "connection error"
    try:
        with closing(PinnedHTTPS(host, timeout=5, context=TLS)) as conn:
            conn.request("HEAD", path, headers={"User-Agent": "StatusSage-SelfHost/1.0"})
            with closing(conn.getresponse()) as response:
                status = response.status
                outcome = "up" if 200 <= status < 300 else (
                    "redirect not followed" if 300 <= status < 400 else "non-success response"
                )
    except ValueError:
        outcome = "target rejected"
    except (OSError, http.client.HTTPException):
        pass
    return status, round((time.monotonic() - start) * 1000), outcome


def run_checks(database, targets):
    def record(entry):
        url, (host, path) = entry
        return (url, int(time.time()), *check(host, path))
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(record, targets.items()))
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(SCHEMA)
        db.executemany("INSERT INTO checks VALUES (?,?,?,?,?)", results)
        db.execute("DELETE FROM checks WHERE checked_at < ?", (int(time.time()) - 30 * 86400,))
    return results


def dashboard(database, port):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.headers.get("Host") != f"127.0.0.1:{port}" or self.path != "/":
                self.send_error(404)
                return
            with closing(sqlite3.connect(database)) as db:
                db.execute(SCHEMA)
                history = db.execute("""SELECT url, checked_at, status, milliseconds, outcome
                    FROM checks ORDER BY checked_at DESC, rowid DESC LIMIT 200""").fetchall()
            rows = "".join("<tr>" + "".join(f"<td>{html.escape(str(v))}</td>" for v in (
                url, time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(ts)),
                status if status is not None else "n/a", ms, outcome
            )) + "</tr>" for url, ts, status, ms, outcome in history)
            body = ("""<!doctype html><html lang="en"><meta charset="utf-8">
              <title>Status Sage</title><h1>Status Sage</h1><p>Recent HTTPS checks (up to 200)</p>
              <table><thead><tr><th>Target</th><th>Time</th><th>HTTP</th><th>ms</th><th>Outcome</th>
              </tr></thead><tbody>""" + rows + "</tbody></table></html>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
    with HTTPServer(("127.0.0.1", port), Handler) as server:
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", default="statussage.sqlite")
    commands = parser.add_subparsers(dest="command", required=True)
    runner = commands.add_parser("check")
    runner.add_argument("--config", default="targets.json")
    viewer = commands.add_parser("serve")
    viewer.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    if args.command == "check":
        for url, _, status, ms, outcome in run_checks(args.database, read_targets(args.config)):
            print(f"{url}: {outcome} (HTTP {status}, {ms} ms)")
    else:
        dashboard(args.database, args.port)
