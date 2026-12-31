#!/usr/bin/env python3
"""reptans: which crawlers and AI bots read a website, which pages, and which of them are fake.

Reads the access logs of nginx, Apache, Caddy, Traefik and Cloudflare. Standard library only.
Built on ngxtop, Copyright (c) 2014 Binh Le, MIT.
"""
import argparse
import gzip
import html
import io
import ipaddress
import itertools
import json
import os
import re
import shutil
import sqlite3
import sys
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from functools import lru_cache

__version__ = "0.1.0"
DEFAULT_LOGS = ("/var/log/nginx/access.log", "/var/log/apache2/access.log", "/var/log/caddy/access.log")
DEFAULT_RANGES = os.path.join(os.path.expanduser("~"), ".cache", "reptans", "ranges.json")
OTHERS = "visitors and others"
KEYS = ("bot", "company", "purpose", "path", "ip", "status", "host", "day", "agent")
LIVE_ROWS = 500_000  # --live forgets older requests, so that it can run for weeks

# The address lists the companies publish themselves.
RANGES = {
    "gptbot": "https://openai.com/gptbot.json",
    "searchbot": "https://openai.com/searchbot.json",
    "chatgpt-user": "https://openai.com/chatgpt-user.json",
    "claude": "https://claude.com/crawling/bots.json",
    "perplexitybot": "https://www.perplexity.com/perplexitybot.json",
    "perplexity-user": "https://www.perplexity.com/perplexity-user.json",
    "google": "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
    "bingbot": "https://www.bing.com/toolbox/bingbot.json",
}
# Name in the user agent, company, purpose, address list. The first match wins.
BOTS = (
    ("ChatGPT-User", "OpenAI", "live answer", "chatgpt-user"),
    ("OAI-SearchBot", "OpenAI", "AI search", "searchbot"),
    ("GPTBot", "OpenAI", "training", "gptbot"),
    ("Claude-User", "Anthropic", "live answer", "claude"),
    ("Claude-SearchBot", "Anthropic", "AI search", "claude"),
    ("ClaudeBot", "Anthropic", "training", "claude"),
    ("Perplexity-User", "Perplexity", "live answer", "perplexity-user"),
    ("PerplexityBot", "Perplexity", "AI search", "perplexitybot"),
    ("MistralAI-User", "Mistral", "live answer", None),
    ("DuckAssistBot", "DuckDuckGo", "live answer", None),
    ("Meta-ExternalFetcher", "Meta", "live answer", None),
    ("Meta-ExternalAgent", "Meta", "training", None),
    ("CCBot", "Common Crawl", "training", None),
    ("Bytespider", "ByteDance", "training", None),
    ("Amazonbot", "Amazon", "training", None),
    ("GoogleOther", "Google", "other", "google"),
    ("Googlebot", "Google", "search engine", "google"),
    ("bingbot", "Microsoft", "search engine", "bingbot"),
    ("Applebot", "Apple", "search engine", None),
    ("DuckDuckBot", "DuckDuckGo", "search engine", None),
    ("YandexBot", "Yandex", "search engine", None),
    ("Baiduspider", "Baidu", "search engine", None),
    ("PetalBot", "Huawei", "search engine", None),
    ("AhrefsBot", "Ahrefs", "SEO tool", None),
    ("SemrushBot", "Semrush", "SEO tool", None),
    ("MJ12bot", "Majestic", "SEO tool", None),
    ("DotBot", "Moz", "SEO tool", None),
)
BOT_NAMES = re.compile("|".join(re.escape(b[0]) for b in BOTS), re.I | re.A)
# Behind Cloudflare the log often holds the address of Cloudflare, not of the bot. That proves nothing.
CLOUDFLARE = [ipaddress.ip_network(n) for n in """
173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20
188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32""".split()]


# ---------------------------------------------------------------- reading lines

QUOTED = r'(?:[^"\\]|\\.)*'  # no two ways to read a backslash, so a hostile line cannot stall the program
COMBINED = re.compile(rf'(\S+) \S+ [^\[]*\[([^\]]+)\] "({QUOTED})" (\d{{3}}) (\S+)(?: "({QUOTED})" "({QUOTED})"|\s*$)')
REQUEST = re.compile(r"([A-Za-z]{2,20}) (.+?)(?: HTTP/[\d.]+)?$", re.S)
NGINX_TIME = re.compile(r"(\d+)/(\w{3})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)$")
ISO_TIME = re.compile(r"(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,]\d+)?\s*(?:Z|([+-])(\d\d):?(\d\d))?$")
MONTHS = {m: i for i, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def unescape(text):
    r"""nginx and Apache write quotes as \" and raw bytes as \xNN."""
    if "\\" not in text:
        return text
    text = re.sub(r"(?:\\x[0-9A-Fa-f]{2})+", lambda m: bytes.fromhex(m[0].replace("\\x", "")).decode("utf-8", "replace"), text)
    return re.sub(r'\\(["\\])', r"\1", text)


@lru_cache(maxsize=4096)
def seconds(value):
    """Time in any of the known spellings as seconds since 1970."""
    try:
        number = float(value)
    except ValueError:
        number = None
    if number is not None:
        if not 0 <= number < 1e20:  # also catches nan and inf
            raise ValueError("unknown time")
        while number > 1e11:  # milliseconds, microseconds, nanoseconds
            number /= 1000
        return number
    m = NGINX_TIME.match(value)
    if m:
        day, month, year, *clock = int(m[1]), MONTHS[m[2]], int(m[3]), int(m[4]), int(m[5]), int(m[6])
    else:
        m = ISO_TIME.match(value)
        if not m:
            raise ValueError("unknown time")
        year, month, day, *clock = (int(m[i]) for i in range(1, 7))
    offset = timedelta(hours=int(m[8] or 0), minutes=int(m[9] or 0)) * (-1 if m[7] == "-" else 1)
    return datetime(year, month, day, *clock, tzinfo=timezone(offset)).timestamp()


def split_request(text):
    m = REQUEST.match(text)
    return (m[1], m[2]) if m else ("", text)


def parse_combined(line):
    m = COMBINED.match(line)
    ip, when, request, status, size, referer, agent = m.groups()
    method, path = split_request(unescape(request))
    return ip, seconds(when), method, path, int(status), size, unescape(referer or ""), unescape(agent or ""), ""


def from_fields(f):
    """One record from named fields: nginx variables, or the names Traefik and Cloudflare use."""
    def get(*names):
        value = next((f[n] for n in names if f.get(n) not in (None, "")), "")
        return value.encode("utf-8", "replace").decode("utf-8") if isinstance(value, str) else value
    method, path = split_request(str(get("request")))
    return (str(get("remote_addr", "ClientHost", "ClientIP")),
            seconds(str(get("time_iso8601", "time_local", "msec", "ts", "StartUTC", "EdgeStartTimestamp", "time", "timestamp"))),
            method or str(get("request_method", "RequestMethod", "ClientRequestMethod")),
            path or str(get("request_uri", "uri", "RequestPath", "ClientRequestURI")),
            int(get("status", "DownstreamStatus", "EdgeResponseStatus")),
            get("body_bytes_sent", "bytes_sent", "size", "DownstreamContentSize", "EdgeResponseBytes"),
            str(get("http_referer", "request_Referer", "ClientRequestReferer")),
            str(get("http_user_agent", "request_User-Agent", "ClientRequestUserAgent")),
            str(get("host", "http_host", "RequestHost", "ClientRequestHost")))


def parse_json(line):
    f = json.loads(line[line.index("{"):])
    r = f.get("request")
    if isinstance(r, dict):  # Caddy
        def header(name):
            value = (r.get("headers") or {}).get(name) or ""
            return value[0] if isinstance(value, list) else value
        f.update(request="", remote_addr=r.get("remote_ip") or r.get("client_ip"), request_method=r.get("method"),
                 request_uri=r.get("uri"), host=r.get("host"), http_user_agent=header("User-Agent"), http_referer=header("Referer"))
    return from_fields(f)


def parser_for(log_format):
    """A nginx log_format string becomes a function that reads its lines."""
    parts = re.split(r"\$\{?(\w+)\}?", log_format)
    pattern, seen = re.escape(parts[0]), set()
    if len(parts) < 3:
        raise ValueError("--format is auto, combined, common, json or an nginx log_format string")
    for name, literal in zip(parts[1::2], parts[2::2]):
        if name == "time_local":
            value = r"\d+/\w+/\d+:\d+:\d+:\d+ [+-]\d{4}"
        elif literal.startswith('"'):
            value = QUOTED
        elif name == "request" and literal == " ":
            value = r"\S+ \S+ \S+"
        else:
            value = f"(?:(?!{re.escape(literal)}).)*" if literal else ".*"
        pattern += (f"({value})" if name in seen else f"(?P<{name}>{value})") + re.escape(literal)
        seen.add(name)
    regex = re.compile(pattern)
    return lambda line: from_fields({k: "" if v == "-" else unescape(v) for k, v in regex.match(line).groupdict().items()})


def detect(sample):
    """The reader that understands most of the first lines."""
    def score(parse):
        return sum(read_line(parse, line) is not None for line in sample)
    return max((parse_combined, parse_json), key=score)


def read_line(parse, line):
    try:
        return parse(line)
    except (ValueError, AttributeError, KeyError, TypeError, OverflowError, RecursionError):
        return None


# ---------------------------------------------------------------- who is it, and is it real

class Checker:
    def __init__(self, path):
        self.known, self.cache, self.behind_proxy = {}, {}, 0
        try:
            with open(path, encoding="utf-8") as f:
                self.known = {k: [ipaddress.ip_network(n) for n in v] for k, v in json.load(f).items()}
        except FileNotFoundError:
            print('Nothing to compare the addresses with yet. Run "reptans update" once.', file=sys.stderr)
        except (OSError, ValueError, AttributeError, TypeError) as e:
            print(f'The address lists in {path} cannot be read ({e}). Run "reptans update".', file=sys.stderr)

    def __call__(self, key, ip):
        if (key, ip) not in self.cache:
            self.cache[key, ip] = self.look_up(key, ip)
        result = self.cache[key, ip]
        self.behind_proxy += result == "proxy"
        return "unknown" if result == "proxy" else result

    def look_up(self, key, ip):
        if not self.known.get(key):
            return "unknown"
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return "unknown"
        if any(address in n for n in self.known[key]):
            return "yes"
        return "proxy" if address.is_private or any(address in n for n in CLOUDFLARE) else "fake"


def update(path):
    try:
        with open(path, encoding="utf-8") as f:
            lists = json.load(f)
    except (OSError, ValueError):
        lists = {}
    failed = 0
    for key, url in RANGES.items():
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "reptans"})
            with urllib.request.urlopen(request, timeout=20) as answer:
                found = [p.get("ipv4Prefix") or p.get("ipv6Prefix") for p in json.load(answer)["prefixes"]]
            lists[key] = [str(ipaddress.ip_network(n)) for n in found]
            print(f"{key}: {len(found)} address ranges")
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            failed += 1
            print(f"{key}: download failed, the old list stays ({e})", file=sys.stderr)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path + ".new", "w", encoding="utf-8") as f:
        json.dump(lists, f, indent=1)
    os.replace(path + ".new", path)
    return 1 if failed == len(RANGES) else 0


# ---------------------------------------------------------------- the table of requests

class Log:
    COLUMNS = ("ip TEXT, time REAL, day TEXT, method TEXT, path TEXT, status INTEGER, bytes INTEGER, referer TEXT, "
               "agent TEXT, host TEXT, bot TEXT, company TEXT, purpose TEXT, check_ TEXT")

    def __init__(self, checker):
        self.check, self.lines, self.unread, self.first_unread, self.guarded = checker, 0, 0, None, False
        self.db = sqlite3.connect(":memory:")
        self.db.execute(f"CREATE TABLE log ({self.COLUMNS})")
        self.db.set_authorizer(self.allow)

    def allow(self, action, a, b, *_):
        """While the user's --where runs: read the table log, call functions, nothing else."""
        if not self.guarded or action == sqlite3.SQLITE_SELECT:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ and a == "log" or action == sqlite3.SQLITE_FUNCTION and b != "load_extension":
            return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    def add(self, parse, lines):
        rows = filter(None, (self.row(parse, line.rstrip("\r\n")) for line in lines if line.strip()))
        while True:
            batch = list(itertools.islice(rows, 5000))
            if not batch:
                return
            self.db.executemany("INSERT INTO log VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)

    def row(self, parse, line):
        self.lines += 1
        record = read_line(parse, line)
        if record is None or not 0 <= record[4] <= 999:
            self.unread += 1
            self.first_unread = self.first_unread or line
            return None
        ip, when, method, path, status, size, referer, agent, host = record
        found = BOT_NAMES.search(agent)
        # The order of BOTS decides when a user agent holds two names.
        bot, company, purpose, key = next(b for b in BOTS if b[0].lower() in agent.lower()) if found else ("", "", "", None)
        size = min(int(size), 2**62) if re.fullmatch(r"[0-9]{1,30}", str(size)) else 0
        return (ip, when, day_of(int(when // 86400)), method, path.split("?", 1)[0], status, size, "" if referer == "-" else referer,
                "" if agent == "-" else agent, host, bot, company, purpose, self.check(key, ip) if bot else "unknown")

    def select(self, sql, values):
        self.guarded = True
        try:
            return self.db.execute(sql, values).fetchall()
        finally:
            self.guarded = False

    def report(self, by, a):
        """Rows for the table, and the first and last time in them."""
        where, values = [], []
        if not a.all:
            where.append("bot <> ''")
        if a.bot:
            where.append("(lower(bot) = ? OR lower(company) = ?)")
            values += [a.bot.lower()] * 2
        if a.since:
            where.append("time >= ?")
            values.append(time.time() - a.since)
        if a.where:
            where.append(f"({a.where}\n)")
        condition = " AND ".join(where) or "1"
        key = f"CASE {by} WHEN '' THEN '{OTHERS}' ELSE {by} END" if by in ("bot", "company", "purpose") else by
        order = "1" if by == "day" else "2 DESC, 1"
        rows = self.select(f"""SELECT {key}, count(*), sum(check_ = 'yes'), sum(check_ = 'fake'), sum(check_ = 'unknown'),
            sum(status >= 400), count(DISTINCT path), max(time), max(company), max(purpose)
            FROM log WHERE {condition} GROUP BY 1 ORDER BY {order} LIMIT ?""", values + [a.top])
        first, last = self.select(f"SELECT min(time), max(time) FROM log WHERE {condition}", values)[0]
        names = ("key", "hits", "yes", "fake", "unknown", "errors", "pages", "last", "company", "purpose")
        rows = [dict(zip(names if by == "bot" else names[:8], r)) for r in rows]
        for r in rows:
            r["last"] = iso(r["last"])
        return rows, iso(first), iso(last)


@lru_cache(maxsize=4096)
def day_of(number):
    return (datetime(1970, 1, 1) + timedelta(days=number)).strftime("%Y-%m-%d")


def iso(when):
    return None if when is None else (datetime(1970, 1, 1) + timedelta(seconds=int(when))).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------- showing it

def printable(value):
    """Visitors write their own user agent and path. They must not be able to steer the terminal."""
    return "".join(c if c.isprintable() else "\N{REPLACEMENT CHARACTER}" for c in str(value))


def headline(log, first, last):
    text = f"{log.lines:,} line{'s' * (log.lines != 1)} read"
    if first:
        text += f", {first[:16].replace('T', ' ')} to {last[:16].replace('T', ' ')} UTC"
    return text + (f", {log.unread:,} could not be read" if log.unread else "")


def table(rows, by, width, colour):
    if not rows:
        return "No matching requests."
    columns = [("name", "key"), ("company", "company"), ("purpose", "purpose")][:3 if by == "bot" else 1]
    columns += [("hits", "hits"), ("real", "yes"), ("fake", "fake"), ("?", "unknown"), ("errors", "errors"), ("pages", "pages"), ("last seen", "last")]
    def cell_text(row, key):
        if key == "last":
            return row[key][:16].replace("T", " ")
        return f"{row[key]:,}" if isinstance(row[key], int) and key != "key" else printable(row[key])

    grid = [[cell_text(r, key) for _, key in columns] for r in rows]
    widths = [max(len(head), *(len(line[i]) for line in grid)) for i, (head, _) in enumerate(columns)]
    # Too narrow: first the names get shorter, then columns on the right go, never the numbers in the middle of a digit.
    spare = width - sum(widths) - 2 * (len(widths) - 1)
    widths[0] = max(min(16, widths[0]), widths[0] + min(0, spare))
    while len(widths) > 2 and sum(widths) + 2 * (len(widths) - 1) > width:
        drop = 1 if columns[1][0] in ("company", "purpose") else len(widths) - 1
        for line in [widths, columns, *grid]:
            del line[drop]
    lines = []
    for number, cells in enumerate([[head for head, _ in columns]] + grid):
        parts = []
        for (head, key), cell, w in zip(columns, cells, widths):
            cell = cell if len(cell) <= w else cell[:w - 1] + "…"
            cell = cell.ljust(w) if key in ("key", "company", "purpose", "last") else cell.rjust(w)
            if colour and (number == 0 or key == "fake" and cell.strip() != "0"):
                cell = f"\x1b[{'1' if number == 0 else '31'}m{cell}\x1b[0m"
            parts.append(cell)
        lines.append("  ".join(parts).rstrip())
    return "\n".join(lines)


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Who crawls</title><style>
:root{color-scheme:light dark;--line:#8883;--bar:#2a78d633;--soft:#666;--fake:#c62828}
@media(prefers-color-scheme:dark){:root{--soft:#999;--fake:#ff7b72}}
body{font:15px/1.5 system-ui,sans-serif;max-width:62rem;margin:2.5rem auto;padding:0 1rem}
h1{font-size:1.5rem;margin:0}h2{font-size:1.1rem;margin:2.5rem 0 .5rem}p{color:var(--soft);margin:.2rem 0}
div{overflow-x:auto}table{border-collapse:collapse;width:100%%;font-variant-numeric:tabular-nums}
th,td{padding:.4rem .7rem;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap}
th{font-weight:600;color:var(--soft)}.n{text-align:right}.fake{color:var(--fake);font-weight:600}.name{overflow-wrap:anywhere;white-space:normal}
</style></head><body><h1>Who crawls this website</h1><p>%s</p>
<h2>Bots</h2><div>%s</div><h2>Pages bots read most</h2><div>%s</div>
<p style="margin-top:2.5rem">Real: the address is on the list the company publishes. Fake: it is not. ?: it cannot be checked.</p></body></html>
"""


def html_table(rows, columns):
    top = max((r["hits"] for r in rows), default=1)
    out = "<table><tr>" + "".join(f'<th{" class=n" if n else ""}>{h}</th>' for h, _, n in columns) + "</tr>"
    for r in rows:
        out += "<tr>"
        for _, key, number in columns:
            text = html.escape(f"{r[key]:,}" if number else printable(r[key]))
            if key == "key":
                share = 100 * r["hits"] / top
                out += f'<td class=name style="background:linear-gradient(90deg,var(--bar) {share:.1f}%,transparent 0)">{text}</td>'
            elif key == "last":
                out += f"<td>{text[:16].replace('T', ' ')}</td>"
            else:
                out += f'<td class="{"n" if number else ""}{" fake" if key == "fake" and r[key] else ""}">{text}</td>'
        out += "</tr>"
    return out + "</table>" if rows else "<p>None.</p>"


def write_html(path, log, a):
    bots, first, last = log.report("bot", a)
    pages, _, _ = log.report("path", argparse.Namespace(**{**vars(a), "top": 20, "all": False}))
    numbers = [("Hits", "hits", 1), ("Real", "yes", 1), ("Fake", "fake", 1), ("?", "unknown", 1), ("Errors", "errors", 1)]
    page = PAGE % (html.escape(headline(log, first, last)),
                   html_table(bots, [("Name", "key", 0), ("Company", "company", 0), ("Purpose", "purpose", 0), *numbers, ("Pages", "pages", 1), ("Last seen", "last", 0)]),
                   html_table(pages, [("Page", "key", 0), *numbers, ("Last seen", "last", 0)]))
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)


def show(log, a, live=False):
    rows, first, last = log.report(a.by, a)
    if a.json:
        print(json.dumps({"lines": log.lines, "unread": log.unread, "from": first, "to": last, "rows": rows}, ensure_ascii=False), flush=True)
        return
    colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    text = headline(log, first, last) + "\n\n" + table(rows, a.by, shutil.get_terminal_size((120, 24)).columns, colour)
    print(("\x1b[2J\x1b[H" if live and sys.stdout.isatty() else "") + text, flush=True)


# ---------------------------------------------------------------- the command

def open_log(path):
    if path == "-":
        return io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace", newline="\n")
    opener = gzip.open if path.endswith(".gz") else open
    return opener(path, "rt", encoding="utf-8", errors="replace", newline="\n")


def read_file(log, path, parse):
    with open_log(path) as f:
        if not parse:
            sample = list(itertools.islice((line for line in f if line.strip()), 50))
            parse = detect(sample)
            log.add(parse, sample)
        log.add(parse, f)


def follow(log, path, parse, a):
    """What the file holds now, then every new line. Goes on with the new file after a log rotation."""
    f, rest, drawn, f_id = None, b"", 0.0, None
    try:
        while True:
            data = f.read(1 << 22) if f else b""
            if data:
                *lines, rest = (rest + data).split(b"\n")
                lines = [line.decode("utf-8", "replace") for line in lines]
                parse = parse or (detect(lines[:50]) if any(map(str.strip, lines)) else None)
                log.add(parse, lines)
                log.db.execute("DELETE FROM log WHERE rowid <= (SELECT max(rowid) FROM log) - ?", (LIVE_ROWS,))
            else:
                try:
                    now = os.stat(path)
                    if f is None or f_id != (now.st_dev, now.st_ino) or now.st_size < f.tell():
                        if f:
                            f.close()
                        f, rest, f_id = open(path, "rb"), b"", (now.st_dev, now.st_ino)
                        continue
                except FileNotFoundError:
                    pass  # between two files
            if time.monotonic() - drawn >= 2 and not (data and drawn):
                show(log, a, live=True)
                drawn = time.monotonic()
            if not data:
                time.sleep(0.2)
    except KeyboardInterrupt:
        return 0
    finally:
        if f:
            f.close()


def since(text):
    m = re.fullmatch(r"(\d{1,6})([mhd])", text)
    if not m:
        raise argparse.ArgumentTypeError("write it like 30m, 24h or 7d")
    return int(m[1]) * {"m": 60, "h": 3600, "d": 86400}[m[2]]


def arguments():
    p = argparse.ArgumentParser(prog="reptans", description="Shows which crawlers and AI bots read a website, which pages, and which of them are fake.",
                                epilog='"reptans update" downloads the address lists of OpenAI, Anthropic, Perplexity, Google and Microsoft.')
    p.add_argument("files", nargs="*", metavar="FILE", help='access logs, also .gz, "-" for standard input (default: the log of nginx, Apache or Caddy)')
    p.add_argument("--by", choices=KEYS, default="bot", help="what a row stands for (default: bot)")
    p.add_argument("--bot", metavar="NAME", help="only this bot or company")
    p.add_argument("--all", action="store_true", help="count visitors too")
    p.add_argument("--since", type=since, metavar="T", help="30m, 24h, 7d")
    p.add_argument("--where", metavar="SQL", help="a condition, for example \"status >= 400 and path like '/blog/%%'\"")
    p.add_argument("--top", type=int, default=20, metavar="N", help="number of rows (default: 20)")
    p.add_argument("--format", default="auto", metavar="F", help="auto, combined, common, json or an nginx log_format string")
    p.add_argument("--live", action="store_true", help="keep watching one file")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--html", metavar="PAGE", help="write the report as one HTML page")
    p.add_argument("--ranges", default=DEFAULT_RANGES, metavar="FILE", help="where the address lists are kept")
    p.add_argument("--version", action="version", version=f"reptans {__version__}")
    return p


def run(a):
    if a.files == ["update"]:
        return update(a.ranges)
    files = a.files or [p for p in DEFAULT_LOGS if os.path.exists(p)][:1]
    if not files:
        raise SystemExit("reptans: no log found. Name the file: reptans /path/to/access.log")
    if a.live and (len(files) > 1 or files[0] == "-" or files[0].endswith(".gz")):
        raise SystemExit("reptans: --live watches one plain file")
    parse = {"auto": None, "json": parse_json, "combined": parse_combined, "common": parse_combined}.get(a.format, 0)
    if parse == 0:
        parse = parser_for(a.format)
    log = Log(Checker(a.ranges))
    if a.live:
        open(files[0], "rb").close()  # says at once when the name is wrong
        return follow(log, files[0], parse, a)
    for path in files:
        read_file(log, path, parse)
    if log.lines and log.unread == log.lines:
        print(f"No line could be read. The first one:\n{printable(log.first_unread)[:200]}\nTell reptans the format with --format", file=sys.stderr)
        return 2
    if a.html:
        write_html(a.html, log, a)
    if a.json or not a.html:
        show(log, a)
    if log.check.behind_proxy:
        print("Some bots came through a proxy such as Cloudflare: the log holds the address of the proxy, so they cannot be checked and "
              "count as \"?\". Let the server log the visitor's own address (nginx: real_ip_header).", file=sys.stderr)
    return 0


def main(argv=None):
    try:
        return run(arguments().parse_args(argv))
    except (sqlite3.Error, sqlite3.Warning) as e:
        print(f"reptans: --where: {e}", file=sys.stderr)
        return 2
    except BrokenPipeError:  # reptans | head
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except (OSError, EOFError) as e:
        print(f"reptans: {getattr(e, 'filename', None) or 'log'}: {getattr(e, 'strerror', None) or e}", file=sys.stderr)
        return 1
    except ValueError as e:
        print(f"reptans: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
