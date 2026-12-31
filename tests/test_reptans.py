"""Tests for reptans, no packages needed: python3 tests/test_reptans.py"""
import gzip, json, os, re, subprocess, sys, tempfile, time
from datetime import datetime, timezone, timedelta
W = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reptans.py"); D = tempfile.mkdtemp(); os.chdir(D); R = []
RANGES = {"gptbot": ["20.171.206.0/24"], "claude": ["216.73.216.0/22"], "google": ["66.249.64.0/27", "2001:4860:4801:10::/64"], "chatgpt-user": ["23.98.142.176/28"]}
json.dump(RANGES, open("r.json", "w"))
def run(*a, inp=None, env=None, t=40):
    p = subprocess.run([sys.executable, W, *a], input=inp, capture_output=True, text=True, timeout=t, env={**os.environ, "HOME": D, "COLUMNS": "140", **(env or {})}); return p.returncode, p.stdout, p.stderr
def js(*a, **k):
    c, o, e = run(*a, "--json", "--ranges", "r.json", **k)
    if c: raise AssertionError(f"exit {c}: {e[:300]}")
    return json.loads(o)
def rows(d): return {r["key"]: r for r in d["rows"]}
def test(f):
    try: f(); R.append((f.__name__, None))
    except Exception as e: R.append((f.__name__, f"{type(e).__name__}: {str(e)[:500]}"))
def eq(a, b, what=""):
    if a != b: raise AssertionError(f"{what} got {a!r}, expected {b!r}")
GPT = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)"
CL = "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"
GB = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
FF = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
def line(ip, path, st, ua, h=10, ref="-", d=20): return f'{ip} - - [{d}/Dec/2026:{h:02d}:00:00 +0200] "GET {path} HTTP/1.1" {st} 512 "{ref}" "{ua}"\n'
LOG = [line("20.171.206.9", "/a?x=1", 200, GPT), line("20.171.206.10", "/a?x=2", 200, GPT, 11), line("8.8.8.8", "/b", 404, GPT, 12), line("216.73.216.5", "/a", 200, CL, 13),
       line("66.249.64.3", "/robots.txt", 200, GB, 14), line("2001:4860:4801:10::7", "/c", 500, GB, 15), line("9.9.9.9", "/a", 200, FF, 16), "this is not a log line\n"]
open("access.log", "w").writelines(LOG)
@test
def bots_table_numbers():
    d = js("access.log"); r = rows(d); eq((d["lines"], d["unread"]), (8, 1), "lines, unread"); eq(set(r), {"GPTBot", "ClaudeBot", "Googlebot"}, "keys")
    g = r["GPTBot"]; eq((g["hits"], g["yes"], g["fake"], g["unknown"], g["errors"], g["pages"], g["company"], g["purpose"]), (3, 2, 1, 0, 1, 2, "OpenAI", "training"), "GPTBot")
    eq((r["Googlebot"]["yes"], r["Googlebot"]["errors"]), (2, 1), "Googlebot with IPv6"); eq(g["last"], "2026-12-20T10:00:00Z", "last"); eq((d["from"], d["to"]), ("2026-12-20T08:00:00Z", "2026-12-20T13:00:00Z"), "period"); eq(d["rows"][0]["key"], "GPTBot", "order")
@test
def by_path_and_all():
    eq({k: v["hits"] for k, v in rows(js("access.log", "--by", "path")).items()}, {"/a": 3, "/b": 1, "/robots.txt": 1, "/c": 1}, "path without query"); eq(rows(js("access.log", "--by", "path", "--all"))["/a"]["hits"], 4, "all")
    eq(rows(js("access.log", "--all"))["visitors and others"]["hits"], 1, "visitors"); eq(rows(js("access.log", "--by", "company"))["Google"]["hits"], 2, "company"); eq([r["key"] for r in js("access.log", "--by", "day")["rows"]], ["2026-12-20"], "day")
    eq(rows(js("access.log", "--by", "status"))[404 if 404 in rows(js("access.log", "--by", "status")) else "404"]["hits"], 1, "status")
@test
def bot_filter_where_top():
    eq(list(rows(js("access.log", "--bot", "openai"))), ["GPTBot"], "company name"); eq(list(rows(js("access.log", "--bot", "claudebot"))), ["ClaudeBot"], "bot name"); eq(rows(js("access.log", "--where", "status >= 400"))["GPTBot"]["hits"], 1, "where")
    eq(len(js("access.log", "--by", "path", "--top", "2")["rows"]), 2, "top"); eq(list(rows(js("access.log", "--where", "check_ = 'fake'"))), ["GPTBot"], "fake")
@test
def where_is_harmless():
    for w in ("status = ", "1=1; drop table log", "load_extension('x')", "1=1) union select 1 from (select 1", "ip in (select name from pragma_database_list)"):
        c, o, e = run("access.log", "--json", "--ranges", "r.json", "--where", w)
        if c != 2 or "Traceback" in e or not e.strip(): raise AssertionError(f"{w!r}: exit {c}, stderr {e[:150]!r}, stdout {o[:80]!r}")
@test
def gz_stdin_many_files():
    with gzip.open("access.log.1.gz", "wt") as f: f.writelines(LOG)
    eq(rows(js("access.log", "access.log.1.gz"))["GPTBot"]["hits"], 6, "two files"); eq(rows(js("-", inp="".join(LOG)))["GPTBot"]["hits"], 3, "stdin")
@test
def nginx_json():
    L = [{"time_iso8601": "2026-12-20T10:00:00+02:00", "remote_addr": "20.171.206.9", "request": "GET /a?z=1 HTTP/2.0", "status": "200", "body_bytes_sent": "10", "http_user_agent": GPT, "host": "x.io"}, {"msec": "1797753600.123", "remote_addr": "8.8.8.8", "request_method": "GET", "request_uri": "/b?q", "status": 404, "http_user_agent": GPT}]
    open("n.json", "w").writelines(json.dumps(x) + "\n" for x in L); d = js("n.json"); g = rows(d)["GPTBot"]; eq((g["hits"], g["yes"], g["fake"], g["errors"]), (2, 1, 1, 1)); eq(set(rows(js("n.json", "--by", "path"))), {"/a", "/b"}); eq(d["from"], "2026-12-20T08:00:00Z", "time")
@test
def caddy_traefik_cloudflare():
    caddy = {"level": "info", "ts": 1797753600.5, "msg": "handled request", "request": {"remote_ip": "216.73.216.5", "method": "GET", "host": "x.io", "uri": "/c1?k", "headers": {"User-Agent": [CL]}}, "size": 5, "status": 200}
    open("c.json", "w").write(json.dumps(caddy) + "\n" + "2026/12/20 10:00:00 INFO http.log.access.log2 handled request " + json.dumps({k: v for k, v in caddy.items() if k != "msg"}) + "\n")
    open("t.json", "w").write(json.dumps({"ClientHost": "216.73.216.6", "StartUTC": "2026-12-20T08:00:00.123456789Z", "RequestMethod": "GET", "RequestPath": "/t1", "DownstreamStatus": 200, "DownstreamContentSize": 3, "request_User-Agent": CL, "RequestHost": "x.io"}) + "\n")
    cf = {"ClientIP": "216.73.216.7", "ClientRequestMethod": "GET", "ClientRequestURI": "/f1?a", "EdgeResponseStatus": 403, "EdgeResponseBytes": 9, "ClientRequestUserAgent": CL, "ClientRequestHost": "x.io"}
    open("f.json", "w").writelines(json.dumps({**cf, "EdgeStartTimestamp": t}) + "\n" for t in ("2026-12-20T08:00:00Z", 1797753600, 1797753600123456789))
    eq(rows(js("c.json"))["ClaudeBot"]["yes"], 2, "caddy"); eq(set(rows(js("c.json", "--by", "path"))), {"/c1"}); d = js("t.json"); eq((rows(d)["ClaudeBot"]["hits"], d["from"]), (1, "2026-12-20T08:00:00Z"), "traefik")
    d = js("f.json"); eq((rows(d)["ClaudeBot"]["hits"], rows(d)["ClaudeBot"]["errors"], d["to"]), (3, 3, "2026-12-20T08:00:00Z"), "cloudflare")
@test
def own_log_format():
    F = '$remote_addr | $host | [$time_local] | ${request} | $status | "$http_user_agent" | $remote_addr'
    open("o.log", "w").write(f'20.171.206.9 | shop.io | [20/Dec/2026:10:00:00 +0200] | GET /own?x HTTP/1.1 | 200 | "{GPT}" | 20.171.206.9\n')
    eq(rows(js("o.log", "--format", F, "--by", "host"))["shop.io"]["hits"], 1); eq(list(rows(js("o.log", "--format", F, "--by", "path"))), ["/own"])
@test
def common_format():
    open("m.log", "w").write('1.2.3.4 - - [20/Dec/2026:10:00:00 +0200] "GET /m HTTP/1.0" 200 -\n'); eq(rows(js("m.log", "--all", "--by", "path"))["/m"]["hits"], 1)
@test
def dirty_lines():
    open("d.log", "w").write(line("20.171.206.9", '/q\\"uo\\x22te', 200, GPT) + f'5.5.5.5 - - [20/Dec/2026:10:00:00 +0200] "\\x16\\x03\\x01" 400 150 "-" "-"\n' + line("20.171.206.9", "/ok", 200, GPT, ref='http://a/\\"b'))
    d = js("d.log", "--all"); eq((d["lines"], d["unread"]), (3, 0), "lines"); eq(rows(d)["GPTBot"]["hits"], 2)
    open("cut.log", "w").write(line("20.171.206.9", "/a", 200, GPT) + line("20.171.206.9", "/a", 200, GPT)[:-3]); eq(js("cut.log")["unread"], 1, "a line that was cut off")
@test
def since():
    n = datetime.now(timezone.utc); f = lambda x: x.strftime("%d/%b/%Y:%H:%M:%S +0000")
    open("s.log", "w").write("".join(f'20.171.206.9 - - [{f(n - timedelta(hours=h))}] "GET /h{h} HTTP/1.1" 200 1 "-" "{GPT}"\n' for h in (0, 5, 30, 200)))
    eq([rows(js("s.log", "--since", s))["GPTBot"]["hits"] for s in ("30m", "24h", "7d")], [1, 2, 3])
@test
def clear_errors():
    open("bad.log", "w").write("hello\nworld\n"); c, o, e = run("bad.log"); eq(c, 2, "unreadable"); assert "hello" in e and "Tell reptans the format with --format" in e, e[:200]
    c, o, e = run("nothere.log"); eq(c, 1, "missing"); assert "Traceback" not in e and "nothere.log" in e, e[:200]; c, o, e = run("access.log", "--since", "abc"); assert c != 0 and "Traceback" not in e, e[:200]
@test
def no_ranges_file():
    c, o, e = run("access.log", "--json"); eq(c, 0); eq(rows(json.loads(o))["GPTBot"]["unknown"], 3); assert "reptans update" in e, "hint missing on stderr"
@test
def table_and_control_characters():
    open("e.log", "w").write(line("20.171.206.9", "/\x1b[31mred", 200, GPT) * 2); c, o, e = run("e.log", "--by", "path", "--ranges", "r.json"); eq(c, 0); assert "\x1b" not in o, "escape sequence printed"
    c, o, e = run("access.log", "--ranges", "r.json"); eq(c, 0)
    for w in ("GPTBot", "OpenAI", "training", "hits", "fake", "last seen"): assert w in o, f"{w} not in table: {o[:300]}"
    assert all(len(x) <= 80 for x in run("access.log", "--ranges", "r.json", env={"COLUMNS": "80"})[1].splitlines()), "wider than the terminal"
@test
def html_page():
    open("h.log", "w").write(line("20.171.206.9", "/<script>alert(1)</script>", 200, GPT)); c, o, e = run("h.log", "--ranges", "r.json", "--html", "o.html"); eq(c, 0, e[:200]); h = open("o.html").read()
    assert "<script" not in h.lower() and "GPTBot" in h and "&lt;script&gt;" in h and not re.search(r'(src|href)="https?://', h), h[:300]
@test
def fast_enough():
    with open("big.log", "w") as f:
        for i in range(200000): f.write(line(f"20.171.{i % 250}.{i % 199}", f"/p{i % 5000}", 200, (GPT, CL, GB, FF)[i % 4]))
    t = time.time(); d = js("big.log"); s = time.time() - t; eq(rows(d)["GPTBot"]["hits"], 50000); assert s < 25, f"{s:.0f} s for 200,000 lines"
@test
def live_and_rotation():
    open("l.log", "w").write(line("20.171.206.9", "/one", 200, GPT)); p = subprocess.Popen([sys.executable, W, "l.log", "--live", "--by", "path", "--ranges", "r.json"], stdout=open("live.out", "w"), stderr=subprocess.STDOUT, env={**os.environ, "HOME": D, "COLUMNS": "140", "NO_COLOR": "1"}); time.sleep(1.5)
    open("l.log", "a").write(line("20.171.206.9", "/two", 200, GPT)); time.sleep(2.6); os.rename("l.log", "l.log.1"); open("l.log", "w").write(line("20.171.206.9", "/three", 200, GPT)); time.sleep(4)
    p.send_signal(2); c = p.wait(5); o = open("live.out").read(); assert "/two" in o and "/three" in o, "new lines missing: " + o[-300:]; assert "Traceback" not in o and c in (0, 130), f"exit {c} {o[-200:]}"
@test
def version_and_licence():
    eq(run("--version")[1].strip(), "reptans 0.1.0"); s = open(W).read(); assert "Binh Le" in s and "ngxtop" in s, "credit missing"; assert not re.search(r"^\s*(import|from) (requests|docopt|tabulate|pyparsing|rich|pandas)", s, re.M), "outside package"
@test
def behind_a_proxy_is_not_fake():
    open("p.log", "w").write(line("172.69.1.2", "/a", 200, GPT) + line("10.0.0.5", "/a", 200, GPT) + line("8.8.8.8", "/a", 200, GPT)); c, o, e = run("p.log", "--json", "--ranges", "r.json")
    g = rows(json.loads(o))["GPTBot"]; eq((g["fake"], g["unknown"]), (1, 2)); assert "proxy" in e, e[:200]
@test
def hostile_lines_do_not_stall_or_crash():
    J = {"remote_addr": "20.171.206.9", "request": "GET / HTTP/1.1", "status": 200, "http_user_agent": GPT}
    open("x.log", "w").write(line("20.171.206.9", "/ok", 200, GPT) + '1.1.1.1 - - [20/Dec/2026:10:00:00 +0200] "GET /' + "\\" * 50001 + "\n" + "1.1.1.1 - " + "[" * 100000 + "\n" + line("1.1.1.1", "/", 200, "MistralAI-U\u017fer"))
    t = time.time(); eq(js("x.log")["unread"], 2); assert time.time() - t < 5
    open("x.json", "w").write("\n".join(json.dumps({**J, **x}) for x in ({"msec": 1797753600}, {"msec": float("inf")}, {"msec": float("nan")}, {"msec": 1797753600, "status": 10 ** 30}, {"msec": 1797753600, "body_bytes_sent": 10 ** 40}, {"msec": 1797753600, "host": "\ud800"})) + "\n[1]\nnull\n" + "{" * 50000 + "\n")
    d = js("x.json"); eq((d["unread"], rows(d)["GPTBot"]["hits"]), (6, 3))
@test
def update_keeps_old_lists():
    import http.server, importlib.util, threading, contextlib, io
    s = importlib.util.spec_from_file_location("w", W); w = importlib.util.module_from_spec(s); s.loader.exec_module(w)
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b'{"prefixes": [{"ipv4Prefix": "1.2.3.0/24"}, {"ipv6Prefix": "2001:db8::/32"}]}' if self.path == "/ok" else b"<html>")
        def log_message(self, *a): pass
    v = http.server.HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=v.serve_forever, daemon=True).start(); u = f"http://127.0.0.1:{v.server_port}"; os.environ["no_proxy"] = "127.0.0.1"
    json.dump({"b": ["5.5.5.0/24"]}, open("u.json", "w")); w.RANGES = {"a": u + "/ok", "b": u + "/broken"}
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()): eq(w.main(["update", "--ranges", "u.json"]), 0)
    eq(json.load(open("u.json")), {"a": ["1.2.3.0/24", "2001:db8::/32"], "b": ["5.5.5.0/24"]}); v.shutdown()
bad = [(n, e) for n, e in R if e]; print(f"PASSED {len(R) - len(bad)} of {len(R)}"); [print("FAILED", n, "|", e) for n, e in bad]
sys.exit(bool(bad))
