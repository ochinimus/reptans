[![by ochinimus](https://img.shields.io/badge/by-ochinimus-FF5A4F?style=for-the-badge&labelColor=2B0F2E)](https://ochinimus.app)

# reptans

See which AI bots and crawlers read your website, which pages they read, and which of them are fake.

It reads the access log your server already writes. Nothing to add to the site, nothing leaves your machine. One Python file, no packages.

*reptans* is Latin for crawling.

```
$ reptans /var/log/nginx/access.log

1,384 lines read, 2026-12-14 00:02 to 2026-12-20 23:59 UTC

name           company       purpose        hits  real  fake   ?  errors  pages  last seen
GPTBot         OpenAI        training        412   361    51   0       8     10  2026-12-20 23:28
ClaudeBot      Anthropic     training        377   377     0   0       6     10  2026-12-20 23:37
Googlebot      Google        search engine   251   213    38   0       5     10  2026-12-20 23:20
ChatGPT-User   OpenAI        live answer     138   138     0   0       3     10  2026-12-20 23:54
AhrefsBot      Ahrefs        SEO tool         97     0     0  97       3     10  2026-12-20 21:34
PerplexityBot  Perplexity    AI search        64    64     0   0       1     10  2026-12-20 23:59
CCBot          Common Crawl  training         45     0     0  45       0      9  2026-12-20 23:40
```

(Made-up log, to show the output.)

Anyone can call himself GPTBot. **real** means the address is on the list the company publishes, **fake** means it is not, **?** means it cannot be checked.

## Install

Python 3.9 or newer.

```
pip install git+https://github.com/ochinimus/reptans
reptans update
```

`update` downloads the address lists of OpenAI, Anthropic, Perplexity, Google and Microsoft. Run it again now and then, the lists change.

## Use

```
reptans                                       the log of nginx, Apache or Caddy on this machine
reptans access.log access.log.*.gz            several files, packed or not
reptans --by path --bot openai                the pages OpenAI reads
reptans --since 24h --where "status >= 400"   what bots could not open since yesterday
reptans --live                                keep watching
reptans --html report.html                    one page to send to somebody
reptans --json                                for scripts
ssh server cat /var/log/nginx/access.log | reptans -
```

`--by` takes bot, company, purpose, path, ip, status, host, day or agent. `--where` takes any SQLite condition over ip, time, day, method, path, status, bytes, referer, agent, host, bot, company, purpose and check_ (yes, fake, unknown). `--all` counts visitors too.

## Logs it reads

nginx and Apache (combined and common), nginx JSON, Caddy, Traefik JSON, Cloudflare Logpush. It finds out which one by itself. For your own nginx format, pass the string from `log_format`:

```
reptans access.log --format '$remote_addr [$time_local] "$request" $status "$http_user_agent"'
```

## Good to know

- Behind Cloudflare or another proxy the log often holds the address of the proxy. Such bots count as "?", not as fake. To check them, let the server log the visitor's own address (nginx: `real_ip_header`).
- A bot that hides its name looks like a visitor. No log can show that.

## Tests

```
python3 tests/test_reptans.py
```

## Origin

Built on the idea of [ngxtop](https://github.com/lebinh/ngxtop) by Binh Le, MIT: `top` for access logs, with an SQL table behind it. The bots, the check for fakes, the JSON logs, the HTML page and the code are new.

MIT, see [LICENSE](LICENSE).
