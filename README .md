# LinkScan — Phishing URL Analyzer

**By: Zimal**
**PNY Trainings — Cyber Security Department**
**Track: Social Engineering and Phishing Defense**
**Instructor: Abdul Mannan**

## What is LinkScan?

LinkScan is a small command-line tool written in Python. It checks a
URL (a web link) for common phishing tricks and tells you how risky
the link looks, before anyone clicks it.

Phishing links try to fool people — for example, a link that shows
the name of a bank but actually goes to a fake site. LinkScan looks
at the link itself and catches the tricks hidden inside it.

## Safety rule

**LinkScan only reads the URL as text. It never opens, visits or
downloads the link.** This is the most important rule of the tool:
a suspicious link can be checked safely, without touching it.

Normal checking never opens a link. Expansion is the one
exception, and it is optional: it sends one HEAD request only
(the address, never the page), and only for a short link you
created yourself.

## What you need

- Python 3 (nothing else — the tool uses only the standard library:
  `urllib.parse`, `urllib.request`, `urllib.error`, `ipaddress`
  and `datetime`)

## How to run it

1. Open `linkscan.py` in PyCharm (or any Python editor).
2. Run the file.
3. At the `Enter URL:` prompt, type or paste a link and press Enter.
   The result is shown right away.
4. Or type **BATCH** to check every URL listed in the file
   `urls.txt` (one URL per line) all at once.
5. Press Enter on an empty line to finish. The full report is saved
   automatically as `linkscan_report.txt` in the same folder.
6. Or type `EXPAND <short link>` to find the real address behind a
   short link you made yourself, then score that address too.

## How it works

**Step 1 — Parse.** The URL is broken into its parts:
scheme, host, path and query. This also reveals the *real* host
of the link.

**Step 2 — Check.** Eleven checks look for tricks:

*From Steps 1–2:*

| Check | What it catches | Example |
|---|---|---|
| IP host | The host is numbers, not a name | `http://192.168.1.5/...` |
| @ trick | A fake name shown before an `@`; the real host is after it | `https://paypal.com@evil.com/...` |
| Too many subdomains | The host has more than 4 dot-parts | `secure.login.paypal.verify.example.com` |
| Overlong URL | The whole link is longer than 75 characters | very long links that hide the real site |

*From Step 5 (the missing checks):*

| Check | What it catches | Example |
|---|---|---|
| Shortener | The host is a known short-link site that hides the real site | `https://bit.ly/abc123` |
| Punycode | The host has an `xn--` label hiding foreign letters | `xn--pypal-4ve.com` looks like "paypal" |
| Homograph | The host mixes Latin letters with Cyrillic/Greek look-alikes | fake `paypаl.com` with a Russian "а" |
| Lure words | 2 or more bait words in the host or path | `login`, `verify`, `free`, `prize`, `urgent` |
| Suspicious TLD | The link ends in a risky ending | `.xyz`, `.top`, `.click`, `.zip` |

*Final extra checks:*

| Check | What it catches | Example |
|---|---|---|
| Brand trap | A famous name is used, but the real site is not that brand's site | `paypal-secure-login.com` |
| Dash-heavy host | The host name has 3 or more dashes | `pay-pal-account-verify.com` |

**Step 3 — Score.** Each problem adds points:

| Problem | Points |
|---|---|
| @ trick | 40 |
| IP host | 30 |
| Brand trap | 30 |
| Shortener | 25 |
| Homograph | 25 |
| Punycode | 20 |
| Too many subdomains | 20 |
| Lure words | 15 |
| Suspicious TLD | 10 |
| Dash-heavy host | 10 |
| Overlong URL | 10 |

The score (0–100) gives the verdict:

| Score | Verdict |
|---|---|
| 0 | SAFE — no tricks found |
| 1–29 | LOW RISK — a small warning sign |
| 30–59 | SUSPICIOUS — be careful, likely phishing |
| 60–100 | HIGH RISK — do not open this link |

One trick alone rarely reaches HIGH RISK. Real phishing links
stack several tricks together — and the score adds up the same way.

**Step 4 — Report.** Every run saves a report file
(`linkscan_report.txt`) with the date, each URL, its problems, its
score and its verdict, and a summary line.

## Example

```
Enter URL: https://paypal.com@evil.com/verify?account=123
URL     : https://paypal.com@evil.com/verify?account=123
Scheme  : https
Host    : evil.com
Path    : /verify
Query   : account=123
Problems:
  - @ trick: real host is after the @, not the name shown first
Score   : 40 / 100
Verdict : SUSPICIOUS - be careful, likely phishing
```

The link shows "paypal.com" first, but the real host is **evil.com** —
that is the trick, and LinkScan catches it.

## Files in this project

| File | What it is |
|---|---|
| `linkscan.py` | The final tool (all 11 checks, batch mode, report — now includes Step 6 expansion) |
| `step1_parse.py` | Step 1 — parsing a URL into parts |
| `step2_checks.py` | Step 2 — the first 4 structural checks |
| `step3_score.py` | Step 3 — risk score and verdict |
| `step4_report.py` | Step 4 — saving the report file |
| `step5_extra_checks.py` | Step 5 — shortener, punycode/homograph, lure words, suspicious TLD |
| `step6_expand.py` | Step 6 — safe short-link expansion (HEAD only); also built into `linkscan.py` as the EXPAND command |
| `urls.txt` | A list of test URLs for BATCH mode |
| `linkscan_report.txt` | A sample report made by the tool |
| `README.md` | This file |
| `DEMO.md` | Demo write-up — the tool being tested |

## Note

All test URLs used in this project are invented for learning.
They were never visited — LinkScan only read them as text.
