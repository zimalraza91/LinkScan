# 🔍 LinkScan — Phishing URL Analyzer

> **Paste a link. Get a risk score. Know before you click.**

![Python](https://img.shields.io/badge/Python-3.x-blue)
![Type](https://img.shields.io/badge/Type-Command%20Line-green)
![Status](https://img.shields.io/badge/Status-Complete-brightgreen)

**By:** Zimal · 
**Track:** Social Engineering and Phishing Defense 

---

## What is LinkScan?

LinkScan is a small Python tool that checks a web link for phishing
tricks and tells you how risky it looks — **before** anyone clicks it.

A phishing link looks safe but is not. Example: a link that *shows*
"paypal.com" but really goes to a fake site. LinkScan reads the link
itself and catches the tricks hidden inside it.

## 🛡️ Safety rule

> LinkScan only reads the URL **as text**. It never opens, visits or
> downloads a suspicious link.
>
> The one exception is the optional `EXPAND` command: it sends a
> single HEAD request (the address only, never the page), and only
> for a short link **you created yourself**.

## ⚡ Quick start

```bash
python linkscan.py
```

Then at the `Enter URL:` prompt:

| You type | What happens |
|---|---|
| any link | The link is checked and scored right away |
| `BATCH` | Every URL in `urls.txt` is checked at once |
| `EXPAND <short link>` | The real address behind your own short link is found and scored |
| *(empty line)* | The tool finishes and saves the report |

The report is saved automatically as `linkscan_report.txt`.

*You need Python 3. Everything is from the standard library; the
optional `certifi` package is only used by EXPAND to verify a
shortener's certificate.*

## 🔎 The 11 checks

| # | Check | Catches |
|---|---|---|
| 1 | IP host | Host is raw numbers, not a name |
| 2 | @ trick | Fake name before `@` — the real host is after it |
| 3 | Too many subdomains | More than 4 dot-parts hiding the real site |
| 4 | Overlong URL | Link longer than 75 characters |
| 5 | Shortener | bit.ly-style host hiding the real site |
| 6 | Punycode | `xn--` label hiding look-alike foreign letters |
| 7 | Homograph | Latin mixed with Cyrillic/Greek look-alikes |
| 8 | Lure words | Bait words like *login, verify, free, prize* |
| 9 | Suspicious TLD | Risky endings like `.xyz`, `.top`, `.zip` |
| 10 | Brand trap | A famous brand name on a site that is not the brand's |
| 11 | Dash-heavy host | 3 or more dashes in the host name |

## 📊 Score and verdict

Every problem found adds points. The total gives the verdict:

| Score | Verdict |
|---|---|
| 0 | ✅ SAFE — no tricks found |
| 1–29 | LOW RISK — a small warning sign |
| 30–59 | ⚠️ SUSPICIOUS — likely phishing |
| 60–100 | 🚨 HIGH RISK — do not open this link |

One trick alone rarely reaches HIGH RISK. Real phishing links stack
several tricks together — and the score stacks up the same way.

**Example:**

```
Enter URL: https://paypal.com@evil.com/verify?account=123
Host    : evil.com
Problems:
  - @ trick: real host is after the @, not the name shown first
Score   : 40 / 100
Verdict : SUSPICIOUS - be careful, likely phishing
```

The link *shows* "paypal.com" — but the real host is **evil.com**.
That is the trick, and LinkScan catches it.

## 📁 Project files

| File | What it is |
|---|---|
| `linkscan.py` | The final tool — all 11 checks, BATCH, EXPAND, report |
| `step1_parse.py` → `step6_expand.py` | The tool built step by step |
| `urls.txt` | Test URLs for BATCH mode |
| `linkscan_report.txt` | A sample report made by the tool |
| `DEMO.md` | Demo write-up — the tool being tested |

## 📝 Note

All test URLs in this project are invented for learning. They were
never visited — LinkScan only read them as text.
