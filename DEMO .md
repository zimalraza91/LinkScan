# LinkScan — Demo Write-Up

**By: Zimal**
**PNY Trainings — Cyber Security Department**
**Track: Social Engineering and Phishing Defense**
**Date: 14 November 2026**

## What this demo shows

This document shows the final LinkScan tool being tested on real
runs. The tool was run in PyCharm, test URLs were pasted in one by
one (and once all together with BATCH mode), and the results below
are what the tool printed. Screenshots of the runs were taken
during testing.

All test URLs are invented for this lab. None of them was ever
opened in a browser — LinkScan only read them as text.

## Test 1 — Normal, safe links

| URL | Real host | Score | Verdict |
|---|---|---|---|
| https://google.com | google.com | 0 | SAFE |
| https://example.com/login?id=5 | example.com | 0 | SAFE |
| https://www.paypal.com/signin | www.paypal.com | 0 | SAFE |

**Observation:** Normal links score 0. The third one matters: the
brand check does **not** flag the real PayPal site, because the
host really is paypal.com. The tool also does not raise alarms
for a single normal word like `/login` — the lure-words check
needs 2 or more bait words before it fires.

## Test 2 — One trick at a time

| URL | Trick found | Score | Verdict |
|---|---|---|---|
| https://paypal.com@evil.com/verify?account=123 | @ trick — real host is evil.com | 40 | SUSPICIOUS |
| http://192.168.1.5/update?free=1 | IP host — numbers instead of a name | 30 | SUSPICIOUS |
| https://bit.ly/abc123 | Shortener — the real site is hidden | 25 | LOW RISK |
| https://example.com/aaaa… (very long) | Overlong URL (over 75 characters) | 10 | LOW RISK |

**Observation:** Each check caught exactly the trick it was made
for. The most interesting result is the first one: the link
*shows* "paypal.com", but the tool correctly reported the real
host as **evil.com**, because everything before the `@` is ignored
by the browser too — the victim would land on evil.com.

## Test 3 — The Step 5 checks (hidden-letter and bait tricks)

| URL | Tricks found | Score | Verdict |
|---|---|---|---|
| https://xn--pypal-4ve.com/login | Punycode (real form: pаypal.com) + dash-heavy host | 30 | SUSPICIOUS |
| https://paypаl.com/verify (with a Cyrillic "а") | Homograph — Latin and Cyrillic letters mixed | 25 | LOW RISK |
| https://free-prize.top/claim | Lure words (free, prize) + suspicious TLD (.top) | 25 | LOW RISK |
| http://pay-pal-account-verify.com | Lure words (account, verify) + dash-heavy host | 25 | LOW RISK |
| https://paypal-secure-login.com | Brand trap + lure words (login, secure) | 45 | SUSPICIOUS |

**Observation:** These are the tricks a quick human glance misses
completely. The punycode host *looks* like paypal when the browser
shows it, and the fake `paypаl.com` uses a Russian letter that
looks exactly like an English "a" — but in the URL text both
tricks are visible, and the tool catches them. The last link is
the classic brand trap: it uses the PayPal name, but the real
site is not paypal.com.

## Test 4 — Combined tricks (high risk)

Real phishing links usually stack several tricks at once, so
combined links were tested too:

| URL | Tricks found | Score | Verdict |
|---|---|---|---|
| https://secure.login.paypal.verify.example.com/login | Brand trap + too many subdomains + lure words | 65 | HIGH RISK |
| https://www.google.com@45.148.10.92/login | @ trick + IP host | 70 | HIGH RISK |
| http://login.paypal.verify@192.168.1.5/aaaa… (long) | IP host + @ trick + overlong URL | 80 | HIGH RISK |

**Observation:** One trick alone never reaches HIGH RISK (the
highest single score is 40). Only when tricks are combined does
the score cross 60 — which matches real life: a link that hides
its host *and* uses an IP address *and* is very long is almost
certainly phishing. The first link is a good example of the tool
getting smarter: with only the first 4 checks it scored 20, but
the full tool also sees the stolen brand name and the bait words,
so it correctly scores 65.

## Test 5 — Batch mode and the report file

Typing **BATCH** made the tool check all 13 URLs stored in
`urls.txt` in one run. The summary line of the saved report was:

```
Summary: 13 URLs checked - 3 safe, 10 risky.
```

Pressing Enter on an empty line finishes any run, and the tool
saves **linkscan_report.txt** with the date, every URL, its
problems, score and verdict, and the summary.

## Test 6 — Short-link expansion

The final tool also has an **EXPAND** command, which finds the
real address behind a short link (Step 6, folded into
`linkscan.py`). Expansion only works on known shortener hosts,
sends one HEAD request only — the address, never the page — and
is only meant for a short link you created yourself.

| Command | Result |
|---|---|
| EXPAND https://google.com | "Not a shortener — nothing to expand", no network call (google.com is not a shortener, so there is nothing to expand) |

**Own short link test — to be filled in after running it:**
Make a short link yourself first (for example, a bit.ly link
pointing to example.com), then run `EXPAND <your short link>` in
the tool. Write the real address it prints and the score it
gives here, exactly as the tool shows them:

- Short link used: *(fill in after your run)*
- Real address found: *(fill in after your run)*
- Score and verdict: *(fill in after your run)*

## Conclusion

LinkScan works as planned:

- It breaks a URL into its parts and finds the real host.
- It runs **eleven checks**: IP host, @ trick, brand trap,
  shortener, punycode, homograph, too many subdomains, lure
  words, suspicious TLD, dash-heavy host and overlong URL.
- It turns the tricks into a clear score and verdict, and the
  score grows when tricks are combined — just like real
  phishing links behave.
- It checks links one by one or in a batch from a file, and
  saves a report of every run.
- And it does all of this **without ever opening the link**,
  which is the safe way to check a suspicious URL.
