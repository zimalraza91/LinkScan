# LinkScan - Step 4: Save a report file
# Zimal - PNY Trainings, Phishing URL Analyzer
# This script only READS the URL text. It never opens the link.
# Steps 1-3 parse, check and score. Step 4 saves the results
# into a text file, so there is a report to submit and keep.

from urllib.parse import urlparse
from datetime import datetime
import ipaddress


# ---------- the 4 checks from Step 2 ----------

def is_ip_host(host):
    """True if the host is numbers like 192.168.1.5, not a name."""
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def has_at_trick(parsed):
    """True if there is an @ in the middle part of the URL."""
    return "@" in parsed.netloc


def has_too_many_subdomains(host):
    """True if the host has more than 4 parts separated by dots."""
    if not host:
        return False
    parts = host.split(".")
    return len(parts) > 4


def is_overlong(url):
    """True if the whole URL is longer than 75 characters."""
    return len(url) > 75


# ---------- the scoring from Step 3 ----------

POINTS = {
    "@ trick": 40,
    "IP host": 30,
    "Too many subdomains": 20,
    "Overlong URL": 10,
}


def score_url(url):
    """Run the 4 checks and add up the risk score (0 to 100)."""
    parsed = urlparse(url)
    host = parsed.hostname
    problems = []
    score = 0

    if is_ip_host(host):
        problems.append("IP host: the host is numbers, not a name")
        score += POINTS["IP host"]
    if has_at_trick(parsed):
        problems.append("@ trick: real host is after the @, not the name shown first")
        score += POINTS["@ trick"]
    if has_too_many_subdomains(host):
        problems.append("Too many subdomains: the host has more than 4 parts")
        score += POINTS["Too many subdomains"]
    if is_overlong(url):
        problems.append("Overlong URL: longer than 75 characters")
        score += POINTS["Overlong URL"]

    if score > 100:
        score = 100
    return problems, score


def verdict(score):
    """Turn the score into one simple word-result."""
    if score == 0:
        return "SAFE - no tricks found"
    if score < 30:
        return "LOW RISK - a small warning sign"
    if score < 60:
        return "SUSPICIOUS - be careful, likely phishing"
    return "HIGH RISK - do not open this link"


# ---------- Step 4: build the report text and save it ----------

def build_report(urls):
    """Make the full report as one text, one block per URL."""
    lines = []
    lines.append("=" * 50)
    lines.append("LinkScan Report - Phishing URL Analyzer")
    lines.append("By: Zimal - PNY Trainings")
    lines.append("Date: " + datetime.now().strftime("%d %B %Y, %H:%M"))
    lines.append("Note: URLs were only read as text, never opened.")
    lines.append("=" * 50)
    lines.append("")

    safe = 0
    risky = 0
    for url in urls:
        problems, score = score_url(url)
        result = verdict(score)
        if score == 0:
            safe += 1
        else:
            risky += 1
        lines.append("URL     : " + url)
        lines.append("Host    : " + str(urlparse(url).hostname))
        if not problems:
            lines.append("Problems: none")
        else:
            lines.append("Problems:")
            for problem in problems:
                lines.append("  - " + problem)
        lines.append("Score   : " + str(score) + " / 100")
        lines.append("Verdict : " + result)
        lines.append("-" * 50)

    lines.append("")
    lines.append("Summary: " + str(len(urls)) + " URLs checked - "
                 + str(safe) + " safe, " + str(risky) + " risky.")
    lines.append("End of report.")
    return "\n".join(lines)


def save_report(urls, filename="linkscan_report.txt"):
    """Save the report text into a file and say where it went."""
    text = build_report(urls)
    with open(filename, "w", encoding="utf-8") as file:
        file.write(text)
    print(text)
    print()
    print("Report saved as:", filename)


# Test URLs - all invented for this lab, never visit them
test_urls = [
    "https://google.com",
    "https://example.com/login?id=5",
    "https://paypal.com@evil.com/verify?account=123",
    "http://192.168.1.5/update?free=1",
    "https://secure.login.paypal.verify.example.com/login",
    "https://example.com/" + "a" * 80,
    "http://login.paypal.verify@192.168.1.5/" + "a" * 60,
]

save_report(test_urls)
