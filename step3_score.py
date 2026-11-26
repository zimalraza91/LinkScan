# LinkScan - Step 3: Risk score
# Zimal - PNY Trainings, Phishing URL Analyzer
# This script only READS the URL text. It never opens the link.
# Steps 1 and 2 find the problems. Step 3 turns them into a score.

from urllib.parse import urlparse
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


# ---------- Step 3: give each problem some points ----------

# Not all tricks are equal. The @ trick is the worst because it
# fully hides the real site, so it gets the most points.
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


def show_score(url):
    """Print one URL with its problems, score and verdict."""
    problems, score = score_url(url)
    print("URL     :", url)
    print("Host    :", urlparse(url).hostname)
    if not problems:
        print("Problems: none")
    else:
        print("Problems:")
        for problem in problems:
            print("  -", problem)
    print("Score   :", score, "/ 100")
    print("Verdict :", verdict(score))
    print("-" * 50)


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

for link in test_urls:
    show_score(link)
