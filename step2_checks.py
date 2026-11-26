# LinkScan - Step 2: Structural checks (4 small functions)
# Zimal - PNY Trainings, Phishing URL Analyzer
# This script only READS the URL text. It never opens the link.
# It builds on Step 1: first we parse the URL, then we check it.

from urllib.parse import urlparse
import ipaddress


def is_ip_host(host):
    """True if the host is numbers like 192.168.1.5, not a name.

    A real site normally has a name, like google.com.
    Numbers instead of a name are suspicious.
    """
    if not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def has_at_trick(parsed):
    """True if there is an @ in the middle part of the URL.

    Example: https://paypal.com@evil.com
    It shows paypal.com first, but the real host is after the @: evil.com.
    urlparse already told us the real host in Step 1.
    """
    return "@" in parsed.netloc


def has_too_many_subdomains(host):
    """True if the host has too many parts separated by dots.

    Normal: example.com (2 parts) or www.example.com (3 parts).
    Suspicious: secure.login.paypal.verify.example.com (6 parts).
    We flag it when there are more than 4 parts.
    """
    if not host:
        return False
    parts = host.split(".")
    return len(parts) > 4


def is_overlong(url):
    """True if the URL is very long.

    Very long URLs are often used to hide the real site.
    We flag it when the whole URL is longer than 75 characters.
    """
    return len(url) > 75


def check_url(url):
    """Run all 4 checks on one URL and return the list of problems found."""
    parsed = urlparse(url)
    host = parsed.hostname
    problems = []

    if is_ip_host(host):
        problems.append("IP host: the host is numbers, not a name")
    if has_at_trick(parsed):
        problems.append("@ trick: real host is after the @, not the name shown first")
    if has_too_many_subdomains(host):
        problems.append("Too many subdomains: the host has more than 4 parts")
    if is_overlong(url):
        problems.append("Overlong URL: longer than 75 characters")

    return problems


def show_check(url):
    """Print one URL and the problems found in it."""
    problems = check_url(url)
    print("URL     :", url)
    print("Host    :", urlparse(url).hostname)
    print("Length  :", len(url), "characters")
    if not problems:
        print("Result  : clean - no structural trick found")
    else:
        print("Result  : suspicious - found:")
        for problem in problems:
            print("  -", problem)
    print("-" * 50)


# Test URLs - all invented for this lab, never visit them
test_urls = [
    "https://google.com",
    "https://example.com/login?id=5",
    "https://paypal.com@evil.com/verify?account=123",
    "http://192.168.1.5/update?free=1",
    "https://secure.login.paypal.verify.example.com/login",
    "https://example.com/" + "a" * 80,
]

for link in test_urls:
    show_check(link)                                    