# LinkScan - Step 1: Parse one URL
# Zimal - PNY Trainings, Phishing URL Analyzer
# This script only READS the URL text. It never opens the link.

from urllib.parse import urlparse


def parse_url(url):
    """Break one URL into its parts and return them."""
    parsed = urlparse(url)
    return parsed


def show_parts(url):
    """Print the parts of one URL in a clear way."""
    parsed = parse_url(url)
    print("URL     :", url)
    print("Scheme  :", parsed.scheme)    # http or https
    print("Netloc  :", parsed.netloc)     # full middle part - tricks can hide here
    print("Host    :", parsed.hostname)   # the real host (cleaned)
    print("Path    :", parsed.path)       # part after the host, e.g. /login
    print("Query   :", parsed.query)      # part after ?, e.g. id=5
    print("-" * 50)


# Test URLs - all invented for this lab, never visit them
test_urls = [
    "https://example.com/login?id=5",
    "https://paypal.com@evil.com/verify?account=123",
    "http://192.168.1.5/update?free=1",
]

for link in test_urls:
    show_parts(link)
