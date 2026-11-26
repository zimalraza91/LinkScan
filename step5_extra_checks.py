# LinkScan - Step 5: The missing checks
# Zimal - PNY Trainings, Phishing URL Analyzer
# This script only READS the URL text. It never opens the link.
# It builds on Steps 1-2: first we parse the URL, then we check it.
#
# These are the must-have checks from the project PDF that are
# NOT in linkscan.py yet:
#   1. Shortener detection - is the host a known short link?
#   2. Punycode / homograph - does the host hide foreign letters?
#   3. Lure words - does the host or path use bait words?
#   4. Suspicious TLD - does the link end in a risky ending?
#
# Shortener EXPANSION (following the short link with a HEAD
# request only) is a separate small step after this one, because
# it needs a short link YOU created yourself. This file only
# DETECTS a shortener - it never follows any link.

from urllib.parse import urlparse


# ---------- Shortener detection ----------

# A shortener is a site that makes long links short, like bit.ly.
# Phishing links often hide behind one, so the real site is hidden.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorte.st",
}


def is_shortener(host):
    """True if the host is a known URL shortener.

    Example: bit.ly hides the real site behind a short link.
    """
    if not host:
        return False
    return host.lower() in SHORTENERS


# ---------- Punycode / homograph detection ----------

def is_punycode(host):
    """True if the host has a punycode label starting with xn--.

    Punycode is a way to write foreign letters in a web address.
    Example: xn--pypal-4ve.com hides a strange letter inside
    what looks like "paypal".
    """
    if not host:
        return False
    return "xn--" in host.lower()


def decode_punycode(host):
    """Show the real form of a punycode host, or None if it is plain.

    Example: xn--pypal-4ve.com decodes to a form with a
    non-English letter in it. Plain hosts like google.com
    decode to themselves, so we return None for them.
    """
    if not is_punycode(host):
        return None
    try:
        decoded = host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return None
    if decoded == host:
        return None
    return decoded


def has_mixed_script(host):
    """True if the host mixes Latin letters with Cyrillic or Greek ones.

    Homograph trick: a Russian letter "a" looks exactly like an
    English "a", so payp + Russian-a + l looks like paypal but
    is a different site. Mixing two alphabets in one host is
    the warning sign. Plain English hosts are never flagged.
    """
    if not host:
        return False
    has_latin = False
    has_cyrillic = False
    has_greek = False
    for letter in host:
        if "a" <= letter.lower() <= "z":
            has_latin = True
        elif "\u0400" <= letter <= "\u04ff":
            has_cyrillic = True
        elif "\u0370" <= letter <= "\u03ff":
            has_greek = True
    return has_latin and (has_cyrillic or has_greek)


# ---------- Lure words and suspicious TLD ----------

# Lure words are bait words phishing links use to rush you:
# "verify your account", "free prize", "urgent update".
LURE_WORDS = [
    "login", "verify", "secure", "account", "update",
    "free", "prize", "urgent", "password", "confirm",
    "suspended", "bank",
]


def find_lure_words(host, path):
    """Return the lure words found in the host and path, in order.

    We check both parts, because the bait can hide in either one.
    Example: example.com/verify-account-free-prize has
    verify, account, free and prize.
    """
    text = ((host or "") + " " + (path or "")).lower()
    found = []
    for word in LURE_WORDS:
        if word in text:
            found.append(word)
    return found


# A TLD is the last part of a host, like .com or .xyz.
# Some endings are used a lot by phishing links, so we flag them.
SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "zip", "tk", "buzz",
    "gq", "ml", "cf", "ga", "work", "live", "online",
}


def suspicious_tld(host):
    """Return the suspicious TLD (ending) or None if it is normal.

    Example: example.xyz ends in .xyz, which is on our list.
    google.com ends in .com, which is not, so it passes clean.
    """
    if not host or "." not in host:
        return None
    tld = host.lower().rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        return tld
    return None


# ---------- Run all the new checks on one URL ----------

def check_url(url):
    """Run the new checks and return the list of problems found."""
    parsed = urlparse(url)
    host = parsed.hostname
    problems = []

    if is_shortener(host):
        problems.append("Shortener: host is a known short-link site (" + host + ")")
    if is_punycode(host):
        decoded = decode_punycode(host)
        if decoded:
            problems.append("Punycode: host hides foreign letters, real form is " + decoded)
        else:
            problems.append("Punycode: host has an xn-- label")
    if has_mixed_script(host):
        problems.append("Homograph: host mixes Latin letters with Cyrillic/Greek letters")
    lure_words = find_lure_words(host, parsed.path)
    if lure_words:
        problems.append("Lure words: found " + ", ".join(lure_words))
    tld = suspicious_tld(host)
    if tld:
        problems.append("Suspicious TLD: link ends in ." + tld)

    return problems


def show_check(url):
    """Print one URL and the problems found in it."""
    problems = check_url(url)
    print("URL     :", url)
    print("Host    :", urlparse(url).hostname)
    if not problems:
        print("Result  : clean - none of the new checks fired")
    else:
        print("Result  : suspicious - found:")
        for problem in problems:
            print("  -", problem)
    print("-" * 50)


# Test URLs - all invented for this lab, never visit them
test_urls = [
    "https://google.com",
    "https://www.wikipedia.org/wiki/Phishing",
    "https://bit.ly/abc123",
    "https://tinyurl.com/test123",
    "https://xn--pypal-4ve.com/login",
    "https://payp\u0430l.com/verify",
    "https://example.com/verify-account-free-prize",
    "https://example.xyz/login",
    "https://free-prize.top/claim",
    "https://bit.ly/verify-free",
]

for link in test_urls:
    show_check(link)
