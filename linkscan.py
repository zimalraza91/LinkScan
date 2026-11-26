# LinkScan - Phishing URL Analyzer (final tool, DRAFT with Step 6)
# Zimal - PNY Trainings, Cyber Security Department
# Track: Social Engineering and Phishing Defense
#
# DRAFT ONLY - do not replace linkscan.py with this file until
# Step 6 (step6_expand.py) has been run and works on your side.
# When approved, save this file as linkscan.py (replace the old one).
#
# What it does:
#   You type or paste a URL (or type BATCH to check every URL
#   listed in the file urls.txt). LinkScan breaks the URL into
#   parts, checks it for common phishing tricks, gives it a
#   risk score out of 100, and saves everything into a report.
#   You can also type EXPAND followed by a short link YOU made
#   yourself, and LinkScan finds the real address behind it
#   (HEAD request only) and then scores that real address too.
#
# Safety rule:
#   Normal checking only READS the URL as text. It never opens,
#   visits or downloads the link. That is the whole point of
#   the tool - checking a suspicious link without touching it.
#   Expansion is different and optional: it sends ONE HEAD
#   request (headers only, no page downloaded) and ONLY for a
#   short link you created yourself. Never expand a short link
#   from a strange email or message.
#
# The 11 checks:
#   Steps 1-2: IP host, @ trick, too many subdomains, overlong URL
#   Step 5:    shortener, punycode, homograph, lure words,
#              suspicious TLD
#   Final:     brand trap, dash-heavy host

from urllib.parse import urlparse
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
from datetime import datetime
import ipaddress
import ssl

# --- Certificate list for the one HEAD request (Step 6) ---
# Before Python trusts an https site, it checks the site's
# certificate (its ID card) against a list of trusted
# certificates, called a "CA bundle". Some Python installs
# (common on Windows) cannot find that list, so every https
# request fails with CERTIFICATE_VERIFY_FAILED - even for
# good sites. The small "certifi" package carries a known-good
# copy of the list. If certifi is installed, we use its list.
# If it is not installed, we just use Python's normal default.
# We never turn the certificate check OFF - that would remove
# a real safety check. We only point Python to a good list.
try:
    import certifi
    SSL_CONTEXT = ssl.create_default_context(cafile=certifi.where())
except ImportError:
    SSL_CONTEXT = None


# ---------- Checks from Steps 1-2 ----------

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
    It shows paypal.com first, but the real host is after
    the @: evil.com.
    """
    return "@" in parsed.netloc


def has_too_many_subdomains(host):
    """True if the host has more than 4 parts separated by dots.

    Normal: example.com (2 parts) or www.example.com (3 parts).
    Suspicious: secure.login.paypal.verify.example.com (6 parts).
    """
    if not host:
        return False
    parts = host.split(".")
    return len(parts) > 4


def is_overlong(url):
    """True if the whole URL is longer than 75 characters.

    Very long URLs are often used to hide the real site.
    """
    return len(url) > 75


# ---------- Checks from Step 5 ----------

# A shortener is a site that makes long links short, like bit.ly.
# Phishing links often hide behind one, so the real site is hidden.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorte.st",
}


def is_shortener(host):
    """True if the host is a known URL shortener, like bit.ly."""
    if not host:
        return False
    return host.lower() in SHORTENERS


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
    """Show the real form of a punycode host, or None if it is plain."""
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


# Lure words are bait words phishing links use to rush you:
# "verify your account", "free prize", "urgent update".
LURE_WORDS = [
    "login", "verify", "secure", "account", "update",
    "free", "prize", "urgent", "password", "confirm",
    "suspended", "bank",
]


def find_lure_words(host, path):
    """Return the lure words found in the host and path, in order."""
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
    """Return the suspicious TLD (ending) or None if it is normal."""
    if not host or "." not in host:
        return None
    tld = host.lower().rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        return tld
    return None


# ---------- Final extra checks ----------

# Famous names that phishing sites love to copy,
# with the real site of each name.
BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "amazon": "amazon.com",
    "apple": "apple.com",
    "microsoft": "microsoft.com",
    "netflix": "netflix.com",
    "whatsapp": "whatsapp.com",
}


def brand_trap(parsed):
    """Return the brand name if a famous name is used by a fake site.

    Real:    www.paypal.com          -> the host IS paypal.com, fine.
    Fake:    paypal-secure-login.com -> 'paypal' is in the host,
             but the real site is not paypal.com. That is a trap.
    Also fake: secure.paypal.verify.example.com - 'paypal' is only
             a subdomain, the real site is example.com.
    Returns the brand name (like 'paypal') or None if all is fine.
    """
    host = parsed.hostname
    if not host:
        return None
    for brand, real_domain in BRANDS.items():
        if brand in host:
            if host == real_domain or host.endswith("." + real_domain):
                return None  # it really is the brand's own site
            return brand
    return None


def has_too_many_dashes(host):
    """True if the host name has 3 or more dashes.

    Real sites: paypal.com, google.com - no dashes or one.
    Fake sites: pay-pal-account-verify.com - many dashes,
    because the name is built to look real at a quick glance.
    """
    if not host:
        return False
    return host.count("-") >= 3


# ---------- Risk score ----------

# Not all tricks are equal. The @ trick is the worst because it
# fully hides the real site, so it gets the most points.
POINTS = {
    "@ trick": 40,
    "IP host": 30,
    "Brand trap": 30,
    "Shortener": 25,
    "Homograph": 25,
    "Punycode": 20,
    "Too many subdomains": 20,
    "Lure words": 15,
    "Suspicious TLD": 10,
    "Dash-heavy host": 10,
    "Overlong URL": 10,
}


def score_url(url):
    """Run all 11 checks and add up the risk score (0 to 100)."""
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
    brand = brand_trap(parsed)
    if brand:
        problems.append("Brand trap: '" + brand + "' is in the link, "
                        "but the real host is not " + BRANDS[brand])
        score += POINTS["Brand trap"]
    if is_shortener(host):
        problems.append("Shortener: host is a known short-link site (" + host + ")")
        score += POINTS["Shortener"]
    if is_punycode(host):
        decoded = decode_punycode(host)
        if decoded:
            problems.append("Punycode: host hides foreign letters, real form is " + decoded)
        else:
            problems.append("Punycode: host has an xn-- label")
        score += POINTS["Punycode"]
    if has_mixed_script(host):
        problems.append("Homograph: host mixes Latin letters with Cyrillic/Greek letters")
        score += POINTS["Homograph"]
    if has_too_many_subdomains(host):
        problems.append("Too many subdomains: the host has more than 4 parts")
        score += POINTS["Too many subdomains"]
    lure_words = find_lure_words(host, parsed.path)
    if len(lure_words) >= 2:
        problems.append("Lure words: found " + ", ".join(lure_words))
        score += POINTS["Lure words"]
    tld = suspicious_tld(host)
    if tld:
        problems.append("Suspicious TLD: link ends in ." + tld)
        score += POINTS["Suspicious TLD"]
    if has_too_many_dashes(host):
        problems.append("Dash-heavy host: 3 or more dashes in the host name")
        score += POINTS["Dash-heavy host"]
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


# ---------- Step 6: safe short-link expansion (HEAD only) ----------

def _follow_head(url):
    """Send ONE HEAD request and return the final address.

    HEAD means: only ask for the headers (the address), never
    download the page body. timeout=5 stops the wait after
    5 seconds if the site does not answer.
    Returns the final URL, or None if it could not be reached.
    """
    request = Request(url, method="HEAD")
    try:
        # context=SSL_CONTEXT uses the certifi certificate list
        # when we have it. When SSL_CONTEXT is None, urlopen
        # uses Python's normal default, exactly like before.
        with urlopen(request, timeout=5, context=SSL_CONTEXT) as response:
            return response.geturl()
    except HTTPError as error:
        # Even if the final page itself is missing (404), the
        # redirect already told us where the short link goes,
        # and that address is what we need. So return it anyway.
        return error.geturl() or None
    except (URLError, ValueError, TimeoutError) as error:
        if "CERTIFICATE_VERIFY_FAILED" in str(error):
            # Python could not check the site's certificate,
            # most likely because it has no certificate list
            # (see the note near the imports). One install fixes it.
            print("Could not expand this link: Python could not verify")
            print("the site's certificate - it has no trusted")
            print("certificate list to check against.")
            print("Fix: install the certifi package, then try again:")
            print("    pip install certifi")
        else:
            print("Could not expand this link:", error)
        return None


def expand_short_url(url):
    """Expand a short link safely, or explain why it was not expanded.

    Returns the final (real) address, or None.
    No network call is made unless the host is a known shortener.
    Only use this with a short link YOU created yourself.
    """
    host = urlparse(url).hostname
    if not is_shortener(host):
        print("Not a shortener:", host)
        print("Nothing to expand - this link already shows its real host.")
        return None
    print("Shortener found:", host)
    print("Sending one HEAD request only (no page downloaded)...")
    final_url = _follow_head(url)
    if final_url is None:
        return None
    if final_url == url:
        print("No redirect - the short link points to itself.")
    else:
        print("Real address:", final_url)
    return final_url


# ---------- The report ----------

def result_block(url):
    """Make the report text for one URL."""
    parsed = urlparse(url)
    problems, score = score_url(url)
    lines = []
    lines.append("URL     : " + url)
    lines.append("Scheme  : " + str(parsed.scheme))
    lines.append("Host    : " + str(parsed.hostname))
    lines.append("Path    : " + str(parsed.path))
    lines.append("Query   : " + str(parsed.query))
    if not problems:
        lines.append("Problems: none")
    else:
        lines.append("Problems:")
        for problem in problems:
            lines.append("  - " + problem)
    if is_shortener(parsed.hostname):
        lines.append("Tip: if this is YOUR OWN short link, type EXPAND " + url)
        lines.append("     in LinkScan to find the real site, then score that too.")
    lines.append("Score   : " + str(score) + " / 100")
    lines.append("Verdict : " + verdict(score))
    lines.append("-" * 50)
    return "\n".join(lines), score


def build_report(urls):
    """Make the full report text for all the URLs checked."""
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
        block, score = result_block(url)
        lines.append(block)
        if score == 0:
            safe += 1
        else:
            risky += 1

    lines.append("")
    lines.append("Summary: " + str(len(urls)) + " URLs checked - "
                 + str(safe) + " safe, " + str(risky) + " risky.")
    lines.append("End of report.")
    return "\n".join(lines)


# ---------- Main program ----------

def read_batch_file(filename="urls.txt"):
    """Read URLs from a text file, one URL per line."""
    try:
        with open(filename, "r", encoding="utf-8") as file:
            lines = file.read().splitlines()
    except FileNotFoundError:
        print("File not found:", filename)
        print("Make a file called urls.txt next to linkscan.py,")
        print("with one URL on each line, then try BATCH again.")
        return []
    urls = []
    for line in lines:
        line = line.strip()
        if line:
            urls.append(line)
    return urls


def main():
    print("=" * 50)
    print("LinkScan - Phishing URL Analyzer")
    print("Paste a URL and press Enter to check it.")
    print("Type BATCH to check every URL in urls.txt at once.")
    print("Type EXPAND <your own short link> to find its real site.")
    print("Press Enter on an empty line when you are done.")
    print("=" * 50)

    urls = []
    while True:
        url = input("\nEnter URL: ").strip()
        if url == "":
            break
        if url.lower().startswith("expand "):
            short_link = url[7:].strip()
            print("Only expand a short link YOU created yourself.")
            final_url = expand_short_url(short_link)
            if final_url and final_url != short_link:
                print("Now scoring the real address:")
                urls.append(final_url)
                block, score = result_block(final_url)
                print(block)
            continue
        if url.lower() == "batch":
            batch = read_batch_file()
            print("Checked", len(batch), "URLs from urls.txt")
            for link in batch:
                urls.append(link)
                block, score = result_block(link)
                print(block)
            continue
        urls.append(url)
        block, score = result_block(url)
        print(block)

    if not urls:
        print("No URLs were entered. Nothing to save.")
        return

    report = build_report(urls)
    with open("linkscan_report.txt", "w", encoding="utf-8") as file:
        file.write(report)
    print("\nReport saved as: linkscan_report.txt")


main()
