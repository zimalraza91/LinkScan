# LinkScan - Step 6: Safe short-link expansion (HEAD only)
# Zimal - PNY Trainings, Phishing URL Analyzer
#
# What this step does:
#   A short link like bit.ly/abc123 hides the real site.
#   This step asks the short-link site, "where do you go?",
#   WITHOUT downloading the page. That question is called a
#   HEAD request: the server only sends back the address,
#   never the page itself. So the suspicious page is never
#   opened, and nothing from it is ever downloaded.
#
# Safety rule - read this first:
#   Only expand a short link YOU created yourself (for example,
#   make a bit.ly link that points to your own test page, like
#   example.com). Never expand a short link from a strange
#   email or message - just knowing where it goes is not worth
#   touching it. If you have no short link of your own, just
#   press Enter at the prompt and this file will only show
#   the detection part, with no network call at all.
#
# How it works, in short:
#   1. is_shortener() checks the host is a known shortener.
#      If it is not, we stop - nothing to expand.
#   2. _follow_head() sends one HEAD request with a 5-second
#      limit. Python follows the redirect for us and tells us
#      the final address (response.geturl()).
#   3. You paste that final address back into linkscan.py,
#      and the normal 11 checks score the REAL site.

from urllib.parse import urlparse
from urllib.request import Request, urlopen
from urllib.error import URLError, HTTPError
import ssl

# --- Certificate list for the HEAD request ---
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

# Same shortener list as linkscan.py and Step 5.
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorte.st",
}


def is_shortener(host):
    """True if the host is a known URL shortener, like bit.ly."""
    if not host:
        return False
    return host.lower() in SHORTENERS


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
        print("Now paste that address into linkscan.py to check it.")
    return final_url


# ---------- Try it yourself ----------

if __name__ == "__main__":
    # First, the safe part with no network at all:
    print("Test 1 - a normal link (no network call):")
    expand_short_url("https://google.com")
    print("-" * 50)
    print("Test 2 - a short link (only with YOUR OWN short link):")
    print("Make a short link yourself first, pointing to a page")
    print("you own, like example.com. Then paste it below.")
    print("Press Enter with nothing typed to skip the live test.")
    mine = input("Your short link (or Enter to skip): ").strip()
    if mine:
        expand_short_url(mine)
    else:
        print("Skipped - no network call was made.")
    print("-" * 50)
    print("Done. Shortener detection + HEAD expansion is Step 6.")
