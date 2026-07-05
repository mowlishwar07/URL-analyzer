from urllib.parse import urlparse
import re


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "secure",
    "update",
    "account",
    "bank",
    "paypal",
    "signin",
    "password",
    "confirm"
]

SUSPICIOUS_TLDS = [
    ".xyz",
    ".tk",
    ".ml",
    ".cf",
    ".gq",
    ".top",
    ".click"
]

URL_SHORTENERS = [
    "bit.ly",
    "tinyurl.com",
    "goo.gl",
    "t.co",
    "is.gd",
    "ow.ly"
]


def analyze_url(url):

    score = 0
    reasons = []

    if not url.strip():
        return {
            "score": 0,
            "level": "INVALID",
            "reasons": ["No URL entered."],
            "recommendation": "Please enter a valid URL."
        }

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)

    domain = parsed.netloc.lower()
    full_url = url.lower()

    # HTTP Check
    if parsed.scheme == "http":
        score += 20
        reasons.append("Uses HTTP instead of HTTPS.")

    # URL Length
    if len(url) > 75:
        score += 10
        reasons.append("URL is unusually long.")

    # Too many dots
    if domain.count(".") > 3:
        score += 10
        reasons.append("Contains many subdomains.")

    # Hyphens
    if domain.count("-") >= 2:
        score += 10
        reasons.append("Too many hyphens in domain.")

    # @ Symbol
    if "@" in full_url:
        score += 20
        reasons.append("Contains '@' symbol.")

    # Encoded characters
    if "%" in full_url:
        score += 10
        reasons.append("Contains encoded characters.")

    # IP Address
    if re.search(r"\d+\.\d+\.\d+\.\d+", domain):
        score += 25
        reasons.append("Uses IP address instead of domain.")

    # Suspicious Keywords
    for word in SUSPICIOUS_KEYWORDS:

        if word in full_url:
            score += 10
            reasons.append(f"Suspicious keyword detected: {word}")

    # Suspicious TLD
    for tld in SUSPICIOUS_TLDS:

        if domain.endswith(tld):
            score += 15
            reasons.append(f"Suspicious domain extension: {tld}")

    # URL Shorteners
    for shortener in URL_SHORTENERS:

        if shortener in domain:
            score += 15
            reasons.append("Uses URL shortening service.")

    # Excessive Numbers
    digits = sum(char.isdigit() for char in full_url)

    if digits > 10:
        score += 10
        reasons.append("Contains many numeric characters.")

    # Multiple Slashes
    if full_url.count("/") > 5:
        score += 5
        reasons.append("Contains many URL path segments.")

    # Risk Score Limit
    score = min(score, 100)

    # Threat Level
    if score <= 20:
        level = "SAFE"

    elif score <= 50:
        level = "MEDIUM"

    else:
        level = "HIGH"

    if not reasons:
        reasons.append("No suspicious indicators found.")

    # Recommendation
    if level == "SAFE":

        recommendation = "This URL appears safe."

    elif level == "MEDIUM":

        recommendation = "Proceed with caution before opening."

    else:

        recommendation = "Avoid visiting this URL."

    return {

        "score": score,
        "level": level,
        "reasons": reasons,
        "recommendation": recommendation

    }