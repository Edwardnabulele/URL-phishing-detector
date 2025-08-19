from urllib.parse import urlparse

# Brand names to check against (extend as needed)
BRANDS = {"paypal", "amazon", "microsoft", "bankofengland"}

# Minimal homoglyph substitutions often seen in phishing
SUBS = {"l": "1", "i": "1", "o": "0", "s": "5", "a": "4", "e": "3"}


def _normalize_domain(url: str) -> str:
    """Return lowercased netloc; add scheme if missing."""
    p = urlparse(url)
    if not p.netloc:
        p = urlparse("http://" + url)
    return p.netloc.lower()


def _looks_like_substitution(brand: str, domain: str) -> bool:
    """
    Detect simple single-character substitutions of a brand
    inside the domain (e.g., paypa1, amaz0n) while the clean brand
    string does not appear.
    """
    for idx, ch in enumerate(brand):
        if ch in SUBS:
            modified = brand[:idx] + SUBS[ch] + brand[idx + 1 :]
            if modified in domain and brand not in domain:
                return True
    return False


def _too_many_subdomains(domain: str) -> bool:
    """
    Flag deep subdomain chains (e.g., a.b.c.d.tld).
    Heuristic: >3 labels after stripping 'www'.
    """
    labels = [lbl for lbl in domain.split(".") if lbl]
    if labels and labels[0] == "www":
        labels = labels[1:]
    return len(labels) > 3


def is_phishing(url: str) -> bool:
    """Determine if a URL is likely phishing using lightweight heuristics."""
    try:
        domain = _normalize_domain(url)

        # Rule 1: Character-substitution of brand names
        for brand in BRANDS:
            if _looks_like_substitution(brand, domain):
                return True

        # Rule 2: Suspicious hyphenation with brand tokens (e.g., login-paypal.com)
        if any(f"-{brand}." in domain for brand in BRANDS):
            return True

        # Rule 3: Excessive subdomain depth (e.g., verify.security.amazon.example.com)
        if _too_many_subdomains(domain):
            return True

        return False
    except Exception:
        # For malformed inputs or parsing errors, default to non-phishing (avoid noisy FPs here)
        return False


if __name__ == "__main__":
    import sys

    # If URLs are provided as CLI args, check those; otherwise use sample set
    urls = (
        sys.argv[1:]
        if len(sys.argv) > 1
        else [
            "https://paypa1.com/login",              # substitution
            "https://login-paypal.com",              # hyphen trick
            "https://amazon.verify.security.com",    # deep subdomains
            "https://real-paypal.com",               # legitimate
            "paypal.com",                            # missing scheme handled
        ]
    )

    for u in urls:
        verdict = "PHISHING" if is_phishing(u) else "Legitimate"
        print(f"{u} → {verdict}")
