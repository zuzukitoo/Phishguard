from urllib.parse import urlparse
import whois
from datetime import datetime

def analyze_url(url):
    risk = 0
    reasons = []

    try:
        parsed = urlparse(url)
        domain = parsed.netloc.replace("www.", "")
        domain = domain.replace("www.", "")
        if not domain:
            return 50, ["Invalid URL format"]

        if parsed.scheme != "https":
            risk += 20
            reasons.append("No HTTPS (insecure connection)")

        if len(url) > 75:
            risk += 10
            reasons.append("URL is unusually long")

        if "@" in url:
            risk += 40
            reasons.append("URL contains '@' (masking attack)")

        if "-" in domain:
            risk += 10
            reasons.append("Domain contains hyphens")

        try:
            w = whois.whois(domain)

            creation_date = w.creation_date

            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            if creation_date:
                age_days = (datetime.now() - creation_date).days

                if age_days < 90:
                    risk += 30
                    reasons.append(f"New domain ({age_days} days old)")
            else:
                risk += 10
                reasons.append("WHOIS: no creation date found")

        except Exception:
            risk += 10
            reasons.append("WHOIS unavailable (skipped safely)")

    except Exception:
        return 50, ["URL parsing failed"]

    return risk, reasons