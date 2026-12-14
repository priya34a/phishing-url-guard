import math
import re
from urllib.parse import urlparse
import pandas as pd

SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "kyc",
    "update",
    "secure",
    "account",
    "bank",
    "confirm",
    "signin",
    "free",
    "bonus",
]

IPV4_PATTERN = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def normalize_url(raw_url: str) -> str:
    url = str(raw_url).strip()
    if not url:
        return ""
    # Agar scheme (http:// ya https://) nahi hai toh http:// jod dein
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1

    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 6)


def get_root_domain(raw_url: str) -> str:
    norm_url = normalize_url(raw_url)
    try:
        parsed = urlparse(norm_url)
        host = (parsed.hostname or "").lower().strip(".")
        if not host:
            return "unknown"
        if IPV4_PATTERN.match(host):
            return host
        parts = host.split(".")
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return host
    except Exception:
        return "unknown"


def extract_single_url_features(raw_url: str) -> dict:
    norm_url = normalize_url(raw_url)
    parsed = urlparse(norm_url)

    host = (parsed.hostname or "").lower()
    path = parsed.path or ""

    url_len = len(norm_url)
    domain_len = len(host)
    path_len = len(path)

    dot_count = norm_url.count(".")
    hyphen_count = norm_url.count("-")
    at_symbol_count = norm_url.count("@")

    digits = sum(ch.isdigit() for ch in norm_url)
    digit_ratio = (digits / url_len) if url_len > 0 else 0.0

    has_ip = 1 if IPV4_PATTERN.match(host) else 0

    lower_url = norm_url.lower()
    keyword_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)

    entropy = calculate_entropy(norm_url)

    return {
        "url_length": url_len,
        "domain_length": domain_len,
        "path_length": path_len,
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "at_symbol_count": at_symbol_count,
        "digit_ratio": round(digit_ratio, 6),
        "has_ip": has_ip,
        "suspicious_keyword_count": keyword_count,
        "entropy": entropy,
    }


def extract_features_df(df: pd.DataFrame, url_col: str = "url") -> pd.DataFrame:
    feature_rows = [extract_single_url_features(u) for u in df[url_col]]
    return pd.DataFrame(feature_rows, index=df.index)


if __name__ == "__main__":
    sample_df = pd.DataFrame({
        "url": [
            "https://www.google.com",
            "http://192.168.1.25/login/verify-account?id=8492",
            "bank-update-kyc-secure.com/confirm",
        ]
    })
    print(extract_features_df(sample_df))