from pathlib import Path
import re
from urllib.parse import urlparse
import joblib
import pandas as pd

try:
    from features import (
        IPV4_PATTERN,
        SUSPICIOUS_KEYWORDS,
        extract_features_df,
        normalize_url,
    )
except ImportError:
    from .features import (
        IPV4_PATTERN,
        SUSPICIOUS_KEYWORDS,
        extract_features_df,
        normalize_url,
    )

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODEL_PATH = PROJECT_ROOT / "models" / "phishing_model.joblib"

URL_REGEX = re.compile(
    r"(?:https?://\S+|www\.\S+|\b[a-zA-Z0-9.-]+\.(?:com|net|org|in|co|info|biz|xyz|online|site|top|click|link)\S*)",
    re.IGNORECASE,
)


def load_model(model_path: Path | str = MODEL_PATH):
    resolved_path = Path(model_path)
    if not resolved_path.is_absolute():
        resolved_path = PROJECT_ROOT / resolved_path

    if not resolved_path.exists():
        raise FileNotFoundError(
            f"Model file '{resolved_path}' nahi mili. Pehle 'python src/train.py' chalayein."
        )
    return joblib.load(resolved_path)


def explain_url_reasons(raw_url: str, feat_row: pd.Series) -> list[str]:
    reasons = []
    norm_url = normalize_url(raw_url)
    parsed = urlparse(norm_url)
    host = (parsed.hostname or "").lower()

    if feat_row["has_ip"] == 1:
        reasons.append("Domain name ki jagah IP address use kiya gaya hai")
    if feat_row["at_symbol_count"] > 0:
        reasons.append("URL mein '@' symbol hai (jo redirect/masking mein use ho sakta hai)")
    if feat_row["hyphen_count"] >= 3:
        reasons.append(f"URL mein hyphens ('-') ki sankhya zyada hai ({int(feat_row['hyphen_count'])})")
    if feat_row["dot_count"] >= 4:
        reasons.append(f"URL mein dots ('.') zyada hain ({int(feat_row['dot_count'])})")
    if feat_row["url_length"] >= 75:
        reasons.append(f"URL kaafi lamba hai ({int(feat_row['url_length'])} characters)")
    if feat_row["digit_ratio"] >= 0.25:
        reasons.append(f"URL mein digits ka ratio kaafi zyada hai ({feat_row['digit_ratio']:.2f})")
    if feat_row["suspicious_keyword_count"] > 0:
        found_kw = [kw for kw in SUSPICIOUS_KEYWORDS if kw in norm_url.lower()]
        reasons.append(f"Suspicious keywords mile: {', '.join(found_kw)}")
    if feat_row["entropy"] >= 4.5:
        reasons.append(f"URL string ki randomness/entropy zyada hai ({feat_row['entropy']:.2f})")
    if not IPV4_PATTERN.match(host) and len(host) > 30:
        reasons.append("Domain name unusually lamba hai")

    if not reasons:
        reasons.append("Lexical/structural pattern mein koi bada suspicious signal nahi mila")
    return reasons


def get_risk_tier(prob: float) -> str:
    if prob >= 0.70:
        return "High Risk"
    if prob >= 0.40:
        return "Medium Risk"
    return "Low Risk"


def predict_url(raw_url: str, model=None, threshold: float = 0.5) -> dict:
    if model is None:
        model = load_model()

    df_input = pd.DataFrame({"url": [raw_url]})
    X_feat = extract_features_df(df_input, url_col="url")

    if hasattr(model, "predict_proba"):
        phishing_prob = float(model.predict_proba(X_feat)[0, 1])
    else:
        pred_val = int(model.predict(X_feat)[0])
        phishing_prob = float(pred_val)

    is_phishing = phishing_prob >= threshold
    label = "Phishing" if is_phishing else "Legitimate"
    risk_tier = get_risk_tier(phishing_prob)
    reasons = explain_url_reasons(raw_url, X_feat.iloc[0])

    return {
        "url": raw_url,
        "prediction": label,
        "phishing_probability": round(phishing_prob, 4),
        "risk_tier": risk_tier,
        "reasons": reasons,
    }


def extract_urls_from_text(text: str) -> list[str]:
    matches = URL_REGEX.findall(text or "")
    cleaned = [m.rstrip(".,!?;:)\"]'") for m in matches]
    return list(dict.fromkeys(cleaned))


def predict_from_sms(text: str, model=None, threshold: float = 0.5) -> list[dict]:
    if model is None:
        model = load_model()
    urls = extract_urls_from_text(text)
    return [predict_url(u, model=model, threshold=threshold) for u in urls]


def scan_csv_file(
    input_csv: str,
    output_csv: str,
    url_col: str = "url",
    threshold: float = 0.5,
    max_rows: int | None = None,
) -> pd.DataFrame:
    model = load_model()
    df = pd.read_csv(input_csv)
    if url_col not in df.columns:
        raise ValueError(f"Column '{url_col}' CSV mein nahi mila.")

    if max_rows is not None:
        df = df.head(max_rows).copy()

    results = [
        predict_url(str(u), model=model, threshold=threshold) for u in df[url_col]
    ]
    res_df = pd.DataFrame(results)
    res_df["reasons"] = res_df["reasons"].apply(lambda r: " | ".join(r))

    out_path = Path(output_csv)
    if not out_path.is_absolute():
        out_path = PROJECT_ROOT / out_path
    out_path.parent.mkdir(parents=True, exist_ok=True)
    res_df.to_csv(out_path, index=False)
    return res_df


if __name__ == "__main__":
    clf = load_model()

    test_urls = [
        "https://www.wikipedia.org/wiki/Machine_learning",
        "http://192.168.0.99/bank-login/verify-kyc-update?session=982371",
        "secure-account-confirm-bonus.xyz/signin",
    ]

    print("=== Single URL Predictions ===")
    for u in test_urls:
        res = predict_url(u, model=clf)
        print(f"\nURL: {res['url']}")
        print(f"Result: {res['prediction']} | Prob: {res['phishing_probability']} | {res['risk_tier']}")
        print("Reasons:", "; ".join(res["reasons"]))

    sample_sms = (
        "Alert: Your bank account KYC is pending. Verify immediately at "
        "http://bank-kyc-update-secure.com/verify or check https://www.rbi.org.in"
    )
    print("\n=== SMS Link Scan ===")
    for item in predict_from_sms(sample_sms, model=clf):
        print(f"- {item['url']} -> {item['prediction']} ({item['phishing_probability']}) [{item['risk_tier']}]")

    print("\n=== CSV Scan Test (First 10 Rows) ===")
    scanned = scan_csv_file(
        "data/url_dataset.csv",
        "data/scanned_sample.csv",
        max_rows=10,
    )
    print(f"Total scanned: {len(scanned)} | Saved to data/scanned_sample.csv")
    print(scanned[["url", "prediction", "phishing_probability", "risk_tier"]])