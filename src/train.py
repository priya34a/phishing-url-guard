from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from features import extract_features_df, get_root_domain

DATA_PATH = Path("data/url_dataset.csv")
MODEL_DIR = Path("models")
MODEL_PATH = MODEL_DIR / "phishing_model.joblib"
SAMPLE_SIZE = 60000  # Pehle fast test ke liye; baad mein bada sakti hain


def load_and_clean_data(path: Path, sample_size: int = SAMPLE_SIZE) -> pd.DataFrame:
    df = pd.read_csv(path)
    df = df.dropna(subset=["url", "type"]).drop_duplicates(subset=["url"]).copy()

    label_map = {"legitimate": 0, "phishing": 1}
    df["label"] = df["type"].astype(str).str.strip().str.lower().map(label_map)
    df = df.dropna(subset=["label"]).copy()
    df["label"] = df["label"].astype(int)

    if sample_size and len(df) > sample_size:
        df = df.sample(n=sample_size, random_state=42).reset_index(drop=True)
    else:
        df = df.reset_index(drop=True)

    df["root_domain"] = df["url"].apply(get_root_domain)
    return df


def main() -> None:
    print("1. Loading and cleaning dataset...")
    df = load_and_clean_data(DATA_PATH, SAMPLE_SIZE)
    print(f"   Using {len(df)} rows | Phishing ratio: {df['label'].mean():.2%}")

    print("2. Extracting features...")
    X = extract_features_df(df, url_col="url")
    y = df["label"]
    groups = df["root_domain"]

    print("3. Splitting data by root domain (GroupShuffleSplit)...")
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(splitter.split(X, y, groups=groups))

    X_train, X_test = X.iloc[train_idx], X.iloc[test_idx]
    y_train, y_test = y.iloc[train_idx], y.iloc[test_idx]

    models = {
        "LogisticRegression": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(max_iter=1000, random_state=42)),
        ]),
        "RandomForest": RandomForestClassifier(
            n_estimators=120,
            max_depth=18,
            n_jobs=-1,
            random_state=42,
        ),
        "HistGradientBoosting": HistGradientBoostingClassifier(
            max_iter=150,
            learning_rate=0.08,
            random_state=42,
        ),
        "MLP": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", MLPClassifier(hidden_layer_sizes=(64, 32), max_iter=30, random_state=42)),
        ]),
    }

    best_name = None
    best_model = None
    best_f1 = -1.0

    print("\n4. Training and comparing models:")
    print(f"{'Model':<22} {'Precision':>10} {'Recall':>10} {'F1':>10} {'ROC-AUC':>10}")
    print("-" * 66)

    for name, model in models.items():
        model.fit(X_train, y_train)
        y_pred = model.predict(X_test)

        if hasattr(model, "predict_proba"):
            y_proba = model.predict_proba(X_test)[:, 1]
        else:
            y_proba = model.decision_function(X_test)

        prec = precision_score(y_test, y_pred, zero_division=0)
        rec = recall_score(y_test, y_pred, zero_division=0)
        f1 = f1_score(y_test, y_pred, zero_division=0)
        auc = roc_auc_score(y_test, y_proba)

        print(f"{name:<22} {prec:>10.4f} {rec:>10.4f} {f1:>10.4f} {auc:>10.4f}")

        if f1 > best_f1:
            best_f1 = f1
            best_name = name
            best_model = model

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_model, MODEL_PATH)
    print(f"\n5. Best model '{best_name}' (F1={best_f1:.4f}) saved to {MODEL_PATH}")


if __name__ == "__main__":
    main()