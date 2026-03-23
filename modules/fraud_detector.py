"""
Fraud Anomaly Detection Module
Uses Isolation Forest + rule-based heuristics to flag suspicious transactions.
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from datetime import datetime, time
import warnings
warnings.filterwarnings("ignore")


# ── Rule-based flags ──────────────────────────────────────────────────────────

RULES = {
    "high_amount":        lambda r: r["amount"] > 50_000,
    "round_amount":       lambda r: r["amount"] % 1000 == 0 and r["amount"] >= 5_000,
    "odd_hours":          lambda r: r["hour"] < 6 or r["hour"] > 22,
    "rapid_repeat":       lambda r: r["txn_per_day"] > 10,
    "new_vendor":         lambda r: r["vendor_age_days"] < 30,
    "cross_border":       lambda r: r["is_cross_border"] == 1,
    "split_transaction":  lambda r: r["amount"] < 10_000 and r["txn_per_day"] > 5,
}


def generate_sample_data(n=200, seed=42):
    """Generate synthetic transaction data for demo."""
    np.random.seed(seed)
    normal = n - 20
    fraud  = 20

    data = []

    # Normal transactions
    for _ in range(normal):
        data.append({
            "txn_id":          f"TXN{np.random.randint(10000,99999)}",
            "amount":          round(np.random.lognormal(8, 1.2), 2),
            "hour":            np.random.randint(8, 20),
            "txn_per_day":     np.random.randint(1, 5),
            "vendor_age_days": np.random.randint(60, 3000),
            "is_cross_border": 0,
            "department":      np.random.choice(["Finance","HR","IT","Ops"]),
            "label":           "normal",
        })

    # Fraudulent transactions
    for _ in range(fraud):
        data.append({
            "txn_id":          f"TXN{np.random.randint(10000,99999)}",
            "amount":          round(np.random.choice([
                                   np.random.uniform(80000, 200000),
                                   round(np.random.randint(5, 200) * 1000, 2),
                               ]), 2),
            "hour":            np.random.choice([1, 2, 3, 23]),
            "txn_per_day":     np.random.randint(12, 25),
            "vendor_age_days": np.random.randint(1, 25),
            "is_cross_border": 1,
            "department":      np.random.choice(["Finance","HR","IT","Ops"]),
            "label":           "fraud",
        })

    return pd.DataFrame(data).sample(frac=1, random_state=seed).reset_index(drop=True)


def run_fraud_detection(df: pd.DataFrame) -> pd.DataFrame:
    """
    Run ML + rule-based fraud detection on transaction dataframe.
    Returns df with added columns: ml_score, rule_flags, risk_level, is_flagged
    """
    features = ["amount", "hour", "txn_per_day", "vendor_age_days", "is_cross_border"]
    X = df[features].copy()

    # ML: Isolation Forest
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    iso = IsolationForest(contamination=0.10, random_state=42, n_estimators=100)
    iso.fit(X_scaled)
    df["ml_score"]    = iso.score_samples(X_scaled)          # lower = more anomalous
    df["ml_flagged"]  = iso.predict(X_scaled) == -1           # True = anomaly

    # Rule-based flags
    def get_flags(row):
        return [name for name, fn in RULES.items() if fn(row)]

    df["rule_flags"] = df.apply(get_flags, axis=1)
    df["rule_count"] = df["rule_flags"].apply(len)

    # Combined risk score
    def risk_level(row):
        if row["ml_flagged"] and row["rule_count"] >= 2:
            return "CRITICAL"
        elif row["ml_flagged"] or row["rule_count"] >= 2:
            return "HIGH"
        elif row["rule_count"] == 1:
            return "MEDIUM"
        else:
            return "LOW"

    df["risk_level"] = df.apply(risk_level, axis=1)
    df["is_flagged"]  = df["risk_level"].isin(["CRITICAL", "HIGH"])

    return df


def fraud_summary(df: pd.DataFrame) -> dict:
    """Return a summary dict for the dashboard."""
    flagged = df[df["is_flagged"]]
    return {
        "total_transactions":  len(df),
        "flagged_count":       len(flagged),
        "critical_count":      len(df[df["risk_level"] == "CRITICAL"]),
        "high_count":          len(df[df["risk_level"] == "HIGH"]),
        "flagged_amount":      round(flagged["amount"].sum(), 2),
        "top_departments":     flagged["department"].value_counts().to_dict(),
        "top_rules":           pd.Series(
                                   [r for flags in flagged["rule_flags"] for r in flags]
                               ).value_counts().head(5).to_dict(),
    }