"""
SOC Log Analysis Module
Parses security logs and detects threats using rule-based + ML scoring.
"""

import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder
import re
from datetime import datetime
import warnings
warnings.filterwarnings("ignore")


# ── Threat Rule Definitions ───────────────────────────────────────────────────

THREAT_RULES = {
    "brute_force": {
        "desc":     "Multiple failed logins from same IP (>10 in 1 hour)",
        "severity": "HIGH",
        "check":    lambda df: df.groupby("source_ip")["failed_login"].transform("sum") > 10,
    },
    "privilege_escalation": {
        "desc":     "Non-admin account accessing admin resources",
        "severity": "CRITICAL",
        "check":    lambda df: (df["user_role"] == "standard") & (df["resource_type"] == "admin"),
    },
    "data_exfiltration": {
        "desc":     "Large data transfer to external IP (>500 MB)",
        "severity": "CRITICAL",
        "check":    lambda df: (df["data_transferred_mb"] > 500) & (df["is_external_ip"] == 1),
    },
    "off_hours_access": {
        "desc":     "System access during off-hours (10PM–6AM)",
        "severity": "MEDIUM",
        "check":    lambda df: (df["hour"] < 6) | (df["hour"] >= 22),
    },
    "lateral_movement": {
        "desc":     "Single user accessing >5 different hosts in 1 hour",
        "severity": "HIGH",
        "check":    lambda df: df.groupby("user_id")["host"].transform("nunique") > 5,
    },
    "suspicious_process": {
        "desc":     "Execution of known suspicious processes (mimikatz, nmap, etc.)",
        "severity": "CRITICAL",
        "check":    lambda df: df["process_name"].isin([
                        "mimikatz", "nmap", "netcat", "powersploit", "meterpreter",
                        "psexec", "wce", "fgdump"
                    ]),
    },
    "repeated_port_scan": {
        "desc":     "Port scanning behavior detected (>20 unique ports from 1 IP)",
        "severity": "HIGH",
        "check":    lambda df: df.groupby("source_ip")["dest_port"].transform("nunique") > 20,
    },
}

MITRE_MAPPING = {
    "brute_force":           "T1110 — Brute Force",
    "privilege_escalation":  "T1068 — Exploitation for Privilege Escalation",
    "data_exfiltration":     "T1041 — Exfiltration Over C2 Channel",
    "off_hours_access":      "T1078 — Valid Accounts (off-hours)",
    "lateral_movement":      "T1021 — Remote Services",
    "suspicious_process":    "T1055 — Process Injection",
    "repeated_port_scan":    "T1046 — Network Service Discovery",
}


def generate_sample_logs(n=300, seed=99):
    """Generate synthetic SOC event logs."""
    np.random.seed(seed)
    suspicious_processes = ["mimikatz", "nmap", "netcat", "powersploit"]
    normal_processes     = ["chrome", "outlook", "teams", "excel", "notepad",
                            "python", "java", "nginx", "sshd", "cron"]

    data = []
    for i in range(n):
        is_attack = np.random.rand() < 0.12
        hour = np.random.choice([1, 2, 3, 23]) if is_attack else np.random.randint(7, 22)

        data.append({
            "event_id":           f"EVT{i+5000}",
            "timestamp":          pd.Timestamp("2024-06-01") + pd.Timedelta(
                                      hours=int(np.random.randint(0, 720))),
            "source_ip":          f"192.168.{np.random.randint(0,5)}.{np.random.randint(1,254)}"
                                  if not is_attack else f"10.0.{np.random.randint(0,3)}.{np.random.randint(1,50)}",
            "dest_port":          np.random.randint(1, 65535) if is_attack
                                  else np.random.choice([80, 443, 22, 3389, 8080]),
            "user_id":            f"USR{np.random.randint(1, 20):03d}",
            "user_role":          "standard" if np.random.rand() < 0.8 else "admin",
            "resource_type":      "admin" if is_attack and np.random.rand() < 0.4 else "standard",
            "host":               f"HOST{np.random.randint(1, 8 if is_attack else 4):02d}",
            "failed_login":       np.random.randint(5, 20) if is_attack else np.random.randint(0, 2),
            "data_transferred_mb":np.random.uniform(500, 2000) if is_attack and np.random.rand() < 0.3
                                  else np.random.uniform(0, 100),
            "is_external_ip":     1 if is_attack and np.random.rand() < 0.5 else 0,
            "process_name":       np.random.choice(suspicious_processes) if is_attack and np.random.rand() < 0.25
                                  else np.random.choice(normal_processes),
            "hour":               hour,
            "event_type":         np.random.choice(["login", "file_access", "process_exec",
                                                    "network_conn", "data_transfer"]),
            "true_label":         "attack" if is_attack else "normal",
        })

    return pd.DataFrame(data)


def run_soc_analysis(df: pd.DataFrame) -> pd.DataFrame:
    """Run all SOC detection rules + ML anomaly scoring."""

    # Apply each rule
    for rule_name, rule_def in THREAT_RULES.items():
        try:
            df[f"rule_{rule_name}"] = rule_def["check"](df).astype(bool)
        except Exception:
            df[f"rule_{rule_name}"] = False

    rule_cols = [c for c in df.columns if c.startswith("rule_")]
    df["rule_hit_count"] = df[rule_cols].sum(axis=1)
    df["triggered_rules"] = df.apply(
        lambda row: [r.replace("rule_", "") for r in rule_cols if row[r]], axis=1
    )

    # ML anomaly scoring
    features = ["failed_login", "data_transferred_mb", "is_external_ip",
                "hour", "dest_port"]
    X = df[features].fillna(0)
    iso = IsolationForest(contamination=0.12, random_state=42, n_estimators=100)
    df["ml_anomaly_score"] = iso.fit(X).score_samples(X)
    df["ml_flagged"] = iso.predict(X) == -1

    # Severity assignment
    def assign_severity(row):
        if row["rule_hit_count"] >= 2 or (row["ml_flagged"] and row["rule_hit_count"] >= 1):
            return "CRITICAL"
        elif row["ml_flagged"] or row["rule_hit_count"] == 1:
            return "HIGH"
        elif row["ml_anomaly_score"] < -0.15:
            return "MEDIUM"
        else:
            return "LOW"

    df["severity"]    = df.apply(assign_severity, axis=1)
    df["is_alert"]    = df["severity"].isin(["CRITICAL", "HIGH"])

    # MITRE ATT&CK mapping
    df["mitre_tactics"] = df["triggered_rules"].apply(
        lambda rules: [MITRE_MAPPING.get(r, "") for r in rules if r in MITRE_MAPPING]
    )

    return df


def soc_summary(df: pd.DataFrame) -> dict:
    alerts = df[df["is_alert"]]
    rule_hits = pd.Series(
        [r for rules in df["triggered_rules"] for r in rules]
    ).value_counts()

    return {
        "total_events":   len(df),
        "total_alerts":   len(alerts),
        "critical_alerts":len(df[df["severity"] == "CRITICAL"]),
        "high_alerts":    len(df[df["severity"] == "HIGH"]),
        "top_threats":    rule_hits.head(5).to_dict(),
        "affected_users": alerts["user_id"].nunique(),
        "affected_hosts": alerts["host"].nunique(),
    }