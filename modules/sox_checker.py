"""
SOX Compliance Checker Module
Automates key SOX Section 302 / 404 control checks on financial transaction data.
"""

import pandas as pd
import numpy as np
from dataclasses import dataclass, field
from typing import List, Dict
import warnings
warnings.filterwarnings("ignore")


# ── Control Definitions ───────────────────────────────────────────────────────

@dataclass
class ControlResult:
    control_id:   str
    control_name: str
    status:       str          # PASS | FAIL | WARNING
    findings:     List[str]    = field(default_factory=list)
    severity:     str          = "LOW"   # LOW | MEDIUM | HIGH | CRITICAL
    affected_rows: int         = 0


SOX_CONTROLS = [
    {
        "id":   "SOX-302-01",
        "name": "Segregation of Duties — Approver ≠ Initiator",
        "desc": "No transaction should be both initiated and approved by the same person.",
    },
    {
        "id":   "SOX-302-02",
        "name": "Dual Authorization for Large Transactions",
        "desc": "Transactions above ₹1,00,000 require two approvers.",
    },
    {
        "id":   "SOX-404-01",
        "name": "Complete Audit Trail",
        "desc": "Every transaction must have an initiator, approver, and timestamp.",
    },
    {
        "id":   "SOX-404-02",
        "name": "No Backdated Entries",
        "desc": "Transaction posting date must not be before transaction date.",
    },
    {
        "id":   "SOX-404-03",
        "name": "Vendor Master Integrity",
        "desc": "All vendors must be on the approved vendor list.",
    },
    {
        "id":   "SOX-404-04",
        "name": "Period Close Compliance",
        "desc": "No entries should be posted after period close date.",
    },
    {
        "id":   "SOX-IT-01",
        "name": "Access Control — Finance System",
        "desc": "Only Finance department users should post journal entries.",
    },
]


def generate_sample_sox_data(n=150, seed=7):
    """Generate synthetic SOX audit data."""
    np.random.seed(seed)
    approved_vendors = [f"VND{i:03d}" for i in range(1, 40)]

    data = []
    for i in range(n):
        initiator = f"EMP{np.random.randint(1, 30):03d}"
        # introduce SoD violation in ~8% of records
        approver  = initiator if np.random.rand() < 0.08 else f"EMP{np.random.randint(30, 60):03d}"

        txn_date  = pd.Timestamp("2024-01-01") + pd.Timedelta(days=int(np.random.randint(0, 365)))
        # introduce backdating in ~5%
        post_date = txn_date - pd.Timedelta(days=int(np.random.randint(1, 10))) \
                    if np.random.rand() < 0.05 else txn_date + pd.Timedelta(days=int(np.random.randint(0, 3)))

        amount    = round(np.random.lognormal(9, 1.5), 2)
        # large txn: only 1 approver in ~15% of large cases
        n_approvers = 1 if (amount > 100_000 and np.random.rand() < 0.15) else 2

        # unapproved vendor in ~6%
        vendor = f"VND{np.random.randint(38, 50):03d}" if np.random.rand() < 0.06 \
                 else np.random.choice(approved_vendors)

        # missing audit fields in ~4%
        has_timestamp = np.random.rand() > 0.04

        # post after period close in ~5%
        period_close  = pd.Timestamp("2024-12-31")
        post_after_close = np.random.rand() < 0.05

        # non-finance posting journal entries in ~7%
        department = np.random.choice(["Finance", "HR", "IT", "Ops", "Legal"],
                                      p=[0.60, 0.10, 0.12, 0.10, 0.08])
        entry_type = "journal" if np.random.rand() < 0.3 else "payment"

        data.append({
            "txn_id":           f"TXN{i+1000}",
            "initiator":        initiator,
            "approver":         approver,
            "n_approvers":      n_approvers,
            "amount":           amount,
            "txn_date":         txn_date,
            "post_date":        post_date,
            "vendor_id":        vendor,
            "has_timestamp":    has_timestamp,
            "post_after_close": post_after_close,
            "department":       department,
            "entry_type":       entry_type,
            "period_close":     period_close,
        })

    return pd.DataFrame(data)


def run_sox_checks(df: pd.DataFrame) -> List[ControlResult]:
    """Run all SOX controls against the dataframe. Returns list of ControlResult."""
    results = []
    approved_vendors = {f"VND{i:03d}" for i in range(1, 40)}

    # SOX-302-01: Segregation of Duties
    sod_violations = df[df["initiator"] == df["approver"]]
    results.append(ControlResult(
        control_id   = "SOX-302-01",
        control_name = "Segregation of Duties",
        status       = "FAIL" if len(sod_violations) > 0 else "PASS",
        findings     = [f"TXN {r['txn_id']}: initiated & approved by {r['initiator']}"
                        for _, r in sod_violations.iterrows()][:10],
        severity     = "CRITICAL" if len(sod_violations) > 0 else "LOW",
        affected_rows= len(sod_violations),
    ))

    # SOX-302-02: Dual Authorization
    large_single = df[(df["amount"] > 100_000) & (df["n_approvers"] < 2)]
    results.append(ControlResult(
        control_id   = "SOX-302-02",
        control_name = "Dual Authorization for Large Transactions",
        status       = "FAIL" if len(large_single) > 0 else "PASS",
        findings     = [f"TXN {r['txn_id']}: ₹{r['amount']:,.0f} — only 1 approver"
                        for _, r in large_single.iterrows()][:10],
        severity     = "HIGH" if len(large_single) > 0 else "LOW",
        affected_rows= len(large_single),
    ))

    # SOX-404-01: Audit Trail
    missing = df[~df["has_timestamp"]]
    results.append(ControlResult(
        control_id   = "SOX-404-01",
        control_name = "Complete Audit Trail",
        status       = "FAIL" if len(missing) > 0 else "PASS",
        findings     = [f"TXN {r['txn_id']}: missing timestamp" for _, r in missing.iterrows()][:10],
        severity     = "HIGH" if len(missing) > 0 else "LOW",
        affected_rows= len(missing),
    ))

    # SOX-404-02: Backdating
    backdated = df[df["post_date"] < df["txn_date"]]
    results.append(ControlResult(
        control_id   = "SOX-404-02",
        control_name = "No Backdated Entries",
        status       = "FAIL" if len(backdated) > 0 else "PASS",
        findings     = [f"TXN {r['txn_id']}: posted {r['post_date'].date()} before txn {r['txn_date'].date()}"
                        for _, r in backdated.iterrows()][:10],
        severity     = "HIGH" if len(backdated) > 0 else "LOW",
        affected_rows= len(backdated),
    ))

    # SOX-404-03: Vendor Integrity
    bad_vendors = df[~df["vendor_id"].isin(approved_vendors)]
    results.append(ControlResult(
        control_id   = "SOX-404-03",
        control_name = "Vendor Master Integrity",
        status       = "FAIL" if len(bad_vendors) > 0 else "PASS",
        findings     = [f"TXN {r['txn_id']}: unapproved vendor {r['vendor_id']}"
                        for _, r in bad_vendors.iterrows()][:10],
        severity     = "CRITICAL" if len(bad_vendors) > 0 else "LOW",
        affected_rows= len(bad_vendors),
    ))

    # SOX-404-04: Period Close
    post_close = df[df["post_after_close"]]
    results.append(ControlResult(
        control_id   = "SOX-404-04",
        control_name = "Period Close Compliance",
        status       = "FAIL" if len(post_close) > 0 else "PASS",
        findings     = [f"TXN {r['txn_id']}: posted after period close"
                        for _, r in post_close.iterrows()][:10],
        severity     = "MEDIUM" if len(post_close) > 0 else "LOW",
        affected_rows= len(post_close),
    ))

    # SOX-IT-01: Access Control
    bad_access = df[(df["entry_type"] == "journal") & (df["department"] != "Finance")]
    results.append(ControlResult(
        control_id   = "SOX-IT-01",
        control_name = "Access Control — Finance System",
        status       = "FAIL" if len(bad_access) > 0 else "PASS",
        findings     = [f"TXN {r['txn_id']}: {r['department']} dept posted journal entry"
                        for _, r in bad_access.iterrows()][:10],
        severity     = "HIGH" if len(bad_access) > 0 else "LOW",
        affected_rows= len(bad_access),
    ))

    return results


def sox_summary(results: List[ControlResult]) -> dict:
    passed  = [r for r in results if r.status == "PASS"]
    failed  = [r for r in results if r.status == "FAIL"]
    critical= [r for r in results if r.severity == "CRITICAL"]
    return {
        "total_controls": len(results),
        "passed":         len(passed),
        "failed":         len(failed),
        "critical":       len(critical),
        "compliance_pct": round(len(passed) / len(results) * 100, 1),
    }