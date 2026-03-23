# 🛡️ AI Audit Intelligence Platform

**Automated Compliance & Security Monitoring Tool**
Built for: Altisource AI Apprenticeship Application

---

## 📌 What This Project Does

This tool simulates an enterprise-grade AI system that automates three critical audit functions:

| Module | What it does |
|---|---|
| 💳 Fraud Detection | Detects suspicious financial transactions using ML (Isolation Forest) + 7 rule-based heuristics |
| 📋 SOX Compliance | Automatically runs 7 SOX Section 302/404 controls on financial data |
| 🔍 SOC Log Analysis | Detects cybersecurity threats in system logs with MITRE ATT&CK mapping |

---

## 🚀 How to Run

### 1. Install dependencies
```bash
pip install -r requirements.txt
```

### 2. Launch the dashboard
```bash
streamlit run app.py
```

The app will open at `http://localhost:8501`

---

## 🏗️ Project Structure

```
audit_ai/
├── app.py                        # Main Streamlit dashboard
├── requirements.txt
└── modules/
    ├── fraud_detector.py         # Fraud Anomaly Detection
    ├── sox_checker.py            # SOX Compliance Checker
    └── soc_analyzer.py          # SOC Log Analyzer
```

---

## 🧠 How Each Module Works

### 1. Fraud Detection (`fraud_detector.py`)
- Generates synthetic transaction data (or accepts real CSV)
- Runs **Isolation Forest** (unsupervised ML) to score each transaction
- Applies 7 rule-based checks: high amount, odd hours, rapid repeats, new vendor, cross-border, round amount, split transactions
- Assigns risk levels: CRITICAL / HIGH / MEDIUM / LOW

### 2. SOX Compliance (`sox_checker.py`)
- Tests 7 automated controls from SOX Sections 302 & 404:
  - `SOX-302-01` Segregation of Duties
  - `SOX-302-02` Dual Authorization for large transactions
  - `SOX-404-01` Complete Audit Trail
  - `SOX-404-02` No Backdated Entries
  - `SOX-404-03` Vendor Master Integrity
  - `SOX-404-04` Period Close Compliance
  - `SOX-IT-01`  Access Control
- Returns pass/fail per control with full findings list

### 3. SOC Log Analysis (`soc_analyzer.py`)
- Analyzes security event logs for 7 threat patterns:
  - Brute Force, Privilege Escalation, Data Exfiltration
  - Off-hours Access, Lateral Movement, Suspicious Processes, Port Scanning
- ML anomaly scoring via Isolation Forest
- Each alert mapped to a **MITRE ATT&CK** technique ID

---

## 🔧 Extending the Project

- **Real data**: Replace `generate_sample_data()` calls with `pd.read_csv("your_file.csv")`
- **LLM integration**: Pass flagged findings to Claude API for natural language explanations
- **Email alerts**: Add `smtplib` to send alerts when CRITICAL findings appear
- **Database**: Store results in SQLite using `sqlite3`

---

## 📄 Technologies Used

- Python 3.10+
- scikit-learn (Isolation Forest)
- Streamlit (dashboard UI)
- Plotly (interactive charts)
- Pandas / NumPy