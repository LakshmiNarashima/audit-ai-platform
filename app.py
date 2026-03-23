"""
AI Compliance & Audit Automation Tool
======================================
Streamlit dashboard integrating:
  1. Fraud Anomaly Detection
  2. SOX Compliance Checker
  3. SOC Log Analyzer
"""

import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
import sys
import os

sys.path.insert(0, os.path.dirname(__file__))

from modules.fraud_detector import (
    generate_sample_data, run_fraud_detection, fraud_summary
)
from modules.sox_checker import (
    generate_sample_sox_data, run_sox_checks, sox_summary
)
from modules.soc_analyzer import (
    generate_sample_logs, run_soc_analysis, soc_summary
)

# ── Page Config ───────────────────────────────────────────────────────────────

st.set_page_config(
    page_title="AI Audit Intelligence Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ── Custom CSS ────────────────────────────────────────────────────────────────

st.markdown("""
<style>
  @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;600&family=IBM+Plex+Sans:wght@300;400;600;700&display=swap');

  html, body, [class*="css"] { font-family: 'IBM Plex Sans', sans-serif; }
  h1,h2,h3 { font-family: 'IBM Plex Mono', monospace; }

  .metric-card {
      background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
      border: 1px solid #334155;
      border-radius: 12px;
      padding: 18px 20px;
      text-align: center;
  }
  .metric-value { font-size: 2rem; font-weight: 700; font-family: 'IBM Plex Mono', monospace; }
  .metric-label { font-size: 0.8rem; color: #94a3b8; letter-spacing: 0.08em; text-transform: uppercase; margin-top: 4px; }
  .critical { color: #f43f5e; }
  .high     { color: #fb923c; }
  .medium   { color: #facc15; }
  .low      { color: #4ade80; }
  .pass     { color: #4ade80; }
  .fail     { color: #f43f5e; }

  .finding-item {
      background: #1e293b;
      border-left: 3px solid #f43f5e;
      padding: 8px 12px;
      margin: 4px 0;
      border-radius: 0 6px 6px 0;
      font-family: 'IBM Plex Mono', monospace;
      font-size: 0.78rem;
      color: #cbd5e1;
  }
  .stTabs [data-baseweb="tab-list"] { gap: 8px; }
  .stTabs [data-baseweb="tab"] {
      font-family: 'IBM Plex Mono', monospace;
      font-size: 0.85rem;
      border-radius: 8px 8px 0 0;
  }
</style>
""", unsafe_allow_html=True)

# ── Sidebar ───────────────────────────────────────────────────────────────────

with st.sidebar:
    st.markdown("## 🛡️ AI Audit Platform")
    st.markdown("*Altisource — Compliance AI*")
    st.divider()

    module = st.radio(
        "Select Module",
        ["🏠 Overview", "💳 Fraud Detection", "📋 SOX Compliance", "🔍 SOC Analysis"],
    )
    st.divider()

    n_transactions = st.slider("Transactions to analyze", 100, 500, 200, 50)
    n_sox_records  = st.slider("SOX audit records",       50,  300, 150, 50)
    n_log_events   = st.slider("Log events",              100, 600, 300, 50)

    if st.button("🔄 Run All Analyses", type="primary", use_container_width=True):
        st.session_state["run"] = True

# ── Data Loading (cached) ─────────────────────────────────────────────────────

@st.cache_data
def load_all(n_t, n_s, n_l):
    # Fraud
    fraud_df = run_fraud_detection(generate_sample_data(n_t))
    f_sum    = fraud_summary(fraud_df)

    # SOX
    sox_df   = generate_sample_sox_data(n_s)
    sox_res  = run_sox_checks(sox_df)
    s_sum    = sox_summary(sox_res)

    # SOC
    soc_df   = run_soc_analysis(generate_sample_logs(n_l))
    sc_sum   = soc_summary(soc_df)

    return fraud_df, f_sum, sox_df, sox_res, s_sum, soc_df, sc_sum


fraud_df, f_sum, sox_df, sox_res, s_sum, soc_df, sc_sum = load_all(
    n_transactions, n_sox_records, n_log_events
)

# ── OVERVIEW ─────────────────────────────────────────────────────────────────

if module == "🏠 Overview":
    st.title("AI Audit Intelligence Platform")
    st.caption("Automated Fraud Detection · SOX Compliance · SOC Log Analysis")
    st.divider()

    col1, col2, col3, col4, col5, col6 = st.columns(6)

    def metric_card(col, value, label, css_class=""):
        col.markdown(f"""
        <div class="metric-card">
          <div class="metric-value {css_class}">{value}</div>
          <div class="metric-label">{label}</div>
        </div>""", unsafe_allow_html=True)

    metric_card(col1, f_sum["flagged_count"],   "Fraud Alerts",      "critical")
    metric_card(col2, f_sum["critical_count"],  "Critical Fraud",    "critical")
    metric_card(col3, f"{s_sum['compliance_pct']}%", "SOX Compliance", "pass" if s_sum["compliance_pct"] > 70 else "fail")
    metric_card(col4, s_sum["failed"],          "SOX Failures",      "high")
    metric_card(col5, sc_sum["total_alerts"],   "SOC Alerts",        "high")
    metric_card(col6, sc_sum["critical_alerts"],"Critical Threats",  "critical")

    st.markdown("&nbsp;")

    col_a, col_b, col_c = st.columns(3)

    # Fraud risk distribution
    with col_a:
        st.subheader("Fraud Risk Distribution")
        risk_counts = fraud_df["risk_level"].value_counts()
        colors = {"CRITICAL": "#f43f5e", "HIGH": "#fb923c", "MEDIUM": "#facc15", "LOW": "#4ade80"}
        fig = px.pie(
            values=risk_counts.values,
            names=risk_counts.index,
            color=risk_counts.index,
            color_discrete_map=colors,
            hole=0.5,
        )
        fig.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#e2e8f0",
            margin=dict(t=10, b=10, l=10, r=10),
            showlegend=True,
            legend=dict(font=dict(size=11)),
        )
        st.plotly_chart(fig, use_container_width=True)

    # SOX control status
    with col_b:
        st.subheader("SOX Control Status")
        sox_status_df = pd.DataFrame([{
            "Control": r.control_id,
            "Status":  r.status,
            "Severity":r.severity,
            "Affected":r.affected_rows,
        } for r in sox_res])

        fig2 = px.bar(
            sox_status_df,
            x="Control", y="Affected",
            color="Status",
            color_discrete_map={"PASS": "#4ade80", "FAIL": "#f43f5e", "WARNING": "#facc15"},
            text="Affected",
        )
        fig2.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#e2e8f0",
            margin=dict(t=10, b=10, l=10, r=10),
            xaxis_tickangle=-30,
            showlegend=True,
        )
        st.plotly_chart(fig2, use_container_width=True)

    # SOC severity
    with col_c:
        st.subheader("SOC Alert Severity")
        sev_counts = soc_df["severity"].value_counts()
        fig3 = px.bar(
            x=sev_counts.index,
            y=sev_counts.values,
            color=sev_counts.index,
            color_discrete_map={"CRITICAL":"#f43f5e","HIGH":"#fb923c","MEDIUM":"#facc15","LOW":"#4ade80"},
            text=sev_counts.values,
        )
        fig3.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#e2e8f0",
            margin=dict(t=10, b=10, l=10, r=10),
            showlegend=False,
        )
        st.plotly_chart(fig3, use_container_width=True)

# ── FRAUD DETECTION ───────────────────────────────────────────────────────────

elif module == "💳 Fraud Detection":
    st.title("💳 Fraud Anomaly Detection")
    st.caption("Isolation Forest ML + Rule-based heuristics")
    st.divider()

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Transactions", f_sum["total_transactions"])
    c2.metric("Flagged",            f_sum["flagged_count"],  delta=f"-{round(f_sum['flagged_count']/f_sum['total_transactions']*100,1)}% of total", delta_color="inverse")
    c3.metric("Critical",           f_sum["critical_count"])
    c4.metric("Flagged Amount",     f"₹{f_sum['flagged_amount']:,.0f}")

    st.markdown("&nbsp;")

    tab1, tab2, tab3 = st.tabs(["📊 Visuals", "🚨 Flagged Transactions", "📁 Full Data"])

    with tab1:
        col1, col2 = st.columns(2)

        with col1:
            # Amount distribution
            fig = px.histogram(
                fraud_df, x="amount", color="risk_level", nbins=50,
                color_discrete_map={"CRITICAL":"#f43f5e","HIGH":"#fb923c","MEDIUM":"#facc15","LOW":"#4ade80"},
                title="Transaction Amount Distribution by Risk",
                log_y=True,
            )
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#e2e8f0")
            st.plotly_chart(fig, use_container_width=True)

        with col2:
            # Rule trigger breakdown
            rule_hits = pd.Series(
                [r for flags in fraud_df["rule_flags"] for r in flags]
            ).value_counts()
            fig2 = px.bar(
                x=rule_hits.values, y=rule_hits.index,
                orientation="h",
                title="Rule Trigger Frequency",
                color=rule_hits.values,
                color_continuous_scale="RdYlGn_r",
            )
            fig2.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#e2e8f0", showlegend=False, coloraxis_showscale=False)
            st.plotly_chart(fig2, use_container_width=True)

        # Scatter: ML score vs amount
        fig3 = px.scatter(
            fraud_df, x="amount", y="ml_score",
            color="risk_level", size="rule_count",
            color_discrete_map={"CRITICAL":"#f43f5e","HIGH":"#fb923c","MEDIUM":"#facc15","LOW":"#4ade80"},
            hover_data=["txn_id","department","rule_flags"],
            title="ML Anomaly Score vs Transaction Amount",
        )
        fig3.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#e2e8f0")
        st.plotly_chart(fig3, use_container_width=True)

    with tab2:
        flagged = fraud_df[fraud_df["is_flagged"]].sort_values("risk_level")
        st.dataframe(
            flagged[["txn_id","amount","hour","txn_per_day","vendor_age_days",
                      "department","risk_level","rule_flags","ml_score"]].reset_index(drop=True),
            use_container_width=True,
            column_config={
                "risk_level": st.column_config.TextColumn("Risk"),
                "amount":     st.column_config.NumberColumn("Amount (₹)", format="₹%.2f"),
                "ml_score":   st.column_config.NumberColumn("ML Score", format="%.3f"),
            }
        )

    with tab3:
        st.dataframe(fraud_df[["txn_id","amount","hour","txn_per_day","vendor_age_days",
                                "is_cross_border","department","risk_level","is_flagged"]],
                     use_container_width=True)

# ── SOX COMPLIANCE ────────────────────────────────────────────────────────────

elif module == "📋 SOX Compliance":
    st.title("📋 SOX Compliance Checker")
    st.caption("SOX Section 302 & 404 Automated Control Testing")
    st.divider()

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Total Controls",  s_sum["total_controls"])
    c2.metric("Passed",          s_sum["passed"])
    c3.metric("Failed",          s_sum["failed"], delta_color="inverse")
    c4.metric("Compliance %",    f"{s_sum['compliance_pct']}%")

    st.markdown("&nbsp;")
    st.subheader("Control Results")

    for r in sox_res:
        sev_color = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🟢"}.get(r.severity, "⚪")
        status_icon = "✅" if r.status == "PASS" else "❌"

        with st.expander(f"{status_icon} {r.control_id} — {r.control_name}  {sev_color} {r.severity}  |  {r.affected_rows} records"):
            col1, col2 = st.columns([1, 2])
            with col1:
                st.metric("Status",        r.status)
                st.metric("Severity",      r.severity)
                st.metric("Affected Rows", r.affected_rows)
            with col2:
                if r.findings:
                    st.markdown("**Findings:**")
                    for finding in r.findings[:5]:
                        st.markdown(f'<div class="finding-item">⚠ {finding}</div>', unsafe_allow_html=True)
                else:
                    st.success("No violations found for this control.")

    # Compliance scorecard chart
    st.markdown("&nbsp;")
    st.subheader("Compliance Scorecard")
    score_df = pd.DataFrame([{
        "Control":  r.control_id,
        "Name":     r.control_name[:35] + "...",
        "Score":    100 if r.status == "PASS" else max(0, 100 - r.affected_rows * 5),
        "Status":   r.status,
    } for r in sox_res])

    fig = px.bar(
        score_df, x="Score", y="Name", orientation="h",
        color="Status",
        color_discrete_map={"PASS":"#4ade80","FAIL":"#f43f5e"},
        title="Control Score (100 = fully compliant)",
        text="Score",
    )
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#e2e8f0", height=400)
    st.plotly_chart(fig, use_container_width=True)

# ── SOC ANALYSIS ──────────────────────────────────────────────────────────────

elif module == "🔍 SOC Analysis":
    st.title("🔍 SOC Log Analyzer")
    st.caption("AI-Powered Threat Detection with MITRE ATT&CK Mapping")
    st.divider()

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Log Events",       sc_sum["total_events"])
    c2.metric("Total Alerts",     sc_sum["total_alerts"])
    c3.metric("Critical",         sc_sum["critical_alerts"])
    c4.metric("Affected Users",   sc_sum["affected_users"])
    c5.metric("Affected Hosts",   sc_sum["affected_hosts"])

    st.markdown("&nbsp;")
    tab1, tab2, tab3 = st.tabs(["📊 Threat Overview", "🚨 Active Alerts", "🗂️ MITRE Mapping"])

    with tab1:
        col1, col2 = st.columns(2)

        with col1:
            threat_series = pd.Series(
                [r for rules in soc_df["triggered_rules"] for r in rules]
            ).value_counts()
            fig = px.bar(
                x=threat_series.values, y=threat_series.index,
                orientation="h", title="Top Threats Detected",
                color=threat_series.values, color_continuous_scale="Reds",
                text=threat_series.values,
            )
            fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#e2e8f0", showlegend=False, coloraxis_showscale=False)
            st.plotly_chart(fig, use_container_width=True)

        with col2:
            host_alerts = soc_df[soc_df["is_alert"]]["host"].value_counts()
            fig2 = px.pie(
                values=host_alerts.values, names=host_alerts.index,
                title="Alerts by Host", hole=0.4,
            )
            fig2.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#e2e8f0")
            st.plotly_chart(fig2, use_container_width=True)

        # Timeline
        soc_df["date"] = soc_df["timestamp"].dt.date
        timeline = soc_df[soc_df["is_alert"]].groupby(["date","severity"]).size().reset_index(name="count")
        fig3 = px.line(
            timeline, x="date", y="count", color="severity",
            color_discrete_map={"CRITICAL":"#f43f5e","HIGH":"#fb923c","MEDIUM":"#facc15","LOW":"#4ade80"},
            title="Alert Timeline",
        )
        fig3.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)", font_color="#e2e8f0")
        st.plotly_chart(fig3, use_container_width=True)

    with tab2:
        alerts_df = soc_df[soc_df["is_alert"]].sort_values("severity")
        st.dataframe(
            alerts_df[["event_id","timestamp","source_ip","user_id","host",
                        "event_type","severity","triggered_rules","mitre_tactics"]].reset_index(drop=True),
            use_container_width=True,
            column_config={
                "severity":        st.column_config.TextColumn("Severity"),
                "triggered_rules": st.column_config.ListColumn("Rules Triggered"),
                "mitre_tactics":   st.column_config.ListColumn("MITRE ATT&CK"),
            }
        )

    with tab3:
        from modules.soc_analyzer import MITRE_MAPPING, THREAT_RULES
        st.markdown("### MITRE ATT&CK Coverage")
        st.caption("Detected threats mapped to MITRE ATT&CK framework")

        for rule_name, mitre_id in MITRE_MAPPING.items():
            rule_info  = THREAT_RULES[rule_name]
            hit_count  = int(soc_df[f"rule_{rule_name}"].sum())
            sev_color  = {"CRITICAL":"🔴","HIGH":"🟠","MEDIUM":"🟡","LOW":"🟢"}.get(rule_info["severity"],"⚪")

            col1, col2, col3, col4 = st.columns([2, 3, 2, 1])
            col1.markdown(f"`{mitre_id.split('—')[0].strip()}`")
            col2.markdown(f"**{mitre_id.split('—')[1].strip()}**")
            col3.markdown(rule_info["desc"][:60] + "...")
            col4.markdown(f"{sev_color} **{hit_count}** hits")
            st.divider()