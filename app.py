import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest

# -----------------------------------------------------------------------------
# PAGE CONFIGURATION
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title="Student Portal API Security Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
    .metric-card {
        background-color: #1e293b;
        color: #f8fafc;
        padding: 16px;
        border-radius: 10px;
        border-left: 5px solid #38bdf8;
        box-shadow: 0 2px 4px rgba(0,0,0,0.1);
    }
    .metric-card.alert {
        border-left: 5px solid #ef4444;
    }
    .metric-val {
        font-size: 26px;
        font-weight: 700;
        margin: 4px 0;
    }
    .metric-label {
        font-size: 13px;
        color: #94a3b8;
        text-transform: uppercase;
        letter-spacing: 0.5px;
    }
</style>
""", unsafe_allow_html=True)


# -----------------------------------------------------------------------------
# STEP 38: SYNTHETIC API EVENT DATA GENERATOR
# -----------------------------------------------------------------------------
@st.cache_data
def generate_synthetic_api_logs(seed: int = 42, n_normal_users: int = 35):
    np.random.seed(seed)
    base_time = datetime(2026, 10, 15, 8, 0, 0)
    records = []

    # 1. Normal Student Traffic
    for i in range(1, n_normal_users + 1):
        client_id = f"client_student_{i:03d}"
        ip = f"10.20.{np.random.randint(1, 5)}.{np.random.randint(10, 250)}"
        n_sessions = np.random.randint(1, 4)

        for _ in range(n_sessions):
            t = base_time + timedelta(minutes=np.random.randint(0, 600))
            seq = ["/api/v1/auth/login", "/api/v1/profile"]
            middle = list(np.random.choice(
                [
                    "/api/v1/courses",
                    "/api/v1/grades",
                    "/api/v1/attendance",
                    "/api/v1/fees/status"
                ],
                size=np.random.randint(2, 6),
                replace=True
            ))
            seq.extend(middle)
            if np.random.rand() > 0.2:
                seq.append("/api/v1/auth/logout")

            for ep in seq:
                status = 200 if np.random.rand() > 0.04 else int(np.random.choice([400, 404, 500]))
                latency = max(25, int(np.random.normal(120, 35)))
                method = "POST" if ("login" in ep or "logout" in ep) else "GET"
                records.append({
                    "timestamp": t,
                    "client_id": client_id,
                    "ip_address": ip,
                    "endpoint": ep,
                    "method": method,
                    "status_code": status,
                    "latency_ms": latency
                })
                t += timedelta(seconds=int(np.random.randint(8, 45)))

    # 2. Anomaly A: Brute-Force / Credential Stuffing Bot
    t = base_time + timedelta(minutes=120)
    for _ in range(95):
        records.append({
            "timestamp": t,
            "client_id": "client_bot_901",
            "ip_address": "185.220.101.44",
            "endpoint": "/api/v1/auth/login",
            "method": "POST",
            "status_code": 401 if np.random.rand() > 0.03 else 200,
            "latency_ms": max(15, int(np.random.normal(65, 12)))
        })
        t += timedelta(seconds=float(np.random.uniform(0.4, 1.5)))

    # 3. Anomaly B: Automated Grade/Transcript Scraper
    t = base_time + timedelta(minutes=240)
    scrape_eps = [
        "/api/v1/grades",
        "/api/v1/transcript/export",
        "/api/v1/profile",
        "/api/v1/courses"
    ]
    for i in range(140):
        ep = scrape_eps[i % len(scrape_eps)]
        records.append({
            "timestamp": t,
            "client_id": "client_scraper_902",
            "ip_address": "45.83.220.19",
            "endpoint": ep,
            "method": "GET",
            "status_code": 200 if np.random.rand() > 0.08 else 429,
            "latency_ms": max(40, int(np.random.normal(290, 60)))
        })
        t += timedelta(seconds=float(np.random.uniform(0.5, 2.0)))

    # 4. Anomaly C: Admin / BOLA Endpoint Probing
    t = base_time + timedelta(minutes=380)
    probe_eps = [
        "/api/v1/admin/users",
        "/api/v1/admin/config",
        "/api/v1/grades?student_id=102",
        "/api/v1/grades?student_id=103",
        "/api/v1/fees/override",
        "/api/v1/auth/debug",
        "/api/v1/db/backup",
        "/api/v1/grades?student_id=104"
    ]
    for ep in probe_eps * 5:
        records.append({
            "timestamp": t,
            "client_id": "client_scanner_903",
            "ip_address": "103.14.99.71",
            "endpoint": ep,
            "method": "GET",
            "status_code": int(np.random.choice([403, 404, 401], p=[0.5, 0.35, 0.15])),
            "latency_ms": max(15, int(np.random.normal(55, 18)))
        })
        t += timedelta(seconds=float(np.random.uniform(1.0, 3.0)))

    # 5. Anomaly D: Sequence Bypass (No Login)
    t = base_time + timedelta(minutes=450)
    bypass_seq = [
        "/api/v1/fees/receipt",
        "/api/v1/grades",
        "/api/v1/transcript/export",
        "/api/v1/fees/receipt"
    ] * 8
    for ep in bypass_seq:
        records.append({
            "timestamp": t,
            "client_id": "client_bypass_904",
            "ip_address": "10.20.4.199",
            "endpoint": ep,
            "method": "GET",
            "status_code": 200 if np.random.rand() > 0.25 else 403,
            "latency_ms": max(30, int(np.random.normal(180, 45)))
        })
        t += timedelta(seconds=float(np.random.uniform(2.0, 5.0)))

    df = pd.DataFrame(records)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df.sort_values("timestamp").reset_index(drop=True)


# -----------------------------------------------------------------------------
# STEP 39 & 40: SESSION RECONSTRUCTION & FEATURE ENGINEERING
# -----------------------------------------------------------------------------
def reconstruct_sessions_and_features(df: pd.DataFrame, timeout_minutes: int = 15):
    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values(["client_id", "timestamp"]).reset_index(drop=True)

    df["prev_ts"] = df.groupby("client_id")["timestamp"].shift(1)
    df["gap_sec"] = (df["timestamp"] - df["prev_ts"]).dt.total_seconds()
    df["new_session"] = (df["gap_sec"].isna()) | (df["gap_sec"] > timeout_minutes * 60)
    df["session_num"] = df.groupby("client_id")["new_session"].cumsum()
    df["session_id"] = df["client_id"] + "_S" + df["session_num"].astype(str)
    df["is_error"] = df["status_code"] >= 400

    session_rows = []
    for sid, grp in df.groupby("session_id"):
        grp = grp.sort_values("timestamp")