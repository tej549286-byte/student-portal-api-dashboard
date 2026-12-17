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
# SYNTHETIC API EVENT DATA GENERATOR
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
# SESSION RECONSTRUCTION & FEATURE ENGINEERING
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
        start_time = grp["timestamp"].min()
        end_time = grp["timestamp"].max()
        duration_sec = max((end_time - start_time).total_seconds(), 1.0)
        request_count = len(grp)
        unique_endpoints = grp["endpoint"].nunique()
        error_count = int(grp["is_error"].sum())
        error_rate = error_count / request_count
        req_per_min = request_count / (duration_sec / 60.0)
        avg_latency = float(grp["latency_ms"].mean())
        login_attempts = int((grp["endpoint"] == "/api/v1/auth/login").sum())
        admin_probes = int(grp["endpoint"].str.contains("admin|debug|backup|override|student_id=", regex=True).sum())
        started_with_login = int(grp["endpoint"].iloc[0] == "/api/v1/auth/login")
        sequence = " → ".join(grp["endpoint"].head(6).tolist())

        session_rows.append({
            "session_id": sid,
            "client_id": grp["client_id"].iloc[0],
            "ip_address": grp["ip_address"].iloc[0],
            "start_time": start_time,
            "duration_sec": round(duration_sec, 1),
            "request_count": request_count,
            "unique_endpoints": unique_endpoints,
            "error_count": error_count,
            "error_rate": round(error_rate, 3),
            "req_per_min": round(req_per_min, 2),
            "avg_latency_ms": round(avg_latency, 1),
            "login_attempts": login_attempts,
            "admin_probes": admin_probes,
            "started_with_login": started_with_login,
            "sequence_preview": sequence,
        })

    return df, pd.DataFrame(session_rows)


# -----------------------------------------------------------------------------
# ANOMALY DETECTION
# -----------------------------------------------------------------------------
def detect_anomalies(sessions_df: pd.DataFrame, contamination: float = 0.08):
    s = sessions_df.copy()
    feature_cols = [
        "request_count",
        "unique_endpoints",
        "error_rate",
        "req_per_min",
        "avg_latency_ms",
        "login_attempts",
        "admin_probes",
        "started_with_login",
    ]
    model = IsolationForest(contamination=contamination, random_state=42)
    s["anomaly_flag"] = model.fit_predict(s[feature_cols])
    s["anomaly_score"] = -model.decision_function(s[feature_cols])
    s["is_anomaly"] = s["anomaly_flag"] == -1

    def classify_threat(row):
        if row["login_attempts"] >= 20 and row["error_rate"] >= 0.5:
            return "Brute-Force / Credential Stuffing"
        if row["admin_probes"] >= 5:
            return "Admin / BOLA Probing"
        if row["request_count"] >= 50 and row["req_per_min"] >= 20:
            return "Automated Scraper"
        if row["started_with_login"] == 0:
            return "Sequence Bypass (No Login)"
        if row["is_anomaly"]:
            return "Statistical Anomaly"
        return "Normal"

    s["threat_type"] = s.apply(classify_threat, axis=1)
    s["severity"] = np.where(
        s["threat_type"].isin(["Brute-Force / Credential Stuffing", "Admin / BOLA Probing"]),
        "High",
        np.where(s["threat_type"] != "Normal", "Medium", "Low")
    )
    return s.sort_values("anomaly_score", ascending=False).reset_index(drop=True)


# -----------------------------------------------------------------------------
# SIDEBAR CONTROLS
# -----------------------------------------------------------------------------
st.sidebar.header("⚙️ Dashboard Controls")
n_users = st.sidebar.slider("Normal Student Users", 15, 100, 35, step=5)
session_timeout = st.sidebar.slider("Session Timeout (minutes)", 5, 60, 15, step=5)
contamination = st.sidebar.slider("Isolation Forest Contamination", 0.02, 0.25, 0.08, step=0.01)
seed = st.sidebar.number_input("Random Seed", min_value=1, max_value=9999, value=42)

# Run pipeline
raw_df = generate_synthetic_api_logs(seed=int(seed), n_normal_users=int(n_users))
events_df, sessions_df = reconstruct_sessions_and_features(raw_df, timeout_minutes=int(session_timeout))
scored_df = detect_anomalies(sessions_df, contamination=float(contamination))

# -----------------------------------------------------------------------------
# HEADER & KPI CARDS
# -----------------------------------------------------------------------------
st.title("🛡️ Student Portal API Security & Session Analytics")
st.caption("Synthetic API Event Logs • Session Reconstruction • Isolation Forest Anomaly Detection")

total_requests = len(events_df)
total_sessions = len(scored_df)
flagged_sessions = int((scored_df["threat_type"] != "Normal").sum())
overall_err_rate = events_df["is_error"].mean() * 100

c1, c2, c3, c4 = st.columns(4)
with c1:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">Total API Requests</div>
        <div class="metric-val">{total_requests:,}</div>
    </div>""", unsafe_allow_html=True)
with c2:
    st.markdown(f"""
    <div class="metric-card">
        <div class="metric-label">Reconstructed Sessions</div>
        <div class="metric-val">{total_sessions:,}</div>
    </div>""", unsafe_allow_html=True)
with c3:
    st.markdown(f"""
    <div class="metric-card alert">
        <div class="metric-label">Flagged Threats</div>
        <div class="metric-val">{flagged_sessions}</div>
    </div>""", unsafe_allow_html=True)
with c4:
    st.markdown(f"""
    <div class="metric-card {'alert' if overall_err_rate > 15 else ''}">
        <div class="metric-label">HTTP Error Rate</div>
        <div class="metric-val">{overall_err_rate:.1f}%</div>
    </div>""", unsafe_allow_html=True)

st.write("")

# -----------------------------------------------------------------------------
# MAIN TABS
# -----------------------------------------------------------------------------
tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "📊 Overview",
    "🚨 Flagged Threats",
    "📈 Traffic & Latency",
    "🔍 Session Explorer",
    "🧾 Raw API Logs"
])

with tab1:
    col_a, col_b = st.columns(2)
    with col_a:
        threat_counts = scored_df["threat_type"].value_counts().reset_index()
        threat_counts.columns = ["threat_type", "count"]
        fig_threats = px.bar(
            threat_counts,
            x="threat_type",
            y="count",
            color="threat_type",
            title="Sessions by Classification",
            template="plotly_dark"
        )
        st.plotly_chart(fig_threats, use_container_width=True)

    with col_b:
        fig_scatter = px.scatter(
            scored_df,
            x="req_per_min",
            y="error_rate",
            size="request_count",
            color="threat_type",
            hover_data=["session_id", "ip_address", "anomaly_score"],
            title="Session Risk Profile (Rate vs. Error Rate)",
            template="plotly_dark"
        )
        st.plotly_chart(fig_scatter, use_container_width=True)

with tab2:
    st.subheader("Detected Suspicious & Malicious Sessions")
    threats_only = scored_df[scored_df["threat_type"] != "Normal"]
    st.dataframe(
        threats_only[[
            "session_id", "client_id", "ip_address", "threat_type", "severity",
            "request_count", "error_rate", "req_per_min", "anomaly_score", "sequence_preview"
        ]],
        use_container_width=True
    )

with tab3:
    events_ts = events_df.copy()
    events_ts["minute"] = events_ts["timestamp"].dt.floor("5min")
    ts_counts = events_ts.groupby(["minute", "is_error"]).size().reset_index(name="requests")
    ts_counts["type"] = np.where(ts_counts["is_error"], "Error (4xx/5xx)", "Success (2xx)")
    fig_ts = px.line(
        ts_counts,
        x="minute",
        y="requests",
        color="type",
        title="API Traffic Over Time (5-Minute Buckets)",
        template="plotly_dark"
    )
    st.plotly_chart(fig_ts, use_container_width=True)

    ep_latency = events_df.groupby("endpoint")["latency_ms"].mean().sort_values(ascending=False).reset_index()
    fig_lat = px.bar(
        ep_latency.head(12),
        x="latency_ms",
        y="endpoint",
        orientation="h",
        title="Top Endpoints by Average Latency (ms)",
        template="plotly_dark"
    )
    st.plotly_chart(fig_lat, use_container_width=True)

with tab4:
    selected_sid = st.selectbox("Select a Session ID to inspect", scored_df["session_id"].tolist())
    s_info = scored_df[scored_df["session_id"] == selected_sid].iloc[0]
    st.markdown(f"**Threat Classification:** `{s_info['threat_type']}` | **IP:** `{s_info['ip_address']}` | **Score:** `{s_info['anomaly_score']:.4f}`")
    st.dataframe(events_df[events_df["session_id"] == selected_sid], use_container_width=True)

with tab5:
    status_filter = st.multiselect(
        "Filter by Status Code",
        sorted(events_df["status_code"].unique().tolist()),
        default=sorted(events_df["status_code"].unique().tolist())
    )
    filtered_logs = events_df[events_df["status_code"].isin(status_filter)]
    st.dataframe(filtered_logs, use_container_width=True)
