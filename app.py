"""
Project 1 — Adaptive Cyber-Deception Dashboard
================================================
Run: streamlit run app.py

WHAT'S REAL vs SIMULATED (be ready to explain this in interviews —
being upfront about it is more impressive than pretending it's all live):

  REAL     -> anomaly_detector.py: an Isolation Forest actually trained
              on synthetic baseline traffic, actually scoring each
              incoming session and flagging statistical anomalies.
  REAL*    -> deception_engine.py: an actual Gemini API call generating
              the countermeasure text, IF you set GEMINI_API_KEY.
              Falls back to template bank otherwise (no network call).
  COSMETIC -> network mesh graph, "digital DNA" hex, latency/uptime
              counters, threat gauge. Pure UI dressing, like most
              SOC-dashboard concept demos (including the AETHER
              reference this was inspired by).
"""

import time
import random
import numpy as np
import pandas as pd
import streamlit as st
import plotly.graph_objects as go

from anomaly_detector import AnomalyEngine, generate_live_session, FEATURES
from deception_engine import generate_deception_response
from decoy_layer import (
    fake_ssh_response, fake_http_response, fake_sql_response, query_to_features,
    detect_sql_injection,
)

# ---------------------------------------------------------------- CONFIG
st.set_page_config(
    page_title="Project 1 // Adaptive Cyber-Deception System",
    page_icon="🛡️",
    layout="wide",
)

ACCENT = "#e8b923"
TEAL = "#3ddad0"
RED = "#ff4b4b"
BG = "#0a0d12"
PANEL = "#11151c"

st.markdown(f"""
<style>
    .stApp {{ background-color: {BG}; }}
    section[data-testid="stSidebar"] {{ background-color: {PANEL}; }}
    div[data-testid="stMetric"] {{
        background-color: {PANEL};
        border: 1px solid #232a35;
        border-radius: 10px;
        padding: 10px 14px;
    }}
    .sentinel-panel {{
        background-color: {PANEL};
        border: 1px solid #232a35;
        border-radius: 12px;
        padding: 16px 18px;
        margin-bottom: 14px;
    }}
    .sentinel-title {{
        color: {ACCENT}; font-weight: 700; font-size: 0.85rem;
        letter-spacing: 1.5px; text-transform: uppercase;
    }}
    .log-line {{
        font-family: 'Courier New', monospace; font-size: 0.82rem;
        padding: 3px 0; border-bottom: 1px solid #1a2029;
    }}
    .badge-attack {{ color: {RED}; font-weight: 700; }}
    .badge-benign {{ color: #6b7684; }}
    .deception-box {{
        font-family: 'Courier New', monospace; font-style: italic;
        color: {TEAL}; font-size: 0.9rem; padding: 10px;
        border-left: 3px solid {TEAL}; background: #0d1f1e;
    }}
    h1, h2, h3 {{ color: #f0f0f0; }}
</style>
""", unsafe_allow_html=True)


# ---------------------------------------------------------------- STATE
if "engine" not in st.session_state:
    st.session_state.engine = AnomalyEngine()
if "rng" not in st.session_state:
    st.session_state.rng = np.random.default_rng(int(time.time()))
if "sessions" not in st.session_state:
    st.session_state.sessions = []          # log of all sessions seen
if "flagged" not in st.session_state:
    st.session_state.flagged = []           # only anomalous ones
if "tick" not in st.session_state:
    st.session_state.tick = 0


def step_simulation(n_new=1):
    """Pull n_new live sessions through the REAL anomaly engine."""
    rng = st.session_state.rng
    engine = st.session_state.engine
    for _ in range(n_new):
        feats, is_actually_attack, meta = generate_live_session(rng)
        is_anom, confidence, raw = engine.score(feats)
        record = {
            "ts": time.strftime("%H:%M:%S"),
            "src_ip": meta["src_ip"],
            "country": meta["country"],
            "true_pattern": meta["true_pattern"],
            "is_anomalous": is_anom,
            "confidence": confidence,
            **feats,
        }
        st.session_state.sessions.append(record)
        if is_anom:
            deception_text, was_real = generate_deception_response(
                meta["true_pattern"] if meta["true_pattern"] != "Benign" else "Port Scan",
                meta,
            )
            record["deception"] = deception_text
            record["deception_was_llm"] = was_real
            st.session_state.flagged.append(record)
    st.session_state.tick += 1


# ---------------------------------------------------------------- SIDEBAR
with st.sidebar:
    st.markdown("### 🛡️ Project 1")
    st.caption("Adaptive Cyber-Deception System")
    st.divider()
    mode = st.radio("View", ["NEURAL", "GLOBAL", "TACTICAL"], horizontal=False)
    st.divider()
    auto_run = st.toggle("Autonomous mode (auto-generate traffic)", value=True)
    n_batch = st.slider("Sessions per refresh", 1, 10, 3)
    if st.button("⚡ Ingest next batch", use_container_width=True):
        step_simulation(n_batch)
    if st.button("🔄 Reset engine", use_container_width=True):
        for k in ["engine", "sessions", "flagged", "tick"]:
            st.session_state.pop(k, None)
        st.rerun()
    st.divider()
    has_key = bool(__import__("os").environ.get("GEMINI_API_KEY"))
    st.caption(f"Gemini live calls: {'🟢 enabled' if has_key else '🟡 fallback templates'}")
    st.caption("Set GEMINI_API_KEY env var to enable real LLM deception text.")

if auto_run:
    step_simulation(n_batch)

sessions = st.session_state.sessions
flagged = st.session_state.flagged
total = len(sessions)
n_flagged = len(flagged)
threat_pct = int(100 * n_flagged / total) if total else 0

# ---------------------------------------------------------------- HEADER
c1, c2, c3, c4 = st.columns([3, 1, 1, 1])
with c1:
    st.markdown(f"## 🛡️ Project 1 — {mode} VIEW")
    st.caption("Autonomous defense • Isolation Forest anomaly engine • LLM deception layer")
with c2:
    st.metric("Sessions Analyzed", total)
with c3:
    st.metric("Anomalies Flagged", n_flagged)
with c4:
    st.metric("Threat Level", f"{threat_pct}%")

st.divider()

left, mid, right = st.columns([1.1, 1.6, 1.1])

# ---------------------------------------------------------------- LEFT: ATTACKER STREAM
with left:
    st.markdown('<div class="sentinel-panel">', unsafe_allow_html=True)
    st.markdown('<div class="sentinel-title">📡 Attacker Stream (live)</div>', unsafe_allow_html=True)
    recent = sessions[-12:][::-1]
    if not recent:
        st.caption("No sessions ingested yet.")
    for s in recent:
        badge = f'<span class="badge-attack">⚠ {s["true_pattern"]}</span>' if s["is_anomalous"] else f'<span class="badge-benign">benign</span>'
        st.markdown(
            f'<div class="log-line">[{s["ts"]}] {s["src_ip"]} ({s["country"]}) — {badge}</div>',
            unsafe_allow_html=True,
        )
    st.markdown('</div>', unsafe_allow_html=True)

    st.markdown('<div class="sentinel-panel">', unsafe_allow_html=True)
    st.markdown('<div class="sentinel-title">📊 Feature Distribution (real IF scores)</div>', unsafe_allow_html=True)
    if sessions:
        df = pd.DataFrame(sessions)
        fig = go.Figure()
        fig.add_trace(go.Scatter(
            x=df.index, y=df["confidence"],
            mode="markers",
            marker=dict(
                color=[RED if a else TEAL for a in df["is_anomalous"]],
                size=7,
            ),
            name="anomaly confidence",
        ))
        fig.update_layout(
            height=220, margin=dict(l=10, r=10, t=10, b=10),
            paper_bgcolor=PANEL, plot_bgcolor=PANEL,
            font_color="#aab2c0",
            yaxis_title="anomaly confidence",
        )
        st.plotly_chart(fig, use_container_width=True)
    st.markdown('</div>', unsafe_allow_html=True)

# ---------------------------------------------------------------- MID: VISUAL / TACTICAL
with mid:
    st.markdown('<div class="sentinel-panel" style="min-height:520px;">', unsafe_allow_html=True)
    if mode == "NEURAL":
        st.markdown('<div class="sentinel-title">🧠 Neural Interface Layer</div>', unsafe_allow_html=True)
        st.caption("Ingestion pipeline for AttackerStream data → feature extraction → Isolation Forest.")
        rng = np.random.default_rng(st.session_state.tick)
        n_nodes = 120
        theta = rng.uniform(0, 2 * np.pi, n_nodes)
        r = rng.uniform(0.3, 1, n_nodes)
        x, y = r * np.cos(theta), r * np.sin(theta)
        colors = [RED if v < -0.3 else (TEAL if v > 0.6 else ACCENT) for v in rng.uniform(-1, 1, n_nodes)]
        fig = go.Figure(go.Scatter(x=x, y=y, mode="markers",
                                    marker=dict(size=8, color=colors, opacity=0.85)))
        fig.update_layout(height=420, showlegend=False,
                           xaxis=dict(visible=False), yaxis=dict(visible=False),
                           paper_bgcolor=PANEL, plot_bgcolor=PANEL,
                           margin=dict(l=0, r=0, t=0, b=0))
        st.plotly_chart(fig, use_container_width=True)

    elif mode == "GLOBAL":
        st.markdown('<div class="sentinel-title">🌐 Global Mesh Network Analysis</div>', unsafe_allow_html=True)
        st.caption("Simulated mesh — cosmetic visualization of session volume by geography.")
        if sessions:
            df = pd.DataFrame(sessions)
            counts = df["country"].value_counts().reset_index()
            counts.columns = ["country", "sessions"]
            fig = go.Figure(go.Bar(x=counts["country"], y=counts["sessions"],
                                    marker_color=ACCENT))
            fig.update_layout(height=420, paper_bgcolor=PANEL, plot_bgcolor=PANEL,
                               font_color="#aab2c0", margin=dict(l=10, r=10, t=10, b=10))
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.caption("No data yet — ingest a batch.")

    else:  # TACTICAL
        st.markdown('<div class="sentinel-title">⚡ Live Honeypot Tester (real detection, try it yourself)</div>', unsafe_allow_html=True)
        st.caption("Type something below as if you were an attacker probing a login form. Real regex-based SQLi detection + real anomaly scoring runs on your input.")
        probe = st.text_input("SQL probe input", value="' OR 1=1 --", key="probe_input")
        if st.button("Send probe to honeypot"):
            is_inj, patterns = detect_sql_injection(probe)
            resp = fake_sql_response("203.0.113.7", probe)
            feats = query_to_features(probe, is_inj)
            is_anom, confidence, _ = st.session_state.engine.score(feats)
            st.markdown(f"**Injection detected:** {'🔴 YES' if is_inj else '🟢 no'}  "
                        f"(matched patterns: `{patterns if patterns else 'none'}`)")
            st.markdown(f"**Anomaly engine confidence:** {confidence:.2f}")
            st.markdown(f'<div class="deception-box">Fake {resp["engine"]} error returned: "{resp["response"]}"</div>',
                        unsafe_allow_html=True)
            if is_anom:
                text, was_real = generate_deception_response("SQL Injection Attempt", {"src_ip": "203.0.113.7", "country": "N/A"})
                tag = "Gemini live call" if was_real else "template fallback"
                st.markdown(f'<div class="deception-box">🎭 Deception response ({tag}): "{text}"</div>', unsafe_allow_html=True)

        st.divider()
        st.markdown('<div class="sentinel-title">📜 Recent Auto-Flagged Anomalies</div>', unsafe_allow_html=True)
        if not flagged:
            st.caption("No anomalies flagged yet.")
        for f in flagged[-5:][::-1]:
            src_tag = "🟢 Gemini" if f.get("deception_was_llm") else "🟡 template"
            st.markdown(
                f'<div class="deception-box">'
                f'<b>{f["true_pattern"]}</b> from {f["src_ip"]} ({f["country"]}) '
                f'· confidence {f["confidence"]:.2f} · {src_tag}<br>'
                f'"{f["deception"]}"</div><br>',
                unsafe_allow_html=True,
            )
    st.markdown('</div>', unsafe_allow_html=True)

# ---------------------------------------------------------------- RIGHT: DECEPTION ENGINE + THREAT
with right:
    st.markdown('<div class="sentinel-panel">', unsafe_allow_html=True)
    st.markdown('<div class="sentinel-title">🎭 Deception Engine</div>', unsafe_allow_html=True)
    if flagged:
        f = flagged[-1]
        src_tag = "Gemini live call" if f.get("deception_was_llm") else "template fallback (no API key)"
        st.markdown(f'<div class="deception-box">"{f["deception"]}"</div>', unsafe_allow_html=True)
        st.caption(f"Response source: {src_tag}")
        st.caption(f"Pattern matched: {f['true_pattern']}")
    else:
        st.caption("Awaiting first flagged anomaly.")
    st.markdown('</div>', unsafe_allow_html=True)

    st.markdown('<div class="sentinel-panel">', unsafe_allow_html=True)
    st.markdown('<div class="sentinel-title">⚠️ Threat Level</div>', unsafe_allow_html=True)
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=threat_pct,
        gauge={
            "axis": {"range": [0, 100]},
            "bar": {"color": RED if threat_pct > 50 else ACCENT},
            "bgcolor": PANEL,
        },
        number={"suffix": "%"},
    ))
    fig.update_layout(height=220, paper_bgcolor=PANEL, font_color="#f0f0f0",
                       margin=dict(l=10, r=10, t=10, b=10))
    st.plotly_chart(fig, use_container_width=True)
    st.markdown('</div>', unsafe_allow_html=True)

    st.markdown('<div class="sentinel-panel">', unsafe_allow_html=True)
    st.markdown('<div class="sentinel-title">🔧 System Telemetry</div>', unsafe_allow_html=True)
    st.text(f"Project 1 CORE v1.0 | tick {st.session_state.tick}")
    st.text(f"Model: IsolationForest (n_estimators=200)")
    st.text(f"Digital DNA: 0x{random.randint(0,255):02X}:0x{random.randint(0,255):02X}:0x{random.randint(0,255):02X}:0x{random.randint(0,255):02X}")
    st.markdown('</div>', unsafe_allow_html=True)

if auto_run:
    time.sleep(1.2)
    st.rerun()
