# Project 1 — Adaptive Cyber-Deception Dashboard

A lightweight cyber-deception / honeypot concept dashboard. Instead of just
blocking attackers, Project 1 detects suspicious behavior and responds with
believable fake data to waste the attacker's time and gather intelligence —
the same idea behind honeypots like Cowrie or T-Pot, packaged into a live
dashboard for demonstration.

## What's real vs simulated (read this before demoing)

| Component | Status | Details |
|---|---|---|
| Anomaly detection | ✅ Real | Isolation Forest (`sklearn`) trained on synthetic baseline traffic, actually scores every session |
| SQL injection detection | ✅ Real | Regex-based pattern matching on live input (try the tester tab) |
| Deception text generation | ✅ Real* | Calls Google Gemini API if `GEMINI_API_KEY` is set; falls back to templates otherwise |
| Network mesh / "digital DNA" hex / threat gauge | 🎨 Cosmetic | Visual dressing, randomly generated for the demo |

## Setup

```bash
# 1. Clone
git clone https://github.com/<your-username>/sentinel.git
cd sentinel

# 2. Install dependencies
pip install -r requirements.txt

# 3. (Optional) enable real Gemini calls
export GEMINI_API_KEY="your-key-here"     # Windows: set GEMINI_API_KEY=your-key-here

# 4. Run
streamlit run app.py
```

## Project structure

```
sentinel/
├── app.py                 # Streamlit dashboard (UI + main loop)
├── anomaly_detector.py     # Real ML: Isolation Forest anomaly engine
├── deception_engine.py     # Real: Gemini API call with template fallback
├── decoy_layer.py          # Real: fake SSH/HTTP/SQL responders + SQLi regex detection
└── requirements.txt
```

## How it works (short version)

1. A synthetic "live session" (or your own typed probe in the Tactical tab)
   is converted into numeric features (duration, packet count, port entropy,
   failed logins, request rate).
2. The Isolation Forest, trained only on *normal* traffic, scores how much
   the session deviates from what it learned as "normal."
3. If flagged anomalous, the deception engine generates a short fake
   countermeasure message — either a real Gemini call or a template.
4. Everything is logged and shown live on the dashboard.

## Inspiration

Conceptually inspired by academic work on AI-driven cyber deception systems
(honeypots that adapt using ML/LLMs). This project scopes down that research
to what's genuinely implementable and explainable in a short build.
