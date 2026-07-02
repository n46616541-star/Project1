"""
REAL MODULE (when GEMINI_API_KEY is set) — calls Google Gemini to
generate a plausible deception response for a flagged attack pattern.

If no API key is configured, falls back to a curated template bank
so the demo never breaks on stage / during a placement interview.
Be upfront about this distinction if asked — it's a legitimate and
common pattern (graceful degradation), not a trick.
"""

import os
import random

_TEMPLATE_BANK = {
    "SSH Brute Force": [
        "Deploying recursive tarpit on session handle; injecting artificial 4s auth delay.",
        "Rotating decoy credential set; logging attacker keystroke timing for fingerprinting.",
    ],
    "Port Scan": [
        "Synthesizing illusory open-port map (root_v2) across 40 fake services.",
        "Serving forged banner responses to mask real service fingerprints.",
    ],
    "SQL Injection Attempt": [
        "Simulating database corruption on unauthorized SELECT; returning poisoned schema.",
        "Routing query to sandboxed shadow DB with fabricated customer records.",
    ],
    "Privilege Escalation": [
        "Presenting fake root shell with monitored command logging enabled.",
        "Granting decoy sudo access to isolated container; capturing lateral-movement attempts.",
    ],
    "Data Exfiltration": [
        "Throttling outbound channel; substituting synthetic 'sensitive' dataset for real one.",
        "Tagging exfil payload with tracking beacon before allowing partial transfer.",
    ],
    "DNS Tunneling": [
        "Redirecting tunnel to sinkhole resolver; capturing encoded payload for analysis.",
        "Serving spoofed TXT records to fragment attacker's exfil stream.",
    ],
}


def _fallback(pattern: str) -> str:
    options = _TEMPLATE_BANK.get(pattern, [
        "Altering timing signatures to mask real system latency.",
        "Deploying generic deception matrix; monitoring for follow-up behavior.",
    ])
    return random.choice(options)


def generate_deception_response(pattern: str, meta: dict) -> tuple[str, bool]:
    """
    Returns (response_text, was_real_llm_call).
    Tries Gemini if GEMINI_API_KEY is set in the environment; otherwise
    returns a template response instantly (no network call).
    """
    api_key = os.environ.get("GEMINI_API_KEY")
    if not api_key:
        return _fallback(pattern), False

    try:
        import google.generativeai as genai
        genai.configure(api_key=api_key)
        model = genai.GenerativeModel("gemini-1.5-flash")

        prompt = (
            "You are the deception engine of an autonomous cyber-defense "
            "system called SENTINEL. An attacker session was just flagged.\n"
            f"Attack pattern: {pattern}\n"
            f"Source: {meta.get('src_ip')} ({meta.get('country')})\n\n"
            "In ONE short sentence (under 20 words), describe a specific "
            "deceptive countermeasure being deployed right now. Be technical "
            "and specific, in the style of a live system log line. "
            "Do not use markdown, just plain text."
        )
        resp = model.generate_content(prompt)
        text = resp.text.strip().strip('"')
        return text, True
    except Exception:
        # network/key/quota failure -> never break the demo
        return _fallback(pattern), False
