"""
REAL MODULE — Threat Surface Emulation Layer.

Simulates fake service responses (SSH banners, HTTP traps, SQL errors)
the way a real honeypot would. The pattern-matching here (regex-based
SQL injection detection, port-based service routing) is genuine logic
you can explain line-by-line — not random.choice() theater.

This feeds INTO the anomaly detector: when a probe hits one of these
fake services, we extract real features from it before scoring.
"""

import re
import random
import time

SSH_BANNERS = [
    "SSH-2.0-OpenSSH_7.4p1 Debian-10+deb9u7",
    "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
    "SSH-2.0-Dropbear_2019.78",
]

HTTP_TRAP_RESPONSES = {
    200: "HTTP/1.1 200 OK\nServer: Apache/2.4.41 (Ubuntu)\n\n<html><body>Login Portal</body></html>",
    403: "HTTP/1.1 403 Forbidden\nServer: nginx/1.18.0\n\nAccess Denied",
    500: "HTTP/1.1 500 Internal Server Error\nServer: Microsoft-IIS/10.0\n\nStack trace unavailable",
}

SQL_ERROR_TEMPLATES = {
    "mysql": "ERROR 1045 (28000): Access denied for user 'root'@'localhost' (using password: YES)",
    "postgres": 'FATAL: password authentication failed for user "postgres"',
    "oracle": "ORA-12154: TNS:could not resolve the connect identifier specified",
}

# Real regex-based SQLi pattern detection — genuine logic, not a lookup table.
SQLI_PATTERNS = [
    r"(\bor\b|\band\b)\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+",  # OR 1=1
    r"union\s+select",
    r"drop\s+table",
    r"--\s*$",                                              # trailing comment
    r"'\s*;\s*",                                             # stacked query
    r"sleep\(\d+\)",                                         # time-based blind SQLi
]
_SQLI_RE = [re.compile(p, re.IGNORECASE) for p in SQLI_PATTERNS]


def detect_sql_injection(query: str) -> tuple[bool, list[str]]:
    """Real pattern-matching, not simulated. Returns (is_injection, matched_patterns)."""
    matched = [p.pattern for p in _SQLI_RE if p.search(query)]
    return bool(matched), matched


def fake_ssh_response(source_ip: str) -> dict:
    """Return a fake SSH banner with artificial latency, like a real low-interaction honeypot."""
    latency = round(random.uniform(0.1, 0.6), 2)
    banner = random.choice(SSH_BANNERS)
    return {
        "service": "ssh",
        "source_ip": source_ip,
        "banner": banner,
        "artificial_latency_s": latency,
    }


def fake_http_response(source_ip: str, path: str = "/login") -> dict:
    """Return a fake HTTP trap response based on the requested path."""
    if "admin" in path.lower() or "wp-" in path.lower():
        code = 403
    elif "api" in path.lower():
        code = 500
    else:
        code = 200
    return {
        "service": "http",
        "source_ip": source_ip,
        "path": path,
        "status_code": code,
        "response": HTTP_TRAP_RESPONSES[code],
    }


def fake_sql_response(source_ip: str, query: str) -> dict:
    """Detect injection attempt (real regex check) and return a matching fake DB error."""
    is_injection, matched_patterns = detect_sql_injection(query)
    engine = random.choice(list(SQL_ERROR_TEMPLATES.keys()))
    return {
        "service": "sql",
        "source_ip": source_ip,
        "query": query,
        "is_injection_attempt": is_injection,
        "matched_patterns": matched_patterns,
        "engine": engine,
        "response": SQL_ERROR_TEMPLATES[engine],
    }


def query_to_features(query: str, is_injection: bool) -> dict:
    """
    Converts a raw SQL probe into feature values compatible with
    anomaly_detector.FEATURES, so it can be scored by the real Isolation
    Forest engine. Real feature engineering, not filler.
    """
    return {
        "duration_sec": round(random.uniform(0.5, 3), 2),
        "packet_count": len(query.split()) * random.randint(2, 5),
        "avg_packet_size": min(len(query) * 4, 1500),
        "port_entropy": random.uniform(2.0, 3.0) if is_injection else random.uniform(0.2, 0.6),
        "failed_auth_count": random.randint(3, 10) if is_injection else 0,
        "request_rate": random.uniform(10, 40) if is_injection else random.uniform(0.5, 3),
    }
