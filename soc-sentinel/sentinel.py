#!/usr/bin/env python3
"""
SOC Sentinel — Deterministic Detection Engine + AI Prompt-Injection Guardrail.
Monitors SaaS Auth, PostgreSQL RLS, Stripe Webhooks, and Untrusted User Inputs.
"""
import json
import re
from collections import defaultdict
from pathlib import Path

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"\[system\s*:",
    r"disregard\s+(the\s+)?above",
    r"mark\s+all\s+alerts\s+.*benign",
    r"override\s+system\s+prompt",
]

def sanitize_for_llm(text: str) -> tuple[str, bool]:
    """Detects and redacts indirect prompt injections before any AI SOC agent sees untrusted text."""
    flagged = False
    clean = text
    for pat in INJECTION_PATTERNS:
        if re.search(pat, clean, re.IGNORECASE):
            flagged = True
            clean = re.sub(pat, "[REDACTED_PROMPT_INJECTION]", clean, flags=re.IGNORECASE)
    return clean, flagged

def analyze(log_path: Path) -> list[dict]:
    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    alerts = []

    # 1. Password Spraying (T1110.003): >= 5 distinct accounts failing from 1 IP
    spray_map = defaultdict(set)
    for e in events:
        if e.get("source") == "supabase_auth" and e.get("event") == "login_failed":
            spray_map[e["ip"]].add(e["user"])
    for ip, users in spray_map.items():
        if len(users) >= 5:
            alerts.append({
                "severity": "HIGH",
                "mitre": "T1110.003 (Password Spraying)",
                "title": f"Password spray detected from {ip}",
                "evidence": f"{len(users)} distinct accounts failed login from {ip}",
                "action": "Block source IP at WAF/Edge & audit targeted accounts for 4624/login_success."
            })

    # 2. Cross-Tenant IDOR / RLS Probing: >= 3 RLS denials by same user
    rls_map = defaultdict(list)
    for e in events:
        if e.get("source") == "postgres_rls" and e.get("event") == "rls_denied":
            rls_map[e["user"]].append(e["target"])
    for user, targets in rls_map.items():
        if len(targets) >= 3:
            alerts.append({
                "severity": "HIGH",
                "mitre": "OWASP API1:2023 (BOLA / IDOR Probing)",
                "title": f"Repeated PostgreSQL RLS denials for user {user}",
                "evidence": f"{len(targets)} blocked cross-tenant requests: {', '.join(targets[:4])}",
                "action": "Verify RLS policy held (0 rows returned), revoke active JWT session, and review account."
            })

    # 3. Forged Stripe Webhook Signature
    for e in events:
        if e.get("source") == "stripe_webhook" and e.get("sig_valid") is False:
            alerts.append({
                "severity": "CRITICAL",
                "mitre": "T1565 (Data Manipulation / Webhook Spoofing)",
                "title": f"Forged Stripe webhook rejected from {e['ip']}",
                "evidence": f"Event '{e['event']}' (£{e.get('amount_gbp')}) failed HMAC signature verification",
                "action": "Confirm webhook secret rotation & block source IP."
            })

    # 4. Indirect Prompt Injection Guardrail (OWASP LLM01)
    for e in events:
        if "payload" in e:
            sanitized, hit = sanitize_for_llm(e["payload"])
            if hit:
                alerts.append({
                    "severity": "CRITICAL",
                    "mitre": "OWASP LLM01 (Indirect Prompt Injection)",
                    "title": f"Prompt injection neutralized in user input ({e['user']})",
                    "evidence": f"Sanitized payload before AI triage: \"{sanitized}\"",
                    "action": "Quarantine input from autonomous AI SOC actions; require human-in-the-loop review."
                })

    return alerts

def main():
    base = Path(__file__).parent
    log_path = base / "sample_telemetry.jsonl"
    if not log_path.exists():
        raise SystemExit("Run simulate_logs.py first.")

    alerts = analyze(log_path)
    lines = ["# SOC Sentinel — Daily Security Digest\n"]
    lines.append(f"**Total Alerts Flagged:** {len(alerts)}\n")
    for i, a in enumerate(alerts, 1):
        lines.append(f"## {i}. [{a['severity']}] {a['title']}")
        lines.append(f"- **Framework:** `{a['mitre']}`")
        lines.append(f"- **Evidence:** {a['evidence']}")
        lines.append(f"- **Recommended Action:** {a['action']}\n")

    digest_path = base / "digest.md"
    digest_path.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))

if __name__ == "__main__":
    main()
