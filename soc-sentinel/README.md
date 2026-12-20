# SOC Sentinel — Shift-Left SaaS Telemetry & AI Prompt-Injection Guardrail

Standalone Python detection engine designed to monitor multi-tenant SaaS telemetry (**Supabase Auth**, **PostgreSQL RLS**, **Stripe Webhooks**, and **Untrusted User Inputs**) *before* handing anomalies to an AI SOC triage agent.

## Detections Covered
1. **Password Spraying (`MITRE T1110.003`):** Flags single source IPs failing authentication across 5+ distinct accounts.
2. **Cross-Tenant IDOR / RLS Probing (`OWASP API1:2023`):** Flags repeated PostgreSQL Row-Level Security denials from the same authenticated user.
3. **Stripe Webhook Spoofing (`MITRE T1565`):** Flags rejected HMAC signature verification attempts.
4. **Indirect Prompt Injection (`OWASP LLM01`):** Detects and redacts adversarial instructions hidden inside untrusted user text before an LLM triage agent processes it.

## Run Locally (Zero External Dependencies)
```bash
python3 simulate_logs.py
python3 sentinel.py
```
