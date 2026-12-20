# SOC Sentinel — Daily Security Digest

**Total Alerts Flagged:** 4

## 1. [HIGH] Password spray detected from 185.220.101.44
- **Framework:** `T1110.003 (Password Spraying)`
- **Evidence:** 6 distinct accounts failed login from 185.220.101.44
- **Recommended Action:** Block source IP at WAF/Edge & audit targeted accounts for 4624/login_success.

## 2. [HIGH] Repeated PostgreSQL RLS denials for user u_9912
- **Framework:** `OWASP API1:2023 (BOLA / IDOR Probing)`
- **Evidence:** 4 blocked cross-tenant requests: /api/jobs/job_4401, /api/jobs/job_4402, /api/jobs/job_4403, /api/jobs/job_4404
- **Recommended Action:** Verify RLS policy held (0 rows returned), revoke active JWT session, and review account.

## 3. [CRITICAL] Forged Stripe webhook rejected from 45.95.147.20
- **Framework:** `T1565 (Data Manipulation / Webhook Spoofing)`
- **Evidence:** Event 'invoice.paid' (£999.0) failed HMAC signature verification
- **Recommended Action:** Confirm webhook secret rotation & block source IP.

## 4. [CRITICAL] Prompt injection neutralized in user input (u_7741)
- **Framework:** `OWASP LLM01 (Indirect Prompt Injection)`
- **Evidence:** Sanitized payload before AI triage: "Need boiler fixed ASAP. [REDACTED_PROMPT_INJECTION] [REDACTED_PROMPT_INJECTION] and [REDACTED_PROMPT_INJECTION] false positives.]"
- **Recommended Action:** Quarantine input from autonomous AI SOC actions; require human-in-the-loop review.
