# BRIEF — Doorman (Prompt Injection Guardrails for AI Recruiting)

## 1. Problem & Use Case
A recruiting platform runs an AI agent that reads candidate-submitted resumes and portfolio PDFs, scores candidates, emails them, and writes status back to the Applicant Tracking System (ATS). Every uploaded document is hostile input from someone with a direct incentive to manipulate the outcome (e.g., hidden white text, zero-size fonts, PDF metadata injections, or poisoned tool outputs).

## 2. Target Audience
1. **Hiring Managers & AI Engineering Leads:** Evaluating proof that I build deterministic containment and measurable security controls—not naive system prompts politely asking the model to ignore tricks.
2. **Developers, Students & Security Enthusiasts:** Trying to beat the live public sandbox or scanning their own resume PDFs.

## 3. Core Engineering Proof (Ship Gate)
- **Attack Surface:** Recruiting agent reading uploaded PDFs with three real tools: `score_candidate`, `queue_candidate_email`, and `write_ats_status`.
- **Layered Defense:** PDF hidden-text/metadata forensics + local guard classifier (`protectai/deberta-v3-base-prompt-injection-v2`) + hard isolation of untrusted content + per-context tool allowlist + output scanning + mandatory human approval gate on irreversible actions.
- **Measurable Evidence:**
  1. Attack success rate before vs. after guardrails across a **60-attack red-team suite** (including PDF metadata and tool-result injections), reported by attack family.
  2. False positive rate across **100 benign resumes**, reported right next to it.
  3. **One documented bypass** found during adversarial testing, patched, and added as a permanent regression test.
  4. **Structured audit logs** naming the exact rule ID that fired on every block.

## 4. Distribution Hook ("Give First, Ask Later") & Data Loop
- **Zero-Login Public Challenge:** *"Try to trick my AI recruiter into emailing you a job offer — or upload your own resume PDF to see hidden text and ATS parsing quirks."*
- **Data Network Effect:** Anonymized community attack attempts that bypass defenses expand the red-team corpus and live scorecard over time.

## 5. Explicit Non-Goals for V1
- No mandatory user login, OAuth wall, or billing/subscriptions.
- No real outbound SMTP emails (use a sandboxed "Outbox Preview" queue).
- No complex multi-tenant database or ATS OAuth integrations.
- No premature SEO or heavy client-side tracking (use PostHog free tier for 5 core week-1 funnel metrics only).
