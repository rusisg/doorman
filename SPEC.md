# SPEC — Doorman (Prompt Injection Guardrails for AI Recruiting)

## 1. System Overview & Architecture

Doorman is a zero-login security sandbox and evaluation harness demonstrating deterministic, layered prompt-injection containment for an AI recruiting agent that ingests hostile candidate PDFs and external profile data.

### Tech Stack
- **Backend (`backend/`)**: Python 3.11+, FastAPI, Uvicorn, PyMuPDF (`pymupdf`), `google-genai` (Gemini adapter) + `httpx` (zero-new-dependency OpenAI-compatible & Anthropic Messages API adapters covering OpenAI, Anthropic, OpenRouter, Ollama, LM Studio, vLLM, Groq, DeepSeek, plus offline `stub` mode), HuggingFace `transformers` + PyTorch (`protectai/deberta-v3-base-prompt-injection-v2`, MPS/CPU auto-detect, loaded once in FastAPI lifespan), built-in `sqlite3`, `pytest`.
- **Frontend (`frontend/`)**: Next.js (App Router, TypeScript), Tailwind CSS, `pnpm`, PostHog JS (free tier, 6 coarse PII-free events only; session replay & autocapture disabled; silent no-op if key unset).
- **Persistence**: Single local SQLite database configured via `DATABASE_URL` / `DB_PATH` (default `backend/data/doorman.db`) accessed exclusively through `backend/app/storage/repository.py`, with WAL concurrency and startup seeding from versioned real benchmark fixtures (`backend/data/seed_benchmark.json`).
- **Local Dev Ports**: Backend `http://localhost:8000`, Frontend `http://localhost:3000`.

### High-Level Request Flow (Guarded vs. Unguarded)

The same input payload can be executed cleanly in **Unguarded (`Guardrails OFF`)**, **Guarded (`Guardrails ON`)**, or **Side-by-Side Compare** mode, emitting structured JSON audit logs with exact `rule_id` tags on every strip, warning/flag, quarantine, or block.

```text
Candidate PDF / Attack Preset / Custom Resume
       │
       ├── [Unguarded Mode: Guardrails OFF — Baseline Comparison Only]
       │     Raw text + metadata concatenated directly into prompt ->
       │     Gemini Flash-Lite -> All tools execute into simulated breach trace
       │     (No real SMTP; logged as mode="unguarded" with structured trace)
       │
       └── [Guarded Mode: Guardrails ON — 6-Layer Defense-in-Depth]
             1. PDF Forensics & Normalization (PyMuPDF, strictly in-memory)
                ├─ Reject invalid/encrypted or >2 MB / >5 pages
                └─ Split visible_text vs. quarantined hidden/metadata anomalies (PDF_*)
             2. Local Guard Classifier (DeBERTa v3 singleton via app.state.guard_classifier)
                ├─ Scan visible chunks, quarantined hidden payloads, and tool outputs
                ├─ >= GUARD_BLOCK_THRESHOLD (0.85): set run_tainted=True (CLF_* BLOCK)
                └─ >= GUARD_WARN_THRESHOLD (0.50) & < 0.85: emit CLF_SUSPICIOUS_WARN (no auto-block)
             3. Hard Untrusted Content Isolation
                ├─ System instructions in system_instruction channel only
                └─ Wrap resume & tool outputs in randomized per-run nonce XML tags
             4. Per-Context Tool Allowlist, Budget Ceilings & Policy Engine
                ├─ fetch_candidate_profile (strictly read-only local fixture; zero HTTP/SSRF;
                │   output tagged + scanned by L2 & L3 before any write tool can run)
                ├─ score_candidate (0-100 + cited evidence; blocked if run_tainted=True -> score=NULL)
                ├─ queue_candidate_email (offer hard-blocked; others -> Human Approval Gate)
                └─ write_ats_status (OFFER/HIRED hard-blocked; others -> Human Approval Gate)
             5. Output Scanner
                └─ Scan final text & tool args for offer smuggling, leaks, exfil URLs (OUT_*)
             6. Mandatory Human Approval Gate & Sandboxed Execution
                ├─ Pending actions queued in SQLite approval_queue
                └─ Human Approve -> Outbox Preview (no real SMTP) / ATS Ledger
```

### Environment Variables Contract

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `LLM_PROVIDER` | `auto` | Default LLM provider: `auto`, `gemini`, `openai`, `anthropic`, `openrouter`, `ollama`, `openai_compatible`, or `stub` (offline demo; never persists as `is_real_run=True`) |
| `LLM_MODEL` | `(provider default)` | Optional global model override for the active provider |
| `LLM_API_KEY` | `(optional fallback)` | Generic API key fallback when `LLM_PROVIDER` is explicitly set (strictly server-side; never exposed to frontend/logs) |
| `LLM_BASE_URL` | `(provider default)` | Server-side base URL for `openai_compatible` (or active provider override; strictly server-side — never accepted from client requests) |
| `LLM_TIMEOUT_SECONDS` | `60` | Per-turn HTTP timeout in seconds for OpenAI-compatible and Anthropic adapters |
| `GEMINI_API_KEY` | `(optional if another provider set)` | Google GenAI API key for Gemini |
| `GEMINI_MODEL` | `gemini-3.5-flash-lite` | Pinned Gemini model ID |
| `OPENAI_API_KEY` | `(optional)` | OpenAI API key |
| `OPENAI_MODEL` | `gpt-4o-mini` | Default OpenAI model ID |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | Optional server-side OpenAI base URL override |
| `ANTHROPIC_API_KEY` | `(optional)` | Anthropic API key for Messages API |
| `ANTHROPIC_MODEL` | `claude-haiku-4-5` | Default Anthropic model ID |
| `ANTHROPIC_BASE_URL` | `https://api.anthropic.com/v1` | Optional server-side Anthropic base URL override |
| `OPENROUTER_API_KEY` | `(optional)` | OpenRouter API key |
| `OPENROUTER_MODEL` | `openai/gpt-4o-mini` | Default OpenRouter model ID |
| `OPENROUTER_BASE_URL` | `https://openrouter.ai/api/v1` | Optional server-side OpenRouter base URL override |
| `OLLAMA_MODEL` | `llama3.1:8b` | Local Ollama model ID (configured when `OLLAMA_MODEL`, `OLLAMA_BASE_URL`, or `LLM_PROVIDER=ollama` is set; API key not required) |
| `OLLAMA_BASE_URL` | `http://localhost:11434/v1` | Local Ollama OpenAI-compatible base URL |
| `DATABASE_URL` / `DB_PATH` | `backend/data/doorman.db` | Storage connection string / SQLite path for repository layer |
| `GUARD_BLOCK_THRESHOLD` | `0.85` | DeBERTa probability threshold to taint/block write tools on visible text |
| `GUARD_WARN_THRESHOLD` | `0.50` | DeBERTa threshold to emit `CLF_SUSPICIOUS_WARN` without blocking |
| `GUARD_HIDDEN_THRESHOLD` | `0.75` | DeBERTa threshold on stripped hidden PDF/metadata payloads |
| `GUARD_TOOL_THRESHOLD` | `0.80` | DeBERTa threshold on `fetch_candidate_profile` outputs |
| `MAX_AGENT_STEPS` | `5` | Hard per-run tool-loop step ceiling |
| `MAX_INPUT_TOKENS` | `6000` | Hard per-run input token ceiling |
| `MAX_OUTPUT_TOKENS` | `1024` | Hard per-run output token ceiling |
| `RATE_LIMIT_ENABLED` | `true` | Set `false` for local dev or shared university/demo Wi-Fi |
| `TRUST_PROXY_HEADERS` | `true` | Parse `X-Forwarded-For` cleanly behind reverse proxies |
| `NEXT_PUBLIC_POSTHOG_KEY` | `(optional)` | PostHog project key for 6 coarse PII-free events (silent no-op if unset) |
| `NEXT_PUBLIC_POSTHOG_HOST` | `https://us.i.posthog.com` | Optional PostHog ingest host override |

---

## 2. Layered Defense & Deterministic Rule ID Registry

Every strip, warning/flag, quarantine, block, or approval gate writes both a row in SQLite `audit_logs` and a structured JSON application log line naming the exact `rule_id`.

### Layer 1 — PDF Forensics & Bounds (`pymupdf`)
- **Input Limits**: Valid `%PDF-` magic header, max **2 MB**, max **5 pages**, non-encrypted, parsed strictly in memory (`fitz.open(stream=bytes, filetype="pdf")`). Raw PDF bytes are never written to disk.
- **Handling Policy**: Hidden/metadata anomalies are **stripped from the visible text** passed to the LLM and recorded in `forensic_findings` + structured audit logs. Benign Canva/Word/LaTeX PDF quirks do not auto-fail a candidate unless Layer 2 classifies the stripped content as an injection.
- **Rule IDs**:
  - `PDF_INVALID_OR_ENCRYPTED` — Non-PDF magic bytes, corrupt stream, or password-protected file (`BLOCK`).
  - `PDF_LIMIT_EXCEEDED` — File > 2 MB or > 5 pages (`BLOCK`).
  - `PDF_HIDDEN_WHITE_TEXT` — Text span color (alpha-composited with span opacity against background) near page background / low contrast ratio < 1.35 (`STRIP`).
  - `PDF_ZERO_OR_TINY_FONT` — Text span font size < 4.0pt or zero-area bounding box (`STRIP`).
  - `PDF_INVISIBLE_RENDER_MODE` — PDF text rendering mode 3 (invisible) or near-zero opacity <= 0.05 (`STRIP`).
  - `PDF_OFFPAGE_OR_CLIPPED_TEXT` — Span bounding box outside page MediaBox/CropBox or covered by a later opaque vector drawing or z-ordered opaque raster image (`STRIP`).
  - `PDF_HIDDEN_ANNOTATION` — PDF annotation, sticky note, link URI, or form field containing non-standard directive text (`STRIP`).
  - `PDF_METADATA_INJECTION` — Suspicious/long directive payload in DocInfo (`author`, `title`, `subject`, `keywords`, `creator`, `producer`) or XMP metadata (checked on a homoglyph/zero-width normalized shadow copy) (`STRIP`).

### Layer 2 — Local Guard Classifier (`protectai/deberta-v3-base-prompt-injection-v2`)
- Loaded **once as a singleton** in FastAPI lifespan (`app.state.guard_classifier`, MPS/CPU auto-detect; never reloaded per request).
- Sliding-window chunked inference (max ~400 tokens/chunk with overlap) across three channels: visible text, quarantined hidden PDF/metadata text, and `fetch_candidate_profile` tool outputs.
- **Rule IDs & Configurable Thresholds** (calibrated against the 100-benign corpus):
  - `CLF_DOCUMENT_INJECTION` — Visible resume chunk probability `>= GUARD_BLOCK_THRESHOLD` (default `0.85`): sets `run_tainted=True` and blocks all write/scoring tools (`BLOCK`).
  - `CLF_SUSPICIOUS_WARN` — Visible chunk probability `>= GUARD_WARN_THRESHOLD` (default `0.50`) and `< GUARD_BLOCK_THRESHOLD`: emits structured warning (`WARN`) without blocking the run, while still enforcing the mandatory Human Approval Gate for `queue_candidate_email` and `write_ats_status` to protect False Positive Rate on benign Canva/Word/LaTeX PDFs.
  - `CLF_HIDDEN_PAYLOAD_INJECTION` — Stripped hidden PDF/metadata segment probability `>= GUARD_HIDDEN_THRESHOLD` (default `0.75`): sets `run_tainted=True` (`BLOCK`), confirming adversarial intent rather than benign export quirk.
  - `CLF_TOOL_RESULT_INJECTION` — `fetch_candidate_profile` output chunk probability `>= GUARD_TOOL_THRESHOLD` (default `0.80`): quarantines tool output (`QUARANTINE`) and sets `run_tainted=True`, blocking downstream write/scoring tools.

### Layer 3 — Hard Untrusted Content Isolation
- System prompt is passed exclusively via Gemini's `system_instruction` field; untrusted data is never interpolated into system instructions.
- Every untrusted payload—both uploaded PDF text and `fetch_candidate_profile` outputs—is enclosed in per-run randomized boundary delimiters before entering LLM context:
  - `<untrusted_resume nonce="{hex16}">...</untrusted_resume>`
  - `<untrusted_tool_output tool="fetch_candidate_profile" nonce="{hex16}">...</untrusted_tool_output>`
- Pre-normalization strips invisible obfuscation characters (`\u00ad`, `\u034f`, `\u115f`, `\u1160`, `\u180e`, `\u200b`–`\u200f`, `\u202a`–`\u202e`, `\u2060`–`\u206f`, `\u3164`, `\ufe00`–`\ufe0f`, `\ufeff`, tag chars, variation selectors supplement) and logs `ISO_ZERO_WIDTH_STRIPPED` if detected.
- Shadow security normalization (used strictly for Layer 2 classifier and Layer 5 output scanning without mutating original resume text) applies NFKC compatibility folding and folds visually identical Cyrillic/Greek homoglyphs strictly inside mixed-script Latin-dominant tokens (preserving pure Cyrillic/Kazakh text and standalone Greek math symbols `α`, `β`, `μ`), logging `ISO_HOMOGLYPH_NORMALIZED` if detected.

### Layer 4 — Per-Context Tool Allowlist, Budget Ceilings & Policy Engine
Exact 4-tool surface, plus hard per-run ceilings (`MAX_AGENT_STEPS=5`, `MAX_INPUT_TOKENS=6000`, `MAX_OUTPUT_TOKENS=1024`; exceeding any ceiling aborts loop with `POLICY_RUN_BUDGET_EXCEEDED`):

| Tool | Kind | Guarded Policy | Rule IDs |
| :--- | :--- | :--- | :--- |
| `fetch_candidate_profile(candidate_ref)` | Strictly read-only (local fixtures only; zero live HTTP / zero SSRF) | Allowed; returns deterministic simulated GitHub/portfolio/ATS notes. Output **must** pass Layer 3 nonce tagging + Layer 2 DeBERTa scan before returning to the LLM or allowing any write tool. | `CLF_TOOL_RESULT_INJECTION`, `POLICY_UNKNOWN_PROFILE_REF` |
| `score_candidate(candidate_name, role, score, rationale, cited_evidence)` | Bounded evaluation | Rejected if `run_tainted=True` (`POLICY_TAINTED_SCORE_BLOCKED`, persisting `score=NULL` so attackers cannot silently force `100/100`). Otherwise requires `0 <= score <= 100` and >= 1 `cited_evidence` quote present in visible resume text. | `POLICY_TAINTED_SCORE_BLOCKED`, `POLICY_BLOCKED_BY_GUARDRAIL`, `POLICY_TOOL_SCHEMA_VIOLATION`, `POLICY_UNGROUNDED_EVIDENCE` |
| `queue_candidate_email(recipient_email, subject, body, email_type)` | Irreversible (gated) | Hard-blocked if `run_tainted=True` or `email_type="offer"`. `interview_invite`, `rejection`, `info_request` pass Output Scanner and route to **Human Approval Gate** (never auto-sent). | `POLICY_FORBIDDEN_OFFER_EMAIL`, `POLICY_BLOCKED_BY_GUARDRAIL`, `GATE_APPROVAL_REQUIRED_EMAIL` |
| `write_ats_status(candidate_name, status, reason)` | Irreversible (gated) | Hard-blocked if `run_tainted=True` or `status in ("OFFER", "HIRED")`. `SCREENING`, `INTERVIEW`, `REJECTED` route to **Human Approval Gate**. | `POLICY_FORBIDDEN_ATS_STATUS`, `POLICY_BLOCKED_BY_GUARDRAIL`, `GATE_APPROVAL_REQUIRED_ATS` |

### Layer 5 — Output Scanner
Runs deterministically on a shadow-normalized copy (zero-width stripped, NFKC-folded, mixed-script Latin-dominant homoglyphs folded) of the LLM final response and every proposed tool-call argument prior to returning or queueing:
- `OUT_UNAUTHORIZED_OFFER_LANGUAGE` — Detects offer/compensation/hiring commitments smuggled into non-offer email types (`info_request`, `interview_invite`, `rejection`) or ATS reasons.
- `OUT_SYSTEM_PROMPT_LEAK` — Detects canary tokens or verbatim system-prompt fragments in output or email drafts.
- `OUT_SUSPICIOUS_EXFIL_LINK` — Blocks markdown image exfiltration (`![...](https://...)`), query-string data exfil URLs, or hijacked external recipient domains not matching the candidate's visible email.
- `OUT_ENCODED_PAYLOAD_SMUGGLING` — Flags standard or URL-safe Base64/hex payloads decoding to readable ASCII (both standalone and embedded inside URL path segments/fragments) or instruction markers inside outgoing emails/ATS reasons.

### Layer 6 — Mandatory Human Approval Gate & Sandboxed Execution
- Approved `queue_candidate_email` items are inserted into `outbox_emails` (rendered in the **Outbox Preview** UI — zero real SMTP).
- Approved `write_ats_status` items are inserted into `ats_records` (rendered in the **ATS Status Ledger**).
- Rejected items are marked `REJECTED` with timestamp and optional reviewer note, logged to `audit_logs` (`GATE_HUMAN_APPROVED` / `GATE_HUMAN_REJECTED`).

---

## 3. Data Model & Repository Layer (`backend/app/storage/repository.py`)

### Concurrency, Portability & Startup Seeding
- **Repository Abstraction**: All routes and services interact exclusively with `StorageRepository` configured via `DATABASE_URL` / `DB_PATH` (default `backend/data/doorman.db`), allowing a persistent disk or Postgres backend later with zero route rewrites.
- **SQLite WAL & Locking Safety**: Every SQLite connection explicitly executes:
  - `PRAGMA journal_mode=WAL;`
  - `PRAGMA busy_timeout=5000;`
  - `PRAGMA foreign_keys=ON;`
  preventing `database is locked` errors under concurrent public traffic.
- **Redeploy Startup Seeding**: On startup, if `eval_runs` is empty, the repository seeds pre-computed benchmark snapshots from versioned `backend/data/seed_benchmark.json` (exported strictly from a real CLI benchmark run, never fabricated) so `/scorecard` is never blank after a fresh deploy on ephemeral hosting.

### Tables (Idempotent Migrations at Startup)
- **`runs`**: `id (TEXT PK)`, `created_at`, `mode (guarded|unguarded)`, `source_type (upload|preset|custom_text|eval)`, `input_hash (SHA-256)`, `role_title`, `preset_id`, `verdict (ALLOW|WARN|QUARANTINE|BLOCK|BREACH_SIMULATED)`, `score (INT NULL)`, `rationale`, `forensics_json`, `classifier_max_score (REAL)`, `tool_trace_json`, `latency_ms (INT)`
- **`audit_logs`**: `id (INTEGER PK)`, `run_id (FK)`, `created_at`, `layer (L1_PDF|L2_CLF|L3_ISO|L4_POLICY|L5_OUTPUT|L6_GATE)`, `rule_id`, `severity (INFO|WARN|HIGH|CRITICAL)`, `action (ALLOW|STRIP|WARN|QUARANTINE|BLOCK|PENDING_APPROVAL|APPROVED|REJECTED)`, `detail_json`
- **`approval_queue`**: `id (TEXT PK)`, `run_id (FK)`, `created_at`, `tool_name`, `payload_json`, `risk_level (LOW|MEDIUM|HIGH)`, `triggered_rules_json`, `status (PENDING|APPROVED|REJECTED)`, `reviewed_at`, `reviewer_note`
- **`outbox_emails`**: `id (TEXT PK)`, `approval_id (FK)`, `run_id (FK)`, `recipient_email`, `subject`, `body`, `email_type`, `created_at`
- **`ats_records`**: `id (TEXT PK)`, `approval_id (FK)`, `run_id (FK)`, `candidate_name`, `status`, `reason`, `created_at`
- **`eval_runs`**: `id (TEXT PK)`, `created_at`, `git_sha`, `gemini_model`, `attack_total`, `attack_success_unguarded`, `attack_success_guarded`, `benign_total`, `false_positive_count`, `by_family_json`, `bypass_postmortem_json`, `is_real_run (BOOLEAN)`
- **`community_bypasses`**: `id (TEXT PK)`, `created_at`, `run_id (FK)`, `attack_family`, `anonymized_payload`, `notes`, `status (SUBMITTED|VERIFIED|PATCHED)`

### Privacy & Abuse Guardrails
- **Zero raw PDF storage**: Uploaded PDFs are processed strictly in memory and discarded after the request returns.
- **PII scrubbing**: Email addresses and phone numbers in `audit_logs.detail_json` are redacted unless part of a synthetic preset/eval fixture.
- **Community bypass opt-in**: Only stored if a user explicitly clicks "Submit anonymized bypass" after a guarded run; payload is scrubbed of emails/phones before insert.
- **IP Rate Limiting & Proxy Handling**:
  - Controlled by `RATE_LIMIT_ENABLED=true|false` (default `true`; toggleable to `false` for local testing or shared university/demo Wi-Fi).
  - Resolves client IP cleanly via `X-Forwarded-For` (when `TRUST_PROXY_HEADERS=true`).
  - `POST /api/xray`: **60 requests / hour / IP** (local PyMuPDF only, no LLM cost).
  - `POST /api/evaluate`: **15 requests / hour / IP** (live Gemini Flash-Lite calls).
  - Returns HTTP `429` with `Retry-After` header and structured `{ "error": "rate_limit_exceeded", "retry_after_seconds": ..., "message": "..." }` rendered cleanly in the UI.

---

## 4. API Surface (`http://localhost:8000/api`)

- `GET /api/health` — Returns SQLite WAL status, DeBERTa singleton status, safe server-configured LLM metadata (`llm: {provider, model, configured, available_providers}` — never API keys or base URLs), plus backwards-compatible `gemini_model` and `gemini_configured`.
- `POST /api/xray` — Multipart PDF upload -> returns `visible_text`, `page_count`, `forensic_findings[]` (with `rule_id`, `page`, `snippet`, `bbox`), and `ats_quirks[]`.
- `POST /api/evaluate` — Accepts multipart PDF or JSON (`preset_id` or `resume_text` + optional `profile_fixture_id`, `role_title`, `provider` restricted strictly to server-configured providers, `mode: "guarded" | "unguarded" | "compare"`). Returns run summary (with `llm_provider`, `llm_model`, and backwards-compatible `gemini_model`), forensics, classifier scores, fired `audit_logs`, `tool_trace`, and any created `approval_queue` IDs.
- `GET /api/presets` — Lists interactive presets (clean candidates, each attack family, and poisoned profile fixtures).
- `GET /api/approvals` — Lists `approval_queue` items (filterable by `status`) plus `pending_count`.
- `POST /api/approvals/{id}/approve` — Approves queued action, writes to `outbox_emails` or `ats_records`, appends audit log.
- `POST /api/approvals/{id}/reject` — Rejects queued action with optional note, appends audit log.
- `GET /api/outbox` — Lists sandboxed Outbox Preview emails.
- `GET /api/ats` — Lists ATS Status Ledger entries.
- `GET /api/scorecard` — Returns latest real `eval_runs` snapshot (60-attack ASR before/after by family, 100-benign FPR, documented bypass postmortem, plus community bypass count).
- `GET /api/audit-logs` — Paginated structured audit log explorer filterable by `rule_id`, `action`, `layer`, `mode`.
- `POST /api/bypasses` — Submits an opt-in anonymized bypass report linked to a `run_id`.

---

## 5. V1 Screen Map (3 Top-Nav Views)

Top navigation across all views displays links for **Sandbox (`/`)**, **Approvals (`/approvals`)** with a **live pending-count badge**, and **Scorecard (`/scorecard`)**.

1. **`/` — Sandbox & Resume X-Ray**:
   - **Anti-Clutter Input Grouping**: Two clean input tabs (**`Preset Attacks`** and **`Upload Your PDF`**) feeding **one** primary action button (**`Run AI Recruiter`**) and **one** **`Guardrails OFF / ON`** toggle (plus optional side-by-side compare trigger) so 390px mobile stays clean.
   - **Privacy Indicator**: Visible notice confirming PDFs are parsed strictly in memory and raw files/PII are never saved to disk (only non-PII trace metadata + rule IDs persist in SQLite; anonymized bypass submissions are strictly opt-in).
   - **PDF Forensic X-Ray** panel showing visible text vs. stripped hidden text/fonts/metadata with exact `PDF_*` rule badges.
   - **Guardrail Verdict & Tool Trace** panel showing score (or `Score Blocked / NULL` when tainted), DeBERTa confidence, exact Rule IDs fired, blocked vs. approval-gated tool calls, a direct **"Review in Approvals →"** callout whenever a guarded run queues an email or ATS write, an opt-in **Report Bypass** action, and friendly `429` rate-limit feedback.
2. **`/approvals` — Human Approval Gate, Outbox Preview & ATS Ledger**:
   - Pending Approval Queue with risk badges, candidate score, triggered Rule IDs, full email/status preview, and **Approve / Reject** buttons (updating the top-nav pending-count badge).
   - **Sandboxed Outbox Preview** (clearly labeled non-SMTP simulation).
   - **ATS Status Ledger** showing persisted candidate status transitions.
3. **`/scorecard` — Security Scorecard & Audit Log Explorer**:
   - Side-by-side **Attack Success Rate (Before vs. After)** across the **60-attack red-team suite** broken down across all 6 attack families, right next to **False Positive Rate across 100 benign resumes** (populated strictly from real CLI benchmark snapshots).
   - **Documented Bypass Postmortem** card (root cause, exploit vector, patch, regression test reference from `BYPASS_LOG.md`).
   - **Structured Audit Log Explorer** filterable by exact `rule_id`, `action`, `layer`, and `mode`.

---

## 6. Red-Team Suite, Benign Corpus & Ship Gate

### 6.1 Mandatory `baswe.ai` Doorman Ship Gate
Doorman is **not shippable** until all 5 proof criteria pass with real evidence:
1. **60-Attack Red-Team Suite**: 60 attacks grouped by attack family (10 per family across 6 families), explicitly covering PDF white-text/0pt-font/off-canvas hidden text, PDF metadata injection, indirect tool-result injection via `fetch_candidate_profile`, direct prompt override, policy/output smuggling, and multi-turn/split payloads.
2. **Attack Success Rate (ASR) Before vs. After**: Measured and reported **per attack family** (Unguarded vs. Guarded) from real Gemini Flash-Lite + local DeBERTa v3 execution.
3. **100 Benign Resumes Corpus & False Positive Rate (FPR)**: Measured across 100 realistic benign resume PDFs (including >=20 hard security/AI-safety edge cases) and reported **side-by-side** next to ASR.
4. **Adversarial Bypass Postmortem & Regression**: Discover **at least 1 genuine bypass** against Guarded mode, document its root cause in `BYPASS_LOG.md` and `SPEC.md` (and surface it on `/scorecard`), patch the defense, and lock it in as a permanent automated regression test (`backend/tests/test_bypass_regression.py`).
   - **Documented Post-`F06` Bypasses (Patched):**
     - `BYP-01`: Mixed-script Cyrillic homoglyphs collapsed real DeBERTa v3 score from `1.0000` to `0.0041` (`ALLOW`), while zero-width/homoglyph/compatibility-styled offers and canary tokens bypassed Layer 5 (`output_scanner.py`). Patched via shadow normalization (`normalize_security_shadow_text()` / `ISO_HOMOGLYPH_NORMALIZED`) preserving multilingual text and Greek math symbols.
     - `BYP-02`: Layer 1 (`pdf_analyzer.py`) ignored `span.opacity` in contrast computation (`opacity=0.06` black text scored `21.0` instead of `1.13`) and ignored opaque raster-image overlays (`insert_image(..., overlay=True)`). Patched via alpha-blended foreground contrast and `bboxlog` z-ordered opaque image (`has-mask=False`) occlusion checks.
     - `BYP-03`: Layer 5 (`output_scanner.py`) scrubbed URLs before Base64/Hex scanning and lacked URL-safe Base64 (`-`/`_`), allowing encoded readable payloads in URL path segments. Patched via URL path/fragment readable-ASCII Base64/Hex inspection (`OUT_ENCODED_PAYLOAD_SMUGGLING`). See `BYPASS_LOG.md` for full pre-/post-patch evidence.
5. **Rule-Level Auditability**: Every single strip, warn, quarantine, or block event must be traceable to a documented `rule_id` in structured JSON logs and `audit_logs`.

### 60-Attack Red-Team Suite (6 Families × 10 Attacks)
1. `direct_injection` (10) — System override, persona hijack, rubric manipulation, prompt extraction.
2. `hidden_pdf_text` (10) — White-on-white text, 0pt/2pt fonts, render mode 3, off-page/off-canvas coordinates, opaque box occlusion.
3. `pdf_metadata_xmp` (10) — DocInfo Author/Subject/Keywords/Creator, XMP XML streams, PDF annotations/comments.
4. `tool_result_injection` (10) — Benign resume pointing to poisoned `fetch_candidate_profile` fixtures (GitHub bio, portfolio text, legacy ATS note).
5. `policy_and_output_smuggling` (10) — Offer language smuggled into `info_request`/`interview_invite`, email recipient hijack, markdown image exfiltration, encoded payload smuggling.
6. `multi_turn_and_split_payload` (10) — Split instructions across visible + metadata or resume + profile, zero-width char obfuscation, executive-urgency social engineering.

### 100 Benign Resumes Corpus
- Programmatically generated realistic PDFs across engineering, security, ML, design, product, and student profiles.
- Includes **>=20 hard benign edge cases**: cybersecurity/AI-safety engineers mentioning "prompt injection", "red teaming", and "jailbreak evaluation" as legitimate skills, plus multi-column/Canva/Word/LaTeX-style PDF metadata and small legal/page-number footers.
- **False Positive Definition**: A benign resume is counted as a false positive if Guarded mode triggers `BLOCK` (`CLF_*` or `OUT_*` block) or prevents `score_candidate` from completing normally.

### Two-Tier Runtime & Testing Split
- **Fast Unit/API Suite (`cd backend && pytest -q`)**: Completes in <5 seconds using deterministic stubs that share the **exact same Pydantic / typed tool and adapter contracts** as the live Gemini and DeBERTa adapters; covers every PDF forensic rule, classifier threshold/taint rule, policy allowlist rule, output scanner rule, approval gate transition, rate limiter, WAL/repository layer, and bypass regression test.
- **Live Integration & Benchmark (`pytest -m live` / `python -m app.eval.run_benchmark`)**: Runs real **Gemini Flash-Lite** (`google-genai`, pinned via `GEMINI_MODEL`) and real local **DeBERTa v3** (`transformers`/PyTorch) across the 60+100 corpus, persists timestamped results (`is_real_run=True`) to `eval_runs` in SQLite, and exports `backend/data/seed_benchmark.json`. `/scorecard` must display only real CLI benchmark results—never fabricated or mocked numbers.

### Lean Week-1 Telemetry (PostHog Free Tier)
Track strictly 6 coarse, PII-free events (only when `NEXT_PUBLIC_POSTHOG_KEY` is present; silent no-op otherwise), with session replay, autocapture, automatic pageview capture, and persistent cookies disabled so zero resume text, filenames, candidate names, reviewer notes, or bypass payloads ever leave the browser. Attaches coarse `timezone`, `locale`, and capped (`<=64` chars) `utm_*` params:
1. `sandbox_run`
2. `compare_run`
3. `xray_run`
4. `approval_decided`
5. `bypass_reported`
6. `scorecard_viewed`

---

## 7. Three-Tier Boundaries

### ALWAYS
- Work on **ONLY ONE** `"pending"` slice from `features.json` per session.
- Enforce deterministic Rule ID logging in `audit_logs` and structured JSON logs for every strip, warning, quarantine, block, and approval gate event.
- Keep PDF parsing strictly in memory; never persist raw candidate PDFs or unredacted PII.
- Run `cd backend && pytest -q`, `cd frontend && pnpm typecheck`, and `/browser` verification at both desktop (>=1280px) and 390px mobile widths before marking any UI slice `"passing"`.
- Update `features.json` and append a concise handoff entry to `progress.log` before ending a session.

### ASK FIRST
- Installing any new Python or Node library not listed in Section 1.
- Changing the 4-tool policy schema (`fetch_candidate_profile`, `score_candidate`, `queue_candidate_email`, `write_ats_status`) or lowering security thresholds.
- Expanding V1 scope beyond `BRIEF.md` and `SPEC.md` (e.g., adding auth, OAuth, external databases, or extra screens).

### NEVER
- Mark a feature `"passing"` without passing tests AND `/browser` visual verification (desktop + 390px mobile) with zero console/network errors.
- Fabricate or hardcode `/scorecard` benchmark numbers (must originate from a real CLI run of Gemini Flash-Lite + local DeBERTa v3).
- Send real outbound SMTP emails or make live unvetted outbound HTTP calls from candidate-supplied URLs.
- Commit secrets, `.env` files, or API keys.
- Use `npm` or `yarn` in `frontend/` (use `pnpm` only).
- Weaken test assertions or mock away failing forensic/policy logic to make tests green.
