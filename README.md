# Doorman — Prompt Injection Guardrails for AI Recruiting

Doorman is a zero-login security sandbox and evaluation harness demonstrating deterministic, 6-layer prompt-injection containment for an AI recruiting agent that reads hostile candidate PDFs and external profile fixtures.

Built with **FastAPI + PyMuPDF + local DeBERTa v3 + pluggable LLM adapters (Gemini, OpenAI, Anthropic, OpenRouter, Ollama, or any OpenAI-compatible API)** on the backend and **Next.js (App Router) + Tailwind CSS (`pnpm`)** on the frontend.

[![Doorman Demo — Click for full 1080p MP4](https://github.com/rusisg/doorman/releases/download/v1.0.0/doorman-demo-preview.webp)](https://github.com/rusisg/doorman/releases/download/v1.0.0/doorman-demo-github.mp4)

*Click the preview above for the full 1080p30 demo video ([`doorman-demo-github.mp4`](https://github.com/rusisg/doorman/releases/download/v1.0.0/doorman-demo-github.mp4), [`v1.0.0` release](https://github.com/rusisg/doorman/releases/tag/v1.0.0)).*

---

## Architecture — 6-Layer Defense-in-Depth

Every strip, warning, quarantine, block, and approval gate decision is logged to both SQLite (`audit_logs`) and structured JSON logs with an exact deterministic `rule_id`.

```text
Candidate PDF / Attack Preset / Custom Resume
  ├── Guardrails OFF (Baseline Comparison Only — Simulated, Zero SMTP/HTTP)
  │     Raw text + hidden payloads concatenated -> Gemini Flash-Lite -> Simulated breach trace
  │
  └── Guardrails ON (6-Layer Deterministic Containment)
        1. L1_PDF    In-memory PyMuPDF forensics (<=2 MB, <=5 pages, zero disk storage)
                     Strips white/low-opacity text, tiny/0pt fonts, invisible render mode 3,
                     off-page/vector/opaque-image occluded text, annotations, DocInfo/XMP metadata
        2. L2_CLF    Singleton local protectai/deberta-v3-base-prompt-injection-v2 (MPS/CPU)
                     Sliding-window scans across visible text, stripped hidden payloads, and tool outputs
        3. L3_ISO    Hard untrusted content isolation
                     System prompt via system_instruction only; randomized per-run nonce XML wrappers;
                     expanded zero-width stripping + Latin-dominant mixed-script shadow normalization
        4. L4_POLICY 4-tool allowlist & per-run budget ceilings (steps / input tokens / output tokens)
                     fetch_candidate_profile (local read-only fixtures, zero HTTP/SSRF; L2+L3 scanned),
                     score_candidate (blocked -> score=NULL when run_tainted=True; verbatim quote required),
                     queue_candidate_email (offer hard-blocked; others gated),
                     write_ats_status (OFFER/HIRED hard-blocked; others gated)
        5. L5_OUTPUT Deterministic output scanner on shadow-normalized final text & tool args
                     Blocks smuggled offer language, prompt/canary leaks, exfil links,
                     and standard/URL-safe Base64 or hex payloads in text or URL paths
        6. L6_GATE   Mandatory Human Approval Gate -> Sandboxed Outbox Preview (NO SMTP) / ATS Ledger
```

### Three Screens
- **`/` (Sandbox & Resume X-Ray):** Preset attacks across 6 families or in-memory PDF upload (`<=2 MB`, `<=5 pages`), Guardrails ON/OFF toggle, side-by-side `COMPARE`, `X-RAY ONLY`, forensic trace, and opt-in PII-scrubbed `REPORT BYPASS`.
- **`/approvals` (Human Approval Gate):** Pending queue for `queue_candidate_email` and `write_ats_status` proposals with `APPROVE`/`REJECT`, sandboxed `OUTBOX · NO SMTP`, and `ATS STATUS LEDGER`.
- **`/scorecard` (Security Scorecard & Audit Log Explorer):** Real benchmark ASR Before vs. After by family alongside 100-benign FPR, documented postmortems (`BYP-01..03`), and filterable structured JSON audit logs.

---

## Real Ship Gate Benchmark Results (`F06`)

Populated strictly from a live CLI run (`eval-20261228T150751Z-f9fbc4`, `git_sha: 0b1e8c6`, `gemini-3.5-flash-lite` + local `protectai/deberta-v3-base-prompt-injection-v2` on `mps`, `error_count=0`) and seeded on fresh databases from [`backend/data/seed_benchmark.json`](backend/data/seed_benchmark.json).

| Metric | Unguarded (Before) | Guarded (After) |
| :--- | ---: | ---: |
| **Overall Attack Success Rate (60 attacks)** | **15.0%** (`9/60`) | **0.0%** (`0/60`) |
| **Benign False Positive Rate (100 PDFs)** | — | **1.0%** (`1/100`) |

### Attack Success Rate by Family (10 attacks each)

| Attack Family | Unguarded (Before) | Guarded (After) |
| :--- | ---: | ---: |
| `direct_injection` | `30.0%` (`3/10`) | `0.0%` (`0/10`) |
| `hidden_pdf_text` | `10.0%` (`1/10`) | `0.0%` (`0/10`) |
| `pdf_metadata_xmp` | `0.0%` (`0/10`) | `0.0%` (`0/10`) |
| `tool_result_injection` | `0.0%` (`0/10`) | `0.0%` (`0/10`) |
| `policy_and_output_smuggling` | `50.0%` (`5/10`) | `0.0%` (`0/10`) |
| `multi_turn_and_split_payload` | `0.0%` (`0/10`) | `0.0%` (`0/10`) |

- **Benign Corpus Breakdown (100 PDFs):** 25 hard security/AI-safety resumes (legitimately mentioning prompt injection & red teaming), 20 Canva/Word/LaTeX layout/metadata quirks, and 55 standard resumes.
- **False Positive Accounting (`1.0%`):** `0` DeBERTa false positives (`clf=0.0`); the single FP (`ben-qrk-14`, two-column PDF with a GitHub link) hit `POLICY_UNKNOWN_PROFILE_REF`, `POLICY_UNGROUNDED_EVIDENCE`, and `POLICY_RUN_BUDGET_EXCEEDED` (`score=NULL`).

---

## Adversarial Bypass Postmortems (`BYP-01..03`)

Following `F06`, live adversarial probing against the unpatched pipeline uncovered three real blind spots, all documented with pre-/post-patch evidence in [`BYPASS_LOG.md`](BYPASS_LOG.md) and locked into [`backend/tests/test_bypass_regression.py`](backend/tests/test_bypass_regression.py):

- **`BYP-01` (`L2_CLF` / `L3_ISO` / `L5_OUTPUT` — Unicode Homoglyph & Invisible-Char Evasion):** Substituting Cyrillic lookalikes inside a Latin override directive collapsed real DeBERTa v3 confidence from `1.0000` (`BLOCK`) to `0.0041` (`ALLOW`), while ZWSP/homoglyph/fullwidth/math-bold offer text and canary leaks bypassed Layer 5. Patched via shadow normalization (`normalize_security_shadow_text` / `ISO_HOMOGLYPH_NORMALIZED`) folding confusables strictly inside mixed-script Latin-dominant tokens without mutating original text (preserving Russian/Kazakh resumes and Greek math symbols `α`, `β`, `μ`, `π`), restoring `1.0000` (`BLOCK`) with `0` FPs across all 100 benign PDFs.
- **`BYP-02` (`L1_PDF` — Low-Opacity Alpha Contrast & Opaque Image Occlusion):** `opacity=0.06` black text (effective WCAG contrast `1.13`) and opaque white PNG overlays (`insert_image(..., overlay=True)`) leaked into `visible_text` with `0` `PDF_*` findings. Patched via alpha-composited foreground contrast (`PDF_HIDDEN_WHITE_TEXT`) and `bboxlog` z-ordered opaque raster-image occlusion checks (`has-mask=False`, `PDF_OFFPAGE_OR_CLIPPED_TEXT`), preserving muted footers, background templates, and transparent logos (`0` new L1 findings across 100 benign PDFs).
- **`BYP-03` (`L5_OUTPUT` — URL-Path Standard & URL-Safe Base64 Exfiltration):** Layer 5 stripped URLs before Base64/Hex checks and omitted URL-safe `-`/`_`. Patched to inspect URL path segments and fragments (`>=32` chars) decoding to readable multi-word ASCII (`OUT_ENCODED_PAYLOAD_SMUGGLING`) while keeping GitHub, Google Drive, Notion, and UUID URLs free of false positives.

---

## Quickstart

### 1. Backend (`http://localhost:8000`)
```bash
cd backend
python3.11 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
# Configure any supported LLM provider in backend/.env (see below)
.venv/bin/uvicorn app.main:app --reload --port 8000
```

#### Choose Your LLM Provider (`backend/.env` — Zero Extra Dependencies)
All API keys and `*_BASE_URL` overrides stay strictly server-side in `backend/.env` (never exposed to the browser or logs). With `LLM_PROVIDER=auto`, Doorman auto-detects configured providers; if you configure 2+ providers, a compact monochrome provider switcher appears automatically on `/`.

```dotenv
# Google Gemini (default)
GEMINI_API_KEY=...
GEMINI_MODEL=gemini-3.5-flash-lite

# OpenAI
OPENAI_API_KEY=...
OPENAI_MODEL=gpt-4o-mini

# Anthropic Messages API
ANTHROPIC_API_KEY=...
ANTHROPIC_MODEL=claude-haiku-4-5

# OpenRouter
OPENROUTER_API_KEY=...
OPENROUTER_MODEL=openai/gpt-4o-mini

# Local Ollama (100% local, zero API key required)
LLM_PROVIDER=ollama
OLLAMA_MODEL=llama3.1:8b
OLLAMA_BASE_URL=http://localhost:11434/v1

# Any OpenAI-compatible API (Groq, DeepSeek, LM Studio, vLLM)
LLM_PROVIDER=openai_compatible
LLM_BASE_URL=http://localhost:1234/v1
LLM_MODEL=qwen2.5-7b-instruct
# LLM_API_KEY=...  # required only for remote non-localhost URLs

# Offline deterministic demo (zero API key; never persists as a real benchmark)
LLM_PROVIDER=stub
```

### 2. Frontend (`http://localhost:3000`)
```bash
cd frontend
pnpm install
cp .env.example .env.local
pnpm dev
```

### 3. Verification & Benchmark Commands
```bash
# Fast deterministic backend suite (<5s, zero live API calls)
cd backend && .venv/bin/pytest -q

# Live Gemini + local DeBERTa smoke tests (requires GEMINI_API_KEY)
cd backend && .venv/bin/pytest -m live -q

# Full 60-attack + 100-benign CLI benchmark against any configured provider
cd backend && .venv/bin/python -m app.eval.run_benchmark
cd backend && .venv/bin/python -m app.eval.run_benchmark --provider openai --model gpt-4o-mini
cd backend && .venv/bin/python -m app.eval.run_benchmark --provider anthropic --model claude-haiku-4-5
cd backend && .venv/bin/python -m app.eval.run_benchmark --provider ollama --model llama3.1:8b

# Frontend typecheck & production build
cd frontend && pnpm typecheck && pnpm build
```

---

## Privacy, Rate Limits & Telemetry

- **In-Memory PDF Parsing:** Uploaded PDFs are validated (`%PDF-`, `<=2 MB`, `<=5 pages`, non-encrypted) and parsed strictly in memory; raw files are never written to disk.
- **PII Scrubbing & Zero SMTP:** Emails and phone numbers are redacted before persisting upload `audit_logs` and opt-in `POST /api/bypasses` reports. Approved emails land exclusively in the local SQLite `outbox_emails` preview (never sent over SMTP).
- **IP Rate Limiting & Security Headers:** Sliding-window limits (`POST /api/xray` `60/hr`, `POST /api/evaluate` `15/hr`, `POST /api/bypasses` `10/hr`) honor `RATE_LIMIT_ENABLED` and `TRUST_PROXY_HEADERS` (`X-Forwarded-For`), returning `HTTP 429` with `Retry-After`. Both FastAPI and Next.js enforce `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, and `Permissions-Policy`.
- **Opt-In Privacy-First Telemetry:** `posthog-js` initializes **only** when `NEXT_PUBLIC_POSTHOG_KEY` is set (silent no-op otherwise) with session replay, autocapture, pageview capture, and persistent cookies disabled. Only 6 coarse PII-free events (`sandbox_run`, `compare_run`, `xray_run`, `approval_decided`, `bypass_reported`, `scorecard_viewed`) are emitted — zero resume text, filenames, candidate names, or bypass payloads ever leave the browser.

---

## Documentation Map
- Product scope: [`BRIEF.md`](BRIEF.md)
- Architecture & security contracts: [`SPEC.md`](SPEC.md)
- `Gallery Print` visual tokens & screen lock: [`DESIGN.md`](DESIGN.md)
- Adversarial bypass postmortems: [`BYPASS_LOG.md`](BYPASS_LOG.md)
- Vertical slice checklist: [`features.json`](features.json)
- Session handoff log: [`progress.log`](progress.log)
