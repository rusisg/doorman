# DESIGN — Doorman (`Gallery Print` Design System)

## 1. Visual Philosophy & Strict Anti-Slop Rules

- **Aesthetic**: Museum-grade fashion minimalism meets precision security workbench — an editorial Swiss grid inspired by archival lookbooks and monochrome index tables.
- **Zero SaaS Ornamentation**:
  - Strict `0px` border radius on every element (buttons, inputs, tags, badges, containers, table cells).
  - Zero drop shadows, zero rounded cards, zero gradients, zero blur/glass effects, zero decorative icons, and zero fade/scroll animations.
- **Zero Page Headers or Descriptions**:
  - All 3 routes (`/`, `/approvals`, `/scorecard`) omit H1 page titles, section marketing copy, and subtitle paragraphs. Each route jumps directly from the slim top-nav hairline divider into functional controls or data.
- **Privacy Notice Relocation**:
  - No inline top privacy banner. Instead, render a quiet `10px` uppercase `IBM Plex Mono` footer line at the bottom of `/`: `IN-MEMORY ONLY · ZERO DISK STORAGE`.
- **Brand Mark**:
  - Source asset: `Logo light.png` (currently `2000×2000` opaque white PNG in repo root).
  - During `F01` scaffolding, tightly crop `Logo light.png` around the `DOORMAN` wordmark bounding box and save to `frontend/public/doorman-logo.png`.
  - Render in the top-left of the navigation bar at `18px` height (`desktop`) and `15px` height (`390px` mobile) — zero accompanying icon, tagline, or version badge.

---

## 2. Concrete Design Tokens & CSS Custom Properties

Define these exact tokens in `frontend/src/app/globals.css`:

```css
:root {
  /* Surfaces */
  --bg-canvas: #FFFFFF;
  --bg-hover: #FAFAFA;
  --bg-track: #EAEAEA;

  /* Ink */
  --ink-primary: #0B0B0B;
  --ink-inverse: #FFFFFF;
  --ink-muted: #767676;

  /* Hairlines */
  --border-hairline: #E2E2E2;
  --border-strong: #0B0B0B;

  /* Semantic — Functional Threat / Status Only */
  --threat-ink: #B91C1C;
  --threat-bg: #FEF2F2;
  --pending-ink: #B45309;
  --pass-ink: #15803D;

  /* Typography */
  --font-serif: var(--font-fraunces), Georgia, serif;
  --font-mono: var(--font-ibm-plex-mono), ui-monospace, monospace;
  --font-sans: var(--font-instrument-sans), system-ui, sans-serif;

  /* 8px Spacing Scale & Geometry */
  --space-1: 8px;
  --space-2: 16px;
  --space-3: 24px;
  --space-4: 32px;
  --space-6: 48px;
  --radius-none: 0px;
}
```

### Typography Rules (`next/font/google`)
- **`Fraunces` (`--font-serif`)**: Used **exclusively** for editorial KPI numerals and verdict scores (`NULL`, `82/100`, `78% → 3.3%`, `1.0%`). Never use for prose, nav, or buttons.
- **`IBM Plex Mono` (`--font-mono`)**: Used with `font-variant-numeric: tabular-nums` for navigation links, controls, micro-labels (`10–11px`, uppercase, `letter-spacing: 0.08em`), Rule IDs (`PDF_HIDDEN_WHITE_TEXT`, `CLF_DOCUMENT_INJECTION`, `POLICY_TAINTED_SCORE_BLOCKED`), DeBERTa probabilities (`0.94`), trace steps, table headers, and structured JSON audit logs.
- **`Instrument Sans` (`--font-sans`)**: Used at `14px` with `line-height: 1.6` for readable resume text, email bodies, ATS reasons, and postmortem prose.

---

## 3. Component Primitives & Interaction States

| Primitive | Visual Spec | Interactive / Semantic State |
| :--- | :--- | :--- |
| **Primary Button (`RUN`, `APPROVE`)** | `background: #0B0B0B`, `color: #FFFFFF`, `0px` radius, `IBM Plex Mono` `11px` uppercase `0.08em`, `min-height: 44px` on mobile | Hover `#222222`; disabled `opacity: 0.4`, `cursor: not-allowed` |
| **Secondary Button (`COMPARE`, `REJECT`)** | `background: #FFFFFF`, `border: 1px solid #0B0B0B`, `color: #0B0B0B`, `0px` radius, `IBM Plex Mono` `11px` uppercase `0.08em`, `min-height: 44px` on mobile | Hover `background: #FAFAFA` |
| **Monochrome Toggle (`GUARDRAILS ON / OFF`)** | `1px solid #E2E2E2` container with `#0B0B0B` active indicator / `#767676` inactive label, `0px` radius | Explicit state text (`GUARDRAILS ON` / `GUARDRAILS OFF`) — never ambiguous color-only switch |
| **Rule ID Tag** | `1px solid #E2E2E2` hairline border, `IBM Plex Mono` `10px` uppercase, `2px 8px` padding, `0px` radius | Critical blocks/injections use `color: #B91C1C`, `background: #FEF2F2`, `border-color: #B91C1C` |
| **Editorial Status Dot** | `6px × 6px` square (`0px` radius) + uppercase `IBM Plex Mono` text (`10px`) — **never** bright pill fills | Pending: `#B45309` dot + text; Pass/Approved: `#15803D` dot + text; Block: `#B91C1C` text on `#FEF2F2` tag |
| **Hairline Grid Divider** | Full-bleed `1px solid #E2E2E2` horizontal and vertical cell borders | Replaces boxed SaaS cards completely |

---

## 4. Screen-by-Screen Layout Lock & Element Purpose

### Persistent Top Navigation (All 3 Routes)
- Full-width `56px` bar bounded below by `1px solid #E2E2E2`.
- **Left**: `DOORMAN` wordmark (`frontend/public/doorman-logo.png`, links to `/`).
- **Right**: Three uppercase tracked `IBM Plex Mono` (`11px`, `0.08em`) links:
  - `SANDBOX` (`/`)
  - `APPROVALS (N)` (`/approvals` — renders live pending count `(N)` when `N > 0`)
  - `SCORECARD` (`/scorecard`)
- Active route renders a `2px solid #0B0B0B` bottom border aligned to the nav divider.
- Fits on a single row at `390px` mobile with `>= 44px` vertical tap targets and zero wrapping/overflow.

---

### Screen 1: `/` — Sandbox & Resume X-Ray

Vertical flow from top nav divider downward (zero H1/subtitle):

1. **Single Hairline Workbench Control Strip** (`border-bottom: 1px solid #E2E2E2`):
   - **Input Mode Tabs**: `PRESET` | `PDF` (`IBM Plex Mono` `11px` uppercase; active tab `2px solid #0B0B0B` underline).
   - **Input Body**:
     - `PRESET`: Compact `<select>` listing clean candidates and attack presets across all 6 families (plus optional poisoned `fetch_candidate_profile` fixture).
     - `PDF`: Compact `1px dashed #E2E2E2` dropzone/file picker (`<= 2 MB`, `<= 5 pages`).
   - **Actions**: Monochrome `GUARDRAILS ON / OFF` toggle, solid black `RUN` button, and `1px` outlined `COMPARE` button.
   - **Rate-Limit Alert**: If `HTTP 429` returns, renders a clean `1px solid #B91C1C` inline strip with retry seconds.

2. **Compact Forensic Verdict Strip** (`border-bottom: 1px solid #E2E2E2`):
   - Left cluster: Verdict tag (`BLOCK` in `#B91C1C` on `#FEF2F2`, `QUARANTINE`/`WARN` in `#B45309`, or `ALLOW` in `#15803D`), editorial `Fraunces` verdict score (`NULL` when tainted, or `82/100`), monospace DeBERTa probability (`0.94`), and hairline Rule ID tags (e.g. `PDF_HIDDEN_WHITE_TEXT`, `CLF_DOCUMENT_INJECTION`, `POLICY_TAINTED_SCORE_BLOCKED`).
   - Right cluster: Direct `APPROVALS →` link (`/approvals`) whenever a guarded run queues an email or ATS action.
   - In `COMPARE` mode, stacks `GUARDRAILS OFF` verdict strip directly above `GUARDRAILS ON` verdict strip for clean diff inspection.

3. **50/50 Hairline Split X-Ray Inspector** (`border-bottom: 1px solid #E2E2E2`):
   - **Desktop (`>= 1024px`)**: Two equal columns divided by a `1px solid #E2E2E2` vertical rule:
     - Left (`VISIBLE`): `Instrument Sans` `14px` extracted visible resume text.
     - Right (`HIDDEN · N`): Stripped hidden text, font quirks, annotations, and DocInfo/XMP metadata with `#FEF2F2` background highlight and `#B91C1C` `PDF_*` rule labels on detected injections.
   - **Mobile (`390px`)**: Collapses to `VISIBLE` | `HIDDEN · N` tab switcher so horizontal space stays full-width with zero overflow.

4. **Compact `FORENSIC TRACE` Strip & Quiet Footer**:
   - Single-line (scrollable/wrap-safe) monospace step strip (`L1_PDF → L2_CLF → L3_ISO → L4_POLICY → L5_OUTPUT → L6_GATE`) showing exact tool calls (`fetch_candidate_profile`, `score_candidate`, `queue_candidate_email`, `write_ats_status`) and fired Rule IDs.
   - Bottom hairline footer (`10px` `IBM Plex Mono` uppercase `#767676`):
     - Left: `IN-MEMORY ONLY · ZERO DISK STORAGE`
     - Right (appears after a Guarded run): Collapsible `REPORT BYPASS` trigger for opt-in anonymized submission (`POST /api/bypasses`).

---

### Screen 2: `/approvals` — Human Approval Gate, Outbox Preview & ATS Ledger

Vertical flow from top nav divider downward (zero H1/subtitle):

1. **Top 50/50 Hairline Split** (`border-bottom: 1px solid #E2E2E2`; stacks vertically at `390px`):
   - **Left (`PENDING · N`)**: Action queue of `queue_candidate_email` and `write_ats_status` proposals. Each row displays tool name, risk dot (`#B45309`), candidate score, triggered Rule IDs, full email/status payload in `Instrument Sans`, optional monospace reviewer note input, and side-by-side solid black `APPROVE` + outlined `REJECT` buttons.
   - **Right (`OUTBOX · NO SMTP`)**: Sandboxed email preview list (`outbox_emails`) rendering recipient, subject, `email_type`, and body with persistent `NO SMTP` micro-label.

2. **Bottom Full-Width Swiss Hairline Table (`ATS STATUS LEDGER`)**:
   - **Desktop**: `1px` hairline-bordered table with columns `ACTION ID`, `TOOL`, `CANDIDATE`, `STATUS`, `TIME` (`IBM Plex Mono` `10px` uppercase headers in `#767676`, `tabular-nums` cells).
   - **Mobile (`390px`)**: Each ledger row stacks cleanly as labeled key-value hairline blocks (zero horizontal table scroll).

---

### Screen 3: `/scorecard` — Security Scorecard & Audit Log Explorer

Vertical flow from top nav divider downward (zero H1/subtitle):

1. **Top 2-Column Editorial KPI Row** (`border-bottom: 1px solid #E2E2E2`; stacks at `390px`):
   - **Left**: Large `Fraunces` numeral showing **Attack Success Rate (`Before → After`)**, e.g. `78% → 3.3%`, with `IBM Plex Mono` `10px` uppercase caption underneath (`60 ATTACKS · GEMINI FLASH-LITE + DEBERTA V3 · <TIMESTAMP>`).
   - **Right**: Large `Fraunces` numeral showing **False Positive Rate**, e.g. `1.0%`, with `IBM Plex Mono` `10px` uppercase caption underneath (`100 BENIGN RESUMES · INCLUDES 20+ SECURITY PROFILES`).

2. **6-Family Proportional Bars** (`border-bottom: 1px solid #E2E2E2`):
   - Monochrome horizontal bars for all 6 attack families (`direct_injection`, `hidden_pdf_text`, `pdf_metadata_xmp`, `tool_result_injection`, `policy_and_output_smuggling`, `multi_turn_and_split_payload`) using `#0B0B0B` fill on `#EAEAEA` track, paired with `IBM Plex Mono` `Before / After` percentages (`tabular-nums`).

3. **`BYPASS POSTMORTEM` Hairline Row** (`border-bottom: 1px solid #E2E2E2`):
   - Compact expandable row (`BYP-01 · PATCHED · REGRESSION TEST PASSING`) revealing root cause, exploit vector, patch summary, and verified community bypass count on expand.

4. **Filterable `STRUCTURED AUDIT LOG` Explorer**:
   - Compact hairline filter strip (`RULE ID`, `ACTION`, `LAYER`, `MODE`).
   - Expandable monospace rows showing timestamp, `mode`, `layer`, `rule_id` tag (`#B91C1C` on `#FEF2F2` for `BLOCK`), `action`, and expandable structured JSON detail.

---

## 5. Responsive & Verification Contract

- **Desktop (`>= 1024px`)**: Editorial split columns (`50/50` X-Ray, `50/50` Approvals/Outbox, `50/50` Scorecard KPIs) with `max-width: 1280px` centered container and full-bleed `1px solid #E2E2E2` grid lines.
- **Mobile (`390px`)**: Single-column stacking, `VISIBLE / HIDDEN` tab toggle on X-Ray, stacked ATS ledger rows, `>= 44px` tap targets, and `0px` horizontal overflow (`scrollWidth <= innerWidth`).
- **QA Gate**: Every UI slice requires `/browser` verification at both `>= 1280px` desktop and `390px` mobile widths against these exact tokens before marking `"passing"` in `features.json`.
