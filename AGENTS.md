# Doorman — Project Map & Rules

## Stack & Commands
- Backend (`backend/`): Python 3.11+, FastAPI, PyMuPDF (`pymupdf`), `pytest`, `protectai/deberta-v3-base-prompt-injection-v2`, Gemini Flash-Lite
- Frontend (`frontend/`): Next.js + Tailwind CSS using `pnpm` (never use npm or yarn)
- Backend tests: `cd backend && .venv/bin/pytest -q`
- Frontend typecheck: `cd frontend && pnpm typecheck`
- Dev servers: Backend on `http://localhost:8000`, Frontend on `http://localhost:3000`

## Source of Truth (Read On Demand)
- Product scope & distribution strategy: `BRIEF.md`
- Architecture & security contracts: `SPEC.md`
- Vertical slice checklist & Ship Gate: `features.json`
- Visual tokens & screen map: `DESIGN.md`
- Session handoff log: `progress.log`

## Three-Tier Boundaries
- ALWAYS: Work on ONLY ONE `"pending"` feature from `features.json` per session. Run tests and update `progress.log` before ending.
- ASK FIRST: Installing new libraries, changing the tool policy schema, or altering `SPEC.md` scope.
- NEVER: Mark a feature `"passing"` without passing tests + `/browser` visual check at desktop and 390px mobile. Never ship real outbound SMTP emails or commit secrets/`.env`.
