# Phase 18 Exit Record — Production Hardening (CPU Self-Hosted)

- **Decision:** BLOCKED (local self-hosted checks PASS; external CI/infra/signoff criteria remain BLOCKED)
- **Commit / diff:** `2004c13` (`feature/phase-17-production-hardening`) + follow-up commit for `A5`, `E3`, `F4`
- **Environment:** Windows 11, CPU-only self-hosted runtime (`.venv` Python, Node/pnpm, Vite + Flask BFF on `127.0.0.1:3000`, FastAPI live engine on `127.0.0.1:8765`)
- **Reviewer:** Pending human reviewer
- **Date:** 2026-12-01

## Required criteria and evidence

| Criterion | Status | Evidence (commands/results/links) | Notes |
|---|---|---|---|
| A5 Phase 18 evidence record | PASS | `tasks/evidence/phase-18.md` bound to commit `2004c13` | External CI/GHCR image digests remain BLOCKED until GitHub Actions runs |
| E3 Accessibility & 320px reflow | PASS | `Set-Location frontend; pnpm build; pnpm exec playwright test e2e/a11y.spec.ts --project=chromium` -> `3 passed (18.7s)` | Verified login axe, operator console axe, and 320px width horizontal overflow check |
| F4 Queue/backup/scrape alerts & dashboard | PASS | `.\.venv\Scripts\python.exe -c "import json, yaml; ..."` -> `observability configs valid` (exit 0) | Added `zerotrace-operations` alerts (`deploy/observability/alerts.yml`) and panels 7–8 (`deploy/observability/grafana/dashboards/zerotrace-overview.json`) |
| Secret scan on staged changes | PASS | `.\.venv\Scripts\python.exe -m scripts.scan_secrets --staged` -> `No added-line secrets detected.` | Verified on `2004c13` and re-verified on `A5`/`E3`/`F4` commit |
| A1, A2, A4 GitHub CI / CodeQL / PR merge | BLOCKED | External GitHub Actions & repository admin access required | Not runnable in local CPU environment |
| C6 External OIDC / IdP verification | BLOCKED | External IdP client credentials & endpoint required | Local auth mode verified; external IdP pending |
| D2, D3, D4 Linux/Docker isolation & egress canary | BLOCKED | Linux/Docker host privileges & external lab target required | CPU self-hosted Windows environment cannot run Docker/iptables egress canaries |
| F2, F3 Off-host backup & alert receiver | BLOCKED | Off-host backup target credentials & Alertmanager receiver webhook required | Alert rules & dashboard panels exist locally (`F4`) |
| F6, H6 Phase 18 acceptance steps 1–10 & human signoff | BLOCKED | Dependent on `A1–A4`, `C6`, `D2–D4`, `F2–F3`, and named human reviewer | Recorded transparently per `AGENTS.md` |

## Exceptions and unresolved risks
- ZeroTrace is designed as CPU-first self-hosted software (`CONSTRAINTS.md`, `tasks/phase-18-p1-plan.md`) and can also be deployed on a VPS.
- External infrastructure, CI/CD, Linux container isolation, off-host backup, and IdP criteria cannot be verified locally and remain `BLOCKED` until executed in the target environment.

## Decision
- [ ] All required criteria pass and evidence is reviewed; authorize next phase.
- [x] Blocked; next required action: run GitHub CI/CodeQL (`A1`, `A2`, `A4`), external IdP (`C6`), Linux/Docker egress canary (`D2–D4`), off-host backup/alert receiver (`F2`, `F3`), and human signoff (`F6`, `H6`).

**Human signoff:** Pending
