# Phase 18 Exit Record — Production Hardening (CPU Self-Hosted)

- **Decision:** BLOCKED for remote VPS/SaaS gate; PASS for CPU self-hosted local release & security checks
- **Commit / diff:** `feature/phase-17-production-hardening` merged to `main` and pushed to `https://github.com/godofghost-007/Zero-Trace.git`
- **Environment:** Windows 11, CPU-only self-hosted runtime (`.venv` Python, Node/pnpm, Vite + Flask BFF on `127.0.0.1:3000`, FastAPI live engine on `127.0.0.1:8765`)
- **Reviewer:** Pending human reviewer
- **Date:** 2026-12-01

## Required criteria and evidence

| Criterion | Status | Evidence (commands/results/links) | Notes |
|---|---|---|---|
| A1/A2/A4 Local CI checks & merge to `main` | PASS (local) / PENDING (GitHub Actions) | Root `pytest -q`: `303 passed, 4 skipped`; BFF `pytest backend/tests -q`: `80 passed, 1 skipped`; `frontend`: `pnpm check`, `pnpm test` (`6 passed`), `pnpm build`; `scripts/generate_sbom.py`: `64` components; merged to `main` and pushed | GitHub Actions (`ci.yml`, `codeql.yml`) trigger on push to `main`; branch rulesets & signed `v*` tag release require GitHub admin/tag push |
| A5 Phase 18 evidence record | PASS | `tasks/evidence/phase-18.md` | Recorded with exact local results and external blockers |
| D2 Separate BFF/Guard namespaces | PASS | `deploy/compose.guard-isolated.yaml` (`internal_net` with `internal: true` + `guard_egress`) | Validated YAML (`yaml.safe_load`) |
| D3 Host-firewall egress reference | PASS | `deploy/egress/guard.nft` + `deploy/GUARD-EGRESS.md` | References `deploy/compose.guard-isolated.yaml` |
| D4 Host/container egress canary | BLOCKED (Linux host) / PASS (unit) | Python Guard egress negative tests pass in `pytest -q` (`303 passed`) | Linux `nftables` host canary cannot execute on Windows |
| E3 Accessibility & 320px reflow | PASS | `Set-Location frontend; pnpm build; pnpm exec playwright test e2e/a11y.spec.ts --project=chromium` -> `3 passed (18.7s)` | Login axe, operator console axe, 320px overflow check |
| F4 Queue/backup/scrape alerts & dashboard | PASS | `.\.venv\Scripts\python.exe -c "import json, yaml; ..."` -> `observability configs valid` (exit 0) | `deploy/observability/alerts.yml` & `zerotrace-overview.json` |
| F6 Security, load & local runtime smoke | PASS (local) / BLOCKED (remote TLS) | `scripts/security_smoke.py`: `16/16` passed; `scripts/load_test.py`: `100/100` HTTP 200 (`0.0` error rate, `p95=47.25ms`); live `/ready` and `/api/v1/health` return `200` | Remote TLS/VPS/off-host backup acceptance steps 1–10 require a remote deployment per `docs/PHASE-18-GATE.md` |
| Secret scan on staged changes | PASS | `.\.venv\Scripts\python.exe -m scripts.scan_secrets --staged` -> `No added-line secrets detected.` | Verified before every commit |
| C6, F2, F3, H6 | BLOCKED | External OIDC/IdP (`C6`), off-host backup (`F2`), Alertmanager receiver (`F3`), human signoff (`H6`) | Excluded/deferred per user direction for CPU self-hosted scope |

## Exceptions and unresolved risks
- ZeroTrace is designed as CPU-first self-hosted software (`CONSTRAINTS.md`, `tasks/phase-18-p1-plan.md`) and can also be deployed on a VPS.
- External infrastructure items (`C6`, `D4` Linux canary, `F2`, `F3`, remote `F6`, `H6`, GitHub branch rulesets/signed tag) remain `BLOCKED` until executed on target infrastructure.

## Decision
- [ ] All required criteria pass and evidence is reviewed; authorize next phase.
- [x] Blocked on external infra/signoff (`C6`, Linux `D4`, `F2`, `F3`, remote `F6`, `H6`); local CPU self-hosted build and security checks PASS.

**Human signoff:** Pending
