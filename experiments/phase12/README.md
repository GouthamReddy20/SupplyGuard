# SupplyGuard — Phase 12 Controlled Experiments & Evaluation

## Reproduction Instructions

1. **Freeze ground truth & verify hashes:**
   ```bash
   npm run eval:phase12 -- --group=freeze
   ```
2. **Run deterministic local experiment groups (zero network/DB dependencies):**
   ```bash
   npm run eval:phase12 -- --group=local-core
   npm run eval:phase12 -- --group=sensitivity
   npm run eval:phase12 -- --group=perf-local
   ```
3. **Run bounded live experiments (requires configured `.env` & respects 3-dispatch GitHub Actions limit):**
   ```bash
   npm run eval:phase12 -- --group=live-pass
   npm run eval:phase12 -- --group=live-ci-overhead
   ```
4. **Generate reports, CSV tables, and SVG charts from checkpoints:**
   ```bash
   npm run eval:phase12 -- --group=report-generation
   ```

## Directory Layout
- `datasets/` — Immutable dataset metadata & finite vulnerability evaluation universe.
- `ground-truth/scenarios.manifest.json` — Pre-execution frozen 3-layer ground truth (`60` core + `18` boundary = `78` distinct cases).
- `src/` — Baselines, metrics, snapshot adapter, sensitivity, local perf, live runner, and report generator.
- `results/` — Raw JSON results, CSV tables, SVG charts, checkpoints, and `EVALUATION_REPORT.md`.
