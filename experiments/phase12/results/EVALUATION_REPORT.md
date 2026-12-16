# SupplyGuard — Phase 12 Controlled Experimental Evaluation Report

## 1. Run Provenance
- **Codebase Base Commit:** `ab5981160089bc8e00a662407f995294b937b762`
- **Harness Source Revision:** `a9561e4fcb3a1907e2c4d682c6dee1093c07998b`
- **Frozen Ground Truth SHA-256:** `8791b92471a7e424e2153170d6cf7c31bb3234074bf2af87fdf9b405f806d910`
- **Policy:** `policy_v2` (`dcda466039db0f10fbb20d8b905aba344fbfdd3dc64cc7412ee125e484d2f842`)
- **Deterministic Replay Agreement:** 78/78 (100.0%)

## 2. Scenario Inventory (78 Distinct Cases)
| Category | Core | Parameterized | Total |
|---|---:|---:|---:|
| A. Structural Validity (D1) | 6 | 0 | 6 |
| B. SBOM Completeness (D2) | 7 | 0 | 7 |
| C. Identifier Quality (D3) | 5 | 5 | 10 |
| D. Dependency Graph (D4) | 9 | 0 | 9 |
| E. Vulnerability Analysis | 10 | 0 | 10 |
| F. License & Metadata | 8 | 0 | 8 |
| G. Evidence Consistency (D5) | 4 | 4 | 8 |
| H. Provenance (D6) | 4 | 0 | 4 |
| I. Freshness (D7) | 3 | 9 | 12 |
| J. Assurance Matrix & Invariants | 4 | 0 | 4 |

## 3. Policy Conformance (Layer A)
- **Accuracy:** 59/78 (75.6%)
- **Macro-F1:** 75.0% (macro over 3 defined classes)

## 4. Independent Release-Safety Comparison (Layer C)
| Approach | Accuracy | Unsafe Acceptance Rate | Over-Blocking Rate | Macro-F1 |
|---|---|---|---|---|
| **SupplyGuard (Proposed)** | 60/78 (76.9%) | 4/57 (7.0%) | 8/52 (15.4%) | 76.8% (macro over 3 defined classes) |
| **Baseline B (Vuln + Basic SBOM)** | 32/78 (41.0%) | 46/57 (80.7%) | 0/52 (0.0%) | 36.5% (macro over 3 defined classes) |
| **Baseline A (Fail-Closed Vuln)** | 29/78 (37.2%) | 49/57 (86.0%) | 0/52 (0.0%) | 31.6% (macro over 3 defined classes) |
| **Secondary (Naive Fail-Open)** | 28/78 (35.9%) | 50/57 (87.7%) | 0/52 (0.0%) | 29.8% (macro over 3 defined classes) |

## 5. Evidence Defect & Vulnerability Matching (Layer B)
- **Original Strict Scenario-Level Defect Metrics (`raw-results.json`):** `TP=10, TN=0, FP=52, FN=16` | Precision `10/62 (16.1%)` | Recall `10/26 (38.5%)` | F1 `20/88 (22.7%)`.
- **Corrected 1-to-1 Finding-Level Reanalysis (`evidence-defect-reanalysis.json`, preserving all `INFO` and per-component findings):** `totalExpectedDefects=30`, `totalPredictedFindings=307`, `TP=26, FP=281, FN=4, TN=UNDEFINED` | Precision `26/307 (8.5%)` | Recall `26/30 (86.7%)` | F1 `52/337 (15.4%)` *(per-component multiplicity accounts for `281` unmatched findings when expectations are scenario-level)*.
- **Vulnerability Matching (`matchRecordInSbom`):** `TP=10, TN=2, FP=0, FN=0` across executed cases (`SCN-029` & `SCN-035` zero-finding patched checks; `9` negative pairs `VN-02`–`VN-10` defined in `U_vuln` were not individually executed, and zero-finding reports do not verify rejection of incorrect scanner-to-component matches). Actual Grype scanner detection accuracy against an independent CVE oracle is **NOT VERIFIED**.

## 6. Methodological Clarifications, Post-Remediation & Limitations
- **Policy Conformance Divergences:** `59/78 (75.6%)` decision-outcome agreement (`19` decision divergences; `26` full-tuple divergences including tier/risk/coverage mismatches).
- **Production Defect Fixed (`sbom.validator.ts:221–224`):** CycloneDX root-component `dependsOn` targets previously bypassed `unresolvedDependencies` validation. Post-remediation `SCN-022` (`post-remediation-scn022.json`) emits `D1_UNRESOLVED_DEPENDENCY_REF` (`WARN`) and `D4_UNKNOWN_SCOPE_COMPONENTS` (`D4=UNKNOWN`), changing outcome from `PASS` to `BLOCK` (previously persisted SBOMs require re-ingestion to reflect this fix).
- **Replay vs. Adapter Equivalence:** `78/78 (100.0%)` verifies deterministic `replayAssuranceDecision` over `AssuranceInputSnapshot`, not full Prisma/storage production snapshot equivalence.
- **Threshold Sensitivity:** `d3.warnMissingOrMalformedRatio` (`0.20`) is shadowed by `hasWarnFinding` (`assurance.service.ts:718`). Results establish sensitivity behavior only, not validated threshold optimization.
- **Live CI & `PASS` Status:** `3/3` GH dispatches used (`49736900521` `octocat/Hello-World` `BLOCK`, `task-4404` aborted on project uniqueness `500`, `49737879619` `expressjs/express` `BLOCK`). Only **1** complete `expressjs/express` CI timing sample exists (`baselineScanStepProxyMs: 84,000 ms` [proxy, not separate baseline workflow], `additionalRunnerOverheadMs: 3,000 ms`, `totalRunnerExecMs: 95,000 ms`, `queueAndDispatchMs: 108,143 ms`, `backendTotalMs: 41,368 ms`, `endToEndMs: 153,467 ms`). Live `HIGH`-reliability `PASS` remains **UNVERIFIED**.
- **Production Dependency Advisories:** `4` high-severity Prisma `6.19.3` advisories (`npm audit --omit=dev` via `@prisma/client` `peerOptional`) remain deferred to Phase 13.
