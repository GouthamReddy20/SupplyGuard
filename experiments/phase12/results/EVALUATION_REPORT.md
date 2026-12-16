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
- **Defect Detection Precision / Recall / F1:** 10/62 (16.1%) / 10/26 (38.5%) / 20/88 (22.7%)
- **Vulnerability Matching Precision / Recall / F1:** 10/10 (100.0%) / 10/10 (100.0%) / 20/20 (100.0%)
