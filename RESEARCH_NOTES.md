# SupplyGuard — Research Notes

**Phase Status:** Phase 1 (Final Corrections Complete — Awaiting Final Review; Phase 2 Not Started)

---

## 1. Central Research Question

> *"Does evaluating the reliability and consistency of SBOM and dependency evidence alongside security risk improve the correctness of automated software supply-chain release decisions?"*

### Core Distinction
- **Not Claimed as Novel — Established Engineering Baseline:** Generating SBOMs with Syft, scanning CVEs with Grype, building a web dashboard, computing naive CVSS risk scores, or integrating CI/CD pipelines (final novelty status of all system components will be verified during the Phase 1 literature and prior-art investigation).
- **Research Contribution:** Explicitly modeling **evidence reliability** (completeness, identifier quality, dependency graph integrity, cross-source consistency with independent repo evidence, provenance, freshness, validity) **independently** from **security risk**, and enforcing policy invariants so unreliable/missing evidence cannot produce a false `PASS`.

---

## 2. Literature & Prior Art Survey (Completed in Phase 1)

### 2.1 Standards & Regulatory Foundations
1. **NTIA (2021)** — *The Minimum Elements For a Software Bill of Materials (SBOM)* ([ntia.gov](https://www.ntia.gov/report/2021/minimum-elements-software-bill-materials-sbom)). Establishes the 7 baseline data fields (Supplier Name, Component Name, Version, Unique Identifiers, Dependency Relationship, Author of SBOM Data, Timestamp) and automation support expectations.
2. **CISA (2024 / 2025)** — *Framing Software Component Transparency* (3rd Ed., 2024) & *Draft Minimum Elements Guidance* (Aug 2025). Expands SBOM attributes into Minimum Expected, Recommended, and Aspirational tiers, adding explicit emphasis on component hashes, licenses, tool names, generation context, and machine-readable validation.
3. **OWASP CycloneDX (v1.5 / v1.6, ECMA-424)** & **Linux Foundation SPDX (v2.3, ISO/IEC 5962:2021)** — Primary standardized SBOM schemas supporting PURL/CPE identifiers, dependency relationships, licenses, and hashes.
4. **SLSA v1.0 (Supply-chain Levels for Software Artifacts)** — Complements SBOMs by defining build provenance and tamper-resistance guarantees. SupplyGuard v1 provides immutable commit SHA binding and trusted-runner execution isolation, which are foundational isolation controls and do **not** constitute full SLSA provenance or signed attestation (full signed SLSA provenance/attestation is deferred and not currently implemented).

### 2.2 Empirical Studies & Tooling Prior Art
1. **Prado, Zendra, Boinot, & Barais (2026)** — *Mind the Gap: How SBOM Specification Ambiguities Lead to Divergent Software Bills of Materials: An Empirical Tool Study* (`arXiv:2609.19920`). Demonstrates that divergences between SBOM generators (e.g., Syft vs. Trivy) stem from systematic specification ambiguities in dev/prod scope, version parsing, and PURL formatting, and that completeness drops sharply when explicit lockfiles are absent.
2. **Zhou, Dacier, & Konstantinou (ACM CODASPY '26)** — *A Reality Check on SBOM-based Vulnerability Management: An Empirical Study and A Path Forward*, Proceedings of the 16th ACM Conference on Data and Application Security and Privacy (CODASPY '26), DOI: `10.1145/3800506.3803490`. Evaluates 2,414 open-source repositories, demonstrating that deterministic lockfiles with strong package managers resolve SBOM generation inconsistencies, while the evaluated downstream vulnerability scanning setup exhibited a **92.0% false-positive rate** driven by unreachable code, with **61.9% of false alarms pruned** via function-call analysis *(an earlier preprint version, `arXiv:2511.20313`, reported 97.5% / 63.3% under its corresponding configuration; these findings reflect the studied setup and are not generalized to every vulnerability scanner)*.
3. **Rosso, Jaffar, Brighente, & Conti (ACM SAC '26)** — *A Practical Solution to Systematically Monitor Inconsistencies in SBOM-based Vulnerability Scanners*. Introduces *SVS-TEST* and shows that SBOM vulnerability scanners frequently **fail silently** on missing, malformed, or unrecognized PURL/CPE identifiers—producing dangerous **false negatives** ("clean scan" illusions).
4. **Open-Source Quality Tooling (`sbomqs` by Interlynk; `ntia-conformance-checker` by SPDX):**
   - `sbomqs` scores SBOMs across weighted categories (Identification, Provenance, Integrity, Completeness, Licensing, Vulnerability Readiness, Structural Correctness).
   - `ntia-conformance-checker` performs binary regulatory conformance checks for NTIA/CISA fields.

### 2.3 Investigated Research Hypothesis & Scoped Gap
- **What Existing Tools Do:** `sbomqs` and `ntia-conformance-checker` assess SBOM document quality in isolation; vulnerability scanners like Grype match CVEs against whatever SBOM is supplied without penalizing missing lockfiles, silent identifier drops, or divergence between imported SBOMs and independent repository evidence.
- **Investigated Hypothesis (Not Claimed as Proven Novelty):** We hypothesize that coupling **independent evidence reliability** (including cross-source consistency against static npm/Maven manifests and generated-vs-imported SBOM diffs) with **security risk** under non-compensatory policy invariants improves the correctness of automated release decisions (specifically reducing false `PASS` outcomes on incomplete/unreliable evidence) compared to vulnerability-only or basic schema-check baselines. Whether this yields measurable gains across realistic cases will be tested empirically in Phase 12 rather than assumed as an established universal claim.
- **Provenance & SLSA Scope Clarification:** SupplyGuard v1 provides immutable commit binding and trusted-runner execution isolation. These controls do not constitute full SLSA provenance attestation. Signed SLSA provenance remains a deferred extension.
- **Avoidance of Arbitrary Weights:** Rather than inventing uncalibrated numerical weights upfront, SupplyGuard's Phase 1 design (`TECHNICAL_DESIGN.md`, Section 6) combines **Layer 1 categorical invariants** with a **Layer 2 7-dimension rubric** whose tier thresholds will be empirically calibrated and sensitivity-tested in Phase 12.

---

## 3. Experimental Design Framework (To Finalize in Phase 1, Execute in Phase 12)

### Comparators (Baselines vs. Proposed)
- **Baseline A:** Vulnerability-only decision (e.g., `PASS`/`WARN`/`BLOCK` driven solely by Grype severity/fix findings).
- **Baseline B:** Vulnerability analysis plus basic SBOM quality checks (e.g., non-empty SBOM / schema check without full evidence-reliability modeling or cross-source consistency).
- **Proposed Approach (SupplyGuard):** Independent Evidence Reliability assessment + Security Risk assessment combined through an explainable, versioned assurance policy enforcing all 10 mandatory invariants.

### Required Controlled Test Scenarios
1. Complete and clean SBOM.
2. Serious vulnerable dependency.
3. Missing SBOM metadata.
4. Incomplete SBOM with a clean vulnerability scan.
5. Inconsistent imported and generated SBOM evidence.
6. Vulnerable transitive dependency.
7. License or metadata issue.
8. Invalid or unsupported SBOM.
9. Scanner or vulnerability database unavailable.
10. Reliable evidence with a serious vulnerability.

### Evaluation Metrics & Reproducibility Logging
- **Metrics:** SBOM completeness detection, quality-defect detection, vulnerability precision/recall/F1, assurance decision accuracy, false `PASS` rate, false `BLOCK` rate, unsafe-release detection, analysis time, and CI/CD overhead.
- **Mandatory Ground-Truth & Provenance Records:** Ground truth per test case, exact Syft/Grype tool versions, target repository commit SHAs, vulnerability database versions/timestamps, SupplyGuard policy versions, and actual unedited outputs. **Never fabricate experimental results.**
