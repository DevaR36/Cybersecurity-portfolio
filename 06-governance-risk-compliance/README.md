![Governance, Risk & Compliance banner](assets/banner.svg)

# Governance, Risk & Compliance (GRC)
**Portfolio project 06 · Deva Singh Rasaputra**

A case study of security monitoring evidence, cross-framework control mapping and residual-risk reasoning, paired with an AI-assisted offline Python evidence-review utility.

[← Back to Cybersecurity Portfolio](../README.md) · [View code](scripts/assess_controls.py) · [View tests](tests/test_assess_controls.py)

---

## Historical laboratory case study
The foundation is EncryptEdge Labs Task 26 (CSA-GOV-L-026-04, November 2026). The work used Wazuh 4.14.8, Docker, Ubuntu, Python and Excel in an authorized lab. Seven observed detection rules were selected and mapped across NIST CSF v1.1, CIS Controls v8 and ISO/IEC 27001:2022 Annex A. The built-in NIST SP 800-53 dashboard separately showed 23 compliance-related alerts. A dashboard association is not an independent audit finding.

The exercise also reconciled 132 expected historical Microsoft 365 failed-login alerts after selective replay of 59 missing records. See [Project 05](../05-security-logging-siem-engineering/README.md) for the ingestion mechanics; this project focuses on governance and evidence interpretation, not a second ingestion achievement.

| Historical result | Count |
|---|---:|
| Selected observed detection rules | 7 |
| Frameworks in the manual crosswalk | 3 |
| Built-in SP 800-53 dashboard alerts | 23 |
| Expected failed-login alerts validated | 132 |

Read the [case study](docs/case-study.md), [evidence review methodology](docs/evidence-review.md) and [evidence index](docs/evidence-index.md).

## Supplemental Python demonstration
`assess_controls.py` evaluates fictional, narrowly scoped control objectives against analyst-reviewed evidence links. It checks direct/indirect relationships, evidence acceptance, dates, duplicate identifiers, framework references and traceability. It reports supported, partial or gap **evidence status**, not compliance status or effectiveness.

```mermaid
flowchart LR
    A[Control objectives] --> C[Evidence review]
    B[Evidence register] --> C
    C --> D[Direct / indirect support]
    D --> E[Supported / partial / gap]
    E --> F[Review actions and JSON report]
```

### Run locally (Python 3.10+; standard library only)
From this project directory:

```bash
python -m unittest discover -s tests -v
python scripts/assess_controls.py sample-data/controls.synthetic.json --as-of 2026-12-08
```

Expected fictional results: 7 objectives, 21 reference entries, 3 supported, 2 partial, 2 gaps. The 21 references are not 21 distinct controls. The date is fixed for reproducibility; a later review date may change evidence status. See [demo output](evidence/demo-report.json) and [test transcript](evidence/test-results.txt). The CLI returns 0 for valid analysis even when gaps exist and 2 for invalid input or I/O failure. Use `--output report.json` to save a copy.

## Files
- `docs/`: historical case study, evidence review process, data contract and provenance index
- `sample-data/`: fictional control objectives and evidence metadata (not original Wazuh data)
- `scripts/`: Python utility
- `tests/`: 26 automated tests
- `evidence/`: actual local development test transcript and synthetic demonstration output

## Scope and transparency
No confidential original report, raw security events, screenshots, credentials or official standards text are included. The sample references are illustrative topic mappings, not an authoritative crosswalk. The software validates metadata and references, not actual evidence contents or the applicability of framework controls. An accepted evidence state is a fictional reviewer assertion. Historical mapping used CSF v1.1; this is not represented as CSF 2.0 mapping. The AI-assisted prototype was tested in its development environment; personal review and local execution are recommended before claiming proficiency. Obtain any required permission before publishing internship-derived summaries.
