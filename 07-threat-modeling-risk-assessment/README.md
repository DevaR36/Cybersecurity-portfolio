![Threat Modeling & Risk Assessment banner](assets/banner.svg)

# Threat Modeling & Risk Assessment
**Portfolio project 07 · Deva Singh Rasaputra**

A fictional e-commerce threat-modeling case study and AI-assisted offline Python risk-register analyzer. The historical exercise used OWASP Threat Dragon, STRIDE, MITRE ATT&CK Navigator, Wireshark, Excel and Python.

[← Back to Cybersecurity Portfolio](../README.md) · [View code](scripts/score_risks.py) · [View tests](tests/test_score_risks.py)

---

## Historical laboratory results
Task 25 (CSA-THREAT_INTEL-P-025-05, November 2026) modeled five components, four bidirectional data flows, one trust boundary and six hypothetical STRIDE threats. The later asset inventory included six entries, including an external customer actor and assumed admin/support accounts. Eleven asset–threat scenarios were mapped to eight ATT&CK techniques and assessed with a 5×5 qualitative likelihood-impact matrix. Fifteen mitigations were proposed for five high-priority scenarios.

| Historical result | Count |
|---|---:|
| Asset inventory entries | 6 |
| Asset–threat scenarios | 11 |
| ATT&CK techniques | 8 |
| Critical / High / Medium / Low | 3 / 2 / 5 / 1 |
| Proposed mitigations | 15 |

A separate 203-packet capture illustrated service-probing behavior; it did not originate from the fictional system. Task 23 separately correlated four candidate application/API anomalies across eight matching records, using Zeek and derived simulated NGINX records in Splunk. Neither exercise proved successful exploitation.

## Conceptual architecture
```mermaid
flowchart LR
    C[Customer] <--> W
    subgraph Internal application trust boundary
        W[Web application] <--> A[Authentication service]
        W <--> D[(Customer and orders database)]
    end
    W <--> P[External payment provider]
```
This is an illustrative redraw of the documented model, not the original Threat Dragon export. Assumed admin/support identities are represented in the risk inventory, not an additional original DFD node. See [case study](docs/case-study.md), [risk method](docs/risk-methodology.md) and [evidence index](docs/evidence-index.md).

## Supplemental Python demonstration
The offline analyzer scores fictional threats, validates asset links and STRIDE/ATT&CK identifier syntax, sorts risks, produces a 5×5 count matrix, checks whether High/Critical scenarios have treatment plans and separates projected targets from verified residual risk. A verified mitigation flag requires a reference but does not automatically establish control effectiveness. The demo is a newly constructed register, not the original workbook.

### Run locally (Python 3.10+; standard library only)
From this project directory:

```bash
python -m unittest discover -s tests -v
python scripts/score_risks.py sample-data/ecommerce.synthetic.json
```

Expected: 6 assets, 11 risks, 15 proposed mitigation entries, 3 Critical, 2 High, 5 Medium, 1 Low. No mitigations are verified and no verified residual risk is asserted. View [JSON report](evidence/demo-report.json), [risk matrix](evidence/risk-matrix.svg) and [test transcript](evidence/test-results.txt). The CLI returns 0 for valid analysis and 2 for invalid data/I/O. `--output report.json` saves a copy.

## Files
- `docs/`: case study, method, data contract and provenance
- `sample-data/`: fictional e-commerce asset/threat register
- `scripts/`: Python risk scoring utility
- `tests/`: 31 automated tests
- `evidence/`: actual development test transcript and fictional demonstration outputs

## Scope
The risk scores are qualitative estimates, not measured probabilities or financial losses. ATT&CK mappings are hypotheses or separate illustrative evidence, not attribution. Target scores assume proposed safeguards work; no risk reduction is verified. No original confidential reports, raw PCAPs, credentials, or restricted artifacts are published. AI-assisted software was executed in the development environment; personal code review and local execution are recommended. Obtain permission before publishing internship-derived details.
