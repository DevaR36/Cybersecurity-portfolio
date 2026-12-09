![Security Logging & SIEM Engineering banner](assets/banner.svg)

# Security Logging & SIEM Engineering

**Portfolio project 05 · Deva Singh Rasaputra**

A laboratory case study in centralized telemetry, SIEM troubleshooting, log normalization and source-to-alert reconciliation, accompanied by a standalone Python demonstration built with AI assistance. The original internship work and the new synthetic demonstration are distinct.

[← Back to Cybersecurity Portfolio](../README.md) · [View code](scripts/reconcile_logs.py) · [View tests](tests/test_reconcile_logs.py)

---

## Project overview

The case study draws on three authorized EncryptEdge Labs internship exercises (October–November 2026). The focus is not simply collecting logs, but verifying that the intended records survive each stage of a monitoring pipeline.

| Lab | Focus | Documented outcome |
| --- | --- | --- |
| Task 09 | Windows/Linux/Zeek log shipping | Two active Wazuh agents; 2,511 Winlogbeat hits at verification; Filebeat and replay-specific Zeek telemetry searchable in `beats-*` |
| Task 24 | Elasticsearch ingestion and automation | 2,268 of 2,541 records initially indexed; normalized inconsistent `Parameters` types and indexed all 2,541 |
| Task 26 | Wazuh alert coverage | 73 of 132 expected failed-login alerts initially present; recovered 59 missing matches through selective replay; verified 132 |

Tasks 24 and 26 reused the same historical Office 365 dataset. Their metrics must not be added together as unique events. These are training results, not production SOC measurements.

## Architecture

```mermaid
flowchart LR
  subgraph T09[Task 09 - collection lab]
    W[Windows event logs / Sysmon] --> WB[Winlogbeat]
    L[Linux system and auth logs] --> FB[Filebeat]
    Z[Zeek network logs] --> FB
    WB --> LS[Logstash]
    FB --> LS
    LS --> OS[Wazuh Indexer / OpenSearch]
    OS --> D[Discover: beats data view]
  end
  subgraph T24[Task 24 - Elastic lab]
    S[Historical Office 365 records] --> N[Python normalization]
    N --> E[Elasticsearch Bulk API]
    E --> K[Kibana Discover]
  end
  subgraph T26[Task 26 - Wazuh lab]
    S --> P[Prepared JSON records]
    P --> M[Wazuh Manager / custom rule]
    M --> A[Indexer and Threat Hunting]
  end
```

These are three separately validated lab workflows, not a single deployed enterprise architecture. Wazuh's OpenSearch-based indexer and the separate Elasticsearch/Kibana deployment are not interchangeable products.

## Historical troubleshooting highlights

- Resolved service/package conflicts, a Docker hostname resolution issue and VM resource constraints in a centralized monitoring lab.
- Configured Beats log shipping, validated Logstash and OpenSearch output, corrected YAML/fileset configuration, and confirmed searchable endpoint and network telemetry.
- Resolved 273 Elasticsearch mapping failures by serializing non-string `Parameters` values into JSON strings. Final bulk import reported zero failures.
- Compared broad failure-related queries (133 records) with a narrower failed-login selection (132 records). The additional record was a failed administrative operation.
- Investigated 1,286 downstream Wazuh log drops and storage exhaustion. In the resource-constrained lab, adjusted an unused vulnerability detection component, freed approximately 6.2 GB, and selectively replayed 59 unmatched failed-login records.

The Wazuh recovery established the expected failed-login alert count; it did not establish that all 2,541 records reached the analysis engine, nor did it recover every dropped record. See the [case study](docs/case-study.md) and [troubleshooting runbook](docs/troubleshooting-runbook.md).

## Independent demonstration: offline log reconciliation

`scripts/reconcile_logs.py` normalizes a documented JSONL export schema and compares source records against indexed events and target-rule alert exports. It uses a stable source event ID and selected normalized field values instead of comparing counts alone.

Features:

- Canonical UTC timestamps, IP addresses and mixed-type `Parameters` fields.
- Missing and unexpected source IDs, duplicates and payload mismatches per stage.
- Exact failed-login selection (`UserLoginFailed` / `Failed`) and target Wazuh rule scoping.
- Coverage percentage based on unique correctly matched records, not raw counts.
- Missing-ID manifest for analyst review before any controlled replay. No network connection or actual replay is performed.
- Strict malformed JSON and invalid identity handling; nonzero CLI exit codes for discrepancies or input errors.

### Run locally

Python 3.10+; standard library only. From this project's directory:

```bash
python -m unittest discover -s tests -v
python scripts/reconcile_logs.py normalize sample-data/source.synthetic.jsonl normalized.jsonl
python scripts/reconcile_logs.py reconcile sample-data/source.synthetic.jsonl sample-data/index-initial.synthetic.jsonl sample-data/alerts-initial.synthetic.jsonl
python scripts/reconcile_logs.py reconcile sample-data/source.synthetic.jsonl sample-data/index-final.synthetic.jsonl sample-data/alerts-final.synthetic.jsonl
python scripts/reconcile_logs.py reconcile sample-data/source.synthetic.jsonl sample-data/index-final.synthetic.jsonl sample-data/alerts-regression.synthetic.jsonl
```

Use `--output report.json` to save a JSON report. Use `--rule-id` to select a different rule only if the export uses the same failed-login selection semantics. Exit codes: `0` = pass, `1` = discrepancy found, `2` = input or I/O error. The initial and regression commands are intentionally expected to return `1`.

### Demonstration results

| Fictional scenario | Index matches / expected | Target-rule alerts (raw) | Correct unique alert matches / expected | Outcome |
| --- | ---: | ---: | ---: | --- |
| Initial | 2,268 / 2,541 | 73 | 73 / 132 | FAIL: missing records |
| Recovered | 2,541 / 2,541 | 132 | 132 / 132 | PASS |
| Hidden regression | 2,541 / 2,541 | 132 | 131 / 132 | FAIL: one missing, one duplicate |

The fixtures reproduce selected historical counts for demonstration only. They do not reproduce actual historical events, root causes or ingestion behavior. The synthetic missing index IDs and missing alert IDs are independently selected, because Tasks 24 and 26 were separate workflows.

**35 automated tests passed** in the package development environment. See [test output](evidence/test-results.txt), [initial report](evidence/demo-initial.json), [recovered report](evidence/demo-recovered.json) and [regression report](evidence/demo-regression.json). Tests cover normalization, duplicates, missing and unexpected records, mismatches, rule scoping, malformed input and CLI behavior.

## Repository guide

| Path | Contents |
| --- | --- |
| [docs/case-study.md](docs/case-study.md) | Historical workflow, findings and limitations |
| [docs/troubleshooting-runbook.md](docs/troubleshooting-runbook.md) | Recommended operational validation and troubleshooting steps |
| [docs/data-contract.md](docs/data-contract.md) | Required export fields, comparison logic and limitations |
| [docs/evidence-index.md](docs/evidence-index.md) | Historical evidence references and publication boundary |
| [config-examples/](config-examples/) | Sanitized illustrative configuration sketches, not tested deployments |
| [scripts/](scripts/) | Normalization, reconciliation and deterministic fixture generation |
| [sample-data/](sample-data/) | Fictional JSONL datasets |
| [tests/](tests/) | Python unittest suite |
| [evidence/](evidence/) | Executed synthetic demo reports and test output |

## Skills demonstrated

SIEM engineering · log management · Windows event collection · Sysmon · Zeek · Winlogbeat · Filebeat · Logstash · Wazuh · OpenSearch · Elasticsearch · Kibana · Docker · Linux · Python · NDJSON · event reconciliation · data quality · troubleshooting · regression testing · incident detection validation.

## Scope and publication

All historical activities were authorized laboratory exercises. The Python extension is an AI-assisted prototype provided for review and learning. It has not been connected to a live SIEM. Raw internship records, original screenshots, credentials and internal configurations are not included. The illustrative config snippets are not original lab configuration or production-ready deployment files. Real export adapters, identity guarantees, access controls, TLS trust, retention, load testing and deployment validation would be required for operational use. Review and obtain any required publication permission before making internship-derived results public.
