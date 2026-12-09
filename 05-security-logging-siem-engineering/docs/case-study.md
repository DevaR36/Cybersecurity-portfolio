# Laboratory case study

This summary is derived from the intern's original reports for Tasks 09, 24 and 26. The reports themselves are not distributed. The independent software demonstration is separate.

## Task 09 — Security Logging Pipeline Deployment & Coverage Validation

**Environment:** Windows 10 and Ubuntu 22.04 VMs in VMware, Docker Compose Wazuh deployment, Sysmon, Zeek, Winlogbeat, Filebeat and Logstash. The Beats/Logstash versions were recorded as 9.5.4 in the report.

### Work performed

1. Verified the Wazuh Manager, Indexer and Dashboard deployment; resolved a conflicting native indexer on port 9200 and a native manager package conflict with the Ubuntu agent. Troubleshot internal Docker name resolution and VM memory allocation. Restored Zeek service operation.
2. Validated two connected Wazuh agents (Windows and Ubuntu). Configured Winlogbeat for Windows Application, System, Security, Sysmon and PowerShell event channels, among others. Checked the remote Logstash destination and connectivity.
3. Configured Filebeat system/authentication filesets and a Zeek filestream input. Resolved duplicate YAML input definitions and the disabled filesets that prevented service startup.
4. Configured Logstash's Beats input and OpenSearch output plugin; verified that Windows and Linux events were searchable in the Wazuh Indexer using the `beats-*` data view with `@timestamp`. The Windows snapshot showed 2,511 Winlogbeat hits.
5. Processed a replacement historical PCAP offline with Zeek because the original lab link was unavailable. Staged a uniquely named connection log in the monitored directory and verified replay-specific records in Discover.

### Outcome and limitations

Demonstrated endpoint and network collection coverage, not completeness across every event or host. The 2,511 hits are a point-in-time result, not an exhaustive source-to-index reconciliation. The original lab configuration used a local TLS verification exception; production use would require verified certificates and protected credentials. The replacement capture is not asserted to be benign. No original configuration, capture or credentials are shared.

## Task 24 — Security Automation Script for Log or Alert Analysis

**Environment:** Docker-based Elasticsearch and Kibana 8.19.23, Ubuntu, Python 3.10.12, Elasticsearch Python client, Pandas and PyYAML.

### Work performed

1. Reused a separate Elastic lab deployment, stopping competing Wazuh containers to release port 9200 and resources.
2. Prepared 2,541 historical Office 365 NDJSON records for the Elasticsearch Bulk API, using timestamp and source-field normalization. The initial response showed 2,268 successes and 273 mapping failures because `Parameters` had inconsistent types.
3. Converted non-string `Parameters` values to JSON-formatted strings in a working copy. Re-imported and verified 2,541 successes, zero failures and `errors: false`; confirmed the `dfir_logs*` data view in Kibana.
4. Queried the index over authenticated HTTPS with a CA certificate. Used Python and Pandas to aggregate results and extract candidate indicators. The broad failure selection returned 133 events: 132 failed logins and one failed user-management operation.
5. Authored and interpreted a Sigma-format failed-login selection in Python, validating 132 matching records across two source IPs. The implementation did not establish full native Sigma backend correlation.

### Outcome and limitations

Mapping errors were resolved and the indexed count was verified. This is not proof of an enterprise deployment or malicious authentication activity. The dataset was reused from Task 17; original SANS provenance was not verified. Candidate indicators require context and further investigation.

## Task 26 — Control Mapping to NIST / CIS / ISO Frameworks (logging portion)

**Environment:** Wazuh 4.14.8 in Docker, Ubuntu 22.04, Python, Wazuh Logcollector and Threat Hunting.

### Work performed

1. Reused the same historical 2,541-record Office 365 dataset, identifying 132 `UserLoginFailed` records. Prepared simplified JSON records and configured rule 110026 (level 7 in the lab); confirmed matching through `wazuh-logtest` and a five-record test.
2. Bulk ingestion yielded 73 of the 132 expected alerts. Logcollector statistics reported 1,286 downstream drops despite reading all 2,541 source records. Disk capacity was also exhausted.
3. Identified approximately 5.5 GB of temporary vulnerability-update data. In this constrained lab only, disabled the unused vulnerability detection module and cleared its temporary data, restoring approximately 6.2 GB of available space.
4. Compared source failed-login records with generated alerts, selectively replayed 59 unmatched records in small batches, and verified 132 matching alerts in Threat Hunting.
5. Subsequently selected seven Wazuh detection rules for framework mapping; that governance component is outside the scope of this project's software utility.

### Outcome and limitations

The targeted alert count was reconciled, not all 1,286 dropped events. The relationship between resource pressure and queue drops was investigated but no controlled causal experiment was performed. Disabling vulnerability detection reduces monitoring coverage and is not a general remediation recommendation. No claim of complete ingestion or organizational compliance is made.

## Lessons

- A running service is not equivalent to a healthy end-to-end pipeline.
- Inspect shipper, listener, processing, indexing and search layers independently.
- Reconcile known source events to observed outputs using reliable identity, not only totals.
- Distinguish source event time from ingestion time; preserve original records and use working copies.
- Document missing data, configuration changes, detection scope and residual risk.
