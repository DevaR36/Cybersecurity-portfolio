# Case study: network incident analysis and response

## Scope

Authorized offline training exercise, November 2026. Based on the intern-authored capstone report dated November 7, 2026 (Task CSA-DFIR-S-029-06). This summary is a retrospective, not a new investigation or raw evidence export. Specific historical IP addresses, domains, packet payloads and private environment identifiers are omitted. The original report is not included.

The historical packet capture (August 9, 2026) was a substitute public training capture from Malware-Traffic-Analysis.net. Approval of that substitution was not confirmed. The lab did not contact original destinations or perform incident response actions against real systems.

## Investigation workflow

| Phase | Work documented |
|---|---|
| A — Planning | Reviewed NIST SP 800-61 Rev. 3 and CSF 2.0; developed 11 investigative questions, evidence register, timeline template and preliminary ATT&CK hypotheses. |
| B — Setup | Preserved original archive and PCAP and recorded SHA-256 hashes; reused Docker Wazuh; processed PCAP offline; validated selected Suricata and Zeek ingestion. |
| C — Triage | Reviewed 51 IDS alerts across six signatures; correlated Zeek and Wireshark evidence; classified representative alerts and documented six candidate indicators. |
| D — Analysis | Built 20-entry UTC timeline; assessed root-cause hypotheses, evidence gaps and provisional High risk (12/25). |
| E — Detection | Validated custom Suricata SID 1000291; compared baseline and combined runs; validated Wazuh rule 110030 with one indexed test alert. |
| F — Reporting | Consolidated technical findings, executive summary, timeline, IOC analysis and recommendations. |

## Evidence and technical observations

- Capture: 22,473 packets spanning roughly 14 minutes.
- Zeek generated 18 JSON log files, including 657 connection, 298 DNS, 176 HTTP, 144 SSL and 278 file records (counts refer to different log types, not distinct incidents).
- Suricata baseline: 51 alerts across six signatures, including 18 FormBook-pattern signature matches. The signature matched observed network behavior, not confirmed malware infection.
- Wazuh integration: initial selected test ingestion produced three Suricata and three Zeek validation records after resolving a dotted-field indexing conflict. Zeek rule 110029 was for pipeline validation, not malicious classification. The subsequent triage search showed eight indexed Suricata records covering six categories; these counts describe different stages and should not be added.
- Correlation used original timestamps, network addresses, protocol records and HTTP fields. Wireshark confirmed representative suspicious HTTP exchanges. A separate executable-format transfer was consistent with update activity and provisionally classified benign/expected; digital signature was not independently verified.
- Six candidate indicators were recorded in the original private IOC list. Their presence in the capture does not establish independent malicious reputation.
- ATT&CK T1071.001 (Web Protocols) was retained as a provisional mapping. The investigation did not confirm initial access, endpoint execution, persistence, lateral movement, sensitive-data theft or real business impact.

## Detection validation

| Check | Reported result |
|---|---|
| Original ruleset | 51 alerts |
| Custom rule only | 113 matches |
| Combined ruleset | 164 alerts (51 baseline + 113 custom) |
| Custom matches without packet numbers | 6 |
| Wazuh rule 110030 (level 8) | One indexed test alert |

The custom HTTP rule did not rely on fixed source or destination IPs. Rule syntax was checked and the capture was processed offline. The Wazuh configuration was checked with `wazuh-analysisd -t` and `wazuh-logtest`; the agent reconnected and a selected historical alert was indexed. The original report establishes count-level preservation; the raw EVE outputs are not included here, so event-by-event identity retention has not been independently rerun.

## Analyst assessment

The network evidence supports suspicious automated communication and a possible malware-related hypothesis. It does not establish confirmed infection or data loss. The provisional High risk score (likelihood 4 × potential impact 3 = 12/25) expresses investigation priority, not measured financial damage. No measured false-positive rate was established. The recommendations in the response plan were proposed, not executed.

## Source and boundaries

Primary source: private Task 29 report, sections 1–4 and methodology Phases A–F. Related internship tasks (08, 12, 16) covered authentication correlation, false-positive tuning and defensive replay; they are background learning, not additional independent incident counts in this case. No original report text, screenshots or raw evidence are redistributed.
