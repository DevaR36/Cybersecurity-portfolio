# Historical case study — Threat modeling and application risk

## Task 25: fictional e-commerce environment
Created a STRIDE threat model using OWASP Threat Dragon v2.6.2. The original DFD comprised Customer, Web Application, Authentication Service, Customer/Orders Database and External Payment Provider, with four bidirectional flows and a trust boundary. Six preliminary hypothetical STRIDE threats covered credential theft, unauthorized changes, insufficient logging, data disclosure, disruption and privilege escalation. These preliminary threats were distinct from the later eleven asset–threat scenarios.

The asset inventory included six entries: web application (High), authentication service (Critical), database (Critical), external payment provider (High), external customer actor (N/A), and assumed admin/support accounts (High). Eight ATT&CK technique IDs were selected: T1595, T1598, T1190, T1566, T1078, T1046, T1082, T1049. Navigator JSON and SVG were prepared to differentiate hypothetical applicability from illustrative evidence.

The specified capture was unavailable, so a substitute 203-packet SYN-probing capture was analyzed offline in Wireshark and exported to CSV for pandas validation. It illustrated behavior relevant to T1046 without establishing malicious intent, a post-compromise foothold, or any link to the modeled enterprise.

The 5×5 assessment scored eleven scenarios, with three Critical, two High, five Medium and one Low. The three Critical scenarios identified in the report were public-facing application exploitation, valid-account compromise and administrator phishing (15 each). Fifteen mitigations were proposed across the five High/Critical scenarios. Python/pandas/NumPy/matplotlib were used for risk visualization; Excel held risk and mitigation registers. Framework references included NIST CSF 2.0 and ISO/IEC 27001:2022. The original workbook and Navigator layer are not included. The report indicated final export/packaging remained unverified.

## Task 23: separate web/API security exercise
Reviewed 10 simulated HTTP interactions; correlated Zeek and derived NGINX-style records in Splunk. Four candidate anomalies were represented by eight matching log records: two SQL injection patterns (HTTP 400 and 403), a potential account modification (403), and potential account deletion (403). Because the NGINX records were derived from Zeek, this was event matching rather than independent corroboration. No successful exploitation or account change was confirmed. The risk workbook rated one scenario High and three Medium; recommended parameterized queries, server-side validation, RBAC, least privilege, audit logging and recovery safeguards. This exercise is not evidence of an attack on Task 25's fictional system.

## Sources
Task 25 report, CSA-THREAT_INTEL-P-025-05, pp. 8–17; Task 23 report, CSA-APPSEC-L-023-03, pp. 10–13. Private originals excluded. The results are report-derived, not re-executed in this package.
