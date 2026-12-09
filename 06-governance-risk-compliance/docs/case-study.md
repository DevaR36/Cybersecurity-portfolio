# Historical case study — Control mapping and evidence interpretation

## Scope
Authorized local Wazuh lab, Task 26 (November 4, 2026). This narrative paraphrases the task report and does not reproduce the confidential workbook. The historical dataset was reused from earlier training; its original provenance was not independently verified. No production audit or certification was performed.

## Method
1. Compared NIST CSF v1.1, CIS Controls v8 and ISO/IEC 27001:2022 across five areas: audit logging, monitoring/detection, incident triage, response, and evidence/lessons learned.
2. Prepared 2,541 historical Office 365 records, including 132 failed logins; configured and validated Wazuh rule 110026 (level 7). Initial bulk ingestion produced 73 matching alerts; selective replay recovered 59 missing records. The wider dropped-event counter was 1,286; recovery of all other events was not established.
3. Parsed Wazuh alerts with Python to identify observed rule IDs, descriptions, counts and severity; selected seven rules for mapping.
4. Documented CSF mappings with rationale in Excel; extended the workbook to CIS v8 and ISO 27001:2022 Annex A. Reviewed direct versus indirect evidence relationships.
5. Reviewed built-in SP 800-53 dashboard associations (23 alerts). Kept that view separate from manually assessed CSF mappings.
6. Considered residual risks, including authentication abuse, privileged access, network exposure, monitoring interruptions and configuration weaknesses. Recommended preventive controls, response procedures and periodic review.

## Seven historical detection areas
| Rule ID | Area | Evidence boundary |
|---|---|---|
| 110026 | Historical Office 365 failed-login detection | Alert does not establish account compromise or MFA effectiveness. |
| 533 | Network port status monitoring | Port change is not proof of unauthorized exposure. |
| 5501 | PAM authentication session monitoring | Session log is not proof of appropriate access. |
| 5402 | Privileged sudo activity | Privileged action is not necessarily malicious. |
| 531 | Disk-space availability monitoring | Capacity alert does not demonstrate adequate retention. |
| 19003 | CIS Benchmark assessment | A benchmark result is not full framework compliance. |
| 19010 | Security configuration assessment status change | Change does not establish remediation or operating effectiveness. |

Selected example references documented in the report: failed-login activity (CSF DE.CM-3, CIS 8.2, ISO A.8.15); capacity (CSF PR.DS-4, ISO A.8.6); configuration assessment (CSF PR.IP-1, CIS 4.1, ISO A.8.9). These are historical analyst associations, not verified universal mappings. The complete original seven-rule crosswalk is not reproduced.

## Governance lessons
- Distinguish security alerting, evidence availability, control design and operating effectiveness.
- Track missing telemetry as a monitoring and evidence-quality risk; ensure capacity and queue monitoring.
- A temporary lab decision to disable vulnerability detection freed storage but removed that capability. This is not a recommended universal production remedy; plan capacity and restore or replace coverage.
- Prioritize documented ownership, evidence acceptance, review dates, exceptions and compensating controls.
- TryHackMe Governance & Regulation and IR Playbooks reinforced the framework and response concepts.

## Source
Task 26 report, CSA-GOV-L-026-04, pp. 8–15. Private report not included. All aggregate results are report-derived, not independently re-executed in this portfolio package.
