# Evidence index and provenance

Historical records consulted: intern-authored reports, not independently reproduced here. Evidence filenames below are references from those reports, not included artifacts; raw evidence files were not reopened for this package.

| Source report | Referenced evidence | Supported result |
| --- | --- | --- |
| Task 09, CSA-LOG-L-009-04, 4 Oct 2026 | PhaseB_WazuhAgents.png; PhaseC_Winlogbeat_Ingestion.png; PhaseC_Filebeat_Ingestion.png; PhaseD_PCAPValidation.png | Two active agents, 2,511 Winlogbeat hits, searchable Filebeat and replayed Zeek records |
| Task 24, CSA-AUTO-L-024-04, 25 Oct 2026 | PhaseB_Kibana_DFIRLogs.png; PhaseC_CSVPreview.png; PhaseD_SigmaDetection.png | 2,541 final indexed records; 133 broad matches and 132 failed-login matches |
| Task 26, CSA-GOV-L-026-04, 4 Nov 2026 | PhaseB_WazuhAlerts.png | 132 matching alerts after selective replay of 59 records |

The report also documents intermediate mapping failures, log drops and troubleshooting actions. No original reports, screenshots, real IOCs, user records or credentials are distributed. Original evidence names are not substitutes for actual evidence verification.

## New evidence included

- `evidence/test-results.txt`: actual Python test execution from the package development environment.
- `evidence/demo-initial.json`: actual tool output for incomplete fictional exports.
- `evidence/demo-recovered.json`: actual tool output for complete fictional exports.
- `evidence/demo-regression.json`: actual tool output for a deliberately duplicated/missing fictional event pair.

These demonstrate software behavior only. They are not historical SIEM outputs. Local user execution and live SIEM deployment remain separate validation steps.
