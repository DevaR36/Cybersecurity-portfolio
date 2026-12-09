# Offline reconciliation data contract

The utility accepts newline-delimited JSON objects. It is deliberately an export-comparison tool, not a general-purpose Elasticsearch/Wazuh connector. All three exports must represent a matching dataset/time scope with preserved source IDs. In a real environment, an adapter must convert vendor-specific source documents and alert envelopes into this schema, retaining original event identity and the selected source fields.

## Source and index records

| Field | Required format |
| --- | --- |
| `Id` | Nonblank, unique stable source event ID; duplicates in source are invalid |
| `CreationTime` | ISO timestamp with explicit timezone; canonicalized to UTC |
| `Operation` | Nonblank, case-sensitive string |
| `ResultStatus` | Nonblank, case-sensitive string |
| `ClientIP` | IPv4 or IPv6 address (no ports or arbitrary hostnames) |
| `UserId` | Nonblank string |
| `Parameters` | Any valid JSON value including null; nonstrings serialized deterministically; strings retained |

Other fields are ignored. The canonical schema is a projection rather than a lossless archive. A raw string containing serialized JSON and an equivalent structured value can converge after normalization; original types are not retained. Preserve the original records outside the utility. Use a stable source-provided identity; the synthetic IDs are generated only for demonstration.

## Alert export

Each line is an object with `rule.id` (positive integer or decimal string) and `source_event` containing the source event projection above. Non-target rules are counted and ignored; their source payload is not compared. This is a fictional adapter schema, **not** the native Wazuh alert schema. The target selection is exactly `Operation == UserLoginFailed` and `ResultStatus == Failed`, case sensitive. A failed admin operation is not expected to match. Rule ID defaults to 110026; changing it does not change the selection semantics.

## Comparison

For each stage, compare the expected and observed ID sets. Report missing IDs, unexpected IDs, excess duplicate counts and IDs with at least one differing canonical payload. Unique matched coverage excludes any mismatched ID; a duplicated but otherwise matching ID contributes only once. Any missing, unexpected, duplicate or mismatched record makes the stage fail. Coverage is null when zero records are expected. Overall PASS requires both stages to pass. A missing-ID manifest contains only absent IDs, not corrupt or duplicated records, and is not executable replay input.

Malformed JSON, duplicate JSON keys, missing required fields, invalid target rule IDs and duplicate source identities produce input errors. Blank lines are skipped. The utility loads exports into memory and is intended for small offline datasets. It does not establish provenance, causal ingestion failure, true-positive rates, native detection-rule semantics, or production service health. JSON reports can include source identifiers; handle real exports as sensitive data. Do not commit them.
