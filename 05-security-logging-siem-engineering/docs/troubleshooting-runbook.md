# SIEM pipeline troubleshooting runbook

A proposed operational checklist informed by the labs, not a claim that these procedures were deployed in production.

| Stage | Checks | Expected evidence |
| --- | --- | --- |
| Source | Verify log generation, event channels, file permissions, time synchronization and retention | Known test record and stable identity |
| Shipper | Validate configuration and output; check enabled filesets, service status and queue metrics | Successful config/output check plus event counters |
| Network | Verify authorized connectivity to listener, routing, DNS and TLS trust | Successful connection; verified certificate |
| Processing | Check Logstash input, filter errors, output plugin and destination mapping | Accepted records and per-item error logs |
| Index | Check cluster health, disk watermarks, mappings, bulk item failures and search time range | Queryable expected documents |
| Detection | Validate rule on a controlled event; compare expected source IDs with target-rule alerts | Expected matches, known misses and duplicates |

## Diagnostic order

1. Record the affected scope, timestamps, recent changes and expected source population. Preserve originals and export metadata to a restricted evidence location.
2. Verify source generation before restarting or editing collectors. On Windows, inspect service status and event channels; on Linux, check services and readable log paths.
3. Verify shipper configuration and connectivity, including remote endpoint addresses. A local loopback address on a different VM is not the intended destination. Review Logstash listener status and output errors.
4. Review individual Bulk API results; an HTTP success alone does not prove all documents indexed. Normalize inconsistent field types in a working copy, with a documented schema and explicit field mapping.
5. Check queue pressure, dropped-event counters, disk capacity and retention. Prefer capacity planning, throttling, supported cleanup and approved configuration changes over removing security capabilities.
6. Reconcile stable event IDs between source and index and separately between expected detections and target-rule alerts. Investigate unexpected IDs, duplicate records and payload mismatches. If identity is unavailable, do not infer exact coverage from a count.
7. If authorized, prepare a bounded replay plan for confirmed missing IDs, verify idempotency and avoid triggering production response automation. Review the manifest manually; the demo utility never replays anything. Treat mismatched and duplicate records as separate investigations.
8. Repeat verification, document residual gaps, and monitor the pipeline for recurrence. Restore any temporarily reduced monitoring capability using an approved plan.

## Safety and operational controls

Use least-privilege credentials, secret storage, certificate verification, approved retention and isolated test indices. Never publish credentials, private endpoints, original logs or raw user identifiers. Do not change production rules, delete indices or disable modules without approval and rollback planning. Avoid replaying historic events into active automated-response pipelines without appropriate controls.
