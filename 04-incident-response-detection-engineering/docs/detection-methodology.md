# Detection validation methodology

## Historical workflow

1. Preserve and hash original evidence; use separate working copies.
2. Record capture identity, Suricata version, configuration and baseline ruleset. Replay the same capture offline for each comparison.
3. Review baseline signatures and independently verify representative packet behavior with Wireshark and Zeek.
4. Develop a behavior-based candidate rule; syntax-test it. Replay the custom rule and combined ruleset. Verify that existing alerts are retained and investigate additional matches.
5. Stage selected EVE JSON records for Wazuh. Validate rule syntax, decoding, manager-to-indexer processing and dashboard visibility independently.
6. Review limitations: narrow request-pattern coverage, potential benign lookalikes, encrypted-traffic visibility, incomplete packet references and resource constraints.

Original rule files are private. The illustrative rule examples in `detection-rules/` use a harmless fictional marker instead of the historical pattern. They were not engine-tested and are not required for the Python demonstration.

## Portfolio validator design

The utility accepts NDJSON with Suricata EVE-style fields. Non-alert events are skipped and counted; malformed JSON or invalid required alert fields stop processing and report the file and line. The alert identity comprises gid, SID, revision, UTC timestamp, IPs, ports, protocol and optional packet number. Missing gid/rev default to 1/0; missing ports or packet numbers remain null. The fingerprint excludes flow_id and signature description because those may vary between runs. A Counter compares multiplicities rather than deduplicating records.

A pass requires a nonempty baseline, no missing baseline identities, no unexpected non-custom identities and at least the requested number of custom matches. The requested custom gid/SID must not be present in baseline. A strict pass is meaningful only for controlled same-capture replays; it does not prove coverage on different traffic or absence of false positives. Other fields (application content, action, severity) are not compared. Identical fingerprints cannot distinguish events with all matching selected fields. Memory scales with unique fingerprints; this is intended for modest offline datasets, not enterprise streaming.

The synthetic fixture generator creates three files using documentation-only addresses, a fixed fictional date and fabricated signatures. It changes flow IDs in the enhanced run, adds 113 custom matches and creates a regression by replacing one baseline identity with another of the same signature. This tests why aggregate counts alone are insufficient. Six synthetic custom records lack packet numbers. The example models historical aggregate counts without claiming to reconstruct historical events.

## Verification checklist for real future lab exports

- Ensure the source PCAP, engine configuration and existing rule revisions are identical between runs.
- Keep exports private; do not upload actual logs to the repository.
- Check for log truncation, duplicate ingestion and differences in timestamps or packet identifiers.
- Run the validator and inspect missing/unexpected signature counts; cross-check selected alerts in the original evidence.
- Review benign and malicious labeled test traffic separately if estimating precision or false-positive rates.
- Validate SIEM ingestion independently; a Suricata comparison does not prove that all events were indexed by Wazuh.
