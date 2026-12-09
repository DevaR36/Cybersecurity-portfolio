# Configuration sketches (illustrative only)

The following fragments illustrate the logical routing of Task 09. They are not copied from the internship environment, not tested with Beats/Logstash, and not a complete deployment. The example hostname is intentionally fictional. Configure verified TLS certificates, supported versions, least-privilege credentials and appropriate retention before using any actual deployment. Do not disable certificate verification or hard-code secrets.

```yaml
# Winlogbeat input sketch
winlogbeat.event_logs:
  - name: Security
  - name: System
  - name: Microsoft-Windows-Sysmon/Operational
output.logstash:
  hosts: ["logstash.example.invalid:5044"]
  # TLS trust and authentication must be configured for the actual environment.
```

```yaml
# Filebeat input sketch; configure system auth/syslog filesets separately.
filebeat.inputs:
  - type: filestream
    id: zeek-example
    enabled: true
    paths: ["/opt/zeek/logs/current/*.log"]
output.logstash:
  hosts: ["logstash.example.invalid:5044"]
  # TLS trust and authentication must be configured for the actual environment.
```

Logstash must receive Beats traffic over an appropriately secured listener and output to the authorized OpenSearch indexer using its compatible plugin. Use secrets from a protected keystore and verified CA certificates. The separate Elasticsearch workflow uses its own Bulk API and mapping; do not assume compatibility with Wazuh's indexer.
