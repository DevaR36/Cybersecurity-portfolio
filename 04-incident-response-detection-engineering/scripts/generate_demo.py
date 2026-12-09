#!/usr/bin/env python3
"""Create deterministic fictional EVE alert exports; no traffic or engine execution."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "sample-data"
CUSTOM_SID = 1000291


def event(i, sid, packet=True):
    result = {
        "timestamp": (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=i)).isoformat(),
        "event_type": "alert", "flow_id": 10000+i,
        "src_ip": "192.0.2.10", "src_port": 40000+i,
        "dest_ip": f"198.51.100.{1+i%5}", "dest_port": 80, "proto": "TCP",
        "alert": {"gid": 1, "signature_id": sid, "rev": 1, "signature": "SYNTHETIC training alert"}
    }
    if packet:
        result["pcap_cnt"] = i+1
    return result


def write(name, rows):
    (ROOT / name).write_text("".join(json.dumps(r, sort_keys=True)+"\n" for r in rows), encoding="utf-8")


def main():
    ROOT.mkdir(exist_ok=True)
    baseline = [event(i, 9000000+i%6) for i in range(51)]
    custom = [event(i+100, CUSTOM_SID, packet=i>=6) for i in range(113)]
    # Preserve event identity while deliberately changing run-dependent flow IDs.
    candidate = [{**e, "flow_id": e["flow_id"]+50000} for e in baseline] + custom
    write("baseline.synthetic.jsonl", baseline)
    write("enhanced.synthetic.jsonl", candidate)
    # Same total and same per-signature counts, but one baseline event replaced.
    regression = candidate[1:] + [event(999, baseline[0]["alert"]["signature_id"])]
    write("regression.synthetic.jsonl", regression)


if __name__ == "__main__":
    main()
