#!/usr/bin/env python3
"""Offline regression comparison for Suricata EVE JSON alert exports."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import sys


def integer(value, label, low=0, high=None):
    if isinstance(value, bool) or not isinstance(value, int) or value < low or (high is not None and value > high):
        raise ValueError(f"invalid {label}: expected integer in range")
    return value


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("timestamp must be a string")
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as e:
        raise ValueError("invalid timestamp") from e
    if dt.tzinfo is None:
        raise ValueError("timestamp must have a timezone")
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds")


def alert_key(event):
    """Stable comparison key; excludes run-dependent flow_id and signature text.

    pcap_cnt is included when present. Missing counts stay None, so a missing
    count on only one side is treated conservatively as a mismatch.
    """
    alert = event.get("alert")
    if not isinstance(alert, dict):
        raise ValueError("alert must be an object")
    sid = integer(alert.get("signature_id"), "signature_id", 1)
    gid = integer(alert.get("gid", 1), "gid", 1)
    rev = integer(alert.get("rev", 0), "rev")
    proto = event.get("proto")
    if not isinstance(proto, str) or not proto.strip():
        raise ValueError("missing proto")
    try:
        src = str(ipaddress.ip_address(event.get("src_ip")))
        dst = str(ipaddress.ip_address(event.get("dest_ip")))
    except ValueError as e:
        raise ValueError("invalid source or destination IP") from e
    ports = tuple(None if event.get(k) is None else integer(event[k], k, 0, 65535) for k in ("src_port", "dest_port"))
    packet = event.get("pcap_cnt")
    if packet is not None:
        integer(packet, "pcap_cnt", 1)
    return (gid, sid, rev, timestamp(event.get("timestamp")), src, ports[0], dst, ports[1], proto.upper(), packet)


def read_alerts(path):
    counts = Counter()
    ignored = 0
    with Path(path).open(encoding="utf-8") as stream:
        for n, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict) or not isinstance(event.get("event_type"), str) or not event["event_type"]:
                    raise ValueError("expected EVE event object with event_type")
                if event["event_type"] != "alert":
                    ignored += 1
                    continue
                counts[alert_key(event)] += 1
            except (ValueError, TypeError) as e:
                raise ValueError(f"{path}:{n}: {e}") from e
    return counts, ignored


def summarize(counts):
    result = Counter()
    for key, count in counts.items():
        result[f"{key[0]}:{key[1]}"] += count
    return dict(sorted(result.items()))


def compare(baseline, candidate, custom_sid, min_custom=1, custom_gid=1):
    integer(custom_sid, "custom_sid", 1)
    integer(custom_gid, "custom_gid", 1)
    integer(min_custom, "min_custom", 1)
    target = (custom_gid, custom_sid)
    if any(k[:2] == target for k in baseline):
        raise ValueError("custom signature already exists in baseline")
    custom = Counter({k: v for k, v in candidate.items() if k[:2] == target})
    existing = Counter({k: v for k, v in candidate.items() if k[:2] != target})
    missing = baseline - existing
    extra = existing - baseline
    retained = baseline & existing
    n_base, n_new = baseline.total(), candidate.total()
    missing_count, extra_count = missing.total(), extra.total()
    reasons = []
    if not n_base:
        reasons.append("baseline has no alerts; retention cannot be assessed")
    if missing_count:
        reasons.append("baseline alert identities missing")
    if extra_count:
        reasons.append("unexpected non-custom alert identities added")
    if custom.total() < min_custom:
        reasons.append("custom matches below required minimum")
    return {
        "status": "FAIL" if reasons else "PASS",
        "reasons": reasons,
        "baseline_alerts": n_base,
        "candidate_alerts": n_new,
        "net_change": n_new - n_base,
        "retained_baseline_alerts": retained.total(),
        "baseline_retention_percent": round(100 * retained.total() / n_base, 2) if n_base else None,
        "missing_baseline_alerts": missing_count,
        "unexpected_noncustom_alerts": extra_count,
        "custom_signature": f"{custom_gid}:{custom_sid}",
        "custom_alerts": custom.total(),
        "minimum_custom_alerts": min_custom,
        "baseline_without_packet_number": sum(v for k, v in baseline.items() if k[-1] is None),
        "candidate_without_packet_number": sum(v for k, v in candidate.items() if k[-1] is None),
        "baseline_by_signature": summarize(baseline),
        "candidate_by_signature": summarize(candidate),
        "missing_by_signature": summarize(missing),
        "unexpected_by_signature": summarize(extra),
        "identity_fields": ["gid", "signature_id", "rev", "timestamp_utc", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "pcap_cnt"],
        "limitation": "Alert matching only; not a measure of attack detection accuracy, false-positive rate, or confirmed incidents. Missing packet numbers reduce identity precision."
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--custom-sid", required=True, type=int)
    parser.add_argument("--custom-gid", type=int, default=1)
    parser.add_argument("--min-custom", type=int, default=1)
    parser.add_argument("--output", type=Path, help="New JSON report file (will not overwrite existing files)")
    args = parser.parse_args(argv)
    try:
        baseline, ignored_base = read_alerts(args.baseline)
        candidate, ignored_candidate = read_alerts(args.candidate)
        report = compare(baseline, candidate, args.custom_sid, args.min_custom, args.custom_gid)
        report["ignored_non_alert_events"] = {"baseline": ignored_base, "candidate": ignored_candidate}
        data = json.dumps(report, indent=2) + "\n"
        if args.output:
            with args.output.open("x", encoding="utf-8") as output:
                output.write(data)
        print(data, end="")
        return 0 if report["status"] == "PASS" else 1
    except (OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
