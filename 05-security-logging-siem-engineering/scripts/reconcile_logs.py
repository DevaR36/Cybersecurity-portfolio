#!/usr/bin/env python3
"""Offline source-to-index and source-to-alert reconciliation (Python 3.10+)."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import sys


class DataError(ValueError):
    pass


def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DataError(f'duplicate JSON key: {key}')
        result[key] = value
    return result


def reject_constant(value):
    raise DataError(f'non-finite JSON number: {value}')


def read_jsonl(path):
    with Path(path).open(encoding='utf-8') as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                obj = json.loads(line, object_pairs_hook=no_duplicates,
                                 parse_constant=reject_constant)
                if not isinstance(obj, dict):
                    raise DataError('expected JSON object')
                yield obj
            except (ValueError, TypeError) as e:
                raise DataError(f'{path}:{n}: {e}') from e


def text_field(obj, key):
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise DataError(f'{key} must be a nonblank string')
    return value


def utc(value):
    try:
        dt = datetime.fromisoformat(value.replace('Z', '+00:00'))
        if dt.tzinfo is None or dt.utcoffset() is None:
            raise ValueError('timezone required')
        return dt.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')
    except (ValueError, OverflowError) as e:
        raise DataError(f'invalid timezone-aware timestamp: {value!r}') from e


def normalize(record):
    """Normalize a narrow documented export schema, not arbitrary SIEM JSON."""
    if not isinstance(record, dict):
        raise DataError('event must be an object')
    if 'Parameters' not in record:
        raise DataError('Parameters field required (null allowed)')
    params = record['Parameters']
    if not isinstance(params, str):
        params = json.dumps(params, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False)
    ip = text_field(record, 'ClientIP')
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError as e:
        raise DataError(f'invalid ClientIP: {ip!r}') from e
    return {'Id': text_field(record, 'Id'),
            'CreationTime': utc(text_field(record, 'CreationTime')),
            'Operation': text_field(record, 'Operation'),
            'ResultStatus': text_field(record, 'ResultStatus'),
            'ClientIP': ip, 'UserId': text_field(record, 'UserId'),
            'Parameters': params}


def normalize_rows(rows):
    return [normalize(row) for row in rows]


def failed_login(row):
    return row['Operation'] == 'UserLoginFailed' and row['ResultStatus'] == 'Failed'


def collect_source(rows):
    result = {}
    for event in normalize_rows(rows):
        key = event['Id']
        if key in result:
            raise DataError(f'duplicate source event identity: {key}')
        result[key] = event
    if not result:
        raise DataError('source must contain at least one event')
    return result


def canonical_rule(value):
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise DataError('rule.id must be a positive integer or decimal string')
    if not str(value).isascii() or not str(value).isdigit() or int(value) <= 0:
        raise DataError('rule.id must be a positive integer or decimal string')
    return str(int(value))


def target_alerts(rows, rule_id):
    target = canonical_rule(rule_id)
    selected, ignored = [], 0
    for row in rows:
        rule = row.get('rule')
        if not isinstance(rule, dict):
            raise DataError('alert rule object required')
        rid = canonical_rule(rule.get('id'))
        if rid != target:
            ignored += 1
            continue
        selected.append(normalize(row.get('source_event')))
    return selected, ignored


def compare(expected, actual):
    """One expected event per ID. Duplicates never inflate coverage."""
    counts = Counter(row['Id'] for row in actual)
    seen = set(counts)
    expected_ids = set(expected)
    missing = sorted(expected_ids - seen)
    unexpected = sorted(seen - expected_ids)
    duplicate_counts = {k: v - 1 for k, v in sorted(counts.items()) if v > 1}
    mismatched = sorted({row['Id'] for row in actual
                         if row['Id'] in expected and row != expected[row['Id']]})
    valid = expected_ids & seen - set(mismatched)
    return {'expected_records': len(expected), 'observed_records': len(actual),
            'matched_unique_records': len(valid),
            'coverage_percent': round(100 * len(valid) / len(expected), 4) if expected else None,
            'missing_ids': missing, 'unexpected_ids': unexpected,
            'duplicate_excess_by_id': duplicate_counts, 'mismatched_ids': mismatched,
            'status': 'FAIL' if missing or unexpected or duplicate_counts or mismatched else 'PASS'}


def reconcile(source_rows, index_rows, alert_rows, rule_id='110026'):
    source = collect_source(source_rows)
    expected_alerts = {k: row for k, row in source.items() if failed_login(row)}
    index = compare(source, normalize_rows(index_rows))
    alerts, ignored = target_alerts(alert_rows, rule_id)
    detection = compare(expected_alerts, alerts)
    return {'status': 'PASS' if index['status'] == detection['status'] == 'PASS' else 'FAIL',
            'target_rule_id': canonical_rule(rule_id), 'source_records': len(source),
            'expected_failed_logins': len(expected_alerts),
            'other_rule_alerts_ignored': ignored,
            'index': index, 'alerts': detection,
            'replay_candidates': {'index_missing_ids': index['missing_ids'],
                                  'alert_missing_ids': detection['missing_ids']},
            'scope': 'Offline export comparison; no replay or network requests performed.'}


def write_jsonl(path, records):
    with Path(path).open('w', encoding='utf-8', newline='\n') as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False, sort_keys=True, allow_nan=False) + '\n')


def distinct_output(output, inputs):
    if output and Path(output).resolve() in {Path(p).resolve() for p in inputs}:
        raise DataError('output must not overwrite an input')
    if output and Path(output).exists():
        for p in inputs:
            if Path(output).samefile(p):
                raise DataError('output must not overwrite an input')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    n = sub.add_parser('normalize', help='Create canonical JSONL working copy')
    n.add_argument('source'); n.add_argument('output')
    r = sub.add_parser('reconcile', help='Compare source, index and target-rule alert exports')
    r.add_argument('source'); r.add_argument('index'); r.add_argument('alerts')
    r.add_argument('--rule-id', default='110026'); r.add_argument('--output')
    args = parser.parse_args(argv)
    try:
        if args.command == 'normalize':
            distinct_output(args.output, [args.source])
            rows = collect_source(read_jsonl(args.source))
            write_jsonl(args.output, rows.values())
            print(f'Normalized {len(rows)} records to {args.output}')
            return 0
        distinct_output(args.output, [args.source, args.index, args.alerts])
        report = reconcile(read_jsonl(args.source), read_jsonl(args.index),
                           read_jsonl(args.alerts), args.rule_id)
        rendered = json.dumps(report, indent=2, ensure_ascii=False) + '\n'
        if args.output:
            Path(args.output).write_text(rendered, encoding='utf-8')
        print(rendered, end='')
        return 0 if report['status'] == 'PASS' else 1
    except (OSError, ValueError, TypeError, OverflowError) as exc:
        print(f'ERROR: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
