#!/usr/bin/env python3
"""Deterministic fictional data; no original records or live systems involved."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
from reconcile_logs import normalize, write_jsonl


def generate(directory):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    source = []
    for i in range(1, 2542):
        operation = 'UserLoginFailed' if i <= 132 else 'Add user.' if i == 133 else 'UserLoggedIn'
        ip = '192.0.2.10' if i <= 97 else '198.51.100.20' if i <= 132 else '203.0.113.30'
        params = {'demo': i, 'labels': ['fictional']} if i > 2268 else 'demo'
        source.append({'Id': f'demo-{i:05}', 'CreationTime': (datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=i)).isoformat(),
                       'ClientIP': ip, 'UserId': f'user{i % 8}@example.invalid', 'Operation': operation,
                       'ResultStatus': 'Failed' if i <= 133 else 'Succeeded', 'Parameters': params})
    canonical = [normalize(x) for x in source]
    def alert(event):
        return {'rule': {'id': '110026'}, 'source_event': event}
    initial_alerts = [alert(x) for x in canonical[:73]]
    final_alerts = [alert(x) for x in canonical[:132]]
    # Keep total unchanged while dropping one expected ID and duplicating another.
    regression = final_alerts[:-1] + [final_alerts[0]]
    fixtures = {'source.synthetic.jsonl': source, 'index-initial.synthetic.jsonl': canonical[:2268],
                'index-final.synthetic.jsonl': canonical, 'alerts-initial.synthetic.jsonl': initial_alerts,
                'alerts-final.synthetic.jsonl': final_alerts, 'alerts-regression.synthetic.jsonl': regression}
    for filename, records in fixtures.items():
        write_jsonl(directory / filename, records)
    return fixtures


if __name__ == '__main__':
    generate(Path(__file__).resolve().parents[1] / 'sample-data')
