import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
from reconcile_logs import (DataError, normalize, collect_source, read_jsonl, reconcile,
                            write_jsonl, canonical_rule, failed_login, main)
from generate_demo import generate


def event(i=1, operation='UserLoginFailed', result='Failed'):
    return {'Id': f'e-{i}', 'CreationTime': '2026-01-01T01:00:00+01:00',
            'ClientIP': '192.0.2.1', 'UserId': 'test@example.invalid',
            'Operation': operation, 'ResultStatus': result, 'Parameters': {'b': 2, 'a': 1}}


def alert(e, rule='110026'):
    return {'rule': {'id': rule}, 'source_event': copy.deepcopy(e)}


class NormalizationTests(unittest.TestCase):
    def test_object(self): self.assertEqual(normalize(event())['Parameters'], '{"a":1,"b":2}')
    def test_array(self):
        e = event(); e['Parameters'] = [1, 2]; self.assertEqual(normalize(e)['Parameters'], '[1,2]')
    def test_null(self):
        e = event(); e['Parameters'] = None; self.assertEqual(normalize(e)['Parameters'], 'null')
    def test_string_preserved(self):
        e = event(); e['Parameters'] = 'raw'; self.assertEqual(normalize(e)['Parameters'], 'raw')
    def test_idempotent(self): self.assertEqual(normalize(normalize(event())), normalize(event()))
    def test_utc(self): self.assertEqual(normalize(event())['CreationTime'], '2026-01-01T00:00:00Z')
    def test_naive_time(self):
        e = event(); e['CreationTime'] = '2026-01-01T01:00:00'
        with self.assertRaises(DataError): normalize(e)
    def test_invalid_ip(self):
        e = event(); e['ClientIP'] = 'bad'
        with self.assertRaises(DataError): normalize(e)
    def test_ipv6(self):
        e = event(); e['ClientIP'] = '2001:0db8::1'; self.assertEqual(normalize(e)['ClientIP'], '2001:db8::1')
    def test_missing_field(self):
        e = event(); del e['Id']
        with self.assertRaises(DataError): normalize(e)
    def test_missing_parameters(self):
        e = event(); del e['Parameters']
        with self.assertRaises(DataError): normalize(e)
    def test_invalid_id(self):
        e = event(); e['Id'] = ' '
        with self.assertRaises(DataError): normalize(e)
    def test_duplicate_source(self):
        with self.assertRaises(DataError): collect_source([event(), event()])
    def test_empty_source(self):
        with self.assertRaises(DataError): collect_source([])
    def test_rule_numeric(self): self.assertEqual(canonical_rule(110026), '110026')
    def test_rule_bool(self):
        with self.assertRaises(DataError): canonical_rule(True)
    def test_failed_admin_excluded(self): self.assertFalse(failed_login(event(operation='Add user.')))
    def test_success_excluded(self): self.assertFalse(failed_login(event(result='Succeeded')))


class ReconciliationTests(unittest.TestCase):
    def test_pass(self):
        e = event(); self.assertEqual(reconcile([e], [normalize(e)], [alert(e)])['status'], 'PASS')
    def test_missing_index(self):
        e = event(); r = reconcile([e], [], [alert(e)]); self.assertEqual(r['index']['missing_ids'], ['e-1'])
    def test_missing_alert(self):
        e = event(); r = reconcile([e], [e], []); self.assertEqual(r['replay_candidates']['alert_missing_ids'], ['e-1'])
    def test_duplicate_alert(self):
        e = event(); r = reconcile([e], [e], [alert(e), alert(e)]); self.assertEqual(r['alerts']['duplicate_excess_by_id'], {'e-1': 1})
    def test_duplicate_index(self):
        e = event(); r = reconcile([e], [e, e], [alert(e)]); self.assertEqual(r['index']['status'], 'FAIL')
    def test_unexpected_index(self):
        e = event(); r = reconcile([e], [e, event(2)], [alert(e)]); self.assertEqual(r['index']['unexpected_ids'], ['e-2'])
    def test_unexpected_target_alert(self):
        e = event(operation='Add user.'); r = reconcile([e], [e], [alert(e)]); self.assertEqual(r['alerts']['unexpected_ids'], ['e-1'])
    def test_other_rule_ignored(self):
        e = event(); r = reconcile([e], [e], [alert(e), alert(e, 99)]); self.assertEqual((r['status'], r['other_rule_alerts_ignored']), ('PASS', 1))
    def test_payload_mismatch(self):
        e = event(); bad = copy.deepcopy(e); bad['UserId'] = 'different@example.invalid'
        r = reconcile([e], [bad], [alert(e)]); self.assertEqual(r['index']['mismatched_ids'], ['e-1']); self.assertEqual(r['index']['matched_unique_records'], 0)
    def test_alert_payload_mismatch(self):
        e = event(); bad = copy.deepcopy(e); bad['ResultStatus'] = 'Succeeded'
        r = reconcile([e], [e], [alert(bad)]); self.assertEqual(r['alerts']['mismatched_ids'], ['e-1']); self.assertEqual(r['replay_candidates']['alert_missing_ids'], [])
    def test_zero_expected(self):
        e = event(result='Succeeded'); r = reconcile([e], [e], []); self.assertIsNone(r['alerts']['coverage_percent']); self.assertEqual(r['status'], 'PASS')
    def test_equal_counts_regression(self):
        a, b = event(1), event(2); r = reconcile([a,b], [a,b], [alert(a), alert(a)])
        self.assertEqual(r['alerts']['observed_records'], 2); self.assertEqual(r['alerts']['missing_ids'], ['e-2']); self.assertEqual(r['status'], 'FAIL')


class FileAndCLITests(unittest.TestCase):
    def test_invalid_json(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'bad'; p.write_text('{bad}\n')
            with self.assertRaises(DataError): list(read_jsonl(p))
    def test_duplicate_json_key(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'bad'; p.write_text('{"a":1,"a":2}\n')
            with self.assertRaises(DataError): list(read_jsonl(p))
    def test_nonfinite_json(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'bad'; p.write_text('{"a":NaN}\n')
            with self.assertRaises(DataError): list(read_jsonl(p))
    def test_cli_synthetic(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); generate(p)
            def run(index, alerts):
                return subprocess.run([sys.executable, str(ROOT/'scripts/reconcile_logs.py'), 'reconcile', str(p/'source.synthetic.jsonl'), str(p/index), str(p/alerts)], capture_output=True, text=True)
            r=run('index-initial.synthetic.jsonl','alerts-initial.synthetic.jsonl'); self.assertEqual(r.returncode,1)
            data=json.loads(r.stdout); self.assertEqual((len(data['index']['missing_ids']),len(data['alerts']['missing_ids'])),(273,59))
            r=run('index-final.synthetic.jsonl','alerts-final.synthetic.jsonl'); self.assertEqual(r.returncode,0)
            self.assertEqual(json.loads(r.stdout)['alerts']['matched_unique_records'],132)
            r=run('index-final.synthetic.jsonl','alerts-regression.synthetic.jsonl'); self.assertEqual(r.returncode,1)
            self.assertEqual(json.loads(r.stdout)['alerts']['observed_records'],132)
    def test_cli_normalization_and_overwrite_guard(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'source'; q=Path(d)/'out'; write_jsonl(p,[event()])
            before=p.read_bytes(); self.assertEqual(main(['normalize',str(p),str(p)]),2); self.assertEqual(p.read_bytes(),before)
            self.assertEqual(main(['normalize',str(p),str(q)]),0); self.assertEqual(list(read_jsonl(q)),[normalize(event())])


if __name__ == '__main__': unittest.main()
