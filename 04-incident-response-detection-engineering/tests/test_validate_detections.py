import copy
from collections import Counter
from contextlib import redirect_stdout, redirect_stderr
import io
import json
from pathlib import Path
import tempfile
import unittest
from scripts.generate_demo import event, CUSTOM_SID
from scripts.validate_detections import alert_key, read_alerts, compare, main


def counts(*events):
    return Counter(alert_key(e) for e in events)


class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.a = event(1, 9000001)
        self.b = event(2, 9000002)
        self.custom = event(3, CUSTOM_SID)

    def check(self, baseline, candidate, **kw):
        return compare(counts(*baseline), counts(*candidate), CUSTOM_SID, **kw)

    def test_basic_pass(self):
        r = self.check([self.a], [self.a, self.custom]); self.assertEqual(r['status'], 'PASS'); self.assertEqual(r['baseline_retention_percent'], 100)
    def test_missing_baseline(self):
        self.assertEqual(self.check([self.a, self.b], [self.a, self.custom])['missing_baseline_alerts'], 1)
    def test_same_count_regression(self):
        different = event(10, 9000001); r = self.check([self.a], [different, self.custom]); self.assertEqual(r['status'], 'FAIL'); self.assertEqual(r['missing_baseline_alerts'], 1); self.assertEqual(r['unexpected_noncustom_alerts'], 1)
    def test_duplicate_baseline(self):
        self.assertEqual(self.check([self.a, self.a], [self.a, self.custom])['missing_baseline_alerts'], 1)
    def test_duplicate_preserved(self):
        self.assertEqual(self.check([self.a, self.a], [self.a, self.a, self.custom])['status'], 'PASS')
    def test_extra_noncustom(self):
        self.assertEqual(self.check([self.a], [self.a, self.b, self.custom])['status'], 'FAIL')
    def test_no_custom(self):
        self.assertEqual(self.check([self.a], [self.a])['status'], 'FAIL')
    def test_minimum_custom(self):
        self.assertEqual(self.check([self.a], [self.a, self.custom], min_custom=2)['status'], 'FAIL')
    def test_empty_baseline(self):
        r = self.check([], [self.custom]); self.assertEqual(r['status'], 'FAIL'); self.assertIsNone(r['baseline_retention_percent'])
    def test_custom_baseline_collision(self):
        with self.assertRaises(ValueError): self.check([self.custom], [self.custom])
    def test_flow_id_ignored(self):
        self.assertEqual(alert_key(self.a), alert_key({**self.a, 'flow_id': 999}))
    def test_signature_text_ignored(self):
        b=copy.deepcopy(self.a); b['alert']['signature']='changed'; self.assertEqual(alert_key(self.a), alert_key(b))
    def test_revision_changed(self):
        b=copy.deepcopy(self.a); b['alert']['rev']=2; self.assertEqual(self.check([self.a],[b,self.custom])['status'],'FAIL')
    def test_timezone_normalization(self):
        a={**self.a,'timestamp':'2026-01-01T01:00:01+01:00'}; self.assertEqual(alert_key(self.a),alert_key(a))
    def test_naive_timestamp_rejected(self):
        with self.assertRaises(ValueError): alert_key({**self.a,'timestamp':'2026-01-01T00:00:01'})
    def test_missing_packet_count(self):
        a=event(1,9000001,False); r=self.check([a],[a,self.custom]); self.assertEqual(r['status'],'PASS'); self.assertEqual(r['baseline_without_packet_number'],1)
    def test_packet_count_mismatch(self):
        self.assertEqual(self.check([self.a],[event(1,9000001,False),self.custom])['status'],'FAIL')
    def test_invalid_sid(self):
        a=copy.deepcopy(self.a); a['alert']['signature_id']=True
        with self.assertRaises(ValueError): alert_key(a)
    def test_invalid_ip(self):
        with self.assertRaises(ValueError): alert_key({**self.a,'src_ip':'bad'})
    def test_invalid_port(self):
        with self.assertRaises(ValueError): alert_key({**self.a,'src_port':70000})
    def test_gid_distinction(self):
        a=copy.deepcopy(self.custom); a['alert']['gid']=2; self.assertEqual(self.check([self.a],[self.a,a])['status'],'FAIL')
    def test_invalid_minimum(self):
        with self.assertRaises(ValueError): self.check([self.a],[self.a,self.custom],min_custom=0)
    def test_read_ignores_non_alerts(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'log'; p.write_text(json.dumps(self.a)+'\n\n'+json.dumps({'event_type':'dns'})+'\n'); c,i=read_alerts(p); self.assertEqual(c.total(),1); self.assertEqual(i,1)
    def test_bad_json_line(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'log'; p.write_text('{oops}\n');
            with self.assertRaisesRegex(ValueError, ':1:'): read_alerts(p)
    def test_missing_event_type(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'log'; p.write_text('{}\n');
            with self.assertRaises(ValueError): read_alerts(p)
    def test_malformed_alert(self):
        with self.assertRaises(ValueError): alert_key({**self.a,'alert':None})
    def test_cli_pass_and_output(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); a=p/'a'; b=p/'b'; o=p/'out'; a.write_text(json.dumps(self.a)+'\n'); b.write_text(json.dumps(self.a)+'\n'+json.dumps(self.custom)+'\n')
            with redirect_stdout(io.StringIO()): rc=main([str(a),str(b),'--custom-sid',str(CUSTOM_SID),'--output',str(o)])
            self.assertEqual(rc,0); self.assertEqual(json.loads(o.read_text())['status'],'PASS')
            with redirect_stderr(io.StringIO()): rc=main([str(a),str(b),'--custom-sid',str(CUSTOM_SID),'--output',str(o)])
            self.assertEqual(rc,2)
    def test_cli_regression(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); a=p/'a'; b=p/'b'; a.write_text(json.dumps(self.a)+'\n'); b.write_text(json.dumps(self.b)+'\n')
            with redirect_stdout(io.StringIO()): rc=main([str(a),str(b),'--custom-sid',str(CUSTOM_SID)])
            self.assertEqual(rc,1)
    def test_cli_missing_file(self):
        with tempfile.TemporaryDirectory() as d:
            with redirect_stderr(io.StringIO()): rc=main([str(Path(d)/'missing'),str(Path(d)/'missing2'),'--custom-sid',str(CUSTOM_SID)])
            self.assertEqual(rc,2)


if __name__ == '__main__':
    unittest.main()
