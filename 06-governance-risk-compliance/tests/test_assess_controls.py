import copy, json, subprocess, sys, tempfile, unittest
from pathlib import Path
from scripts.assess_controls import assess
ROOT=Path(__file__).resolve().parents[1]
FIXTURE=ROOT/'sample-data/controls.synthetic.json'
class TestControls(unittest.TestCase):
    def setUp(self): self.data=json.loads(FIXTURE.read_text()); self.when='2026-12-08'
    def run_data(self): return assess(self.data,self.when)
    def row(self,key): return next(r for r in self.run_data()['objectives'] if r['id']==key)
    def test_counts(self): self.assertEqual(self.run_data()['counts'],{'supported':3,'partial':2,'gap':2})
    def test_mapping_count(self): self.assertEqual(self.run_data()['mapping_reference_count'],21)
    def test_direct(self): self.assertEqual(self.row('AUTH')['status'],'supported')
    def test_indirect(self): self.assertEqual(self.row('NET')['status'],'partial')
    def test_pending(self): self.assertEqual(self.row('CONF')['status'],'gap')
    def test_expired(self): self.assertIn('expired',self.row('IR')['evidence_notes'][0])
    def test_expiry_inclusive(self): self.when='2026-12-01'; self.assertEqual(self.row('IR')['status'],'supported')
    def test_rejected(self): self.data['evidence'][0]['state']='rejected'; self.assertEqual(self.row('AUTH')['status'],'gap')
    def test_no_links(self): self.data['objectives'][0]['links']=[]; self.assertEqual(self.row('AUTH')['status'],'gap')
    def test_duplicate_objective(self): self.data['objectives'].append(copy.deepcopy(self.data['objectives'][0])); self.assertRaises(ValueError,self.run_data)
    def test_duplicate_evidence(self): self.data['evidence'].append(copy.deepcopy(self.data['evidence'][0])); self.assertRaises(ValueError,self.run_data)
    def test_duplicate_link(self): self.data['objectives'][0]['links']*=2; self.assertRaises(ValueError,self.run_data)
    def test_unknown_evidence(self): self.data['objectives'][0]['links'][0]['evidence_id']='absent'; self.assertRaises(ValueError,self.run_data)
    def test_bad_relation(self): self.data['objectives'][0]['links'][0]['relationship']='maybe'; self.assertRaises(ValueError,self.run_data)
    def test_blank_rationale(self): self.data['objectives'][0]['links'][0]['rationale']=' '; self.assertRaises(ValueError,self.run_data)
    def test_missing_framework(self): self.data['objectives'][0]['framework_refs'].pop('CIS Controls v8'); self.assertRaises(ValueError,self.run_data)
    def test_bad_state(self): self.data['evidence'][0]['state']='compliant'; self.assertRaises(ValueError,self.run_data)
    def test_future_evidence(self): self.data['evidence'][0]['observed_on']='2026-12-09'; self.assertRaises(ValueError,self.run_data)
    def test_reversed_dates(self): self.data['evidence'][0]['valid_through']='2026-11-14'; self.assertRaises(ValueError,self.run_data)
    def test_invalid_date(self): self.when='2026-02-30'; self.assertRaises(ValueError,self.run_data)
    def test_empty_objectives(self): self.data['objectives']=[]; self.assertRaises(ValueError,self.run_data)
    def test_direct_over_indirect(self): self.data['objectives'][3]['links'].append({'evidence_id':'E-01','relationship':'direct','rationale':'Fictional direct example'}); self.assertEqual(self.row('NET')['status'],'supported')
    def test_no_compliance_claim(self): self.assertIn('not certification',self.run_data()['disclaimer'])
    def test_cli(self):
        r=subprocess.run([sys.executable,str(ROOT/'scripts/assess_controls.py'),str(FIXTURE),'--as-of',self.when],capture_output=True,text=True); self.assertEqual(r.returncode,0); self.assertEqual(json.loads(r.stdout)['objective_count'],7)
    def test_cli_bad_json(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'bad.json'; p.write_text('{'); r=subprocess.run([sys.executable,str(ROOT/'scripts/assess_controls.py'),str(p),'--as-of',self.when],capture_output=True,text=True); self.assertEqual(r.returncode,2)
    def test_cli_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data.json'; p.write_text(FIXTURE.read_text()); r=subprocess.run([sys.executable,str(ROOT/'scripts/assess_controls.py'),str(p),'--as-of',self.when,'--output',str(p)],capture_output=True,text=True); self.assertEqual(r.returncode,2); self.assertEqual(p.read_text(),FIXTURE.read_text())
if __name__=='__main__': unittest.main()
