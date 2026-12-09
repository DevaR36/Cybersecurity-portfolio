import copy,json,subprocess,sys,tempfile,unittest
from pathlib import Path
from scripts.score_risks import assess,severity,score_pair
ROOT=Path(__file__).resolve().parents[1]; FIXTURE=ROOT/'sample-data/ecommerce.synthetic.json'
class TestRisks(unittest.TestCase):
    def setUp(self):self.data=json.loads(FIXTURE.read_text())
    def run_data(self):return assess(self.data)
    def test_distribution(self):self.assertEqual(self.run_data()['severity_counts'],{'Critical':3,'High':2,'Medium':5,'Low':1})
    def test_assets(self):self.assertEqual(self.run_data()['asset_count'],6)
    def test_mitigations(self):self.assertEqual(self.run_data()['mitigation_count'],15)
    def test_no_verified(self):self.assertEqual(self.run_data()['verified_mitigation_count'],0)
    def test_boundaries(self):self.assertEqual([severity(x) for x in [1,4,5,9,10,14,15,25]],['Low','Low','Medium','Medium','High','High','Critical','Critical'])
    def test_score_invalid(self):self.assertRaises(ValueError,severity,26)
    def test_score_bool(self):self.assertRaises(ValueError,score_pair,{'likelihood':True,'impact':3})
    def test_score_float(self):self.assertRaises(ValueError,score_pair,{'likelihood':2.0,'impact':3})
    def test_score_zero(self):self.data['risks'][0]['inherent']['likelihood']=0;self.assertRaises(ValueError,self.run_data)
    def test_score_too_high(self):self.data['risks'][0]['inherent']['impact']=6;self.assertRaises(ValueError,self.run_data)
    def test_matrix_total(self):self.assertEqual(sum(map(sum,self.run_data()['matrix_likelihood_rows_impact_columns'])),11)
    def test_matrix_critical_cell(self):self.assertEqual(self.run_data()['matrix_likelihood_rows_impact_columns'][2][4],3)
    def test_order(self):scores=[r['score'] for r in self.run_data()['risks']];self.assertEqual(scores,sorted(scores,reverse=True))
    def test_target_not_residual(self):self.assertTrue(all(r['verified_residual_risk'] is None for r in self.run_data()['risks']))
    def test_target_score(self):self.assertEqual(self.run_data()['risks'][0]['projected_target']['score'],10)
    def test_target_higher(self):self.data['risks'][0]['target']['likelihood']=4;self.assertRaises(ValueError,self.run_data)
    def test_target_no_plan(self):self.data['risks'][0]['mitigations']=[];self.assertRaises(ValueError,self.run_data)
    def test_target_no_assumption(self):self.data['risks'][0]['target']['assumption']='';self.assertRaises(ValueError,self.run_data)
    def test_missing_asset(self):self.data['risks'][0]['asset_id']='Z';self.assertRaises(ValueError,self.run_data)
    def test_bad_stride(self):self.data['risks'][0]['stride']='Other';self.assertRaises(ValueError,self.run_data)
    def test_bad_attack(self):self.data['risks'][0]['attack']='T99';self.assertRaises(ValueError,self.run_data)
    def test_bad_scope(self):self.data['risks'][0]['evidence_scope']='confirmed';self.assertRaises(ValueError,self.run_data)
    def test_duplicate_risk(self):self.data['risks'].append(copy.deepcopy(self.data['risks'][0]));self.assertRaises(ValueError,self.run_data)
    def test_duplicate_asset(self):self.data['assets'].append(copy.deepcopy(self.data['assets'][0]));self.assertRaises(ValueError,self.run_data)
    def test_duplicate_mitigation(self):self.data['risks'][1]['mitigations'][0]['id']=self.data['risks'][0]['mitigations'][0]['id'];self.assertRaises(ValueError,self.run_data)
    def test_verified_no_evidence(self):self.data['risks'][0]['mitigations'][0]['state']='verified';self.assertRaises(ValueError,self.run_data)
    def test_verified_with_evidence(self):self.data['risks'][0]['mitigations'][0].update(state='verified',evidence_ref='fictional-review-01');self.assertEqual(self.run_data()['verified_mitigation_count'],1)
    def test_treatment_gap(self):self.data['risks'][0]['mitigations']=[];self.data['risks'][0].pop('target');self.assertEqual(self.run_data()['treatment_gaps'],['R01'])
    def test_cli(self):
        r=subprocess.run([sys.executable,str(ROOT/'scripts/score_risks.py'),str(FIXTURE)],capture_output=True,text=True);self.assertEqual(r.returncode,0);self.assertEqual(json.loads(r.stdout)['risk_count'],11)
    def test_bad_json(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'bad.json';p.write_text('{');r=subprocess.run([sys.executable,str(ROOT/'scripts/score_risks.py'),str(p)],capture_output=True,text=True);self.assertEqual(r.returncode,2)
    def test_cli_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'data.json';p.write_text(FIXTURE.read_text());r=subprocess.run([sys.executable,str(ROOT/'scripts/score_risks.py'),str(p),'--output',str(p)],capture_output=True,text=True);self.assertEqual(r.returncode,2);self.assertEqual(p.read_text(),FIXTURE.read_text())
if __name__=='__main__':unittest.main()
