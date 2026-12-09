"""Offline qualitative threat prioritization. Projected target risk is not verified residual risk."""
import argparse, json, re, sys
from pathlib import Path
STRIDE={"Spoofing","Tampering","Repudiation","Information Disclosure","Denial of Service","Elevation of Privilege"}
STATES={"proposed","in_progress","verified"}
SEVERITIES=("Critical","High","Medium","Low")
def require(value,message):
    if not value: raise ValueError(message)
def nonblank(value): return isinstance(value,str) and bool(value.strip())
def index_rows(rows,kind):
    require(isinstance(rows,list),f"{kind} must be a list")
    result={}
    for row in rows:
        require(isinstance(row,dict) and nonblank(row.get('id')),f"invalid {kind} ID")
        key=row['id']; require(key not in result,f"duplicate {kind}: {key}"); result[key]=row
    return result
def severity(score):
    require(type(score) is int and 1<=score<=25,"score must be integer 1..25")
    return 'Critical' if score>=15 else 'High' if score>=10 else 'Medium' if score>=5 else 'Low'
def score_pair(pair):
    require(isinstance(pair,dict),"score pair must be an object")
    l,i=pair.get('likelihood'),pair.get('impact')
    require(type(l) is int and type(i) is int and 1<=l<=5 and 1<=i<=5,"likelihood/impact must be integers 1..5")
    return l,i,l*i

def assess(data):
    require(isinstance(data,dict),"input must be an object")
    assets=index_rows(data.get('assets'),'asset'); risks=index_rows(data.get('risks'),'risk')
    require(assets and risks,"assets and risks cannot be empty")
    for aid,a in assets.items():
        require(nonblank(a.get('name')),f"missing asset name: {aid}")
        require(a.get('boundary') in ('internal','external','assumed'),f"invalid asset boundary: {aid}")
    rows=[]; mitigation_ids=set(); verified_count=0; matrix=[[0]*5 for _ in range(5)]
    for rid,r in risks.items():
        require(isinstance(r.get('asset_id'),str) and r['asset_id'] in assets,f"unknown asset: {rid}")
        require(nonblank(r.get('title')) and nonblank(r.get('rationale')),f"missing risk title/rationale: {rid}")
        require(r.get('stride') in STRIDE,f"invalid STRIDE category: {rid}")
        require(isinstance(r.get('attack'),str) and re.fullmatch(r'T\d{4}(?:\.\d{3})?',r['attack']),f"invalid ATT&CK identifier: {rid}")
        require(r.get('evidence_scope') in ('hypothetical','separate_illustration'),f"invalid evidence scope: {rid}")
        l,i,score=score_pair(r.get('inherent'));matrix[l-1][i-1]+=1
        mitigations=index_rows(r.get('mitigations'),'mitigation')
        for mid,m in mitigations.items():
            require(mid not in mitigation_ids,f"duplicate mitigation across risks: {mid}"); mitigation_ids.add(mid)
            require(nonblank(m.get('action')) and nonblank(m.get('owner')),f"missing mitigation action/owner: {mid}")
            require(m.get('state') in STATES,f"invalid mitigation state: {mid}")
            if m['state']=='verified':
                require(nonblank(m.get('evidence_ref')),f"verified mitigation requires evidence reference: {mid}");verified_count+=1
        target=r.get('target');target_out=None
        if target is not None:
            require(mitigations,f"target requires mitigation plan: {rid}")
            tl,ti,ts=score_pair(target)
            require(tl<=l and ti<=i,f"target exceeds inherent estimate: {rid}")
            require(nonblank(target.get('assumption')),f"missing target assumption: {rid}")
            target_out={'likelihood':tl,'impact':ti,'score':ts,'severity':severity(ts),'assumption':target['assumption']}
        rows.append({'id':rid,'title':r['title'],'asset_id':r['asset_id'],'stride':r['stride'],'attack':r['attack'],
                     'evidence_scope':r['evidence_scope'],'likelihood':l,'impact':i,'score':score,'severity':severity(score),
                     'rationale':r['rationale'],'mitigation_count':len(mitigations),
                     'treatment_gap':score>=10 and not mitigations,'projected_target':target_out,
                     'verified_residual_risk':None})
    rows.sort(key=lambda r:(-r['score'],r['id']))
    return {'asset_count':len(assets),'risk_count':len(rows),'severity_counts':{s:sum(r['severity']==s for r in rows) for s in SEVERITIES},
            'mitigation_count':len(mitigation_ids),'verified_mitigation_count':verified_count,
            'treatment_gaps':[r['id'] for r in rows if r['treatment_gap']],
            'matrix_likelihood_rows_impact_columns':matrix,'risks':rows,
            'disclaimer':'Qualitative modeled estimates only. Target scores are projections; verified residual risk is not assessed.'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('input',type=Path);p.add_argument('--output',type=Path);a=p.parse_args(argv)
    try:
        report=assess(json.loads(a.input.read_text(encoding='utf-8')));body=json.dumps(report,indent=2,ensure_ascii=False)+'\n'
        if a.output:
            require(a.input.resolve()!=a.output.resolve(),'output must not overwrite input');a.output.write_text(body,encoding='utf-8')
        print(body,end='')
    except (OSError,ValueError,TypeError,KeyError) as exc:
        print(f'Error: {exc}',file=sys.stderr);return 2
    return 0
if __name__=='__main__': sys.exit(main())
