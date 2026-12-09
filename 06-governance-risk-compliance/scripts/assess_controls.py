"""Offline review of evidence-to-control mappings. Not a compliance certification tool."""
import argparse
import json
import sys
from datetime import date
from pathlib import Path

FRAMEWORKS = {"NIST CSF v1.1", "CIS Controls v8", "ISO/IEC 27001:2022"}
STATES = {"accepted", "pending", "rejected"}

def require(value, message):
    if not value:
        raise ValueError(message)

def nonblank(value):
    return isinstance(value, str) and bool(value.strip())

def day(value):
    require(isinstance(value, str), "date must be YYYY-MM-DD")
    parsed = date.fromisoformat(value)
    require(parsed.isoformat() == value, "date must be YYYY-MM-DD")
    return parsed

def index_rows(rows, kind):
    require(isinstance(rows, list), f"{kind} must be a list")
    result = {}
    for row in rows:
        require(isinstance(row, dict) and nonblank(row.get("id")), f"invalid {kind} ID")
        key = row["id"]
        require(key not in result, f"duplicate {kind} ID: {key}")
        result[key] = row
    return result

def assess(data, as_of):
    require(isinstance(data, dict), "input must be an object")
    today = day(as_of)
    objectives = index_rows(data.get("objectives"), "objective")
    evidence = index_rows(data.get("evidence"), "evidence")
    require(objectives, "no objectives")
    for key, e in evidence.items():
        require(e.get("state") in STATES, f"invalid evidence state: {key}")
        require(nonblank(e.get("description")), f"missing evidence description: {key}")
        observed = day(e.get("observed_on"))
        expires = day(e.get("valid_through"))
        require(observed <= expires, f"invalid evidence date range: {key}")
        require(observed <= today, f"future evidence: {key}")
    rows = []
    for key, obj in sorted(objectives.items()):
        require(nonblank(obj.get("title")), f"missing objective title: {key}")
        refs = obj.get("framework_refs")
        require(isinstance(refs, dict) and set(refs) == FRAMEWORKS and all(nonblank(v) for v in refs.values()), f"missing or invalid framework refs: {key}")
        links = obj.get("links")
        require(isinstance(links, list), f"links must be a list: {key}")
        seen = set(); direct = False; indirect = False; reasons = []
        for link in links:
            require(isinstance(link, dict), f"invalid link: {key}")
            eid = link.get("evidence_id")
            require(isinstance(eid, str) and eid in evidence, f"unknown evidence reference: {eid}")
            require(eid not in seen, f"duplicate evidence link: {key}/{eid}")
            seen.add(eid)
            relation = link.get("relationship")
            require(relation in ("direct", "indirect"), f"invalid relationship: {key}")
            require(nonblank(link.get("rationale")), f"missing mapping rationale: {key}")
            e = evidence[eid]
            if e["state"] != "accepted":
                reasons.append(f"{eid}: {e['state']}")
            elif day(e["valid_through"]) < today:
                reasons.append(f"{eid}: expired")
            elif relation == "direct":
                direct = True; reasons.append(f"{eid}: current direct evidence")
            else:
                indirect = True; reasons.append(f"{eid}: current indirect evidence")
        status = "supported" if direct else "partial" if indirect else "gap"
        rows.append({"id":key,"title":obj["title"],"status":status,"framework_refs":refs,
                     "evidence_notes":reasons or ["no evidence linked"],
                     "next_action": {"supported":"Review scope and operating effectiveness separately", "partial":"Collect direct evidence", "gap":"Obtain current accepted evidence"}[status]})
    counts = {s:sum(r["status"]==s for r in rows) for s in ("supported","partial","gap")}
    return {"as_of":as_of,"objective_count":len(rows),"counts":counts,
            "mapping_reference_count":sum(len(r["framework_refs"]) for r in rows),"objectives":rows,
            "disclaimer":"Evidence support only; not certification, compliance percentage, or an effectiveness opinion."}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("input",type=Path);p.add_argument("--as-of",required=True);p.add_argument("--output",type=Path)
    a=p.parse_args(argv)
    try:
        result=assess(json.loads(a.input.read_text(encoding="utf-8")),a.as_of)
        body=json.dumps(result,indent=2,ensure_ascii=False)+"\n"
        if a.output:
            require(a.input.resolve()!=a.output.resolve(),"output must not overwrite input")
            a.output.write_text(body,encoding="utf-8")
        print(body,end="")
    except (OSError,ValueError,TypeError,KeyError) as exc:
        print(f"Error: {exc}",file=sys.stderr);return 2
    return 0

if __name__=="__main__":
    sys.exit(main())
