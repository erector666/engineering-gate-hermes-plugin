#!/usr/bin/env python3
"""Create disposable synthetic dashboard data and a hashed demo operator token."""
import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "engineering-gate"))
from engineering_gate_oversight.contract import CONTRACT_VERSION
from engineering_gate_oversight_service import VIEWS
from engineering_gate_oversight_service.indexer import atomic_write


def main():
    p = argparse.ArgumentParser(); p.add_argument("--state-dir", required=True); p.add_argument("--operator-registry", required=True); p.add_argument("--token", default="demo-read-only-token"); a = p.parse_args()
    now = time.time(); stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)); tasks = ["demo-104", "demo-105"]
    data = {
      "lifecycle": [{"task_id":tasks[0],"objective":"Prepare the regional release evidence package","state":"verification","revision":4,"plan_digest":"a"*64,"history":["created","planned","approved","executing","verification"]},{"task_id":tasks[1],"objective":"Investigate a rejected compatibility check","state":"blocked","revision":2,"history":["created","planned","blocked"]}],
      "approvals": [{"kind":"receipt","task_id":tasks[0],"request_id":"req-77","revision":3,"decision":"approve","status":"consumed","issued_at":stamp,"approver_id":"uid:1002;gid:1002"},{"kind":"waiver","task_id":tasks[1],"request_id":"req-81","decision":"waive","status":"waived","risk_level":"medium","issued_at":stamp}],
      "reviewer_decisions": [{"review_id":"rev-31","task_id":tasks[0],"milestone":"release-readiness","reviewer_id":"reviewer-a","verdict":"verified","classification":"verified","signed_evidence_status":"verified","findings":[],"reviewed_at":stamp},{"review_id":"rev-32","task_id":tasks[1],"milestone":"compatibility","reviewer_id":"reviewer-b","verdict":"rejected","classification":"deterministic","signed_evidence_status":"deterministic","findings":[{"severity":"high","code":"ABI_MISMATCH","message":"Public interface differs from the frozen baseline"}],"reviewed_at":stamp}],
      "execution_evidence": [{"entry_kind":"permit","task_id":tasks[0],"target":"release/manifest.json","permit_id":"permit-41","permit_status":"consumed","created_at":stamp},{"entry_kind":"execution_audit","task_id":tasks[0],"target":"release/manifest.json","outcome":"success","completed_at":stamp},{"entry_kind":"execution_audit","task_id":tasks[1],"target":"checks/compatibility","outcome":"rejected","error_class":"PolicyDenied","completed_at":stamp}],
      "verification_results": [{"task_id":tasks[0],"test_id":"unit-suite","accepted":True,"exit_code":0,"output_summary":"184 checks passed","output_cap":False},{"task_id":tasks[1],"test_id":"compatibility-suite","accepted":False,"exit_code":2,"reason":"Interface mismatch","output_cap":True}],
      "budgets": [{"task_id":tasks[0],"status":"active","budget":{"tokens":120000,"cost":4.0},"usage":{"tokens":72400,"cost":2.16,"model_calls":18},"reservations":{"reserved":{"count":1,"tokens":8000}},"overruns":0},{"task_id":tasks[1],"status":"suspended","budget":{"tokens":50000,"cost":1.5},"usage":{"tokens":52200,"cost":1.62,"model_calls":13},"reservations":{"released":{"count":2,"tokens":0}},"overruns":1}],
      "blocked_operations": [{"event_id":"evt-9","event_type":"DENIED","reason_code":"review_not_accepted","task_id":tasks[1],"at":stamp,"outcome":"denied","coverage":"persisted"}],
      "audit_search": [{"event_id":"evt-7","event_type":"approval_consumed","task_id":tasks[0],"actor_id":"uid:1002","at":stamp,"outcome":"consumed"},{"event_id":"evt-9","event_type":"DENIED","task_id":tasks[1],"actor_id":"builder-1","at":stamp,"outcome":"denied"}]
    }
    model={"contract_version":CONTRACT_VERSION,"indexed_at":now,"stale_after":30,"authority_health":"available","last_index_error":None,"views":{}}
    for view in VIEWS:
        items=data[view]; model["views"][view]={"items":items,"item_count":len(items),"as_of":stamp,"indexed_at":now,"availability":"available","source_contract_version":CONTRACT_VERSION,"source_consistency":"synthetic demo projection; not authoritative","digest":hashlib.sha256(json.dumps(items,sort_keys=True).encode()).hexdigest(),"error":None,"last_good_as_of":stamp}
    # Demonstrate an explicit unavailable view with last-good evidence retained.
    model["views"]["verification_results"].update(availability="unavailable",error="synthetic demo: authority view unavailable",last_good_as_of=stamp)
    atomic_write(Path(a.state_dir)/"read-model.json",model)
    registry={"operators":[{"operator_id":"demo-operator","token_sha256":hashlib.sha256(a.token.encode()).hexdigest(),"task_scopes":["demo-*"]}]}
    atomic_write(a.operator_registry,registry)
    print(f"Synthetic demo data created in {a.state_dir}; operator=demo-operator; token={a.token}")

if __name__ == "__main__": main()
