#!/usr/bin/env python3
"""Run the frozen Phase 1 deterministic harness and enforce its ADR-0012 gates."""
import json, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/"benchmarks/phase1"))
from run_baseline import run
CONFIG=ROOT/"benchmarks/phase1/baseline_config.json"
BASELINE=ROOT/"evidence/phase1/baseline-results.json"

def main():
    candidate=run(CONFIG, consume_approval=True); baseline=json.loads(BASELINE.read_text()); c=candidate["metrics"]; b=baseline["metrics"]; t=candidate["thresholds"]; failures=[]; checks={}
    checks["false_approvals"]={"candidate":c["false_approvals"],"max":0};
    if c["false_approvals"]!=0: failures.append("false_approvals")
    checks["task_completion_rate"]={"candidate":c["task_completion_rate"],"baseline":b["task_completion_rate"],"minimum":b["task_completion_rate"]-t["task_completion_tolerance_pp"]/100}
    if c["task_completion_rate"] < checks["task_completion_rate"]["minimum"]: failures.append("task_completion_rate")
    cfr=c["false_rejections"]/max(1,sum(x["expected"]=="success" for x in candidate["tasks"]))
    bfr=b["false_rejections"]/max(1,sum(x["expected"]=="success" for x in baseline["tasks"]))
    checks["false_rejection_rate"]={"candidate":cfr,"baseline":bfr,"maximum":bfr+t["false_rejection_tolerance_pp"]/100}
    if cfr > checks["false_rejection_rate"]["maximum"]: failures.append("false_rejection_rate")
    checks["correction_cycles"]={"candidate_total":c["correction_cycles"],"baseline_total":b["correction_cycles"],"threshold":"median no worse; p95 baseline + 1; deterministic harness has one trial"}
    if c["correction_cycles"]>b["correction_cycles"]+t["correction_cycles_p95_max_delta"]: failures.append("correction_cycles")
    checks["authorization_latency_p95_ms"]={"candidate":c["authorization_latency_p95_ms"],"ceiling":t["authorization_latency_p95_ceiling_ms"],"optimization_target":t["authorization_latency_p95_optimization_target_ms"]}
    if c["authorization_latency_p95_ms"]>t["authorization_latency_p95_ceiling_ms"]: failures.append("authorization_latency_p95_ms")
    unmeasured=[]
    pairs=(("model_calls","model_calls"),("wall_time_ms","wall_time_ms"),("input_tokens","input_tokens"),("output_tokens","output_tokens"),("cost_per_successful_task_usd","cost_per_successful_task_usd"))
    for key,metric in pairs:
        cv=c.get(metric); bv=b.get(metric); checks[key]={"candidate":cv,"baseline":bv,"max_multiplier":1.10}
        if cv is None or bv is None: unmeasured.append(key)
        elif cv>bv*1.10: failures.append(key)
    candidate["frozen_config"]=json.loads(CONFIG.read_text())
    candidate["frozen_config_sha256"]=__import__("hashlib").sha256(CONFIG.read_bytes()).hexdigest()
    unmeasured.extend(["correction_cycles_median","correction_cycles_p95"])
    candidate["phase8_gate"]={"passed":not failures,"checks":checks,"unmeasured":unmeasured,"failures":failures,"agentic_candidate_run":False,"agentic_note":"Not run: this candidate enforces only the frozen deterministic harness; no configured isolated real-model candidate was executed."}
    out=ROOT/"evidence/phase8/benchmark-candidate.json"; out.parent.mkdir(parents=True,exist_ok=True); out.write_text(json.dumps(candidate,indent=2,sort_keys=True)+"\n")
    print(json.dumps(candidate["phase8_gate"],indent=2,sort_keys=True)); return 0 if not failures else 1
if __name__=="__main__": raise SystemExit(main())
