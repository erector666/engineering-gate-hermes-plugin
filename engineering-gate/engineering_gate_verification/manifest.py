"""Protected, canonical verification job manifests."""
from dataclasses import dataclass
import hashlib,json,re
from pathlib import Path
try:
    from engineering_gate_core.workflow import canonical_plan_digest
except ImportError:
    from ..engineering_gate_core.workflow import canonical_plan_digest

MAX_REQUIRED_TESTS=32
MAX_TOTAL_TIMEOUT_SECONDS=900
MAX_TOTAL_OUTPUT_CAP_BYTES=64_000_000

def validate_required_tests(tests):
    tests=tuple(tests)
    if not tests or len(tests)>MAX_REQUIRED_TESTS: raise ValueError('invalid required test count')
    ids=[]; timeout=0; output=0
    for t in tests:
        if isinstance(t,dict):
            tid=t.get('test_id'); secs=t.get('timeout_seconds'); cap=t.get('output_cap_bytes')
        else: tid=getattr(t,'test_id',None); secs=getattr(t,'timeout_seconds',None); cap=getattr(t,'output_cap_bytes',None)
        if type(tid)is not str or not tid: raise ValueError('empty required test id')
        ids.append(tid)
        if type(secs)is not int or secs<1: raise ValueError('invalid timeout')
        if type(cap)is not int or cap<1: raise ValueError('invalid output cap')
        timeout+=secs; output+=cap
    if len(set(ids))!=len(ids): raise ValueError('duplicate required test id')
    if timeout>MAX_TOTAL_TIMEOUT_SECONDS: raise ValueError('total verification timeout cap exceeded')
    if output>MAX_TOTAL_OUTPUT_CAP_BYTES: raise ValueError('total verification output cap exceeded')
    return tests

@dataclass(frozen=True)
class RequiredTest:
    test_id:str
    criterion_ids:tuple[str,...]
    argv:tuple[str,...]
    timeout_seconds:int
    output_cap_bytes:int
    test_file_digests:tuple[tuple[str,str],...]=()
    adapter:str="python-unittest"
    required_test_ids:tuple[str,...]=()
    def __post_init__(self):
        if not self.test_id or not self.criterion_ids or not self.argv or any(type(x)is not str or not x for x in self.argv): raise ValueError('invalid required test')
        if type(self.timeout_seconds)is not int or not 1<=self.timeout_seconds<=3600: raise ValueError('invalid timeout')
        if type(self.output_cap_bytes)is not int or not 1<=self.output_cap_bytes<=10_000_000: raise ValueError('invalid output cap')

@dataclass(frozen=True)
class VerificationManifest:
    task_id:str
    plan_revision:int
    plan_digest:str
    snapshot_id:str
    snapshot_tree_digest:str
    acceptance_criteria:tuple[tuple[str,str],...]
    required_tests:tuple[RequiredTest,...]
    bundle_files:tuple[tuple[str,str],...]
    bundle_digest:str
    digest:str
    def __post_init__(self):
        validate_required_tests(self.required_tests)
    def payload(self):
        return {'task_id':self.task_id,'plan_revision':self.plan_revision,'plan_digest':self.plan_digest,'snapshot_id':self.snapshot_id,'snapshot_tree_digest':self.snapshot_tree_digest,'acceptance_criteria':[list(x) for x in self.acceptance_criteria],'required_tests':[{'test_id':t.test_id,'criterion_ids':list(t.criterion_ids),'argv':list(t.argv),'timeout_seconds':t.timeout_seconds,'output_cap_bytes':t.output_cap_bytes,'test_file_digests':[list(x) for x in t.test_file_digests],'adapter':t.adapter,'required_test_ids':list(t.required_test_ids)} for t in self.required_tests],'bundle_files':[list(x) for x in self.bundle_files],'bundle_digest':self.bundle_digest}

def _hash(p): return hashlib.sha256(json.dumps(p,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
def _file_digests(argv,snapshot):
    out=[]; root=Path(snapshot)
    for a in argv:
        p=Path(a)
        if p.is_absolute() or '..' in p.parts: continue
        q=root/p
        if q.is_file(): out.append((p.as_posix(),hashlib.sha256(q.read_bytes()).hexdigest()))
    return tuple(sorted(set(out)))

def build_manifest(state,snapshot,required_tests=None):
    from .snapshot import verify_snapshot
    if state.plan is None or state.plan_digest!=canonical_plan_digest(state.plan): raise ValueError('authoritative state plan digest malformed')
    if type(state.revision)is not int or state.revision<0: raise ValueError('invalid revision')
    sd=verify_snapshot(snapshot); sid=snapshot['snapshot_id'] if isinstance(snapshot,dict) else Path(snapshot).name; sp=snapshot['path'] if isinstance(snapshot,dict) else snapshot
    criteria=tuple((c.criterion_id,c.description) for c in state.plan.acceptance_criteria); known={x[0] for x in criteria}
    if required_tests is None:
        commands=state.plan.verification_commands
        if not commands: raise ValueError('plan has no required verification commands')
        from .adapters import selectors
        try:
            from engineering_gate_platform import current_platform
        except ImportError:
            from ..engineering_gate_platform import current_platform
        from .bundle import resolve_bundle
        required_tests=tuple(RequiredTest('test-'+str(i+1),c.criterion_ids,c.argv,c.timeout_seconds,c.output_cap_bytes,tuple(tuple(x) for x in resolve_bundle(state.plan.workspace_root,c.argv,[o.target for o in state.plan.operations])[0]),'python-unittest',current_platform().unittest_selectors(list(c.argv))) for i,c in enumerate(commands))
    tests=validate_required_tests(required_tests)
    covered=set()
    for t in tests:
        if not set(t.criterion_ids)<=known: raise ValueError('unknown criterion')
        if not t.argv: raise ValueError('missing command')
        covered.update(t.criterion_ids)
        for path,dig in t.test_file_digests:
            if re.fullmatch('[0-9a-f]{64}',dig) is None or hashlib.sha256((Path(sp)/path).read_bytes()).hexdigest()!=dig: raise ValueError('test file digest mismatch')
    if covered!=known: raise ValueError('incomplete criterion coverage')
    from .bundle import resolve_bundle
    workspace=state.plan.workspace_root
    bundle_files=[]
    for t in tests:
        items,_,selectors=resolve_bundle(workspace,t.argv,[o.target for o in state.plan.operations])
        if t.adapter!='python-unittest' or tuple(t.required_test_ids)!=tuple(selectors): raise ValueError('invalid unittest acceptance test')
        bundle_files.extend(items)
    bundle_files=tuple(sorted(set(tuple(x) for x in bundle_files)))
    bundle_digest=_hash([list(x) for x in bundle_files])
    if any(hashlib.sha256((Path(sp)/p).read_bytes()).hexdigest()!=d for p,d in bundle_files): raise ValueError('acceptance bundle digest mismatch')
    base=dict(task_id=str(state.task_id),plan_revision=int(state.revision),plan_digest=str(state.plan_digest),snapshot_id=sid,snapshot_tree_digest=sd,acceptance_criteria=criteria,required_tests=tests,bundle_files=bundle_files,bundle_digest=bundle_digest)
    body={k:v for k,v in base.items()}; body['acceptance_criteria']=[list(x) for x in criteria]; body['required_tests']=[{'test_id':t.test_id,'criterion_ids':list(t.criterion_ids),'argv':list(t.argv),'timeout_seconds':t.timeout_seconds,'output_cap_bytes':t.output_cap_bytes,'test_file_digests':[list(x) for x in t.test_file_digests],'adapter':t.adapter,'required_test_ids':list(t.required_test_ids)} for t in tests]; body['bundle_files']=[list(x) for x in bundle_files]
    return VerificationManifest(**base,digest=_hash(body))
