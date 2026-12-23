"""Phase 6 semantic reviews wrapped around the real Phase 4 OS lifecycle."""
import base64, json, os, pwd, shutil, socket, subprocess, sys, tempfile, threading, time
from pathlib import Path
import pytest
ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(Path.cwd()/'engineering-gate'))
from engineering_gate_daemon.paths import DaemonPaths
from engineering_gate_daemon.provision import provision, provision_protected_workspace, provision_worker_identity, provision_verifier_identity
from engineering_gate_daemon.ipc import request
from engineering_gate_core.signed_authorization import ReviewerPublicKey
from engineering_gate_core.state_store import StateStore
from engineering_gate_core.governance_policy import ReviewMilestonePolicy
from engineering_gate_core.workflow import Event
from engineering_gate_core.models import Evidence, EvidenceProvenance
from engineering_gate_core.review_provider import ReviewerProviderIdentity
from reviewer_service.milestone_service import MilestoneReviewService, ModelBackend, serve_milestone_reviews
SERVICE=pwd.getpwnam('engineering-gate'); NOBODY=pwd.getpwnam('nobody'); PYTHON='/usr/bin/python3' if Path('/usr/bin/python3').exists() else sys.executable

def drop(uid,gid,groups=()):
 def run(): os.setgroups(list(groups)); os.setgid(gid); os.setuid(uid)
 return run

def child(env,uid,gid,op,payload,paths,groups=()):
 code="import json,sys; from engineering_gate_daemon.ipc import request; print(json.dumps(request(sys.argv[1],operation=sys.argv[2],payload=json.loads(sys.argv[3]),request_id='phase6-child')))"
 p=subprocess.run([PYTHON,'-c',code,str(paths.socket),op,json.dumps(payload)],env=env,preexec_fn=drop(uid,gid,groups),capture_output=True,text=True,timeout=20)
 assert p.returncode==0,p.stderr
 return json.loads(p.stdout)

class RealBackend(ModelBackend):
 def review(self,request,inspector):
  assert inspector.list('.')
  assert inspector.read('tests/test_acceptance.py',0,4096)
  if request.milestone=='plan_review': return {'verdict':'approve','findings':[]}
  return {'verdict':'pass','findings':[]}

@pytest.mark.skipif(os.geteuid()!=0,reason='real OS boundary test requires root')
def test_real_daemon_review_approval_execution_verification_handoff():
 provision_worker_identity(); provision_verifier_identity()
 worker=pwd.getpwnam('engineering-gate-worker'); verifier=pwd.getpwnam('engineering-gate-verifier')
 root=Path(tempfile.mkdtemp(prefix='eg-phase6-')); os.chmod(root,0o755)
 workspace=root/'workspace'; (workspace/'secrets').mkdir(parents=True); (workspace/'tests').mkdir(); (workspace/'secrets/out.txt').write_text('old')
 (workspace/'tests/__init__.py').write_text('')
 (workspace/'tests/test_acceptance.py').write_text("import unittest\nfrom pathlib import Path\nclass Acceptance(unittest.TestCase):\n def test_output(self): self.assertEqual(Path('secrets/out.txt').read_text(),'approved phase6')\n")
 paths=DaemonPaths(root/'data'); provision(paths,approver_uids=[0],builder_uids=[NOBODY.pw_uid],policy_version='phase6',required_for=None)
 provision_protected_workspace(workspace,builder_uid=NOBODY.pw_uid)
 reviewer_key=__import__('cryptography.hazmat.primitives.asymmetric.ed25519',fromlist=['Ed25519PrivateKey']).Ed25519PrivateKey.generate()
 from cryptography.hazmat.primitives import serialization
 public=reviewer_key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
 identity=ReviewerProviderIdentity('phase6-key','independent-reviewer','test-backend')
 seedkey=f"from engineering_gate_core.state_store import StateStore; from engineering_gate_core.signed_authorization import ReviewerPublicKey; StateStore({str(paths.state)!r})._register_reviewer_key(ReviewerPublicKey('phase6-key','independent-reviewer','test-backend',bytes.fromhex('{public.hex()}')))"
 reviewer_socket=root/'review.sock'; stop=threading.Event(); server=threading.Thread(target=serve_milestone_reviews,args=(str(reviewer_socket),MilestoneReviewService(identity=identity,private_key=reviewer_key,backend=RealBackend())),kwargs={'authorized_daemon_uid':SERVICE.pw_uid,'socket_gid':SERVICE.pw_gid,'stop_event':stop},daemon=True); server.start()
 for _ in range(200):
  if reviewer_socket.exists(): break
  time.sleep(.01)
 cfg={'version':1,'socket':str(reviewer_socket),'expected_uid':os.geteuid(),'key_id':identity.key_id,'reviewer_id':identity.reviewer_id,'reviewer_provider':identity.reviewer_provider,'timeout_seconds':10}
 paths.reviewer_config.write_text(json.dumps(cfg)); os.chown(paths.reviewer_config,SERVICE.pw_uid,SERVICE.pw_gid); os.chmod(paths.reviewer_config,0o600)
 repo=root/'repo'; shutil.copytree(ROOT/'engineering-gate',repo/'engineering-gate'); env=dict(os.environ,PYTHONPATH=str(repo/'engineering-gate'))
 p=subprocess.run([PYTHON,'-c',seedkey],env=env,preexec_fn=drop(SERVICE.pw_uid,SERVICE.pw_gid),capture_output=True,text=True); assert p.returncode==0,p.stderr
 procs=[]
 try:
  procs.append(subprocess.Popen([PYTHON,'-m','engineering_gate_worker.execution_worker','--socket',str(paths.worker_socket),'--public-key',str(paths.worker_socket_dir/'daemon-authorization.pub'),'--workspace',str(workspace),'--daemon-uid',str(SERVICE.pw_uid)],env=env,preexec_fn=drop(worker.pw_uid,worker.pw_gid),stdout=subprocess.PIPE,stderr=subprocess.PIPE))
  for _ in range(200):
   if paths.worker_socket.exists(): break
   time.sleep(.025)
  assert paths.worker_socket.exists()
  procs.append(subprocess.Popen([PYTHON,'-m','engineering_gate_verification.cli','--socket',str(paths.verifier_socket),'--supervisor-uid',str(SERVICE.pw_uid)],env=env,preexec_fn=drop(verifier.pw_uid,verifier.pw_gid),stdout=subprocess.PIPE,stderr=subprocess.PIPE))
  for _ in range(200):
   if paths.verifier_socket.exists(): break
   time.sleep(.025)
  assert paths.verifier_socket.exists()
  procs.append(subprocess.Popen([PYTHON,'-m','engineering_gate_daemon.cli','run','--data-dir',str(paths.data_dir)],env=env,preexec_fn=drop(SERVICE.pw_uid,SERVICE.pw_gid),stdout=subprocess.PIPE,stderr=subprocess.PIPE))
  for _ in range(800):
   if paths.runtime_json.exists(): break
   if procs[-1].poll() is not None: break
   time.sleep(.025)
  assert paths.runtime_json.exists(),procs[-1].stderr.read().decode()
  script=f'''from engineering_gate_core.models import *
from engineering_gate_core.workflow import *
from engineering_gate_core.workflow import capture_workspace_identity
from engineering_gate_core.state_store import StateStore
s=StateStore({str(paths.state)!r}); t=new_task('phase6-task','write secrets/out.txt',RequesterIdentity('builder')); s.create(t)
s.transition(t.task_id,Event.INSPECTION_RECORDED,InspectionEvidenceRef('inspect','ok'))
s.transition(t.task_id,Event.ANALYSIS_RECORDED,Evidence('analysis','ok'))
p=Plan('write secrets/out.txt',(NormalizedOperation(OperationKind.WRITE,'secrets/out.txt','write approved phase6'),),(AcceptanceCriterion('out','output written','read output'),),('verify',),workspace_root={str(workspace)!r},workspace_identity=capture_workspace_identity({str(workspace)!r}),verification_commands=(VerificationCommand(('/usr/bin/python3','-m','unittest','-v','tests.test_acceptance.Acceptance.test_output'),('out',),20,8192),))
s.transition(t.task_id,Event.PLAN_RECORDED,p); s.transition(t.task_id,Event.BLAST_RADIUS_RECORDED,Evidence('blast','one secret file',provenance=EvidenceProvenance.GATE_OBSERVED))
'''
  p=subprocess.run([PYTHON,'-c',script],env=env,preexec_fn=drop(SERVICE.pw_uid,SERVICE.pw_gid),capture_output=True,text=True); assert p.returncode==0,p.stderr
  read_state=f"import json; from engineering_gate_core.state_store import StateStore; t=StateStore({str(paths.state)!r}).load('phase6-task'); print(json.dumps([int(t.revision),str(t.plan_digest),t.state.value,t.approval_request is not None,t.permit is not None,t.handoff is not None]))"
  def state():
   q=subprocess.run([PYTHON,'-c',read_state],env=env,preexec_fn=drop(SERVICE.pw_uid,SERVICE.pw_gid),capture_output=True,text=True); assert q.returncode==0,q.stderr; v=json.loads(q.stdout); return {'revision':v[0],'digest':v[1],'state':v[2],'approval':v[3],'permit':v[4],'handoff':v[5]}
  st=state(); bind={'task_id':'phase6-task','plan_revision':st['revision'],'plan_digest':st['digest']}
  reviewed=child(env,NOBODY.pw_uid,NOBODY.pw_gid,'review.plan',bind,paths,[SERVICE.pw_gid]); assert reviewed['ok'] and reviewed['data']['state']=='awaiting_approval',reviewed
  st=state(); assert not st['approval'] and not st['permit'] and st['state']=='awaiting_approval'
  req=child(env,NOBODY.pw_uid,NOBODY.pw_gid,'approval.request',bind,paths,[SERVICE.pw_gid]); assert req['ok'],req
  binding={**bind,'approval_request_id':req['data']['request_id']}
  dec=child(env,0,0,'approval.decide',{**binding,'decision':'approve'},paths); assert dec['ok'],dec
  consumed=child(env,NOBODY.pw_uid,NOBODY.pw_gid,'approval.consume',{**binding,'receipt_id':dec['data']['receipt_id']},paths,[SERVICE.pw_gid]); assert consumed['ok'],consumed
  frozen=child(env,NOBODY.pw_uid,NOBODY.pw_gid,'verification.freeze',bind,paths,[SERVICE.pw_gid]); assert frozen['ok'],frozen
  applied=child(env,NOBODY.pw_uid,NOBODY.pw_gid,'execution.apply',{**binding,'operation_kind':'write','target':'secrets/out.txt','content':'approved phase6'},paths,[SERVICE.pw_gid]); assert applied['ok'],applied
  assert (workspace/'secrets/out.txt').read_text()=='approved phase6'
  verified=child(env,NOBODY.pw_uid,NOBODY.pw_gid,'verification.run',bind,paths,[SERVICE.pw_gid]); assert verified['ok'] and verified['data']['accepted'],verified
  st=state(); assert st['state']=='verifying'
  result=child(env,NOBODY.pw_uid,NOBODY.pw_gid,'review.result',bind,paths,[SERVICE.pw_gid]); assert result['ok'] and result['data']['state']=='handoff',result
  st=state(); assert st['state']=='handoff' and not st['handoff']
  rows=__import__('sqlite3').connect(f"file:{paths.reviews}?mode=ro",uri=True).execute('select cache_key,payload_digest,record_json from review_evidence').fetchall(); assert len(rows)==2
 finally:
  for proc in procs:
   if proc.poll() is None: proc.terminate(); proc.wait(timeout=5)
  stop.set(); server.join(timeout=2); shutil.rmtree(root,ignore_errors=True)
