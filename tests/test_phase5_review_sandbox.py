"""Focused fail-closed checks for sandbox command planning and evidence limits."""
import hashlib, os, time
from pathlib import Path
from types import SimpleNamespace
from engineering_gate_verification.worker import execute_job
from engineering_gate_verification.manifest import build_manifest
from engineering_gate_verification.snapshot import create_snapshot
from engineering_gate_verification.supervisor import validate_observations
from engineering_gate_core.models import AcceptanceCriterion, Plan, PlanRevision, RequesterIdentity, Task, TaskID, TaskState, TaskStateRecord, VerificationCommand
from engineering_gate_core.workflow import canonical_plan_digest


def test_exit_zero_pass_text_without_adapter_identity_is_denied(tmp_path):
    root=tmp_path/'src'; root.mkdir(); (root/'test_check.py').write_text("import unittest\nclass Check(unittest.TestCase):\n def test_ok(self): self.assertTrue(True)\n")
    snap=create_snapshot(root,tmp_path/'snap')
    cmd=VerificationCommand(('/usr/bin/python3','-m','unittest','-v','test_check.Check.test_ok'),('c1',),1,4096)
    plan=Plan('verify',(),(AcceptanceCriterion('c1','works','run check'),),('check',),workspace_root=str(root),verification_commands=(cmd,))
    task=Task(TaskID('x'),'verify',RequesterIdentity('u'))
    state=TaskStateRecord(task,TaskState.APPROVED,PlanRevision(1),(TaskState.INTAKE,TaskState.APPROVED),plan=plan,plan_digest=canonical_plan_digest(plan))
    manifest=build_manifest(state,snap)
    # Supervisor independently rejects an exit-zero report with fabricated prose.
    result={'test_id':'test-1','exit_code':0,'timed_out':False,'output_over_cap':False,'stdout_digest':hashlib.sha256(b'PASS').hexdigest(),'stderr_digest':hashlib.sha256(b'').hexdigest(),'summary':'PASS','skipped':False,'adapter_evidence':{'adapter':'python-unittest','observed_test_ids':[],'failures':0,'skips':0,'errors':0,'passed':False}}
    observed={'task_id':manifest.task_id,'manifest_digest':manifest.digest,'snapshot_tree_digest':manifest.snapshot_tree_digest,'results':[result]}
    assert not validate_observations(manifest,snap['path'],observed).accepted
