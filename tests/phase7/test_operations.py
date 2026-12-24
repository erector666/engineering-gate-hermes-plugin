import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from engineering_gate_core.governance_policy import RiskLevel
from engineering_gate_core.operations_policy import (OperationalPolicy, TaskBudget, canonical_fingerprint,
    plan_review_failure_fingerprint, verify_model_attestation, ATTESTATION_DOMAIN)
from engineering_gate_daemon.operations_store import OperationsStore

class OperationsTests(unittest.TestCase):
    def test_operations_backup_companion_invalidates_restored_authority(self):
        import sqlite3
        from engineering_gate_daemon.backup import backup_state,restore_state
        from engineering_gate_daemon.paths import DaemonPaths
        from engineering_gate_daemon.state import open_state
        from engineering_gate_core.models import RequesterIdentity
        from engineering_gate_core.workflow import new_task
        with tempfile.TemporaryDirectory() as d:
            paths=DaemonPaths(Path(d)/'data'); paths.data_dir.mkdir(mode=0o700)
            store,_=open_state(paths); store.create(new_task('t','objective',RequesterIdentity('u')))
            ops=OperationsStore(paths.operations); ops.ensure_task('t',1,'a'*64,RiskLevel.LOW,TaskBudget()); ops.request_cancel('t','user','stop')
            backup=backup_state(paths); companion=backup.with_suffix(backup.suffix+'.operations.sqlite3')
            self.assertTrue(companion.exists()); ops.db.close(); paths.operations.unlink()
            result=restore_state(paths,backup); self.assertTrue(result['restored_operations_store'])
            restored=OperationsStore(paths.operations); state=restored.state('t')
            self.assertEqual(state['status'],'suspended'); self.assertTrue(state['cancelled']); self.assertFalse(state['escalation_verified'])
            self.assertEqual(restored.telemetry('t')[-1]['event'],'restore_invalidated')
            with self.assertRaises(PermissionError): restored.check_or_deny('t','review.plan')
    def test_signed_usage_report_classification_binding_and_tamper(self):
        from engineering_gate_core.usage_evidence import DOMAIN_PREFIX,SignedUsageReport,verify_signed_usage_report
        from engineering_gate_core.review_evidence import canonical_json
        from engineering_gate_core.signed_authorization import ReviewerPublicKey
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        key=Ed25519PrivateKey.generate(); now=datetime.now(timezone.utc).replace(microsecond=0)
        rec=ReviewerPublicKey('key','reviewer','provider',key.public_key().public_bytes_raw())
        for tokens,tm,cost,cm in ((12,'measured',.2,'measured'),(10,'estimated',None,'unavailable'),(None,'unavailable',None,'unavailable')):
            p={'schema_version':1,'signature_algorithm':'Ed25519','key_id':'key','task_id':'task','plan_revision':3,'plan_digest':'a'*64,'review_id':'review','provider_id':'provider','model_id':'model','request_count':2,'tokens':tokens,'cost_usd':cost,'token_measurement':tm,'cost_measurement':cm,'measured_at':now.strftime('%Y-%m-%dT%H:%M:%SZ')}
            raw=canonical_json(p); sig=key.sign(DOMAIN_PREFIX+raw)
            verified=verify_signed_usage_report(SignedUsageReport(raw,sig),rec,now=now+timedelta(seconds=1),task_id='task',plan_revision=3,plan_digest='a'*64,review_id='review')
            self.assertEqual((verified['token_measurement'],verified['cost_measurement']),(tm,cm))
            with self.assertRaises(Exception): verify_signed_usage_report(SignedUsageReport(raw+b' ',sig),rec,now=now+timedelta(seconds=1))
            with self.assertRaises(Exception): verify_signed_usage_report(SignedUsageReport(raw,sig),rec,now=now+timedelta(seconds=901))
        with self.assertRaises(Exception): verify_signed_usage_report(SignedUsageReport(raw,sig),ReviewerPublicKey('wrong','reviewer','provider',key.public_key().public_bytes_raw()),now=now+timedelta(seconds=1))
    def test_policy_and_risk_mapping(self):
        with self.assertRaises(ValueError): TaskBudget(max_tokens=0)
        p=OperationalPolicy(); self.assertEqual(p.budget_for(RiskLevel.HIGH),TaskBudget())
        with self.assertRaises(ValueError): OperationalPolicy(budgets=((RiskLevel.LOW,TaskBudget()),))

    def test_deadline_no_progress_and_restart_recovery(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'operations.sqlite3'; store=OperationsStore(path)
            store.ensure_task('t',1,'a'*64,RiskLevel.LOW,TaskBudget(max_wall_seconds=5,max_no_progress=2))
            with self.assertRaises(PermissionError): store.check_or_deny('t','execution.apply',now=store.state('t')['started']+5)
            # A fresh task reaches deterministic no-progress suspension.
            store.ensure_task('u',1,'b'*64,RiskLevel.LOW,TaskBudget(max_no_progress=2))
            fp=plan_review_failure_fingerprint(('u',1,'b'*64),['same'])
            self.assertTrue(store.record_correction('u',fp,'review_failure'))
            self.assertTrue(store.record_correction('u',fp,'review_failure'))
            self.assertFalse(store.record_correction('u',fp,'review_failure'))
            with self.assertRaises(PermissionError): store.check_or_deny('u','review.plan')
            store.ensure_task('v',1,'c'*64,RiskLevel.LOW,TaskBudget()); store.mark_in_flight('v','execution.apply')
            store.record_telemetry('v','custom',{'x':1}); store.db.close()
            reopened=OperationsStore(path); reopened.reconcile_restart()
            self.assertEqual(reopened.state('v')['status'],'suspended')
            self.assertEqual(reopened.state('v')['reason'],'operation outcome uncertain')
            self.assertEqual(reopened.telemetry('v')[-1]['event'],'finish')
            with self.assertRaises(Exception): reopened.db.execute("UPDATE telemetry SET event='x'")

    def test_verified_escalation_is_bound_and_signed(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        import json
        key=Ed25519PrivateKey.generate(); now=datetime.now(timezone.utc)
        obj={'schema_version':1,'signature_algorithm':'Ed25519','key_id':'k','attestation_id':'a','task_id':'t','plan_revision':2,'plan_digest':'d'*64,'provider_id':'p','model_id':'m','capability':'model_escalation','observed_by':'gateway','issued_at':now.isoformat(),'expires_at':(now+timedelta(minutes=5)).isoformat()}
        sig=key.sign(ATTESTATION_DOMAIN+json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())
        class K: public_key=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw);enabled=True;revoked=False
        reg=lambda _:K()
        self.assertTrue(verify_model_attestation(obj,sig,reg,task_id='t',plan_revision=2,plan_digest='d'*64,now=now))
        self.assertFalse(verify_model_attestation(obj,sig,reg,task_id='t',plan_revision=1,plan_digest='d'*64,now=now))
        self.assertFalse(verify_model_attestation({**obj,'extra':1},sig,reg,task_id='t',plan_revision=2,plan_digest='d'*64,now=now))

    def test_usage_and_cancel_are_durable_and_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'operations.sqlite3'; s=OperationsStore(path)
            s.ensure_task('t',1,'a'*64,RiskLevel.LOW,TaskBudget(max_model_calls=2,max_tokens=5,max_cost_usd=1))
            s.record_usage('t',model_calls=2,tokens=5,cost_usd=.5)
            with self.assertRaises(PermissionError): s.check_or_deny('t','review.result')
            s.db.execute("UPDATE tasks SET model_calls=0,tokens=0 WHERE task_id='t'")
            s.request_cancel('t','uid:1','stop'); s.request_cancel('t','uid:1','stop again')
            self.assertEqual(len([x for x in s.telemetry('t') if x['event']=='cancel']),1)
            self.assertTrue(s.state('t')['cancelled'])

    def test_model_call_reservation_is_atomic_and_reconciles_classification(self):
        import threading
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'operations.sqlite3'; a=OperationsStore(path)
            budget=TaskBudget(max_model_calls=1,max_tokens=10,max_cost_usd=1)
            a.ensure_task('r',1,'d'*64,RiskLevel.LOW,budget)
            outcomes=[]; gate=threading.Barrier(2)
            def reserve(store,rid):
                gate.wait()
                local=OperationsStore(path)
                try: local.reserve_model_call('r',binding=(1,'d'*64),request_id=rid); outcomes.append(rid)
                except PermissionError: outcomes.append(None)
            x=threading.Thread(target=reserve,args=(None,'a')); y=threading.Thread(target=reserve,args=(None,'b')); x.start(); y.start(); x.join(); y.join()
            self.assertEqual(sum(v is not None for v in outcomes),1)
            rid=next(v for v in outcomes if v)
            a.reconcile_model_call(rid,tokens=3,cost_usd=None,token_measurement='estimated',cost_measurement='unavailable')
            self.assertEqual(a.state('r')['model_calls'],1)
            self.assertEqual(a.state('r')['tokens'],3)
            self.assertEqual(a.state('r')['usage_breakdown']['estimated'],1)

if __name__=='__main__': unittest.main()
