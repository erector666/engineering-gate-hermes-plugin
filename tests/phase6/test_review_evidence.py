from datetime import datetime, timezone, timedelta
import hashlib, json
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from engineering_gate_core.review_evidence import *
from engineering_gate_core.signed_authorization import ReviewerPublicKey
from reviewer_service.milestone_service import sign_milestone_review, MilestoneReviewService, ModelBackend
from engineering_gate_core.review_provider import ReviewerProviderIdentity, ReviewRequest

NOW=datetime(2026,12,23,tzinfo=timezone.utc)
def keypair():
    k=Ed25519PrivateKey.generate(); pub=k.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    return k,ReviewerPublicKey("k","reviewer","provider",pub)
def payload(**kw):
    p=dict(schema_version=1,signature_algorithm="Ed25519",key_id="k",review_id="r",reviewer_id="reviewer",reviewer_provider="provider",milestone="plan_review",task_id="t",plan_revision=1,plan_digest="a"*64,evidence_digest="b"*64,snapshot_tree_digest=None,risk_level="high",policy_version="v1",verdict="approve",findings=[],reviewed_at="2026-12-23T00:00:00Z"); p.update(kw); return p
def test_signed_and_strict():
    k,record=keypair(); signed=sign_milestone_review(payload(),k)
    assert verify_signed_milestone_review(signed,record,now=NOW).task_id=="t"
    with pytest.raises(MilestoneReviewError): verify_signed_milestone_review(SignedMilestoneReview(signed.canonical_payload+b" ",signed.signature),record,now=NOW)
    with pytest.raises(MilestoneReviewError): verify_signed_milestone_review(signed,ReviewerPublicKey("x","reviewer","provider",record.public_key),now=NOW)
    with pytest.raises(MilestoneReviewError): verify_signed_milestone_review(signed,ReviewerPublicKey("k","reviewer","provider",record.public_key,True,True),now=NOW)
    with pytest.raises(MilestoneReviewError): verify_signed_milestone_review(sign_milestone_review(payload(reviewed_at="2026-12-22T00:00:00Z"),k),record,now=NOW)
    with pytest.raises(MilestoneReviewError): sign_milestone_review(payload(verdict="pass"),k)
    with pytest.raises(MilestoneReviewError): sign_milestone_review(payload(findings=[{"severity":"blocker","code":"bad","message":"x"}]),k)
    with pytest.raises(MilestoneReviewError): sign_milestone_review(payload(findings=[{"severity":"info","code":"ok","message":"x","extra":1}]),k)

class Backend(ModelBackend):
    def __init__(self,out): self.out=out
    def review(self,request,inspector): return self.out
def test_provider_swap_and_malformed_backend():
    k,_=keypair(); req=ReviewRequest("plan_review","t",1,"a"*64,"b"*64,None,"high","v1",{"objective":"untrusted"})
    for name in ("alpha","beta"):
        service=MilestoneReviewService(identity=ReviewerProviderIdentity("k","reviewer",name),private_key=k,backend=Backend({"verdict":"approve","findings":[]}))
        assert isinstance(service.review(req),SignedMilestoneReview)
    bad=MilestoneReviewService(identity=ReviewerProviderIdentity("k","reviewer","p"),private_key=k,backend=Backend({"verdict":"approve","findings":[],"authority":True}))
    with pytest.raises(ValueError): bad.review(req)

def test_snapshot_read_search_diff_and_denials(tmp_path):
    from engineering_gate_core.review_tools import SnapshotInspector,SnapshotAccessError
    root=tmp_path/"snapshot"; base=tmp_path/"base"; root.mkdir();base.mkdir();(root/"x.txt").write_text("hello\nneedle\n");(base/"x.txt").write_text("old\n")
    i=SnapshotInspector(root,baseline_root=base,allowed_paths=("x.txt",))
    assert i.read("x.txt").startswith("hello") and i.search("needle")[0][1]==2 and i.diff("x.txt")
    for path in ("../x","/etc/passwd","y.txt"):
        with pytest.raises(SnapshotAccessError): i.read(path)
    outside=tmp_path/"outside"; outside.write_text("no")
    (root/"link").symlink_to(outside)
    with pytest.raises(SnapshotAccessError): i.read("link")
    with pytest.raises(SnapshotAccessError): i.write("x.txt","bad")
    assert all("ok" in row for row in i.audit_log) and any(not row["ok"] for row in i.audit_log)
