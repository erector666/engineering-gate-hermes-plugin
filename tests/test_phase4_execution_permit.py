from datetime import datetime, timedelta, timezone
import json, sys, hashlib
import os, pwd, subprocess
from pathlib import Path
import pytest
ROOT=Path(__file__).resolve().parents[1]; sys.path.insert(0,str(ROOT/"engineering-gate"))
from engineering_gate_core.execution_permit import *
from engineering_gate_daemon.permit_ledger import PermitLedger, PermitLedgerError
from engineering_gate_daemon.ipc import validate_request, ProtocolError
from engineering_gate_worker.execution_worker import apply_write
from engineering_gate_daemon.provision import provision_protected_workspace

def _signed(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption,PublicFormat
    key=Ed25519PrivateKey.generate(); private=key.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()); public=key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    now=datetime.now(timezone.utc).replace(microsecond=0)
    fields={"schema_version":1,"signature_algorithm":"Ed25519","permit_id":"p","authorization_id":"a","task_id":"t","plan_revision":1,"plan_digest":"a"*64,"operation_kind":"write","target":"src/a.txt","argument_digest":canonical_operation_digest("write","src/a.txt","hello"),"workspace_identity":{"canonical_path":str(tmp_path.resolve()),"device":tmp_path.stat().st_dev,"inode":tmp_path.stat().st_ino},"approval_consumption_kind":"receipt","approval_consumption_artifact_id":"r","policy_version":"p1","issued_at":now.strftime("%Y-%m-%dT%H:%M:%SZ"),"expires_at":(now+timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ"),"nonce":"n"}
    return sign_execution_permit(fields,private),public,fields,private

def test_execution_permit_signature_and_binding_reject_tampering(tmp_path):
    signed,pub,fields,_=_signed(tmp_path)
    assert verify_execution_permit(signed,pub,expected={"task_id":"t"})["target"]=="src/a.txt"
    with pytest.raises(ExecutionPermitError): verify_execution_permit(signed,pub,expected={"task_id":"other"})
    bad=SignedExecutionPermit(signed.canonical_payload+b" ",signed.signature)
    with pytest.raises(ExecutionPermitError): verify_execution_permit(bad,pub)
    with pytest.raises(ExecutionPermitError): verify_execution_permit(signed,b"x"*32)

def test_execution_permit_rejects_duplicate_unknown_and_expired(tmp_path):
    signed,pub,fields,private=_signed(tmp_path)
    duplicate=b'{"schema_version":1,"schema_version":1}'
    with pytest.raises(ExecutionPermitError): verify_execution_permit(SignedExecutionPermit(duplicate,b"x"),pub)
    old=dict(fields,expires_at=(datetime.now(timezone.utc)-timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    expired=sign_execution_permit(old,private)
    with pytest.raises(ExecutionPermitError): verify_execution_permit(expired,pub)

def test_ledger_reservation_is_one_shot_and_crash_recovery(tmp_path):
    ledger=PermitLedger(tmp_path/"permits.sqlite3"); kwargs=dict(task_id="t",workspace="/w",operation="x",digest="a"*64,expires_at="2030-01-01T00:00:00Z",now="2029-01-01T00:00:00Z")
    pid=ledger.reserve(**kwargs)
    with pytest.raises(PermitLedgerError): ledger.reserve(**kwargs)
    recovered=PermitLedger(tmp_path/"permits.sqlite3")
    assert recovered.status(pid)=="CONSUMED_UNCERTAIN"

def test_ledger_two_connections_and_expiry_are_fail_closed(tmp_path):
    import threading
    path=tmp_path/"race.sqlite3"; ledger=PermitLedger(path)
    kwargs=dict(task_id="race",workspace="/w",operation="x",digest="b"*64,expires_at="2030-01-01T00:00:00Z",now="2029-01-01T00:00:00Z")
    barrier=threading.Barrier(2); outcomes=[]
    def reserve():
        local=PermitLedger(path); barrier.wait()
        try: outcomes.append((True,local.reserve(**kwargs)))
        except PermitLedgerError: outcomes.append((False,None))
    threads=[threading.Thread(target=reserve) for _ in range(2)]
    [t.start() for t in threads]; [t.join() for t in threads]
    assert sum(ok for ok,_ in outcomes)==1
    pid=next(pid for ok,pid in outcomes if ok)
    with pytest.raises(PermitLedgerError): ledger.reserve(**kwargs)
    expired=dict(task_id="expiry",workspace="/w",operation="y",digest="c"*64,expires_at="2029-01-01T00:00:01Z",now="2029-01-01T00:00:00Z")
    stale=ledger.reserve(**expired)
    with pytest.raises(PermitLedgerError): ledger.reserve(**{**expired,"now":"2029-01-01T00:00:02Z"})
    assert ledger.status(stale)=="CONSUMED_UNCERTAIN"

def test_execution_apply_ipc_is_bounded_and_exact():
    payload={"task_id":"t","plan_revision":0,"plan_digest":"a"*64,"approval_request_id":"r","operation_kind":"write","target":"src/a","content":"x"}
    assert validate_request({"version":1,"request_id":"r","operation":"execution.apply","payload":payload})[0]=="execution.apply"
    for bad in ({**payload,"role":"builder"},{**payload,"content":"x","permit":"agent-supplied"}):
        with pytest.raises(ProtocolError): validate_request({"version":1,"request_id":"r","operation":"execution.apply","payload":bad})
    assert validate_request({"version":1,"request_id":"r","operation":"execution.apply","payload":{**payload,"operation_kind":"execute"}})[0]=="execution.apply"

def test_worker_uses_atomic_exact_target_and_rejects_symlink(tmp_path):
    signed,pub,fields,_=_signed(tmp_path)
    (tmp_path/"src").mkdir(); (tmp_path/"src"/"a.txt").write_text("old")
    result=apply_write(permit=signed.canonical_payload.hex(),signature=signed.signature.hex(),public_key=pub,workspace=tmp_path,target="src/a.txt",content="hello")
    assert result["digest"]==hashlib.sha256(b"hello").hexdigest()
    (tmp_path/"src"/"link").symlink_to(tmp_path/"victim")
    fields["target"]="src/link"; fields["argument_digest"]=canonical_operation_digest("write","src/link","bad")
    second=sign_execution_permit(fields,_)
    with pytest.raises(ExecutionPermitError): apply_write(permit=second.canonical_payload.hex(),signature=second.signature.hex(),public_key=pub,workspace=tmp_path,target="src/link",content="bad")

@pytest.mark.skipif(os.geteuid()!=0, reason="requires root to provision and drop OS identities")
def test_protected_workspace_denies_builder_and_daemon_os_writes(tmp_path):
    try: builder=pwd.getpwnam("nobody"); service=pwd.getpwnam("engineering-gate"); pwd.getpwnam("engineering-gate-worker")
    except KeyError: pytest.skip("Phase 4 system identities are not provisioned")
    os.chmod(tmp_path.parent,0o755); os.chmod(tmp_path.parent.parent,0o755); os.chmod(tmp_path,0o755); workspace=tmp_path/"workspace"; workspace.mkdir(); target=workspace/"file.txt"; target.write_text("initial")
    provision_protected_workspace(workspace,builder_uid=builder.pw_uid)
    script='from pathlib import Path; p=Path(%r); p.write_text("denied")' % str(target)
    def dropped(account):
        def run(): os.setgroups([]); os.setgid(account.pw_gid); os.setuid(account.pw_uid)
        return run
    for account in (builder,service):
        python="/usr/bin/python3" if Path("/usr/bin/python3").exists() else sys.executable
        result=subprocess.run([python,"-c",script],preexec_fn=dropped(account),capture_output=True)
        assert result.returncode!=0
    read=subprocess.run([python,"-c",'from pathlib import Path; assert Path(%r).read_text()=="initial"' % str(target)],preexec_fn=dropped(builder),capture_output=True)
    assert read.returncode==0,read.stderr.decode(errors="replace")
    assert target.read_text()=="initial"
