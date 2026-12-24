import hashlib, json, os, pwd, socket, struct, subprocess, sys, time
from datetime import datetime, timedelta, timezone
from pathlib import Path
import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"engineering-gate"))
from engineering_gate_core.execution_permit import sign_execution_permit, canonical_operation_digest
from engineering_gate_daemon.permit_ledger import PermitLedger, PermitLedgerError
from engineering_gate_daemon.provision import provision_protected_workspace, provision_worker_identity

def _permit(workspace,key=None,content="first",pid="review-permit"):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding,PrivateFormat,NoEncryption,PublicFormat
    now=datetime.now(timezone.utc).replace(microsecond=0)
    k=key or Ed25519PrivateKey.generate()
    private=k.private_bytes(Encoding.Raw,PrivateFormat.Raw,NoEncryption()); public=k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
    fields={"schema_version":1,"signature_algorithm":"Ed25519","permit_id":pid,"authorization_id":pid,"task_id":"task","plan_revision":1,"plan_digest":"a"*64,"operation_kind":"write","target":"out.txt","argument_digest":canonical_operation_digest("write","out.txt",content),"workspace_identity":{"canonical_path":str(workspace),"device":workspace.stat().st_dev,"inode":workspace.stat().st_ino},"approval_consumption_kind":"receipt","approval_consumption_artifact_id":"receipt","policy_version":"p1","issued_at":now.strftime("%Y-%m-%dT%H:%M:%SZ"),"expires_at":(now+timedelta(seconds=60)).strftime("%Y-%m-%dT%H:%M:%SZ"),"nonce":pid}
    signed=sign_execution_permit(fields,private)
    return public,signed,content

def _request(path, public, signed, content):
    body=json.dumps({"permit":signed.canonical_payload.hex(),"signature":signed.signature.hex(),"target":"out.txt","content":content}).encode()
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
        s.connect(str(path)); s.sendall(struct.pack("!I",len(body))+body)
        n=struct.unpack("!I",s.recv(4))[0]; raw=b""
        while len(raw)<n: raw+=s.recv(n-len(raw))
    return json.loads(raw)

def _start_worker(tmp,workspace,public,uid):
    key=tmp/"pub"; key.write_bytes(public); os.chmod(key,0o600)
    sock=tmp/"worker.sock"
    env=dict(os.environ,PYTHONPATH=str(ROOT/"engineering-gate"))
    proc=subprocess.Popen([sys.executable,"-m","engineering_gate_worker.execution_worker","--socket",str(sock),"--public-key",str(key),"--workspace",str(workspace),"--daemon-uid",str(uid),"--replay-ledger",str(tmp/"replay.db")],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    for _ in range(1200):
        if sock.exists(): return proc,sock
        if proc.poll() is not None: pytest.fail(proc.stderr.read().decode())
        time.sleep(.025)
    proc.kill(); pytest.fail("worker socket did not appear within 30s")

def test_worker_permit_replay_survives_real_process_restart(tmp_path):
    workspace=tmp_path/"workspace"; workspace.mkdir(); public,signed,content=_permit(workspace)
    proc,sock=_start_worker(tmp_path,workspace,public,os.geteuid())
    try: assert _request(sock,public,signed,content)["ok"] is True
    finally: proc.terminate(); proc.wait(timeout=3); sock.unlink(missing_ok=True)
    (workspace/"out.txt").write_text("changed after first use")
    proc,sock=_start_worker(tmp_path,workspace,public,os.geteuid())
    try:
        result=_request(sock,public,signed,content)
        assert result["ok"] is False and (workspace/"out.txt").read_text()=="changed after first use"
    finally: proc.terminate(); proc.wait(timeout=3)

def test_worker_preserves_modes_and_new_files_are_private(tmp_path):
    from engineering_gate_worker.execution_worker import apply_write
    workspace=tmp_path/"workspace"; workspace.mkdir(); public,signed,content=_permit(workspace)
    target=workspace/"out.txt"; target.write_text("old"); target.chmod(0o751)
    apply_write(permit=signed.canonical_payload.hex(),signature=signed.signature.hex(),public_key=public,workspace=workspace,target="out.txt",content=content)
    assert target.stat().st_mode & 0o777==0o751
    workspace2=tmp_path/"workspace2"; workspace2.mkdir(); pub,sig,data=_permit(workspace2,pid="private")
    apply_write(permit=sig.canonical_payload.hex(),signature=sig.signature.hex(),public_key=pub,workspace=workspace2,target="out.txt",content=data)
    assert (workspace2/"out.txt").stat().st_mode & 0o777==0o600

def test_post_replace_fsync_failure_is_uncertain_and_not_replayable(tmp_path,monkeypatch):
    import engineering_gate_worker.execution_worker as worker
    workspace=tmp_path/"workspace"; workspace.mkdir(); public,signed,content=_permit(workspace,pid="post-replace")
    target=workspace/"out.txt"; target.write_text("old")
    ledger=worker.WorkerReplayLedger(tmp_path/"replay.db")
    real_fsync=worker.os.fsync; calls=[0]
    def failing_fsync(fd):
        calls[0]+=1
        if calls[0]==2: raise OSError("post-replace fsync failed")
        return real_fsync(fd)
    monkeypatch.setattr(worker.os,"fsync",failing_fsync)
    result=worker.apply_write(permit=signed.canonical_payload.hex(),signature=signed.signature.hex(),public_key=public,workspace=workspace,target="out.txt",content=content,replay_ledger=ledger)
    assert result=={"ok":False,"digest":"","uncertain":True}
    assert target.read_text()==content
    with pytest.raises(Exception,match="replay"):
        worker.apply_write(permit=signed.canonical_payload.hex(),signature=signed.signature.hex(),public_key=public,workspace=workspace,target="out.txt",content=content,replay_ledger=ledger)

def test_ledger_denies_content_change_repeat_operation_and_budget_exhaustion(tmp_path):
    ledger=PermitLedger(tmp_path/"ledger.db"); kw=dict(task_id="t",plan_revision=1,plan_digest="d",workspace="/w",operation='{"kind":"write","target":"a"}',digest="1",budget=2,expires_at="2030-01-01T00:00:00Z",now="2029-01-01T00:00:00Z")
    pid=ledger.reserve(**kw); ledger.finish(pid,"CONSUMED",at="2029-01-01T00:00:01Z")
    with pytest.raises(PermitLedgerError): ledger.reserve(**{**kw,"digest":"2"})
    other={**kw,"operation":'{"kind":"write","target":"b"}'}
    pid=ledger.reserve(**other); ledger.finish(pid,"CONSUMED",at="2029-01-01T00:00:02Z")
    with pytest.raises(PermitLedgerError): ledger.reserve(**{**kw,"operation":'{"kind":"write","target":"c"}'})

@pytest.mark.skipif(os.geteuid()!=0,reason="requires provisioning identities")
def test_provision_rejects_privileged_builder_uid_and_parent_symlink(tmp_path):
    provision_worker_identity()
    try: service=pwd.getpwnam("engineering-gate"); worker=pwd.getpwnam("engineering-gate-worker"); nobody=pwd.getpwnam("nobody")
    except KeyError: pytest.skip("identities unavailable")
    ws=tmp_path/"ws"; ws.mkdir(); os.chmod(tmp_path,0o755)
    for uid in (0,service.pw_uid,worker.pw_uid):
        with pytest.raises(ValueError): provision_protected_workspace(ws,builder_uid=uid)
    link=tmp_path/"link"; link.symlink_to(tmp_path,target_is_directory=True)
    with pytest.raises(ValueError): provision_protected_workspace(link/"ws",builder_uid=nobody.pw_uid)

@pytest.mark.skipif(os.geteuid()!=0,reason="requires provisioning identities")
def test_provision_rejects_builder_owned_or_writable_ancestors_and_hardlinks(tmp_path):
    provision_worker_identity()
    try: nobody=pwd.getpwnam("nobody")
    except KeyError: pytest.skip("identities unavailable")
    parent=tmp_path/"parent"; parent.mkdir(); ws=parent/"ws"; ws.mkdir()
    os.chown(parent,nobody.pw_uid,nobody.pw_gid); os.chmod(parent,0o755)
    with pytest.raises(ValueError): provision_protected_workspace(ws,builder_uid=nobody.pw_uid)
    os.chown(parent,0,0); os.chmod(parent,0o777)
    with pytest.raises(ValueError): provision_protected_workspace(ws,builder_uid=nobody.pw_uid)
    os.chmod(parent,0o755)
    file=ws/"secret"; file.write_text("confidential"); os.link(file,ws/"hardlink")
    with pytest.raises(ValueError): provision_protected_workspace(ws,builder_uid=nobody.pw_uid)

