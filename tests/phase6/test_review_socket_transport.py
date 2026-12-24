import threading
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from engineering_gate_core.review_provider import ReviewRequest, ReviewerProviderIdentity, ReviewerUnavailable
from engineering_gate_daemon.review_provider import SocketReviewProvider
from engineering_gate_core.signed_authorization import ReviewerPublicKey
from reviewer_service.milestone_service import MilestoneReviewService, ModelBackend, serve_milestone_reviews
from engineering_gate_core.review_evidence import verify_signed_milestone_review
from datetime import datetime, timezone

class Backend(ModelBackend):
    def review(self, request, inspector):
        assert inspector.list(".")==["a.txt"]
        assert inspector.read("a.txt")=="hello"
        return {"verdict":"approve","findings":[]}

class Inspector:
    def list(self, path="."): return ["a.txt"]
    def read(self, path, offset=0, limit=65536): return "hello"

def test_socket_provider_and_server_sign_real_review(tmp_path):
    key=Ed25519PrivateKey.generate(); pub=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    identity=ReviewerProviderIdentity("k1","reviewer","deployment-backend")
    service=MilestoneReviewService(identity=identity,private_key=key,backend=Backend())
    sock=str(tmp_path/"review.sock"); stop=threading.Event()
    thread=threading.Thread(target=serve_milestone_reviews,args=(sock,service),kwargs={"authorized_daemon_uid":__import__('os').geteuid(),"stop_event":stop},daemon=True)
    thread.start()
    for _ in range(100):
        if __import__('os').path.exists(sock): break
        time.sleep(.01)
    provider=SocketReviewProvider(sock,identity,expected_uid=__import__('os').geteuid(),timeout_seconds=30)
    req=ReviewRequest("plan_review","task",1,"a"*64,"b"*64,"c"*64,"high","p1",{})
    signed=provider.review(req,Inspector())
    record=ReviewerPublicKey("k1","reviewer","deployment-backend",pub)
    verified=verify_signed_milestone_review(signed,record,now=datetime.now(timezone.utc))
    assert verified.verdict=="approve" and verified.task_id=="task"
    stop.set(); thread.join(30)

def test_socket_provider_rejects_wrong_peer_uid(tmp_path):
    import socket
    path=str(tmp_path/"wrong.sock"); server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM); server.bind(path); server.listen(1)
    th=threading.Thread(target=lambda: server.accept()[0].close(),daemon=True); th.start()
    p=SocketReviewProvider(path,ReviewerProviderIdentity("k","r","p"),expected_uid=__import__('os').geteuid()+1,timeout_seconds=1)
    req=ReviewRequest("plan_review","task",1,"a"*64,"b"*64,None,"high","p1",{})
    try:
        try: p.review(req,Inspector())
        except ReviewerUnavailable: pass
        else: raise AssertionError("peer mismatch accepted")
    finally: server.close()
