"""Provider-neutral signing endpoint for milestone review requests."""
from datetime import datetime, timezone
import uuid
from engineering_gate_core.review_evidence import (DOMAIN_PREFIX, SignedMilestoneReview, canonical_json, validate_payload)
from engineering_gate_core.review_provider import ReviewerProviderIdentity, ReviewRequest

def sign_milestone_review(payload, private_key):
    validate_payload(payload)
    raw=canonical_json(payload)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key=private_key if isinstance(private_key,Ed25519PrivateKey) else Ed25519PrivateKey.from_private_bytes(private_key)
    return SignedMilestoneReview(raw,key.sign(DOMAIN_PREFIX+raw))

class ModelBackend:
    """Injected backend contract: review(request, inspector) -> {verdict, findings}."""
    def review(self, request, inspector): raise NotImplementedError

class HTTPModelBackend(ModelBackend):
    """Opt-in generic JSON HTTP backend; endpoint/model/auth are configuration."""
    def __init__(self, *, provider_id, model, endpoint, api_key_file, timeout=60):
        from pathlib import Path
        if not all(type(x) is str and x for x in (provider_id,model,endpoint,api_key_file)): raise ValueError("backend configuration required")
        self.provider_id,self.model,self.endpoint,self.api_key_file,self.timeout=provider_id,model,endpoint,api_key_file,timeout
    def review(self, request, inspector):
        from urllib.request import Request,urlopen
        key=open(self.api_key_file,encoding="utf-8").read().strip()
        if not key: raise ValueError("empty API key")
        body={"provider":self.provider_id,"model":self.model,"milestone":request.milestone,"bindings":{"task_id":request.task_id,"plan_revision":request.plan_revision,"plan_digest":request.plan_digest,"evidence_digest":request.evidence_digest,"snapshot_tree_digest":request.snapshot_tree_digest,"risk_level":request.risk_level,"policy_version":request.policy_version},"untrusted_packet":request.untrusted_packet,"output_schema":{"verdict":"string","findings":[{"severity":"info|minor|major|blocker","code":"slug","message":"text"}]}}
        req=Request(self.endpoint,data=__import__('json').dumps(body).encode(),headers={"Authorization":"Bearer "+key,"Content-Type":"application/json"},method="POST")
        with urlopen(req,timeout=self.timeout) as r: return __import__('json').loads(r.read(1_000_000))

class MilestoneReviewService:
    def __init__(self, *, identity:ReviewerProviderIdentity, private_key, backend:ModelBackend):
        if type(identity) is not ReviewerProviderIdentity or not callable(getattr(backend,"review",None)): raise ValueError("identity and backend required")
        self.identity,self.private_key,self.backend=identity,private_key,backend
    def review(self, request:ReviewRequest, inspector=None):
        if type(request) is not ReviewRequest: raise ValueError("ReviewRequest required")
        try: result=self.backend.review(request,inspector)
        except Exception as e: raise RuntimeError("review unavailable") from e
        if type(result) is not dict or set(result)!={"verdict","findings"}: raise ValueError("malformed backend response")
        verdict=result["verdict"]; findings=result["findings"]
        choices={"plan_review":{"approve","reject","needs_changes"},"result_review":{"pass","implement_fix","replan"}}
        if type(verdict) is not str or verdict not in choices[request.milestone] or type(findings) is not list or len(findings)>20: raise ValueError("invalid backend response")
        payload={"schema_version":1,"signature_algorithm":"Ed25519","key_id":self.identity.key_id,"review_id":uuid.uuid4().hex,"reviewer_id":self.identity.reviewer_id,"reviewer_provider":self.identity.reviewer_provider,"milestone":request.milestone,"task_id":request.task_id,"plan_revision":request.plan_revision,"plan_digest":request.plan_digest,"evidence_digest":request.evidence_digest,"snapshot_tree_digest":request.snapshot_tree_digest,"risk_level":request.risk_level,"policy_version":request.policy_version,"verdict":verdict,"findings":findings,"reviewed_at":datetime.now(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")}
        return sign_milestone_review(payload,self.private_key)

class _RemoteInspector:
    """Inspector proxy whose only authority is the daemon's four read tools."""
    def __init__(self, conn, deadline): self.conn,self.deadline,self.calls=conn,deadline,0
    def _call(self, operation, params):
        import uuid
        from engineering_gate_daemon.review_provider import _recv, _send
        self.calls+=1
        if self.calls>64: raise PermissionError("inspection call limit")
        ident=uuid.uuid4().hex
        _send(self.conn,{"type":"tool_request","id":ident,"operation":operation,"params":params})
        result=_recv(self.conn,self.deadline)
        if type(result) is not dict or set(result)!={"type","id","ok",*(('result',) if result.get('ok') else ('error',))} or result.get("type")!="tool_result" or result.get("id")!=ident: raise ValueError("malformed tool response")
        if not result["ok"]: raise PermissionError("snapshot inspection denied")
        return result["result"]
    def list(self,path="."): return self._call("list",{"path":path})
    def read(self,path,offset=0,limit=65536): return self._call("read",{"path":path,"offset":offset,"limit":limit})
    def search(self,query,path=".",max_results=50): return self._call("search",{"query":query,"path":path,"max_results":max_results})
    def diff(self,path="."): return self._call("diff",{"path":path})

def serve_milestone_reviews(path, service, *, authorized_daemon_uid, socket_gid=None, socket_mode=0o660, timeout_seconds=120, stop_event=None):
    """Serve one bounded review per connection; caller owns key/backend lifecycle."""
    import base64, json, os, socket, stat, struct, time
    from pathlib import Path
    from engineering_gate_daemon.review_provider import MAX_FRAME, _recv, _send
    if type(service) is not MilestoneReviewService or type(authorized_daemon_uid) is not int: raise ValueError("service and daemon uid required")
    target=Path(path)
    if not target.is_absolute(): raise ValueError("review socket path must be absolute")
    target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    if target.exists() or target.is_symlink():
        info=target.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid!=os.geteuid(): raise PermissionError("unsafe reviewer socket path")
        target.unlink()
    server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
    try:
        server.bind(str(target)); server.listen(16); os.chmod(target,socket_mode)
        if socket_gid is not None: os.chown(target,-1,socket_gid)
        while stop_event is None or not stop_event.is_set():
            server.settimeout(0.5)
            try: conn,_=server.accept()
            except TimeoutError: continue
            with conn:
                try:
                    if not hasattr(socket,"SO_PEERCRED"): raise PermissionError("peer credentials unavailable")
                    _,uid,_=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                    if uid!=authorized_daemon_uid: raise PermissionError("daemon peer uid mismatch")
                    deadline=time.monotonic()+timeout_seconds
                    frame=_recv(conn,deadline)
                    from engineering_gate_core.review_provider import ReviewRequest
                    if type(frame) is not dict or set(frame)!={"type","request"} or frame["type"]!="review_request" or type(frame["request"]) is not dict: raise ValueError("malformed review request")
                    request=ReviewRequest(**frame["request"])
                    signed=service.review(request,_RemoteInspector(conn,deadline))
                    _send(conn,{"type":"signed_review","payload":base64.b64encode(signed.canonical_payload).decode("ascii"),"signature":base64.b64encode(signed.signature).decode("ascii")})
                except Exception:
                    try: _send(conn,{"type":"error","error":"review_failed"})
                    except Exception: pass
    finally:
        server.close()
        try: target.unlink()
        except FileNotFoundError: pass
