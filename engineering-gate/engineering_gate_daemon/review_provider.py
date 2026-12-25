"""Bounded Unix-socket transport for an out-of-process milestone reviewer."""
import base64
import json
import os
from pathlib import Path
import socket
import struct
import time

try:
    from engineering_gate_core.review_provider import AIReviewerProvider, ReviewerProviderIdentity, ReviewerUnavailable
except ImportError:
    from ..engineering_gate_core.review_provider import AIReviewerProvider, ReviewerProviderIdentity, ReviewerUnavailable
try:
    from engineering_gate_core.review_evidence import SignedMilestoneReview
except ImportError:
    from ..engineering_gate_core.review_evidence import SignedMilestoneReview
from .actor_identity import is_valid_sid

MAX_FRAME = 2 * 1024 * 1024

def _recv_exact(sock, n, deadline):
    data=bytearray()
    while len(data)<n:
        left=deadline-time.monotonic()
        if left<=0: raise TimeoutError("review deadline")
        sock.settimeout(left)
        chunk=sock.recv(n-len(data))
        if not chunk: raise OSError("review socket closed")
        data.extend(chunk)
    return bytes(data)

def _recv(sock, deadline):
    size=struct.unpack("!I",_recv_exact(sock,4,deadline))[0]
    if size<2 or size>MAX_FRAME: raise ValueError("invalid review frame size")
    return json.loads(_recv_exact(sock,size,deadline).decode("utf-8"))

def _send(sock, value):
    raw=json.dumps(value,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode("utf-8")
    if len(raw)>MAX_FRAME: raise ValueError("review frame too large")
    sock.sendall(struct.pack("!I",len(raw))+raw)

class SocketReviewProvider(AIReviewerProvider):
    def __init__(self, path, identity, *, expected_uid=None, timeout_seconds=120):
        if (type(identity) is not ReviewerProviderIdentity or type(path) is not str
                or not (path.startswith("/") or path.startswith("\\\\.\\pipe\\") or Path(path).is_absolute())):
            raise ValueError("invalid reviewer socket config")
        expected_valid = ((type(expected_uid) is int and expected_uid >= 0)
                          or (os.name == "nt" and is_valid_sid(expected_uid)))
        if not expected_valid: raise ValueError("expected reviewer uid is required")
        if type(timeout_seconds) not in (int,float) or not 1<=timeout_seconds<=600: raise ValueError("invalid timeout")
        self.path,self._identity,self.expected_uid,self.timeout=path,identity,expected_uid,float(timeout_seconds)
        self.last_usage=None
    @property
    def identity(self): return self._identity
    def review(self, request, inspector):
        self.last_usage=None
        deadline=time.monotonic()+self.timeout
        s=None
        try:
            from engineering_gate_platform import current_platform
            from .ipc import read_peer
            platform=current_platform()
            s=platform.connect(platform.endpoint(self.path),timeout=self.timeout)
            peer=read_peer(s)
            if peer.actor_id!=self.expected_uid: raise PermissionError("reviewer peer uid mismatch")
            _send(s,{"type":"review_request","request":request.__dict__})
            calls=0
            while True:
                frame=_recv(s,deadline)
                if type(frame) is not dict: raise ValueError("malformed frame")
                if frame.get("type")=="tool_request":
                    calls+=1
                    if calls>64 or set(frame)!={"type","id","operation","params"}: raise ValueError("invalid tool request")
                    op,params=frame["operation"],frame["params"]
                    if type(params) is not dict: raise ValueError("invalid tool parameters")
                    if op not in {"list","read","search","diff"}: raise ValueError("unknown inspection operation")
                    try:
                        if op=="list" and set(params)=={"path"}: result=inspector.list(params["path"])
                        elif op=="read" and set(params)=={"path","offset","limit"}: result=inspector.read(params["path"],params["offset"],params["limit"])
                        elif op=="search" and set(params)=={"query","path","max_results"}: result=inspector.search(params["query"],params["path"],params["max_results"])
                        elif op=="diff" and set(params)=={"path"}: result=inspector.diff(params["path"])
                        else: raise ValueError("invalid tool parameters")
                        reply={"type":"tool_result","id":frame["id"],"ok":True,"result":result}
                    except Exception as e: reply={"type":"tool_result","id":frame.get("id"),"ok":False,"error":type(e).__name__}
                    _send(s,reply); continue
                optional={"usage_payload_b64","usage_signature_b64"}
                if type(frame) is not dict: raise ValueError("invalid final reviewer frame")
                if optional<=set(frame): self.last_usage={'payload':base64.b64decode(frame['usage_payload_b64'],validate=True),'signature':base64.b64decode(frame['usage_signature_b64'],validate=True)}
                if frame.get('type')=='error': raise ReviewerUnavailable('reviewer reported failure')
                required={"type","payload","signature"}
                if frame.get("type")!="signed_review" or not required<=set(frame) or set(frame)-required-optional or bool(set(frame)&optional)!=(optional<=set(frame)): raise ValueError("invalid final reviewer frame")
                if type(frame["payload"]) is not str or type(frame["signature"]) is not str: raise ValueError("invalid signed evidence encoding")
                return SignedMilestoneReview(base64.b64decode(frame["payload"],validate=True),base64.b64decode(frame["signature"],validate=True))
        except Exception as e: raise ReviewerUnavailable("review provider transport failed") from e
        finally:
            if s is not None:
                try: s.close()
                except Exception: pass
