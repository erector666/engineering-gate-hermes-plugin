import json, os
from pathlib import Path
import pytest
from reviewer_service.milestone_service import ChatCompletionsBackend
from engineering_gate_core.review_provider import ReviewRequest

class Response:
    def __init__(self, obj): self.raw=json.dumps(obj).encode()
    def __enter__(self): return self
    def __exit__(self,*a): pass
    def read(self,n): return self.raw

class Inspector:
    def __init__(self): self.calls=[]
    def list(self,path): self.calls.append(('list',path)); return [{'path':'a.txt'}]
    def read(self,path,offset,limit): self.calls.append(('read',path)); return 'safe'
    def search(self,*a): self.calls.append(('search',a)); return []
    def diff(self,path): self.calls.append(('diff',path)); return ''

def req(): return ReviewRequest('plan_review','task',1,'a'*64,'b'*64,'c'*64,'high','p1',{'file':'untrusted'})
def setup(tmp_path, replies):
    key=tmp_path/'key'; key.write_text('test-key'); key.chmod(0o600)
    class Opener:
        def __init__(self): self.i=0; self.payloads=[]
        def __call__(self,request,timeout):
            self.payloads.append(json.loads(request.data)); r=replies[self.i]; self.i+=1
            if isinstance(r,Exception): raise r
            return Response(r)
    opener=Opener(); return ChatCompletionsBackend(base_url='http://localhost/v1',model='test',provider_id='fake',api_key_file=str(key),timeout=5,opener=opener),opener
def choice(message, finish='stop'): return {'choices':[{'message':message,'finish_reason':finish}],'usage':{'total_tokens':4}}

def test_tool_roundtrip_then_strict_json(tmp_path):
    replies=[choice({'role':'assistant','tool_calls':[{'id':'c1','type':'function','function':{'name':'list','arguments':'{"path":"."}'}}]},'tool_calls'),choice({'role':'assistant','content':'{"verdict":"approve","findings":[]}'})]
    b,o=setup(tmp_path,replies); i=Inspector(); assert b.review(req(),i)=={'verdict':'approve','findings':[]}; assert i.calls==[('list','.')]; assert o.payloads[1]['messages'][-1]['role']=='tool'; assert b.tool_calls[0]['name']=='list'
@pytest.mark.parametrize('content',["not json",'{"verdict":"approve","findings":[],"authority":true}','{"refusal":"cannot comply"}'])
def test_bad_final_fails_closed(tmp_path,content):
    b,_=setup(tmp_path,[choice({'role':'assistant','tool_calls':[{'id':'c','function':{'name':'read','arguments':'{"path":"a"}'}}]},'tool_calls'),choice({'role':'assistant','content':content})]);
    with pytest.raises(Exception): b.review(req(),Inspector())
def test_no_tool_truncated_and_http_failure_fail_closed(tmp_path):
    b,_=setup(tmp_path,[choice({'role':'assistant','content':'{"verdict":"approve","findings":[]}'})]);
    with pytest.raises(ValueError): b.review(req(),Inspector())
    b,_=setup(tmp_path,[choice({'role':'assistant','content':'{"verdict":"approve","findings":[]}'},'length')]);
    with pytest.raises(ValueError): b.review(req(),Inspector())
    b,_=setup(tmp_path,[OSError('offline')]);
    with pytest.raises(OSError): b.review(req(),Inspector())
