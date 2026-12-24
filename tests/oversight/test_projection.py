import sqlite3
from types import SimpleNamespace
from engineering_gate_oversight.projection import OversightProjection, ProjectionError

def test_missing_store_is_unavailable(tmp_path):
    paths=SimpleNamespace(state=tmp_path/'state.sqlite', operations=tmp_path/'operations.sqlite')
    result=OversightProjection(paths).read('lifecycle')
    assert result['availability']['status']=='unavailable'
    assert result['page']['total'] is None

def test_lifecycle_is_allowlisted_and_read_only(tmp_path):
    from engineering_gate_core.models import Task, TaskID, RequesterIdentity, TaskState, PlanRevision, TaskStateRecord, Evidence
    from engineering_gate_core.state_store import _encode
    path=tmp_path/'state.sqlite'
    db=sqlite3.connect(path); db.execute('create table task_state(task_id text primary key,payload text not null)')
    record=TaskStateRecord(Task(TaskID('t1'),'ok',RequesterIdentity('user-1')),TaskState.INTAKE,PlanRevision(1),(),analysis=Evidence('ev1','PLANTED_SECRET'))
    payload=_encode(record)
    import json
    db.execute('insert into task_state values(?,?)',('t1',json.dumps(payload))); db.commit(); db.close()
    before=path.read_bytes()
    result=OversightProjection(SimpleNamespace(state=path)).read('lifecycle')
    assert result['items'][0]['task_id']=='t1' and result['items'][0]['state']=='intake'
    assert 'PLANTED_SECRET' not in repr(result)
    assert path.read_bytes()==before
