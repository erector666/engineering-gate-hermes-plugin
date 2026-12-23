"""Adversarial framing and adapter evidence checks for Phase 5 review fixes."""
import json, socket, struct, threading, time
from pathlib import Path
import pytest
from engineering_gate_verification.worker import _recv_frame, _recv_exact, MAX_FRAME
from engineering_gate_verification.supervisor import _recv_exact as supervisor_recv_exact, validate_observations
from engineering_gate_verification.adapters import validate


def test_worker_frame_eof_oversize_and_duplicate_fields():
    a,b=socket.socketpair(); b.close()
    try:
        with pytest.raises(EOFError): _recv_frame(a,time.monotonic()+1)
    finally: a.close(); b.close()
    a,b=socket.socketpair()
    try:
        b.sendall(struct.pack('!I',MAX_FRAME+1))
        with pytest.raises(ValueError): _recv_frame(a,time.monotonic()+1)
    finally: a.close(); b.close()
    a,b=socket.socketpair()
    try:
        raw=b'{"a":1,"a":2}'; b.sendall(struct.pack('!I',len(raw))+raw)
        with pytest.raises(ValueError): _recv_frame(a,time.monotonic()+1)
    finally: a.close(); b.close()


def test_absolute_deadline_spans_dripped_header_and_body():
    a,b=socket.socketpair(); started=time.monotonic()
    def drip():
        for byte in struct.pack('!I',2)+b'{}':
            try: b.send(bytes([byte]))
            except OSError: return
            time.sleep(.07)
    t=threading.Thread(target=drip); t.start()
    try:
        with pytest.raises(TimeoutError): _recv_exact(a,4,time.monotonic()+.12)
        assert time.monotonic()-started<.3
    finally: a.close(); b.close(); t.join()


def test_generic_adapter_requires_real_identity_marker_and_unittest_results():
    assert not validate('generic-exact-argv','req-1',('x',),'EG_TEST:req-1:PASS\n')['passed']
    assert not validate('python-unittest','req-1',('/usr/bin/python3','-m','unittest','-v','x'),'Ran 1 test in 0.01s\nOK\n')['passed']
    evidence=validate('python-unittest','suite',('/usr/bin/python3','-m','unittest','-v','test_a.TestA'),
                      'test_ok (test_a.TestA) ... ok\n\nRan 1 test in 0.001s\n\nOK\n')
    assert evidence['passed'] and evidence['observed_test_ids']==['test_ok (test_a.TestA)']
    skipped=validate('python-unittest','suite',('/usr/bin/python3','-m','unittest','-v','x'),
                     'test_ok (x) ... skipped\n\nRan 1 test in 0.001s\n\nOK (skipped=1)\n')
    assert not skipped['passed']
