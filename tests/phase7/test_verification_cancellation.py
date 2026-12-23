import os, subprocess, sys, threading, time
from pathlib import Path
from engineering_gate_verification.worker import _stream

def test_worker_kills_process_group_on_concurrent_cancellation(tmp_path):
    marker=tmp_path/'cancel'; proc=subprocess.Popen([sys.executable,'-c','import time; time.sleep(30)'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
    def cancel():
        time.sleep(.15); marker.write_text('cancel')
    thread=threading.Thread(target=cancel); thread.start(); start=time.monotonic()
    code,timed,over,cancelled,retained,digests=_stream(proc,4096,time.monotonic()+5,str(marker)); thread.join()
    assert cancelled and code is not None and time.monotonic()-start<2
    assert proc.poll() is not None
