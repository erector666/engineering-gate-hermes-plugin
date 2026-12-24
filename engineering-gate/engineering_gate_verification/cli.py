import argparse
from .worker import serve

def main():
    p=argparse.ArgumentParser(); p.add_argument('--socket',required=True); p.add_argument('--supervisor-uid',required=True,type=int); a=p.parse_args(); serve(a.socket,allowed_supervisor_uid=a.supervisor_uid)
if __name__=='__main__': main()
