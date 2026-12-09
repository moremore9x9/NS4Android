#!/usr/bin/env python3
"""Seleciona quatro cenários funcionais no runner comum; um replay seletivo."""
import argparse,datetime as dt,sys
sys.dont_write_bytecode=True
from run_phase11c6 import HERE,run
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',default=str(HERE/'reports/phase11c8'/dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')));p.add_argument('--ndk');p.add_argument('--serial');p.add_argument('--smoke',action='store_true');p.add_argument('--stage',choices=['threadmanager-return','sdk-progress'],default='threadmanager-return');p.add_argument('--only-negative',action='append',default=[]);a=p.parse_args();a.phase='11c8';raise SystemExit(not run(a))
