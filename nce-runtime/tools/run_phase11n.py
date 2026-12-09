#!/usr/bin/env python3
"""Alias de módulo e execução original pelo runner compartilhado."""
import argparse,datetime as dt,sys
sys.dont_write_bytecode=True
from run_phase11c6 import HERE,run
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',default=str(HERE/'reports/phase11n'/dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')));p.add_argument('--ndk');p.add_argument('--serial');p.add_argument('--smoke',action='store_true');p.add_argument('--sdk-regression',action='store_true');p.add_argument('--only-negative',action='append',default=[]);a=p.parse_args();a.phase='11n';raise SystemExit(not run(a))
