#!/usr/bin/env python3
"""Inicia o receptor NS4 existente, valida UID/socket/surface antes do boot."""
import re
import secrets
import shlex
import subprocess
import time

PACKAGE = 'org.ns4.debugviewer'


def package_uid(output):
    matches = re.findall(r'^package:org\.ns4\.debugviewer\s+uid:(\d+)\s*$', output, re.M)
    if len(matches) != 1 or int(matches[0]) < 10000:
        raise ValueError('viewer ausente ou UID inválido')
    return int(matches[0])


def ready_log(output, uid):
    match = re.search(r'listener_ready transport=tcp-loopback port=([0-9]+) uid='+str(uid)+r'(?:\s|$)', output)
    if match and 'surface_ready' in output and 1 <= int(match[1]) <= 65535:
        return int(match[1])
    return None


def start_viewer(serial, record):
    adb = ['adb', '-s', serial]
    uid = package_uid(record(adb+['shell','cmd','package','list','packages','--user','0','-U',PACKAGE], 'viewer/package.json')['stdout'])
    token = secrets.token_hex(32)
    # App-private session credential. Não registrar o token no relatório.
    provision = 'umask 077; mkdir -p files && printf %s '+shlex.quote(token)+' > files/vi-session-token'
    try:
        subprocess.run(adb+['shell', 'run-as '+PACKAGE+' sh -c '+shlex.quote(provision)],check=True,capture_output=True,timeout=10)
    except subprocess.SubprocessError:
        raise ValueError('não foi possível provisionar sessão privada do viewer') from None
    start = record(adb+['shell','am','start','-W','-S','--user','0','-n',PACKAGE+'/.Viewer','--ez','snapshot','false'], 'viewer/start.json')['stdout']
    if 'Error:' in start or 'Status: ok' not in start:
        raise ValueError('Activity viewer não iniciou: '+start)
    for i in range(20):
        proc = subprocess.run(adb+['shell','pidof',PACKAGE],capture_output=True,text=True,timeout=5)
        pid = proc.stdout.strip()
        if proc.returncode==0 and re.fullmatch(r'[1-9][0-9]*',pid):
            log = record(adb+['logcat','-d','--pid='+pid,'-s','NS4Viewer:I'],f'viewer/ready-{i}.json')['stdout']
            port = ready_log(log,uid)
            if port:
                return uid,port,token
        time.sleep(.25)
    raise ValueError('viewer sem listener_ready/surface_ready; instalar APK 1Q antes do boot')
