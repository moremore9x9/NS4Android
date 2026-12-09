#!/usr/bin/env python3
"""Test-only NS4PAD1 producer. Isolated per guest attempt."""
import hashlib
import json
import os
import re
import select
import shlex
import stat
import struct
import subprocess
import threading
import time
from pathlib import Path


def language_frame(data):
    """Reconhece o menu mostrado na captura física 1W, inclusive com o indicador animado."""
    pitch = 1120 * 4
    if len(data) != 180 + pitch * 630:
        return
    magic, version, w, h, stride, fmt, size, high, low, nvmap, slot, *_ = struct.unpack_from('!13I', data)
    if (magic, version, w, h, stride, fmt, size) != (0x4e533446, 1, 1120, 630, pitch, 1, pitch * 630):
        return
    if not (high or low) or not nvmap or slot >= 16:
        return
    pixels = memoryview(data)[180:]
    digest = hashlib.sha256(pixels).hexdigest()
    if digest.encode('ascii') != data[116:180]:
        return
    labels = b''.join(pixels[y*pitch+510*4:y*pitch+610*4] for y in range(295,414))
    # Máscara das letras fixas do rodapé. A animação do seletor não entra.
    mask = bytes(min(labels[i:i+3]) >= 160 for i in range(0,len(labels),4))
    if hashlib.sha256(mask).hexdigest() != 'f37c018349be7b1942392fd4ed66c9326e36b1148c3881247132a5713234c415':
        return
    def glow(y):
        score = 0
        for row in range(y,y+9):
            for x in range(502,518):
                i=row*pitch+x*4
                r,g,b=pixels[i:i+3]
                score += r>g+20 and g>b+25 and r>120
        return score
    top, second = glow(219), glow(245)
    selected = 'English' if top>16 and second<8 else 'Français' if second>16 and top<8 else None
    return (high<<32)|low, digest, selected


class ScriptedPad:
    def __init__(self, language_confirm=False):
        self.object = None
        self.action_seq = 0
        self.selected = False
        self.pop_at = None
        self.vi = 0
        self.pop_vi = None
        self.a_at = None
        self.plus_at = None
        self.events = []
        self.language_pulse_until = 0
        self.language_hid_seen = False
        self.language_initial = None
        self.language_changed = False
        self.language_candidate = 0
        self.language_composed = False
        self.language_button = 1 if language_confirm else 1 << 15
        self.manual_serial = 0
        self.manual_buttons = 0
        self.manual_until = 0

    def manual_press(self, serial, buttons, duration_ms, now):
        if (not self.manual_serial < serial < 1 << 64 or not 0 < buttons <= 0xffff
                or not 100 <= duration_ms <= 20000 or now < self.language_pulse_until
                or now < self.manual_until):
            return
        self.manual_serial = serial
        self.manual_buttons = buttons
        self.manual_until = now + duration_ms / 1000
        self.events.append({'event': 'manual_pad_press', 'serial': serial, 'buttons': buttons,
                            'duration_ms': duration_ms, 'vi': self.vi})

    def observe(self, line, now, ns):
        fields = dict(re.findall(r'(\w+)=([^\s]+)', line))
        obj = fields.get('object')
        if line.startswith('VI_COLOR_COVERAGE '):
            self.vi = max(self.vi, int(fields.get('seq', '0')))
            if self.language_composed and int(fields.get('rgb_nonzero', '0'))>=44000:
                self.language_candidate = self.vi
        elif fields.get('draws')=='12' and (line.startswith('MAXWELL_BATCH_COMMIT ') or
              (line.startswith('MAXWELL_LIVE_SINGLE_PASS ') and fields.get('guest_commit')=='1')):
            self.language_composed=True
        elif line.startswith('AM_CONTROLLER_INPUT_ARMED ') and self.object is None and obj:
            self.object = obj
            self.action_seq = ns
            self.events.append({'event': 'scripted_confirm', 'object': obj, 'action_seq': ns})
        elif (line.startswith('AM_CONTROLLER_COMPLETED ') and obj == self.object
              and self.action_seq and fields.get('outcome') == 'live_selected'
              and fields.get('action_seq') == str(self.action_seq)):
            self.selected = True
            self.events.append({'event': 'confirmation_acknowledged', 'object': obj})
        elif (line.startswith('AM_CONTROLLER_POP ') and self.selected and obj == self.object
              and self.pop_at is None):
            self.pop_at, self.pop_vi = now, self.vi
            self.events.append({'event': 'selected_response_popped', 'object': obj, 'vi': self.vi})
        elif line.startswith('HID_LIVE_BUTTONS '):
            buttons=fields.get('buttons')
            self.events.append({'event': 'hid_publication', 'buttons': buttons})
            if (self.language_initial is not None and not self.language_hid_seen
                    and buttons == format(self.language_button, 'x')):
                self.language_hid_seen=True
                if self.language_button != 1:
                    self.language_pulse_until=min(self.language_pulse_until,now+1.0)

    def observe_language(self, frame, now):
        if frame is None:
            return
        sequence, digest, selected = frame
        if self.language_initial is None and selected == 'English':
            self.language_initial = sequence
            # A publicação só ocorre quando o producer consegue o mutex HLE.
            # O A solicitado na tela cobre vários quadros do backend de validação.
            confirm = self.language_button == 1
            self.language_pulse_until = now + (28.0 if confirm else 6.0)
            self.events.append({'event': 'language_test_A' if confirm else 'language_test_down',
                                'vi': sequence, 'rgba_sha256': digest})
        elif (self.language_button != 1 and self.language_initial is not None and sequence > self.language_initial
              and selected == 'Français' and not self.language_changed):
            self.language_changed = True
            self.language_pulse_until = now
            self.events.append({'event': 'language_selection_changed', 'vi': sequence, 'rgba_sha256': digest})

    def sample(self, now, ns):
        bits = 0
        if self.pop_at is not None:
            if self.a_at is None and now >= self.pop_at + .5:
                self.a_at = now
                self.events.append({'event': 'scripted_A', 'sequence': ns})
            if self.a_at is not None:
                if now < self.a_at + .4:
                    bits = 1
                elif self.plus_at is None and now >= self.a_at + 5 and self.vi == self.pop_vi:
                    self.plus_at = now
                    self.events.append({'event': 'scripted_plus', 'sequence': ns})
            if self.plus_at is not None and now < self.plus_at + .4:
                bits = 1 << 10
        if now < self.language_pulse_until:
            bits |= self.language_button
        if now < self.manual_until:
            bits = self.manual_buttons
        return f'NS4PAD1 {ns} {self.action_seq} {int(bool(self.action_seq))} {bits} 0 0 0 0\n'


class AutoPad:
    """Owns only its attempt directory, never touches manual bridge or global policies."""
    def __init__(self, serial, remote, attempt, report, *, live_controls=False):
        self.adb = ['adb', '-s', serial]
        self.remote = remote
        self.directory = f'{remote}/auto-pad-{attempt}'
        self.path = self.directory + '/state'
        self.report = Path(report)
        self.control = self.report.with_suffix('.control') if live_controls else None
        language_mode = os.getenv('NS4_TEST_LANGUAGE_INPUT')
        self.machine = ScriptedPad(language_confirm=language_mode == 'confirm')
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.errors = []
        self.threads = []
        self.proc = None
        self.language_test = language_mode in ('1', 'confirm')

    def __enter__(self):
        # The runner never retries an executed guest; clear only its own attempt log.
        setup = f'umask 077; : > {shlex.quote(self.remote + "/stderr")}'
        subprocess.run(self.adb + ['shell', '-T', setup], check=True, timeout=10, capture_output=True)
        script = f'''set -e
umask 077
dir={shlex.quote(self.directory)}
mkdir "$dir"
trap 'rm -f "$dir/state" "$dir/next"; rmdir "$dir"' EXIT
trap 'exit 1' HUP INT TERM
printf 'AUTO_PAD_READY\\n'
while IFS= read -r sample; do
  printf '%s\\n' "$sample" > "$dir/next"
  mv -f "$dir/next" "$dir/state"
done
'''
        self.proc = subprocess.Popen(self.adb + ['shell', '-T', script], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
        try:
            if not select.select([self.proc.stdout], [], [], 8)[0] or self.proc.stdout.readline() != b'AUTO_PAD_READY\n':
                raise RuntimeError('auto pad não iniciou; nenhum guest lançado')
            self.proc.stdin.write(self.machine.sample(time.monotonic(), time.monotonic_ns()).encode('ascii'))
            for fn in (self._heartbeat, self._monitor):
                t = threading.Thread(target=fn, daemon=True)
                t.start()
                self.threads.append(t)
            # Verify that the producer actually published a neutral sample before launch.
            verified = False
            for _ in range(5):
                if self.stop.is_set():
                    break
                check = subprocess.run(self.adb + ['shell', '-T', 'cat '+shlex.quote(self.path)],
                                       capture_output=True, timeout=3)
                if check.returncode == 0 and re.fullmatch(rb'NS4PAD1 [1-9][0-9]* 0 0 0 0 0 0 0\n', check.stdout):
                    verified = True
                    break
                time.sleep(.1)
            if not verified:
                raise RuntimeError('auto pad não publicou amostra neutra; nenhum guest lançado')
            print('AUTO_INPUT_READY test-only', flush=True)
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def _heartbeat(self):
        try:
            while not self.stop.wait(.10):
                with self.lock:
                    old = len(self.machine.events)
                    now = time.monotonic()
                    if self.control is not None:
                        try:
                            fd = os.open(self.control, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
                            with os.fdopen(fd, 'rb') as source:
                                command = source.read(65) if stat.S_ISREG(os.fstat(fd).st_mode) else b''
                        except OSError:
                            command = b''
                        if match := re.fullmatch(rb'([0-9]{1,20}) ([0-9]{1,5}) ([0-9]{1,5})\n', command):
                            self.machine.manual_press(*map(int, match.groups()), now)
                    line = self.machine.sample(now, time.monotonic_ns())
                    events = self.machine.events[old:]
                if self.proc.poll() is not None or not select.select([], [self.proc.stdin], [], .2)[1]:
                    raise RuntimeError('heartbeat ADB indisponível')
                self.proc.stdin.write(line.encode('ascii'))
                for event in events:
                    print('AUTO_INPUT '+event['event'], flush=True)
        except (OSError, RuntimeError) as e:
            self.errors.append(str(e))
            self.stop.set()

    def _monitor(self):
        # Independent of heartbeat. Re-read selected records to avoid losing lines.
        pattern = '^AM_CONTROLLER_(INPUT_ARMED|COMPLETED|POP) |^VI_COLOR_COVERAGE |^HID_LIVE_BUTTONS '
        if self.language_test:
            pattern += '|^MAXWELL_BATCH_COMMIT draws=12 |^MAXWELL_LIVE_SINGLE_PASS .* draws=12 .* guest_commit=1$'
        cmd = f'grep -E {shlex.quote(pattern)} {shlex.quote(self.remote + "/stderr")} || true'
        seen = []
        language_checked = 0
        try:
            while not self.stop.wait(.65):
                try:
                    p = subprocess.run(self.adb + ['shell', '-T', cmd], capture_output=True, timeout=3)
                except subprocess.TimeoutExpired:
                    continue
                if p.returncode:
                    continue
                text = p.stdout.decode(errors='replace')
                lines = text.splitlines() if text.endswith('\n') else text.splitlines()[:-1]
                # grep may append a newline to an in-progress record. Do not
                # commit a truncated selected line to the dedup prefix.
                if lines and not re.search(r'(?:style=FullKey|action_seq=\d+|bytes=\d+|pixels=\d+|buttons=[0-9a-f]+|guest_commit=1)$', lines[-1]):
                    lines.pop()
                if lines[:len(seen)] != seen:
                    continue
                with self.lock:
                    old = len(self.machine.events)
                    for line in lines[len(seen):]:
                        self.machine.observe(line, time.monotonic(), time.monotonic_ns())
                    candidate = self.machine.language_candidate
                    check_language = self.language_test and candidate>language_checked and not self.machine.language_changed
                if check_language:
                    language_checked=candidate
                    try:
                        path=shlex.quote(self.remote+'/vi-snapshot.rgba')
                        capture=subprocess.run(self.adb + ['exec-out',f'head -c 2822581 {path}'],
                                               capture_output=True,timeout=3)
                        if capture.returncode==0:
                            frame=language_frame(capture.stdout)
                            with self.lock:
                                self.machine.observe_language(frame,time.monotonic())
                    except subprocess.TimeoutExpired:
                        pass
                with self.lock:
                    events = self.machine.events[old:]
                for event in events:
                    if event['event'] != 'hid_publication':
                        print('AUTO_INPUT '+event['event'], flush=True)
                seen = lines
        except (OSError, ValueError) as e:
            self.errors.append(str(e))
            self.stop.set()

    def __exit__(self, *_):
        self.stop.set()
        for t in self.threads:
            t.join(timeout=4)
        if self.proc:
            try:
                self.proc.stdin.close()
            except OSError:
                pass
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3)
            self.proc.stdout.close()
        self.report.parent.mkdir(parents=True, exist_ok=True)
        self.report.write_text(json.dumps({'mode': 'scripted-test-only', 'events': self.machine.events,
            'errors': self.errors, 'selected_ack': self.machine.selected,
            'selected_pop': self.machine.pop_at is not None}, indent=2) + '\n')
