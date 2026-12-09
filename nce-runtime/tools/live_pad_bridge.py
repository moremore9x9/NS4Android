#!/usr/bin/env python3
"""Explicit interactive keyboard -> diagnostic FullKey on the Android shell.
No simulated presses, no root, no capture of keys outside this terminal.
"""
import os
import select
import subprocess
import sys
import termios
import time
import tty

# Switch2pc's file source, with private atomic snapshots and a heartbeat.
REMOTE = r'''set -e
umask 077
dir=/data/local/tmp/ns4-live-pad
mkdir "$dir" || exit 1
trap 'rm -f "$dir/state" "$dir/next"; rmdir "$dir"' EXIT
trap 'exit 1' HUP INT TERM
printf 'NS4PAD bridge ready\n'
while IFS= read -r sample; do
  printf '%s\n' "$sample" > "$dir/next"
  mv -f "$dir/next" "$dir/state"
done
'''
# Terminal keys are pulses, not physical key-up events; enough for menu probes.
BUTTONS = dict(zip('jkuonbqezcpm1234', range(16)))
AXES = ({'a': -32767, 'd': 32767}, {'s': -32767, 'w': 32767},
        {'f': -32767, 'h': 32767}, {'g': -32767, 't': 32767})


def main():
    if not sys.stdin.isatty():
        raise SystemExit('Execute em um terminal interativo.')
    fd = sys.stdin.fileno()
    previous = termios.tcgetattr(fd)
    remote = subprocess.Popen(['adb', 'shell', '-T', REMOTE], stdin=subprocess.PIPE)
    pressed = {}
    action_seq = action = 0
    print('Enter: confirmar applet | Backspace: cancelar | Ctrl+C: encerrar')
    print('WASD: analógico E | FHTG: analógico D | J/K/U/O: A/B/X/Y')
    print('N/B: L3/R3 | Q/E: L/R | Z/C: ZL/ZR | P/M: +/- | 1/2/3/4: esquerda/cima/direita/baixo', flush=True)
    try:
        tty.setcbreak(fd)
        while remote.poll() is None:
            if select.select([fd], [], [], 0.08)[0]:
                for key in os.read(fd, 128).decode('ascii', errors='ignore').lower():
                    if key in ('\r', '\n', '\x7f', '\x08'):
                        action_seq = time.monotonic_ns()
                        action = 1 if key in ('\r', '\n') else 2
                        print('Seleção solicitada' if action == 1 else 'Cancelamento solicitado', flush=True)
                    elif key in BUTTONS or any(key in axis for axis in AXES):
                        pressed[key] = time.monotonic() + 0.30
            now = time.monotonic()
            pressed = {key: end for key, end in pressed.items() if end > now}
            bits = sum(1 << BUTTONS[key] for key in pressed if key in BUTTONS)
            axes = [sum(value for key, value in axis.items() if key in pressed) for axis in AXES]
            line = ' '.join(map(str, ('NS4PAD1', time.monotonic_ns(), action_seq, action, bits, *axes))) + '\n'
            remote.stdin.write(line.encode('ascii'))
            remote.stdin.flush()
            # Limit bursts if input is constantly readable.
            time.sleep(0.02)
    except KeyboardInterrupt:
        pass
    except BrokenPipeError:
        raise SystemExit('Bridge ADB desconectado.')
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, previous)
        try:
            remote.stdin.close()
        except BrokenPipeError:
            pass
        try:
            remote.wait(timeout=3)
        except subprocess.TimeoutExpired:
            remote.terminate()
            remote.wait(timeout=3)
    if remote.returncode not in (0, -15, 130):
        raise SystemExit(f'Bridge encerrou com código {remote.returncode}.')


if __name__ == '__main__':
    main()
