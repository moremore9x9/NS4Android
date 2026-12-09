#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="${NS4_PROJECT_ROOT:-$HOME/Project-NS4Android}"
EXEFS="$PROJECT/private/extracted/exefs"
SDK="${SDK_NSO:-$EXEFS/sdk}"
NDK="${ANDROID_NDK_HOME:-$HOME/Android/Sdk/ndk/28.2.13676358}"
SERIAL="${ADB_SERIAL:-}"
TOOLBIN="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin"
CXX="$TOOLBIN/aarch64-linux-android28-clang++"
[[ -r "$SDK" ]] || { echo "ERRO: SDK original nao encontrado: $SDK" >&2; exit 2; }

printf '\n=== 1/4 CONTRATO ORIGINAL E RELOCACOES DO SDK ===\n'
python3 "$ROOT/inspect_threadid.py" "$SDK"
python3 "$ROOT/pack_segments.py" "$SDK"
python3 "$ROOT/build_reloc_manifest.py" "$SDK" "$ROOT/sdk_sections.bin"
if [[ "${NS4_OFFLINE_ONLY:-0}" == "1" ]]; then
  echo 'OFFLINE: validacao e manifesto preparados; nenhum teste Android executado.'
  exit 0
fi
[[ -x "$CXX" ]] || { echo "ERRO: NDK nao encontrado: $CXX" >&2; exit 2; }
command -v adb >/dev/null || { echo 'ERRO: adb indisponivel' >&2; exit 2; }
[[ -n "$SERIAL" ]] || { echo 'ERRO: defina ADB_SERIAL' >&2; exit 2; }
command -v timeout >/dev/null || { echo 'ERRO: timeout indisponivel' >&2; exit 2; }

printf '\n=== 2/4 COMPILACAO NDK ===\n'
"$CXX" -std=c++17 -O2 -Wall -Wextra -Werror -fPIE -pie \
  -fno-omit-frame-pointer -static-libstdc++ \
  -o "$ROOT/ns4_nce_tls_return_android" "$ROOT/tls_return_probe.cpp" "$ROOT/guest_entry.S"
"$TOOLBIN/llvm-readelf" -h "$ROOT/ns4_nce_tls_return_android" | grep -E 'Class:|Machine:|Type:'
if "$TOOLBIN/llvm-readelf" -d "$ROOT/ns4_nce_tls_return_android" | grep -q 'NEEDED.*libc++_shared\.so'; then
  echo 'ERRO: binario ainda requer libc++_shared.so' >&2;exit 2
fi

printf '\n=== 3/4 ADB ===\n'
adb -s "$SERIAL" get-state
adb -s "$SERIAL" push "$ROOT/ns4_nce_tls_return_android" /data/local/tmp/ns4_nce_tls_return_android
adb -s "$SERIAL" push "$ROOT/sdk_sections.bin" /data/local/tmp/ns4_nce_tls_return_sections.bin
adb -s "$SERIAL" shell chmod 700 /data/local/tmp/ns4_nce_tls_return_android

printf '\n=== 4/4 MATRIZ NCE 10 (12 CENARIOS) ===\n'
LOG="$ROOT/android_execution.log"
CASE_LOG="$ROOT/android_case.tmp.log"
: > "$LOG"
trap 'rm -f "$CASE_LOG"' EXIT
passed=0; failed=0
for base in 0x7000000000 0x7100000000; do
  for priority in 44 63; do
    for mode in pre-tls post-tls full-return; do
      echo "--- mode=$mode base=$base priority=$priority ---" | tee -a "$LOG"
      set +e
      timeout 45s adb -s "$SERIAL" shell "/data/local/tmp/ns4_nce_tls_return_android /data/local/tmp/ns4_nce_tls_return_sections.bin $mode $base $priority" 2>&1 | tee "$CASE_LOG" | tee -a "$LOG"
      rc=${PIPESTATUS[0]}
      set -e
      if ((rc==0)) && grep -Eq '^PASS: (entrada e 3 SVCs originais|MRS virtualizado|ThreadManagerImpl ORIGINAL)' "$CASE_LOG"; then
        ((passed+=1))
      else
        ((failed+=1))
        echo "AVISO: FAIL mode=$mode base=$base priority=$priority rc=$rc" | tee -a "$LOG"
      fi
    done
  done
done
printf '\nMATRIZ NCE10: sucessos=%d falhas=%d log=%s\n' "$passed" "$failed" "$LOG"
echo 'MRS/MSR guest virtualizados em BRK privados; o RET original alcança uma landing pad RX. Nao prova startup geral.'
if ((failed>0)); then exit 1; fi
