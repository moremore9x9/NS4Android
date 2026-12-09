#!/usr/bin/env bash
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$src/../.." && pwd)
cache=${1:-"$root/nce-runtime/build/intermediate1z/shader-bundle-title-atlas-complete"}
supplemental=${2:-"$root/nce-runtime/build/intermediate2a/staged-supplemental"}
package=org.ns4.game
content=files/content
program="$root/private/package/0b489fe1dbb8ccddca84832f6296e838.nca"
expected=0b489fe1dbb8ccddca84832f6296e8385bea05c77c53791c30afabfe585dd8d1
[[ -f "$cache/shader_pairs.v1" && -f "$program" ]]
[[ -f "$supplemental/atlas2-vertexb.spv" && -f "$supplemental/mrt-fragment.spv" ]]
adb shell run-as "$package" mkdir -p files/shaders/cache "$content/exefs"
put_small() {
  local source=$1 destination=$2
  adb shell -T "run-as $package sh -c 'umask 077; cat > $destination.tmp && mv $destination.tmp $destination'" < "$source"
}
for mod in main rtld sdk subsdk0 subsdk1 subsdk2 main.npdm; do
  put_small "$root/private/extracted/exefs/$mod" "$content/exefs/$mod"
done
for key in prod.keys title.keys; do
  put_small "$root/private/original/$key" "files/$key"
done
put_small "$root/private/metadata/cnmt/Application_01006cf00cf60000.cnmt" files/base.cnmt
put_small "$root/private/package/01006cf00cf60000000000000000000a.tik" files/base.tik
for spv in "$cache"/*.spv "$cache"/shader_pairs.v1; do put_small "$spv" "files/shaders/${spv##*/}"; done
for spv in "$cache"/cache/*.spv; do put_small "$spv" "files/shaders/cache/${spv##*/}"; done
for spv in "$supplemental"/*.spv; do put_small "$spv" "files/shaders/${spv##*/}"; done
if adb shell run-as "$package" test -f "$content/program.nca"; then
  echo "Program NCA já provisionado. O aplicativo valida o CNMT e os blocos IVFC consumidos."
else
  start=$(date +%s)
  adb shell -T "run-as $package sh -c 'umask 077; set -C; cat > $content/program.nca.partial'" < "$program"
  device_digest=$(adb shell run-as "$package" sha256sum "$content/program.nca.partial" | cut -d' ' -f1)
  if [[ "$device_digest" != "$expected" ]]; then
    echo "SHA-256 incorreto. A cópia parcial foi preservada para inspeção." >&2
    exit 1
  fi
  adb shell run-as "$package" mv "$content/program.nca.partial" "$content/program.nca"
  echo "Program NCA autenticado no POCO em $(( $(date +%s) - start )) s."
fi
