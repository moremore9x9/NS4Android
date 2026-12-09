#!/usr/bin/env bash
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-"$HOME/Android/Sdk"}}
tools="$sdk/build-tools/${NS4_BUILD_TOOLS:-36.0.0}"
platform="$sdk/platforms/${NS4_ANDROID_PLATFORM:-android-37.0}/android.jar"
ndk=${ANDROID_NDK_HOME:-"$sdk/ndk/28.2.13676358"}
out=${1:-"$src/../../nce-runtime/build/phase11ae/viewer"}
mkdir -p "$out/classes" "$out/apk/lib/arm64-v8a"
out=$(cd "$out" && pwd)
javac --release 8 -classpath "$platform" -d "$out/classes" "$src/Viewer.java"
"$tools/d8" --min-api 26 --lib "$platform" --output "$out/apk" "$out/classes/org/ns4/debugviewer/Viewer.class"
"$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android26-clang"     -O2 -Wall -Wextra -Werror -shared -Wl,-z,max-page-size=16384     "$src/window.c" -landroid -o "$out/apk/lib/arm64-v8a/libns4window.so"
"$tools/aapt" package -f -M "$src/AndroidManifest.xml" -I "$platform" -F "$out/unsigned.apk"
(cd "$out/apk" && "$tools/aapt" add "$out/unsigned.apk" classes.dex lib/arm64-v8a/libns4window.so)
"$tools/zipalign" -f 4 "$out/unsigned.apk" "$out/aligned.apk"
if [[ ! -f "$out/viewer.keystore" ]]; then
  keytool -genkeypair -keystore "$out/viewer.keystore" -storepass android -keypass android     -alias viewer -dname 'CN=NS4 Debug Viewer' -keyalg RSA -validity 3650
fi
"$tools/apksigner" sign --ks "$out/viewer.keystore" --ks-pass pass:android     --out "$out/ns4viewer.apk" "$out/aligned.apk"
