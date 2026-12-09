#!/usr/bin/env bash
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$src/../.." && pwd)
sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-"$HOME/Android/Sdk"}}
tools="$sdk/build-tools/${NS4_BUILD_TOOLS:-36.0.0}"
platform="$sdk/platforms/${NS4_ANDROID_PLATFORM:-android-37.0}/android.jar"
ndk=${ANDROID_NDK_HOME:-"$sdk/ndk/28.2.13676358"}
out=${NS4_GAME_BUILD_DIR:-"$root/nce-runtime/build/intermediate2a"}
mkdir -p "$out"
out=$(cd "$out" && pwd)
# Não reutilizar classes/dex de um build anterior. Manter a saída anterior
# intacta até que o APK candidato seja assinado e verificado.
stage=$(mktemp -d "$out/apk-stage.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/classes" "$stage/package/lib/arm64-v8a"
cmake -S "$root/nce-runtime" -B "$out/android" -DCMAKE_BUILD_TYPE=Release \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26 -DNS4_BUILD_ANDROID_GAME=ON \
  -DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake"
cmake --build "$out/android" --target ns4game -j "${NS4_JOBS:-6}"
javac --release 8 -classpath "$platform" -d "$stage/classes" "$src/GameActivity.java" "$src/FrameRateWindow.java"
mapfile -t classes < <(find "$stage/classes" -name '*.class')
"$tools/d8" --min-api 26 --lib "$platform" --output "$stage/package" "${classes[@]}"
"$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip" --strip-debug \
  "$out/android/libns4game.so" -o "$stage/package/lib/arm64-v8a/libns4game.so"
"$tools/aapt" package -f -M "$src/AndroidManifest.xml" -I "$platform" -F "$stage/ns4game-unsigned.apk"
(cd "$stage/package" && "$tools/aapt" add "$stage/ns4game-unsigned.apk" classes.dex lib/arm64-v8a/libns4game.so)
"$tools/zipalign" -f 4 "$stage/ns4game-unsigned.apk" "$stage/ns4game-aligned.apk"
if [[ ! -f "$out/ns4game.keystore" ]]; then
  keytool -genkeypair -keystore "$out/ns4game.keystore" -storepass android -keypass android \
    -alias ns4game -dname 'CN=NS4 Android development' -keyalg RSA -validity 3650
fi
"$tools/apksigner" sign --ks "$out/ns4game.keystore" --ks-pass pass:android \
    --out "$stage/ns4game.apk" "$stage/ns4game-aligned.apk"
"$tools/apksigner" verify "$stage/ns4game.apk"
mv -f -- "$stage/ns4game.apk" "$out/ns4game.apk"
sha256sum "$out/ns4game.apk"
if [[ ${1:-} == --install ]]; then
  adb install -r "$out/ns4game.apk"
  adb shell am start -n org.ns4.game/.GameActivity
fi
