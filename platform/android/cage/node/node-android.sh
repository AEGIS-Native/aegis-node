#!/bin/bash
# node-android.sh ARCH JOBS: Node.js from its official source for Android, without JIT and without WebAssembly, all its parts inside, 16 KB pages.
# ARCH: arm64 | x64. Run in an empty folder that holds node.tar.xz, llvm/ (the host compiler V8 names in its DEPS), ndk/ and patches/.
set -euo pipefail; A=$1; J=$2; W=$PWD; case $A in arm64) T=aarch64;; x64) T=x86_64;; *) exit 2;; esac
echo "8ee4652b61182ed3770d20d2d2e3ac9cdab571328ebd3f0289359ae2392fbbdd  node.tar.xz" | sha256sum -c
if [ "${3:-}" = again ]; then cd src-$A; else rm -rf src-$A; mkdir src-$A; tar -xJf node.tar.xz -C src-$A --strip-components=1; cd src-$A
for p in ../patches/*.patch; do patch -p1 --no-backup-if-mismatch < "$p"; done
# What Node.js says goes to its own error stream, not into the phone's log.
python3 - <<'P'
p="src/debug_utils.cc"; s=open(p).read(); old='''#elif defined(__ANDROID__)
  if (file == stderr) {
    __android_log_print(ANDROID_LOG_ERROR, "nodejs", "%s", str.data());
    return;
  }
#endif'''; assert s.count(old)==1; open(p,"w").write(s.replace(old,"#endif"))
P
fi # "again": the folder as it stands, only what changed is built
B=$W/ndk/toolchains/llvm/prebuilt/linux-x86_64/bin; H=$W/llvm/bin
export CC=$B/$T-linux-android29-clang CXX=$B/$T-linux-android29-clang++ AR=$B/llvm-ar CC_host=$H/clang CXX_host=$H/clang++ LINK_host=$H/clang++ AR_host=$H/llvm-ar
[ -x "$AR_host" ] || export AR_host=ar
$CC -O2 -fPIC -c -o $W/cpufeatures-$A.o $W/ndk/sources/android/cpufeatures/cpu-features.c # zlib asks it which processor this is; gyp does not know it
# Node.js needs our wall by name, so Android's loader runs it first; without that file nothing starts. Here an empty one stands for it.
mkdir -p $W/stub-$A; echo 'int aegis_node_wall_stands_here;' | $CC -shared -fPIC -x c - -Wl,-soname,libaegis_node_wall.so -o $W/stub-$A/libaegis_node_wall.so
export LDFLAGS="-L$W/stub-$A -Wl,--push-state,--no-as-needed -laegis_node_wall -Wl,--pop-state $W/cpufeatures-$A.o -static-libstdc++ -Wl,-z,max-page-size=16384 -Wl,--gc-sections -Wl,--icf=safe -Wl,--pack-dyn-relocs=android+relr -Wl,--use-android-relr-tags" GYP_DEFINES="target_arch=$A v8_target_arch=$A android_target_arch=$A host_os=linux OS=android android_ndk_path=$W/ndk"
./configure --dest-cpu=$A --dest-os=android --cross-compiling --ninja --v8-lite-mode --without-npm --without-corepack --without-amaro --openssl-no-asm
ninja -C out/Release -j $J node
cp out/Release/node ../node-$A.full; $B/llvm-strip -o ../node-$A ../node-$A.full; cp LICENSE ../LICENSE-node
$B/llvm-readelf -lW ../node-$A | awk '$1=="LOAD"{print $NF}' | sort | uniq -c; $B/llvm-readelf -dW ../node-$A | grep NEEDED | tee /dev/stderr | grep -q libaegis_node_wall.so; ls -la ../node-$A; sha256sum ../node-$A
