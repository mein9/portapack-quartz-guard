#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAYHEM_VERSION="${MAYHEM_VERSION:-v2.4.0}"
MAYHEM_DIR="${MAYHEM_DIR:-$ROOT_DIR/mayhem-firmware}"
ARM_GCC_DIR="${ARM_GCC_DIR:-$ROOT_DIR/.toolchain/arm-gcc-9.2.1}"
WORK_DIR="$ROOT_DIR/build"
OUT_PPMA="$ROOT_DIR/dist/quartz_guard.ppma"

ARM_GCC_URL="https://armkeil.blob.core.windows.net/developer/Files/downloads/gnu-rm/9-2019q4/gcc-arm-none-eabi-9-2019-q4-major-x86_64-linux.tar.bz2"

if [[ ! -x "$ARM_GCC_DIR/bin/arm-none-eabi-gcc" ]]; then
    echo "==> Downloading ARM GCC 9-2019-q4-major (9.2.1) into $ARM_GCC_DIR..."
    mkdir -p "$ARM_GCC_DIR"
    curl -fL "$ARM_GCC_URL" | tar --strip-components=1 -xj -C "$ARM_GCC_DIR"
fi
export PATH="$ARM_GCC_DIR/bin:$PATH"
echo "==> Toolchain: $(arm-none-eabi-gcc --version | head -n 1)"

if [[ ! -d "$MAYHEM_DIR/.git" ]]; then
    echo "==> Cloning portapack-mayhem/mayhem-firmware @ $MAYHEM_VERSION..."
    git clone --depth 1 --branch "$MAYHEM_VERSION" --recurse-submodules --shallow-submodules \
        https://github.com/portapack-mayhem/mayhem-firmware.git "$MAYHEM_DIR"
fi

cp "$ROOT_DIR/baseband/proc_quartz_guard.hpp" "$MAYHEM_DIR/firmware/baseband/proc_quartz_guard.hpp"
cp "$ROOT_DIR/baseband/proc_quartz_guard.cpp" "$MAYHEM_DIR/firmware/baseband/proc_quartz_guard.cpp"
if ! grep -q "DeclareTargets(PQGD quartz_guard)" "$MAYHEM_DIR/firmware/baseband/CMakeLists.txt"; then
    python3 - "$MAYHEM_DIR/firmware/baseband/CMakeLists.txt" << 'PYEOF'
import sys
p = sys.argv[1]
txt = open(p).read()
anchor = "DeclareTargets(PTSK time_sink)"
assert anchor in txt, "Could not find DeclareTargets(PTSK time_sink) anchor"
snippet = anchor + "\n\n### Quartz Guard Spoof Detector\n\nset(MODE_CPPSRC\n\tproc_quartz_guard.cpp\n)\nDeclareTargets(PQGD quartz_guard)\n"
open(p, "w").write(txt.replace(anchor, snippet, 1))
PYEOF
fi

export VERSION_STRING="$MAYHEM_VERSION"
VERSION_MD5="0x$(echo "$MAYHEM_VERSION" | md5sum | head -c 8)"
echo "==> Building stock $MAYHEM_VERSION baseline (VERSION_MD5=$VERSION_MD5) + PQGD.bin..."

mkdir -p "$MAYHEM_DIR/build"
cmake -G Ninja -S "$MAYHEM_DIR" -B "$MAYHEM_DIR/build"
ninja -C "$MAYHEM_DIR/build" -j"$(nproc)" firmware/baseband/PQGD.bin application

echo "==> Linking and packaging $OUT_PPMA..."
python3 "$ROOT_DIR/scripts/pack_ppma.py" \
    --mayhem-dir "$MAYHEM_DIR" \
    --mayhem-build-dir "$MAYHEM_DIR/build" \
    --app-dir "$ROOT_DIR/app" \
    --m4-bin "$MAYHEM_DIR/build/firmware/baseband/PQGD.bin" \
    --stock-elf "$MAYHEM_DIR/build/firmware/application/application.elf" \
    --work-dir "$WORK_DIR" \
    --output "$OUT_PPMA" \
    --version-string "$MAYHEM_VERSION" \
    --version-md5 "$VERSION_MD5"
