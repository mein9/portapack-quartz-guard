#!/usr/bin/env python3
"""
Links and packages quartz_guard.ppma directly against an unmodified stock
PortaPack Mayhem v2.4.0 application.elf symbol table + PQGD.bin baseband.
"""

import argparse
import struct
import subprocess
import sys
from pathlib import Path


def run(cmd, **kwargs):
    subprocess.check_call(cmd, **kwargs)


def main():
    ap = argparse.ArgumentParser(description="Link and package quartz_guard.ppma")
    ap.add_argument("--mayhem-dir", required=True, type=Path)
    ap.add_argument("--mayhem-build-dir", required=True, type=Path)
    ap.add_argument("--app-dir", required=True, type=Path)
    ap.add_argument("--m4-bin", required=True, type=Path)
    ap.add_argument("--stock-elf", required=True, type=Path)
    ap.add_argument("--work-dir", required=True, type=Path)
    ap.add_argument("--output", required=True, type=Path)
    ap.add_argument("--version-string", default="v2.4.0")
    ap.add_argument("--version-md5", default="0xa6685c6b")
    args = ap.parse_args()

    args.work_dir.mkdir(parents=True, exist_ok=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)

    # 1. Align M4 baseband binary to 8 bytes so UI origin (0x10080000 + len(m4))
    #    matches Cortex-M0 8-byte .text alignment exactly.
    m4_bin = bytearray(args.m4_bin.read_bytes())
    while len(m4_bin) % 8 != 0:
        m4_bin += b"\x00"
    m4_size = len(m4_bin)
    app_origin = 0x10080000 + m4_size
    app_max = 32768 - m4_size
    if app_max <= 1024:
        sys.exit(f"ERROR: M4 baseband too large ({m4_size} bytes)")

    # 2. Strip all .external_app_* sections from stock application.elf.
    stock_core_elf = args.work_dir / "stock_core.elf"
    run(
        [
            "arm-none-eabi-objcopy",
            "--remove-section=.external_app_*",
            str(args.stock_elf),
            str(stock_core_elf),
        ],
        stderr=subprocess.DEVNULL,
    )

    # 3. Compile UI sources with exact Mayhem Cortex-M0 ABI flags (without LTO).
    m = args.mayhem_dir
    mb = args.mayhem_build_dir
    flags = [
        "-mcpu=cortex-m0",
        "-Os",
        "-g",
        "--specs=nano.specs",
        "-specs=nosys.specs",
        "-ffunction-sections",
        "-fdata-sections",
        "-fno-common",
        "-std=c++17",
        "-fno-rtti",
        "-fno-exceptions",
        "-Wall",
        "-Wextra",
        "-Wno-psabi",
        "-mno-thumb-interwork",
        "-mthumb",
        "-DTHUMB",
        "-DCORTEX_USE_FPU=FALSE",
        "-DTHUMB_NO_INTERWORKING",
        "-DTHUMB_PRESENT",
        "-DLPC43XX",
        "-DLPC43XX_M0",
        "-D__NEWLIB__",
        "-DHACKRF_ONE",
        "-DTOOLCHAIN_GCC",
        "-DTOOLCHAIN_GCC_ARM",
        "-D_RANDOM_TCC=0",
        f'-DVERSION_STRING="{args.version_string}"',
        f"-DVERSION_MD5={args.version_md5}",
        "-DGCC_VERSION_MISMATCH=0",
        "-include",
        str(mb / "firmware/flashsize.h"),
    ]
    inc_dirs = [
        m / "firmware/application",
        mb / "firmware/application",
        m / "firmware/common",
        m / "firmware/chibios/os/ports/common/ARMCMx/CMSIS/include",
        m / "firmware/chibios/os/ports/common/ARMCMx",
        m / "firmware/chibios/os/ports/GCC/ARMCMx",
        m / "firmware/chibios-portapack/os/ports/GCC/ARMCMx/LPC43xx_M0",
        m / "firmware/chibios/os/kernel/include",
        m / "firmware/chibios/test",
        m / "firmware/chibios/os/hal/include",
        m / "firmware/chibios-portapack/os/hal/platforms/LPC43xx_M0",
        m / "firmware/chibios-portapack/os/hal/platforms/LPC43xx",
        m / "firmware/chibios-portapack/boards/PORTAPACK_APPLICATION",
        m / "firmware/chibios-portapack/ext/fatfs/src",
        m / "firmware/chibios/os/various",
        m / "hackrf/firmware/libopencm3/include",
        m / "hackrf/firmware/common",
        m / "hackrf/firmware",
        m / "firmware/application/ui",
        m / "firmware/application/hw",
        m / "firmware/application/apps",
        m / "firmware/application/protocols",
        m / "firmware/application/bmps",
        args.app_dir,
    ]
    incs = [f"-I{d}" for d in inc_dirs]

    main_o = args.work_dir / "main.o"
    ui_o = args.work_dir / "ui_quartz_guard.o"
    run(["arm-none-eabi-g++", *flags, *incs, "-c", str(args.app_dir / "main.cpp"), "-o", str(main_o)])
    run(["arm-none-eabi-g++", *flags, *incs, "-c", str(args.app_dir / "ui_quartz_guard.cpp"), "-o", str(ui_o)])

    # 4. Generate exact-origin linker script and link directly against stock core symbols.
    ld_script = args.work_dir / "quartz_guard.ld"
    ld_script.write_text(
        f"""ENTRY(_application_information_quartz_guard)
MEMORY {{
    ram_app (rwx) : ORIGIN = 0x{app_origin:08x}, LENGTH = {app_max}
}}
SECTIONS {{
    .text 0x{app_origin:08x} : ALIGN(4) SUBALIGN(4) {{
        KEEP(*(.external_app.app_quartz_guard.application_information));
        *(.text*)
        *(.rodata*)
        *(.data*)
        *(.bss*)
        *(COMMON)
    }} > ram_app
    /DISCARD/ : {{ *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) *(.comment*) }}
}}
"""
    )

    elf_path = args.work_dir / "quartz_guard.elf"
    map_path = args.work_dir / "quartz_guard.map"
    run(
        [
            "arm-none-eabi-g++",
            "-mcpu=cortex-m0",
            "-mthumb",
            "-Os",
            "--specs=nano.specs",
            "-specs=nosys.specs",
            "-nostartfiles",
            "-Wl,--gc-sections",
            "-Wl,--print-memory-usage",
            f"-Wl,-Map={map_path}",
            "-T",
            str(ld_script),
            f"-Wl,--just-symbols={stock_core_elf}",
            str(main_o),
            str(ui_o),
            "-o",
            str(elf_path),
        ]
    )

    # 5. Audit ELF section VMA alignment and symbol safety.
    sec_out = subprocess.check_output(["arm-none-eabi-readelf", "-S", str(elf_path)], text=True)
    text_vma = None
    for line in sec_out.splitlines():
        if " .text " in line:
            parts = line.split()
            idx = parts.index(".text")
            text_vma = int(parts[idx + 2], 16)
            break
    assert text_vma == app_origin, f".text VMA mismatch: got {hex(text_vma or 0)}, want {hex(app_origin)}"

    nm_out = subprocess.check_output(["arm-none-eabi-nm", "-n", str(elf_path)], text=True)
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            addr = int(parts[0], 16)
            assert not (0xAD000000 <= addr < 0xAF000000), f"Illegal external-slot symbol: {line}"

    map_text = map_path.read_text()
    for sec in (".bss", ".data", ".init_array", ".fini_array", "COMMON"):
        hits = [l for l in map_text.splitlines() if sec in l and "0x000000001008" in l]
        assert not hits, f"Unexpected mutable/init section {sec} in external app: {hits[:3]}"

    # 6. Extract UI binary, patch header fields, append PQGD.bin, compute additive checksum.
    ui_bin_path = args.work_dir / "quartz_guard.ui.bin"
    run(["arm-none-eabi-objcopy", "-O", "binary", str(elf_path), str(ui_bin_path)])
    ui_bin = bytearray(ui_bin_path.read_bytes())
    while len(ui_bin) % 4 != 0:
        ui_bin += b"\x00"

    app_len = len(ui_bin)
    ui_bin[0:4] = struct.pack("<I", app_origin)
    ui_bin[80:84] = struct.pack("<I", app_len)

    ppma = bytes(ui_bin) + bytes(m4_bin)
    if len(ppma) > 32768:
        sys.exit(f"ERROR: Combined .ppma exceeds 32 KB limit: {len(ppma)} bytes")

    words = struct.unpack("<" + "I" * (len(ppma) // 4), ppma)
    csum = (0 - sum(words)) & 0xFFFFFFFF
    ppma += struct.pack("<I", csum)
    args.output.write_bytes(ppma)

    # 7. Final verification readback.
    verify = args.output.read_bytes()
    total_sum = sum(struct.unpack("<" + "I" * (len(verify) // 4), verify)) & 0xFFFFFFFF
    mem_loc, entry, hdr_ver, app_ver = struct.unpack_from("<IIII", verify, 0)
    m4_tag = verify[76:80].decode("ascii")
    m4_off = struct.unpack_from("<I", verify, 80)[0]
    assert total_sum == 0, f"Checksum verification failed: {hex(total_sum)}"
    assert mem_loc == app_origin
    assert (entry & 1) == 1
    assert m4_tag == "PQGD"
    assert m4_off == app_len

    print(f"OK: {args.output}")
    print(f"    Total   : {len(verify)} bytes (UI={app_len} B + M4={m4_size} B + 4 B csum, headroom={32768 - (app_len + m4_size)} B)")
    print(f"    Load    : 0x{mem_loc:08x}  Entry: 0x{entry:08x}  Header v{hdr_ver}  MD5: 0x{app_ver:08x}")
    print(f"    Baseband: {m4_tag} @ offset {m4_off}  Checksum: 0x{total_sum:08x}")


if __name__ == "__main__":
    main()
