# mhfu-decomp

[![Discord](https://img.shields.io/badge/Discord-Monster%20Hunter%20Decompilers-5865F2?logo=discord&logoColor=white)](https://discord.gg/Qe9FjRCTgR)
[![ByteMatch](https://img.shields.io/badge/ByteMatch-Progress-10b981)](https://bytematch.dev/LESISTIUS-MH/mhfu-decomp)

An open-source, clean-room **matching C/C++ decompilation** project for **Monster Hunter Freedom Unite** on PlayStation Portable (PSP, USA `ULUS-10391`).

> **Legal / Clean-Room Policy:** This repository contains **zero** copyrighted Capcom assets, ISOs, `BOOT.BIN`/`EBOOT.BIN` binaries, or proprietary SDKs. Contributors must supply their own legally dumped MHFU USA ISO or `BOOT.BIN`.

## Target Binary (Verified)

MHFU ships an unencrypted MIPS ELF32 executable directly at `PSP_GAME/SYSDIR/BOOT.BIN` (~1.09 MiB `.text`, `2,394` MIPS function prologues — much smaller and faster to match than 3DS titles!).

| Field | Value |
|---|---|
| **Game** | Monster Hunter Freedom Unite (PSP, USA `ULUS-10391`) |
| **Executable** | `PSP_GAME/SYSDIR/BOOT.BIN` (unencrypted MIPS ELF32) |
| **`BOOT.BIN` Size** | `1,910,332` bytes (`1.82 MiB`) |
| **`BOOT.BIN` SHA-256** | `3070954e2dc88fd0b0836c0c1dc526531aca4a213b0f18806e324963efb514f4` |
| **Entry Point** | `0x08906A54` |
| **`.text`** | `0x08804000` (`0x109F58` = `1,089,368 B`, `foff=0x000025B4`) |
| **`.sceStub.text`** | `0x0890DF58` (`0x880` = `2,176 B`) |
| **`.data`** | `0x0890FA18` (`0xBC198` = `770,456 B`) |

## Quick Start

1. Place your dumped `BOOT.BIN` at `orig/mhfu_us/BOOT.BIN` **or** pass your MHFU USA `.iso` directly:
   ```bash
   python tools/split_elf.py --elf orig/mhfu_us/BOOT.BIN
   # or directly from the ISO:
   python tools/split_elf.py --iso path/to/mhfu_usa.iso
   ```
2. Compile matched `.c`/`.cpp` units with the PSP MIPS toolchain (`psp-gcc` / `mwccpsp`) into `build/mhfu_us/src/*.o` and inspect diffs with [`objdiff`](https://github.com/encounter/objdiff):
   ```bash
   objdiff-cli report generate -o build/mhfu_us/report.json
   ```

## Progress Tracking (`bytematch.dev`)

Structured for [`objdiff`](https://github.com/encounter/objdiff) and [`bytematch.dev`](https://bytematch.dev). Connect this repo on `bytematch.dev` and upload `build/mhfu_us/report.json`.
