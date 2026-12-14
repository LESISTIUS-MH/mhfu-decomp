#!/usr/bin/env python3
"""Split a legally dumped MHFU USA BOOT.BIN (or PSP .iso) into MIPS ELF32 .o units and generate objdiff.json.

Pure-Python ISO9660 reader + MIPS ELF32 (EM_MIPS / PSP Allegrex) emitter — zero external binutils required.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
from typing import Any

EI_MAG = b"\x7fELF"
ELFCLASS32 = 1
ELFDATA2LSB = 1
EV_CURRENT = 1
ET_REL = 1
EM_MIPS = 8

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3

SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

STB_LOCAL = 0
STB_GLOBAL = 1
STT_OBJECT = 1
STT_FUNC = 2
STT_SECTION = 3


def _hex(val: str | int) -> int:
    return int(val, 16) if isinstance(val, str) else int(val)


def extract_boot_bin_from_iso(iso_path: Path, target_rel: str = "PSP_GAME/SYSDIR/BOOT.BIN") -> bytes:
    """Read a file from a standard ISO9660 PSP image."""
    with iso_path.open("rb") as fp:
        fp.seek(16 * 2048)
        pvd = fp.read(2048)
        if pvd[1:6] != b"CD001":
            raise SystemExit(f"ERROR: {iso_path} is not a valid ISO9660 image.")
        root_rec = pvd[156:190]
        cur_lba = struct.unpack_from("<I", root_rec, 2)[0]
        cur_sz = struct.unpack_from("<I", root_rec, 10)[0]

        def list_dir(lba: int, sz: int) -> dict[str, tuple[int, int, bool]]:
            fp.seek(lba * 2048)
            buf = fp.read(sz)
            pos = 0
            entries: dict[str, tuple[int, int, bool]] = {}
            while pos < len(buf):
                rlen = buf[pos]
                if rlen == 0:
                    pos = ((pos // 2048) + 1) * 2048
                    continue
                elba = struct.unpack_from("<I", buf, pos + 2)[0]
                esz = struct.unpack_from("<I", buf, pos + 10)[0]
                flags = buf[pos + 25]
                nlen = buf[pos + 32]
                name = buf[pos + 33 : pos + 33 + nlen].decode("ascii", "ignore").split(";")[0]
                if name not in ("\x00", "\x01"):
                    entries[name.upper()] = (elba, esz, bool(flags & 2))
                pos += rlen
            return entries

        parts = target_rel.upper().split("/")
        for i, part in enumerate(parts):
            ents = list_dir(cur_lba, cur_sz)
            if part not in ents:
                raise SystemExit(f"ERROR: {target_rel} not found inside {iso_path}")
            cur_lba, cur_sz, is_dir = ents[part]
            if i < len(parts) - 1 and not is_dir:
                raise SystemExit(f"ERROR: {part} is not a directory in {iso_path}")
        fp.seek(cur_lba * 2048)
        return fp.read(cur_sz)


def parse_symbols(sym_path: Path) -> list[dict[str, Any]]:
    syms: list[dict[str, Any]] = []
    if not sym_path.is_file():
        return syms
    pat = re.compile(
        r"^\s*([A-Za-z0-9_:$@]+)\s*=\s*(\.[a-z]+):(0x[0-9A-Fa-f]+)\s*;\s*(?://\s*(.*))?$"
    )
    for raw in sym_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = pat.match(line)
        if not m:
            continue
        name, sec, addr_s, meta = m.group(1), m.group(2), m.group(3), m.group(4) or ""
        sym_type = "function" if "type:function" in meta else "object"
        sz_m = re.search(r"size:(0x[0-9A-Fa-f]+|\d+)", meta)
        size = int(sz_m.group(1), 0) if sz_m else 0
        syms.append({"name": name, "section": sec, "vaddr": int(addr_s, 16), "type": sym_type, "size": size})
    return syms


def build_mips_relocatable_elf(
    text_bytes: bytes,
    unit_vaddr: int,
    unit_syms: list[dict[str, Any]],
    elf_flags: int = 0x10A23001,
) -> bytes:
    """Build a minimal valid MIPS32 little-endian ELF32 ET_REL (.o) for objdiff."""
    shstrtab = bytearray(b"\x00")
    def add_shstr(s: str) -> int:
        off = len(shstrtab)
        shstrtab.extend(s.encode("ascii") + b"\x00")
        return off

    sh_name_text = add_shstr(".text")
    sh_name_symtab = add_shstr(".symtab")
    sh_name_strtab = add_shstr(".strtab")
    sh_name_shstrtab = add_shstr(".shstrtab")

    strtab = bytearray(b"\x00")
    def add_str(s: str) -> int:
        off = len(strtab)
        strtab.extend(s.encode("ascii") + b"\x00")
        return off

    local_entries: list[bytes] = [
        struct.pack("<IIIBBH", 0, 0, 0, 0, 0, 0),
        struct.pack("<IIIBBH", 0, 0, 0, (STB_LOCAL << 4) | STT_SECTION, 0, 1),
    ]
    first_global = len(local_entries)

    global_entries: list[bytes] = []
    if not unit_syms:
        global_entries.append(
            struct.pack("<IIIBBH", add_str(f"fn_{unit_vaddr:08X}"), 0, len(text_bytes), (STB_GLOBAL << 4) | STT_FUNC, 0, 1)
        )
    else:
        for s in sorted(unit_syms, key=lambda x: x["vaddr"]):
            rel_off = s["vaddr"] - unit_vaddr
            sz = s["size"] if s["size"] > 0 else max(0, len(text_bytes) - rel_off)
            stt = STT_FUNC if s["type"] == "function" else STT_OBJECT
            global_entries.append(
                struct.pack("<IIIBBH", add_str(s["name"]), rel_off, sz, (STB_GLOBAL << 4) | stt, 0, 1)
            )

    symtab = b"".join(local_entries + global_entries)

    def pad4(buf: bytes) -> bytes:
        rem = len(buf) % 4
        return buf if rem == 0 else buf + (b"\x00" * (4 - rem))

    ehdr_size = 52
    off_text = ehdr_size
    text_padded = pad4(text_bytes)
    off_symtab = off_text + len(text_padded)
    symtab_padded = pad4(symtab)
    off_strtab = off_symtab + len(symtab_padded)
    strtab_padded = pad4(bytes(strtab))
    off_shstrtab = off_strtab + len(strtab_padded)
    shstrtab_padded = pad4(bytes(shstrtab))
    off_shdr = off_shstrtab + len(shstrtab_padded)

    e_ident = struct.pack("<4sBBBBB7s", EI_MAG, ELFCLASS32, ELFDATA2LSB, EV_CURRENT, 0, 0, b"\x00" * 7)
    ehdr = e_ident + struct.pack(
        "<HHIIIIIHHHHHH", ET_REL, EM_MIPS, EV_CURRENT, 0, 0, off_shdr, elf_flags, ehdr_size, 0, 0, 40, 5, 4
    )
    shdrs = b"".join(
        [
            struct.pack("<IIIIIIIIII", 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
            struct.pack("<IIIIIIIIII", sh_name_text, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, 0, off_text, len(text_bytes), 0, 0, 4, 0),
            struct.pack("<IIIIIIIIII", sh_name_symtab, SHT_SYMTAB, 0, 0, off_symtab, len(symtab), 3, first_global, 4, 16),
            struct.pack("<IIIIIIIIII", sh_name_strtab, SHT_STRTAB, 0, 0, off_strtab, len(strtab), 0, 0, 1, 0),
            struct.pack("<IIIIIIIIII", sh_name_shstrtab, SHT_STRTAB, 0, 0, off_shstrtab, len(shstrtab), 0, 0, 1, 0),
        ]
    )
    return ehdr + text_padded + symtab_padded + strtab_padded + shstrtab_padded + shdrs


def main() -> int:
    ap = argparse.ArgumentParser(description="Split MHFU USA BOOT.BIN (or .iso) into MIPS .o units and objdiff.json")
    ap.add_argument("--config", type=Path, default=Path("config/mhfu_us/config.json"))
    ap.add_argument("--symbols", type=Path, default=Path("config/mhfu_us/symbols.txt"))
    ap.add_argument("--elf", type=Path, default=Path("orig/mhfu_us/BOOT.BIN"))
    ap.add_argument("--iso", type=Path, default=None, help="Optional MHFU USA .iso to read BOOT.BIN directly")
    ap.add_argument("--out-dir", type=Path, default=Path("build/mhfu_us"))
    ap.add_argument("--objdiff-out", type=Path, default=Path("objdiff.json"))
    args = ap.parse_args()

    cfg = json.loads(args.config.read_text(encoding="utf-8"))
    if args.iso is not None:
        elf_bytes = extract_boot_bin_from_iso(args.iso)
    else:
        if not args.elf.is_file():
            raise SystemExit(f"ERROR: Missing BOOT.BIN at {args.elf} (or pass --iso path/to/mhfu_usa.iso).")
        elf_bytes = args.elf.read_bytes()

    actual_sha = hashlib.sha256(elf_bytes).hexdigest()
    expected_sha = cfg["elf_sha256"].lower()
    if actual_sha != expected_sha:
        raise SystemExit(f"ERROR: BOOT.BIN SHA-256 mismatch!\n  expected: {expected_sha}\n  actual:   {actual_sha}")

    text_sec = cfg["sections"][".text"]
    text_vaddr = _hex(text_sec["vaddr"])
    text_foff = _hex(text_sec["file_offset"])
    elf_flags = _hex(cfg.get("elf_flags", "0x10A23001"))
    syms = parse_symbols(args.symbols)

    target_root = args.out_dir / "target"
    src_obj_root = args.out_dir / "src"
    target_root.mkdir(parents=True, exist_ok=True)
    src_obj_root.mkdir(parents=True, exist_ok=True)

    objdiff_units: list[dict[str, Any]] = []
    for unit in cfg["units"]:
        name = unit["name"]
        u_start = _hex(unit["text_start"])
        u_end = _hex(unit["text_end"])
        slice_bytes = elf_bytes[text_foff + (u_start - text_vaddr) : text_foff + (u_end - text_vaddr)]
        unit_syms = [s for s in syms if s["section"] == ".text" and u_start <= s["vaddr"] < u_end]
        out_elf = build_mips_relocatable_elf(slice_bytes, u_start, unit_syms, elf_flags=elf_flags)

        target_obj = target_root / f"{name}.o"
        target_obj.parent.mkdir(parents=True, exist_ok=True)
        target_obj.write_bytes(out_elf)

        base_obj = src_obj_root / f"{name}.o"
        entry: dict[str, Any] = {
            "name": name,
            "target_path": target_obj.as_posix(),
            "metadata": {"progress_categories": [unit.get("category", "main")], "source_path": unit.get("src")},
        }
        if base_obj.is_file():
            entry["base_path"] = base_obj.as_posix()
        objdiff_units.append(entry)
        print(f"  [OK] {name:20s} | 0x{u_start:08X}..0x{u_end:08X} ({len(slice_bytes):4d} B) | syms={len(unit_syms)} -> {target_obj.as_posix()}")

    objdiff_doc = {
        "$schema": "https://raw.githubusercontent.com/encounter/objdiff/main/config.schema.json",
        "min_version": "2.0.0",
        "build_target": False,
        "build_base": False,
        "progress_categories": cfg.get("progress_categories", []),
        "units": objdiff_units,
    }
    args.objdiff_out.write_text(json.dumps(objdiff_doc, indent=2) + "\n", encoding="utf-8")
    print(f"\nWrote {args.objdiff_out.as_posix()} ({len(objdiff_units)} units).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
