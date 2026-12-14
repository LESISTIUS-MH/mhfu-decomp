import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import split_elf  # noqa: E402


class TestMhfuSplitElf(unittest.TestCase):
    def test_config_and_symbols_valid(self) -> None:
        cfg = json.loads((ROOT / "config/mhfu_us/config.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["elf_size"], 1910332)
        self.assertEqual(len(cfg["elf_sha256"]), 64)
        self.assertEqual(len(cfg["units"]), 4)
        syms = split_elf.parse_symbols(ROOT / "config/mhfu_us/symbols.txt")
        self.assertEqual(len(syms), 4)

    def test_mips_elf_emitter(self) -> None:
        fake_text = struct.pack("<II", 0x27BDFFE0, 0x03E00008)
        syms = [{"name": "fn_08804000", "section": ".text", "vaddr": 0x08804000, "type": "function", "size": 8}]
        elf = split_elf.build_mips_relocatable_elf(fake_text, 0x08804000, syms)
        self.assertEqual(elf[:4], b"\x7fELF")
        e_type, e_machine = struct.unpack_from("<HH", elf, 16)
        self.assertEqual((e_type, e_machine), (1, 8))  # ET_REL, EM_MIPS
        self.assertIn(b"fn_08804000\x00", elf)


if __name__ == "__main__":
    unittest.main()
