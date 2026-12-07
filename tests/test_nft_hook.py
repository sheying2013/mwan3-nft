#!/usr/bin/env python3
"""Hook emission assertions; nft parser and packets are not exercised."""
import os
from pathlib import Path
import subprocess
import unittest

BACKEND = Path(__file__).resolve().parents[1] / "pkg/files/lib/mwan3/nft.sh"

def emit(family, mask="0x3e00"):
    env = os.environ.copy()
    env.update(BACKEND=str(BACKEND), MMX_MASK=mask, MMX_DEFAULT="0x3e00")
    return subprocess.run([env.get("TEST_SHELL", "/bin/sh"), "-c",
                           '. "$BACKEND"; mwan3_nft_emit_hook_rules "$FAMILY"'],
                          env={**env, "FAMILY": family}, text=True,
                          capture_output=True, check=False)

class HookTests(unittest.TestCase):
    def test_sequence_and_mask(self):
        for family in ("ip", "ip6"):
            with self.subTest(family=family):
                result = emit(family)
                self.assertEqual(result.returncode, 0, result.stderr)
                lines = result.stdout.splitlines()
                if family == "ip6":
                    self.assertEqual(
                        lines.pop(0),
                        f"add rule {family} mwan3 mwan3_hook "
                        "icmpv6 type { 133, 134, 135, 136, 137 } return",
                    )
                hooks = [line for line in lines if " mwan3_hook " in line]
                self.assertIn("meta mark & 0x3e00 == 0 jump mwan3_ct_restore", hooks[0])
                self.assertIn("jump mwan3_ifaces_in", hooks[1])
                self.assertIn("jump mwan3_rules", hooks[5])
                self.assertIn("jump mwan3_ct_save", hooks[6])
                for index, name in enumerate(("custom", "connected", "dynamic"), 2):
                    self.assertIn(f"{family} daddr @mwan3_{name}", hooks[index])
                for index, name in enumerate(("custom", "connected", "dynamic"), 7):
                    self.assertIn(f"{family} daddr @mwan3_{name}", hooks[index])
                restore = [line for line in lines if " mwan3_ct_restore " in line]
                save = [line for line in lines if " mwan3_ct_save " in line]
                self.assertIn("meta mark set meta mark & 0xffffc1ff", restore[0])
                for bit in (0x200, 0x400, 0x800, 0x1000, 0x2000):
                    self.assertTrue(any(f"ct mark & {bit:#x} != 0 meta mark set meta mark | {bit:#x}" in x for x in restore))
                # save stores one legal value per rule, never a clear plus bit rebuild
                for store in (rule.split(" mwan3_ct_save ", 1)[1] for rule in save):
                    self.assertTrue(store.startswith("meta mark & "), store)
                for value in (0x00000000, 0x00003E00):
                    self.assertTrue(any(
                        f"meta mark & 0x3e00 == {value:#010x} ct mark & 0x3e00 != {value:#010x} "
                        f"ct mark set ct mark & 0xffffc1ff | {value:#010x}" in x for x in save))
                self.assertEqual(len(restore), 6)
                self.assertEqual(len(save), 2)

    def test_sparse_mask_copy_and_outside_bits(self):
        result = emit("ip", mask="0x80000005")
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        restore = [line for line in lines if " mwan3_ct_restore " in line]
        save = [line for line in lines if " mwan3_ct_save " in line]
        self.assertIn("meta mark set meta mark & 0x7ffffffa", restore[0])
        for bit in (1, 4, 0x80000000):
            self.assertTrue(any(f"ct mark & {bit:#x} != 0 meta mark set meta mark | {bit:#x}" in x for x in restore))
        # MMX_DEFAULT (0x3e00) carries no bit of this mask, so only the zero
        # value is saved, still as a single masked store.
        for store in (rule.split(" mwan3_ct_save ", 1)[1] for rule in save):
            self.assertTrue(store.startswith("meta mark & "), store)
        self.assertTrue(any(
            "meta mark & 0x80000005 == 0x00000000 ct mark & 0x80000005 != 0x00000000 "
            "ct mark set ct mark & 0x7ffffffa | 0x00000000" in x for x in save))
        self.assertEqual(len(restore), 4)
        self.assertEqual(len(save), 1)

    def test_base_chains_are_scoped_and_output_is_route(self):
        env = os.environ.copy()
        env.update(BACKEND=str(BACKEND))
        for family in ("ip", "ip6"):
            with self.subTest(family=family):
                result = subprocess.run([env.get("TEST_SHELL", "/bin/sh"), "-c",
                                         '. "$BACKEND"; mwan3_nft_emit_base_chains "$1"',
                                         "test", family], env=env, text=True, capture_output=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                lines = result.stdout.splitlines()
                self.assertIn(f"add table {family} mwan3", lines)
                self.assertTrue(any("type route hook output priority mangle" in line for line in lines))
                self.assertTrue(any("type filter hook prerouting priority mangle" in line for line in lines))
                self.assertFalse(any("flush ruleset" in line or "delete table" in line for line in lines))
                self.assertEqual([line.split()[-1] for line in lines if line.startswith("flush chain")],
                                 ["mwan3_prerouting", "mwan3_output", "mwan3_hook", "mwan3_ifaces_in", "mwan3_ct_restore", "mwan3_ct_save"])
                self.assertTrue(all(f" {family} mwan3 " in line for line in lines if line.startswith("flush chain")))

    def test_invalid_family_and_mask_fail_before_output(self):
        for family, mask in (("inet", "0x3e00"), ("ip", "0x3")):
            with self.subTest(family=family, mask=mask):
                result = emit(family, mask)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

if __name__ == "__main__":
    unittest.main(verbosity=2)
