#!/usr/bin/env python3
"""ct mark save stability: every legal value is written by one masked store.

The pre-fix emitter cleared the whole owner field of the connection mark and
rebuilt it bit by bit, so a concurrent packet of the same connection could
observe a cleared or half rebuilt mark and save an interface that had gone
away. These tests pin the replacement shape: exactly one constant store per
legal value, no unconditional clear, no per bit store, and the non owner bits
carried through unchanged.
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "pkg/files/lib/mwan3/nft.sh"

# Stand-ins for the uci/libmwan3 helpers the emitter calls. mwan3_id2mask
# mirrors pkg/files/lib/mwan3/common.sh:215.
PRELUDE = r"""
config_foreach() {
	_cb=$1; _kind=$2; shift 2; _extra=$*
	[ "$_kind" = interface ] || return 0
	_oldifs=$IFS; IFS=,
	for _entry in $IFACES; do
		IFS=$_oldifs
		_n=${_entry%%:*}; _rest=${_entry#*:}; _i=${_rest%%:*}; _f=${_rest#*:}
		_if_fam=$_f; _if_id=$_i
		"$_cb" "$_n" $_extra
	done
	IFS=$_oldifs
}
config_get() { case "$3" in family) eval "$1=\$_if_fam";; *) eval "$1=\${4-}";; esac; }
config_get_bool() { case "$3" in enabled) eval "$1=1";; *) config_get "$@";; esac; }
mwan3_get_iface_id() { eval "$1=\$_if_id"; }
mwan3_id2mask() {
	local b v r; v=0; r=0
	for b in $(seq 0 31); do
		if [ $((($2>>b)&1)) = 1 ]; then
			if [ $((($1>>v)&1)) = 1 ]; then r=$((r|(1<<b))); fi
			v=$((v+1))
		fi
	done
	printf "0x%x" $r
}
"""


def id2mask(value, mask):
    bit_val = 0
    result = 0
    for bit in range(32):
        if (mask >> bit) & 1:
            if (value >> bit_val) & 1:
                result |= 1 << bit
            bit_val += 1
    return result


def emit(family, mask, ifaces, reserved=True):
    env = os.environ.copy()
    env.update(BACKEND=str(BACKEND), MMX_MASK="0x%08x" % mask, FAMILY=family,
               IFACES=ifaces)
    width = bin(mask).count("1")
    top = (1 << width) - 1
    env.update(MMX_DEFAULT="0x%08x" % id2mask(top, mask),
               MWAN3_INTERFACE_MAX=str(top - 3))
    if reserved:
        env.update(MMX_BLACKHOLE="0x%08x" % id2mask(top - 2, mask),
                   MMX_UNREACHABLE="0x%08x" % id2mask(top - 1, mask))
    script = PRELUDE + '. "$BACKEND" && mwan3_nft_emit_hook_rules "$FAMILY"'
    return subprocess.run([env.get("TEST_SHELL", "/bin/sh"), "-c", script],
                          env=env, text=True, capture_output=True, check=False)


def save_rules(result):
    return [line for line in result.stdout.splitlines() if " mwan3_ct_save " in line]


def store_of(rule):
    return rule.split(" mwan3_ct_save ", 1)[1]


class CtMarkSaveTests(unittest.TestCase):
    mask = 0x3E00
    ifaces = "wan1:1:ipv4,wan2:2:ipv4,wan3:3:ipv4,wan4:4:ipv4"

    def rules(self, family="ip", mask=None, ifaces=None, reserved=True):
        mask = self.mask if mask is None else mask
        ifaces = self.ifaces if ifaces is None else ifaces
        if family == "ip6":
            ifaces = ifaces.replace("ipv4", "ipv6")
        result = emit(family, mask, ifaces, reserved)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result, [store_of(rule) for rule in save_rules(result)]

    def test_one_constant_store_per_legal_value(self):
        _, stores = self.rules()
        inverse = "0x%08x" % ((~self.mask) & 0xFFFFFFFF)
        values = [0, 0x200, 0x400, 0x600, 0x800, 0x3A00, 0x3C00, 0x3E00]
        self.assertEqual(len(stores), len(values))
        for value, store in zip(values, stores):
            self.assertEqual(
                store,
                "meta mark & 0x%08x == 0x%08x ct mark & 0x%08x != 0x%08x "
                "ct mark set ct mark & %s | 0x%08x" % (
                    self.mask, value, self.mask, value, inverse, value))

    def test_zero_value_is_one_masked_store(self):
        _, stores = self.rules()
        inverse = "0x%08x" % ((~self.mask) & 0xFFFFFFFF)
        self.assertEqual(stores[0],
                         "meta mark & 0x%08x == 0x00000000 ct mark & 0x%08x != 0x00000000 "
                         "ct mark set ct mark & %s | 0x00000000" % (self.mask, self.mask, inverse))

    def test_no_unconditional_clear_and_no_per_bit_store(self):
        result, stores = self.rules()
        for rule in save_rules(result):
            body = store_of(rule)
            self.assertTrue(body.startswith("meta mark & "), rule)
            self.assertNotRegex(body, r"meta mark & 0x[0-9a-f]+ != 0 ct mark set ct mark \|")
            self.assertNotRegex(body, r"^ct mark set ct mark & 0x[0-9a-f]+$")
        self.assertEqual(len(stores), len(set(stores)))

    def test_optional_reserved_values_are_skipped_when_unset(self):
        # harnesses and embedded callers may export MMX_DEFAULT only.
        _, stores = self.rules(reserved=False)
        inverse = "0x%08x" % ((~self.mask) & 0xFFFFFFFF)
        values = [0, 0x200, 0x400, 0x600, 0x800, 0x3E00]
        self.assertEqual(len(stores), len(values))
        for value, store in zip(values, stores):
            self.assertTrue(store.endswith("ct mark set ct mark & %s | 0x%08x" % (inverse, value)), store)

    def test_missing_default_fails_closed(self):
        env = os.environ.copy()
        env.update(BACKEND=str(BACKEND), MMX_MASK="0x3e00", FAMILY="ip",
                   IFACES="wan1:1:ipv4", MWAN3_INTERFACE_MAX="28")
        script = PRELUDE + '. "$BACKEND" && mwan3_nft_emit_hook_rules "$FAMILY"'
        result = subprocess.run(["/bin/sh", "-c", script], env=env, text=True,
                                capture_output=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual([line for line in result.stdout.splitlines()
                          if " mwan3_ct_save " in line], [])

    def test_sparse_mask_keeps_outside_bits(self):
        mask = 0x80000005
        _, stores = self.rules(mask=mask, ifaces="wan1:1:ipv4,wan2:2:ipv4", reserved=False)
        self.assertEqual("0x%08x" % ((~mask) & 0xFFFFFFFF), "0x7ffffffa")
        values = [0, 1, 4, mask]
        self.assertEqual(len(stores), len(values))
        for value, store in zip(values, stores):
            self.assertIn("meta mark & 0x80000005 == 0x%08x" % value, store)
            self.assertIn("ct mark set ct mark & 0x7ffffffa | 0x%08x" % value, store)

    def test_unknown_connection_mark_is_left_alone(self):
        result, stores = self.rules()
        legal = {0, 0x200, 0x400, 0x600, 0x800, 0x3A00, 0x3C00, 0x3E00}
        guards = set()
        for store in stores:
            guard = store.split(" ct mark ", 1)[0]
            guards.add(int(guard.rsplit("== 0x", 1)[1], 16))
        self.assertEqual(guards, legal)
        for rule in save_rules(result):
            self.assertTrue(store_of(rule).startswith("meta mark & 0x00003e00 == 0x"), rule)

    def test_ipv6_matches_ipv4_grouping(self):
        for family in ("ip", "ip6"):
            with self.subTest(family=family):
                _, stores = self.rules(family=family)
                self.assertEqual(len(stores), 8)

    def test_rule_count_follows_enabled_interfaces(self):
        cases = ((0, ""), (1, "wan1:1:ipv4"), (4, self.ifaces))
        for count, ifaces in cases:
            with self.subTest(interfaces=count):
                _, stores = self.rules(ifaces=ifaces)
                self.assertEqual(len(stores), count + 4)

    def test_interface_mark_spread_over_mask_bits(self):
        _, stores = self.rules(ifaces="wan9:3:ipv4", reserved=False)
        wanted = [store for store in stores
                  if store.startswith("meta mark & 0x00003e00 == 0x00000600")]
        self.assertEqual(len(wanted), 1)
        self.assertIn("| 0x00000600", wanted[0])

    def test_malformed_values_are_rejected(self):
        for bad in ("x1x", "abc", "0x", "0x1x", "0x123456789", "", "1 2"):
            with self.subTest(value=bad):
                env = os.environ.copy()
                env.update(BACKEND=str(BACKEND), MMX_MASK="0x3e00", FAMILY="ip",
                           IFACES="wan1:1:ipv4", MWAN3_INTERFACE_MAX="28",
                           MMX_DEFAULT=bad)
                script = PRELUDE + '. "$BACKEND" && mwan3_nft_emit_hook_rules "$FAMILY"'
                result = subprocess.run(["/bin/sh", "-c", script], env=env,
                                        text=True, capture_output=True, check=False)
                self.assertNotEqual(result.returncode, 0, bad)
                self.assertEqual([line for line in result.stdout.splitlines()
                                  if " mwan3_ct_save " in line], [])

    def test_decimal_digits_are_accepted(self):
        for good in ("0", "0x0", "14", "159744"):
            with self.subTest(value=good):
                env = os.environ.copy()
                env.update(BACKEND=str(BACKEND), MMX_MASK="0x3e00", FAMILY="ip",
                           IFACES="", MWAN3_INTERFACE_MAX="28", MMX_DEFAULT=good)
                script = PRELUDE + '. "$BACKEND" && mwan3_nft_emit_hook_rules "$FAMILY"'
                result = subprocess.run(["/bin/sh", "-c", script], env=env,
                                        text=True, capture_output=True, check=False)
                self.assertEqual(result.returncode, 0, (good, result.stderr))
                expected = {0, int(good, 0) & 0x3E00}
                self.assertEqual(len([line for line in result.stdout.splitlines()
                                      if " mwan3_ct_save " in line]), len(expected))

    def test_packet_sequence_never_exposes_a_cleared_mark(self):
        # Apply the emitted stores in order, the way nft walks the chain.
        result, _ = self.rules()
        stores = []
        for rule in save_rules(result):
            store = store_of(rule)
            head, tail = store.split(" ct mark ", 1)
            value = int(head.rsplit("== 0x", 1)[1], 16)
            masks = re.findall(r"0x[0-9a-f]{8}", tail)
            stores.append((value, int(masks[0], 16), int(masks[-1], 16)))
        mask, inverse = self.mask, (~self.mask) & 0xFFFFFFFF
        legal = {value for value, _, _ in stores}
        ct_mark = 0x1000  # stale mark from an interface that is gone
        # A packet whose policy value is stale too: nothing may be written.
        self.assertNotIn(0x1000, legal)
        seen = [ct_mark]
        for packet_value in (0x200, 0x3E00, 0x800, 0x200, 0x0):
            for value, guard_mask, write_mask in stores:
                if packet_value != value:
                    continue
                if ct_mark & guard_mask == value:
                    continue
                if write_mask == inverse:
                    ct_mark = (ct_mark & inverse) | value
                else:
                    ct_mark = ct_mark & write_mask | value
                    if value == 0:
                        ct_mark &= inverse
                break
            seen.append(ct_mark)
            self.assertIn(ct_mark, legal)
            self.assertEqual(ct_mark & ~mask, 0)
            self.assertEqual(ct_mark & mask, packet_value & mask)
        self.assertEqual(seen, [0x1000, 0x200, 0x3E00, 0x800, 0x200, 0x0])

    def test_same_value_is_written_once(self):
        _, stores = self.rules()
        guards = [store.split(" ct mark ", 1)[0].rsplit("== 0x", 1)[1] for store in stores]
        self.assertEqual(len(guards), len(set(guards)))
        # every store is guarded by the current connection value, so a repeat
        # packet of an already saved value performs no write at all
        for store in stores:
            self.assertIn(" ct mark & 0x%08x != 0x" % self.mask, store)

    def test_noncanonical_leading_zero_decimals_are_rejected(self):
        # 08 and 010 are octal to $(( )) but decimal to a reader: reject rather
        # than silently save a different value than the one configured.
        for bad in ("08", "010", "00", "0008", "000159744"):
            with self.subTest(value=bad):
                env = os.environ.copy()
                env.update(BACKEND=str(BACKEND), MMX_MASK="0x3e00", FAMILY="ip",
                           IFACES="wan1:1:ipv4", MWAN3_INTERFACE_MAX="28",
                           MMX_DEFAULT=bad)
                script = PRELUDE + '. "$BACKEND" && mwan3_nft_emit_hook_rules "$FAMILY"'
                result = subprocess.run(["/bin/sh", "-c", script], env=env,
                                        text=True, capture_output=True, check=False)
                self.assertNotEqual(result.returncode, 0, bad)
                self.assertEqual([line for line in result.stdout.splitlines()
                                  if " mwan3_ct_save " in line], [], bad)

    def test_maskval_canonicalises_and_propagates_errors(self):
        cases = (("0x3e00", 0, "0x00003e00"),
                 ("159744", 0, "0x00003000"),  # 0x27000 & 0x3e00
                 ("0", 0, "0x00000000"),
                 ("08", 1, ""),
                 ("010", 1, ""),
                 ("0x1x", 1, ""))
        for value, code, output in cases:
            with self.subTest(value=value):
                env = os.environ.copy()
                env.update(BACKEND=str(BACKEND), MMX_MASK="0x3e00", VALUE=value)
                script = PRELUDE + '. "$BACKEND" && mwan3_nft_maskval "$VALUE"'
                result = subprocess.run(["/bin/sh", "-c", script], env=env,
                                        text=True, capture_output=True, check=False)
                self.assertEqual(result.returncode, code, (value, result.stderr))
                # a failure must not print a value, so a caller that forgot the
                # status check still cannot emit a wrong mark
                self.assertEqual(result.stdout, output, value)

    def test_rules_parse_in_a_real_nft_parser(self):
        nft = shutil.which("nft")
        if not nft:
            self.skipTest("nft binary not available")
        result, _ = self.rules()
        skeleton = []
        for family in ("ip", "ip6"):
            addr = "ipv4_addr" if family == "ip" else "ipv6_addr"
            skeleton.append("add table %s mwan3" % family)
            for chain in ("mwan3_prerouting", "mwan3_output", "mwan3_hook",
                          "mwan3_ifaces_in", "mwan3_ct_restore", "mwan3_ct_save",
                          "mwan3_rules"):
                skeleton.append("add chain %s mwan3 %s" % (family, chain))
            for name in ("custom", "connected", "dynamic"):
                skeleton.append("add set %s mwan3 mwan3_%s { type %s; flags interval; }"
                                % (family, name, addr))
        with tempfile.TemporaryDirectory() as tmp:
            batch = Path(tmp) / "batch.nft"
            batch.write_text("\n".join(skeleton) + "\n" + result.stdout)
            check = subprocess.run([nft, "-c", "-f", str(batch)], text=True,
                                   capture_output=True, check=False)
            self.assertEqual(check.returncode, 0, check.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
