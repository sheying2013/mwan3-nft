#!/usr/bin/env python3
"""Behavior contract for per-packet meta mark / connection ct mark.

The test interprets the emitted ct-mark mutations and checks intermediate
states, rather than requiring a particular guard, chain shape, or nft syntax.
It is a deterministic rule-emission model, not a Linux conntrack test.
"""
import os
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "pkg/files/lib/mwan3/nft.sh"
MASK = 0x3E00
FULL = 0xFFFFFFFF


def emitted_rules(mask="0x3e00", family="ip", backend=None):
    backend = backend or Path(os.environ.get("CT_BACKEND", BACKEND))
    family_name = "ipv6" if family == "ip6" else "ipv4"
    iface_ids = ("1,2,3" if mask.lower() == "0x80000005" else "1,2,3,4")
    env = {**os.environ, "BACKEND": str(backend), "MMX_MASK": mask,
           "MMX_DEFAULT": "0x3e00", "MMX_BLACKHOLE": "0x400",
           "MMX_UNREACHABLE": "0x800",
           "IFACES": ",".join(f"wan{i}:{i}:{family_name}" for i in map(int, iface_ids.split(","))),
           "MWAN3_INTERFACE_MAX": "28"}
    return subprocess.run(
        [env.get("TEST_SHELL", "/bin/sh"), "-c",
         'config_foreach() { _cb=$1; _kind=$2; shift 2; _extra=$*; '
         '[ "$_kind" = interface ] || return 0; _oldifs=$IFS; IFS=,; '
         'for _entry in $IFACES; do IFS=$_oldifs; _name=${_entry%%:*}; '
         '_rest=${_entry#*:}; _id=${_rest%%:*}; _if_fam=${_rest#*:}; _if_id=$_id; '
         '"$_cb" "$_name" $_extra; IFS=,; done; IFS=$_oldifs; }; '
         'config_list_foreach() { :; }; '
         'config_get() { case "$3" in family) eval "$1=$_if_fam";; *) eval "$1=${4-}";; esac; }; '
         'config_get_bool() { eval "$1=1"; }; '
         'mwan3_get_iface_id() { eval "$1=$_if_id"; }; '
         'mwan3_id2mask() { local b v r; v=0; r=0; for b in $(seq 0 31); do '
         'if [ $(((($2 >> b) & 1))) = 1 ]; then if [ $(((($1 >> v) & 1))) = 1 ]; then r=$((r | (1 << b))); fi; v=$((v + 1)); fi; done; printf "0x%x" "$r"; }; '
         '. "$BACKEND"; mwan3_nft_emit_hook_rules "$FAMILY"'],
        env={**env, "FAMILY": family}, text=True, capture_output=True, check=False,
    )


def save_steps(output, mask, packet_mark):
    """Extract semantic ct-mark steps; unrelated nft text is intentionally ignored."""
    steps = []
    for line in output.splitlines():
        if " mwan3_ct_save " not in line:
            continue
        guard = re.search(r"ct mark & (0x[0-9a-fA-F]+) != 0 return", line)
        if guard:
            steps.append(("skip-if-owned", int(guard.group(1), 16)))
            continue
        conditional = re.search(
            r"meta mark & (0x[0-9a-fA-F]+) == (0x[0-9a-fA-F]+) ct mark & "
            r"(0x[0-9a-fA-F]+) != (0x[0-9a-fA-F]+) ct mark set ct mark & "
            r"(0x[0-9a-fA-F]+) \| (0x[0-9a-fA-F]+)", line)
        if conditional:
            packet_mask, packet_value, ct_mask, ct_value, inverse, constant = (
                int(part, 16) for part in conditional.groups()
            )
            if packet_mark & packet_mask == packet_value:
                steps.append(("conditional-assign", ct_mask, ct_value, inverse, constant))
            continue
        assign = re.search(r"ct mark set ct mark & (0x[0-9a-fA-F]+)(?: \| (0x[0-9a-fA-F]+))?", line)
        if assign:
            inverse, constant = assign.groups()
            if constant is None:
                steps.append(("clear", int(inverse, 16)))
            else:
                steps.append(("assign", int(inverse, 16), int(constant, 16)))
            continue
        add = re.search(r"meta mark & (0x[0-9a-fA-F]+) != 0 ct mark set ct mark \| (0x[0-9a-fA-F]+)", line)
        if add:
            bit, value = (int(part, 16) for part in add.groups())
            if packet_mark & bit:
                steps.append(("or", bit, value))
    return steps


def trace_save(steps, initial, mask):
    """Return ctmark after each rule boundary, including guard exit."""
    value = initial & FULL
    states = [value]
    for step in steps:
        if step[0] == "skip-if-owned":
            if value & step[1]:
                break
        elif step[0] == "assign":
            _, inverse, constant = step
            value = (value & inverse) | (constant & mask)
            states.append(value)
        elif step[0] == "clear":
            value &= step[1]
            states.append(value)
        elif step[0] == "conditional-assign":
            _, ct_mask, ct_value, inverse, constant = step
            if value & ct_mask != ct_value:
                value = (value & inverse) | constant
                states.append(value)
        elif step[0] == "or":
            value |= step[2]
            states.append(value)
    return states


def assert_stable_policy(test, states, expected, mask):
    observed = [state & mask for state in states]
    test.assertTrue(observed, "no connection mark state observed")
    test.assertTrue(all(value == expected for value in observed),
                    f"policy mark changed across rule boundary: {[hex(x) for x in observed]}")


class CtMarkIndependentTests(unittest.TestCase):
    def test_same_valid_packet_and_connection_mark_have_no_intermediate_gap(self):
        mask = MASK
        for family in ("ip", "ip6"):
            with self.subTest(family=family):
                result = emitted_rules(family=family)
                self.assertEqual(result.returncode, 0, result.stderr)
                packet_mark = 0x400
                initial = 0x400 | 0x80
                states = trace_save(save_steps(result.stdout, mask, packet_mark), initial, mask)
                assert_stable_policy(self, states, 0x400, mask)
                self.assertTrue(all(state & ~mask == 0x80 for state in states))

    def test_identical_concurrent_updates_never_expose_partial_policy_mark(self):
        mask = MASK
        packet_mark = 0x1400
        initial = 0x1400 | 0x20000000
        result = emitted_rules()
        self.assertEqual(result.returncode, 0, result.stderr)
        steps = save_steps(result.stdout, mask, packet_mark)
        # Interleave two packets at each rule boundary. Identical valid values
        # must remain fully observable; a clear-then-bitwise-rebuild fails here.
        trace = [initial]
        value = initial
        for step in steps:
            if step[0] == "skip-if-owned":
                if value & step[1]:
                    break
            elif step[0] == "assign":
                value = (value & step[1]) | (step[2] & mask)
                trace.extend((value, value))
            elif step[0] == "clear":
                value &= step[1]
                trace.extend((value, value))
            elif step[0] == "conditional-assign":
                _, ct_mask, ct_value, inverse, constant = step
                if value & ct_mask != ct_value:
                    value = (value & inverse) | constant
                    trace.extend((value, value))
            elif step[0] == "or":
                value |= step[2]
                trace.extend((value, value))
        assert_stable_policy(self, trace, 0x1400, mask)

    def test_intentionally_selected_new_value_keeps_existing_transition(self):
        mask = MASK
        initial = 0x800 | 0x10000080
        packet_mark = 0x400 | 0x20000000
        result = emitted_rules()
        self.assertEqual(result.returncode, 0, result.stderr)
        states = trace_save(save_steps(result.stdout, mask, packet_mark), initial, mask)
        self.assertEqual(states[-1] & mask, 0x400)
        self.assertEqual(states[-1] & ~mask, initial & ~mask)

    def test_sparse_mask_preserves_other_mark_bits_and_same_valid_value(self):
        mask = 0x80000005
        other = FULL ^ mask
        initial = 0x162 | 0x80000000
        packet_mark = 0x80000000 | 0x40
        result = emitted_rules(mask=hex(mask))
        self.assertEqual(result.returncode, 0, result.stderr)
        states = trace_save(save_steps(result.stdout, mask, packet_mark), initial, mask)
        assert_stable_policy(self, states, 0x80000000, mask)
        self.assertTrue(all(state & other == 0x162 for state in states))

    def test_new_conntrack_entry_accepts_a_new_policy_mark(self):
        mask = MASK
        initial = 0x40
        packet_mark = 0x800 | 0x10000
        result = emitted_rules()
        self.assertEqual(result.returncode, 0, result.stderr)
        states = trace_save(save_steps(result.stdout, mask, packet_mark), initial, mask)
        self.assertEqual(states[-1] & mask, 0x800)
        self.assertEqual(states[-1] & ~mask, initial)

    def test_unknown_packet_policy_value_does_not_mutate_connection_mark(self):
        mask = MASK
        initial = 0x1600 | 0x80
        packet_mark = 0x1600
        result = emitted_rules()
        self.assertEqual(result.returncode, 0, result.stderr)
        states = trace_save(save_steps(result.stdout, mask, packet_mark), initial, mask)
        self.assertTrue(all(state == initial for state in states))


if __name__ == "__main__":
    unittest.main(verbosity=2)
