#!/usr/bin/env python3
"""Route planner tests with local simulated ip output; never touches routes."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = r'''
. "$IPKG_INSTROOT/lib/mwan3/common.sh"
. "$IPKG_INSTROOT/lib/mwan3/nft-route.sh"
config_foreach() { "$1" wan1; "$1" wan2; }
config_list_foreach() { :; }
config_get_bool() { eval "$1=1"; }
config_get() { eval "$1=ipv4"; }
mwan3_get_iface_id() { case "$2" in wan1) eval "$1=1";; wan2) eval "$1=2";; esac; }
ip4() { printf "%s\n" "default via 192.0.2.1 dev eth0" "default via 198.51.100.1 dev eth1" "192.0.2.0/24 dev eth0" "203.0.113.0/24 dev lan0"; }
ip6() { printf "%s\n" "2001:db8::/64 dev lan0"; }
MWAN3_NFT_CANDIDATE_DIR="$CASE_DIR"; MMX_MASK=0x3e00; MMX_BLACKHOLE=0x3a00; MMX_UNREACHABLE=0x3c00
MM_BLACKHOLE=29; MM_UNREACHABLE=30; MWAN3_INTERFACE_MAX=28; NO_IPV6=0
MWAN3_ROUTE_LINE_EXP=p; IP4=ip4; IP6=ip6
mwan3_nft_route_plan
'''

class PlanTests(unittest.TestCase):
    def setUp(self):
        self.case = Path(tempfile.mkdtemp(prefix="qa-plan-", dir=ROOT / "tests"))
        for d in ("iface_state", "iface_device"):
            (self.case / d).mkdir()
        for iface, dev in (("wan1", "eth0"), ("wan2", "eth1")):
            (self.case / "iface_state" / iface).write_text("online\n")
            (self.case / "iface_device" / iface).write_text(dev + "\n")

    def tearDown(self):
        shutil.rmtree(self.case, ignore_errors=True)

    def run_plan(self):
        env = {**os.environ, "CASE_DIR": str(self.case), "IPKG_INSTROOT": str(ROOT / "pkg/files")}
        return subprocess.run([env.get("TEST_SHELL", "/bin/sh"), "-c", SCRIPT], env=env,
                              capture_output=True, text=True, check=False)

    def test_per_interface_default_and_connected_routes(self):
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        lines = set(r.stdout.splitlines())
        self.assertIn("route|4|1|default via 192.0.2.1 dev eth0", lines)
        self.assertIn("route|4|2|default via 198.51.100.1 dev eth1", lines)
        self.assertNotIn("route|4|1|default via 198.51.100.1 dev eth1", lines)
        self.assertIn("route|4|1|203.0.113.0/24 dev lan0", lines)
        self.assertIn("route|4|2|203.0.113.0/24 dev lan0", lines)

    def test_bad_snapshot_rejected_without_partial_output(self):
        (self.case / "iface_device/wan2").write_text("bad;device\n")
        r = self.run_plan()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")

SCRIPT_PPP = r'''
. "$IPKG_INSTROOT/lib/mwan3/common.sh"
. "$IPKG_INSTROOT/lib/mwan3/nft-route.sh"
config_foreach() {
	case "$2" in
		interface) for i in $IFACES; do "$1" "$i"; done;;
		member) for i in ${MEMBERS-$IFACES}; do "$1" "$i"; done;;
	esac
}
config_list_foreach() { :; }
config_get_bool() { eval "$1=1"; }
config_get() {
	local v
	case "$3" in
		family) v=$(cat "$CASE_DIR/family/$2" 2>/dev/null) || v=ipv4; eval "$1=\$v";;
		interface) eval "$1=\$2";;
		rt_table) v=$(cat "$CASE_DIR/rt_table/$2" 2>/dev/null) || v=0; eval "$1=\$v";;
		*) eval "$1=ipv4";;
	esac
}
mwan3_get_iface_id() { case "$2" in wan1) eval "$1=1";; vwan1) eval "$1=4";; vwan2) eval "$1=5";; esac; }
ip4() { cat "$CASE_DIR/main4" 2>/dev/null; }
ip6() { :; }
uci() { local k=${3#network.}; cat "$CASE_DIR/saved/$k" 2>/dev/null; }
ubus() {
	local i=${3#network.interface.}
	echo "$i" >> "$CASE_DIR/ubus.calls"
	[ -f "$CASE_DIR/status/$i" ] || return 1
	printf "%s\n" "$CASE_DIR/status/$i"
}
# The jshn binary only exists on the target, so the documented jshn interface is
# modelled over a flat "path.key=value" fixture file.
json_load() { JSON_FIX=$1; JSON_CUR=; }
json_get_var() {
	local v
	v=$(awk -F= -v k="$JSON_CUR$2" '$1==k {sub(/^[^=]*=/,""); print; exit}' "$JSON_FIX")
	eval "$1=\$v"
}
json_get_vars() { while [ "$#" -gt 0 ]; do json_get_var "$1" "$1"; shift; done; }
json_select() {
	case "$1" in
		"..") JSON_CUR=;;
		route) awk -F= 'index($1, "route.") == 1 {f=1} END {exit !f}' "$JSON_FIX" || return 1; JSON_CUR=route.;;
		*[0-9]) JSON_CUR=route.$1.;;
		*) return 1;;
	esac
}
json_get_keys() {
	local k
	k=$(awk -F= -v p="$JSON_CUR" 'index($1, p) == 1 {k=substr($1, length(p)+1); sub(/\..*/, "", k); print k}' "$JSON_FIX" | sort -u | tr "\n" " ")
	eval "$1=\$k"
}
MWAN3_NFT_CANDIDATE_DIR="$CASE_DIR"; MMX_MASK=0x3e00; MMX_BLACKHOLE=0x3a00; MMX_UNREACHABLE=0x3c00
MM_BLACKHOLE=29; MM_UNREACHABLE=30; MWAN3_INTERFACE_MAX=28; NO_IPV6=0
MWAN3_ROUTE_LINE_EXP=p; IP4=ip4; IP6=ip6
mwan3_nft_route_plan
'''


class PppDefaultTests(unittest.TestCase):
    """An online PPPoE member without a main-table default keeps its own."""

    def setUp(self):
        self.case = Path(tempfile.mkdtemp(prefix="qa-ppp-", dir=ROOT / "tests"))
        for d in ("iface_state", "iface_device", "family", "saved", "status", "rt_table"):
            (self.case / d).mkdir()
        (self.case / "main4").write_text("10.0.0.0/24 dev pppoe-wan1 proto kernel scope link src 10.0.0.2\n")
        self.iface = "wan1"
        (self.case / "iface_state" / self.iface).write_text("online\n")
        (self.case / "iface_device" / self.iface).write_text("pppoe-wan1\n")
        (self.case / "saved" / "wan1.proto").write_text("pppoe\n")
        self.write_status()

    def tearDown(self):
        shutil.rmtree(self.case, ignore_errors=True)

    def default_route(self, nexthop="198.51.100.65", source="0.0.0.0/0", target="0.0.0.0", mask=0, dev=None):
        return {"target": target, "mask": mask, "nexthop": nexthop, "source": source,
                "device": dev or f"pppoe-{self.iface}"}

    def write_status(self, routes=None, **fields):
        doc = {"proto": "pppoe", "up": 1, "pending": 0, "l3_device": f"pppoe-{self.iface}"}
        doc.update(fields)
        lines = [f"{k}={v}" for k, v in doc.items()]
        for n, route in enumerate([self.default_route()] if routes is None else routes, 1):
            for k, v in route.items():
                lines.append(f"route.{n}.{k}={v}")
        (self.case / "status" / self.iface).write_text("\n".join(lines) + "\n")

    def add_iface(self, iface, device, nexthop):
        (self.case / "iface_state" / iface).write_text("online\n")
        (self.case / "iface_device" / iface).write_text(device + "\n")
        (self.case / "saved" / f"{iface}.proto").write_text("pppoe\n")
        route = {"target": "0.0.0.0", "mask": 0, "nexthop": nexthop, "source": "0.0.0.0/0", "device": device}
        lines = ["proto=pppoe", "up=1", "pending=0", f"l3_device={device}"]
        lines += [f"route.1.{k}={v}" for k, v in route.items()]
        (self.case / "status" / iface).write_text("\n".join(lines) + "\n")

    def run_plan(self, ifaces=None, members=None):
        ifaces = self.iface if ifaces is None else ifaces
        env = {**os.environ, "CASE_DIR": str(self.case), "IPKG_INSTROOT": str(ROOT / "pkg/files"),
               "IFACES": ifaces, "MEMBERS": ifaces if members is None else members}
        return subprocess.run([env.get("TEST_SHELL", "/bin/sh"), "-c", SCRIPT_PPP], env=env,
                              capture_output=True, text=True, check=False)

    def defaults(self, r):
        return [l for l in r.stdout.splitlines() if "|default" in l]

    def ubus_calls(self):
        calls = self.case / "ubus.calls"
        return calls.read_text().split() if calls.exists() else []

    def test_missing_pppoe_default_is_rebuilt(self):
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r), ["route|4|1|default via 198.51.100.65 dev pppoe-wan1"])
        self.assertEqual(self.ubus_calls(), ["wan1"])

    def test_main_default_wins_without_ubus(self):
        with open(self.case / "main4", "a") as fp:
            fp.write("default via 198.51.100.65 dev pppoe-wan1 metric 10\n")
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r), ["route|4|1|default via 198.51.100.65 dev pppoe-wan1 metric 10"])
        self.assertEqual(self.ubus_calls(), [])

    def test_narrow_main_default_does_not_close_the_gap(self):
        with open(self.case / "main4", "a") as fp:
            fp.write("default via 198.51.100.65 dev pppoe-wan1 linkdown\n")
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("route|4|1|default via 198.51.100.65 dev pppoe-wan1", self.defaults(r))

    def test_saved_proto_not_pppoe_is_out_of_scope(self):
        (self.case / "saved" / "wan1.proto").write_text("dhcp\n")
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r), [])
        self.assertEqual(self.ubus_calls(), [])

    def test_defaultroute_off_is_respected(self):
        (self.case / "saved" / "wan1.defaultroute").write_text("0\n")
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r), [])
        self.assertEqual(self.ubus_calls(), [])

    def test_custom_rt_table_is_out_of_scope(self):
        (self.case / "rt_table" / "wan1").write_text("7\n")
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r), [])
        self.assertEqual(self.ubus_calls(), [])

    def test_saved_pppoe_without_ubus_status_fails(self):
        (self.case / "status" / "wan1").unlink()
        r = self.run_plan()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")

    def test_runtime_not_up_fails(self):
        self.write_status(up=0)
        r = self.run_plan()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")

    def test_runtime_pending_fails(self):
        self.write_status(pending=1)
        r = self.run_plan()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")

    def test_l3_device_mismatch_fails(self):
        self.write_status(l3_device="pppoe-other")
        r = self.run_plan()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")

    def test_default_after_other_route_entries(self):
        self.write_status(routes=[self.default_route(target="10.0.0.0", mask=24, nexthop=""),
                                  self.default_route()])
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r), ["route|4|1|default via 198.51.100.65 dev pppoe-wan1"])

    def test_empty_nexthop_becomes_device_route(self):
        self.write_status(routes=[self.default_route(nexthop="")])
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r), ["route|4|1|default dev pppoe-wan1 scope link"])

    def test_zero_nexthop_becomes_device_route(self):
        self.write_status(routes=[self.default_route(nexthop="0.0.0.0")])
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r), ["route|4|1|default dev pppoe-wan1 scope link"])

    def test_invalid_nexthop_fails(self):
        self.write_status(routes=[self.default_route(nexthop="198.51.100")])
        r = self.run_plan()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")

    def test_ambiguous_defaults_are_not_guessed(self):
        self.write_status(routes=[self.default_route(nexthop="198.51.100.65"),
                                  self.default_route(nexthop="198.51.100.66")])
        r = self.run_plan()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")

    def test_foreign_source_is_never_borrowed(self):
        self.write_status(routes=[self.default_route(source="198.51.100.99")])
        r = self.run_plan()
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(r.stdout, "")

    def test_non_member_pppoe_does_not_block(self):
        self.case.joinpath("saved", "wan1.proto").write_text("pppoe\n")
        (self.case / "status" / "wan1").unlink()
        r = self.run_plan(members="")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r), [])

    def test_offline_interface_is_not_rebuilt(self):
        (self.case / "iface_state" / "wan1").write_text("offline\n")
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r), [])
        self.assertEqual(self.ubus_calls(), [])

    def test_ipv6_interface_is_never_rebuilt(self):
        (self.case / "family" / "wan1").write_text("ipv6\n")
        r = self.run_plan()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r), [])
        self.assertEqual(self.ubus_calls(), [])

    def test_live_mix_main_foreign_and_own_ubus_defaults(self):
        """Live shape: main has ONLY vwan1 + a foreign eth2 default; wan1/vwan2
        must each be rebuilt from their own runtime, and vwan1 must not be
        touched (its main default already closes the gap)."""
        (self.case / "main4").write_text(
            "default via 192.0.2.129 dev pppoe-vwan1 metric 10\n"
            "default via 203.0.113.1 dev eth2 metric 20\n"
            "198.51.100.22 dev pppoe-wan1 proto kernel scope link src 198.51.100.48\n")
        self.write_status(routes=[self.default_route(nexthop="198.51.100.65")])
        (self.case / "iface_state" / "vwan1").write_text("online\n")
        (self.case / "iface_device" / "vwan1").write_text("pppoe-vwan1\n")
        (self.case / "saved" / "vwan1.proto").write_text("pppoe\n")
        # vwan1 has no status file on purpose: touching ubus there would fail.
        self.add_iface("vwan2", "pppoe-vwan2", "203.0.113.50")
        r = self.run_plan("wan1 vwan1 vwan2")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r),
                         ["route|4|1|default via 198.51.100.65 dev pppoe-wan1",
                          "route|4|4|default via 192.0.2.129 dev pppoe-vwan1 metric 10",
                          "route|4|5|default via 203.0.113.50 dev pppoe-vwan2"])
        self.assertEqual(self.ubus_calls(), ["wan1", "vwan2"])
        self.assertNotIn("203.0.113.1", r.stdout)
    def test_each_pppoe_interface_uses_its_own_nexthop(self):
        self.add_iface("vwan1", "pppoe-vwan1", "192.0.2.129")
        r = self.run_plan("wan1 vwan1")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.defaults(r),
                         ["route|4|1|default via 198.51.100.65 dev pppoe-wan1",
                          "route|4|4|default via 192.0.2.129 dev pppoe-vwan1"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
