#!/usr/bin/env python3
"""PPPoE route readiness gate of the ubus mwan3.status provider.

The provider is ucode, so its own functions are run under a real ucode
interpreter against stubs for readfile, popen, stat and cursor. The stubs answer
from the on-disk generation layout and from a recorded
'ip -4 -j -N route show table all default' document, and they count every read
and command, so the assertions cover the gate itself: one query and one read per
request, an exact table match, and no verdict claimed from main or from a source
selector.

Standalone, from the tests/ directory of the package tree:
    python3 tests/test_rpc_pppoe_routes.py
Set TEST_UCODE to point at a ucode binary; without one the tests skip.
"""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROVIDER = ROOT / "pkg/files/usr/share/rpcd/ucode/mwan3"
UCODE = os.environ.get("TEST_UCODE") or shutil.which("ucode")

# The gate functions the checks rely on; the rest of the provider is kept too.
REQUIRED = (
    "route_members",
    "route_defaults",
    "route_gate",
    "route_report",
    "route_status",
    "parse_policy_snapshot_gen",
    "get_applied_state",
    "current_state",
    "committed_dir",
)

GEN = "/var/run/mwan3/nft/generation.7"
QUERY = "ip -4 -j -N route show table all default 2>/dev/null"

STUBS = """const SEEN = { 'cmd': [], 'file': {} };

function in_list(list, value) {
\tfor (let item in list) {
\t\tif (item == value) {
\t\t\treturn true;
\t\t}
\t}
\treturn false;
}

function readfile(path) {
\tSEEN.file[path] = (SEEN.file[path] ?? 0) + 1;
\treturn exists(CASE.files, path) ? CASE.files[path] : null;
}

function stat(path) {
\treturn in_list(CASE.dirs, path) ? { 'size': 1 } : null;
}

function popen(cmd, mode) {
\tpush(SEEN.cmd, cmd);
\tlet out = '';
\tlet rc = 127;
\tif (substr(cmd, 0, 8) == 'readlink') {
\t\tout = CASE.readlink ?? '';
\t\trc = CASE.readlink == null ? 1 : 0;
\t} else if (substr(cmd, 0, 6) == 'ip -4 ') {
\t\trc = CASE.show_rc ?? 0;
\t\tout = rc != 0 ? '' : (exists(CASE, 'show_raw') ? CASE.show_raw : sprintf('%J', CASE.show));
\t}
\treturn { 'read': (ignored) => out, 'close': () => rc };
}

function cursor() {
\treturn {
\t\t'get': (pkg, section, option) => {
\t\t\tconst found = CASE.uci[pkg] ?? null;
\t\t\treturn found != null && exists(found, section) ? (found[section][option] ?? null) : null;
\t\t},
\t};
}
"""

RESET = """function __reset() {
\trequest_state = null;
\troute_cache = null;
\tcommitted_cached = false;
\tcommitted_cache = null;
\tcommitted_target = null;
}"""

RUNNER = """__reset();

const report = route_report();
const result = {
\t'ready': report.ready,
\t'status': report.status,
\t'iface': report.iface,
\t'probe': {},
\t'calls': SEEN,
};

for (let name in CASE.probe) {
\tresult.probe[name] = route_status(name);
}

print(sprintf('%J', result));
"""

def provider_body(text: str) -> str:
    """The provider with its I/O entry points removed, in source order.

    Imports, the ubus connection and the exported method table are dropped; the
    remaining top level constants, state and functions are kept verbatim and in
    order, because ucode binds a function body to the bindings that exist when
    that function is declared.
    """
    kept = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("const methods = "):
            break
        if stripped.startswith("import ") or stripped.startswith("const ubus = "):
            continue
        kept.append(line)
    body = "\n".join(kept)
    missing = [name for name in REQUIRED if "function %s(" % name not in body]
    if missing:
        raise AssertionError("functions %s not found in %s" % (", ".join(missing), PROVIDER))
    return body


def driver(case: dict) -> str:
    parts = [
        "const CASE = " + json.dumps(case) + ";",
        STUBS,
        provider_body(PROVIDER.read_text()),
        RESET,
        RUNNER,
    ]
    return "\n\n".join(parts) + "\n"


def run_gate(case: dict) -> dict:
    """Run the extracted gate once against one stubbed generation."""
    with tempfile.TemporaryDirectory() as tmp:
        script = Path(tmp) / "gate.uc"
        script.write_text(driver(case))
        done = subprocess.run([UCODE, str(script)], capture_output=True, text=True, timeout=120)
    if done.returncode != 0:
        raise AssertionError("ucode failed: %s\n%s" % (done.stdout, done.stderr))
    return json.loads(done.stdout)


def committed() -> dict:
    """A committed generation with one online IPv4 PPPoE policy member."""
    return {
        "readlink": "generation.7",
        "dirs": [GEN],
        "files": {
            GEN + "/applied": "gen=7 status=ok ts=1700000000",
            GEN + "/policies": "gen 7\npolicy 4 default wan 1 2",
            GEN + "/routes": "rule|4|1000|iif|pppoe-wan1|lookup|3",
            GEN + "/iface_state/wan": "online",
            GEN + "/iface_device/wan": "pppoe-wan1",
        },
        "uci": {
            "mwan3": {"wan": {"family": "ipv4"}},
            "network": {"wan": {"proto": "pppoe"}},
        },
        "show": [{"dst": "default", "dev": "pppoe-wan1", "table": "3",
                  "protocol": "4", "metric": 11, "flags": []}],
        "probe": ["wan", "lan"],
    }


def build(files=None, **over) -> dict:
    case = committed()
    if files:
        case["files"] = dict(case["files"], **files)
    case.update(over)
    return case


@unittest.skipUnless(UCODE and PROVIDER.is_file(), "needs ucode and the provider source")
class RouteGateTests(unittest.TestCase):
    def test_a_default_needs_the_exact_table_and_device(self):
        ok = run_gate(build())
        self.assertEqual({"wan": "ok"}, ok["iface"])
        self.assertEqual(True, ok["ready"])
        self.assertEqual("ok", ok["status"])
        self.assertEqual("not_applicable", ok["probe"]["lan"])

        # A main-table route has no table field and never answers for an iface.
        main = run_gate(build(show=[{"dst": "default", "dev": "pppoe-wan1"}]))
        self.assertEqual({"wan": "missing"}, main["iface"])
        self.assertEqual("route_missing", main["status"])

        # A source selector carries one source, not the whole interface.
        sourced = run_gate(build(show=[{"dst": "default", "dev": "pppoe-wan1",
                                       "table": "3", "from": "10.9.9.0/24"}]))
        self.assertEqual({"wan": "missing"}, sourced["iface"])

        # Right default, wrong table: the ledger table must match exactly.
        other = run_gate(build(show=[{"dst": "default", "dev": "pppoe-wan1", "table": "4"}]))
        self.assertEqual({"wan": "missing"}, other["iface"])

        wrong = run_gate(build(show=[{"dst": "default", "dev": "pppoe-lan", "table": "3"}]))
        self.assertEqual({"wan": "missing"}, wrong["iface"])

    def test_one_query_and_one_read_per_generation_file(self):
        # Two members: the cost must not grow with the number of members.
        case = build(
            files={
                GEN + "/policies": "gen 7\npolicy 4 default wan 1 2\npolicy 4 backup wan2 1 2",
                GEN + "/routes": "rule|4|1000|iif|pppoe-wan1|lookup|3\n"
                                 "rule|4|1001|iif|pppoe-wan2|lookup|4",
                GEN + "/iface_state/wan2": "online",
                GEN + "/iface_device/wan2": "pppoe-wan2",
            },
            uci={
                "mwan3": {"wan": {"family": "ipv4"}, "wan2": {"family": "ipv4"}},
                "network": {"wan": {"proto": "pppoe"}, "wan2": {"proto": "pppoe"}},
            },
            show=[
                {"dst": "default", "dev": "pppoe-wan1", "table": "3"},
                {"dst": "default", "dev": "pppoe-wan2", "table": "4"},
            ],
        )
        case["probe"] = []
        out = run_gate(case)
        self.assertEqual({"wan": "ok", "wan2": "ok"}, out["iface"])
        self.assertEqual(True, out["ready"])
        queries = [cmd for cmd in out["calls"]["cmd"] if cmd.startswith("ip -4 ")]
        self.assertEqual([QUERY], queries)
        reads = out["calls"]["file"]
        self.assertEqual(1, reads[GEN + "/policies"])
        self.assertEqual(1, reads[GEN + "/routes"])
        for iface, device in (("wan", "pppoe-wan1"), ("wan2", "pppoe-wan2")):
            self.assertEqual(1, reads[GEN + "/iface_state/" + iface])
            self.assertEqual(1, reads[GEN + "/iface_device/" + iface])

    def test_an_unverifiable_route_is_an_error_not_a_pass(self):
        unreadable = run_gate(build(show_rc=1))
        self.assertEqual({"wan": "unknown"}, unreadable["iface"])
        self.assertEqual(False, unreadable["ready"])
        self.assertEqual("route_error", unreadable["status"])

        garbage = run_gate(build(show_raw="not json"))
        self.assertEqual({"wan": "unknown"}, garbage["iface"])
        self.assertEqual("route_error", garbage["status"])

        # A committed generation records every member's state.
        no_state = run_gate(build(files={GEN + "/iface_state/wan": None}))
        self.assertEqual({"wan": "unknown"}, no_state["iface"])
        self.assertEqual("route_error", no_state["status"])

        # No iif ledger rule means the table is unknown, not missing.
        no_rule = run_gate(build(files={GEN + "/routes": "route|4|3|default via 10.1.1.1 dev pppoe-wan1"}))
        self.assertEqual({"wan": "unknown"}, no_rule["iface"])

        # 253-255 are built-in tables and never an interface table.
        main_table = run_gate(build(files={GEN + "/routes": "rule|4|1000|iif|pppoe-wan1|lookup|254"}))
        self.assertEqual({"wan": "unknown"}, main_table["iface"])

    def test_only_online_ipv4_pppoe_members_are_gated(self):
        dhcp = run_gate(build(uci={"mwan3": {"wan": {"family": "ipv4"}},
                                "network": {"wan": {"proto": "dhcp"}}}))
        self.assertEqual({"wan": "not_applicable"}, dhcp["iface"])
        self.assertEqual("ok", dhcp["status"])

        v6 = run_gate(build(uci={"mwan3": {"wan": {"family": "ipv6"}},
                              "network": {"wan": {"proto": "pppoe"}}}))
        self.assertEqual({"wan": "not_applicable"}, v6["iface"])

        offline = run_gate(build(files={GEN + "/iface_state/wan": "offline"}))
        self.assertEqual({"wan": "not_applicable"}, offline["iface"])
        self.assertEqual(True, offline["ready"])

        member = run_gate(build(files={GEN + "/policies": "gen 7\npolicy 4 default lan 1 2"}))
        self.assertEqual({"lan": "not_applicable"}, member["iface"])
        self.assertEqual("not_applicable", member["probe"]["wan"])

    def test_a_generation_the_snapshot_does_not_name_is_not_claimed(self):
        # Committed, but the snapshot names another generation: the tables
        # that would be gated are unknown, so nothing passes.
        stale = run_gate(build(files={GEN + "/policies": "gen 6\npolicy 4 default wan 1 2"}))
        self.assertEqual(False, stale["ready"])
        self.assertEqual("route_error", stale["status"])
        self.assertEqual({}, stale["iface"])
        self.assertEqual("not_applicable", stale["probe"]["wan"])

        # Stopped or half-started: the nft verdict keeps priority.
        failed = run_gate(build(files={GEN + "/applied": "gen=7 status=failed ts=1"}))
        self.assertEqual(True, failed["ready"])
        self.assertEqual("not_applicable", failed["status"])
        self.assertEqual({}, failed["iface"])

        stopped = run_gate(build(readlink=None, dirs=[]))
        self.assertEqual(True, stopped["ready"])
        self.assertEqual("not_applicable", stopped["status"])
        self.assertEqual([], [cmd for cmd in stopped["calls"]["cmd"] if cmd.startswith("ip -4 ")])


if __name__ == "__main__":
    unittest.main()
