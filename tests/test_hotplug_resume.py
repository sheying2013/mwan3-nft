#!/usr/bin/env python3
"""Behaviour tests for pkg/files/etc/hotplug.d/iface/15-mwan3 link signalling.

Self-contained: no dependency on tests/lifecycle-entry/stubs. Each case builds
host stubs in a TemporaryDirectory inside the worktree (never /tmp), rewrites
the /lib and /var/run paths in a generated copy of the real hook, and runs it
with sh.

Contract under test:
  * ifup wakes the tracker (USR2) even when the nft service transaction fails,
    exactly once; the failing rc and the /var/run/mwan3-hotplug.failed sentinel
    are still preserved (exit 4).
  * ifup success sends USR2 exactly once and writes no sentinel.
  * ifdown keeps USR1 and the failure rc.
  * a missing tracker instance is never created and never signalled.
"""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HOOK = REPO / "pkg/files/etc/hotplug.d/iface/15-mwan3"

STUBS = {
    "lib/functions.sh": """\
LOG() { printf 'LOG %s %s\n' "$1" "$2" >> "$LOGFILE"; }
config_get_bool() { eval "$1=${TEST_ENABLED:-0}"; }
""",
    "lib/functions/network.sh": "# network.sh stub: nothing needed\n",
    "lib/functions/procd.sh": """\
procd_running() { printf 'PROCD_RUNNING %s %s\n' "$1" "$2" >> "$LOGFILE"; return "${TEST_TRACKER_RUNNING:-0}"; }
procd_send_signal() { printf 'SIGNAL %s %s %s\n' "$1" "$2" "$3" >> "$LOGFILE"; return 0; }
procd_open_instance() { printf 'CREATE_INSTANCE %s\n' "$1" >> "$LOGFILE"; }
procd_set_param() { printf 'CREATE_PARAM %s\n' "$1" >> "$LOGFILE"; }
""",
    "lib/mwan3/mwan3.sh": """\
mwan3_init() { return "${TEST_INIT_RC:-0}"; }
""",
    "lib/mwan3/nft.sh": """\
mwan3_nft_ready() { return "${TEST_READY:-0}"; }
mwan3_nft_service_event() { printf 'CALL event %s %s %s\n' "$1" "$2" "$3" >> "$LOGFILE"; return "${TEST_EVENT_RC:-0}"; }
""",
}

INIT_STUB = """\
#!/bin/sh
exit "${TEST_INIT_RUNNING:-0}"
"""

# (needle in hooks source, replacement builder) - asserted present so a refactor
# fails loudly instead of silently testing a stale copy.
REWRITES = (
    (". /lib/functions.sh", lambda r: f". {r}/lib/functions.sh"),
    (". /lib/functions/network.sh", lambda r: f". {r}/lib/functions/network.sh"),
    (". /lib/mwan3/mwan3.sh", lambda r: f". {r}/lib/mwan3/mwan3.sh"),
    (". /lib/mwan3/nft.sh", lambda r: f". {r}/lib/mwan3/nft.sh"),
    (". /lib/functions/procd.sh", lambda r: f". {r}/lib/functions/procd.sh"),
    ("/var/run/mwan3-migration/admission.block", lambda r: f"{r}/gate"),
    ("/var/run/mwan3-hotplug.failed", lambda r: f"{r}/failed"),
    ("/etc/init.d/mwan3 running", lambda r: f"{r}/etc-init-mwan3 running"),
)


class HotplugSignalTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="hotplug-resume.", dir=str(REPO / "tests"))
        self.root = Path(self._tmp.name)
        for rel, body in STUBS.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
        init = self.root / "etc-init-mwan3"
        init.write_text(INIT_STUB)
        init.chmod(0o755)
        self.hook = self.root / "15-mwan3"
        self.failed = self.root / "failed"
        src = HOOK.read_text()
        for needle, build in REWRITES:
            self.assertGreaterEqual(src.count(needle), 1, f"hook source lost anchor: {needle}")
            src = src.replace(needle, build(self.root))
        self.hook.write_text(src)
        self.hook.chmod(0o755)

    def tearDown(self):
        self._tmp.cleanup()

    def run_hook(self, action="ifup", interface="wan", device="eth0", **env_extra):
        log = self.root / "log"
        log.write_text("")
        env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "LOGFILE": str(log),
            "ACTION": action,
            "INTERFACE": interface,
            "DEVICE": device,
            "TEST_INIT_RC": "0",
            "TEST_INIT_RUNNING": "0",
            "TEST_READY": "0",
            "TEST_ENABLED": "1",
            "TEST_TRACKER_RUNNING": "0",
            "TEST_EVENT_RC": "0",
        }
        env.update({k: str(v) for k, v in env_extra.items()})
        proc = subprocess.run(["sh", str(self.hook)], env=env, capture_output=True, text=True, timeout=20)
        lines = log.read_text().splitlines()
        return proc.returncode, lines, proc

    def signals(self, lines, sig):
        return [l for l in lines if l.startswith("SIGNAL ") and l.endswith(" " + sig)]

    def sentinel(self):
        return self.failed.read_text() if self.failed.exists() else ""

    def test_ifup_event_failure_still_signals_tracker_once(self):
        rc, lines, _ = self.run_hook(TEST_EVENT_RC="1")
        self.assertEqual(rc, 4, lines)
        self.assertEqual(self.signals(lines, "USR2"), ["SIGNAL mwan3 track_wan USR2"], lines)
        self.assertEqual(self.sentinel(), "1\n")
        self.assertTrue(any(l.startswith("CALL event ifup wan eth0") for l in lines), lines)

    def test_ifup_success_signals_tracker_once(self):
        rc, lines, _ = self.run_hook()
        self.assertEqual(rc, 0, lines)
        self.assertEqual(self.signals(lines, "USR2"), ["SIGNAL mwan3 track_wan USR2"], lines)
        self.assertEqual(self.sentinel(), "")

    def test_ifdown_failure_keeps_usr1_and_failure_rc(self):
        rc, lines, _ = self.run_hook(action="ifdown", TEST_EVENT_RC="1")
        self.assertEqual(rc, 4, lines)
        self.assertEqual(self.signals(lines, "USR1"), ["SIGNAL mwan3 track_wan USR1"], lines)
        self.assertEqual(self.sentinel(), "1\n")

    def test_missing_tracker_instance_is_not_created(self):
        rc, lines, _ = self.run_hook(TEST_TRACKER_RUNNING="1")
        self.assertEqual(rc, 0, lines)
        self.assertTrue(any(l.startswith("CALL event ifup wan eth0") for l in lines), lines)
        self.assertEqual(self.signals(lines, "USR2"), [], lines)
        self.assertEqual([l for l in lines if l.startswith(("CREATE_INSTANCE", "CREATE_PARAM"))], [], lines)

    def test_ifup_without_device_exits_before_signal(self):
        rc, lines, _ = self.run_hook(device="")
        self.assertEqual(rc, 3, lines)
        self.assertEqual(self.signals(lines, "USR2"), [], lines)

    def test_disabled_interface_exits_before_signal(self):
        rc, lines, _ = self.run_hook(TEST_ENABLED="0")
        self.assertEqual(rc, 0, lines)
        self.assertEqual(self.signals(lines, "USR2"), [], lines)
        self.assertEqual([l for l in lines if l.startswith("CALL ")], [], lines)

    def test_admission_gate_blocks_before_any_work(self):
        (self.root / "gate").write_text("")
        rc, lines, _ = self.run_hook()
        self.assertEqual(rc, 0, lines)
        self.assertEqual(lines, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
