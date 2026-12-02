#!/usr/bin/env python3
"""December outage regressions: real shell modules with fixture I/O."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
FILES = ROOT / "pkg/files"
SHELL = os.environ.get("TEST_SHELL", "/bin/sh")

def shell(text, **env):
    return subprocess.run([SHELL, "-c", text], env={**os.environ, **env},
                          text=True, capture_output=True, timeout=20)

def du_kib(path):
    out = subprocess.run(["du", "-sk", str(path)], text=True, capture_output=True, check=True)
    return int(out.stdout.split()[0])

def du_kib_each(paths):
    out = subprocess.run(["du", "-sk", *map(str, paths)], text=True, capture_output=True, check=True)
    return [int(line.split()[0]) for line in out.stdout.splitlines() if line.strip()]

class RouteDumpTests(unittest.TestCase):
    def run_dump(self, key="2", status="2", full_status="0", diagnostic="Dump terminated", full="", direct=""):
        script = "\n".join([
            '. "$MODULE"',
            'fakeip() { case "$*" in "-N route list table all") printf "%s\\n" "$FULL"; return "$FULL_STATUS";; *) printf "%s\\n" "$DIRECT$DIAGNOSTIC"; return "$STATUS";; esac; }',
            '_rr_ip=fakeip; _rr_key=$KEY; mwan3_nft_route_list_table',
        ])
        return shell(script, MODULE=str(FILES / "lib/mwan3/nft-route.sh"), KEY=key,
                     STATUS=status, FULL_STATUS=full_status, DIAGNOSTIC=diagnostic, FULL=full, DIRECT=direct)

    def test_confirmed_empty(self):
        r = self.run_dump(full="default table 3 via 192.0.2.1 dev eth0")
        self.assertEqual((r.returncode, r.stdout.strip()), (0, ""), r.stderr)

    def test_numeric_exact_table_and_preserved_selector(self):
        full = "default table 20 via 192.0.2.20 dev eth0\ndefault table 2 via 192.0.2.2 dev eth1 metric 7\n2001:db8::/64 from 2001:db8:1::/64 table 2 dev eth2 expires 30sec"
        r = self.run_dump(full=full)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines(), ["default via 192.0.2.2 dev eth1 metric 7", "2001:db8::/64 from 2001:db8:1::/64 dev eth2 expires 30sec"])

    def test_fail_closed(self):
        for args in ({"full_status":"1"}, {"status":"1"}, {"diagnostic":"Dump terminated\nInterrupted"}):
            with self.subTest(args=args):
                self.assertNotEqual(self.run_dump(**args).returncode, 0)

    def test_explicit_missing_and_success(self):
        for family in ("ipv4", "ipv6"):
            r = self.run_dump(diagnostic=f"Error: {family}: FIB table does not exist.")
            self.assertEqual(r.returncode, 0)
        r = self.run_dump(status="0", diagnostic="", direct="default via 192.0.2.1 dev eth0")
        self.assertEqual(r.stdout.strip(), "default via 192.0.2.1 dev eth0")

class RecycleTests(unittest.TestCase):
    def test_count_bytes_and_active_state(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests", prefix="qa-dec3-") as temp:
            root = Path(temp)
            recycle = root / "recycle"
            recycle.mkdir()
            for name in ("current", "previous", "pending"):
                (root / name).mkdir()
                (root / name / "keep").write_text("active")
            outside = root / "outside"
            outside.mkdir()
            (outside / "keep").write_text("untouched")
            (recycle / "candidate.link").symlink_to(outside, target_is_directory=True)
            for i in range(22):
                (recycle / f"candidate.{i}").write_bytes(b"x" * 1024)
            (recycle / "candidate.oversize").write_bytes(b"x" * (2200 * 1024))
            (recycle / "unknown.keep").write_text("not ours")
            r = shell('. "$MODULE"; mwan3_nft_svc_recycle_prune', MODULE=str(FILES / "lib/mwan3/nft-service.sh"), MWAN3_NFT_DIR=temp)
            self.assertEqual(r.returncode, 0, r.stderr)
            owned = [p for p in recycle.iterdir() if p.name.startswith("candidate.")]
            self.assertLessEqual(len(owned), 16)
            self.assertFalse((recycle / "candidate.oversize").exists())
            du = subprocess.run(["du", "-sk", str(recycle)], text=True, capture_output=True, check=True)
            self.assertLessEqual(int(du.stdout.split()[0]), 2048)
            for name in ("current", "previous", "pending", "outside"):
                self.assertTrue((root / name / "keep").exists())
            self.assertEqual((recycle / "unknown.keep").read_text(), "not ours")

class RecycleStressTests(unittest.TestCase):
    def recycle(self, root, source):
        return shell('. "$MODULE"; mwan3_nft_svc_recycle "$SRC"',
                     MODULE=str(FILES / "lib/mwan3/nft-service.sh"),
                     MWAN3_NFT_DIR=str(root), SRC=str(source))

    def test_sixty_four_candidates_stay_bounded_and_keep_active_state(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests", prefix="qa-dec3-") as temp:
            root = Path(temp)
            for gen in ("generation.7", "generation.8"):
                (root / gen / "iface_state").mkdir(parents=True)
                (root / gen / "applied").write_text("gen status=ok ts=1\n")
                (root / gen / "body.batch").write_text("add table ip mwan3\n")
                (root / gen / "nft.batch").write_text("add table ip mwan3\n")
                (root / gen / "policies").write_text("policy wan main\n")
                (root / gen / "routes").write_text("")
                (root / gen / "owned").write_text("")
                (root / gen / "protected").write_text("mode=none\n")
                (root / gen / "protected.digest").write_text("mode=none\n")
                (root / gen / "iface_state" / "wan").write_text("up\n")
            (root / "current").symlink_to("generation.8")
            (root / "previous").symlink_to("generation.7")
            (root / "pending").mkdir()
            (root / "pending" / "meta").write_text("gen=9\nold=8\nphase=routes\n")
            (root / "pending" / "routes.plan").write_text("")
            (root / "pending" / "protected").write_text("mode=none\n")
            recycle = root / "recycle"
            for i in range(64):
                source = root / f"candidate.{i}"
                source.mkdir()
                (source / "body.batch").write_bytes(b"x" * (1024 * 1024))
                r = self.recycle(root, source)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertFalse(source.exists(), f"step {i}: candidate was not moved")
                owned = sorted(p for p in recycle.iterdir() if p.name.startswith("candidate."))
                self.assertLessEqual(len(owned), 16, f"step {i}: {[p.name for p in owned]}")
                self.assertTrue(any(p.name.startswith(f"candidate.{i}.") for p in owned),
                                f"step {i}: newest candidate was evicted")
                sizes = [du_kib(recycle), *du_kib_each(owned)]
                declared = sum(sizes[1:])
                self.assertLessEqual(declared, 2048, f"step {i}: declared bytes {declared}")
                # The declared total counts entries; the recycle inode itself sits outside it.
                self.assertLessEqual(sizes[0] - declared, 64, f"step {i}: directory overhead {sizes[0] - declared}")
                self.assertEqual(os.readlink(root / "current"), "generation.8", f"step {i}: current moved")
                self.assertEqual(os.readlink(root / "previous"), "generation.7", f"step {i}: previous moved")
                self.assertTrue((root / "generation.8" / "applied").is_file())
                self.assertTrue((root / "generation.7" / "applied").is_file())
                self.assertEqual((root / "pending" / "meta").read_text(), "gen=9\nold=8\nphase=routes\n")
            oversize = root / "candidate.oversize"
            oversize.mkdir()
            (oversize / "body.batch").write_bytes(b"x" * (2100 * 1024))
            r = self.recycle(root, oversize)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertFalse(oversize.exists())
            self.assertFalse(any(p.name.startswith("candidate.oversize") for p in recycle.iterdir()))

    def test_budget_evicts_by_mtime_not_only_count(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests", prefix="qa-dec3-") as temp:
            root = Path(temp)
            recycle = root / "recycle"
            recycle.mkdir()
            base = 1600000000
            for i in range(8):
                item = recycle / f"candidate.{i}"
                item.mkdir()
                (item / "body.batch").write_bytes(b"x" * (400 * 1024))
                os.utime(item, (base + i * 60, base + i * 60))
            # Every entry is below 2048 KiB; six of them exceed the budget together.
            self.assertTrue(all(size < 2048 for size in du_kib_each([recycle / f"candidate.{i}" for i in range(8)])))
            r = shell('. "$MODULE"; mwan3_nft_svc_recycle_prune',
                      MODULE=str(FILES / "lib/mwan3/nft-service.sh"), MWAN3_NFT_DIR=str(root))
            self.assertEqual(r.returncode, 0, r.stderr)
            kept = sorted(p.name for p in recycle.iterdir())
            self.assertEqual(kept, [f"candidate.{i}" for i in range(3, 8)])
            self.assertLessEqual(sum(du_kib_each([recycle / name for name in kept])), 2048)

    def test_symlinked_recycle_dir_is_refused_and_source_kept(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests", prefix="qa-dec3-") as temp:
            root = Path(temp)
            outside = root / "outside"
            outside.mkdir()
            (outside / "keep").write_text("untouched")
            (root / "recycle").symlink_to("outside")
            source = root / "candidate.9"
            source.mkdir()
            (source / "body.batch").write_text("ours")
            r = self.recycle(root, source)
            self.assertNotEqual(r.returncode, 0, "a symlinked recycle directory must be refused")
            self.assertEqual((source / "body.batch").read_text(), "ours")
            self.assertEqual(sorted(p.name for p in outside.iterdir()), ["keep"])
            self.assertEqual(os.readlink(root / "recycle"), "outside")

    def test_prune_fails_closed_when_du_reports_error(self):
        with tempfile.TemporaryDirectory(dir=ROOT / "tests", prefix="qa-dec3-") as temp:
            root = Path(temp)
            recycle = root / "recycle"
            recycle.mkdir()
            for i in range(3):
                (recycle / f"candidate.{i}").mkdir()
                (recycle / f"candidate.{i}" / "body.batch").write_text("x")
            stub = root / "bin"
            stub.mkdir()
            du = stub / "du"
            du.write_text("#!/bin/sh\nprintf '4\\n'\nexit 1\n")
            du.chmod(0o755)
            r = shell('. "$MODULE"; mwan3_nft_svc_recycle_prune',
                      MODULE=str(FILES / "lib/mwan3/nft-service.sh"), MWAN3_NFT_DIR=str(root),
                      PATH=f"{stub}:{os.environ['PATH']}")
            # A valid size on stdout must not hide du's failure: prune has to abort.
            self.assertNotEqual(r.returncode, 0, "du failure must not be swallowed")
            self.assertEqual(sorted(p.name for p in recycle.iterdir()),
                             ["candidate.0", "candidate.1", "candidate.2"])

class HotplugFailureMarkerTests(unittest.TestCase):
    def test_failure_burst_keeps_marker_at_two_bytes(self):
        text = (FILES / "etc/hotplug.d/iface/15-mwan3").read_text()
        text = "\n".join(line for line in text.splitlines() if not line.startswith(". /"))
        with tempfile.TemporaryDirectory(dir=ROOT / "tests", prefix="qa-dec3-") as temp:
            root = Path(temp)
            marker = root / "mwan3-hotplug.failed"
            text = text.replace("/var/run/mwan3-migration/admission.block", str(root / "no-gate"))
            text = text.replace("/etc/init.d/mwan3 running", "test_running")
            text = text.replace("/var/run/mwan3-hotplug.failed", str(marker))
            hook = root / "15-mwan3"
            hook.write_text(text)
            mocks = "\n".join([
                "LOG() { :; }; mwan3_init() { return 0; }; test_running() { return 0; }",
                "mwan3_nft_ready() { return 0; }; config_get_bool() { enabled=1; }",
                "mwan3_nft_service_event() { return 1; }",
            ])
            # hotplug-call runs every hook in its own subshell: the hook's exit must
            # not end the burst and each attempt must rewrite the marker, not append.
            loop = "for i in 1 2 3 4 5; do ( . \"$HOOK\" ); printf 'rc=%s size=%s\\n' \"$?\" \"$(wc -c < \"$MARKER\" | tr -d ' ')\"; done"
            r = shell(mocks + "\n" + loop, HOOK=str(hook), MARKER=str(marker),
                      ACTION="connected", INTERFACE="wan", DEVICE="eth0")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.split(), ["rc=4", "size=2"] * 5)
            self.assertEqual(marker.read_bytes(), b"1\n")

class FirstConnectTests(unittest.TestCase):
    def test_first_connected_publishes_and_shutdown_skips(self):
        text = (FILES / "etc/hotplug.d/iface/15-mwan3").read_text()
        text = "\n".join(line for line in text.splitlines() if not line.startswith(". /"))
        text = text.replace("/var/run/mwan3-migration/admission.block", "/nonexistent-dec3-test-gate")
        text = text.replace("/etc/init.d/mwan3 running", "test_running")
        mocks = "\n".join([
            "LOG() { :; }; mwan3_init() { return 0; }; test_running() { return 0; }",
            "mwan3_nft_ready() { return 0; }; config_get_bool() { enabled=1; }",
            'mwan3_nft_service_event() { printf "EVENT:%s:%s:%s\\n" "$1" "$2" "$3"; }',
        ])
        for shutdown, expected in (("0", "EVENT:connected:wan:eth0"), ("1", "")):
            r = shell(mocks + "\n" + text, ACTION="connected", INTERFACE="wan", DEVICE="eth0", FIRSTCONNECT="1", MWAN3_SHUTDOWN=shutdown)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.strip(), expected)

if __name__ == "__main__":
    unittest.main(verbosity=2)
