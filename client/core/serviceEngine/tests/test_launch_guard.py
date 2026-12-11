#!/usr/bin/env python3
"""Exercise the embedded macOS rollback script (LaunchGuard.cpp) with isolated fixtures.

No network, real applications, signing identities or GUI launches are used.
Run: WW_TEST=1 WW_TEST_ID=launch-guard python3 -m unittest discover -s
client/core/serviceEngine/tests -p test_launch_guard.py -v
"""
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile
import unittest


MOCK = r'''
import os, pathlib, sys
root = pathlib.Path(os.environ["WW_ROLLBACK_TEST_ROOT"])
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
fault = os.environ.get("WW_ROLLBACK_TEST_FAULT", "")
with (root / "commands").open("a") as f:
    f.write(name + " " + repr(args) + "\n")
if name == "codesign":
    if fault == "signature" and "-R=notarized" not in args: sys.exit(1)
    if fault == "notarization" and "-R=notarized" in args: sys.exit(1)
elif name == "mv":
    src, dst = args[-2:]
    if fault == "swap" and src.endswith(("previous.app", "previous.kept")): sys.exit(1)
    if fault == "disarm" and dst.endswith(".kept"): sys.exit(1)
    os.rename(src, dst)
elif name == "open":
    with (root / "opened").open("a") as f:
        f.write((pathlib.Path(args[-1]) / "version").read_text() + "\n")
    if fault == "launch": sys.exit(1)
elif name == "osascript":
    (root / "alert").write_text(args[-1])
elif name == "lsregister":
    # Records whether the bundle still existed when LaunchServices was told (-u must come before the rename).
    with (root / "lsregister").open("a") as f:
        f.write("%s %s exists=%s\n" % (args[0], args[-1], pathlib.Path(args[-1]).exists()))
    if fault == "register" and args[0] == "-f": sys.exit(1)
    if fault in ("register", "unregister") and args[0] == "-u": sys.exit(1)  # also "never registered"
else:
    raise AssertionError(name)
'''


class RollbackScriptTests(unittest.TestCase):
    # The layout older finishers leave (previous.app); RollbackKeptStoreTests runs every test on the 151+ layout.
    PREV_NAME = "previous.app"

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="tribe-rollback-test-", dir="/tmp")
        self.root = Path(self.temporary.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name in ("codesign", "mv", "open", "osascript"):
            command = self.bin / name
            command.write_text(f"#!{sys.executable}\n" + MOCK)
            command.chmod(0o700)
        self.dst = self.root / "Applications" / "Tribe VPN.app"
        self.state = self.root / "state"
        self.prev = self.state / self.PREV_NAME
        for app, version, marketing in ((self.dst, "new", "5.1.80"), (self.prev, "old", "5.1.79")):
            (app / "Contents").mkdir(parents=True)
            (app / "version").write_text(version)
            self.set_plist(app, marketing)
        (self.state / "pending.json").write_text(
            '{"from":"5.1.79","to":"5.1.80","app":"%s","installed_at":1,"attempts":2,"mode":"auto"}\n' % self.dst)
        (self.state / "previous.json").write_text('{"version":"5.1.79","path":"%s","kept_at":1}\n' % self.prev)
        (self.state / "confirmed").write_text("")
        source = (Path(__file__).parent.parent / "LaunchGuard.cpp").read_text()
        script = re.search(r'R"SH\((.*?)\)SH";', source, re.S).group(1)
        script = script.replace("sleep 0.5", "sleep 0.01")
        script = script.replace("/usr/bin/osascript", str(self.bin / "osascript"))
        self.script = self.state / "rollback.sh"
        self.script.write_text(script)
        self.script.chmod(0o700)
        self.env = dict(os.environ, PATH=f"{self.bin}:/usr/bin:/bin:/usr/sbin:/sbin",
                        WW_TEST="1", WW_TEST_ID="launch-guard", WW_ROLLBACK_TEST_ROOT=str(self.root))

    def tearDown(self):
        self.temporary.cleanup()

    def set_plist(self, app, version, bundle="hk.wellwon.vpn"):
        (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": bundle, "CFBundleShortVersionString": version,
        }))

    def run_rollback(self, reason="crash_loop", parent="0", fault="", dst=None):
        self.env["WW_ROLLBACK_TEST_FAULT"] = fault
        return subprocess.run(["/bin/bash", str(self.script), str(dst or self.dst), str(self.state),
                               reason, parent, "Q7DVH5MCWF", "hk.wellwon.vpn", str(self.root / "logs")],
                              env=self.env, capture_output=True, text=True, timeout=15)

    def assert_untouched(self):
        self.assertEqual((self.dst / "version").read_text(), "new")
        self.assertEqual((self.prev / "version").read_text(), "old")
        # Провал отката снимает pending (→ pending.failed): иначе каждый следующий старт снова
        # получает вердикт crash-loop, снова падает на откате и приложение не запускается вовсе.
        self.assertFalse((self.state / "pending.json").exists())
        self.assertTrue((self.state / "pending.failed").exists())
        self.assertFalse((self.state / "rollback.json").exists())
        self.assertFalse((self.root / "opened").exists())

    def test_rollback_swaps_keeps_failed_copy_and_reports(self):
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.dst / "version").read_text(), "old")
        self.assertEqual((self.state / "failed.kept" / "version").read_text(), "new")
        self.assertFalse((self.state / "failed.app").exists())
        self.assertFalse(self.prev.exists())
        report = (self.state / "rollback.json").read_text()
        for needle in ('"from":"5.1.80"', '"to":"5.1.79"', '"reason":"crash_loop"', '"attempts":2', '"mode":"auto"'):
            self.assertIn(needle, report)
        self.assertFalse((self.state / "pending.json").exists())
        self.assertFalse((self.state / "previous.json").exists())
        self.assertFalse((self.state / "confirmed").exists())
        self.assertEqual((self.root / "opened").read_text(), "old\n")
        log = (self.root / "logs" / "self-update.log").read_text()
        self.assertIn("rollback ok: 5.1.80 -> 5.1.79", log)

    def test_rollback_waits_for_parent_and_gives_up_if_it_stays(self):
        parent = subprocess.Popen(["/bin/sleep", "60"], env=self.env)
        try:
            result = self.run_rollback(parent=str(parent.pid))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("не завершилось", (self.root / "alert").read_text())
            self.assert_untouched()
        finally:
            parent.terminate()
            parent.wait(timeout=2)

    def test_rollback_proceeds_after_parent_exits(self):
        # The real parent is reaped by launchd the moment it exits; here a helper thread reaps
        # it, otherwise the zombie would still answer `kill -0` and the script would wait forever.
        import threading
        parent = subprocess.Popen(["/bin/sleep", "0.2"], env=self.env)
        reaper = threading.Thread(target=parent.wait, daemon=True)
        reaper.start()
        result = self.run_rollback(parent=str(parent.pid), reason="blocked")
        reaper.join(timeout=2)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.dst / "version").read_text(), "old")
        self.assertIn('"reason":"blocked"', (self.state / "rollback.json").read_text())

    def test_missing_previous_copy_is_refused(self):
        for f in sorted(self.prev.rglob("*"), reverse=True):
            f.unlink() if f.is_file() else f.rmdir()
        self.prev.rmdir()
        result = self.run_rollback()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Сохранённой предыдущей версии нет", (self.root / "alert").read_text())
        self.assertEqual((self.dst / "version").read_text(), "new")
        self.assertFalse((self.state / "rollback.json").exists())

    def test_untrusted_previous_copy_is_refused(self):
        for fault in ("signature", "notarization"):
            with self.subTest(fault=fault):
                self.assertNotEqual(self.run_rollback(fault=fault).returncode, 0)
                self.assert_untouched()
        self.set_plist(self.prev, "5.1.79", bundle="other.app")
        self.assertNotEqual(self.run_rollback().returncode, 0)
        self.assert_untouched()

    def test_failed_swap_restores_current_version(self):
        result = self.run_rollback(fault="swap")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.dst / "version").read_text(), "new")
        self.assertFalse((self.state / "failed.kept").exists())
        self.assertFalse((self.state / "pending.json").exists())
        self.assertTrue((self.state / "pending.failed").exists())

    def test_launch_failure_after_swap_keeps_previous_version_installed(self):
        result = self.run_rollback(fault="launch")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.dst / "version").read_text(), "old")
        self.assertIn("не запустилась", (self.root / "alert").read_text())
        self.assertTrue((self.state / "rollback.json").exists())

    def test_symlinked_previous_copy_is_refused(self):
        # Ссылка на рабочий бандл проходит codesign/нотаризацию, а mv перенёс бы в /Applications
        # саму ссылку: содержимое меняется после проверки, финишер потом отказывает навсегда.
        real = self.root / "elsewhere.app"
        self.prev.rename(real)
        self.prev.symlink_to(real)
        result = self.run_rollback()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("ссылка", (self.root / "alert").read_text())
        self.assertEqual((self.dst / "version").read_text(), "new")
        self.assertFalse((self.state / "rollback.json").exists())

    def test_translocated_or_volume_app_is_refused(self):
        for bad in ("/Volumes/Tribe VPN/Tribe VPN.app", "/private/var/folders/x/AppTranslocation/y/d/Tribe VPN.app"):
            with self.subTest(dst=bad):
                self.assertNotEqual(self.run_rollback(dst=bad).returncode, 0)
                self.assert_untouched()


class RollbackKeptStoreTests(RollbackScriptTests):
    """The same rollback from the 151+ layout: the kept copy is previous.kept, a folder macOS cannot start."""
    PREV_NAME = "previous.kept"

    def test_kept_store_wins_over_a_legacy_copy(self):
        legacy = self.state / "previous.app"
        (legacy / "Contents").mkdir(parents=True)
        (legacy / "version").write_text("older")
        self.set_plist(legacy, "5.1.78")
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.dst / "version").read_text(), "old")

    def test_one_selection_rule_when_both_forms_exist(self):
        # Review F1: 150 reinstalled over 151 leaves previous.kept; 150's finisher then keeps previous.app and
        # records it. The record decides (as readPrevious / startNeedsRollback do), never the form.
        legacy = self.state / "previous.app"
        (legacy / "Contents").mkdir(parents=True)
        (legacy / "version").write_text("recorded")
        self.set_plist(legacy, "5.1.78")
        (self.state / "previous.json").write_text('{"version":"5.1.78","path":"%s","kept_at":1}\n' % legacy)
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.dst / "version").read_text(), "recorded")
        self.assertIn('"to":"5.1.78"', (self.state / "rollback.json").read_text())
        self.assertEqual((self.prev / "version").read_text(), "old")   # the unrecorded store is left alone

    def test_no_record_prefers_the_store(self):
        legacy = self.state / "previous.app"
        (legacy / "Contents").mkdir(parents=True)
        (legacy / "version").write_text("legacy")
        self.set_plist(legacy, "5.1.78")
        (self.state / "previous.json").unlink()
        self.assertEqual(self.run_rollback().returncode, 0)
        self.assertEqual((self.dst / "version").read_text(), "old")

    def test_old_failed_copy_in_either_form_is_replaced(self):
        for name in ("failed.app", "failed.kept"):
            (self.state / name / "Contents").mkdir(parents=True)
        result = self.run_rollback()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.state / "failed.app").exists())
        self.assertEqual((self.state / "failed.kept" / "version").read_text(), "new")


class DisarmScriptTests(unittest.TestCase):
    """disarm.sh (LaunchGuard.cpp): kept copies left as .app by an older finisher become *.kept."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="tribe-disarm-test-", dir="/tmp")
        self.root = Path(self.temporary.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name in ("mv", "lsregister"):
            command = self.bin / name
            command.write_text(f"#!{sys.executable}\n" + MOCK)
            command.chmod(0o700)
        self.app = self.root / "Applications" / "Tribe VPN.app"
        (self.app / "Contents").mkdir(parents=True)
        self.state = self.root / "state"
        self.state.mkdir()
        source = (Path(__file__).parent.parent / "LaunchGuard.cpp").read_text()
        self.script = self.state / "disarm.sh"
        self.script.write_text(re.search(r'R"DISARM\((.*?)\)DISARM";', source, re.S).group(1))
        self.script.chmod(0o700)
        self.env = dict(os.environ, PATH=f"{self.bin}:/usr/bin:/bin:/usr/sbin:/sbin", WW_TEST="1",
                        WW_TEST_ID="launch-guard", WW_ROLLBACK_TEST_ROOT=str(self.root),
                        AVPN_LSREGISTER=str(self.bin / "lsregister"))

    def tearDown(self):
        self.temporary.cleanup()

    def kept(self, name, version, build=None):
        app = self.state / name
        (app / "Contents").mkdir(parents=True)
        (app / "version").write_text(version)
        if build is not None:
            (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps({
                "CFBundleIdentifier": "hk.wellwon.vpn", "CFBundleVersion": str(build)}))
        return app

    def run_disarm(self, fault=""):
        self.env["WW_ROLLBACK_TEST_FAULT"] = fault
        return subprocess.run(["/bin/bash", str(self.script), str(self.state), str(self.app), str(self.root / "logs")],
                              env=self.env, capture_output=True, text=True, timeout=15)

    def lsregister(self):
        path = self.root / "lsregister"
        return path.read_text().splitlines() if path.exists() else []

    def test_legacy_kept_copies_become_unlaunchable(self):
        prev = self.kept("previous.app", "149")
        self.kept("failed.app", "150")
        (self.state / "previous.json").write_text(
            '{"version":"5.1.119","path":"%s","installed":"%s","kept_at":7}\n' % (prev, self.app))
        result = self.run_disarm()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(list(self.state.glob("*.app")), "no .app left in the state dir")
        self.assertEqual((self.state / "previous.kept" / "version").read_text(), "149")
        self.assertEqual((self.state / "failed.kept" / "version").read_text(), "150")
        # Re-recorded under the canonical path (symlinks resolved: /tmp -> /private/tmp), as LaunchGuard compares it.
        self.assertEqual((self.state / "previous.json").read_text(),
                         '{"version":"5.1.119","path":"%s","installed":"%s","kept_at":7}\n'
                         % (os.path.realpath(self.state) + "/previous.kept", self.app))
        self.assertEqual(self.lsregister(), [
            "-u %s exists=True" % (self.state / "previous.app"),
            "-u %s exists=True" % (self.state / "failed.app"),
            "-f %s exists=True" % self.app,
        ])
        self.assertIn("disarm: %s -> %s" % (prev, self.state / "previous.kept"),
                      (self.root / "logs" / "self-update.log").read_text())

    def test_then_rollback_still_finds_the_copy(self):
        self.kept("previous.app", "old")
        (self.app / "version").write_text("new")
        plist = plistlib.dumps({"CFBundleIdentifier": "hk.wellwon.vpn", "CFBundleShortVersionString": "5.1.79"})
        (self.state / "previous.app" / "Contents" / "Info.plist").write_bytes(plist)
        (self.app / "Contents" / "Info.plist").write_bytes(
            plistlib.dumps({"CFBundleIdentifier": "hk.wellwon.vpn", "CFBundleShortVersionString": "5.1.80"}))
        self.assertEqual(self.run_disarm().returncode, 0)
        for name in ("codesign", "open", "osascript"):
            command = self.bin / name
            command.write_text(f"#!{sys.executable}\n" + MOCK)
            command.chmod(0o700)
        source = (Path(__file__).parent.parent / "LaunchGuard.cpp").read_text()
        rollback = self.state / "rollback.sh"
        rollback.write_text(re.search(r'R"SH\((.*?)\)SH";', source, re.S).group(1)
                            .replace("/usr/bin/osascript", str(self.bin / "osascript")))
        result = subprocess.run(["/bin/bash", str(rollback), str(self.app), str(self.state), "blocked", "0",
                                 "Q7DVH5MCWF", "hk.wellwon.vpn", str(self.root / "logs")],
                                env=self.env, capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.app / "version").read_text(), "old")
        self.assertEqual((self.state / "failed.kept" / "version").read_text(), "new")

    def test_an_older_legacy_copy_next_to_a_newer_store_is_dropped(self):
        self.kept("previous.kept", "newer", 150)
        self.kept("previous.app", "older", 149)
        self.assertEqual(self.run_disarm().returncode, 0)
        self.assertEqual((self.state / "previous.kept" / "version").read_text(), "newer")
        self.assertFalse((self.state / "previous.app").exists())

    def test_stale_app_next_to_the_recorded_store_is_removed(self):
        # Review F1, the other order: the record names previous.kept, so an extra previous.app is never a rollback
        # source; it goes (unregistered first) instead of replacing the recorded copy.
        self.kept("previous.kept", "recorded")
        self.kept("previous.app", "stray")
        record = '{"version":"5.1.119","path":"%s","kept_at":7}\n' % (self.state / "previous.kept")
        (self.state / "previous.json").write_text(record)
        self.assertEqual(self.run_disarm().returncode, 0)
        self.assertEqual((self.state / "previous.kept" / "version").read_text(), "recorded")
        self.assertFalse((self.state / "previous.app").exists())
        self.assertEqual((self.state / "previous.json").read_text(), record)
        self.assertEqual(self.lsregister()[0], "-u %s exists=True" % (self.state / "previous.app"))

    def test_register_failure_is_retried_on_the_next_start(self):
        # Review F5: the rename removes the .app that triggers disarm; a failed lsregister -f keeps disarm.retry.
        self.kept("previous.app", "149")
        self.assertEqual(self.run_disarm(fault="register").returncode, 0)
        self.assertTrue((self.state / "previous.kept").is_dir())
        self.assertTrue((self.state / "disarm.retry").exists())
        (self.root / "lsregister").unlink()
        self.assertEqual(self.run_disarm().returncode, 0)          # next confirmed start (spawned by the marker)
        self.assertEqual(self.lsregister(), ["-f %s exists=True" % self.app])
        self.assertFalse((self.state / "disarm.retry").exists())

    def test_unregister_exit_code_is_not_a_failure(self):
        # lsregister -u exits 1 for a copy that was never started (never registered): no retry for that.
        self.kept("previous.app", "149")
        self.assertEqual(self.run_disarm(fault="unregister").returncode, 0)
        self.assertTrue((self.state / "previous.kept").is_dir())
        self.assertFalse((self.state / "disarm.retry").exists())

    def test_refs_open_parks_instead_of_deleting(self):
        # Review R2: a login item may still open the dropped copy -> park it as stale.kept; delete it once refs clear.
        self.kept("previous.kept", "newer", 151)
        self.kept("previous.app", "older", 150)
        args = [str(self.state), str(self.app), str(self.root / "logs"), str(self.state / "previous.kept")]
        self.assertEqual(subprocess.run(["/bin/bash", str(self.script), *args, "refs-open"], env=self.env,
                                        capture_output=True, text=True, timeout=15).returncode, 0)
        self.assertFalse((self.state / "previous.app").exists())
        self.assertEqual((self.state / "stale.kept" / "version").read_text(), "older")
        self.assertEqual((self.state / "previous.kept" / "version").read_text(), "newer")
        self.assertEqual(subprocess.run(["/bin/bash", str(self.script), *args, "refs-clear"], env=self.env,
                                        capture_output=True, text=True, timeout=15).returncode, 0)
        self.assertFalse((self.state / "stale.kept").exists())
        self.assertEqual((self.state / "previous.kept" / "version").read_text(), "newer")

    def test_nothing_to_do_touches_nothing(self):
        self.kept("previous.kept", "149")
        self.assertEqual(self.run_disarm().returncode, 0)
        self.assertEqual(self.lsregister(), [])
        self.assertEqual((self.state / "previous.kept" / "version").read_text(), "149")

    def test_a_newer_legacy_copy_replaces_an_older_store(self):
        # No record, both forms: the higher build is the last good version (selectPreviousCopy rule 2).
        self.kept("previous.kept", "older", 149)
        self.kept("previous.app", "newer", 150)
        self.assertEqual(self.run_disarm().returncode, 0)
        self.assertEqual((self.state / "previous.kept" / "version").read_text(), "newer")
        self.assertFalse((self.state / "previous.app").exists())

    def test_symlink_is_dropped_not_followed(self):
        target = self.root / "elsewhere.app"
        (target / "Contents").mkdir(parents=True)
        (self.state / "previous.app").symlink_to(target)
        self.assertEqual(self.run_disarm().returncode, 0)
        self.assertFalse((self.state / "previous.app").is_symlink())
        self.assertTrue((target / "Contents").is_dir())
        self.assertFalse((self.state / "previous.kept").exists())
        self.assertEqual(self.lsregister(), [])

    def test_failed_rename_keeps_copy_and_record(self):
        prev = self.kept("previous.app", "149")
        record = '{"version":"5.1.119","path":"%s","kept_at":7}\n' % prev
        (self.state / "previous.json").write_text(record)
        self.assertEqual(self.run_disarm(fault="disarm").returncode, 0)
        self.assertEqual((prev / "version").read_text(), "149")
        self.assertEqual((self.state / "previous.json").read_text(), record)
        self.assertNotIn("-f %s exists=True" % self.app, self.lsregister())


QT_ROOT = os.environ.get("QT_ROOT", os.path.expanduser("~/Qt/6.11.1/macos"))
PICK_SRC = r'''
#include "LaunchGuard.h"
#include <cstdio>
int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    std::printf("%s\n", qPrintable(avpn::launchguard::selectPreviousCopyOnDisk(QString::fromUtf8(argv[1]))));
    return 0;
}
'''


@unittest.skipUnless(os.path.isdir(QT_ROOT), "Qt kit not found (set QT_ROOT) - the C++ side cannot be built")
class PreviousSelectionCrossCheck(unittest.TestCase):
    """Review F1 follow-up: the same state dirs through the C++ rule (readPrevious / startNeedsRollback) and the
    shell rule (rollback.sh, disarm.sh) - every scenario must pick the same copy, and disarm + rollback must keep and
    restore exactly that version."""

    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(prefix="tribe-pick-build-", dir="/tmp")
        src = Path(cls.build.name) / "pick.cpp"
        src.write_text(PICK_SRC)
        cls.pick = Path(cls.build.name) / "pick"
        here = Path(__file__).parent.parent
        subprocess.run(["clang++", "-std=c++17", "-fPIC", "-include", "arm_acle.h", "-DLAUNCHGUARD_PURE_LOGIC_ONLY",
                        "-I" + str(here), "-I" + QT_ROOT + "/include", "-I" + QT_ROOT + "/lib/QtCore.framework/Headers",
                        "-F" + QT_ROOT + "/lib", str(src), "-framework", "QtCore", "-framework", "Foundation",
                        "-Wl,-rpath," + QT_ROOT + "/lib", "-o", str(cls.pick)], check=True, timeout=120)
        source = (here / "LaunchGuard.cpp").read_text()
        cls.rollback_src = re.search(r'R"SH\((.*?)\)SH";', source, re.S).group(1)
        cls.disarm_src = re.search(r'R"DISARM\((.*?)\)DISARM";', source, re.S).group(1)

    @classmethod
    def tearDownClass(cls):
        cls.build.cleanup()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="tribe-pick-", dir="/tmp")
        self.root = Path(self.temporary.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for name in ("codesign", "mv", "open", "osascript", "lsregister"):
            (self.bin / name).write_text(f"#!{sys.executable}\n" + MOCK)
            (self.bin / name).chmod(0o700)
        self.state = self.root / "update"
        self.state.mkdir()
        self.dst = self.root / "Applications" / "Tribe VPN.app"
        self.make(self.dst, "current", 152)
        self.env = dict(os.environ, PATH=f"{self.bin}:/usr/bin:/bin:/usr/sbin:/sbin", WW_TEST="1",
                        WW_TEST_ID="launch-guard", WW_ROLLBACK_TEST_ROOT=str(self.root),
                        AVPN_LSREGISTER=str(self.bin / "lsregister"), WW_ROLLBACK_TEST_FAULT="")

    def tearDown(self):
        self.temporary.cleanup()

    def make(self, app, version, build):
        (app / "Contents").mkdir(parents=True)
        (app / "version").write_text(version)
        (app / "Contents" / "Info.plist").write_bytes(plistlib.dumps({
            "CFBundleIdentifier": "hk.wellwon.vpn", "CFBundleShortVersionString": "5.1.%d" % build,
            "CFBundleVersion": str(build)}))

    def cpp_pick(self):
        out = subprocess.run([str(self.pick), str(self.state)], capture_output=True, text=True, timeout=10,
                             env=dict(os.environ, DYLD_FRAMEWORK_PATH=QT_ROOT + "/lib")).stdout.strip()
        return Path(out).name if out else ""

    def shell_pick(self):
        fn = self.rollback_src[self.rollback_src.index("has_path() {"):self.rollback_src.index('prev="${8:-}"')]
        out = subprocess.run(["/bin/bash", "-c", 'state="$1"\n' + fn + "\nselect_previous", "_", str(self.state)],
                             capture_output=True, text=True, timeout=10).stdout.strip()
        return Path(out).name if out else ""

    def run_script(self, src, *args):
        path = self.root / "s.sh"
        path.write_text(src.replace("/usr/bin/osascript", str(self.bin / "osascript")))
        return subprocess.run(["/bin/bash", str(path), *args], env=self.env, capture_output=True, text=True, timeout=15)

    def scenario(self, record, kept_build, legacy_build, expected, raw_record=None, shell_alone=None):
        if kept_build:
            self.make(self.state / "previous.kept", "kept", kept_build)
        if legacy_build:
            self.make(self.state / "previous.app", "legacy", legacy_build)
        if record is not None:
            (self.state / "previous.json").write_text('{"version":"x","path":"%s","kept_at":1}\n' % record)
        if raw_record is not None:
            (self.state / "previous.json").write_text(raw_record)
        want = {"previous.kept": "kept", "previous.app": "legacy"}[expected]
        self.assertEqual(self.cpp_pick(), expected, "C++ pick")
        # The shell decides alone only without the app (the finisher's watchdog); same pick on readable records.
        self.assertEqual(self.shell_pick(), shell_alone or expected, "shell pick when run alone")
        # The app passes its pick (review F1): disarm keeps exactly that version (as previous.kept) ...
        picked = str(self.state / expected)
        self.assertEqual(self.run_script(self.disarm_src, str(self.state), str(self.dst), str(self.root / "logs"),
                                         picked, "refs-clear").returncode, 0)
        self.assertFalse((self.state / "previous.app").exists())
        self.assertEqual((self.state / "previous.kept" / "version").read_text(), want)
        self.assertEqual((self.cpp_pick(), self.shell_pick()), ("previous.kept", "previous.kept"))
        # rollback restores that same version
        result = self.run_script(self.rollback_src, str(self.dst), str(self.state), "test", "0", "Q7DVH5MCWF",
                                 "hk.wellwon.vpn", str(self.root / "logs"), str(self.state / "previous.kept"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.dst / "version").read_text(), want)

    def test_record_names_legacy_even_if_older(self):
        self.scenario(str(self.state / "previous.app"), 151, 150, "previous.app")

    def test_record_names_store(self):
        self.scenario(str(self.state / "previous.kept"), 149, 150, "previous.kept")

    def test_no_record_newer_legacy(self):
        self.scenario(None, 149, 150, "previous.app")

    def test_no_record_newer_store(self):
        self.scenario(None, 150, 149, "previous.kept")

    def test_no_record_tie(self):
        self.scenario(None, 150, 150, "previous.kept")

    def test_record_with_dotdot(self):
        self.scenario(str(self.state) + "/../update/previous.app", 151, 150, "previous.app")

    def test_record_through_symlink(self):
        (self.root / "link").symlink_to(self.state)
        self.scenario(str(self.root / "link" / "previous.app"), 151, 150, "previous.app")

    def test_record_outside_the_state_dir_is_ignored(self):
        self.scenario("/elsewhere/previous.app", 150, 149, "previous.kept")

    def test_truncated_record_the_app_decides(self):
        # Review F1 follow-up 2: a record cut off after the path. QJsonDocument rejects it (no record -> the higher
        # build, previous.kept 151), the shell grep alone would still read previous.app (150). With the app's pick
        # passed in, disarm and rollback keep and restore 151.
        raw = '{"version":"x","path":"%s/previous.app"' % self.state
        self.scenario(None, 151, 150, "previous.kept", raw_record=raw, shell_alone="previous.app")

    def test_a_pick_outside_the_two_names_is_ignored(self):
        self.make(self.state / "previous.kept", "kept", 150)
        result = self.run_script(self.disarm_src, str(self.state), str(self.dst), str(self.root / "logs"),
                                 "/etc", "refs-clear")
        self.assertEqual(result.returncode, 0)
        self.assertEqual((self.state / "previous.kept" / "version").read_text(), "kept")
        self.assertTrue(Path("/etc").is_dir())

    def test_only_legacy(self):
        self.scenario(None, 0, 149, "previous.app")


if __name__ == "__main__":
    unittest.main()
