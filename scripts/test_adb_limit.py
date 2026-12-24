#!/usr/bin/env python3
"""A frozen emulator ends the device scripts within their time limits instead of at the job's timeout."""

import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent

# Freezes at the first call that contains $FREEZE_AT. A frozen call lasts longer than a test may take.
ADB = r"""#!/bin/bash
echo "$*" >>"$S/calls"
[ ! -e "$S/frozen" ] || exec sleep 20
case "$*" in *"$FREEZE_AT"*) touch "$S/frozen"; exec sleep 20 ;; esac
case "$*" in
  *getprop*) echo 1 ;;
  *get-started-user-state*) echo RUNNING_UNLOCKED ;;
  get-serialno) echo emulator-5554 ;;
  *"locksettings verify"*) echo verified ;;
  *"dumpsys trust"*) echo deviceLocked=0 ;;
  *"dumpsys power"*) echo mWakefulness=Awake ;;
esac
"""
# The device tests of Gradle wait for a frozen emulator as well.
GRADLEW = r"""#!/bin/bash
case "$*" in *connected*)
  [ "$FREEZE_AT" != gradle ] || { touch "$S/frozen"; exec sleep 20; }
  [ "$FREEZE_AT" != failing-tests ] || exit 7 ;;
esac
"""


class AdbLimitTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir)
        self.put("bin/adb", ADB)
        self.put("bin/pkill", '#!/bin/sh\necho "$*" >>"$S/killed"\n')
        self.put("gradlew", GRADLEW)
        shutil.copytree(SCRIPTS, self.dir / "scripts")

    def put(self, name, text):
        path = self.dir / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        path.chmod(0o755)

    def run_script(self, *command, freeze_at="nothing", **env):
        env = {
            **os.environ, "S": str(self.dir), "FREEZE_AT": freeze_at, "ADB_LIMIT": "1", "DEVICE_TEST_LIMIT": "2",
            "PATH": f"{self.dir / 'bin'}:{os.environ['PATH']}", "GITHUB_ACTIONS": "true", **env,
        }
        start = time.monotonic()
        result = subprocess.run(["bash", *command], cwd=self.dir, env=env, capture_output=True, text=True, timeout=60)
        self.assertLess(time.monotonic() - start, 15)
        return result

    def device_tests(self, **options):
        return self.run_script("scripts/run-keyring-device-tests.sh", **options)

    def killed(self):
        return (self.dir / "killed").exists()

    def test_the_limit_keeps_output_and_exit_code(self):
        result = self.run_script("-c", ". scripts/adb-limit.sh; with_limit 5 sh -c 'echo out; echo err >&2; exit 7'")
        self.assertEqual((7, "out\n", "err\n"), (result.returncode, result.stdout, result.stderr))

    def test_a_call_that_is_cut_off_says_so(self):
        result = self.run_script("-c", ". scripts/adb-limit.sh; adb shell uptime", freeze_at="uptime")
        self.assertEqual(124, result.returncode)
        self.assertRegex(result.stderr, r"^No answer within 1 s: .*adb shell uptime\n$")

    def test_one_call_can_have_another_limit(self):
        result = self.run_script("-c", ". scripts/adb-limit.sh; ADB_LIMIT=2 adb shell uptime; adb shell uptime", freeze_at="uptime")
        self.assertEqual(["No answer within 2 s", "No answer within 1 s"], [line.split(":")[0] for line in result.stderr.splitlines()])

    def test_working_device_tests_pass(self):
        result = self.device_tests()
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertFalse(self.killed())

    def test_an_emulator_that_freezes_before_the_tests_is_stopped(self):
        result = self.device_tests(freeze_at="svc power")
        self.assertEqual(124, result.returncode, result.stderr)
        self.assertIn("adb shell svc power stayon true", result.stderr)
        self.assertTrue(self.killed())

    def test_an_emulator_that_freezes_during_the_tests_is_stopped(self):
        result = self.device_tests(freeze_at="gradle")
        self.assertEqual(124, result.returncode, result.stderr)
        self.assertIn("connectedKrotriPlayDebugAndroidTest", result.stderr)
        self.assertTrue(self.killed())

    def test_failing_tests_keep_the_emulator_and_their_exit_code(self):
        result = self.device_tests(freeze_at="failing-tests")
        self.assertEqual(7, result.returncode, result.stderr)
        self.assertFalse(self.killed())

    def test_nothing_is_stopped_outside_ci(self):
        self.assertEqual(124, self.device_tests(freeze_at="svc power", GITHUB_ACTIONS="").returncode)
        self.assertFalse(self.killed())

    def test_the_screenshots_end_when_the_emulator_freezes(self):
        self.put("bin/ss", "#!/bin/sh\n")
        self.put("sdk/platform-tools/adb", ADB)
        self.put("sdk/emulator/emulator", '#!/bin/sh\ncase "$*" in *-list-avds*) echo kynotes-phone ;; *) exec sleep 60 ;; esac\n')
        shutil.copytree(SCRIPTS.parent / "app", self.dir / "app", ignore=lambda folder, names: [n for n in names if not n.startswith("brand-build")])
        result = self.run_script(
            "scripts/capture-screenshots.sh", freeze_at="uiautomator", ANDROID_HOME=str(self.dir / "sdk"), ANDROID_AVD_HOME=str(self.dir / "avd"),
        )
        self.assertEqual(124, result.returncode, result.stderr)
        self.assertIn("shell uiautomator dump", result.stderr)


if __name__ == "__main__":
    unittest.main()
