#!/usr/bin/env python3
import os
import shutil
import subprocess
import tempfile
import unittest


JOHN = """#!/bin/sh
printf '%s\\n' "$*" >> "$FAKE_JOHN_LOG"
case " $* " in
  *" -show "*)
    case " $* " in
      *" -format:netlm "*) printf '%s\\n\\n' 'evil$(touch pwned2):CRACKED' ;;
    esac
    ;;
esac
exit 0
"""

CAPTURE = (
    "DOMAIN\\User:::"
    "112233445566778899AABBCCDDEEFF001122334455667788:"
    "112233445566778899AABBCCDDEEFF001122334455667788:"
    "00112233445566778899AABBCCDDEEFF\n"
)


class TestNetntlm(unittest.TestCase):
    def setUp(self):
        self.perl = shutil.which("perl")
        if not self.perl:
            self.skipTest("perl not found")
        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmpdir, True)
        bindir = os.path.join(self.tmpdir, "bin")
        os.mkdir(bindir)
        john = os.path.join(bindir, "john")
        with open(john, "w", newline="\n") as f:
            f.write(JOHN)
        os.chmod(john, 0o755)
        self.log = os.path.join(self.tmpdir, "john.log")
        self.env = os.environ.copy()
        self.env["PATH"] = (
            bindir
            + os.pathsep
            + os.path.dirname(self.perl)
            + os.pathsep
            + self.env.get("PATH", "")
        )
        self.env["FAKE_JOHN_LOG"] = self.log
        self.script = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "netntlm.pl"
        )

    def run_netntlm(self, *args):
        result = subprocess.run(
            [self.perl, self.script] + list(args),
            cwd=self.tmpdir,
            env=self.env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(self.log) as f:
            return f.read()

    def test_metacharacters_in_file_and_account(self):
        name = "capture$(touch pwned1).lc"
        with open(os.path.join(self.tmpdir, name), "w") as f:
            f.write(CAPTURE)
        log = self.run_netntlm("--file", name, "--seed", "test")
        self.assertFalse(os.path.exists(os.path.join(self.tmpdir, "pwned1")))
        self.assertFalse(os.path.exists(os.path.join(self.tmpdir, "pwned2")))
        self.assertIn("-show " + name, log)
        self.assertIn("-user:evil$(touch pwned2)", log)

    def test_leading_dash_file(self):
        with open(os.path.join(self.tmpdir, "-dash.lc"), "w") as f:
            f.write(CAPTURE)
        log = self.run_netntlm("--file=-dash.lc")
        self.assertFalse(os.path.exists(os.path.join(self.tmpdir, "pwned2")))
        self.assertIn("-show ./-dash.lc", log)
        self.assertIn(" -session:", log)
        self.assertIn(" ./-dash.lc", log)


if __name__ == "__main__":
    unittest.main()
