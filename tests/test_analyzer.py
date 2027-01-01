from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from daemon_ipc_lint.analyzer import scan_target


class TestDaemonIpcLint(unittest.TestCase):
    def test_detects_argument_injection_symlink_and_socket_issues(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "agent.c").write_text(
                '#include <sys/socket.h>\n'
                '#include <fcntl.h>\n'
                '#include <unistd.h>\n'
                'void run_helper(char *user_target) {\n'
                '  setuid(1000);\n'
                '  umask(0);\n'
                '  int s = socket(AF_UNIX, SOCK_STREAM, 0);\n'
                '  int fd = open("/var/lib/agent/state", O_WRONLY | O_CREAT, 0600);\n'
                '}\n',
                encoding="utf-8",
            )
            (root / "store.go").write_text(
                'package store\n'
                'import ("os"; "os/exec"; "path/filepath")\n'
                'func Save(storeRoot string, resourceName string, payload []byte) {\n'
                '  p := filepath.Join(storeRoot, resourceName)\n'
                '  _ = os.WriteFile(p, payload, 0600)\n'
                '  _ = os.Chmod("/run/daemon/secret_token", 0440)\n'
                '  cmd := exec.Command("/usr/sbin/helper", "-D", resourceName)\n'
                '  _ = cmd.Run()\n'
                '}\n',
                encoding="utf-8",
            )

            findings = scan_target(root)
            ids = {f.rule_id for f in findings}
            self.assertIn("DIPC001", ids)
            self.assertIn("DIPC002", ids)
            self.assertIn("DIPC003", ids)
            self.assertIn("DIPC004", ids)
            self.assertIn("DIPC005", ids)
            self.assertIn("DIPC006", ids)
            filtered = scan_target(root, excludes=["*.c"])
            self.assertNotIn("DIPC006", {f.rule_id for f in filtered})

    def test_hardened_patterns_do_not_trigger(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "safe.py").write_text(
                "import os, subprocess\n"
                "def run_safe(root_dir: str, item: str) -> None:\n"
                "    full = os.path.realpath(os.path.join(root_dir, item))\n"
                "    if os.path.commonpath([root_dir, full]) != root_dir:\n"
                "        raise ValueError('escape')\n"
                "    subprocess.run(['/usr/bin/tool', '-v', '--', item], check=True)\n",
                encoding="utf-8",
            )
            self.assertEqual(scan_target(root), [])


if __name__ == "__main__":
    unittest.main()
