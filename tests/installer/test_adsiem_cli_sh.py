"""Drives tests/installer/test_adsiem_cli.sh (needs bash; Git Bash on Windows)."""
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).with_name("test_adsiem_cli.sh")
BASH = shutil.which("bash")


@pytest.mark.skipif(BASH is None, reason="needs bash")
def test_adsiem_shell_suite():
    r = subprocess.run([BASH, SCRIPT.as_posix()], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
