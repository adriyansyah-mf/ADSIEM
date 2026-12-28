"""The two places that build agent packages without a GitHub release (the
package-builder image and the native installer) must install what
packaging/build-windows.sh needs. Since the AMSI provider it runs
internal/amsi/provider/build.sh, which exits without a MinGW-w64 gcc, so a
missing package there fails the whole package build. No CI job builds these
images, so this is the only check before a server hits it."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AGENT = ROOT / "agent"
MINGW_APT = "gcc-mingw-w64-x86-64"


def test_windows_build_still_needs_mingw():
    # If this fails, the AMSI DLL no longer comes from MinGW and the checks
    # below can be revisited.
    assert "internal/amsi/provider/build.sh" in (AGENT / "packaging" / "build-windows.sh").read_text()


def test_package_builder_image_installs_mingw():
    dockerfile = (AGENT / "Dockerfile.packages").read_text()
    # The apt-get install command with its backslash-continued lines.
    installs = " ".join(re.findall(r"apt-get install(?:[^\n]*\\\r?\n)*[^\n]*", dockerfile))
    assert MINGW_APT in installs.split()


def build_agent_packages_body() -> str:
    script = (ROOT / "installer" / "native" / "install.sh").read_text()
    m = re.search(r"^build_agent_packages\(\) \{\n(.*?)^\}", script, re.S | re.M)
    assert m, "build_agent_packages() not found in install.sh"
    return m.group(1)


def test_native_installer_installs_mingw_on_apt():
    assert MINGW_APT in build_agent_packages_body().split()


def test_native_installer_installs_mingw_on_dnf():
    assert "mingw64-gcc" in build_agent_packages_body().split()
