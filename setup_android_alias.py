"""Build a private, license-complete local wheel alias for w3lib's frostwork dependency.

The public PyPI distribution named frostwork belongs to the upstream Rust/PyO3
project. This script builds a local-only wheel from this repository's
pure-Python sources so DroidPy can satisfy w3lib's dependency without pulling
in the upstream native package. Never publish the resulting wheel to PyPI.
"""
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "src" / "frostwork" / "__init__.py"
LICENSE_SOURCE = ROOT / "LICENSE"


def _verify_alias_wheel(wheel_path: Path, expected_license: bytes) -> None:
    """Verify the real wheel, not just the pip command's exit status."""
    if not wheel_path.is_file() or wheel_path.stat().st_size <= 0:
        raise RuntimeError(f"alias wheel is missing or empty: {wheel_path}")

    try:
        with zipfile.ZipFile(wheel_path) as archive:
            if archive.testzip() is not None:
                raise RuntimeError(f"alias wheel ZIP integrity check failed: {wheel_path}")
            names = archive.namelist()
            if len(names) != len(set(names)):
                raise RuntimeError(f"alias wheel contains duplicate ZIP paths: {wheel_path.name}")

            metadata_paths = [
                name for name in names if name.endswith(".dist-info/METADATA")
            ]
            license_paths = [
                name for name in names
                if name.endswith(".dist-info/licenses/LICENSE")
            ]
            if len(metadata_paths) != 1 or len(license_paths) != 1:
                raise RuntimeError(
                    "alias wheel must contain exactly one METADATA and one "
                    f".dist-info/licenses/LICENSE: {wheel_path.name}"
                )

            metadata = archive.read(metadata_paths[0]).decode("utf-8")
            lines = metadata.splitlines()
            if lines.count("License-Expression: Apache-2.0") != 1:
                raise RuntimeError(
                    "alias wheel METADATA does not declare License-Expression: Apache-2.0"
                )
            if lines.count("License-File: LICENSE") != 1:
                raise RuntimeError(
                    "alias wheel METADATA does not declare License-File: LICENSE"
                )
            if archive.read(license_paths[0]) != expected_license:
                raise RuntimeError(
                    "alias wheel LICENSE content does not match the repository LICENSE"
                )
    except (OSError, UnicodeDecodeError, zipfile.BadZipFile) as exc:
        raise RuntimeError(f"cannot verify alias wheel {wheel_path}: {exc}") from exc


def main() -> int:
    if not SOURCE.is_file():
        raise RuntimeError(f"Frostwork package source is missing: {SOURCE}")
    if not LICENSE_SOURCE.is_file() or LICENSE_SOURCE.stat().st_size <= 0:
        raise RuntimeError(f"Apache-2.0 project LICENSE is missing or empty: {LICENSE_SOURCE}")

    source_text = SOURCE.read_text(encoding="utf-8")
    match = re.search(r'^__version__ = "([^"]+)"$', source_text, re.MULTILINE)
    if match is None:
        raise RuntimeError(f"cannot determine Frostwork version from {SOURCE}")
    version = match.group(1)
    expected_license = LICENSE_SOURCE.read_bytes()

    build_root = ROOT / "build" / "android-frostwork-alias"
    if build_root.exists():
        shutil.rmtree(build_root)
    package_root = build_root / "src" / "frostwork"
    package_root.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(ROOT / "src" / "frostwork", package_root)
    shutil.copy2(LICENSE_SOURCE, build_root / "LICENSE")

    pyproject = f"""[build-system]
requires = ["setuptools>=77.0.3", "wheel"]
build-backend = "setuptools.build_meta"

[project]
name = "frostwork"
version = "{version}"
description = "DroidPy local pure-Python Frostwork compatibility provider"
requires-python = ">=3.11"
license = "Apache-2.0"
license-files = ["LICENSE"]

[tool.setuptools]
package-dir = {{"" = "src"}}

[tool.setuptools.packages.find]
where = ["src"]
"""
    (build_root / "pyproject.toml").write_text(pyproject, encoding="utf-8")

    wheel_dir = ROOT / "dist" / "android-alias"
    wheel_dir.mkdir(parents=True, exist_ok=True)
    for stale_wheel in wheel_dir.glob("frostwork-*.whl"):
        stale_wheel.unlink()

    subprocess.run(
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            "--no-deps",
            "--wheel-dir",
            str(wheel_dir),
            str(build_root),
        ],
        check=True,
    )

    wheels = sorted(wheel_dir.glob(f"frostwork-{version}-*.whl"))
    if len(wheels) != 1:
        raise RuntimeError(
            f"expected exactly one Frostwork alias wheel for {version}, found {len(wheels)}"
        )
    _verify_alias_wheel(wheels[0], expected_license)
    print(
        "FROSTWORK_ANDROID_ALIAS_WHEEL="
        f"{wheels[0]};size_bytes={wheels[0].stat().st_size};license=Apache-2.0;verified=true"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
