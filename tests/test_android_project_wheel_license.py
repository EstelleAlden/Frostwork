from __future__ import annotations

from io import BytesIO
from pathlib import Path
import tarfile
from zipfile import ZipFile

import pytest

from tools.android_build.verify_project_wheel_license import (
    DistributionLicenseError,
    verify_distribution_artifacts,
)


PROJECT_ROOT = "droidpy_frostwork_compat-0.3.1+android"
WHEEL_NAME = "droidpy_frostwork_compat-0.3.1+android-py3-none-any.whl"
SDIST_NAME = "droidpy_frostwork_compat-0.3.1+android.tar.gz"


def _metadata(
    *,
    license_expression: str = "Apache-2.0",
    license_file: str = "LICENSE",
) -> bytes:
    return (
        "Metadata-Version: 2.4\n"
        "Name: droidpy-frostwork-compat\n"
        "Version: 0.3.1+android\n"
        f"License-Expression: {license_expression}\n"
        f"License-File: {license_file}\n"
        "\n"
    ).encode("utf-8")


def _write_wheel(
    dist_dir: Path,
    license_bytes: bytes,
    *,
    metadata: bytes | None = None,
    filename: str = WHEEL_NAME,
) -> Path:
    path = dist_dir / filename
    dist_info = "droidpy_frostwork_compat-0.3.1+android.dist-info"
    with ZipFile(path, "w") as archive:
        archive.writestr(f"{dist_info}/METADATA", metadata or _metadata())
        archive.writestr(f"{dist_info}/licenses/LICENSE", license_bytes)
    return path


def _write_sdist(
    dist_dir: Path,
    license_bytes: bytes,
    *,
    metadata: bytes | None = None,
    include_license: bool = True,
    filename: str = SDIST_NAME,
) -> Path:
    path = dist_dir / filename
    with tarfile.open(path, "w:gz") as archive:
        pkg_info = metadata or _metadata()
        info = tarfile.TarInfo(f"{PROJECT_ROOT}/PKG-INFO")
        info.size = len(pkg_info)
        archive.addfile(info, BytesIO(pkg_info))
        if include_license:
            license_info = tarfile.TarInfo(f"{PROJECT_ROOT}/LICENSE")
            license_info.size = len(license_bytes)
            archive.addfile(license_info, BytesIO(license_bytes))
    return path


def _valid_dist(tmp_path: Path) -> tuple[Path, Path]:
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    license_path = tmp_path / "LICENSE"
    license_bytes = b"Apache License Version 2.0\nFrostwork project license text.\n"
    license_path.write_bytes(license_bytes)
    _write_wheel(dist_dir, license_bytes)
    _write_sdist(dist_dir, license_bytes)
    return dist_dir, license_path


def test_verify_distribution_artifacts_checks_wheel_and_sdist_license(tmp_path: Path) -> None:
    dist_dir, license_path = _valid_dist(tmp_path)

    result = verify_distribution_artifacts(dist_dir, license_path)

    assert result["version"] == "0.3.1+android"
    assert result["license_expression"] == "Apache-2.0"
    assert result["license_verified"] is True
    assert result["wheel"]["size_bytes"] > 0
    assert result["sdist"]["size_bytes"] > 0


def test_missing_wheel_is_rejected(tmp_path: Path) -> None:
    dist_dir, license_path = _valid_dist(tmp_path)
    next(dist_dir.glob("*.whl")).unlink()

    with pytest.raises(DistributionLicenseError, match="exactly one project wheel"):
        verify_distribution_artifacts(dist_dir, license_path)


def test_duplicate_wheels_are_rejected(tmp_path: Path) -> None:
    dist_dir, license_path = _valid_dist(tmp_path)
    _write_wheel(
        dist_dir,
        license_path.read_bytes(),
        filename="droidpy_frostwork_compat-0.3.1+android-cp311-none-any.whl",
    )

    with pytest.raises(DistributionLicenseError, match="exactly one project wheel"):
        verify_distribution_artifacts(dist_dir, license_path)


def test_empty_wheel_is_rejected(tmp_path: Path) -> None:
    dist_dir, license_path = _valid_dist(tmp_path)
    next(dist_dir.glob("*.whl")).write_bytes(b"")

    with pytest.raises(DistributionLicenseError, match="missing or empty"):
        verify_distribution_artifacts(dist_dir, license_path)


def test_corrupt_wheel_is_rejected(tmp_path: Path) -> None:
    dist_dir, license_path = _valid_dist(tmp_path)
    next(dist_dir.glob("*.whl")).write_bytes(b"not a wheel zip")

    with pytest.raises(DistributionLicenseError, match="cannot verify project wheel"):
        verify_distribution_artifacts(dist_dir, license_path)


def test_wheel_without_spdx_license_expression_is_rejected(tmp_path: Path) -> None:
    dist_dir, license_path = _valid_dist(tmp_path)
    wheel = next(dist_dir.glob("*.whl"))
    wheel.unlink()
    _write_wheel(
        dist_dir,
        license_path.read_bytes(),
        metadata=_metadata(license_expression=""),
    )

    with pytest.raises(DistributionLicenseError, match="License-Expression"):
        verify_distribution_artifacts(dist_dir, license_path)


def test_wheel_with_wrong_license_file_bytes_is_rejected(tmp_path: Path) -> None:
    dist_dir, license_path = _valid_dist(tmp_path)
    wheel = next(dist_dir.glob("*.whl"))
    wheel.unlink()
    _write_wheel(dist_dir, b"wrong license text")

    with pytest.raises(DistributionLicenseError, match="differs from repository LICENSE"):
        verify_distribution_artifacts(dist_dir, license_path)


def test_sdist_without_license_file_is_rejected(tmp_path: Path) -> None:
    dist_dir, license_path = _valid_dist(tmp_path)
    sdist = next(dist_dir.glob("*.tar.gz"))
    sdist.unlink()
    _write_sdist(dist_dir, license_path.read_bytes(), include_license=False)

    with pytest.raises(DistributionLicenseError, match="exactly one root LICENSE"):
        verify_distribution_artifacts(dist_dir, license_path)


def test_sdist_with_wrong_license_metadata_is_rejected(tmp_path: Path) -> None:
    dist_dir, license_path = _valid_dist(tmp_path)
    sdist = next(dist_dir.glob("*.tar.gz"))
    sdist.unlink()
    _write_sdist(
        dist_dir,
        license_path.read_bytes(),
        metadata=_metadata(license_expression="MIT"),
    )

    with pytest.raises(DistributionLicenseError, match="License-Expression"):
        verify_distribution_artifacts(dist_dir, license_path)


def test_sdist_with_wrong_license_bytes_is_rejected(tmp_path: Path) -> None:
    dist_dir, license_path = _valid_dist(tmp_path)
    sdist = next(dist_dir.glob("*.tar.gz"))
    sdist.unlink()
    _write_sdist(dist_dir, b"wrong license text")

    with pytest.raises(DistributionLicenseError, match="differs from repository LICENSE"):
        verify_distribution_artifacts(dist_dir, license_path)


def test_empty_project_license_is_rejected(tmp_path: Path) -> None:
    dist_dir, license_path = _valid_dist(tmp_path)
    license_path.write_bytes(b"")

    with pytest.raises(DistributionLicenseError, match="missing or empty"):
        verify_distribution_artifacts(dist_dir, license_path)
