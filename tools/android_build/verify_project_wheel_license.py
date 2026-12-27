"""Verify built wheel and sdist contain correct project license metadata and text."""
from __future__ import annotations

import argparse
from email.parser import Parser
from pathlib import Path, PurePosixPath
import tarfile
from typing import Any
import zipfile


PROJECT_NAME = "droidpy-frostwork-compat"
WHEEL_PATTERN = "droidpy_frostwork_compat-*.whl"
SDIST_PATTERN = "droidpy_frostwork_compat-*.tar.gz"
LICENSE_EXPRESSION = "Apache-2.0"


class DistributionLicenseError(RuntimeError):
    """Raised when a built distribution omits or corrupts required license data."""


def _read_expected_license(path: str | Path) -> bytes:
    license_path = Path(path)
    if not license_path.is_file() or license_path.stat().st_size <= 0:
        raise DistributionLicenseError(
            f"project LICENSE is missing or empty: {license_path}"
        )
    try:
        data = license_path.read_bytes()
    except OSError as exc:
        raise DistributionLicenseError(
            f"cannot read project LICENSE {license_path}: {exc}"
        ) from exc
    if not data:
        raise DistributionLicenseError(
            f"project LICENSE is empty: {license_path}"
        )
    return data


def _verify_metadata(
    metadata_bytes: bytes,
    *,
    artifact_label: str,
    expected_version: str | None = None,
) -> str:
    try:
        metadata_text = metadata_bytes.decode("utf-8")
        metadata = Parser().parsestr(metadata_text)
    except (UnicodeDecodeError, ValueError) as exc:
        raise DistributionLicenseError(
            f"{artifact_label} metadata is not valid UTF-8 Core Metadata: {exc}"
        ) from exc

    name = metadata.get("Name")
    version = metadata.get("Version")
    expression = metadata.get("License-Expression")
    license_files = metadata.get_all("License-File", [])

    if name != PROJECT_NAME:
        raise DistributionLicenseError(
            f"{artifact_label} has unexpected project name: {name!r}"
        )
    if not version:
        raise DistributionLicenseError(
            f"{artifact_label} is missing the Version metadata field"
        )
    if expected_version is not None and version != expected_version:
        raise DistributionLicenseError(
            f"{artifact_label} version mismatch: expected {expected_version}, got {version}"
        )
    if expression != LICENSE_EXPRESSION:
        raise DistributionLicenseError(
            f"{artifact_label} must declare License-Expression: {LICENSE_EXPRESSION}; "
            f"got {expression!r}"
        )
    if license_files != ["LICENSE"]:
        raise DistributionLicenseError(
            f"{artifact_label} must declare exactly License-File: LICENSE; "
            f"got {license_files!r}"
        )
    return version


def _verify_wheel(path: Path, expected_license: bytes) -> str:
    if not path.is_file() or path.stat().st_size <= 0:
        raise DistributionLicenseError(
            f"project wheel is missing or empty: {path}"
        )

    try:
        with zipfile.ZipFile(path) as archive:
            corrupt_member = archive.testzip()
            if corrupt_member is not None:
                raise DistributionLicenseError(
                    f"project wheel ZIP CRC check failed at {corrupt_member}: {path}"
                )
            names = archive.namelist()
            if len(names) != len(set(names)):
                raise DistributionLicenseError(
                    f"project wheel contains duplicate ZIP paths: {path}"
                )

            metadata_paths = [
                name for name in names if name.endswith(".dist-info/METADATA")
            ]
            license_paths = [
                name for name in names
                if name.endswith(".dist-info/licenses/LICENSE")
            ]
            if len(metadata_paths) != 1:
                raise DistributionLicenseError(
                    f"project wheel must contain exactly one .dist-info/METADATA: {path}"
                )
            if len(license_paths) != 1:
                raise DistributionLicenseError(
                    "project wheel must contain exactly one "
                    f".dist-info/licenses/LICENSE: {path}"
                )

            version = _verify_metadata(
                archive.read(metadata_paths[0]),
                artifact_label=f"{path.name} METADATA",
            )
            if f"-{version}-" not in path.name:
                raise DistributionLicenseError(
                    f"project wheel filename does not match metadata version {version}: {path.name}"
                )
            embedded_license = archive.read(license_paths[0])
            if not embedded_license:
                raise DistributionLicenseError(
                    f"project wheel LICENSE is empty: {path.name}"
                )
            if embedded_license != expected_license:
                raise DistributionLicenseError(
                    f"project wheel LICENSE differs from repository LICENSE: {path.name}"
                )
            return version
    except DistributionLicenseError:
        raise
    except (OSError, KeyError, UnicodeDecodeError, zipfile.BadZipFile) as exc:
        raise DistributionLicenseError(
            f"cannot verify project wheel {path}: {exc}"
        ) from exc


def _verify_sdist(path: Path, expected_license: bytes) -> str:
    if not path.is_file() or path.stat().st_size <= 0:
        raise DistributionLicenseError(
            f"project sdist is missing or empty: {path}"
        )

    try:
        with tarfile.open(path, mode="r:gz") as archive:
            members = archive.getmembers()
            names = [member.name for member in members]
            if len(names) != len(set(names)):
                raise DistributionLicenseError(
                    f"project sdist contains duplicate archive paths: {path}"
                )

            for member in members:
                member_path = PurePosixPath(member.name)
                if member_path.is_absolute() or ".." in member_path.parts:
                    raise DistributionLicenseError(
                        f"project sdist contains an unsafe path: {member.name}"
                    )
                if member.isfile():
                    stream = archive.extractfile(member)
                    if stream is None:
                        raise DistributionLicenseError(
                            f"cannot read sdist member: {member.name}"
                        )
                    with stream:
                        while stream.read(1024 * 1024):
                            pass

            root_pkg_info = [
                member for member in members
                if member.isfile()
                and PurePosixPath(member.name).name == "PKG-INFO"
                and len(PurePosixPath(member.name).parts) == 2
            ]
            root_licenses = [
                member for member in members
                if member.isfile()
                and PurePosixPath(member.name).name == "LICENSE"
                and len(PurePosixPath(member.name).parts) == 2
            ]
            if len(root_pkg_info) != 1:
                raise DistributionLicenseError(
                    f"project sdist must contain exactly one root PKG-INFO: {path}"
                )
            if len(root_licenses) != 1:
                raise DistributionLicenseError(
                    f"project sdist must contain exactly one root LICENSE: {path}"
                )

            pkg_info_stream = archive.extractfile(root_pkg_info[0])
            license_stream = archive.extractfile(root_licenses[0])
            if pkg_info_stream is None or license_stream is None:
                raise DistributionLicenseError(
                    f"cannot read PKG-INFO or LICENSE from project sdist: {path}"
                )
            with pkg_info_stream:
                pkg_info = pkg_info_stream.read()
            with license_stream:
                embedded_license = license_stream.read()

            version = _verify_metadata(
                pkg_info,
                artifact_label=f"{path.name} PKG-INFO",
            )
            if not path.name.startswith(f"droidpy_frostwork_compat-{version}."):
                raise DistributionLicenseError(
                    f"project sdist filename does not match metadata version {version}: {path.name}"
                )
            if not embedded_license:
                raise DistributionLicenseError(
                    f"project sdist LICENSE is empty: {path.name}"
                )
            if embedded_license != expected_license:
                raise DistributionLicenseError(
                    f"project sdist LICENSE differs from repository LICENSE: {path.name}"
                )
            return version
    except DistributionLicenseError:
        raise
    except (OSError, tarfile.TarError, KeyError, UnicodeDecodeError) as exc:
        raise DistributionLicenseError(
            f"cannot verify project sdist {path}: {exc}"
        ) from exc


def verify_distribution_artifacts(
    dist_dir: str | Path = "dist",
    license_path: str | Path = "LICENSE",
) -> dict[str, Any]:
    """Verify exactly one project wheel and sdist, including metadata and LICENSE bytes."""
    output_dir = Path(dist_dir)
    if not output_dir.is_dir():
        raise DistributionLicenseError(
            f"distribution output directory does not exist: {output_dir}"
        )
    expected_license = _read_expected_license(license_path)

    wheels = sorted(output_dir.glob(WHEEL_PATTERN))
    sdists = sorted(output_dir.glob(SDIST_PATTERN))
    if len(wheels) != 1:
        raise DistributionLicenseError(
            f"expected exactly one project wheel in {output_dir}, found {len(wheels)}"
        )
    if len(sdists) != 1:
        raise DistributionLicenseError(
            f"expected exactly one project sdist in {output_dir}, found {len(sdists)}"
        )

    wheel_version = _verify_wheel(wheels[0], expected_license)
    sdist_version = _verify_sdist(sdists[0], expected_license)
    if wheel_version != sdist_version:
        raise DistributionLicenseError(
            f"wheel/sdist version mismatch: {wheel_version} != {sdist_version}"
        )
    return {
        "version": wheel_version,
        "wheel": {
            "path": str(wheels[0]),
            "size_bytes": wheels[0].stat().st_size,
        },
        "sdist": {
            "path": str(sdists[0]),
            "size_bytes": sdists[0].stat().st_size,
        },
        "license_expression": LICENSE_EXPRESSION,
        "license_verified": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify Frostwork wheel/sdist Apache-2.0 metadata and LICENSE files."
    )
    parser.add_argument("--dist-dir", default="dist")
    parser.add_argument("--license-file", default="LICENSE")
    args = parser.parse_args()

    result = verify_distribution_artifacts(args.dist_dir, args.license_file)
    print(
        "FROSTWORK_PROJECT_DISTRIBUTION_LICENSE=verified;"
        f"version={result['version']};"
        f"wheel_size_bytes={result['wheel']['size_bytes']};"
        f"sdist_size_bytes={result['sdist']['size_bytes']};"
        "license=Apache-2.0"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
