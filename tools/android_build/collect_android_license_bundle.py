"""Collect a fail-closed license bundle for Frostwork Android wheelhouses."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from email.parser import Parser
from pathlib import Path, PurePosixPath
from typing import Any

from .source_artifacts import (
    SourceArtifactError,
    download_verified_source,
    safe_extract_source_tarball,
    verify_sha256,
)


class LicenseBundleError(RuntimeError):
    """Raised when a package or native dependency cannot be fully audited."""


LIBFFI_SOURCE_URL = "https://github.com/python/cpython-source-deps/archive/refs/tags/libffi-3.4.4.tar.gz"
LIBFFI_SHA256 = "9d802681adfea27d84cae0487a785fb9caa925bdad44c401b364c59ab2b8edda"
LIBYAML_SOURCE_URL = "https://github.com/yaml/libyaml/archive/refs/tags/0.2.6.tar.gz"
LIBYAML_SHA256 = "d872e14e3439245919bc0ec2793182e89b4dc6dcc156ef7db47fe3510dee8bc7"
BCRYPT_SOURCE_URL = "https://files.pythonhosted.org/packages/source/b/bcrypt/bcrypt-5.1.0.tar.gz"
BCRYPT_SHA256 = "2af663381d5f8846b05b05b375ec6f86f6d483990f4b902e95cf287ed86a8e77"
PYCPARSER_SOURCE_URL = "https://files.pythonhosted.org/packages/source/p/pycparser/pycparser-3.12.tar.gz"
PYCPARSER_SHA256 = "f03387877eab82ce01bbdfd0ba7252ee55a90b1c708d5129e2ce915475cf1db6"
BROTLI_SOURCE_URL = "https://files.pythonhosted.org/packages/cf/81/1546c983678a9b4e77cb4718eaedd1b2caf24a6cdbf1eb8775938d22aff7/brotli-1.2.1.tar.gz"
BROTLI_SHA256 = "02b2f7b5a83485efe448a44ddf7983def05c3bb1dcf917d4f7154070260e13de"
CURL_IMPERSONATE_ASSET_URL = (
    "https://github.com/lexiforest/curl-impersonate/releases/download/v2.4.2/"
    "libcurl-impersonate-v2.4.2.aarch64-linux-android.tar.gz"
)
CURL_IMPERSONATE_ASSET_SHA256 = "24462fd213dcbd143e1f57f566419fb7e7d63e6ddf1e5daf93daac15a9d942f0"
CURL_CFFI_SOURCE_COMMIT = "0061e5d63b75416758c2d1d40128d707f23a79ce"
CURL_CFFI_UPSTREAM_BUILD_RUN_ID = 48221805430
CURL_CFFI_NDK_REVISION = "27.3.13750724"
CURL_IMPERSONATE_NDK_RELEASE = "r26d"
CURL_CFFI_NDK_RELEASE = "r27d"
CURL_CFFI_ANDROID_API = 24
BORINGSSL_COMMIT = "156c7b75ae9b8c3b3f847acf264f17594c3859fb"
CERTIFI_SOURCE_COMMIT = "662df63d4a51e23e6b9c18e0b6c3b65f3d7a4c7e"
CERTIFI_SOURCE_TAG = "2026.10.19"
CERTIFI_CA_BUNDLE_SOURCE = "https://github.com/certifi/python-certifi/blob/2026.10.19/certifi/cacert.pem"

FIAT_LICENSE_BLOB_SHA1 = "3bc4b882eb49636a5d0a154867a8325becbff0ab"
FIAT_AUTHORS_BLOB_SHA1 = "b67f8f97c1585893b44d009ee717b341f79d4ead"
LLVM_LIBCXX_LICENSE_BLOB_SHA1 = "e159d283443f92ac78b964d2bccebe8f95d5d445"
FIAT_LICENSE_SOURCE = (
    "https://github.com/google/boringssl/blob/"
    + BORINGSSL_COMMIT
    + "/third_party/fiat/LICENSE"
)
FIAT_AUTHORS_SOURCE = (
    "https://github.com/google/boringssl/blob/"
    + BORINGSSL_COMMIT
    + "/third_party/fiat/AUTHORS"
)
LLVM_LIBCXX_LICENSE_SOURCE = (
    "https://github.com/llvm/llvm-project/blob/llvmorg-18.1.8/libcxx/LICENSE.TXT"
)

WHEEL_LICENSE_POLICY = {
    "brotli": {
        "version": "1.2.1",
        "license_expression": "MIT",
        "metadata_field": "License",
    },
    "bcrypt": {
        "version": "5.1.0",
        "license_expression": "Apache-2.0",
        "metadata_field": "License",
    },
    "certifi": {
        "version": "2026.10.19",
        "license_expression": "MPL-2.0",
        "metadata_field": "License",
    },
    "cffi": {
        "version": "2.1.1",
        "license_expression": "MIT-0",
        "metadata_field": "License-Expression",
    },
    "curl-cffi": {
        "version": "0.17.1",
        "license_expression": "MIT",
        "metadata_field": "License-Expression",
    },
    "markupsafe": {
        "version": "3.0.4",
        "license_expression": "BSD-3-Clause",
        "metadata_field": "License-Expression",
    },
    "pycparser": {
        "version": "3.12",
        "license_expression": "BSD-3-Clause",
        "metadata_field": "License-Expression",
    },
    "pyyaml": {
        "version": "6.0.4",
        "license_expression": "MIT",
        "metadata_field": "License",
    },
}

CURL_COMPONENTS = (
    {
        "name": "curl-impersonate",
        "version": "2.4.2",
        "license_expression": "MIT",
        "member": "LICENSE",
        "linked": True,
        "linkage_status": "static",
        "source": {
            "url": CURL_IMPERSONATE_ASSET_URL,
            "sha256": CURL_IMPERSONATE_ASSET_SHA256,
        },
    },
    {
        "name": "curl",
        "version": "8_23_0",
        "license_expression": "MIT",
        "member": "LICENSE_CURL",
        "linked": True,
        "linkage_status": "static",
        "source": {
            "url": "https://github.com/curl/curl/archive/curl-8_23_0.tar.gz",
            "sha256": "d0605d5883124ef5ae64c6d2b307e1417c482b362583b57491fdf37d9a99a792",
        },
    },
    {
        "name": "BoringSSL",
        "version": BORINGSSL_COMMIT,
        "license_expression": "Apache-2.0",
        "member": "LICENSE_BORINGSSL",
        "linked": True,
        "linkage_status": "static",
        "source": {
            "url": "https://github.com/google/boringssl/archive/" + BORINGSSL_COMMIT + ".zip",
            "sha256": "450e169b284697c6eafe523cb7679f4221fbe1a0993f773a566c33b188762844",
        },
    },
    {
        "name": "Brotli",
        "version": "1.2.1",
        "license_expression": "MIT",
        "member": "LICENSE_BROTLI",
        "linked": True,
        "linkage_status": "static",
        "source": {
            "url": "https://github.com/google/brotli/archive/refs/tags/v1.2.1.tar.gz",
            "sha256": "98d35d11a78dc453aebb7d10c3748f3f73ff78c8267c0dc697b8631f67bf7e8f",
        },
    },
    {
        "name": "nghttp2",
        "version": "1.63.0",
        "license_expression": "MIT",
        "member": "LICENSE_NGHTTP2",
        "linked": True,
        "linkage_status": "static",
        "source": {
            "url": "https://github.com/nghttp2/nghttp2/releases/download/v1.63.0/nghttp2-1.63.0.tar.bz2",
            "sha256": "607b174554d22a828bc532d1d734fe0f729b5d5ed207f2f12e96a62e83f29c55",
        },
    },
    {
        "name": "nghttp3",
        "version": "1.15.0",
        "license_expression": "MIT",
        "member": "LICENSE_NGHTTP3",
        "linked": True,
        "linkage_status": "static",
        "source": {
            "url": "https://github.com/ngtcp2/nghttp3/releases/download/v1.15.0/nghttp3-1.15.0.tar.bz2",
            "sha256": "c6c491a52804814098e446630e6efc459afc0d3da7952ffe6cbdc0b3f99b2b62",
        },
    },
    {
        "name": "ngtcp2",
        "version": "1.20.0",
        "license_expression": "MIT",
        "member": "LICENSE_NGTCP2",
        "linked": True,
        "linkage_status": "static",
        "source": {
            "url": "https://github.com/ngtcp2/ngtcp2/releases/download/v1.20.0/ngtcp2-1.20.0.tar.bz2",
            "sha256": "871ec97ad86803cf312901b0c393b0ee70163e25a87c9b2894d1234341ce4e97",
        },
    },
    {
        "name": "zlib",
        "version": "1.4",
        "license_expression": "Zlib",
        "member": "LICENSE_ZLIB",
        "linked": True,
        "linkage_status": "static",
        "source": {
            "url": "https://github.com/madler/zlib/releases/download/v1.4/zlib-1.4.tar.gz",
            "sha256": "02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584",
        },
    },
    {
        "name": "zstd",
        "version": "1.6.0",
        "license_expression": "BSD-3-Clause",
        "member": "LICENSE_ZSTD",
        "linked": True,
        "linkage_status": "static",
        "source": {
            "url": "https://github.com/facebook/zstd/releases/download/v1.6.0/zstd-1.6.0.tar.gz",
            "sha256": "2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8",
        },
    },
    {
        "name": "c-ares",
        "version": "1.34.9",
        "license_expression": "MIT",
        "member": "LICENSE_CARES",
        "linked": False,
        "linkage_status": "not-linked",
        "reason": "curl-impersonate CMakeLists sets ENABLE_ARES=OFF for Android",
        "source": {
            "url": "https://github.com/c-ares/c-ares/releases/download/v1.34.9/c-ares-1.34.9.tar.gz",
            "sha256": "9364b70a12eb59a06830fb488d9357f90100dff0d98b23ea3593a183d43e6f2f",
        },
    },
)

_LICENSE_NAME = re.compile(
    r"(?i)^(?:license|licence|copying|notice|patents|authors|copyright)(?:[._-].*)?$"
)
_CARGO_REGISTRY_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
_CARGO_TARGET = "aarch64-linux-android"


def _normalize_name(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    if not path.is_file():
        raise LicenseBundleError("required file is missing: {}".format(path))
    if path.stat().st_size <= 0:
        raise LicenseBundleError("required file is empty: {}".format(path))
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git_blob_sha1(data: bytes) -> str:
    header = b"blob " + str(len(data)).encode("ascii") + b"\0"
    return hashlib.sha1(header + data).hexdigest()


def _safe_relative_path(value: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value:
        raise LicenseBundleError("unsafe or empty relative path: {!r}".format(value))
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or ".." in path.parts or ":" in value:
        raise LicenseBundleError("unsafe relative path: {!r}".format(value))
    return path.as_posix()


def _validate_license_expression(value: Any, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise LicenseBundleError("{} has no license expression".format(context))
    expression = value.strip()
    if expression.upper() in {"NOASSERTION", "UNKNOWN", "NONE"}:
        raise LicenseBundleError("{} has unresolved license expression {!r}".format(context, expression))
    if not re.fullmatch(r"[A-Za-z0-9.+:() \t-]+", expression):
        raise LicenseBundleError("{} has malformed license expression {!r}".format(context, expression))
    if expression.count("(") != expression.count(")"):
        raise LicenseBundleError("{} has unbalanced license expression {!r}".format(context, expression))
    return expression


def _read_tar_member_by_basename(
    archive_path: Path,
    basename: str,
    expected_path: str | None = None,
) -> tuple[bytes, str]:
    archive_path = Path(archive_path)
    if not archive_path.is_file() or archive_path.stat().st_size <= 0:
        raise LicenseBundleError("source archive is missing or empty: {}".format(archive_path))
    if expected_path is not None:
        expected_member_path = PurePosixPath(expected_path)
        if (
            expected_member_path.is_absolute()
            or ".." in expected_member_path.parts
            or expected_member_path.name != basename
        ):
            raise LicenseBundleError(
                "expected archive member path is unsafe or mismatched: {}".format(expected_path)
            )
    matches = []
    seen = set()
    try:
        with tarfile.open(archive_path, "r:*") as archive:
            members = archive.getmembers()
            for member in members:
                name = member.name
                if name in ("", ".") and member.isdir():
                    continue
                if "\\" in name:
                    raise LicenseBundleError("archive contains a backslash path: {}".format(name))
                path = PurePosixPath(name)
                if path.is_absolute() or ".." in path.parts:
                    raise LicenseBundleError("archive contains an unsafe path: {}".format(name))
                if name in seen:
                    raise LicenseBundleError("archive contains a duplicate path: {}".format(name))
                seen.add(name)
                if member.isdev() or member.isfifo():
                    raise LicenseBundleError("archive contains a special file: {}".format(name))
                if member.isfile() and (
                    name == expected_path if expected_path is not None else path.name == basename
                ):
                    matches.append(member)
            if len(matches) != 1:
                selector = expected_path if expected_path is not None else basename
                raise LicenseBundleError(
                    "expected exactly one {!r} file in {}; found {}".format(
                        selector, archive_path, len(matches)
                    )
                )
            member = matches[0]
            if member.size <= 0:
                raise LicenseBundleError("archive license file is empty: {}".format(member.name))
            stream = archive.extractfile(member)
            if stream is None:
                raise LicenseBundleError("cannot read archive member: {}".format(member.name))
            data = stream.read()
            if len(data) != member.size or not data:
                raise LicenseBundleError("archive member read was incomplete: {}".format(member.name))
            return data, member.name
    except (tarfile.TarError, OSError) as exc:
        raise LicenseBundleError("cannot inspect source archive {}: {}".format(archive_path, exc)) from exc


def _write_bundle_file(
    bundle_root: Path,
    relative_path: str,
    data: bytes,
    external_files: list[dict[str, Any]],
    role: str,
    component: str,
    source: dict[str, Any],
) -> dict[str, Any]:
    relative_path = _safe_relative_path(relative_path)
    target = bundle_root.joinpath(*PurePosixPath(relative_path).parts)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() or target.is_symlink():
        raise LicenseBundleError("license bundle path already exists: {}".format(target))
    if not data:
        raise LicenseBundleError("refusing to write an empty license file: {}".format(relative_path))
    with target.open("xb") as stream:
        stream.write(data)
    if not target.is_file() or target.stat().st_size != len(data) or target.stat().st_size <= 0:
        raise LicenseBundleError("license bundle output failed validation: {}".format(target))
    record = {
        "path": "licenses/" + relative_path,
        "size_bytes": len(data),
        "sha256": _sha256_bytes(data),
        "role": role,
        "component": component,
        "source": source,
    }
    external_files.append(record)
    return record


def _read_wheel_license_record(
    wheelhouse_dir: Path,
    wheel_record: dict[str, Any],
    bundled_names: set[str],
) -> dict[str, Any]:
    filename = _safe_relative_path(wheel_record.get("filename", ""))
    wheel_path = wheelhouse_dir / filename
    if not wheel_path.is_file() or wheel_path.stat().st_size <= 0:
        raise LicenseBundleError("wheel is missing or empty: {}".format(wheel_path))
    if wheel_path.stat().st_size != wheel_record.get("size_bytes"):
        raise LicenseBundleError("wheel size does not match manifest: {}".format(filename))
    actual_sha = _sha256_file(wheel_path)
    if actual_sha != wheel_record.get("sha256"):
        raise LicenseBundleError("wheel SHA-256 does not match manifest: {}".format(filename))
    normalized_name = _normalize_name(wheel_record.get("name", ""))
    policy = WHEEL_LICENSE_POLICY.get(normalized_name)
    if policy is None:
        raise LicenseBundleError("wheel is not covered by the license policy: {}".format(normalized_name))
    if wheel_record.get("version") != policy["version"]:
        raise LicenseBundleError("unexpected wheel version for {}: {}".format(normalized_name, wheel_record.get("version")))
    try:
        with zipfile.ZipFile(wheel_path) as archive:
            bad = archive.testzip()
            if bad:
                raise LicenseBundleError("wheel ZIP integrity failed at {}: {}".format(filename, bad))
            names = set(archive.namelist())
            metadata_paths = [
                name for name in names
                if name.endswith(".dist-info/METADATA") and not name.endswith("/")
            ]
            if len(metadata_paths) != 1:
                raise LicenseBundleError("wheel must contain exactly one METADATA: {}".format(filename))
            metadata_path = metadata_paths[0]
            message = Parser().parsestr(archive.read(metadata_path).decode("utf-8"))
            if _normalize_name(message.get("Name", "")) != normalized_name:
                raise LicenseBundleError("wheel METADATA Name mismatch: {}".format(filename))
            if message.get("Version") != policy["version"]:
                raise LicenseBundleError("wheel METADATA Version mismatch: {}".format(filename))
            raw_license = message.get(policy["metadata_field"])
            if raw_license != policy["license_expression"]:
                raise LicenseBundleError(
                    "{} METADATA {} mismatch: expected {!r}, got {!r}".format(
                        normalized_name, policy["metadata_field"], policy["license_expression"], raw_license
                    )
                )
            license_headers = message.get_all("License-File", [])
            if not license_headers:
                raise LicenseBundleError("{} wheel has no License-File metadata".format(normalized_name))
            dist_info = metadata_path.rsplit("/", 1)[0]
            license_files = []
            for header in license_headers:
                relative = _safe_relative_path(header)
                internal_path = dist_info + "/licenses/" + relative
                if internal_path not in names:
                    raise LicenseBundleError(
                        "{} declares missing wheel license file {}".format(normalized_name, internal_path)
                    )
                data = archive.read(internal_path)
                if not data:
                    raise LicenseBundleError("wheel license file is empty: {}".format(internal_path))
                license_files.append({
                    "path_in_wheel": internal_path,
                    "size_bytes": len(data),
                    "sha256": _sha256_bytes(data),
                })
            native_binaries = []
            for raw_path in wheel_record.get("native_extensions", []):
                native_path = _safe_relative_path(raw_path)
                if native_path not in names:
                    raise LicenseBundleError(
                        "{} native extension missing from wheel: {}".format(normalized_name, native_path)
                    )
                data = archive.read(native_path)
                if not data:
                    raise LicenseBundleError("native extension is empty: {}".format(native_path))
                native_binaries.append({
                    "path_in_wheel": native_path,
                    "size_bytes": len(data),
                    "sha256": _sha256_bytes(data),
                })
            requirements = message.get_all("Requires-Dist", [])
            data_files = []
            if normalized_name == "certifi":
                ca_bundle_path = "certifi/cacert.pem"
                if ca_bundle_path not in names:
                    raise LicenseBundleError("certifi wheel is missing its Mozilla NSS CA bundle")
                ca_bundle_data = archive.read(ca_bundle_path)
                if not ca_bundle_data:
                    raise LicenseBundleError("certifi Mozilla NSS CA bundle is empty")
                data_files.append({
                    "path_in_wheel": ca_bundle_path,
                    "size_bytes": len(ca_bundle_data),
                    "sha256": _sha256_bytes(ca_bundle_data),
                })
    except (OSError, zipfile.BadZipFile, UnicodeDecodeError) as exc:
        raise LicenseBundleError("cannot inspect wheel {}: {}".format(filename, exc)) from exc
    active_requirements = [
        requirement for requirement in requirements
        if not re.search(r"\bextra\s*==", requirement, flags=re.IGNORECASE)
    ]
    return {
        "name": message.get("Name"),
        "normalized_name": normalized_name,
        "version": policy["version"],
        "wheel_filename": filename,
        "wheel_sha256": actual_sha,
        "license_expression": policy["license_expression"],
        "metadata_license_field": policy["metadata_field"],
        "metadata_license_value": raw_license,
        "license_files": license_files,
        "native_binaries": native_binaries,
        "data_files": data_files,
        "requires_dist": requirements,
        "active_requirements": active_requirements,
        "components": [],
    }


def _parse_cargo_lock(text: str) -> dict[tuple[str, str, str], str]:
    result = {}
    blocks = re.split(r"(?m)^\[\[package\]\]\s*$", text)[1:]
    for block in blocks:
        fields = {}
        for key in ("name", "version", "source", "checksum"):
            match = re.search(r"(?m)^{}\s*=\s*\"([^\"]+)\"$".format(key), block)
            if match:
                fields[key] = match.group(1)
        if fields.get("source"):
            if not fields.get("name") or not fields.get("version") or not fields.get("checksum"):
                raise LicenseBundleError("Cargo.lock registry package is missing name/version/checksum")
            key = (fields["name"], fields["version"], fields["source"])
            if key in result:
                raise LicenseBundleError("Cargo.lock contains a duplicate package entry: {}".format(key))
            result[key] = fields["checksum"]
    return result


def _run_cargo_metadata(manifest_path: Path, cargo_home: Path) -> dict[str, Any]:
    command = [
        "cargo", "metadata", "--offline", "--locked", "--format-version", "1",
        "--filter-platform", _CARGO_TARGET, "--manifest-path", str(manifest_path),
    ]
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_NET_OFFLINE"] = "true"
    try:
        completed = subprocess.run(
            command,
            cwd=str(manifest_path.parent),
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise LicenseBundleError(
            "cargo metadata timed out after 180 seconds; stdout={!r}; stderr={!r}".format(
                exc.stdout, exc.stderr
            )
        ) from exc
    except OSError as exc:
        raise LicenseBundleError("cannot execute cargo metadata: {}".format(exc)) from exc
    if completed.returncode != 0:
        raise LicenseBundleError(
            "cargo metadata failed with exit code {}: stdout={} stderr={}".format(
                completed.returncode, completed.stdout, completed.stderr
            )
        )
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise LicenseBundleError(
            "cargo metadata returned invalid JSON: {}; stderr={}".format(exc, completed.stderr)
        ) from exc


def _cargo_license_candidates(source_root: Path, explicit_license_file: str | None) -> list[Path]:
    candidates = set()
    if explicit_license_file:
        explicit = Path(explicit_license_file)
        if not explicit.is_absolute():
            explicit = source_root / explicit
        try:
            explicit.resolve().relative_to(source_root.resolve())
        except ValueError as exc:
            raise LicenseBundleError("Cargo license_file escapes crate source: {}".format(explicit)) from exc
        if not explicit.is_file() or explicit.is_symlink():
            raise LicenseBundleError("Cargo license_file is missing or unsafe: {}".format(explicit))
        candidates.add(explicit.resolve())
    for child in source_root.iterdir():
        if child.is_file() and not child.is_symlink() and _LICENSE_NAME.match(child.name):
            candidates.add(child.resolve())
    license_dir = source_root / "LICENSES"
    if license_dir.is_dir() and not license_dir.is_symlink():
        for child in license_dir.rglob("*"):
            if child.is_file() and not child.is_symlink() and _LICENSE_NAME.match(child.name):
                candidates.add(child.resolve())
    return sorted(candidates)


def _collect_bcrypt_cargo_components(
    source_archive: Path,
    cargo_home: Path,
    bundle_root: Path,
    external_files: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], str]:
    verify_sha256(source_archive, BCRYPT_SHA256)
    with tempfile.TemporaryDirectory(prefix="frostwork-bcrypt-license-") as temporary:
        extracted = safe_extract_source_tarball(source_archive, Path(temporary) / "source")
        lock_files = list(extracted.rglob("src/_bcrypt/Cargo.lock"))
        if len(lock_files) != 1:
            raise LicenseBundleError(
                "bcrypt source archive must contain exactly one src/_bcrypt/Cargo.lock; found {}".format(
                    len(lock_files)
                )
            )
        lock_path = lock_files[0]
        manifest_path = lock_path.with_name("Cargo.toml")
        if not manifest_path.is_file() or manifest_path.stat().st_size <= 0:
            raise LicenseBundleError("bcrypt Cargo.toml is missing or empty: {}".format(manifest_path))
        lock_bytes = lock_path.read_bytes()
        lock_sha = _sha256_bytes(lock_bytes)
        lock_entries = _parse_cargo_lock(lock_bytes.decode("utf-8"))
        metadata = _run_cargo_metadata(manifest_path, cargo_home)
        resolve = metadata.get("resolve") or {}
        nodes = resolve.get("nodes") or []
        active_ids = {node.get("id") for node in nodes}
        root_id = resolve.get("root")
        packages = metadata.get("packages") or []
        if not active_ids or not packages:
            raise LicenseBundleError("cargo metadata did not return a resolved bcrypt dependency graph")
        registry_cache_roots = [
            path for path in (cargo_home / "registry" / "cache").glob("*") if path.is_dir()
        ]
        registry_source_roots = [
            path.resolve() for path in (cargo_home / "registry" / "src").glob("*") if path.is_dir()
        ]
        components = []
        for package in packages:
            package_id = package.get("id")
            if package_id not in active_ids or package_id == root_id:
                continue
            source = package.get("source")
            if not source:
                raise LicenseBundleError(
                    "bcrypt dependency is a non-root path package without registry provenance: {}".format(
                        package.get("name")
                    )
                )
            if source != _CARGO_REGISTRY_SOURCE:
                raise LicenseBundleError(
                    "bcrypt dependency uses an unaudited Cargo source: {} ({})".format(
                        package.get("name"), source
                    )
                )
            name = package.get("name")
            version = package.get("version")
            lock_key = (name, version, source)
            checksum = lock_entries.get(lock_key)
            if not checksum or not re.fullmatch(r"[0-9a-f]{64}", checksum):
                raise LicenseBundleError("Cargo.lock checksum missing for {} {}".format(name, version))
            crate_name = "{}-{}.crate".format(name, version)
            crate_archives = [
                root / crate_name for root in registry_cache_roots if (root / crate_name).is_file()
            ]
            if len(crate_archives) != 1:
                raise LicenseBundleError(
                    "expected exactly one cached crate archive for {} {}; found {}".format(
                        name, version, len(crate_archives)
                    )
                )
            crate_archive = crate_archives[0]
            actual_crate_sha = _sha256_file(crate_archive)
            if actual_crate_sha != checksum:
                raise LicenseBundleError(
                    "Cargo registry archive checksum mismatch for {} {}: expected {}, got {}".format(
                        name, version, checksum, actual_crate_sha
                    )
                )
            manifest_file = Path(package.get("manifest_path", ""))
            source_root = manifest_file.parent.resolve()
            if not any(
                _is_relative_to(source_root, root) for root in registry_source_roots
            ):
                raise LicenseBundleError(
                    "Cargo package source is outside the registry cache: {}".format(source_root)
                )
            expression = _validate_license_expression(
                package.get("license"), "Cargo crate {} {}".format(name, version)
            )
            candidates = _cargo_license_candidates(source_root, package.get("license_file"))
            if not candidates:
                raise LicenseBundleError(
                    "Cargo crate {} {} has no license or attribution files".format(name, version)
                )
            license_files = []
            for candidate in candidates:
                relative = candidate.relative_to(source_root).as_posix()
                data = candidate.read_bytes()
                if not data:
                    raise LicenseBundleError("Cargo crate license file is empty: {}".format(candidate))
                record = _write_bundle_file(
                    bundle_root,
                    "bcrypt-crates/{}/{}".format(_safe_slug("{}-{}".format(name, version)), relative),
                    data,
                    external_files,
                    "license-or-attribution",
                    "{} {}".format(name, version),
                    {
                        "type": "crates.io",
                        "url": "https://crates.io/crates/{}/{}".format(name, version),
                        "crate_sha256": checksum,
                    },
                )
                license_files.append(record)
            components.append({
                "name": name,
                "version": version,
                "license_expression": expression,
                "scope": "Cargo.lock target-filtered dependency closure",
                "linkage_status": "runtime/build dependency roles are not individually separated",
                "source": {
                    "type": "crates.io",
                    "url": "https://crates.io/crates/{}/{}".format(name, version),
                    "registry_checksum": checksum,
                    "crate_archive_sha256": actual_crate_sha,
                },
                "license_files": license_files,
            })
        if not components:
            raise LicenseBundleError("no external bcrypt Cargo dependencies were audited")
        components.sort(key=lambda item: (item["name"].lower(), item["version"]))
        return components, lock_sha


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _safe_slug(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip("-.")
    if not slug:
        raise LicenseBundleError("cannot make a safe path slug from {!r}".format(value))
    return slug


def _collect_archive_component(
    archive_path: Path,
    expected_sha: str,
    member_name: str,
    bundle_root: Path,
    external_files: list[dict[str, Any]],
    *,
    component_name: str,
    version: str,
    license_expression: str,
    destination: str,
    source: dict[str, Any],
    linked: bool,
    linkage_status: str,
    reason: str | None = None,
    binary_files: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    verify_sha256(archive_path, expected_sha)
    data, actual_member = _read_tar_member_by_basename(archive_path, member_name)
    file_record = _write_bundle_file(
        bundle_root, destination, data, external_files, "license", component_name, source
    )
    record = {
        "name": component_name,
        "version": version,
        "license_expression": license_expression,
        "linked": linked,
        "linkage_status": linkage_status,
        "source": dict(source, archive_member=actual_member, archive_sha256=expected_sha),
        "license_files": [file_record],
        "binary_files": binary_files or [],
    }
    if reason:
        record["reason"] = reason
    return record


def _collect_curl_components(
    curl_wheel: dict[str, Any],
    curl_asset_destination: Path,
    bundle_root: Path,
    external_files: list[dict[str, Any]],
    source_artifacts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    download_verified_source(
        CURL_IMPERSONATE_ASSET_URL,
        CURL_IMPERSONATE_ASSET_SHA256,
        curl_asset_destination,
    )
    if not curl_asset_destination.is_file() or curl_asset_destination.stat().st_size <= 0:
        raise LicenseBundleError("curl-impersonate release asset download is missing or empty")
    wrapper_binaries = [
        binary for binary in curl_wheel["native_binaries"]
        if "_wrapper" in binary["path_in_wheel"] and binary["path_in_wheel"].endswith(".so")
    ]
    libcxx_binaries = [
        binary for binary in curl_wheel["native_binaries"]
        if "libc++_shared" in binary["path_in_wheel"] and binary["path_in_wheel"].endswith(".so")
    ]
    if len(wrapper_binaries) != 1 or len(libcxx_binaries) != 1:
        raise LicenseBundleError(
            "curl_cffi wheel must contain exactly one _wrapper extension and one libc++_shared runtime"
        )
    wrapper_binary = wrapper_binaries[0]
    libcxx_binary = libcxx_binaries[0]
    components = []
    for item in CURL_COMPONENTS:
        component = _collect_archive_component(
            curl_asset_destination,
            CURL_IMPERSONATE_ASSET_SHA256,
            item["member"],
            bundle_root,
            external_files,
            component_name=item["name"],
            version=item["version"],
            license_expression=item["license_expression"],
            destination="curl-cffi/{}/{}".format(_safe_slug(item["name"]), item["member"]),
            source=item["source"],
            linked=item["linked"],
            linkage_status=item["linkage_status"],
            reason=item.get("reason"),
            binary_files=[wrapper_binary] if item["linked"] else [],
        )
        components.append(component)
    license_dir = Path(__file__).resolve().parent / "licenses"
    fiat_license = (license_dir / "boringssl-fiat" / "LICENSE").read_bytes()
    fiat_authors = (license_dir / "boringssl-fiat" / "AUTHORS").read_bytes()
    if _git_blob_sha1(fiat_license) != FIAT_LICENSE_BLOB_SHA1:
        raise LicenseBundleError("vendored Fiat LICENSE does not match the pinned BoringSSL Git blob")
    if _git_blob_sha1(fiat_authors) != FIAT_AUTHORS_BLOB_SHA1:
        raise LicenseBundleError("vendored Fiat AUTHORS does not match the pinned BoringSSL Git blob")
    fiat_license_record = _write_bundle_file(
        bundle_root,
        "curl-cffi/fiat/LICENSE",
        fiat_license,
        external_files,
        "license",
        "Fiat Cryptography",
        {"url": FIAT_LICENSE_SOURCE, "git_blob_sha1": FIAT_LICENSE_BLOB_SHA1},
    )
    fiat_authors_record = _write_bundle_file(
        bundle_root,
        "curl-cffi/fiat/AUTHORS",
        fiat_authors,
        external_files,
        "attribution",
        "Fiat Cryptography",
        {"url": FIAT_AUTHORS_SOURCE, "git_blob_sha1": FIAT_AUTHORS_BLOB_SHA1},
    )
    components.append({
        "name": "Fiat Cryptography",
        "version": "BoringSSL vendored snapshot " + BORINGSSL_COMMIT,
        "license_expression": "Apache-2.0",
        "linked": True,
        "linkage_status": "static (vendored by BoringSSL)",
        "source": {"url": FIAT_LICENSE_SOURCE, "git_blob_sha1": FIAT_LICENSE_BLOB_SHA1},
        "license_files": [fiat_license_record],
        "attribution_files": [fiat_authors_record],
        "binary_files": [wrapper_binary],
    })
    llvm_license = (license_dir / "llvm" / "LICENSE.TXT").read_bytes()
    if _git_blob_sha1(llvm_license) != LLVM_LIBCXX_LICENSE_BLOB_SHA1:
        raise LicenseBundleError("vendored LLVM libc++ license does not match the pinned upstream Git blob")
    llvm_license_record = _write_bundle_file(
        bundle_root,
        "curl-cffi/libcxx/LICENSE.TXT",
        llvm_license,
        external_files,
        "license",
        "LLVM libc++ shared runtime",
        {"url": LLVM_LIBCXX_LICENSE_SOURCE, "git_blob_sha1": LLVM_LIBCXX_LICENSE_BLOB_SHA1},
    )
    components.append({
        "name": "LLVM libc++ shared runtime",
        "version": "Android NDK {} ({})".format(CURL_CFFI_NDK_RELEASE, CURL_CFFI_NDK_REVISION),
        "license_expression": "Apache-2.0 WITH LLVM-exception",
        "linked": True,
        "linkage_status": "shared",
        "source": {
            "ndk_release": CURL_CFFI_NDK_RELEASE,
            "ndk_revision": CURL_CFFI_NDK_REVISION,
            "license_source": LLVM_LIBCXX_LICENSE_SOURCE,
            "license_git_blob_sha1": LLVM_LIBCXX_LICENSE_BLOB_SHA1,
        },
        "license_files": [llvm_license_record],
        "binary_files": [libcxx_binary],
    })
    source_artifacts.extend([
        {
            "name": "curl-impersonate Android ARM64 release asset",
            "version": "2.4.2",
            "url": CURL_IMPERSONATE_ASSET_URL,
            "sha256": CURL_IMPERSONATE_ASSET_SHA256,
            "build_ndk_release": CURL_IMPERSONATE_NDK_RELEASE,
            "minimum_android_api": 21,
        },
        {
            "name": "curl_cffi upstream Android ARM64 wheel",
            "version": "0.17.1",
            "source_tag": "v0.17.1",
            "source_commit": CURL_CFFI_SOURCE_COMMIT,
            "upstream_build_run_id": CURL_CFFI_UPSTREAM_BUILD_RUN_ID,
            "build_ndk_release": CURL_CFFI_NDK_RELEASE,
            "build_ndk_revision": CURL_CFFI_NDK_REVISION,
            "android_api": CURL_CFFI_ANDROID_API,
            "wheel_sha256": curl_wheel["wheel_sha256"],
        },
    ])
    return components


def _collect_pycparser_dependency(
    archive_path: Path,
    bundle_root: Path,
    external_files: list[dict[str, Any]],
) -> dict[str, Any]:
    verify_sha256(archive_path, PYCPARSER_SHA256)
    pkg_info, pkg_info_member = _read_tar_member_by_basename(
        archive_path,
        "PKG-INFO",
        expected_path="pycparser-3.12/PKG-INFO",
    )
    metadata = Parser().parsestr(pkg_info.decode("utf-8"))
    if metadata.get("Name") != "pycparser" or metadata.get("Version") != "3.12":
        raise LicenseBundleError("pycparser source archive PKG-INFO name/version mismatch")
    raw_license = metadata.get("License-Expression") or metadata.get("License")
    if raw_license != "BSD-3-Clause":
        raise LicenseBundleError("pycparser source archive license metadata is not BSD-3-Clause")
    license_data, license_member = _read_tar_member_by_basename(archive_path, "LICENSE")
    license_record = _write_bundle_file(
        bundle_root,
        "unbundled/pycparser-3.12/LICENSE",
        license_data,
        external_files,
        "license",
        "pycparser",
        {
            "url": PYCPARSER_SOURCE_URL,
            "sha256": PYCPARSER_SHA256,
            "source_member": license_member,
        },
    )
    return {
        "name": "pycparser",
        "normalized_name": "pycparser",
        "version": "3.12",
        "license_expression": "BSD-3-Clause",
        "bundled": False,
        "required_by": ["cffi"],
        "reason": "CFFI declares pycparser as a default runtime dependency; the wheel is not in the shipped wheelhouse",
        "source": {
            "url": PYCPARSER_SOURCE_URL,
            "sha256": PYCPARSER_SHA256,
            "metadata_member": pkg_info_member,
        },
        "license_files": [license_record],
    }


def _build_notices(
    source_commit: str,
    target: dict[str, Any],
    packages: list[dict[str, Any]],
    unbundled: list[dict[str, Any]],
    build_only: list[dict[str, Any]],
) -> bytes:
    lines = [
        "Frostwork Android ARM64 wheelhouse - third-party notices",
        "Source commit: " + source_commit,
        "Target: CPython {} / Android API {} / {}".format(
            target.get("cpython_version"),
            target.get("runtime_minimum_api"),
            target.get("android_abi"),
        ),
        "",
    ]
    for package in packages:
        lines.append("Package: {} {}".format(package["name"], package["version"]))
        lines.append("License: " + package["license_expression"])
        lines.append("Wheel: {} (SHA-256 {})".format(
            package["wheel_filename"], package["wheel_sha256"]
        ))
        for license_file in package["license_files"]:
            lines.append("  Wheel license: {}".format(license_file["path_in_wheel"]))
        for data_file in package.get("data_files", []):
            lines.append("  Bundled data: {}".format(data_file["path_in_wheel"]))
        for component in package["components"]:
            lines.append(
                "  Component: {} {} — {} — {}".format(
                    component["name"],
                    component["version"],
                    component["license_expression"],
                    component["linkage_status"],
                )
            )
            for license_file in component.get("license_files", []):
                # Wheel-internal records and separately bundled source records use different path keys.
                path = license_file.get("path") or license_file.get("path_in_wheel")
                if not path:
                    raise LicenseBundleError("component license record is missing its path")
                lines.append("    License: {}".format(path))
            for attribution_file in component.get("attribution_files", []):
                path = attribution_file.get("path") or attribution_file.get("path_in_wheel")
                if not path:
                    raise LicenseBundleError("component attribution record is missing its path")
                lines.append("    Attribution: {}".format(path))
            for data_file in component.get("data_files", []):
                lines.append("    Bundled data: {}".format(data_file["path_in_wheel"]))
        lines.append("")
    if unbundled:
        lines.extend(["Unbundled runtime dependencies:", ""])
        for dependency in unbundled:
            lines.append(
                "{} {} — {} (not included as a wheel)".format(
                    dependency["name"], dependency["version"], dependency["license_expression"]
                )
            )
            for license_file in dependency["license_files"]:
                lines.append("  License: {}".format(license_file["path"]))
        lines.append("")
    if build_only:
        lines.extend(["Build-only components (not linked into shipped wheels):", ""])
        for component in build_only:
            lines.append(
                "{} {} — {} — {}".format(
                    component["name"],
                    component["version"],
                    component["license_expression"],
                    component["linkage_status"],
                )
            )
            for license_file in component["license_files"]:
                lines.append("  License: {}".format(license_file["path"]))
        lines.append("")
    return ("\n".join(lines).rstrip() + "\n").encode("utf-8")


def collect_android_license_bundle(
    wheelhouse_dir: str | Path,
    *,
    libffi_source_archive: str | Path,
    libyaml_source_archive: str | Path,
    bcrypt_source_archive: str | Path,
    pycparser_source_archive: str | Path,
    cargo_home: str | Path | None = None,
    curl_asset_url: str = CURL_IMPERSONATE_ASSET_URL,
) -> Path:
    wheelhouse_dir = Path(wheelhouse_dir).resolve()
    if not wheelhouse_dir.is_dir():
        raise LicenseBundleError("wheelhouse directory is missing: {}".format(wheelhouse_dir))
    manifest_path = wheelhouse_dir / "wheelhouse-manifest.json"
    if not manifest_path.is_file() or manifest_path.stat().st_size <= 0:
        raise LicenseBundleError("wheelhouse manifest is missing or empty: {}".format(manifest_path))
    original_manifest_bytes = manifest_path.read_bytes()
    original_manifest_sha = _sha256_bytes(original_manifest_bytes)
    try:
        manifest = json.loads(original_manifest_bytes)
    except json.JSONDecodeError as exc:
        raise LicenseBundleError("wheelhouse manifest is invalid JSON: {}".format(exc)) from exc
    if manifest.get("schema_version") != 1:
        raise LicenseBundleError("license collector expects wheelhouse manifest schema 1")
    source_commit = manifest.get("source_commit")
    if not isinstance(source_commit, str) or not re.fullmatch(r"[0-9a-f]{40}", source_commit):
        raise LicenseBundleError("wheelhouse source_commit must be a full Git SHA")
    target = manifest.get("target") or {}
    if target.get("platform") != "android" or target.get("android_abi") != "arm64-v8a":
        raise LicenseBundleError("license collector only accepts Android ARM64 wheelhouses")
    if target.get("runtime_minimum_api") != 24 or target.get("wheel_build_api") != 24:
        raise LicenseBundleError("wheelhouse Android API baseline is not 24")
    if target.get("python_minor") not in {"3.14", "3.15"}:
        raise LicenseBundleError("unsupported wheelhouse Python minor: {}".format(target.get("python_minor")))
    wheel_records = manifest.get("wheels")
    if not isinstance(wheel_records, list):
        raise LicenseBundleError("wheelhouse manifest wheels must be a list")
    by_name = {}
    for record in wheel_records:
        normalized = _normalize_name(record.get("name", ""))
        if normalized in by_name:
            raise LicenseBundleError("duplicate wheelhouse package: {}".format(normalized))
        by_name[normalized] = record
    if set(by_name) != set(WHEEL_LICENSE_POLICY):
        raise LicenseBundleError(
            "wheelhouse package set mismatch; expected {}, got {}".format(
                sorted(WHEEL_LICENSE_POLICY), sorted(by_name)
            )
        )
    output_paths = [
        wheelhouse_dir / "licenses",
        wheelhouse_dir / "license-manifest.json",
        wheelhouse_dir / "THIRD_PARTY_NOTICES.txt",
    ]
    if any(path.exists() or path.is_symlink() for path in output_paths):
        raise LicenseBundleError("refusing to overwrite an existing license bundle output")
    cargo_home_path = Path(cargo_home or os.environ.get("CARGO_HOME") or (Path.home() / ".cargo")).resolve()
    source_artifacts = [
        {"name": "certifi", "version": CERTIFI_SOURCE_TAG, "source_commit": CERTIFI_SOURCE_COMMIT,
         "source_url": CERTIFI_CA_BUNDLE_SOURCE, "wheel_sha256": by_name["certifi"].get("sha256")},
        {"name": "libffi", "version": "3.4.4", "url": LIBFFI_SOURCE_URL, "sha256": LIBFFI_SHA256},
        {"name": "LibYAML", "version": "0.2.6", "url": LIBYAML_SOURCE_URL, "sha256": LIBYAML_SHA256},
        {"name": "bcrypt", "version": "5.1.0", "url": BCRYPT_SOURCE_URL, "sha256": BCRYPT_SHA256},
        {"name": "pycparser", "version": "3.12", "url": PYCPARSER_SOURCE_URL, "sha256": PYCPARSER_SHA256},
        {"name": "brotli", "version": "1.2.1", "url": BROTLI_SOURCE_URL, "sha256": BROTLI_SHA256},
    ]
    temp_root = Path(tempfile.mkdtemp(prefix="frostwork-license-bundle-", dir=str(wheelhouse_dir.parent)))
    staged = []
    try:
        bundle_root = temp_root / "licenses"
        bundle_root.mkdir()
        external_files: list[dict[str, Any]] = []
        packages = []
        for normalized in sorted(WHEEL_LICENSE_POLICY):
            package = _read_wheel_license_record(wheelhouse_dir, by_name[normalized], set(by_name))
            packages.append(package)
        by_package = {package["normalized_name"]: package for package in packages}
        certifi = by_package["certifi"]
        certifi["components"].append({
            "name": "Mozilla NSS CA certificate bundle",
            "version": CERTIFI_SOURCE_TAG,
            "license_expression": "MPL-2.0",
            "linked": False,
            "linkage_status": "bundled-data",
            "source": {
                "project": "certifi/python-certifi",
                "tag": CERTIFI_SOURCE_TAG,
                "commit": CERTIFI_SOURCE_COMMIT,
                "url": CERTIFI_CA_BUNDLE_SOURCE,
                "derived_from": "Mozilla NSS certdata.txt as documented by the certifi LICENSE",
                "mozilla_source_revision": "not pinned in the certifi release metadata",
            },
            "license_files": certifi["license_files"],
            "data_files": certifi["data_files"],
            "binary_files": [],
        })

        libffi_license, libffi_member = _read_tar_member_by_basename(Path(libffi_source_archive), "LICENSE")
        verify_sha256(Path(libffi_source_archive), LIBFFI_SHA256)
        libffi_record = _write_bundle_file(
            bundle_root,
            "cffi/libffi-3.4.4/LICENSE",
            libffi_license,
            external_files,
            "license",
            "libffi",
            {"url": LIBFFI_SOURCE_URL, "sha256": LIBFFI_SHA256, "source_member": libffi_member},
        )
        libffi_build_license, libffi_build_member = _read_tar_member_by_basename(
            Path(libffi_source_archive), "LICENSE-BUILDTOOLS"
        )
        if b"GNU GENERAL PUBLIC LICENSE" not in libffi_build_license or b"Version 2" not in libffi_build_license:
            raise LicenseBundleError("libffi LICENSE-BUILDTOOLS is not the expected GPL version 2 text")
        libffi_build_record = _write_bundle_file(
            bundle_root,
            "build-only/libffi-3.4.4/LICENSE-BUILDTOOLS",
            libffi_build_license,
            external_files,
            "license",
            "libffi build tools",
            {"url": LIBFFI_SOURCE_URL, "sha256": LIBFFI_SHA256, "source_member": libffi_build_member},
        )
        by_package["cffi"]["components"].append({
            "name": "libffi",
            "version": "3.4.4",
            "license_expression": "MIT",
            "linked": True,
            "linkage_status": "static",
            "source": {"url": LIBFFI_SOURCE_URL, "sha256": LIBFFI_SHA256},
            "license_files": [libffi_record],
            "binary_files": by_package["cffi"]["native_binaries"],
        })
        build_only = [{
            "name": "libffi build tools",
            "version": "3.4.4",
            "license_expression": "GPL-2.0-only",
            "linked": False,
            "linkage_status": "build-only; not linked into shipped wheels",
            "source": {"url": LIBFFI_SOURCE_URL, "sha256": LIBFFI_SHA256},
            "license_files": [libffi_build_record],
        }]

        libyaml_license, libyaml_member = _read_tar_member_by_basename(Path(libyaml_source_archive), "License")
        verify_sha256(Path(libyaml_source_archive), LIBYAML_SHA256)
        libyaml_record = _write_bundle_file(
            bundle_root,
            "pyyaml/libyaml-0.2.6/License",
            libyaml_license,
            external_files,
            "license",
            "LibYAML",
            {"url": LIBYAML_SOURCE_URL, "sha256": LIBYAML_SHA256, "source_member": libyaml_member},
        )
        by_package["pyyaml"]["components"].append({
            "name": "LibYAML",
            "version": "0.2.6",
            "license_expression": "MIT",
            "linked": True,
            "linkage_status": "static",
            "source": {"url": LIBYAML_SOURCE_URL, "sha256": LIBYAML_SHA256},
            "license_files": [libyaml_record],
            "binary_files": by_package["pyyaml"]["native_binaries"],
        })

        bcrypt_components, cargo_lock_sha = _collect_bcrypt_cargo_components(
            Path(bcrypt_source_archive), cargo_home_path, bundle_root, external_files
        )
        by_package["bcrypt"]["components"].extend(bcrypt_components)
        by_package["bcrypt"]["cargo_lock_sha256"] = cargo_lock_sha

        curl_asset_destination = temp_root / "curl-impersonate-v2.4.2.aarch64-linux-android.tar.gz"
        if curl_asset_url != CURL_IMPERSONATE_ASSET_URL:
            raise LicenseBundleError("curl-impersonate URL override is not permitted by the pinned provenance")
        by_package["curl-cffi"]["components"].extend(
            _collect_curl_components(
                by_package["curl-cffi"],
                curl_asset_destination,
                bundle_root,
                external_files,
                source_artifacts,
            )
        )

        bundled_names = set(by_package)
        unbundled_requirements = []
        for package in packages:
            for requirement in package["active_requirements"]:
                match = re.match(r"\s*([A-Za-z0-9_.-]+)", requirement)
                if not match:
                    raise LicenseBundleError(
                        "cannot parse Requires-Dist for {}: {!r}".format(package["name"], requirement)
                    )
                dependency_name = _normalize_name(match.group(1))
                if dependency_name not in bundled_names:
                    unbundled_requirements.append({
                        "from_package": package["normalized_name"],
                        "requirement": requirement,
                        "normalized_name": dependency_name,
                    })
        unbundled_names = {item["normalized_name"] for item in unbundled_requirements}
        if unbundled_names - {"pycparser"}:
            raise LicenseBundleError(
                "unbundled runtime dependencies are not covered by the license policy: {}".format(
                    sorted(unbundled_names - {"pycparser"})
                )
            )
        unbundled = []
        if "pycparser" in unbundled_names:
            pycparser_record = _collect_pycparser_dependency(
                Path(pycparser_source_archive), bundle_root, external_files
            )
            pycparser_record["required_by"] = sorted({
                item["from_package"] for item in unbundled_requirements
                if item["normalized_name"] == "pycparser"
            })
            pycparser_record["requirements"] = [
                item["requirement"] for item in unbundled_requirements
                if item["normalized_name"] == "pycparser"
            ]
            unbundled.append(pycparser_record)

        license_manifest = {
            "schema_version": 1,
            "source_commit": source_commit,
            "target": target,
            "runtime": manifest.get("runtime"),
            "toolchain": manifest.get("toolchain"),
            "wheelhouse_manifest_base_sha256": original_manifest_sha,
            "packages": packages,
            "unbundled_dependencies": unbundled,
            "unbundled_requirements": unbundled_requirements,
            "dependency_closure_complete": not bool(unbundled),
            "build_only_components": build_only,
            "external_license_files": external_files,
            "source_artifacts": source_artifacts,
        }
        notices_bytes = _build_notices(source_commit, target, packages, unbundled, build_only)
        notices_temp = temp_root / "THIRD_PARTY_NOTICES.txt"
        notices_temp.write_bytes(notices_bytes)
        if not notices_temp.is_file() or notices_temp.stat().st_size <= 0:
            raise LicenseBundleError("THIRD_PARTY_NOTICES.txt was not produced")
        license_manifest["third_party_notices"] = {
            "path": "THIRD_PARTY_NOTICES.txt",
            "size_bytes": notices_temp.stat().st_size,
            "sha256": _sha256_file(notices_temp),
        }
        license_manifest_bytes = (
            json.dumps(license_manifest, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        license_manifest_temp = temp_root / "license-manifest.json"
        license_manifest_temp.write_bytes(license_manifest_bytes)
        if not license_manifest_temp.is_file() or license_manifest_temp.stat().st_size <= 0:
            raise LicenseBundleError("license-manifest.json was not produced")

        updated_manifest = dict(manifest)
        updated_manifest["schema_version"] = 2
        updated_manifest["license_manifest"] = {
            "path": "license-manifest.json",
            "size_bytes": license_manifest_temp.stat().st_size,
            "sha256": _sha256_file(license_manifest_temp),
            "schema_version": 1,
        }
        updated_manifest["third_party_notices"] = license_manifest["third_party_notices"]
        updated_manifest["license_bundle"] = {
            "directory": "licenses",
            "file_count": len(external_files),
            "total_size_bytes": sum(item["size_bytes"] for item in external_files),
            "base_manifest_sha256": original_manifest_sha,
        }
        updated_manifest["dependency_closure"] = {
            "complete": not bool(unbundled),
            "unbundled_dependencies": sorted(unbundled_names),
        }
        updated_manifest_bytes = (
            json.dumps(updated_manifest, indent=2, sort_keys=True) + "\n"
        ).encode("utf-8")
        updated_manifest_temp = temp_root / "wheelhouse-manifest.json"
        updated_manifest_temp.write_bytes(updated_manifest_bytes)
        if not updated_manifest_temp.is_file() or updated_manifest_temp.stat().st_size <= 0:
            raise LicenseBundleError("updated wheelhouse manifest was not produced")

        destinations = [
            (bundle_root, wheelhouse_dir / "licenses"),
            (license_manifest_temp, wheelhouse_dir / "license-manifest.json"),
            (notices_temp, wheelhouse_dir / "THIRD_PARTY_NOTICES.txt"),
        ]
        for source, destination in destinations:
            if destination.exists() or destination.is_symlink():
                raise LicenseBundleError("refusing to replace existing output: {}".format(destination))
            os.replace(source, destination)
            staged.append(destination)
            if destination.is_dir():
                if not any(destination.rglob("*")):
                    raise LicenseBundleError("license bundle directory is empty after write")
            elif not destination.is_file() or destination.stat().st_size <= 0:
                raise LicenseBundleError("license bundle output missing or empty after write: {}".format(destination))
        # Replace the existing wheelhouse manifest last; restore it if post-write validation fails.
        original_manifest_backup = temp_root / "wheelhouse-manifest.original.json"
        original_manifest_backup.write_bytes(original_manifest_bytes)
        if not original_manifest_backup.is_file() or original_manifest_backup.stat().st_size != len(original_manifest_bytes):
            raise LicenseBundleError("could not preserve the original wheelhouse manifest")
        os.replace(updated_manifest_temp, manifest_path)
        staged.append(manifest_path)
        if not manifest_path.is_file() or manifest_path.stat().st_size <= 0:
            raise LicenseBundleError("updated wheelhouse manifest is missing or empty after replacement")
        return wheelhouse_dir / "license-manifest.json"
    except Exception:
        if manifest_path in staged:
            restore_path = temp_root / "wheelhouse-manifest.restore.json"
            restore_path.write_bytes(original_manifest_bytes)
            if not restore_path.is_file() or restore_path.stat().st_size != len(original_manifest_bytes):
                raise LicenseBundleError("failed to stage original wheelhouse manifest for rollback")
            os.replace(restore_path, manifest_path)
            staged.remove(manifest_path)
        for path in reversed(staged):
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path, ignore_errors=True)
            else:
                try:
                    path.unlink()
                except FileNotFoundError:
                    pass
        raise
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheelhouse-dir", required=True)
    parser.add_argument("--libffi-source-archive", required=True)
    parser.add_argument("--libyaml-source-archive", required=True)
    parser.add_argument("--bcrypt-source-archive", required=True)
    parser.add_argument("--pycparser-source-archive", required=True)
    parser.add_argument("--cargo-home")
    args = parser.parse_args(argv)
    try:
        result = collect_android_license_bundle(
            args.wheelhouse_dir,
            libffi_source_archive=args.libffi_source_archive,
            libyaml_source_archive=args.libyaml_source_archive,
            bcrypt_source_archive=args.bcrypt_source_archive,
            pycparser_source_archive=args.pycparser_source_archive,
            cargo_home=args.cargo_home,
        )
        manifest = json.loads(result.read_text(encoding="utf-8"))
        print(
            "FROSTWORK_ANDROID_LICENSE_BUNDLE=verified;python={};files={};packages={};unbundled={}".format(
                manifest["target"]["python_minor"],
                len(manifest["external_license_files"]),
                len(manifest["packages"]),
                len(manifest["unbundled_dependencies"]),
            )
        )
        return 0
    except (LicenseBundleError, SourceArtifactError, OSError, ValueError, KeyError) as exc:
        print("ERROR: Android license bundle collection failed: {}".format(exc), file=sys.stderr)
        raise


if __name__ == "__main__":
    raise SystemExit(main())
