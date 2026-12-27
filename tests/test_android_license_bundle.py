import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path

import pytest

from tools.android_build import collect_android_license_bundle as bundle


def test_license_expression_rejects_unresolved_values():
    with pytest.raises(bundle.LicenseBundleError, match="unresolved"):
        bundle._validate_license_expression("NOASSERTION", "fixture")
    with pytest.raises(bundle.LicenseBundleError, match="malformed"):
        bundle._validate_license_expression("MIT; rm -rf", "fixture")
    assert bundle._validate_license_expression("MIT OR Apache-2.0", "fixture") == "MIT OR Apache-2.0"


def test_tar_member_reader_rejects_duplicate_and_unsafe_paths(tmp_path):
    duplicate = tmp_path / "duplicate.tar.gz"
    with tarfile.open(duplicate, "w:gz") as archive:
        for _ in range(2):
            data = b"license"
            info = tarfile.TarInfo("pkg/LICENSE")
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    with pytest.raises(bundle.LicenseBundleError, match="duplicate"):
        bundle._read_tar_member_by_basename(duplicate, "LICENSE")

    unsafe = tmp_path / "unsafe.tar.gz"
    with tarfile.open(unsafe, "w:gz") as archive:
        data = b"license"
        info = tarfile.TarInfo("../LICENSE")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    with pytest.raises(bundle.LicenseBundleError, match="unsafe"):
        bundle._read_tar_member_by_basename(unsafe, "LICENSE")


def test_tar_member_reader_checks_real_file_and_size(tmp_path):
    missing = tmp_path / "missing.tar.gz"
    with pytest.raises(bundle.LicenseBundleError, match="missing or empty"):
        bundle._read_tar_member_by_basename(missing, "LICENSE")

    empty = tmp_path / "empty.tar.gz"
    with tarfile.open(empty, "w:gz") as archive:
        info = tarfile.TarInfo("pkg/LICENSE")
        info.size = 0
        archive.addfile(info, io.BytesIO(b""))
    with pytest.raises(bundle.LicenseBundleError, match="empty"):
        bundle._read_tar_member_by_basename(empty, "LICENSE")


def test_cargo_lock_parser_requires_registry_checksums():
    parsed = bundle._parse_cargo_lock(
        'version = 4\n\n[[package]]\nname = "demo"\nversion = "1.2.3"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        'checksum = "' + ("a" * 64) + '"\n'
    )
    assert parsed[("demo", "1.2.3", bundle._CARGO_REGISTRY_SOURCE)] == "a" * 64
    with pytest.raises(bundle.LicenseBundleError, match="checksum"):
        bundle._parse_cargo_lock(
            '[[package]]\nname = "broken"\nversion = "1.0.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        )


def test_pinned_upstream_license_blobs_match_repository_files():
    license_dir = Path(bundle.__file__).resolve().parent / "licenses"
    fiat_license = (license_dir / "boringssl-fiat" / "LICENSE").read_bytes()
    fiat_authors = (license_dir / "boringssl-fiat" / "AUTHORS").read_bytes()
    llvm_license = (license_dir / "llvm" / "LICENSE.TXT").read_bytes()
    assert bundle._git_blob_sha1(fiat_license) == bundle.FIAT_LICENSE_BLOB_SHA1
    assert bundle._git_blob_sha1(fiat_authors) == bundle.FIAT_AUTHORS_BLOB_SHA1
    assert bundle._git_blob_sha1(llvm_license) == bundle.LLVM_LIBCXX_LICENSE_BLOB_SHA1


def test_wheel_license_policy_covers_all_shipped_native_wheels():
    assert set(bundle.WHEEL_LICENSE_POLICY) == {
        "bcrypt", "certifi", "cffi", "curl-cffi", "markupsafe", "pyyaml"
    }
    assert bundle.WHEEL_LICENSE_POLICY["cffi"]["license_expression"] == "MIT-0"
    assert bundle.WHEEL_LICENSE_POLICY["bcrypt"]["license_expression"] == "Apache-2.0"
    assert bundle.WHEEL_LICENSE_POLICY["certifi"]["license_expression"] == "MPL-2.0"


def test_curl_dependency_policy_marks_android_cares_unlinked():
    cares = next(item for item in bundle.CURL_COMPONENTS if item["name"] == "c-ares")
    assert cares["linked"] is False
    assert cares["linkage_status"] == "not-linked"
    assert "ENABLE_ARES=OFF" in cares["reason"]
    assert all(item["linked"] for item in bundle.CURL_COMPONENTS if item["name"] != "c-ares")
