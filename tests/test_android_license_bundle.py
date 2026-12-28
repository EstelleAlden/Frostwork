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


def test_wheel_license_policy_covers_all_shipped_wheels():
    assert set(bundle.WHEEL_LICENSE_POLICY) == {
        "bcrypt", "brotli", "certifi", "cffi", "curl-cffi", "markupsafe", "pycparser", "pyyaml"
    }
    assert bundle.WHEEL_LICENSE_POLICY["cffi"]["license_expression"] == "MIT-0"
    assert bundle.WHEEL_LICENSE_POLICY["bcrypt"]["license_expression"] == "Apache-2.0"
    assert bundle.WHEEL_LICENSE_POLICY["certifi"]["license_expression"] == "MPL-2.0"
    assert bundle.WHEEL_LICENSE_POLICY["pycparser"]["version"] == "3.12"
    assert bundle.WHEEL_LICENSE_POLICY["pycparser"]["license_expression"] == "BSD-3-Clause"
    assert bundle.WHEEL_LICENSE_POLICY["pycparser"]["metadata_field"] == "License-Expression"
    assert bundle.WHEEL_LICENSE_POLICY["brotli"]["version"] == "1.2.1"
    assert bundle.WHEEL_LICENSE_POLICY["brotli"]["license_expression"] == "MIT"


def test_curl_dependency_policy_marks_android_cares_unlinked():
    cares = next(item for item in bundle.CURL_COMPONENTS if item["name"] == "c-ares")
    assert cares["linked"] is False
    assert cares["linkage_status"] == "not-linked"
    assert "ENABLE_ARES=OFF" in cares["reason"]
    assert all(item["linked"] for item in bundle.CURL_COMPONENTS if item["name"] != "c-ares")



def _write_tar(path, files):
    with tarfile.open(path, "w:gz") as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    assert path.is_file() and path.stat().st_size > 0
    return path


def _write_test_wheel(directory, name, version, license_field, license_value, requirements=(), native_files=(), data_files=()):
    dist_info = "{}-{}.dist-info".format(name.replace("-", "_"), version)
    filename = "{}-{}-test.whl".format(name.replace("-", "_"), version)
    path = directory / filename
    metadata = [
        "Metadata-Version: 2.4",
        "Name: {}".format(name),
        "Version: {}".format(version),
        "{}: {}".format(license_field, license_value),
        "License-File: LICENSE",
    ]
    metadata.extend("Requires-Dist: {}".format(value) for value in requirements)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(dist_info + "/METADATA", "\n".join(metadata) + "\n")
        archive.writestr(dist_info + "/licenses/LICENSE", (name + " license text").encode())
        for member in native_files:
            archive.writestr(member, b"ELF fixture")
        for member in data_files:
            archive.writestr(member, b"Mozilla CA bundle fixture")
    return {
        "name": name,
        "version": version,
        "filename": filename,
        "size_bytes": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "native_extensions": list(native_files),
    }


def test_collect_android_license_bundle_end_to_end_and_replaces_manifest_atomically(tmp_path, monkeypatch):
    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    records = []
    records.append(_write_test_wheel(wheelhouse, "bcrypt", "5.1.0", "License", "Apache-2.0",
                                     native_files=("bcrypt/_bcrypt.abi3.so",)))
    records.append(_write_test_wheel(wheelhouse, "brotli", "1.2.1", "License", "MIT",
                                     native_files=("_brotli.cpython-315-aarch64-linux-android.so",)))
    records.append(_write_test_wheel(wheelhouse, "certifi", "2026.10.19", "License", "MPL-2.0",
                                     data_files=("certifi/cacert.pem",)))
    records.append(_write_test_wheel(wheelhouse, "cffi", "2.1.1", "License-Expression", "MIT-0",
                                     requirements=('pycparser>=2.22; implementation_name != "PyPy"',),
                                     native_files=("_cffi_backend.so",)))
    records.append(_write_test_wheel(wheelhouse, "pycparser", "3.12", "License-Expression", "BSD-3-Clause"))
    records.append(_write_test_wheel(wheelhouse, "curl_cffi", "0.17.1", "License-Expression", "MIT",
                                     requirements=("cffi>=2.1.1", "certifi>=2026.10.19"),
                                     native_files=("curl_cffi/_wrapper.abi3.so", "curl_cffi.libs/libc++_shared-test.so")))
    records.append(_write_test_wheel(wheelhouse, "MarkupSafe", "3.0.4", "License-Expression", "BSD-3-Clause",
                                     native_files=("markupsafe/_speedups.so",)))
    records.append(_write_test_wheel(wheelhouse, "PyYAML", "6.0.4", "License", "MIT",
                                     native_files=("yaml/_yaml.so",)))

    manifest = {
        "schema_version": 1,
        "source_commit": "a" * 40,
        "target": {
            "platform": "android",
            "android_abi": "arm64-v8a",
            "runtime_minimum_api": 24,
            "wheel_build_api": 24,
            "python_minor": "3.15",
            "cpython_version": "3.15.3",
        },
        "runtime": {"version": "3.15.3", "archive_sha256": "b" * 64},
        "toolchain": {"ndk_revision": "30.0.16248370"},
        "wheels": records,
    }
    manifest_path = wheelhouse / "wheelhouse-manifest.json"
    original_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode()
    manifest_path.write_bytes(original_bytes)

    libffi = _write_tar(tmp_path / "libffi.tar.gz", {
        "libffi-3.4.4/LICENSE": b"MIT License\nPermission is hereby granted.",
        "libffi-3.4.4/LICENSE-BUILDTOOLS": b"GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991",
    })
    libyaml = _write_tar(tmp_path / "libyaml.tar.gz", {
        "libyaml-0.2.6/License": b"MIT License\nPermission is hereby granted.",
    })
    crate_bytes = b"demo-crate-1.0.0 registry archive"
    crate_sha = hashlib.sha256(crate_bytes).hexdigest()
    cargo_home = tmp_path / "cargo"
    cache = cargo_home / "registry/cache/index.crates.io-123"
    source_root = cargo_home / "registry/src/index.crates.io-123/demo-crate-1.0.0"
    cache.mkdir(parents=True)
    source_root.mkdir(parents=True)
    (cache / "demo-crate-1.0.0.crate").write_bytes(crate_bytes)
    (source_root / "Cargo.toml").write_text('[package]\nname="demo-crate"\nversion="1.0.0"\nlicense="MIT OR Apache-2.0"\n')
    (source_root / "LICENSE").write_text("MIT OR Apache-2.0 license fixture")
    cargo_lock = (
        '[[package]]\nname = "bcrypt-rust"\nversion = "0.1.0"\n\n'
        '[[package]]\nname = "demo-crate"\nversion = "1.0.0"\n'
        'source = "' + bundle._CARGO_REGISTRY_SOURCE + '"\nchecksum = "' + crate_sha + '"\n'
    )
    bcrypt = _write_tar(tmp_path / "bcrypt.tar.gz", {
        "bcrypt-5.1.0/src/_bcrypt/Cargo.lock": cargo_lock.encode(),
        "bcrypt-5.1.0/src/_bcrypt/Cargo.toml": b'[package]\nname="bcrypt-rust"\nversion="0.1.0"\n',
    })
    pycparser = _write_tar(tmp_path / "pycparser.tar.gz", {
        "pycparser-3.12/PKG-INFO": b"Metadata-Version: 2.1\nName: pycparser\nVersion: 3.12\nLicense: BSD-3-Clause\n",
        "pycparser.egg-info/PKG-INFO": b"Metadata-Version: 2.1\nName: unrelated\nVersion: 0\nLicense: NOASSERTION\n",
        "pycparser-3.12/LICENSE": b"BSD 3-Clause License\nRedistribution and use in source and binary forms...",
    })
    curl_asset = _write_tar(tmp_path / "curl-impersonate.tar.gz", {
        "licenses/" + item["member"]: ("license for " + item["name"]).encode()
        for item in bundle.CURL_COMPONENTS
    })

    monkeypatch.setattr(bundle, "LIBFFI_SHA256", hashlib.sha256(libffi.read_bytes()).hexdigest())
    monkeypatch.setattr(bundle, "LIBYAML_SHA256", hashlib.sha256(libyaml.read_bytes()).hexdigest())
    monkeypatch.setattr(bundle, "BCRYPT_SHA256", hashlib.sha256(bcrypt.read_bytes()).hexdigest())
    monkeypatch.setattr(bundle, "PYCPARSER_SHA256", hashlib.sha256(pycparser.read_bytes()).hexdigest())
    monkeypatch.setattr(bundle, "CURL_IMPERSONATE_ASSET_SHA256", hashlib.sha256(curl_asset.read_bytes()).hexdigest())

    def fake_download(url, expected_sha256, destination):
        destination.write_bytes(curl_asset.read_bytes())
        assert destination.is_file() and destination.stat().st_size == curl_asset.stat().st_size
        assert hashlib.sha256(destination.read_bytes()).hexdigest() == expected_sha256
        return destination

    def fake_cargo_metadata(manifest_path, cargo_home_path):
        root_id = "path+file:///tmp/bcrypt#bcrypt-rust@0.1.0"
        dep_id = "registry+https://github.com/rust-lang/crates.io-index#demo-crate@1.0.0"
        return {
            "resolve": {
                "root": root_id,
                "nodes": [{"id": root_id}, {"id": dep_id}],
            },
            "packages": [
                {
                    "id": root_id,
                    "name": "bcrypt-rust",
                    "version": "0.1.0",
                    "source": None,
                    "license": None,
                    "manifest_path": str(manifest_path),
                },
                {
                    "id": dep_id,
                    "name": "demo-crate",
                    "version": "1.0.0",
                    "source": bundle._CARGO_REGISTRY_SOURCE,
                    "license": "MIT OR Apache-2.0",
                    "license_file": None,
                    "manifest_path": str(source_root / "Cargo.toml"),
                },
            ],
        }

    monkeypatch.setattr(bundle, "download_verified_source", fake_download)
    monkeypatch.setattr(bundle, "_run_cargo_metadata", fake_cargo_metadata)

    result = bundle.collect_android_license_bundle(
        wheelhouse,
        libffi_source_archive=libffi,
        libyaml_source_archive=libyaml,
        bcrypt_source_archive=bcrypt,
        pycparser_source_archive=pycparser,
        cargo_home=cargo_home,
    )
    assert result.is_file() and result.stat().st_size > 0
    updated = json.loads(manifest_path.read_text())
    license_manifest = json.loads(result.read_text())
    assert updated["schema_version"] == 2
    assert updated["license_bundle"]["base_manifest_sha256"] == hashlib.sha256(original_bytes).hexdigest()
    assert updated["dependency_closure"]["complete"] is True
    assert updated["dependency_closure"]["unbundled_dependencies"] == []
    assert len(license_manifest["packages"]) == 8
    brotli_source = next(item for item in license_manifest["source_artifacts"] if item["name"] == "brotli")
    assert brotli_source == {
        "name": "brotli", "version": "1.2.1",
        "url": bundle.BROTLI_SOURCE_URL, "sha256": bundle.BROTLI_SHA256,
    }
    assert [item["name"] for item in license_manifest["unbundled_dependencies"]] == []
    pycparser = next(item for item in license_manifest["packages"] if item["normalized_name"] == "pycparser")
    assert pycparser["version"] == "3.12"
    assert pycparser["license_expression"] == "BSD-3-Clause"
    certifi = next(item for item in license_manifest["packages"] if item["normalized_name"] == "certifi")
    assert certifi["data_files"][0]["path_in_wheel"] == "certifi/cacert.pem"
    assert certifi["components"][0]["name"] == "Mozilla NSS CA certificate bundle"
    assert any(item["name"] == "demo-crate" for item in next(
        item for item in license_manifest["packages"] if item["normalized_name"] == "bcrypt"
    )["components"])
    for record in license_manifest["external_license_files"]:
        path = wheelhouse / record["path"]
        assert path.is_file() and path.stat().st_size == record["size_bytes"] > 0
        assert hashlib.sha256(path.read_bytes()).hexdigest() == record["sha256"]
    notices = wheelhouse / "THIRD_PARTY_NOTICES.txt"
    assert notices.is_file() and notices.stat().st_size > 0
    notice_text = notices.read_text()
    assert "Mozilla NSS CA certificate bundle" in notice_text
    assert "licenses/bcrypt-crates/demo-crate-1.0.0/LICENSE" in notice_text
    assert "licenses/cffi/libffi-3.4.4/LICENSE" in notice_text
    assert certifi["license_files"][0]["path_in_wheel"] in notice_text
