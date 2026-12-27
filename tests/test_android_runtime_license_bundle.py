from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path

import pytest

from tools.android_build.collect_android_runtime_license_bundle import (
    RuntimeLicenseBundleError,
    collect_android_runtime_license_bundle,
)


ROOT = Path(__file__).resolve().parents[1]
LOCKS = (
    ("toolchains/android-arm64-cpython-3.14.json", "3.14.11"),
    ("toolchains/android-arm64-cpython-3.15.json", "3.15.3"),
)


@pytest.mark.parametrize(("lock_path", "version"), LOCKS)
def test_collects_pinned_runtime_license_bundle(tmp_path, lock_path, version):
    output = tmp_path / ("runtime-licenses-" + version)
    result = collect_android_runtime_license_bundle(
        lock_path=ROOT / lock_path,
        output_dir=output,
        source_commit="a" * 40,
    )

    assert result == output / "runtime-license-manifest.json"
    assert result.is_file() and result.stat().st_size > 0
    manifest = json.loads(result.read_text(encoding="utf-8"))
    assert manifest["runtime"]["version"] == version
    assert manifest["source_commit"] == "a" * 40
    assert len(manifest["license_files"]) == 12
    assert manifest["license_bundle"]["file_count"] == 12
    assert manifest["license_bundle"]["total_size_bytes"] > 0
    assert manifest["build_toolchain"]["redistributed_with_runtime"] is False

    component_names = {item["name"] for item in manifest["components"]}
    assert {
        "CPython",
        "Expat",
        "libmpdec",
        "CPython Zstandard bindings (based on pyzstd)",
        "bzip2",
        "libffi",
        "OpenSSL",
        "SQLite",
        "XZ/liblzma",
        "Zstandard",
    } <= component_names
    components = {item["name"]: item for item in manifest["components"]}
    assert components["Expat"]["version"] == "2.11.0"
    assert components["libmpdec"]["version"] == "2.5.1"

    for record in manifest["license_files"]:
        path = output / record["path"]
        assert path.is_file()
        assert path.stat().st_size == record["size_bytes"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == record["sha256"]

    notices = (output / "THIRD_PARTY_NOTICES.txt").read_text(encoding="utf-8")
    assert "PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2" in notices
    assert "GNU GENERAL PUBLIC LICENSE" in notices
    assert "SQLite Is Public Domain" in notices
    assert "BSD License" in notices


def test_rejects_modified_upstream_license_text_without_leaving_partial_output(tmp_path):
    source_root = ROOT / "tools/android_build/licenses/cpython_runtime"
    copied_source = tmp_path / "tampered-sources"
    shutil.copytree(source_root, copied_source)
    target = copied_source / "bzip2-1.0.8-LICENSE"
    target.write_text(target.read_text(encoding="utf-8") + "\nmodified\n", encoding="utf-8")
    output = tmp_path / "must-not-exist"

    with pytest.raises(RuntimeLicenseBundleError, match="Git blob SHA-1 mismatch"):
        collect_android_runtime_license_bundle(
            lock_path=ROOT / LOCKS[0][0],
            output_dir=output,
            source_commit="b" * 40,
            license_source_root=copied_source,
        )

    assert not output.exists()


def test_rejects_runtime_lock_with_unreviewed_archive_identity(tmp_path):
    lock = json.loads((ROOT / LOCKS[0][0]).read_text(encoding="utf-8"))
    lock["cpython"]["sha256"] = "0" * 64
    lock_path = tmp_path / "unreviewed-runtime.json"
    lock_path.write_text(json.dumps(lock), encoding="utf-8")

    with pytest.raises(RuntimeLicenseBundleError, match="runtime archive identity"):
        collect_android_runtime_license_bundle(
            lock_path=lock_path,
            output_dir=tmp_path / "must-not-exist",
            source_commit="c" * 40,
        )
