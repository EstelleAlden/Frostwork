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
    test_inventory = manifest["cpython_test_suite_inventory"]
    assert test_inventory["source"]["path"] == "Lib/test"
    assert test_inventory["source"]["file_count"] == (1810 if version == "3.14.11" else 1989)
    assert test_inventory["source"]["tree_sha"] == (
        "28de0e370c679378fe11ef1de8aecc6df1329e99"
        if version == "3.14.11"
        else "3c3c05ec04b647b404a16fc93ec6ab8bd2e1e2d3"
    )
    assert test_inventory["install_evidence"]["configure_args_disable_test_modules"] is False
    assert test_inventory["install_evidence"]["make_install_test_subdirectories"] is True
    assert test_inventory["archive_probe_status"] == "verified-by-required-android-testbed-probe"
    assert test_inventory["archive_probe_evidence"]["required_marker"] == "FROSTWORK_ANDROID_TEST_SUITE="
    assert test_inventory["archive_probe_evidence"]["runner_enforces_marker"] is True
    assets = {item["name"]: item for item in test_inventory["known_third_party_assets"]}
    assert assets["W3C C14N 2.0 test suite"]["license_expression"] == "LicenseRef-W3C-2008-Test-Suite"
    assert assets["Twisted epoll test"]["license_expression"] == "MIT"
    assert assets["Sam Rushing asyncore/asynchat test helpers"]["license_expression"] == "LicenseRef-Sam-Rushing-Permission"
    ibm_decimal = assets["IBM General Decimal Arithmetic test cases"]
    assert ibm_decimal["license_expression"] == "ICU"
    assert ibm_decimal["license_file_id"] == "ibm-decimal-icu-license"
    assert ibm_decimal["license_source"]["url"] == "https://speleotrove.com/decimal/ICU-license.html"
    assert ibm_decimal["redistribution_status"].startswith("Official General Decimal Arithmetic site explicitly covers")
    tomli_asset = assets["Tomli TOML test suite and fixtures"]
    assert tomli_asset["redistribution_status"] == "MIT license text bundled and source-pinned"
    assert tomli_asset["license_expression"] == "MIT"
    assert tomli_asset["license_file_id"] == "tomli-license"
    assert tomli_asset["license_source"]["repository"] == "hukkin/tomli"
    assert tomli_asset["license_source"]["ref"] == "79ecd4354969e15536dff05c97ec39c03ef09193"
    assert tomli_asset["license_source"]["git_blob_sha1"] == "e859590f886cd78344206af1a8ccb3080d4385e0"
    inventory = manifest["cpython_doc_license_inventory"]
    assert inventory["section_count"] == (23 if version == "3.14.11" else 25)
    assert len(inventory["sections"]) == inventory["section_count"]
    assert inventory["source"]["path"] == "Doc/license.rst"
    assert inventory["source"]["git_blob_sha1"] == (
        "56073c9118f672e29917f0eaea7073edf253d884"
        if version == "3.14.11"
        else "851911cbda8840effff81799f242c3f7127b54f0"
    )
    assert all(
        item["reconciliation_status"]
        == "documentation_notice_preserved; runtime inclusion and per-component license reconciliation pending"
        for item in inventory["sections"]
    )
    section_names = {item["heading"] for item in inventory["sections"]}
    if version == "3.15.3":
        assert {"Profiling module", "Pixi packages"} <= section_names
    else:
        assert not {"Profiling module", "Pixi packages"} & section_names
    assert "does not establish complete runtime provenance" in inventory["coverage_note"]
    assert len(manifest["license_files"]) == 21
    assert manifest["license_bundle"]["file_count"] == len(manifest["license_files"])
    assert manifest["license_bundle"]["total_size_bytes"] > 0
    assert manifest["official_runtime_build_toolchain"]["ndk_release"] == "r27d"
    assert manifest["official_runtime_build_toolchain"]["ndk_revision"] == "27.3.13750724"
    assert manifest["frostwork_wheel_build_toolchain"]["ndk_release"] == "r30"
    assert manifest["frostwork_wheel_build_toolchain"]["ndk_revision"] == "30.0.16248370"
    assert all(item["redistributed_with_runtime"] is False for item in manifest["dependency_build_toolchains"])
    dependencies = {item["name"]: item for item in manifest["android_build_recipe"]["dependencies"]}
    expected_dependency_ndks = {
        "bzip2": ("r27c", "27.2.12479018"),
        "libffi": ("r27b", "27.1.12297006"),
        "OpenSSL": ("r27c", "27.2.12479018"),
        "SQLite": ("r27c", "27.2.12479018"),
        "XZ/liblzma": ("r27b", "27.1.12297006"),
        "Zstandard": ("r27c", "27.2.12479018"),
    }
    assert {
        name: (item["build_ndk_release"], item["build_ndk_revision"])
        for name, item in dependencies.items()
    } == expected_dependency_ndks
    assert dependencies["OpenSSL"]["build_environment_script"]["blob_sha1"] == "eccdc1ae2a092ca6f542b9324908c95ab9116cbb"
    assert dependencies["libffi"]["build_environment_script"]["blob_sha1"] == "94712602a236cd3ff37bcebb8efa21965b554f77"

    component_names = {item["name"] for item in manifest["components"]}
    assert {
        "CPython",
        "Expat",
        "libmpdec",
        "CPython Zstandard bindings (based on pyzstd)",
        "HACL* cryptographic implementations",
        "HACL* Karamel support headers",
        "BLAKE2 reference implementation",
        "BeeWare CPython Android dependency patches",
        "bzip2",
        "libffi",
        "OpenSSL",
        "SQLite",
        "XZ/liblzma",
        "Zstandard",
    } <= component_names
    components = {item["name"]: item for item in manifest["components"]}
    compiler_rt = manifest["toolchain_components"]
    assert len(compiler_rt) == 1
    assert compiler_rt[0]["name"] == "LLVM compiler-rt runtime builtins"
    assert compiler_rt[0]["version"] == "Clang 18.0.4 / clang-r522817d"
    assert compiler_rt[0]["license_expression"] == "NCSA OR MIT"
    assert compiler_rt[0]["selected_license_expression"] == "MIT"
    assert "explicitly offers" in compiler_rt[0]["license_selection_basis"]
    assert compiler_rt[0]["attribution_file_ids"] == ["llvm-compiler-rt-credits"]
    assert compiler_rt[0]["redistribution_status"] == "unconfirmed"
    assert "not confirmed" in compiler_rt[0]["linkage_status"]
    assert any(
        "absolute /usr/local/lib RUNPATH" in item
        and "sqlite-3.53.4-0" in item
        and "search_path_review_status" in item
        for item in manifest["audit_followups"]
    )
    compiler_rt_license = next(
        item for item in manifest["license_files"] if item["id"] == "llvm-compiler-rt-license"
    )
    assert compiler_rt_license["source"]["repository"] == "llvm/llvm-project"
    assert compiler_rt_license["source"]["ref"] == "3c92011b600bdf70424e2547594dd461fe411a41"
    assert compiler_rt_license["source"]["git_blob_sha1"] == "5a79a1b9d5cb0af9a779751f07033e44ca3b14d8"
    compiler_rt_credits = next(
        item for item in manifest["license_files"] if item["id"] == "llvm-compiler-rt-credits"
    )
    assert compiler_rt_credits["role"] == "attribution"
    assert compiler_rt_credits["source"]["repository"] == "llvm/llvm-project"
    assert compiler_rt_credits["source"]["ref"] == "3c92011b600bdf70424e2547594dd461fe411a41"
    assert compiler_rt_credits["source"]["path"] == "compiler-rt/CREDITS.TXT"
    assert compiler_rt_credits["source"]["git_blob_sha1"] == "6964eba020b8aa7a08629b249e3b9aea3ce3e448"
    assert components["Expat"]["version"] == "2.11.0"
    assert components["libmpdec"]["version"] == "2.5.1"
    assert components["HACL* cryptographic implementations"]["version"] == "8ba599b2f6c9701b3dc961db895b0856a2210f76"
    assert components["HACL* Karamel support headers"]["license_expression"] == "Apache-2.0 OR MIT"
    assert components["HACL* Karamel support headers"]["selected_license_expression"] == "MIT"
    assert components["BLAKE2 reference implementation"]["license_expression"] == "CC0-1.0"
    assert components["BeeWare CPython Android dependency patches"]["license_expression"] == "MIT"
    assert any(
        item["name"] == "libffi build tools"
        and item["license_expression"] == "GPL-2.0-only"
        and item["redistributed_in_runtime"] is False
        for item in manifest["build_only_components"]
    )
    assert all(
        item["asset_digest_status"] != "verified-by-upstream-release-metadata"
        for item in manifest["android_build_recipe"]["dependencies"]
    )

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
    assert "CC0 1.0 Universal" in notices
    assert "HACL* Contributors" in notices
    assert "LLVM compiler-rt runtime builtins" in notices
    assert "LLVM Exceptions" in notices
    assert "W3C C14N 2.0 test suite [license-and-attribution]" in notices
    assert "Copyright © 2013 W3C" in notices
    assert "https://www.w3.org/Consortium/Legal/2008/04-testsuite-copyright.html" in notices
    assert "University of Illinois/NCSA\nOpen Source License" in notices
    assert "LLVM/CompilerRT\nproject." in notices
    assert "N: Howard Hinnant" in notices
    assert "Tomli test suite and fixtures [license]" in notices
    assert "Copyright (c) 2021 Taneli Hukkinen" in notices
    assert "IBM General Decimal Arithmetic test cases [license]" in notices
    assert "Copyright (c) 1995-2005 International Business Machines Corporation and others" in notices

    ibm_decimal_license = next(
        item for item in manifest["license_files"] if item["id"] == "ibm-decimal-icu-license"
    )
    assert ibm_decimal_license["role"] == "license"
    assert ibm_decimal_license["component"] == "IBM General Decimal Arithmetic test cases"
    assert ibm_decimal_license["path"] == "licenses/cpython/test/ICU-LICENSE"
    assert ibm_decimal_license["size_bytes"] == 1781
    assert ibm_decimal_license["sha256"] == "d9a244a1c140366a2a7a223005949635eac799fe6ddc32e36c0313164a6076fa"
    assert ibm_decimal_license["license_text_git_blob_sha1"] is None
    assert ibm_decimal_license["source"]["url"] == "https://speleotrove.com/decimal/ICU-license.html"
    assert ibm_decimal_license["source"]["sha256"] == ibm_decimal_license["sha256"]

    tomli_license = next(item for item in manifest["license_files"] if item["id"] == "tomli-license")
    assert tomli_license["role"] == "license"
    assert tomli_license["component"] == "Tomli test suite and fixtures"
    assert tomli_license["path"] == "licenses/cpython/test/Tomli-LICENSE"
    assert tomli_license["size_bytes"] == 1072
    assert tomli_license["sha256"] == "b80816b0d530b8accb4c2211783790984a6e3b61922c2b5ee92f3372ab2742fe"
    assert tomli_license["license_text_git_blob_sha1"] is None
    assert tomli_license["source"]["repository"] == "hukkin/tomli"
    assert tomli_license["source"]["ref"] == "79ecd4354969e15536dff05c97ec39c03ef09193"
    assert tomli_license["source"]["path"] == "LICENSE"
    assert tomli_license["source"]["git_blob_sha1"] == "e859590f886cd78344206af1a8ccb3080d4385e0"

    hacl_license = next(item for item in manifest["license_files"] if item["id"] == "hacl-mit-license")
    assert hacl_license["source"]["repository"] == "hacl-star/hacl-star"
    assert hacl_license["source"]["path"] == "dist/LICENSE.txt"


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



def test_rejects_modified_official_icu_license_text_without_leaving_partial_output(tmp_path):
    source_root = ROOT / "tools/android_build/licenses/cpython_runtime"
    copied_source = tmp_path / "tampered-icu-sources"
    shutil.copytree(source_root, copied_source)
    target = copied_source / "ICU-LICENSE"
    target.write_text(target.read_text(encoding="utf-8") + "\nmodified\n", encoding="utf-8")
    output = tmp_path / "must-not-exist-icu"

    with pytest.raises(RuntimeLicenseBundleError, match="upstream source SHA-256 mismatch"):
        collect_android_runtime_license_bundle(
            lock_path=ROOT / LOCKS[0][0],
            output_dir=output,
            source_commit="d" * 40,
            license_source_root=copied_source,
        )

    assert not output.exists()
