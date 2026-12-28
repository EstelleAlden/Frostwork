"""Collect fail-closed license notices for official CPython Android runtimes."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any

from tools.android_build.verify_runtime import load_lock


class RuntimeLicenseBundleError(RuntimeError):
    """Raised when a pinned Android CPython runtime license bundle is invalid."""


SOURCE_ROOT = Path(__file__).resolve().parent / "licenses" / "cpython_runtime"
_SOURCE_COMMIT = re.compile(r"^[0-9a-f]{40}$")

RUNTIME_POLICIES: dict[str, dict[str, Any]] = {
    "3.14.11": {
        "archive": "python-3.14.11-aarch64-linux-android.tar.gz",
        "sha256": "7d4ee7897a964d7045a4f0938d19491583a5e747165d69ad25dfa038189e8ab4",
        "cpython_ref": "v3.14.11",
        "official_runtime_ndk_release": "r27d",
        "official_runtime_ndk_revision": "27.3.13750724",
        "android_build_script": "Android/android.py",
        "android_build_script_blob_sha1": "6808fe14aaa4c3bdca2476f2d431691fbb5296d9",
        "doc_license_source": "CPython-3.14.11-Doc-license.rst",
        "doc_license_blob_sha1": "56073c9118f672e29917f0eaea7073edf253d884",
        "doc_license_section_count": 23,
        "test_suite_tree_sha": "28de0e370c679378fe11ef1de8aecc6df1329e99",
        "test_suite_file_count": 1810,
        "test_suite_makefile_blob_sha1": "8577c9fd96c828035c84d2c358be791866525030",
        "test_suite_init_blob_sha1": "b93054b3ecf3a5af96f4772e7208e7a18b5dd4a4",
        "w3c_c14n_notice_blob_sha1": "45e75b9bd98eb51ed6864d817bd00f5c0aff65fd",
        "blake2_notice_source": "CPython-3.14.11-BLAKE2-CC0-NOTICE.txt",
        "blake2_notice_blob_sha1": "957fa73f686180b287050f0f7e95b34ac4c81cbf",
        "blake2_notice_license_header_blob_sha1": "d5231ea8db2ba5b7b1f833e32bb292b8b85e2705",
    },
    "3.15.3": {
        "archive": "python-3.15.3-aarch64-linux-android.tar.gz",
        "sha256": "d15c5fd798d5e159754a75ac7a20af3915a6204f2afa49fbc82b49eb367dbdeb",
        "cpython_ref": "v3.15.3",
        "official_runtime_ndk_release": "r27d",
        "official_runtime_ndk_revision": "27.3.13750724",
        "android_build_script": "Platforms/Android/__main__.py",
        "android_build_script_blob_sha1": "ee19f53e8971b9575903a1bd9798399ee1c63cc6",
        "doc_license_source": "CPython-3.15.3-Doc-license.rst",
        "doc_license_blob_sha1": "851911cbda8840effff81799f242c3f7127b54f0",
        "doc_license_section_count": 25,
        "test_suite_tree_sha": "3c3c05ec04b647b404a16fc93ec6ab8bd2e1e2d3",
        "test_suite_file_count": 1989,
        "test_suite_makefile_blob_sha1": "d3883e38a90c0d8d263225a3791fd6f55c727639",
        "test_suite_init_blob_sha1": "b93054b3ecf3a5af96f4772e7208e7a18b5dd4a4",
        "w3c_c14n_notice_blob_sha1": "45e75b9bd98eb51ed6864d817bd00f5c0aff65fd",
        "blake2_notice_source": "CPython-3.15.3-BLAKE2-CC0-NOTICE.txt",
        "blake2_notice_blob_sha1": "5ea64cb28885db9ff90430be2a2eb1c6e1669379",
        "blake2_notice_license_header_blob_sha1": "02477e8637811ab0ee1cc1e6a98f160f852b6d28",
    },
}

COMMON_LICENSE_FILES: tuple[dict[str, Any], ...] = (
    {
        "id": "cpython-license",
        "source_file": "CPython-LICENSE.txt",
        "bundle_path": "licenses/cpython/LICENSE.txt",
        "role": "license",
        "component": "CPython",
        "source": {
            "repository": "python/cpython",
            "ref": "v3.14.11",
            "path": "LICENSE",
            "url": "https://github.com/python/cpython/blob/v3.14.11/LICENSE",
            "git_blob_sha1": "20cf39097c68baa17cc566b64e76d34ebf034044",
        },
    },
    {
        "id": "expat-copying",
        "source_file": "CPython-Expat-COPYING",
        "bundle_path": "licenses/cpython/Expat-COPYING",
        "role": "license",
        "component": "Expat",
        "source": {
            "repository": "python/cpython",
            "ref": "v3.14.11",
            "path": "Modules/expat/COPYING",
            "url": "https://github.com/python/cpython/blob/v3.14.11/Modules/expat/COPYING",
            "git_blob_sha1": "c6d184a8aae845ce7bf4d195b214d8244d457f8f",
        },
    },
    {
        "id": "hacl-mit-license",
        "source_file": "HACL-star-MIT-LICENSE.txt",
        "bundle_path": "licenses/cpython/HACL-star-MIT-LICENSE.txt",
        "role": "license",
        "component": "HACL* cryptographic implementations",
        "source": {
            "repository": "hacl-star/hacl-star",
            "ref": "8ba599b2f6c9701b3dc961db895b0856a2210f76",
            "path": "dist/LICENSE.txt",
            "url": "https://github.com/hacl-star/hacl-star/blob/8ba599b2f6c9701b3dc961db895b0856a2210f76/dist/LICENSE.txt",
            "git_blob_sha1": "ffdc21a61431e8c4de5bdd83f63fc91bbf3331c3",
            "upstream_source_path": "dist/gcc-compatible/Hacl_Hash_SHA2.c",
            "upstream_source_git_blob_sha1": "7427e7e42831714f5207829fae206b2f5e8ff9e7",
            "vendored_source": {
                "repository": "python/cpython",
                "path": "Modules/_hacl/Hacl_Hash_SHA2.c",
                "git_blob_sha1": "d2ee0c9ef5172104df324002881df9da700619bd",
            },
            "refresh_script": {
                "repository": "python/cpython",
                "path": "Modules/_hacl/refresh.sh",
                "git_blob_sha1": "72ceb27b7f70e8ecb119e9c1e99a56436ded766a",
            },
        },
    },
    {
        "id": "hacl-apache-license",
        "source_file": "HACL-star-APACHE-2.0-LICENSE.txt",
        "bundle_path": "licenses/cpython/HACL-star-APACHE-2.0-LICENSE.txt",
        "role": "license",
        "component": "HACL* Karamel support headers",
        "source": {
            "repository": "hacl-star/hacl-star",
            "ref": "8ba599b2f6c9701b3dc961db895b0856a2210f76",
            "path": "LICENSE",
            "url": "https://github.com/hacl-star/hacl-star/blob/8ba599b2f6c9701b3dc961db895b0856a2210f76/LICENSE",
            "git_blob_sha1": "9c8f3ea0871e0bfe81da0fa6e7c1d7d156dc380e",
        },
    },
    {
        "id": "cc0-license",
        "source_file": "CC0-1.0-LICENSE.txt",
        "bundle_path": "licenses/cpython/CC0-1.0-LICENSE.txt",
        "role": "license",
        "component": "CC0 1.0 Universal",
        "source": {
            "repository": "spdx/license-list-data",
            "ref": "8ef412df51e71cd92dafdf837676973375627222",
            "path": "text/CC0-1.0.txt",
            "url": "https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt",
            "mirror_url": "https://github.com/spdx/license-list-data/blob/8ef412df51e71cd92dafdf837676973375627222/text/CC0-1.0.txt",
            "git_blob_sha1": "0e259d42c996742e9e3cba14c677129b2c1b6311",
        },
    },
    {
        "id": "bzip2-license",
        "source_file": "bzip2-1.0.8-LICENSE",
        "bundle_path": "licenses/runtime-dependencies/bzip2-1.0.8/LICENSE",
        "role": "license",
        "component": "bzip2",
        "source": {
            "repository": "libarchive/bzip2",
            "ref": "bzip2-1.0.8",
            "path": "LICENSE",
            "url": "https://github.com/libarchive/bzip2/blob/bzip2-1.0.8/LICENSE",
            "git_blob_sha1": "81a37eab7a5be1a34456f38adb74928cc9073e9b",
        },
    },
    {
        "id": "libffi-license",
        "source_file": "libffi-3.4.4-LICENSE",
        "bundle_path": "licenses/runtime-dependencies/libffi-3.4.4/LICENSE",
        "role": "license",
        "component": "libffi",
        "source": {
            "repository": "libffi/libffi",
            "ref": "v3.4.4",
            "path": "LICENSE",
            "url": "https://github.com/libffi/libffi/blob/v3.4.4/LICENSE",
            "git_blob_sha1": "75d1bce11f9118ccfd96b24a2e49af078da1b469",
        },
    },
    {
        "id": "openssl-license",
        "source_file": "OpenSSL-3.5.10-LICENSE.txt",
        "bundle_path": "licenses/runtime-dependencies/openssl-3.5.10/LICENSE.txt",
        "role": "license",
        "component": "OpenSSL",
        "source": {
            "repository": "openssl/openssl",
            "ref": "openssl-3.5.10",
            "path": "LICENSE.txt",
            "url": "https://github.com/openssl/openssl/blob/openssl-3.5.10/LICENSE.txt",
            "git_blob_sha1": "49cc83d2ee29d13453188217f0e4edd70c7f842f",
        },
    },
    {
        "id": "openssl-acknowledgements",
        "source_file": "OpenSSL-3.5.10-ACKNOWLEDGEMENTS.md",
        "bundle_path": "licenses/runtime-dependencies/openssl-3.5.10/ACKNOWLEDGEMENTS.md",
        "role": "attribution",
        "component": "OpenSSL",
        "source": {
            "repository": "openssl/openssl",
            "ref": "openssl-3.5.10",
            "path": "ACKNOWLEDGEMENTS.md",
            "url": "https://github.com/openssl/openssl/blob/openssl-3.5.10/ACKNOWLEDGEMENTS.md",
            "git_blob_sha1": "10178d7caeed850b227e565a1eb78629c00cfbf6",
        },
    },
    {
        "id": "sqlite-license",
        "source_file": "SQLite-3.53.4-LICENSE.md",
        "bundle_path": "licenses/runtime-dependencies/sqlite-3.53.4/LICENSE.md",
        "role": "license",
        "component": "SQLite",
        "source": {
            "repository": "sqlite/sqlite",
            "ref": "version-3.53.4",
            "path": "LICENSE.md",
            "url": "https://github.com/sqlite/sqlite/blob/version-3.53.4/LICENSE.md",
            "git_blob_sha1": "5f59bb8fefd54767e2eb08a17d0dc19007958d90",
        },
    },
    {
        "id": "xz-copying",
        "source_file": "XZ-5.4.6-COPYING",
        "bundle_path": "licenses/runtime-dependencies/xz-5.4.6/COPYING",
        "role": "license",
        "component": "XZ/liblzma",
        "source": {
            "repository": "tukaani-project/xz",
            "ref": "v5.4.6",
            "path": "COPYING",
            "url": "https://github.com/tukaani-project/xz/blob/v5.4.6/COPYING",
            "git_blob_sha1": "4990c5f5229787dd726d29b45a886a2e859739ae",
        },
    },
    {
        "id": "zstd-license",
        "source_file": "zstd-1.6.0-LICENSE",
        "bundle_path": "licenses/runtime-dependencies/zstd-1.6.0/LICENSE",
        "role": "license",
        "component": "Zstandard",
        "source": {
            "repository": "meta/zstd",
            "ref": "v1.6.0",
            "path": "LICENSE",
            "url": "https://github.com/meta/zstd/blob/v1.6.0/LICENSE",
            "git_blob_sha1": "75800288cc243f164b9d130f125e2ffae28f8e39",
        },
    },
    {
        "id": "libffi-buildtools-license",
        "source_file": "libffi-3.4.4-LICENSE-BUILDTOOLS",
        "bundle_path": "licenses/build-only/libffi-3.4.4/LICENSE-BUILDTOOLS",
        "role": "build-only-license",
        "component": "libffi build tools",
        "source": {
            "repository": "libffi/libffi",
            "ref": "v3.4.4",
            "path": "LICENSE-BUILDTOOLS",
            "url": "https://github.com/libffi/libffi/blob/v3.4.4/LICENSE-BUILDTOOLS",
            "git_blob_sha1": "d1d626e00859030061ed7b071e84f8f893d84d93",
        },
    },
    {
        "id": "beeware-build-license",
        "source_file": "BeeWare-android-source-deps-LICENSE",
        "bundle_path": "licenses/runtime-dependencies/cpython-android-source-deps/LICENSE",
        "role": "license",
        "component": "BeeWare CPython Android dependency build patches",
        "source": {
            "repository": "beeware/cpython-android-source-deps",
            "ref": "bzip2-1.0.8-3",
            "path": "LICENSE",
            "url": "https://github.com/beeware/cpython-android-source-deps/blob/bzip2-1.0.8-3/LICENSE",
            "verified_on_release_tags": ["bzip2-1.0.8-3", "libffi-3.4.4-3", "openssl-3.5.10-0", "sqlite-3.53.4-0", "xz-5.4.6-1", "zstd-1.6.0-0"],
            "git_blob_sha1": "d9c1d1332ec99b74898e035c9efe57f11e7b7167",
        },
    },
    {
        "id": "tomli-license",
        "source_file": "Tomli-LICENSE",
        "bundle_path": "licenses/cpython/test/Tomli-LICENSE",
        "role": "license",
        "component": "Tomli test suite and fixtures",
        "source": {
            "repository": "hukkin/tomli",
            "ref": "79ecd4354969e15536dff05c97ec39c03ef09193",
            "path": "LICENSE",
            "url": "https://github.com/hukkin/tomli/blob/79ecd4354969e15536dff05c97ec39c03ef09193/LICENSE",
            "git_blob_sha1": "e859590f886cd78344206af1a8ccb3080d4385e0",
        },
    },
    {
        "id": "ibm-decimal-icu-license",
        "source_file": "ICU-LICENSE",
        "bundle_path": "licenses/cpython/test/ICU-LICENSE",
        "role": "license",
        "component": "IBM General Decimal Arithmetic test cases",
        "source": {
            "repository": "speleotrove.com/decimal",
            "ref": "ICU License - ICU 1.8.1 and later",
            "path": "ICU-license.html",
            "url": "https://speleotrove.com/decimal/ICU-license.html",
            "sha256": "d9a244a1c140366a2a7a223005949635eac799fe6ddc32e36c0313164a6076fa",
        },
    },
)

ANDROID_SOURCE_DEPENDENCIES: tuple[dict[str, Any], ...] = (
    {
        "name": "bzip2",
        "version": "1.0.8",
        "build_release_tag": "bzip2-1.0.8-3",
        "asset": "bzip2-1.0.8-3-aarch64-linux-android.tar.gz",
        "asset_size_bytes": 197400,
        "asset_sha256": "2385f46e173d525f079946957c007000a8ad11d8496ba66bae99129183d74bd9",
        "build_ndk_release": "r27c",
        "build_ndk_revision": "27.2.12479018",
        "android_env_script_blob_sha1": "eccdc1ae2a092ca6f542b9324908c95ab9116cbb",
        "license_expression": "bzip2-1.0.6",
        "linkage_status": "static",
        "build_patches": ["symlink.patch"],
        "license_file_ids": ["bzip2-license"],
    },
    {
        "name": "libffi",
        "version": "3.4.4",
        "build_release_tag": "libffi-3.4.4-3",
        "asset": "libffi-3.4.4-3-aarch64-linux-android.tar.gz",
        "asset_size_bytes": 42455,
        "asset_sha256": None,
        "build_ndk_release": "r27b",
        "build_ndk_revision": "27.1.12297006",
        "android_env_script_blob_sha1": "94712602a236cd3ff37bcebb8efa21965b554f77",
        "license_expression": "MIT",
        "linkage_status": "static",
        "build_patches": ["long_double.patch", "open_temp_exec_file.patch"],
        "license_file_ids": ["libffi-license"],
    },
    {
        "name": "OpenSSL",
        "version": "3.5.10",
        "build_release_tag": "openssl-3.5.10-0",
        "asset": "openssl-3.5.10-0-aarch64-linux-android.tar.gz",
        "asset_size_bytes": 6347347,
        "asset_sha256": "f187d0a7830efac13f5d92db58604ccb29d2b51fb772497f18007bcc9b7c4bf9",
        "build_ndk_release": "r27c",
        "build_ndk_revision": "27.2.12479018",
        "android_env_script_blob_sha1": "eccdc1ae2a092ca6f542b9324908c95ab9116cbb",
        "license_expression": "Apache-2.0",
        "linkage_status": "shared",
        "build_patches": ["at_secure.patch", "configuration.patch", "soname-3.patch"],
        "license_file_ids": ["openssl-license", "openssl-acknowledgements"],
    },
    {
        "name": "SQLite",
        "version": "3.53.4",
        "build_release_tag": "sqlite-3.53.4-0",
        "asset": "sqlite-3.53.4-0-aarch64-linux-android.tar.gz",
        "asset_size_bytes": 1718864,
        "asset_sha256": "11dfa2e8360b3022fb5da98743273bee09559cb546bbd00398e1578fefb3b3db",
        "build_ndk_release": "r27c",
        "build_ndk_revision": "27.2.12479018",
        "android_env_script_blob_sha1": "eccdc1ae2a092ca6f542b9324908c95ab9116cbb",
        "license_expression": "LicenseRef-SQLite-Public-Domain",
        "linkage_status": "shared",
        "build_patches": ["soname.patch"],
        "license_file_ids": ["sqlite-license"],
    },
    {
        "name": "XZ/liblzma",
        "version": "5.4.6",
        "build_release_tag": "xz-5.4.6-1",
        "asset": "xz-5.4.6-1-aarch64-linux-android.tar.gz",
        "asset_size_bytes": 651211,
        "asset_sha256": None,
        "build_ndk_release": "r27b",
        "build_ndk_revision": "27.1.12297006",
        "android_env_script_blob_sha1": "94712602a236cd3ff37bcebb8efa21965b554f77",
        "license_expression": "LicenseRef-XZ-libLZMA-Public-Domain",
        "linkage_status": "static",
        "build_patches": [],
        "license_file_ids": ["xz-copying"],
        "scope_note": "The packaged CPython runtime links liblzma; XZ command-line tools and scripts are not copied into the runtime prefix.",
    },
    {
        "name": "Zstandard",
        "version": "1.6.0",
        "build_release_tag": "zstd-1.6.0-0",
        "asset": "zstd-1.6.0-0-aarch64-linux-android.tar.gz",
        "asset_size_bytes": 438227,
        "asset_sha256": "3b8544185a69174402881eea7d955ec2470ed26e94b39a26c1671bc7e9faec7d",
        "build_ndk_release": "r27c",
        "build_ndk_revision": "27.2.12479018",
        "android_env_script_blob_sha1": "eccdc1ae2a092ca6f542b9324908c95ab9116cbb",
        "license_expression": "BSD-3-Clause OR GPL-2.0-only",
        "selected_license_expression": "BSD-3-Clause",
        "linkage_status": "static",
        "build_patches": [],
        "license_file_ids": ["zstd-license"],
        "scope_note": "The BSD-3-Clause option is selected; the alternative GPL-2.0-only option is not used.",
    },
)

CPYTHON_INCORPORATED_COMPONENTS: tuple[dict[str, Any], ...] = (
    {
        "name": "Expat",
        "version": "2.11.0",
        "license_expression": "MIT",
        "linkage_status": "static",
        "license_file_ids": ["expat-copying"],
        "notice_document_id": "cpython-doc-license",
    },
    {
        "name": "libmpdec",
        "version": "2.5.1",
        "license_expression": "BSD-2-Clause",
        "linkage_status": "static",
        "license_file_ids": ["cpython-doc-license"],
    },
    {
        "name": "CPython Zstandard bindings (based on pyzstd)",
        "version": "CPython-vendored",
        "license_expression": "BSD-3-Clause",
        "linkage_status": "compiled into the _zstd extension",
        "license_file_ids": ["cpython-doc-license"],
    },
    {
        "name": "HACL* cryptographic implementations",
        "version": "8ba599b2f6c9701b3dc961db895b0856a2210f76",
        "license_expression": "MIT",
        "linkage_status": "compiled into CPython hashlib modules",
        "license_file_ids": ["hacl-mit-license"],
    },
    {
        "name": "HACL* Karamel support headers",
        "version": "8ba599b2f6c9701b3dc961db895b0856a2210f76",
        "license_expression": "Apache-2.0 OR MIT",
        "selected_license_expression": "MIT",
        "linkage_status": "compiled into CPython hashlib modules",
        "license_file_ids": ["hacl-apache-license", "hacl-mit-license"],
    },
    {
        "name": "BLAKE2 reference implementation",
        "version": "CPython-vendored",
        "license_expression": "CC0-1.0",
        "linkage_status": "compiled into the blake2 module",
        "license_file_ids": ["cc0-license", "blake2-cc0-notice"],
    },
    {
        "name": "Other CPython incorporated software and data notices",
        "version": "CPython-vendored",
        "license_expression": None,
        "license_expression_status": "multiple; see the verbatim CPython Doc/license.rst",
        "linkage_status": "varies by module and data set",
        "license_file_ids": ["cpython-doc-license"],
    },
)

BUILD_ONLY_COMPONENTS: tuple[dict[str, Any], ...] = (
    {
        "name": "libffi build tools",
        "version": "3.4.4",
        "license_expression": "GPL-2.0-only",
        "redistributed_in_runtime": False,
        "linkage_status": "build-only; not linked into the shipped runtime",
        "license_file_ids": ["libffi-buildtools-license"],
    },
    {
        "name": "BeeWare CPython Android dependency build scripts",
        "version": "pinned release recipes",
        "license_expression": "MIT",
        "redistributed_in_runtime": False,
        "linkage_status": "build tooling; scripts are not copied into the shipped CPython runtime",
        "license_file_ids": ["beeware-build-license"],
    },
)

def _git_blob_sha1(content: bytes) -> str:
    header = b"blob " + str(len(content)).encode("ascii") + b"\0"
    return hashlib.sha1(header + content).hexdigest()


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _safe_relative_path(value: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if path.is_absolute() or not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        raise RuntimeLicenseBundleError("unsafe bundle path: {!r}".format(value))
    return path


def _license_file_specs(policy: dict[str, Any]) -> list[dict[str, Any]]:
    doc_ref = policy["cpython_ref"]
    specs = [
        {
            "id": "cpython-doc-license",
            "source_file": policy["doc_license_source"],
            "bundle_path": "licenses/cpython/Doc-license.rst",
            "role": "notice-document",
            "component": "CPython incorporated software notices",
            "source": {
                "repository": "python/cpython",
                "ref": doc_ref,
                "path": "Doc/license.rst",
                "url": "https://github.com/python/cpython/blob/{}/Doc/license.rst".format(doc_ref),
                "git_blob_sha1": policy["doc_license_blob_sha1"],
            },
        },
        {
            "id": "w3c-c14n2-testsuite-copyright",
            "source_file": "W3C-C14N2-TESTSUITE-COPYRIGHT.txt",
            "bundle_path": "licenses/cpython/test/W3C-C14N2-TESTSUITE-COPYRIGHT.txt",
            "role": "license-and-attribution",
            "component": "W3C C14N 2.0 test suite",
            "source": {
                "repository": "python/cpython",
                "ref": doc_ref,
                "path": "Lib/test/xmltestdata/c14n-20/README",
                "url": "https://github.com/python/cpython/blob/{}/Lib/test/xmltestdata/c14n-20/README".format(doc_ref),
                "git_blob_sha1": policy["w3c_c14n_notice_blob_sha1"],
                "upstream_license": "W3C 2008 Test Suite License",
                "direct_source": "https://www.w3.org/TR/xml-c14n2-testcases/files/",
            },
        },
        *[dict(item) for item in COMMON_LICENSE_FILES],
        {
            "id": "llvm-compiler-rt-license",
            "source_file": "LLVM-compiler-rt-LICENSE.TXT",
            "bundle_path": "licenses/toolchains/ndk-r27d/LLVM-compiler-rt-LICENSE.TXT",
            "role": "toolchain-license",
            "component": "LLVM compiler-rt runtime builtins",
            "source": {
                "repository": "llvm/llvm-project",
                "ref": "3c92011b600bdf70424e2547594dd461fe411a41",
                "path": "compiler-rt/LICENSE.TXT",
                "url": "https://github.com/llvm/llvm-project/blob/3c92011b600bdf70424e2547594dd461fe411a41/compiler-rt/LICENSE.TXT",
                "git_blob_sha1": "5a79a1b9d5cb0af9a779751f07033e44ca3b14d8",
            },
        },
        {
            "id": "llvm-compiler-rt-credits",
            "source_file": "LLVM-compiler-rt-CREDITS.TXT",
            "bundle_path": "licenses/toolchains/ndk-r27d/LLVM-compiler-rt-CREDITS.TXT",
            "role": "attribution",
            "component": "LLVM compiler-rt contributor credits",
            "source": {
                "repository": "llvm/llvm-project",
                "ref": "3c92011b600bdf70424e2547594dd461fe411a41",
                "path": "compiler-rt/CREDITS.TXT",
                "url": "https://github.com/llvm/llvm-project/blob/3c92011b600bdf70424e2547594dd461fe411a41/compiler-rt/CREDITS.TXT",
                "git_blob_sha1": "6964eba020b8aa7a08629b249e3b9aea3ce3e448",
            },
        },
        {
            "id": "blake2-cc0-notice",
            "source_file": policy["blake2_notice_source"],
            "bundle_path": "licenses/cpython/BLAKE2-CC0-NOTICE.txt",
            "role": "attribution",
            "component": "BLAKE2 reference implementation",
            "license_text_git_blob_sha1": policy["blake2_notice_license_header_blob_sha1"],
            "source": {
                "repository": "python/cpython",
                "ref": doc_ref,
                "path": "Modules/blake2module.c",
                "url": "https://github.com/python/cpython/blob/{}/Modules/blake2module.c".format(doc_ref),
                "git_blob_sha1": policy["blake2_notice_blob_sha1"],
            },
        },
    ]
    for spec in specs:
        if spec["id"] in {"cpython-license", "expat-copying"}:
            source = dict(spec["source"])
            source["ref"] = doc_ref
            source["url"] = "https://github.com/python/cpython/blob/{}/{}".format(
                doc_ref, source["path"]
            )
            spec["source"] = source
        elif spec["id"] == "hacl-mit-license":
            source = dict(spec["source"])
            vendored_source = dict(source["vendored_source"])
            vendored_source["ref"] = doc_ref
            source["vendored_source"] = vendored_source
            refresh_script = dict(source["refresh_script"])
            refresh_script["ref"] = doc_ref
            source["refresh_script"] = refresh_script
            spec["source"] = source
    return specs



def _extract_cpython_doc_license_sections(document: str) -> list[str]:
    """Return the pinned CPython incorporated-software notice headings."""
    lines = document.splitlines()
    section_title = "Licenses and Acknowledgements for Incorporated Software"
    title_index = next(
        (
            index
            for index, line in enumerate(lines[:-1])
            if line.strip() == section_title
            and lines[index + 1].strip()
            and set(lines[index + 1].strip()) == {"="}
        ),
        None,
    )
    if title_index is None:
        raise RuntimeLicenseBundleError(
            "CPython incorporated-software license section is missing"
        )

    headings: list[str] = []
    for index in range(title_index + 2, len(lines) - 1):
        heading = lines[index].strip()
        underline = lines[index + 1].strip()
        if (
            heading
            and underline
            and set(underline) == {"-"}
            and len(underline) >= len(heading)
        ):
            headings.append(heading)

    if not headings:
        raise RuntimeLicenseBundleError(
            "CPython incorporated-software license headings are missing"
        )
    return headings

def _build_notices(
    *,
    cpython_version: str,
    runtime_archive: str,
    runtime_sha256: str,
    files: list[dict[str, Any]],
    source_root: Path,
) -> bytes:
    sections = [
        "Frostwork official CPython Android runtime license bundle",
        "CPython version: {}".format(cpython_version),
        "Runtime archive: {}".format(runtime_archive),
        "Runtime archive SHA-256: {}".format(runtime_sha256),
        "",
        "The following license and attribution texts are reproduced from their pinned upstream source files.",
        "Build-only notices are explicitly separated and do not describe code linked into the runtime.",
        "",
    ]
    for record in files:
        source_path = source_root / record["source_file"]
        content = source_path.read_text(encoding="utf-8")
        sections.extend([
            "=" * 78,
            "{} [{}]".format(record["component"], record["role"]),
            "Bundle path: {}".format(record["bundle_path"]),
            "Source: {}".format(record["source"]["url"]),
            "=" * 78,
            content.rstrip(),
            "",
        ])
    return ("\n".join(sections).rstrip() + "\n").encode("utf-8")


def collect_android_runtime_license_bundle(
    *,
    lock_path: str | Path,
    output_dir: str | Path,
    source_commit: str,
    license_source_root: str | Path | None = None,
) -> Path:
    """Collect verified license texts for one pinned official Android CPython runtime."""
    if not isinstance(source_commit, str) or not _SOURCE_COMMIT.fullmatch(source_commit):
        raise RuntimeLicenseBundleError("source_commit must be a full 40-character Git SHA")

    try:
        lock = load_lock(lock_path)
    except Exception as exc:
        raise RuntimeLicenseBundleError("cannot load and validate runtime lock: {}".format(exc)) from exc

    cpython = lock.get("cpython") or {}
    version = cpython.get("version")
    policy = RUNTIME_POLICIES.get(version)
    if policy is None:
        raise RuntimeLicenseBundleError("unsupported official Android CPython runtime: {!r}".format(version))
    if cpython.get("archive") != policy["archive"] or cpython.get("sha256") != policy["sha256"]:
        raise RuntimeLicenseBundleError("runtime archive identity does not match the audited license policy")
    target = lock.get("target") or {}
    if target.get("android_abi") != "arm64-v8a" or target.get("minimum_api") != 24:
        raise RuntimeLicenseBundleError("runtime license policy only covers Android ARM64 API 24")

    source_root = Path(license_source_root or SOURCE_ROOT).resolve()
    if not source_root.is_dir():
        raise RuntimeLicenseBundleError("license source directory is missing: {}".format(source_root))

    output = Path(output_dir).expanduser().absolute()
    if output.exists() or output.is_symlink():
        raise RuntimeLicenseBundleError("refusing to overwrite runtime license bundle: {}".format(output))
    output.parent.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(prefix="frostwork-runtime-licenses-", dir=str(output.parent)))
    committed_output = False
    try:
        specs = _license_file_specs(policy)
        files: list[dict[str, Any]] = []
        file_ids: set[str] = set()
        for spec in specs:
            if spec["id"] in file_ids:
                raise RuntimeLicenseBundleError("duplicate license file id: {}".format(spec["id"]))
            file_ids.add(spec["id"])
            source_file = source_root / spec["source_file"]
            if not source_file.is_file() or source_file.stat().st_size <= 0:
                raise RuntimeLicenseBundleError("license source file is missing or empty: {}".format(source_file))
            content = source_file.read_bytes()
            expected_sha256 = spec["source"].get("sha256")
            if expected_sha256 is not None:
                actual_sha256 = _sha256(content)
                if actual_sha256 != expected_sha256:
                    raise RuntimeLicenseBundleError(
                        "upstream source SHA-256 mismatch for {}: expected {}, got {}".format(
                            spec["source_file"], expected_sha256, actual_sha256
                        )
                    )
            else:
                actual_blob_sha1 = _git_blob_sha1(content)
                expected_blob_sha1 = (
                    spec.get("license_text_git_blob_sha1")
                    or spec["source"].get("git_blob_sha1")
                )
                if actual_blob_sha1 != expected_blob_sha1:
                    raise RuntimeLicenseBundleError(
                        "upstream Git blob SHA-1 mismatch for {}: expected {}, got {}".format(
                            spec["source_file"], expected_blob_sha1, actual_blob_sha1
                        )
                    )
            relative = _safe_relative_path(spec["bundle_path"])
            destination = temp_dir.joinpath(*relative.parts)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(content)
            if not destination.is_file() or destination.stat().st_size != len(content):
                raise RuntimeLicenseBundleError("license file write verification failed: {}".format(destination))
            copied = destination.read_bytes()
            if _sha256(copied) != _sha256(content):
                raise RuntimeLicenseBundleError("license file SHA-256 mismatch after copy: {}".format(destination))
            files.append({
                "id": spec["id"],
                "component": spec["component"],
                "role": spec["role"],
                "path": spec["bundle_path"],
                "size_bytes": len(content),
                "sha256": _sha256(content),
                "source": spec["source"],
                "license_text_git_blob_sha1": spec.get("license_text_git_blob_sha1"),
            })

        source_dependency_records = []
        for dependency in ANDROID_SOURCE_DEPENDENCIES:
            record = dict(dependency)
            record["release_url"] = (
                "https://github.com/beeware/cpython-android-source-deps/releases/download/"
                + dependency["build_release_tag"] + "/" + dependency["asset"]
            )
            record["build_environment_script"] = {
                "path": "android-env.sh",
                "blob_sha1": dependency["android_env_script_blob_sha1"],
                "url": "https://github.com/beeware/cpython-android-source-deps/blob/{}/android-env.sh".format(
                    dependency["build_release_tag"]
                ),
            }
            record["asset_digest_status"] = (
                "published-by-upstream-release-metadata; not downloaded or verified by this collector"
                if dependency["asset_sha256"]
                else "upstream-release-metadata-does-not-publish-sha256"
            )
            source_dependency_records.append(record)

        build_script = {
            "repository": "python/cpython",
            "ref": policy["cpython_ref"],
            "path": policy["android_build_script"],
            "git_blob_sha1": policy["android_build_script_blob_sha1"],
            "url": "https://github.com/python/cpython/blob/{}/{}".format(
                policy["cpython_ref"], policy["android_build_script"]
            ),
            "dependency_release_repository": "beeware/cpython-android-source-deps",
            "dependencies": source_dependency_records,
        }
        components = [
            {
                "name": "CPython",
                "version": version,
                "license_expression": "PSF-2.0",
                "linkage_status": "runtime",
                "license_file_ids": ["cpython-license"],
            },
            *[dict(item) for item in CPYTHON_INCORPORATED_COMPONENTS],
            {
                "name": "BeeWare CPython Android dependency patches",
                "version": "pinned release patches",
                "license_expression": "MIT",
                "linkage_status": "patch-derived changes may be present in dependency binaries; build scripts are not shipped",
                "license_file_ids": ["beeware-build-license"],
            },
        ]
        for dependency in ANDROID_SOURCE_DEPENDENCIES:
            components.append({
                "name": dependency["name"],
                "version": dependency["version"],
                "license_expression": dependency["license_expression"],
                "selected_license_expression": dependency.get("selected_license_expression"),
                "linkage_status": dependency["linkage_status"],
                "license_file_ids": list(dependency["license_file_ids"]),
                "build_release_tag": dependency["build_release_tag"],
                "build_patches": list(dependency["build_patches"]),
                "scope_note": dependency.get("scope_note"),
            })

        notices = _build_notices(
            cpython_version=version,
            runtime_archive=cpython["archive"],
            runtime_sha256=cpython["sha256"],
            files=specs,
            source_root=source_root,
        )
        notices_path = temp_dir / "THIRD_PARTY_NOTICES.txt"
        notices_path.write_bytes(notices)
        if not notices_path.is_file() or notices_path.stat().st_size <= 0:
            raise RuntimeLicenseBundleError("THIRD_PARTY_NOTICES.txt is missing or empty")

        file_count = len(files)
        total_size = sum(item["size_bytes"] for item in files)
        manifest = {
            "schema_version": 1,
            "source_commit": source_commit,
            "runtime": {
                "distribution": cpython.get("distribution"),
                "version": version,
                "archive": cpython["archive"],
                "sha256": cpython["sha256"],
                "target": target,
            },
            "android_build_recipe": build_script,
            "official_runtime_build_toolchain": {
                "ndk_release": policy["official_runtime_ndk_release"],
                "ndk_revision": policy["official_runtime_ndk_revision"],
                "evidence": "official runtime sysconfig CC/CXX paths reported by the Android runtime probe",
                "redistributed_with_runtime": False,
            },
            "dependency_build_toolchains": [
                {
                    "ndk_release": item["build_ndk_release"],
                    "ndk_revision": item["build_ndk_revision"],
                    "dependencies": [
                        dependency["name"]
                        for dependency in source_dependency_records
                        if dependency["build_ndk_revision"] == item["build_ndk_revision"]
                    ],
                    "redistributed_with_runtime": False,
                }
                for item in (
                    {"build_ndk_release": "r27b", "build_ndk_revision": "27.1.12297006"},
                    {"build_ndk_release": "r27c", "build_ndk_revision": "27.2.12479018"},
                )
            ],
            "frostwork_wheel_build_toolchain": {
                "ndk_release": (lock.get("android_ndk") or {}).get("release"),
                "ndk_revision": (lock.get("android_ndk") or {}).get("revision"),
                "redistributed_with_runtime": False,
                "purpose": "build Frostwork Android native wheels against the official CPython runtime ABI; not the official runtime's compiler toolchain",
            },
            "components": components,
            "cpython_test_suite_inventory": {
                "source": {
                    "repository": "python/cpython",
                    "ref": policy["cpython_ref"],
                    "tree_sha": policy["test_suite_tree_sha"],
                    "path": "Lib/test",
                    "file_count": policy["test_suite_file_count"],
                    "test_package_init_blob_sha1": policy["test_suite_init_blob_sha1"],
                },
                "install_evidence": {
                    "makefile_path": "Makefile.pre.in",
                    "makefile_blob_sha1": policy["test_suite_makefile_blob_sha1"],
                    "configure_args_disable_test_modules": False,
                    "test_modules_default": "yes",
                    "make_install_test_subdirectories": True,
                    "basis": (
                        "The pinned Makefile.pre.in TESTSUBDIRS includes test and its data "
                        "subdirectories; libinstall selects LIBSUBDIRS plus TESTSUBDIRS when "
                        "TEST_MODULES=yes. The captured runtime CONFIG_ARGS omits "
                        "--disable-test-modules."
                    ),
                },
                "archive_probe_status": "verified-by-required-android-testbed-probe",
                "archive_probe_evidence": {
                    "required_marker": "FROSTWORK_ANDROID_TEST_SUITE=",
                    "runner_enforces_marker": True,
                    "checks": [
                        "test package import spec resolves inside the installed Android CPython runtime",
                        "test/support/__init__.py exists and is non-empty",
                        "W3C C14N 2.0 README exists and matches the pinned 1866-byte notice",
                    ],
                    "ci_run_id": "52213981317",
                },
                "known_third_party_assets": [
                    {
                        "name": "W3C C14N 2.0 test suite",
                        "path": "Lib/test/xmltestdata/c14n-20",
                        "notice_file_id": "w3c-c14n2-testsuite-copyright",
                        "license_expression": "LicenseRef-W3C-2008-Test-Suite",
                        "redistribution_status": "notice-preserved; three-clause BSD conditions recorded",
                        "license_notice_blob_sha1": policy["w3c_c14n_notice_blob_sha1"],
                    },
                    {
                        "name": "Twisted epoll test",
                        "path": "Lib/test/test_epoll.py",
                        "copyright": "Copyright (c) 2001-2006 Twisted Matrix Laboratories",
                        "license_expression": "MIT",
                        "notice_file_id": "cpython-doc-license",
                        "notice_source": "Doc/license.rst: test_epoll",
                        "redistribution_status": "notice-preserved-in-Doc-license.rst",
                    },
                    {
                        "name": "Sam Rushing asyncore/asynchat test helpers",
                        "paths": ["Lib/test/support/asyncore.py", "Lib/test/support/asynchat.py"],
                        "copyright": "Copyright 1996 by Sam Rushing",
                        "license_expression": "LicenseRef-Sam-Rushing-Permission",
                        "notice_file_id": "cpython-doc-license",
                        "notice_source": "Doc/license.rst: Asynchronous socket services",
                        "redistribution_status": "notice-preserved; retain attribution and no-endorsement condition",
                    },
                    {
                        "name": "IBM General Decimal Arithmetic test cases",
                        "path": "Lib/test/decimaltestdata",
                        "copyright": "Copyright (c) IBM Corporation, 1981, 2008. All rights reserved.",
                        "license_expression": "ICU",
                        "notice_source": "per-file .decTest headers",
                        "license_file_id": "ibm-decimal-icu-license",
                        "license_source": {
                            "url": "https://speleotrove.com/decimal/ICU-license.html",
                            "evidence_url": "https://speleotrove.com/decimal/",
                            "evidence": "The official General Decimal Arithmetic site states that the language-independent testcases are covered by the ICU license.",
                        },
                        "redistribution_status": "Official General Decimal Arithmetic site explicitly covers language-independent testcases under ICU License; full license text bundled and SHA-256 pinned",
                    },
                    {
                        "name": "Tomli TOML test suite and fixtures",
                        "path": "Lib/test/test_tomllib",
                        "upstream_repository": "hukkin/tomli",
                        "upstream_migration_commit": "python/cpython@591f6754b56cb7f6c31fce8c22528bdf0a99556c",
                        "license_expression": "MIT",
                        "license_evidence": "burntsushi.py carries SPDX-License-Identifier: MIT and SPDX-FileCopyrightText: 2021 Taneli Hukkinen",
                        "license_file_id": "tomli-license",
                        "license_source": {
                            "repository": "hukkin/tomli",
                            "ref": "79ecd4354969e15536dff05c97ec39c03ef09193",
                            "path": "LICENSE",
                            "git_blob_sha1": "e859590f886cd78344206af1a8ccb3080d4385e0",
                        },
                        "redistribution_status": "MIT license text bundled and source-pinned",
                    },
                ],
                "coverage_note": (
                    "The source-tree inventory and required Android testbed probe establish "
                    "test-suite presence, but do not clear every third-party asset. IBM Decimal "
                    "test-case redistribution remains unconfirmed. The Tomli MIT license text "
                    "is bundled from its pinned upstream source. CPython Doc/license.rst is explicitly incomplete."
                ),
            },
            "cpython_doc_license_inventory": {
                "source": {
                    "repository": "python/cpython",
                    "ref": policy["cpython_ref"],
                    "path": "Doc/license.rst",
                    "git_blob_sha1": policy["doc_license_blob_sha1"],
                },
                "section_count": len(
                    _extract_cpython_doc_license_sections(
                        (source_root / policy["doc_license_source"]).read_text(encoding="utf-8")
                    )
                ),
                "sections": [
                    {
                        "heading": heading,
                        "reconciliation_status": (
                            "documentation_notice_preserved; runtime inclusion and "
                            "per-component license reconciliation pending"
                        ),
                    }
                    for heading in _extract_cpython_doc_license_sections(
                        (source_root / policy["doc_license_source"]).read_text(encoding="utf-8")
                    )
                ],
                "coverage_note": (
                    "CPython explicitly describes this incorporated-software list as incomplete; "
                    "this inventory tracks documented headings and does not establish complete "
                    "runtime provenance or redistribution clearance."
                ),
            },
            "toolchain_components": [
                {
                    "name": "LLVM compiler-rt runtime builtins",
                    "version": "Clang 18.0.4 / clang-r522817d",
                    "source_commit": "3c92011b600bdf70424e2547594dd461fe411a41",
                    "license_expression": "NCSA OR MIT",
                    "selected_license_expression": "MIT",
                    "license_selection_basis": (
                        "compiler-rt/LICENSE.TXT explicitly offers the University of Illinois/NCSA "
                        "and MIT licenses; MIT is selected as the applicable option"
                    ),
                    "license_file_ids": ["llvm-compiler-rt-license"],
                    "attribution_file_ids": ["llvm-compiler-rt-credits"],
                    "linkage_status": (
                        "available as the NDK Clang target runtime; static inclusion in the "
                        "official CPython runtime ELF files is not confirmed"
                    ),
                    "redistribution_status": "unconfirmed",
                    "evidence_limit": (
                        "all 80 runtime ELF files retain .dynsym but have no .symtab; "
                        "stripped symbol tables cannot establish compiler-rt object inclusion"
                    ),
                }
            ],
            "build_only_components": [dict(item) for item in BUILD_ONLY_COMPONENTS],
            "system_dependency_review": [
                {
                    "name": "Android platform zlib",
                    "license_expression": "Zlib",
                    "redistributed_with_runtime": False,
                    "status": "requires final DT_NEEDED confirmation against the exact runtime archive",
                }
            ],
            "license_files": files,
            "license_bundle": {
                "directory": "licenses",
                "file_count": file_count,
                "total_size_bytes": total_size,
            },
            "third_party_notices": {
                "path": "THIRD_PARTY_NOTICES.txt",
                "size_bytes": notices_path.stat().st_size,
                "sha256": _sha256(notices),
            },
            "audit_followups": [
                "Audit every ELF object in the exact official runtime archive for DT_NEEDED entries and statically linked compiler-runtime components from NDK r27d.",
                "Obtain original official CPython link maps or unstripped build outputs to determine whether compiler-rt objects were incorporated; stripped runtime ELF files cannot prove or disprove static inclusion.",
                "The LLVM compiler-rt license is dual-licensed under NCSA OR MIT; MIT is selected. The license and contributor credits are included conservatively because NDK Clang provides compiler-rt as the target runtime; redistribution in the official runtime remains unconfirmed.",
                "Review compiler-runtime provenance and licensing for official runtime NDK r27d, BeeWare dependency NDK r27b/r27c, and Frostwork wheel-build NDK r30; none of these toolchains is copied wholesale into the runtime archive.",
                "Review the absolute /usr/local/lib RUNPATH on libsqlite3.so and libsqlite3_python.so in the official runtime ELF audit. The pinned BeeWare sqlite-3.53.4-0 recipe configures SQLite without --prefix and overrides prefix only during make install; confirm the intended runtime search path in a corrected upstream build before clearing search_path_review_status.",
                "Confirm Android platform-provided libraries are not copied into the runtime payload and record their platform license provenance.",
                "Review CPython Doc/license.rst together with per-file source headers; CPython describes its incorporated-software list as incomplete.",
                "Reconcile every version-specific Doc/license.rst incorporated-software heading against the exact Android runtime payload, source provenance, license expression, and required attribution; the manifest inventory is not a clearance decision.",
                "Resolve redistribution permission for IBM General Decimal Arithmetic test vectors in Lib/test/decimaltestdata; current files carry an IBM all-rights-reserved notice without a confirmed redistribution grant.",
                "Verify the pinned Tomli MIT license remains paired with the copied Lib/test/test_tomllib assets when updating the CPython runtime source.",
            ],
        }
        manifest_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        manifest_path = temp_dir / "runtime-license-manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        if not manifest_path.is_file() or manifest_path.stat().st_size <= 0:
            raise RuntimeLicenseBundleError("runtime-license-manifest.json is missing or empty")

        for record in files:
            final_path = temp_dir.joinpath(*_safe_relative_path(record["path"]).parts)
            if not final_path.is_file() or final_path.stat().st_size != record["size_bytes"]:
                raise RuntimeLicenseBundleError("final license file verification failed: {}".format(final_path))
            if _sha256(final_path.read_bytes()) != record["sha256"]:
                raise RuntimeLicenseBundleError("final license file digest mismatch: {}".format(final_path))
        if _sha256(notices_path.read_bytes()) != manifest["third_party_notices"]["sha256"]:
            raise RuntimeLicenseBundleError("THIRD_PARTY_NOTICES.txt digest mismatch")

        os.replace(temp_dir, output)
        committed_output = True
        final_manifest = output / "runtime-license-manifest.json"
        final_notices = output / "THIRD_PARTY_NOTICES.txt"
        if not final_manifest.is_file() or final_manifest.stat().st_size <= 0:
            raise RuntimeLicenseBundleError("runtime license manifest missing after final write")
        if not final_notices.is_file() or final_notices.stat().st_size <= 0:
            raise RuntimeLicenseBundleError("runtime notices missing after final write")
        final_manifest_data = json.loads(final_manifest.read_text(encoding="utf-8"))
        for record in final_manifest_data["license_files"]:
            final_path = output.joinpath(*_safe_relative_path(record["path"]).parts)
            if not final_path.is_file() or final_path.stat().st_size != record["size_bytes"]:
                raise RuntimeLicenseBundleError("license file missing or size mismatch after final write: {}".format(final_path))
            if _sha256(final_path.read_bytes()) != record["sha256"]:
                raise RuntimeLicenseBundleError("license file SHA-256 mismatch after final write: {}".format(final_path))
        final_notice_bytes = final_notices.read_bytes()
        if len(final_notice_bytes) != final_manifest_data["third_party_notices"]["size_bytes"]:
            raise RuntimeLicenseBundleError("runtime notices size mismatch after final write")
        if _sha256(final_notice_bytes) != final_manifest_data["third_party_notices"]["sha256"]:
            raise RuntimeLicenseBundleError("runtime notices SHA-256 mismatch after final write")
        return final_manifest
    except Exception:
        if temp_dir.exists():
            shutil.rmtree(temp_dir, ignore_errors=True)
        if committed_output and output.exists() and not output.is_symlink():
            shutil.rmtree(output, ignore_errors=True)
        raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lock", required=True, help="Pinned official CPython Android runtime lock JSON")
    parser.add_argument("--output-dir", required=True, help="New directory for the runtime license bundle")
    parser.add_argument("--source-commit", required=True, help="Full Frostwork source commit SHA")
    args = parser.parse_args()
    try:
        result = collect_android_runtime_license_bundle(
            lock_path=args.lock,
            output_dir=args.output_dir,
            source_commit=args.source_commit,
        )
    except Exception as exc:
        parser.exit(1, "runtime license bundle failed: {}: {}\n".format(type(exc).__name__, exc))
    manifest = json.loads(result.read_text(encoding="utf-8"))
    print("FROSTWORK_ANDROID_RUNTIME_LICENSE_MANIFEST={}".format(result))
    print("FROSTWORK_ANDROID_RUNTIME_LICENSE_FILES={}".format(len(manifest["license_files"])))
    print("FROSTWORK_ANDROID_RUNTIME_LICENSE_BYTES={}".format(manifest["license_bundle"]["total_size_bytes"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
