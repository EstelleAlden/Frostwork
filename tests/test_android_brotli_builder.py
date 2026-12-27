import hashlib
import zipfile
from pathlib import Path

import pytest

from tools.android_build.build_brotli_android import (
    BROTLI_SHA256,
    BROTLI_VERSION,
    NativeBuildError,
    _patch_setup_py,
    retag_wheel,
)


def test_brotli_source_pin_and_target_version_are_explicit():
    assert BROTLI_VERSION == "1.2.1"
    assert len(BROTLI_SHA256) == 64
    assert set(BROTLI_SHA256) <= set("0123456789abcdef")


def test_patch_setup_py_replaces_only_compiler_selection(tmp_path):
    setup = tmp_path / "setup.py"
    anchor = 'CMD_CLASS = {\n    "build_ext": BuildExt,\n}\n'
    original = "class BuildExt:\n    def build_extension(self, ext):\n        pass\n\n" + anchor + "setup()\n"
    setup.write_text(original, encoding="utf-8")
    _patch_setup_py(setup, python_minor="3.14", prefix=tmp_path, clang=Path("/ndk/clang"), api=24)
    patched = setup.read_text(encoding="utf-8")
    assert patched.startswith(original[:original.index(anchor)])
    assert patched.count(anchor) == 1
    assert "_original_frostwork_build_extension = BuildExt.build_extension" in patched
    assert 'self.compiler.set_executable("compiler_so", compiler + ["-fPIC"])' in patched
    assert 'self.compiler.set_executable("linker_so", linker)' in patched
    assert 'ext.libraries = list(ext.libraries or []) + ["m"]' in patched
    assert "BuildExt.build_extension = _frostwork_android_build_extension" in patched


def test_patch_setup_py_fails_closed_when_upstream_anchor_changes(tmp_path):
    setup = tmp_path / "setup.py"
    setup.write_text("CMD_CLASS = {}\n", encoding="utf-8")
    with pytest.raises(NativeBuildError, match="anchor changed"):
        _patch_setup_py(setup, python_minor="3.14", prefix=tmp_path, clang=Path("/ndk/clang"), api=24)


def test_retag_brotli_wheel_updates_extension_tag_and_record(tmp_path):
    original = tmp_path / "brotli-1.2.1-cp314-cp314-linux_x86_64.whl"
    with zipfile.ZipFile(original, "w") as archive:
        archive.writestr("brotli.py", "__version__ = '1.2.1'\n")
        archive.writestr("_brotli.cpython-314-x86_64-linux-gnu.so", b"ELF fixture")
        archive.writestr("Brotli-1.2.1.dist-info/METADATA",
                         "Metadata-Version: 2.1\nName: Brotli\nVersion: 1.2.1\n")
        archive.writestr("Brotli-1.2.1.dist-info/WHEEL",
                         "Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: cp314-cp314-linux_x86_64\n")
        archive.writestr("Brotli-1.2.1.dist-info/RECORD", "")
    result, extension = retag_wheel(original, python_minor="3.14", api=24)
    assert result.name == "brotli-1.2.1-cp314-cp314-android_24_arm64_v8a.whl"
    assert extension == "_brotli.cpython-314-aarch64-linux-android.so"
    with zipfile.ZipFile(result) as archive:
        assert archive.testzip() is None
        assert extension in archive.namelist()
        assert "Tag: cp314-cp314-android_24_arm64_v8a" in archive.read(
            "Brotli-1.2.1.dist-info/WHEEL"
        ).decode()
        assert archive.read("Brotli-1.2.1.dist-info/RECORD")
    assert result.is_file() and result.stat().st_size > 0
    assert hashlib.sha256(result.read_bytes()).hexdigest()
