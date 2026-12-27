from __future__ import annotations

import hashlib
import json
import subprocess
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from tools.android_build.audit_runtime_archive import (
    RuntimeElfAuditError,
    audit_runtime_archive,
)


def _elf(machine: int = 183) -> bytes:
    data = bytearray(64)
    data[:4] = b"\x7fELF"
    data[4:7] = bytes((2, 1, 1))
    data[16:18] = (3).to_bytes(2, "little")
    data[18:20] = machine.to_bytes(2, "little")
    return bytes(data)


def _archive(path: Path, files: dict[str, bytes]) -> str:
    with tarfile.open(path, "w:gz") as bundle:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            import io
            bundle.addfile(info, io.BytesIO(content))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _readelf_file(path: Path) -> Path:
    executable = path / "llvm-readelf"
    executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    executable.chmod(0o755)
    return executable


def _run_audit(tmp_path: Path, run, *, files=None, dynamic_sha=None):
    archive = tmp_path / "runtime.tar.gz"
    expected_sha = _archive(
        archive,
        files if files is not None else {"lib/libpython3.14.so": _elf()},
    )
    sysroot = tmp_path / "sysroot"
    sysroot.mkdir(exist_ok=True)
    (sysroot / "libc.so").write_bytes(b"system stub")
    (sysroot / "liblog.so").write_bytes(b"system stub")
    readelf = _readelf_file(tmp_path)
    output = tmp_path / "audit" / "runtime-elf-audit.json"
    result = audit_runtime_archive(
        archive_path=archive,
        expected_archive_sha256=dynamic_sha or expected_sha,
        readelf_path=readelf,
        system_library_dir=sysroot,
        system_library_ndk_revision="30.0.16248370",
        output_path=output,
        runtime_version="3.14.11",
        android_api=24,
        run=run,
    )
    return result, output


def test_audits_runtime_elf_dependencies_and_writes_verified_report(tmp_path):
    dynamic_outputs = [
        """Dynamic section at offset 0x100 contains 2 entries:
 0x000000000000000e (SONAME) Library soname: [libpython3.14.so]
 0x0000000000000001 (NEEDED) Shared library: [libc.so]
""",
        """Dynamic section at offset 0x100 contains 3 entries:
 0x000000000000000e (SONAME) Library soname: [_ssl.so]
 0x0000000000000001 (NEEDED) Shared library: [libpython3.14.so]
 0x0000000000000001 (NEEDED) Shared library: [liblog.so]
""",
    ]

    sections = """Section Headers:
 [ 1] .dynsym DYNSYM 0000000000000000 000100 000020 10 A 3 0 8
 [ 2] .symtab SYMTAB 0000000000000000 000120 000040 18 0 4 8
"""

    def fake_run(command, **kwargs):
        assert command[1:3] in (["-d", "--wide"], ["-S", "--wide"])
        assert kwargs["timeout"] == 30
        if command[1] == "-d":
            return SimpleNamespace(returncode=0, stdout=dynamic_outputs.pop(0), stderr="")
        return SimpleNamespace(returncode=0, stdout=sections, stderr="")

    result, output = _run_audit(
        tmp_path,
        fake_run,
        files={
            "lib/libpython3.14.so": _elf(),
            "lib/python3.14/lib-dynload/_ssl.so": _elf(),
        },
    )
    assert result["status"] == "completed"
    assert result["summary"]["elf_count"] == 2
    assert result["summary"]["bundled_dependencies"] == ["libpython3.14.so"]
    assert result["summary"]["android_system_dependencies"] == ["libc.so", "liblog.so"]
    assert result["summary"]["unresolved_dependencies"] == []
    assert result["summary"]["dependency_resolution_status"] == "complete"
    assert result["summary"]["absolute_search_path_count"] == 0
    assert result["summary"]["absolute_search_paths"] == []
    assert result["summary"]["search_path_review_status"] == "clean"
    assert result["summary"]["elf_with_symtab_count"] == 2
    assert result["summary"]["elf_with_dynsym_count"] == 2
    assert result["summary"]["elf_without_symbol_tables_count"] == 0
    assert result["summary"]["symbol_table_audit_status"] == "full_symbol_tables_available"
    assert output.is_file() and output.stat().st_size > 0
    written = json.loads(output.read_text(encoding="utf-8"))
    assert written["runtime"]["archive_sha256"] == result["runtime"]["archive_sha256"]
    assert written["runtime"]["archive_sha256_verified"] is True


def test_flags_absolute_runpath_entries_for_manual_review(tmp_path):
    dynamic = """Dynamic section at offset 0x100 contains 2 entries:
 0x000000000000000e (SONAME) Library soname: [libpython3.14.so]
 0x000000000000001d (RUNPATH) Library runpath: [/usr/local/lib:$ORIGIN/../lib]
"""

    def fake_run(command, **kwargs):
        return SimpleNamespace(returncode=0, stdout=dynamic, stderr="")

    result, _ = _run_audit(tmp_path, fake_run)
    assert result["summary"]["dependency_resolution_status"] == "complete"
    assert result["summary"]["absolute_search_path_count"] == 1
    assert result["summary"]["absolute_search_paths"] == [
        {
            "elf": "lib/libpython3.14.so",
            "tag": "RUNPATH",
            "path": "/usr/local/lib",
        }
    ]
    assert result["summary"]["search_path_review_status"] == "review_required"


def test_reports_unresolved_dynamic_dependency_without_silently_classifying_it_as_system(tmp_path):
    dynamic = """Dynamic section at offset 0x100 contains 2 entries:
 0x000000000000000e (SONAME) Library soname: [libpython3.14.so]
 0x0000000000000001 (NEEDED) Shared library: [libnot-in-sysroot.so]
"""

    def fake_run(command, **kwargs):
        return SimpleNamespace(returncode=0, stdout=dynamic, stderr="")

    result, _ = _run_audit(tmp_path, fake_run)
    assert result["summary"]["dependency_resolution_status"] == "review_required"
    assert result["summary"]["unresolved_dependencies"] == ["libnot-in-sysroot.so"]
    assert result["summary"]["unresolved_dependency_users"]["libnot-in-sysroot.so"] == [
        "lib/libpython3.14.so"
    ]


def test_reports_stripped_symbol_table_as_inconclusive(tmp_path):
    dynamic = """Dynamic section at offset 0x100 contains 1 entries:
 0x000000000000000e (SONAME) Library soname: [libpython3.14.so]
"""
    sections = """Section Headers:
 [ 1] .dynsym DYNSYM 0000000000000000 000100 000020 10 A 3 0 8
 [ 2] .dynstr STRTAB 0000000000000000 000120 000020 00 A 0 0 1
"""

    def fake_run(command, **kwargs):
        if command[1] == "-d":
            return SimpleNamespace(returncode=0, stdout=dynamic, stderr="")
        return SimpleNamespace(returncode=0, stdout=sections, stderr="")

    result, _ = _run_audit(tmp_path, fake_run)
    assert result["summary"]["elf_with_symtab_count"] == 0
    assert result["summary"]["elf_with_dynsym_count"] == 1
    assert result["summary"]["elf_without_symbol_tables_count"] == 0
    assert result["summary"]["symbol_table_audit_status"] == "partial_or_stripped"
    assert result["elf_files"][0]["symbol_table_status"] == "dynamic-only"


def test_rejects_non_aarch64_elf(tmp_path):
    def fake_run(command, **kwargs):
        return SimpleNamespace(returncode=0, stdout="Dynamic section: no entries\n", stderr="")

    with pytest.raises(RuntimeElfAuditError, match="AArch64"):
        _run_audit(
            tmp_path,
            fake_run,
            files={"lib/libpython3.14.so": _elf(machine=62)},
        )


def test_rejects_runtime_archive_sha256_mismatch(tmp_path):
    def fake_run(command, **kwargs):
        raise AssertionError("readelf must not run when archive identity is wrong")

    with pytest.raises(RuntimeElfAuditError, match="SHA-256 mismatch"):
        _run_audit(tmp_path, fake_run, dynamic_sha="0" * 64)


def test_preserves_readelf_exit_error_and_output(tmp_path):
    def fake_run(command, **kwargs):
        return SimpleNamespace(returncode=1, stdout="partial table", stderr="invalid ELF dynamic table")

    with pytest.raises(RuntimeElfAuditError, match="invalid ELF dynamic table"):
        _run_audit(tmp_path, fake_run)


def test_preserves_readelf_timeout_and_partial_output(tmp_path):
    def fake_run(command, **kwargs):
        raise subprocess.TimeoutExpired(
            command,
            kwargs["timeout"],
            output=b"partial llvm-readelf output",
            stderr=b"still processing",
        )

    with pytest.raises(RuntimeElfAuditError, match="partial llvm-readelf output"):
        _run_audit(tmp_path, fake_run)


def test_rejects_archive_paths_that_escape_root(tmp_path):
    archive = tmp_path / "unsafe.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        info = tarfile.TarInfo("../outside.so")
        content = _elf()
        info.size = len(content)
        import io
        bundle.addfile(info, io.BytesIO(content))
    sysroot = tmp_path / "sysroot"
    sysroot.mkdir()
    readelf = _readelf_file(tmp_path)
    with pytest.raises(RuntimeElfAuditError, match="unsafe path"):
        audit_runtime_archive(
            archive_path=archive,
            expected_archive_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
            readelf_path=readelf,
            system_library_dir=sysroot,
            system_library_ndk_revision="30.0.16248370",
            output_path=tmp_path / "report.json",
            runtime_version="3.14.11",
            run=lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )


def test_rejects_archive_without_elf_files(tmp_path):
    def fake_run(command, **kwargs):
        raise AssertionError("readelf must not run when the archive has no ELF files")

    with pytest.raises(RuntimeElfAuditError, match="contains no ELF files"):
        _run_audit(tmp_path, fake_run, files={"README.txt": b"not an ELF"})
