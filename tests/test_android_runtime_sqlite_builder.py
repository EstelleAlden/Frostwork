import hashlib
import io
import struct
import os
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from tools.android_build.build_runtime_sqlite_android import RuntimeSqliteBuildError, build_runtime_sqlite_android


def _ndk(root: Path, api: int = 24) -> Path:
    ndk = root / "ndk"
    tc = ndk / "toolchains/llvm/prebuilt/linux-x86_64"
    binary = tc / "bin"
    binary.mkdir(parents=True)
    (tc / "sysroot").mkdir()
    for name in (f"aarch64-linux-android{api}-clang", f"aarch64-linux-android{api}-clang++",
                 "llvm-ar", "llvm-ranlib", "llvm-strip", "llvm-nm"):
        path = binary / name
        path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        path.chmod(0o755)
    readelf = binary / "llvm-readelf"
    readelf.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    readelf.chmod(0o755)
    return ndk


def _archive(path: Path) -> Path:
    files = {"configure": b"#!/bin/sh\nexit 0\n",
             "autosetup/autosetup-find-tclsh": b"#!/bin/sh\nexit 0\n",
             "sqlite3.h": b'#define SQLITE_VERSION        "3.53.4"\n',
             "Makefile.in": b"# makefile\n"}
    with tarfile.open(path, "w:gz") as bundle:
        for name, payload in files.items():
            info = tarfile.TarInfo(f"sqlite-autoconf-3530400/{name}")
            info.size = len(payload)
            bundle.addfile(info, io.BytesIO(payload))
    return path


def _elf() -> bytes:
    data = bytearray(64)
    data[:6] = b"\x7fELF\x02\x01"
    data[16:18] = struct.pack("<H", 3)
    data[18:20] = struct.pack("<H", 183)
    return bytes(data)


def test_builds_cpython_soname_and_rejects_no_rpath(tmp_path, monkeypatch):
    from tools.android_build import build_runtime_sqlite_android as module
    archive = _archive(tmp_path / "sqlite.tar.gz")
    monkeypatch.setattr(module, "SOURCE_SHA256", hashlib.sha256(archive.read_bytes()).hexdigest())
    ndk = _ndk(tmp_path)
    commands = []
    script_permissions = []
    linker_environments = []
    def runner(command, **kwargs):
        commands.append(command)
        if command[:1] == ["make"]:
            linker_environments.append(kwargs["env"].get("LDFLAGS", ""))
        if command[:2] == ["sh", "./configure"]:
            helper = kwargs["cwd"] / "autosetup/autosetup-find-tclsh"
            script_permissions.append(os.access(helper, os.X_OK))
        if command[:2] == ["make", "install"]:
            prefix_arg = next(arg for arg in commands[0] if arg.startswith("--prefix="))
            install_prefix = Path(prefix_arg.split("=", 1)[1])
            (install_prefix / "lib").mkdir(parents=True, exist_ok=True)
            (install_prefix / "lib/libsqlite3.so").write_bytes(_elf())
        if "-d" in command:
            return SimpleNamespace(returncode=0,
                stdout=" 0x000000000000000e (SONAME) Library soname: [libsqlite3_python.so]\n",
                stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    result = build_runtime_sqlite_android(source_archive=archive, ndk=ndk,
                                          prefix=tmp_path / "prefix", runner=runner)
    configure = next(command for command in commands if command[:2] == ["sh", "./configure"])
    assert "--disable-rpath" in configure
    assert "--soname=none" in configure
    assert "-Wl,-soname,libsqlite3_python.so" in linker_environments[0]
    assert script_permissions == [True]
    assert len(result["libraries"]) == 2
    assert result["libraries"][0]["sha256"] == result["libraries"][1]["sha256"]
    manifest = tmp_path / "prefix/runtime-sqlite-build-manifest.json"
    assert manifest.is_file() and manifest.stat().st_size > 0


def test_rejects_source_archive_hash_mismatch(tmp_path):
    archive = _archive(tmp_path / "sqlite.tar.gz")
    with pytest.raises(RuntimeSqliteBuildError, match="SHA-256 mismatch"):
        build_runtime_sqlite_android(source_archive=archive, ndk=tmp_path / "missing",
                                     prefix=tmp_path / "prefix")


def test_rejects_embedded_runpath(tmp_path, monkeypatch):
    from tools.android_build import build_runtime_sqlite_android as module
    archive = _archive(tmp_path / "sqlite.tar.gz")
    monkeypatch.setattr(module, "SOURCE_SHA256", hashlib.sha256(archive.read_bytes()).hexdigest())
    ndk = _ndk(tmp_path)
    configure = []
    def runner(command, **kwargs):
        if command[:2] == ["sh", "./configure"]:
            configure[:] = command
        if command[:2] == ["make", "install"]:
            install_prefix = Path(next(arg.split("=", 1)[1] for arg in configure if arg.startswith("--prefix=")))
            (install_prefix / "lib").mkdir(parents=True, exist_ok=True)
            (install_prefix / "lib/libsqlite3.so").write_bytes(_elf())
        if "-d" in command:
            return SimpleNamespace(returncode=0,
                stdout=(" (SONAME) Library soname: [libsqlite3_python.so]\n"
                        " (RUNPATH) Library runpath: [/usr/local/lib]\n"), stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    with pytest.raises(RuntimeSqliteBuildError, match="RPATH/RUNPATH"):
        build_runtime_sqlite_android(source_archive=archive, ndk=ndk,
                                     prefix=tmp_path / "prefix", runner=runner)
