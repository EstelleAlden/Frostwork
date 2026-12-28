"""Build the CPython-compatible SQLite 3.53.4 shared library for Android ARM64."""
from __future__ import annotations
import argparse, hashlib, json, os, re, shutil, stat, subprocess, tempfile
from pathlib import Path
from typing import Any, Callable
from .ndk_environment import AndroidNdkEnvironmentError, create_android_ndk_environment
from .source_artifacts import safe_extract_source_tarball

SQLITE_VERSION = "3.53.4"
SOURCE_SHA256 = "0e9483900e92cd5de8fd48d16bf9200145a61f7fd5be542a5ac81d8a9516eb9c"
EXPECTED_SONAME = "libsqlite3_python.so"
DYNAMIC = re.compile(r"\((SONAME|RPATH|RUNPATH)\).*?\[([^\]]*)\]")


class RuntimeSqliteBuildError(RuntimeError):
    """Raised when the Android CPython SQLite dependency build is invalid."""


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _run(runner: Callable[..., Any], command: list[str], cwd: Path, env: dict[str, str]) -> str:
    print("FROSTWORK_RUNTIME_SQLITE_COMMAND=" + repr(command))
    try:
        result = runner(command, cwd=cwd, env=env, check=False, capture_output=True, text=True)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise RuntimeSqliteBuildError(f"cannot execute {command[0]}: {exc}") from exc
    stdout, stderr = result.stdout or "", result.stderr or ""
    if result.returncode != 0:
        raise RuntimeSqliteBuildError(
            f"command failed ({result.returncode}): {command!r}\nstdout:\n{stdout}\nstderr:\n{stderr}"
        )
    return stdout


def _find_source(root: Path) -> Path:
    matches = [p.parent for p in root.rglob("configure")
               if p.is_file() and (p.parent / "sqlite3.h").is_file()
               and (p.parent / "Makefile.in").is_file()]
    if len(matches) != 1:
        raise RuntimeSqliteBuildError(f"expected one SQLite autoconf source tree, found {len(matches)}")
    source = matches[0]
    header = (source / "sqlite3.h").read_text(encoding="utf-8", errors="replace")
    match = re.search(r'^#define\s+SQLITE_VERSION\s+"([^"]+)"', header, re.MULTILINE)
    actual = match.group(1) if match else "unknown"
    if actual != SQLITE_VERSION:
        raise RuntimeSqliteBuildError(f"SQLite version mismatch: expected {SQLITE_VERSION}, got {actual}")
    return source


def _restore_verified_script_permissions(source: Path) -> list[str]:
    """Restore execute permission only for shebang scripts in the hash-pinned source."""
    restored: list[str] = []
    for path in source.rglob("*"):
        if not path.is_file() or path.is_symlink():
            continue
        try:
            with path.open("rb") as stream:
                has_shebang = stream.read(2) == b"#!"
        except OSError as exc:
            raise RuntimeSqliteBuildError(f"cannot inspect extracted source file {path}: {exc}") from exc
        if not has_shebang:
            continue
        mode = path.stat().st_mode
        if not mode & stat.S_IXUSR:
            path.chmod(mode | stat.S_IXUSR)
            if not os.access(path, os.X_OK):
                raise RuntimeSqliteBuildError(f"failed to restore script execute permission: {path}")
            restored.append(str(path.relative_to(source)))
    return sorted(restored)


def _audit(path: Path, readelf: Path, runner: Callable[..., Any]) -> dict[str, Any]:
    if not path.is_file() or path.stat().st_size <= 0:
        raise RuntimeSqliteBuildError(f"SQLite output is missing or empty: {path}")
    with path.open("rb") as stream:
        header = stream.read(20)
    if (len(header) < 20 or header[:6] != b"\x7fELF\x02\x01"
            or int.from_bytes(header[18:20], "little") != 183):
        raise RuntimeSqliteBuildError(f"SQLite output is not ELF64 AArch64: {path}")
    output = _run(runner, [str(readelf), "-d", "--wide", str(path)], path.parent, dict(os.environ))
    entries = [(kind, value) for kind, value in DYNAMIC.findall(output)]
    sonames = [value for kind, value in entries if kind == "SONAME"]
    search = [(kind, value) for kind, value in entries if kind in {"RPATH", "RUNPATH"}]
    if sonames != [EXPECTED_SONAME]:
        raise RuntimeSqliteBuildError(f"unexpected SONAME in {path.name}: {sonames}")
    if search:
        raise RuntimeSqliteBuildError(f"SQLite still contains RPATH/RUNPATH: {search}")
    return {"path": path.name, "size_bytes": path.stat().st_size, "sha256": _sha256(path),
            "soname": sonames[0], "rpath": [], "runpath": [], "architecture": "AArch64"}


def build_runtime_sqlite_android(*, source_archive: str | Path, ndk: str | Path,
                                 prefix: str | Path, api: int = 24,
                                 readelf: str | Path | None = None,
                                 runner: Callable[..., Any] = subprocess.run) -> dict[str, Any]:
    """Build both CPython SQLite filenames and reject any embedded RPATH/RUNPATH."""
    archive, prefix = Path(source_archive).resolve(), Path(prefix).resolve()
    if not archive.is_file() or archive.stat().st_size <= 0:
        raise RuntimeSqliteBuildError(f"SQLite source archive is missing or empty: {archive}")
    source_hash = _sha256(archive)
    if source_hash != SOURCE_SHA256:
        raise RuntimeSqliteBuildError(f"SQLite source SHA-256 mismatch: expected {SOURCE_SHA256}, got {source_hash}")
    try:
        toolchain = create_android_ndk_environment(ndk=ndk, prefix=prefix, api=api)
    except AndroidNdkEnvironmentError as exc:
        raise RuntimeSqliteBuildError(str(exc)) from exc
    ndk_bin = Path(toolchain.clang).parent
    readelf_path = Path(readelf).resolve() if readelf else ndk_bin / "llvm-readelf"
    if not readelf_path.is_file() or not os.access(readelf_path, os.X_OK):
        raise RuntimeSqliteBuildError(f"NDK llvm-readelf is missing or not executable: {readelf_path}")
    env = dict(toolchain.environment)
    env["CFLAGS"] += (
        " -Os -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS4"
        " -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_PERCENTILE"
        " -DSQLITE_ENABLE_RTREE -DSQLITE_OMIT_AUTOINIT -DSQLITE_TCL=0"
    )
    with tempfile.TemporaryDirectory(prefix="frostwork-runtime-sqlite-") as temporary:
        root = Path(temporary)
        extracted = root / "source"
        safe_extract_source_tarball(archive, extracted)
        source = _find_source(extracted)
        restored_scripts = _restore_verified_script_permissions(source)
        print("FROSTWORK_RUNTIME_SQLITE_EXECUTABLE_SCRIPTS=" + json.dumps(restored_scripts))
        install_prefix = root / "install"
        configure = ["sh", "./configure", f"--host={toolchain.target}", f"--prefix={install_prefix}",
                     "--disable-static", "--enable-shared", "--disable-rpath",
                     f"--soname={EXPECTED_SONAME}"]
        _run(runner, configure, source, env)
        _run(runner, ["make", "-j", str(max(1, os.cpu_count() or 1))], source, env)
        _run(runner, ["make", "install"], source, env)
        installed = install_prefix / "lib" / "libsqlite3.so"
        if not installed.is_file() or installed.stat().st_size <= 0:
            raise RuntimeSqliteBuildError(f"make install did not produce a shared library: {installed}")
        lib_dir = prefix / "lib"
        lib_dir.mkdir(parents=True, exist_ok=True)
        outputs = [lib_dir / "libsqlite3.so", lib_dir / EXPECTED_SONAME]
        for destination in outputs:
            temporary_output = destination.with_name(destination.name + ".tmp")
            try:
                shutil.copyfile(installed, temporary_output)
                if not temporary_output.is_file() or temporary_output.stat().st_size <= 0:
                    raise RuntimeSqliteBuildError(f"SQLite copy output is missing or empty: {temporary_output}")
                os.replace(temporary_output, destination)
            finally:
                temporary_output.unlink(missing_ok=True)
    libraries = [_audit(path, readelf_path, runner) for path in outputs]
    if libraries[0]["sha256"] != libraries[1]["sha256"]:
        raise RuntimeSqliteBuildError("the two CPython SQLite library files are not byte-identical")
    manifest = {
        "schema_version": 1, "status": "completed",
        "source": {"archive": archive.name, "version": SQLITE_VERSION, "sha256": source_hash,
                   "license": "public-domain",
                   "url": "https://www.sqlite.org/2026/sqlite-autoconf-3530400.tar.gz"},
        "target": {"abi": "arm64-v8a", "architecture": "AArch64", "android_api": api},
        "configure_options": configure, "soname": EXPECTED_SONAME, "rpath_disabled": True,
        "libraries": libraries,
    }
    manifest_path = prefix / "runtime-sqlite-build-manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if not manifest_path.is_file() or manifest_path.stat().st_size <= 0:
        raise RuntimeSqliteBuildError(f"SQLite manifest is missing or empty: {manifest_path}")
    verified = json.loads(manifest_path.read_text(encoding="utf-8"))
    if verified["source"]["sha256"] != source_hash or len(verified["libraries"]) != 2:
        raise RuntimeSqliteBuildError("SQLite manifest failed post-write verification")
    print("FROSTWORK_RUNTIME_SQLITE_BUILD=" + json.dumps({
        "version": SQLITE_VERSION, "api": api, "libraries": len(libraries),
        "soname": EXPECTED_SONAME, "rpath_disabled": True,
        "manifest": str(manifest_path), "manifest_size": manifest_path.stat().st_size,
    }, sort_keys=True))
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-archive", required=True)
    parser.add_argument("--ndk", required=True)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--api", type=int, default=24)
    parser.add_argument("--readelf")
    args = parser.parse_args()
    try:
        build_runtime_sqlite_android(source_archive=args.source_archive, ndk=args.ndk,
                                     prefix=args.prefix, api=args.api, readelf=args.readelf)
    except (RuntimeSqliteBuildError, OSError, ValueError) as exc:
        parser.exit(2, f"Runtime SQLite Android build failed: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
