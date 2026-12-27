"""Build and audit Brotli's upstream Python binding for Android ARM64."""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import os
import re
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from .audit_native_elf import ElfAuditError, audit_native_elf
from .build_native_probe import NativeBuildError, _dependency_closure, _run_readelf
from .pep517_android import AndroidPep517EnvironmentError, create_android_pep517_environment
from .pep517_runner import Pep517WheelBuildError, build_isolated_pep517_wheel
from .source_artifacts import safe_extract_source_tarball

BROTLI_VERSION = "1.2.1"
BROTLI_SHA256 = "02b2f7b5a83485efe448a44ddf7983def05c3bb1dcf917d4f7154070260e13de"
BROTLI_SOURCE_URL = (
    "https://files.pythonhosted.org/packages/cf/81/1546c983678a9b4e77cb4718eaedd1b2caf24a6cdbf1eb8775938d22aff7/"
    "brotli-1.2.1.tar.gz"
)


def _run_readelf(readelf: Path, *arguments: str, target: Path) -> str:
    completed = subprocess.run(
        [str(readelf), *arguments, str(target)],
        check=False, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if completed.returncode:
        raise NativeBuildError(
            "llvm-readelf failed ({}): {}".format(completed.returncode, completed.stdout)
        )
    if not completed.stdout:
        raise NativeBuildError("llvm-readelf returned empty output for {}".format(target))
    return completed.stdout


def _patch_setup_py(setup_py: Path, *, python_minor: str, prefix: Path, clang: Path, api: int) -> None:
    """Patch only upstream BuildExt compiler selection; keep its source list and logic."""
    source = setup_py.read_text(encoding="utf-8")
    anchor = 'CMD_CLASS = {\n    "build_ext": BuildExt,\n}\n'
    if source.count(anchor) != 1:
        raise NativeBuildError("Brotli setup.py BuildExt anchor changed; refusing an unsafe patch")
    suffix = f".cpython-{python_minor.replace('.', '')}-aarch64-linux-android.so"
    soname = "_brotli" + suffix
    target = f"--target=aarch64-linux-android{api}"
    replacement = anchor + f'''
# Frostwork Android ARM64: replace host Python compiler paths with target-only paths.
_original_frostwork_build_extension = BuildExt.build_extension

def _frostwork_android_build_extension(self, ext):
    import shlex
    target_includes = [
        os.environ["FROSTWORK_ANDROID_INCLUDE"],
        os.path.join(os.environ["FROSTWORK_BROTLI_SOURCE"], "c", "include"),
    ]
    target_libraries = [os.environ["FROSTWORK_ANDROID_LIB"]]
    compiler = shlex.split(os.environ["FROSTWORK_ANDROID_CC"])
    linker = shlex.split(os.environ["FROSTWORK_ANDROID_LINKER"])
    self.compiler.include_dirs = list(target_includes)
    self.compiler.library_dirs = list(target_libraries)
    self.compiler.runtime_library_dirs = []
    self.compiler.set_executable("compiler", compiler)
    self.compiler.set_executable("compiler_so", compiler + ["-fPIC"])
    self.compiler.set_executable("linker_so", linker)
    ext.include_dirs = list(target_includes)
    ext.library_dirs = list(target_libraries)
    ext.runtime_library_dirs = []
    # Brotli encoder calls log2(); Android exposes it through libm.
    # setuptools appends ext.libraries after object files, preserving linker order.
    ext.libraries = list(ext.libraries or []) + ["m"]
    return _original_frostwork_build_extension(self, ext)

BuildExt.build_extension = _frostwork_android_build_extension
'''
    setup_py.write_text(source.replace(anchor, replacement), encoding="utf-8")


def _record(files: dict[str, bytes], record_path: str) -> bytes:
    output = io.StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    for name, data in sorted(files.items()):
        if name == record_path:
            continue
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        writer.writerow((name, "sha256=" + digest, str(len(data))))
    writer.writerow((record_path, "", ""))
    return output.getvalue().encode("utf-8")


def retag_wheel(wheel_path: Path, *, python_minor: str, api: int) -> tuple[Path, str]:
    """Retag the host-built wheel and extension filename for the Android CPython ABI."""
    cp = "cp" + python_minor.replace(".", "")
    platform = f"android_{api}_arm64_v8a"
    expected = f"brotli-{BROTLI_VERSION}-{cp}-{cp}-{platform}.whl"
    suffix = f".cpython-{python_minor.replace('.', '')}-aarch64-linux-android.so"
    with zipfile.ZipFile(wheel_path) as source:
        if source.testzip():
            raise NativeBuildError("Brotli build wheel ZIP integrity check failed")
        names = source.namelist()
        if len(names) != len(set(names)):
            raise NativeBuildError("Brotli build wheel contains duplicate ZIP paths")
        extensions = [name for name in names if name.startswith("_brotli.") and name.endswith(".so")]
        metadata = [name for name in names if name.endswith(".dist-info/METADATA")]
        wheel_metadata = [name for name in names if name.endswith(".dist-info/WHEEL")]
        record = [name for name in names if name.endswith(".dist-info/RECORD")]
        if len(extensions) != 1 or len(metadata) != 1 or len(wheel_metadata) != 1 or len(record) != 1:
            raise NativeBuildError("Brotli build wheel must contain one extension, METADATA, WHEEL and RECORD")
        extension_path = extensions[0]
        new_extension_path = "_brotli" + suffix
        files = {}
        for name in names:
            data = source.read(name)
            if name == extension_path:
                name = new_extension_path
            if name == wheel_metadata[0]:
                text = data.decode("utf-8")
                text = re.sub(r"(?m)^Tag: .+$", f"Tag: {cp}-{cp}-{platform}", text)
                data = text.encode("utf-8")
            files[name] = data
    record_path = record[0]
    files[record_path] = _record(files, record_path)
    destination = wheel_path.with_name(expected)
    temporary = destination.with_suffix(".whl.tmp")
    with zipfile.ZipFile(temporary, "w") as output:
        for name, data in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            output.writestr(info, data)
    if not temporary.is_file() or temporary.stat().st_size <= 0:
        raise NativeBuildError("retagged Brotli wheel was not created")
    temporary.replace(destination)
    with zipfile.ZipFile(destination) as verified:
        if verified.testzip():
            raise NativeBuildError("retagged Brotli wheel failed ZIP integrity validation")
    return destination, new_extension_path


def build_brotli(
    *, prefix: str | Path, ndk: str | Path, python_minor: str, api: int,
    source_archive: str | Path, output_dir: str | Path,
) -> Path:
    if python_minor not in {"3.14", "3.15"}:
        raise NativeBuildError("only CPython 3.14/3.15 are enabled")
    if api != 24:
        raise NativeBuildError("the official CPython Android runtime wheel target is fixed at API 24")
    prefix, ndk = Path(prefix).resolve(), Path(ndk).resolve()
    source_archive = Path(source_archive).resolve()
    if not source_archive.is_file() or source_archive.stat().st_size <= 0:
        raise NativeBuildError("Brotli source archive is missing or empty: {}".format(source_archive))
    digest = hashlib.sha256(source_archive.read_bytes()).hexdigest()
    if digest != BROTLI_SHA256:
        raise NativeBuildError("Brotli source archive SHA-256 mismatch: {}".format(digest))
    suffix = f".cpython-{python_minor.replace('.', '')}-aarch64-linux-android.so"
    try:
        toolchain = create_android_pep517_environment(
            prefix=prefix, ndk=ndk, python_minor=python_minor, api=api,
            extension_suffix=suffix,
        )
    except AndroidPep517EnvironmentError as exc:
        raise NativeBuildError(str(exc)) from exc
    prebuilt = toolchain.sysroot.parent
    required = (toolchain.clang, toolchain.readelf, toolchain.libpython, source_archive)
    missing = [str(path) for path in required if not path.is_file()]
    if missing:
        raise NativeBuildError("required Brotli Android build input is missing: " + ", ".join(missing))
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    if any(output_dir.iterdir()):
        raise NativeBuildError("Brotli output directory must be empty: {}".format(output_dir))

    with tempfile.TemporaryDirectory(prefix="frostwork-brotli-") as temporary:
        root = Path(temporary)
        source_root = root / "source"
        safe_extract_source_tarball(source_archive, source_root)
        projects = [
            path for path in source_root.iterdir()
            if path.is_dir() and (path / "setup.py").is_file() and (path / "pyproject.toml").is_file()
        ]
        if len(projects) != 1:
            raise NativeBuildError("expected one Brotli PEP 517 source root; found {}".format(len(projects)))
        project = projects[0]
        _patch_setup_py(
            project / "setup.py", python_minor=python_minor,
            prefix=prefix, clang=toolchain.clang, api=api,
        )
        target = f"--target=aarch64-linux-android{api}"
        soname = "_brotli" + suffix
        linker = (
            f"{toolchain.clang} {target} -shared -Wl,--no-undefined "
            f"-Wl,-z,max-page-size=16384 -Wl,-soname,{soname} "
            f"-Wl,--no-as-needed -L{toolchain.lib_dir} -lpython{python_minor}"
        )
        environment = dict(toolchain.environment)
        environment.update({
            "FROSTWORK_ANDROID_CC": f"{toolchain.clang} {target}",
            "FROSTWORK_ANDROID_LINKER": linker,
            "FROSTWORK_ANDROID_INCLUDE": str(toolchain.include_dir),
            "FROSTWORK_ANDROID_LIB": str(toolchain.lib_dir),
            "FROSTWORK_BROTLI_SOURCE": str(project),
            "USE_SYSTEM_BROTLI": "0",
            "CFLAGS": "-O2 -fPIC",
            "CPPFLAGS": "",
            "LDFLAGS": "",
            "LD_RUN_PATH": "",
        })
        wheelhouse = root / "wheelhouse"
        try:
            built = build_isolated_pep517_wheel(
                project=project, wheelhouse=wheelhouse, environment=environment,
            )
        except Pep517WheelBuildError as exc:
            raise NativeBuildError(str(exc)) from exc
        wheel, extension = retag_wheel(built, python_minor=python_minor, api=api)
        with zipfile.ZipFile(wheel) as archive:
            elf_data = archive.read(extension)
        elf_path = root / Path(extension).name
        elf_path.write_bytes(elf_data)
        dynamic = _run_readelf(toolchain.readelf, "-d", "-W", target=elf_path)
        symbols = _run_readelf(toolchain.readelf, "--dyn-syms", "-W", target=elf_path)
        needed = re.findall(r"\(NEEDED\).*?Shared library: \[([^\]]+)\]", dynamic)
        dependencies = _dependency_closure(
            readelf=toolchain.readelf, libpython=toolchain.libpython,
            lib_dir=toolchain.lib_dir, ndk_sysroot=prebuilt / "sysroot",
            api=api, initial_needed=needed,
        )
        try:
            report = audit_native_elf(
                elf_data=elf_data, dynamic=dynamic, dynamic_symbols=symbols,
                filename=Path(extension).name,
                expected_libpython=f"libpython{python_minor}.so",
                declared_android_api=api, dependency_symbol_tables=dependencies,
                minimum_load_alignment=16384,
            )
        except (ValueError, ElfAuditError) as exc:
            raise NativeBuildError(str(exc)) from exc
        report.update({
            "package": "Brotli", "version": BROTLI_VERSION,
            "build_backend": "setuptools PEP 517 isolated",
            "native_dependency": "Brotli C sources statically compiled into _brotli",
            "source_archive_sha256": digest, "wheel": wheel.name,
        })
        destination = output_dir / wheel.name
        shutil.copy2(wheel, destination)
        if not destination.is_file() or destination.stat().st_size <= 0:
            raise NativeBuildError("Brotli Android wheel copy is missing or empty")
        if hashlib.sha256(destination.read_bytes()).hexdigest() != hashlib.sha256(wheel.read_bytes()).hexdigest():
            raise NativeBuildError("Brotli Android wheel copy SHA-256 mismatch")
        print("FROSTWORK_BROTLI_ANDROID_WHEEL=" + __import__("json").dumps(report, sort_keys=True))
    print("FROSTWORK_BROTLI_WHEEL_PATH={}".format(destination))
    return destination


def main() -> int:
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--ndk", required=True)
    parser.add_argument("--python-minor", required=True, choices=("3.14", "3.15"))
    parser.add_argument("--api", type=int, default=24)
    parser.add_argument("--source-archive", required=True)
    parser.add_argument("--output-dir", required=True)
    args = parser.parse_args()
    build_brotli(
        prefix=args.prefix, ndk=args.ndk, python_minor=args.python_minor,
        api=args.api, source_archive=args.source_archive, output_dir=args.output_dir,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
