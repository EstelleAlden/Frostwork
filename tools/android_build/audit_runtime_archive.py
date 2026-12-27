"""Audit dynamic ELF dependencies in official Android CPython runtime archives."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any, Callable


class RuntimeElfAuditError(ValueError):
    """Raised when an Android CPython runtime ELF audit cannot be completed."""


_DYNAMIC_ENTRY = re.compile(
    r"\((NEEDED|SONAME|RPATH|RUNPATH)\).*?\[([^\]]*)\]"
)


def _decode_output(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _elf_identity(header: bytes, member_name: str) -> dict[str, Any]:
    if len(header) < 20 or header[:4] != b"\x7fELF":
        raise RuntimeElfAuditError(f"{member_name} has an incomplete or invalid ELF header")
    if header[4] != 2:
        raise RuntimeElfAuditError(f"{member_name} is not ELF64")
    if header[5] != 1:
        raise RuntimeElfAuditError(f"{member_name} is not little-endian ELF")
    machine = int.from_bytes(header[18:20], "little")
    if machine != 183:
        raise RuntimeElfAuditError(
            f"{member_name} is not AArch64 (ELF e_machine={machine})"
        )
    elf_type = int.from_bytes(header[16:18], "little")
    type_names = {1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN"}
    return {
        "elf_class": "ELF64",
        "endianness": "little",
        "machine": "AArch64",
        "elf_type": type_names.get(elf_type, f"UNKNOWN_{elf_type}"),
    }


def _read_dynamic_entries(
    readelf_path: Path,
    elf_path: Path,
    *,
    member_name: str,
    timeout_seconds: int,
    run: Callable[..., Any],
) -> dict[str, Any]:
    command = [str(readelf_path), "-d", "--wide", str(elf_path)]
    try:
        completed = run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = _decode_output(exc.stdout if exc.stdout is not None else exc.output)
        stderr = _decode_output(exc.stderr)
        details = []
        if stdout:
            details.append("partial stdout:\n" + stdout)
        if stderr:
            details.append("partial stderr:\n" + stderr)
        suffix = ("\n" + "\n".join(details)) if details else ""
        raise RuntimeElfAuditError(
            f"llvm-readelf timed out after {timeout_seconds} seconds for "
            f"{member_name}; command={command!r}{suffix}"
        ) from exc
    except OSError as exc:
        raise RuntimeElfAuditError(
            f"cannot execute llvm-readelf for {member_name}: {exc}"
        ) from exc

    stdout = _decode_output(getattr(completed, "stdout", None))
    stderr = _decode_output(getattr(completed, "stderr", None))
    combined = stdout + ("\n" + stderr if stderr else "")
    if "no dynamic section" in combined.lower():
        return {
            "dynamic_section_present": False,
            "soname": None,
            "needed": [],
            "rpath": [],
            "runpath": [],
            "readelf_output": combined.strip(),
        }
    if completed.returncode != 0:
        raise RuntimeElfAuditError(
            f"llvm-readelf failed for {member_name} with exit code "
            f"{completed.returncode}; stdout={stdout!r}; stderr={stderr!r}"
        )
    if not stdout.strip():
        raise RuntimeElfAuditError(
            f"llvm-readelf returned empty output for {member_name}; stderr={stderr!r}"
        )

    entries: dict[str, list[str]] = {
        "NEEDED": [],
        "SONAME": [],
        "RPATH": [],
        "RUNPATH": [],
    }
    for line in stdout.splitlines():
        match = _DYNAMIC_ENTRY.search(line)
        if match:
            entries[match.group(1)].append(match.group(2))

    return {
        "dynamic_section_present": True,
        "soname": entries["SONAME"][0] if entries["SONAME"] else None,
        "needed": entries["NEEDED"],
        "rpath": entries["RPATH"],
        "runpath": entries["RUNPATH"],
        "readelf_output": stdout.strip(),
    }


def _read_symbol_sections(
    readelf_path: Path,
    elf_path: Path,
    *,
    member_name: str,
    timeout_seconds: int,
    run: Callable[..., Any],
) -> dict[str, Any]:
    command = [str(readelf_path), "-S", "--wide", str(elf_path)]
    try:
        completed = run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = _decode_output(exc.stdout if exc.stdout is not None else exc.output)
        stderr = _decode_output(exc.stderr)
        details = []
        if stdout:
            details.append("partial stdout:\n" + stdout)
        if stderr:
            details.append("partial stderr:\n" + stderr)
        suffix = ("\n" + "\n".join(details)) if details else ""
        raise RuntimeElfAuditError(
            f"llvm-readelf section inspection timed out after {timeout_seconds} seconds "
            f"for {member_name}; command={command!r}{suffix}"
        ) from exc
    except OSError as exc:
        raise RuntimeElfAuditError(
            f"cannot execute llvm-readelf section inspection for {member_name}: {exc}"
        ) from exc

    stdout = _decode_output(getattr(completed, "stdout", None))
    stderr = _decode_output(getattr(completed, "stderr", None))
    if completed.returncode != 0:
        raise RuntimeElfAuditError(
            f"llvm-readelf section inspection failed for {member_name} with exit code "
            f"{completed.returncode}; stdout={stdout!r}; stderr={stderr!r}"
        )
    if not stdout.strip():
        raise RuntimeElfAuditError(
            f"llvm-readelf returned empty section output for {member_name}; stderr={stderr!r}"
        )

    section_names = set()
    for line in stdout.splitlines():
        match = re.search(r"\[\s*\d+\]\s+(\S+)", line)
        if match:
            section_names.add(match.group(1))
    has_symtab = ".symtab" in section_names
    has_dynsym = ".dynsym" in section_names
    if has_symtab:
        status = "full"
    elif has_dynsym:
        status = "dynamic-only"
    else:
        status = "none"
    return {
        "section_table_present": "Section Headers:" in stdout or bool(section_names),
        "has_symtab": has_symtab,
        "has_dynsym": has_dynsym,
        "symbol_table_status": status,
    }


def audit_runtime_archive(
    *,
    archive_path: str | Path,
    expected_archive_sha256: str,
    readelf_path: str | Path,
    system_library_dir: str | Path,
    system_library_ndk_revision: str,
    output_path: str | Path,
    runtime_version: str,
    android_api: int = 24,
    readelf_timeout_seconds: int = 30,
    run: Callable[..., Any] = subprocess.run,
) -> dict[str, Any]:
    archive = Path(archive_path)
    readelf = Path(readelf_path)
    sysroot_lib_dir = Path(system_library_dir)
    output = Path(output_path)

    if not archive.is_file() or archive.stat().st_size <= 0:
        raise RuntimeElfAuditError(f"runtime archive is missing or empty: {archive}")
    if not re.fullmatch(r"[0-9a-f]{64}", expected_archive_sha256):
        raise RuntimeElfAuditError("expected runtime archive SHA-256 must be 64 lowercase hex characters")
    if not readelf.is_file() or not os.access(readelf, os.X_OK):
        raise RuntimeElfAuditError(f"llvm-readelf is missing or not executable: {readelf}")
    if not sysroot_lib_dir.is_dir():
        raise RuntimeElfAuditError(f"Android API {android_api} sysroot library directory is missing: {sysroot_lib_dir}")
    if not system_library_ndk_revision.strip():
        raise RuntimeElfAuditError("system-library catalog NDK revision must be non-empty")
    if readelf_timeout_seconds <= 0:
        raise RuntimeElfAuditError("readelf timeout must be a positive integer")

    archive_sha256 = _sha256_file(archive)
    if archive_sha256 != expected_archive_sha256:
        raise RuntimeElfAuditError(
            f"runtime archive SHA-256 mismatch: expected {expected_archive_sha256}, "
            f"got {archive_sha256}"
        )

    elf_records: list[dict[str, Any]] = []
    archive_names: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="frostwork-runtime-elf-") as temp_dir:
        temp_root = Path(temp_dir)
        try:
            with tarfile.open(archive, mode="r:gz") as bundle:
                members = bundle.getmembers()
                for member in members:
                    member_path = PurePosixPath(member.name)
                    if member_path.is_absolute() or ".." in member_path.parts:
                        raise RuntimeElfAuditError(
                            f"unsafe path in runtime archive: {member.name}"
                        )
                    if member.issym() or member.islnk():
                        archive_names.add(member_path.name)
                    if not member.isfile():
                        continue
                    source = bundle.extractfile(member)
                    if source is None:
                        raise RuntimeElfAuditError(
                            f"cannot read runtime archive member: {member.name}"
                        )
                    with source:
                        header = source.read(64)
                        if header[:4] != b"\x7fELF":
                            continue
                        archive_names.add(member_path.name)
                        identity = _elf_identity(header, member.name)
                        temp_elf = temp_root / f"elf-{len(elf_records):04d}.bin"
                        digest = hashlib.sha256()
                        size_bytes = 0
                        with temp_elf.open("wb") as destination:
                            destination.write(header)
                            digest.update(header)
                            size_bytes += len(header)
                            for chunk in iter(lambda: source.read(1024 * 1024), b""):
                                destination.write(chunk)
                                digest.update(chunk)
                                size_bytes += len(chunk)
                        if size_bytes != member.size:
                            raise RuntimeElfAuditError(
                                f"runtime archive member size mismatch for {member.name}: "
                                f"expected {member.size}, read {size_bytes}"
                            )
                        dynamic = _read_dynamic_entries(
                            readelf,
                            temp_elf,
                            member_name=member.name,
                            timeout_seconds=readelf_timeout_seconds,
                            run=run,
                        )
                        symbol_sections = _read_symbol_sections(
                            readelf,
                            temp_elf,
                            member_name=member.name,
                            timeout_seconds=readelf_timeout_seconds,
                            run=run,
                        )
                        elf_records.append({
                            "path": member.name,
                            "size_bytes": size_bytes,
                            "sha256": digest.hexdigest(),
                            **identity,
                            "dynamic_section_present": dynamic["dynamic_section_present"],
                            "soname": dynamic["soname"],
                            "needed": dynamic["needed"],
                            "rpath": dynamic["rpath"],
                            "runpath": dynamic["runpath"],
                            "section_table_present": symbol_sections["section_table_present"],
                            "has_symtab": symbol_sections["has_symtab"],
                            "has_dynsym": symbol_sections["has_dynsym"],
                            "symbol_table_status": symbol_sections["symbol_table_status"],
                        })
        except (tarfile.TarError, OSError) as exc:
            raise RuntimeElfAuditError(
                f"cannot inspect runtime archive {archive}: {exc}"
            ) from exc

    if not elf_records:
        raise RuntimeElfAuditError("runtime archive contains no ELF files")

    bundled_names = set(archive_names)
    for record in elf_records:
        if record["soname"]:
            bundled_names.add(record["soname"])

    dependency_users: dict[str, set[str]] = {}
    dependency_classifications: dict[str, str] = {}
    for record in elf_records:
        classifications = []
        for needed in record["needed"]:
            dependency_users.setdefault(needed, set()).add(record["path"])
            if "/" in needed or "\\" in needed or PurePosixPath(needed).name != needed:
                classification = "unresolved"
            elif needed in bundled_names:
                classification = "bundled"
            elif (sysroot_lib_dir / needed).is_file():
                classification = "android-system"
            else:
                classification = "unresolved"
            dependency_classifications[needed] = classification
            classifications.append({"name": needed, "classification": classification})
        record["dependency_classifications"] = classifications

    bundled = sorted(
        name for name, classification in dependency_classifications.items()
        if classification == "bundled"
    )
    android_system = sorted(
        name for name, classification in dependency_classifications.items()
        if classification == "android-system"
    )
    unresolved = sorted(
        name for name, classification in dependency_classifications.items()
        if classification == "unresolved"
    )
    absolute_search_paths = []
    for record in elf_records:
        for tag, entries in (("RPATH", record["rpath"]), ("RUNPATH", record["runpath"])):
            for entry in entries:
                for path_entry in entry.split(":"):
                    if path_entry.startswith("/"):
                        absolute_search_paths.append({
                            "elf": record["path"],
                            "tag": tag,
                            "path": path_entry,
                        })
    symtab_count = sum(1 for record in elf_records if record["has_symtab"])
    dynsym_count = sum(1 for record in elf_records if record["has_dynsym"])
    no_symbol_table_count = sum(
        1 for record in elf_records if not record["has_symtab"] and not record["has_dynsym"]
    )
    report: dict[str, Any] = {
        "schema_version": 1,
        "status": "completed",
        "runtime": {
            "version": runtime_version,
            "archive": archive.name,
            "archive_size_bytes": archive.stat().st_size,
            "archive_sha256": archive_sha256,
            "expected_archive_sha256": expected_archive_sha256,
            "archive_sha256_verified": True,
        },
        "target": {
            "android_abi": "arm64-v8a",
            "android_api_baseline": android_api,
            "elf_class": "ELF64",
            "machine": "AArch64",
        },
        "readelf": {
            "executable": str(readelf),
            "timeout_seconds": readelf_timeout_seconds,
        },
        "system_library_catalog": {
            "directory": str(sysroot_lib_dir),
            "ndk_revision": system_library_ndk_revision,
            "android_api": android_api,
            "purpose": "Android system-library SONAME reference only; not the official runtime build toolchain",
        },
        "summary": {
            "elf_count": len(elf_records),
            "needed_entry_count": sum(len(item["needed"]) for item in elf_records),
            "bundled_dependencies": bundled,
            "android_system_dependencies": android_system,
            "unresolved_dependencies": unresolved,
            "unresolved_dependency_users": {
                name: sorted(dependency_users[name]) for name in unresolved
            },
            "dependency_resolution_status": "complete" if not unresolved else "review_required",
            "absolute_search_path_count": len(absolute_search_paths),
            "absolute_search_paths": absolute_search_paths,
            "search_path_review_status": "review_required" if absolute_search_paths else "clean",
            "elf_with_symtab_count": symtab_count,
            "elf_with_dynsym_count": dynsym_count,
            "elf_without_symbol_tables_count": no_symbol_table_count,
            "symbol_table_audit_status": (
                "full_symbol_tables_available" if symtab_count == len(elf_records)
                else "partial_or_stripped"
            ),
        },
        "elf_files": elf_records,
        "limitations": [
            "DT_NEEDED reports dynamic dependencies only; it does not identify statically linked compiler-rt or other static code.",
            "The NDK sysroot is used only as an Android system SONAME catalog; it does not identify the runtime archive's build toolchain.",
            "Absolute RPATH/RUNPATH entries are flagged for review; their presence alone does not prove load failure because Bionic also checks namespace accessibility and default search paths.",
            "Static compiler-rt symbol matching is inconclusive for ELF files without .symtab; a present symbol table only provides candidates and does not by itself prove object-file provenance.",
        ],
    }

    output.parent.mkdir(parents=True, exist_ok=True)
    temp_output: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            prefix=output.name + ".",
            suffix=".tmp",
            dir=output.parent,
            delete=False,
        ) as stream:
            temp_output = Path(stream.name)
            json.dump(report, stream, indent=2, sort_keys=True)
            stream.write("\n")
        os.replace(temp_output, output)
        temp_output = None
        if not output.is_file() or output.stat().st_size <= 0:
            raise RuntimeElfAuditError(
                f"runtime ELF audit report was not written or is empty: {output}"
            )
        verified = json.loads(output.read_text(encoding="utf-8"))
        if verified["runtime"]["archive_sha256"] != archive_sha256:
            raise RuntimeElfAuditError("written runtime ELF audit report failed SHA-256 identity check")
    except (OSError, json.JSONDecodeError, KeyError, TypeError) as exc:
        raise RuntimeElfAuditError(
            f"cannot validate runtime ELF audit report {output}: {exc}"
        ) from exc
    finally:
        if temp_output is not None:
            temp_output.unlink(missing_ok=True)

    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, help="Official CPython Android runtime tar.gz")
    parser.add_argument("--lock", required=True, help="Pinned official CPython Android runtime lock JSON")
    parser.add_argument("--readelf", required=True, help="Executable llvm-readelf from the installed Android NDK")
    parser.add_argument("--sysroot-library-dir", required=True, help="API-specific Android ARM64 system library directory")
    parser.add_argument("--sysroot-ndk-revision", required=True, help="NDK revision used only for the system-library catalog")
    parser.add_argument("--output", required=True, help="Output JSON report path")
    args = parser.parse_args()

    from tools.android_build.verify_runtime import load_lock

    try:
        lock = load_lock(args.lock)
        report = audit_runtime_archive(
            archive_path=args.archive,
            expected_archive_sha256=lock["cpython"]["sha256"],
            readelf_path=args.readelf,
            system_library_dir=args.sysroot_library_dir,
            system_library_ndk_revision=args.sysroot_ndk_revision,
            output_path=args.output,
            runtime_version=lock["cpython"]["version"],
            android_api=lock["target"]["minimum_api"],
        )
    except (RuntimeElfAuditError, ValueError, OSError) as exc:
        parser.exit(2, f"Runtime ELF audit failed: {exc}\n")

    print(json.dumps({
        "status": report["status"],
        "runtime_version": report["runtime"]["version"],
        "elf_count": report["summary"]["elf_count"],
        "dependency_resolution_status": report["summary"]["dependency_resolution_status"],
        "unresolved_dependencies": report["summary"]["unresolved_dependencies"],
        "absolute_search_path_count": report["summary"]["absolute_search_path_count"],
        "search_path_review_status": report["summary"]["search_path_review_status"],
        "elf_with_symtab_count": report["summary"]["elf_with_symtab_count"],
        "elf_with_dynsym_count": report["summary"]["elf_with_dynsym_count"],
        "elf_without_symbol_tables_count": report["summary"]["elf_without_symbol_tables_count"],
        "symbol_table_audit_status": report["summary"]["symbol_table_audit_status"],
        "output": str(Path(args.output)),
        "output_size_bytes": Path(args.output).stat().st_size,
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
