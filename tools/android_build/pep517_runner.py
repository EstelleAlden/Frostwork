"""Shared invocation boundary for isolated PEP 517 wheel builds."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Mapping, Sequence


class Pep517WheelBuildError(RuntimeError):
    """Raised when a PEP 517 project does not produce exactly one fresh wheel."""


MAX_BUILD_OUTPUT_CHARS = 12_000


def build_isolated_pep517_wheel(
    *,
    project: str | Path,
    wheelhouse: str | Path,
    environment: Mapping[str, str],
    pip_args: Sequence[str] = (),
) -> Path:
    """Run pip's isolated PEP 517 wheel build and return its single fresh artifact.

    Backend-specific cross-compilation configuration belongs in the supplied
    environment and pip arguments; ABI tagging and ELF auditing stay with each
    package adapter. A pre-existing wheel is rejected so stale artifacts can
    never be mistaken for output from the current build.
    """
    project = Path(project).resolve()
    wheelhouse = Path(wheelhouse).resolve()
    has_pyproject = (project / "pyproject.toml").is_file()
    has_setup_py = (project / "setup.py").is_file()
    if not project.is_dir() or not (has_pyproject or has_setup_py):
        raise Pep517WheelBuildError(
            "PEP 517 project must contain pyproject.toml or setup.py: "
            f"{project}"
        )

    wheelhouse.mkdir(parents=True, exist_ok=True)
    existing_wheels = sorted(wheelhouse.glob("*.whl"))
    if existing_wheels:
        raise Pep517WheelBuildError(
            "wheelhouse must not contain pre-existing wheels; "
            f"found {[wheel.name for wheel in existing_wheels]}"
        )

    command = [
        sys.executable,
        "-m",
        "pip",
        "wheel",
        "--no-deps",
        "--wheel-dir",
        str(wheelhouse),
        *pip_args,
        str(project),
    ]
    completed = subprocess.run(
        command,
        env=dict(environment),
        check=False,
        text=True,
        capture_output=True,
    )
    stdout = completed.stdout or ""
    stderr = completed.stderr or ""
    if stdout:
        sys.stdout.write(stdout)
        sys.stdout.flush()
    if stderr:
        sys.stderr.write(stderr)
        sys.stderr.flush()

    if completed.returncode != 0:
        diagnostic = (stdout + ("\n" if stdout and stderr else "") + stderr).strip()
        excerpt = diagnostic[-MAX_BUILD_OUTPUT_CHARS:] or "<build process returned no output>"
        raise Pep517WheelBuildError(
            f"PEP 517 build command failed with exit code {completed.returncode}: "
            f"{' '.join(command)}\n"
            f"--- build output (last {len(excerpt)} characters) ---\n{excerpt}"
        )

    wheels = sorted(wheelhouse.glob("*.whl"))
    if len(wheels) != 1:
        raise Pep517WheelBuildError(
            "PEP 517 backend must produce exactly one wheel; "
            f"found {[wheel.name for wheel in wheels]}"
        )
    wheel = wheels[0]
    if not wheel.is_file() or wheel.stat().st_size <= 0:
        raise Pep517WheelBuildError(
            f"PEP 517 backend produced a missing or empty wheel artifact: {wheel}"
        )
    return wheel
