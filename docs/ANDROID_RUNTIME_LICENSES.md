# Official CPython Android runtime license inventory

This inventory covers the exact official Android ARM64 runtime archives pinned by Frostwork:

- CPython 3.14.11: `python-3.14.11-aarch64-linux-android.tar.gz`
- CPython 3.15.3: `python-3.15.3-aarch64-linux-android.tar.gz`

The runtime license collector validates the runtime lock identity, verifies each vendored license document against its upstream Git blob SHA-1, copies the original text without rewriting it, and records the resulting SHA-256 and byte size. The package artifact stores a separate bundle for each runtime under `android-native/runtime-licenses/`.

## Android build dependencies

Both official CPython Android build scripts pin the same BeeWare Android dependency releases:

| Component | Version / build | License basis | Runtime linkage |
|---|---|---|---|
| bzip2 | 1.0.8 / build 3 | bzip2-1.0.6 | Static |
| libffi | 3.4.4 / build 3 | MIT | Static |
| OpenSSL | 3.5.10 / build 0 | Apache-2.0 | Shared |
| SQLite | 3.53.4 / build 0 | SQLite public-domain dedication and blessing | Shared |
| XZ / liblzma | 5.4.6 / build 1 | Public domain for liblzma | Static |
| Zstandard | 1.6.0 / build 0 | BSD-3-Clause option selected from BSD-3-Clause OR GPL-2.0-only | Static |

The manifest records the exact release asset names, sizes, available upstream SHA-256 digests, source tags, build patches, and linkage status. Where the upstream GitHub release metadata does not publish an asset digest, the manifest says so explicitly; it does not invent one. The final CPython runtime archive remains pinned by its own SHA-256 in the runtime lock.

The BeeWare dependency build scripts and patches are MIT-licensed build tooling. The libffi source archive also carries GPL-2.0-only licenses for optional build/test tools; those tools are not linked into the runtime. Both are recorded as build-only components.

## CPython-incorporated components

The bundle includes the exact CPython `LICENSE`, the version-specific `Doc/license.rst`, and the vendored Expat `Modules/expat/COPYING`. The CPython notice document records, among other items, the PSF license and notices for incorporated code such as Expat, libmpdec, Zstandard bindings, Mersenne Twister, and cfuhash.

The runtime component manifest separately identifies Expat 2.11.0 (MIT), libmpdec 2.5.1 (BSD-2-Clause), and the CPython Zstandard bindings (BSD-3-Clause). These versions were read from the exact CPython source headers, rather than inferred from the generic `Misc/externals.spdx.json` package list. The full upstream `Doc/license.rst` is included verbatim because extracting only selected sections could omit notices. CPython describes its incorporated-software list as incomplete, so this document is evidence and a source of notices, not proof that every runtime byte has been inventoried.

## Explicit exclusions and open checks

- Tcl/Tk and zlib-ng are not in the official Android build script's pinned Android dependency list.
- libmpdec is built from CPython's vendored source in these runtime releases; it is not the separate generic external package entry from `Misc/externals.spdx.json`.
- Android platform zlib is recorded as a system dependency, not as a bundled runtime component. Its actual presence and linkage must be confirmed from the exact runtime archive.
- NDK r30 is a build toolchain, not a runtime payload. The NDK compiler-runtime objects and all runtime ELF `DT_NEEDED` entries still require binary-level review.
- This license bundle does not replace physical ARM64 device verification or the separate DroidPy package-flow acceptance gate.

No formal Frostwork release should be treated as cleared solely because these license bundles or CI checks pass.
