# Official CPython Android runtime license inventory

This inventory covers the exact official Android ARM64 runtime archives pinned by Frostwork:

- CPython 3.14.11: `python-3.14.11-aarch64-linux-android.tar.gz`
- CPython 3.15.3: `python-3.15.3-aarch64-linux-android.tar.gz`

The runtime license collector validates the runtime lock identity, verifies each vendored license document against its upstream Git blob SHA-1, copies the original text without rewriting it, and records the resulting SHA-256 and byte size. The package artifact stores a separate bundle for each runtime under `android-native/runtime-licenses/`.

## Android build dependencies

Both official CPython Android build scripts pin the same BeeWare Android dependency releases:

| Component | Version / build | License basis | Runtime linkage | Build NDK |
|---|---|---|---|---|
| bzip2 | 1.0.8 / build 3 | bzip2-1.0.6 | Static | r27c (27.2.12479018) |
| libffi | 3.4.4 / build 3 | MIT | Static | r27b (27.1.12297006) |
| OpenSSL | 3.5.10 / build 0 | Apache-2.0 | Shared | r27c (27.2.12479018) |
| SQLite | 3.53.4 / build 0 | SQLite public-domain dedication and blessing | Shared | r27c (27.2.12479018) |
| XZ / liblzma | 5.4.6 / build 1 | Public domain for liblzma | Static | r27b (27.1.12297006) |
| Zstandard | 1.6.0 / build 0 | BSD-3-Clause option selected from BSD-3-Clause OR GPL-2.0-only | Static | r27c (27.2.12479018) |

The manifest records the exact release asset names, sizes, available upstream SHA-256 digests, source tags, build patches, and linkage status. Where the upstream GitHub release metadata does not publish an asset digest, the manifest says so explicitly; it does not invent one. The final CPython runtime archive remains pinned by its own SHA-256 in the runtime lock.

The BeeWare dependency build scripts are MIT-licensed build tooling and are not shipped. The MIT notice is also retained for patch-derived changes that may be present in the dependency binaries. The libffi source archive carries GPL-2.0-only notices for optional build/test tools; those tools are not linked into the runtime and are recorded as build-only.

## CPython-incorporated components

The bundle includes the exact CPython `LICENSE`, the version-specific `Doc/license.rst`, and the vendored Expat `Modules/expat/COPYING`. The CPython notice document records, among other items, the PSF license and notices for incorporated code such as Expat, libmpdec, Zstandard bindings, Mersenne Twister, and cfuhash.

The runtime component manifest separately identifies Expat 2.11.0 (MIT), libmpdec 2.5.1 (BSD-2-Clause), the CPython Zstandard bindings (BSD-3-Clause), HACL* cryptographic implementations (MIT, upstream revision `8ba599b2f6c9701b3dc961db895b0856a2210f76`), HACL* Karamel support headers (Apache-2.0 OR MIT, with the MIT option selected), and the BLAKE2 reference implementation (CC0-1.0). Expat and libmpdec versions were read from the exact CPython source headers, rather than inferred from the generic `Misc/externals.spdx.json` package list. The HACL* MIT license is copied verbatim from the pinned upstream `dist/LICENSE.txt` and matches the generated C source-file header; the Apache-2.0 license text is retained for its Karamel support headers, whose headers also identify MIT. The BLAKE2 module's public-domain dedication is accompanied by the full CC0 1.0 legal code. The full upstream `Doc/license.rst` is included verbatim because extracting only selected sections could omit notices. CPython describes its incorporated-software list as incomplete, so this document is evidence and a source of notices, not proof that every runtime byte has been inventoried.

## Explicit exclusions and open checks

- Tcl/Tk and zlib-ng are not in the official Android build script's pinned Android dependency list.
- libmpdec is built from CPython's vendored source in these runtime releases; it is not the separate generic external package entry from `Misc/externals.spdx.json`.
- Android platform zlib is recorded as a system dependency, not as a bundled runtime component. Its actual presence and linkage must be confirmed from the exact runtime archive.
- The official CPython runtime reports NDK r27d (27.3.13750724) in its `sysconfig` compiler paths. The BeeWare dependency archives were built with NDK r27b or r27c as shown above. Frostwork's own native-wheel build lane uses NDK r30 (30.0.16248370); this is a separate wheel-build toolchain, not the official CPython runtime compiler.
- None of these NDK packages is copied wholesale into the runtime payload. Compiler-runtime objects that may have been statically linked still require separate symbol/source provenance review.
- Each Android baseline CI job now emits a `runtime-elf-audit.json` report for the exact locked runtime archive. It inventories every ELF member's architecture, SONAME, `DT_NEEDED`, RPATH, and RUNPATH, then classifies dynamic dependencies as bundled, present in the Android API 24 system-library catalog, or unresolved.
- Absolute RPATH/RUNPATH entries are separately marked for review. See [Android Runtime ELF Audit](ANDROID_RUNTIME_ELF_AUDIT.md) for the verified SQLite `/usr/local/lib` finding and its upstream remediation path.
- The report uses the NDK r30 API 24 sysroot only as a system-library SONAME catalog. It does not claim that the official CPython runtime was built with NDK r30. Unresolved dependencies remain marked `review_required`; they are not silently accepted as Android system libraries.
- The report is included in the final Package artifact under `dist/android-runtime-audit/`. This dynamic-dependency audit does not identify statically linked compiler-rt or other static code.
- This license bundle does not replace physical ARM64 device verification or the separate DroidPy package-flow acceptance gate.

No formal Frostwork release should be treated as cleared solely because these license bundles or CI checks pass.
