# Official CPython Android Runtime ELF Audit

This document records the dynamic ELF dependency audit for the exact official Android CPython runtime archives pinned by Frostwork.

## Scope and method

The Android baseline CI scans every ELF member in each pinned runtime tar.gz using NDK r30 `llvm-readelf`. It records:

- ELF class, endianness, machine, and ELF type;
- `DT_SONAME`, `DT_NEEDED`, `DT_RPATH`, and `DT_RUNPATH`;
- each dynamic dependency classified as bundled in the runtime archive, present in the Android API 24 system-library catalog, or unresolved;
- absolute RPATH/RUNPATH entries, which are marked for manual review.

The NDK r30 API 24 sysroot is only a catalog of Android system-library SONAMEs. It is not the official CPython runtime build toolchain. The exact runtime build NDK remains r27d.

This audit only covers dynamic dependencies. It cannot identify statically linked compiler-rt or other static code.

## Results: CPython 3.14.11 and 3.15.3

CI run [#332](https://github.com/EstelleAlden/Frostwork/actions/runs/52095568864) completed successfully (20/20 jobs). Both runtime reports were included in the final Package artifact and independently checked.

| Result | CPython 3.14.11 | CPython 3.15.3 |
|---|---:|---:|
| ELF files | 80 | 80 |
| `DT_NEEDED` entries | 324 | 324 |
| Bundled dependency SONAMEs | 4 | 4 |
| Android system dependency SONAMEs | 5 | 5 |
| Unresolved SONAMEs | 0 | 0 |
| Absolute RUNPATH entries | 2 | 2 |

Both versions have the same two SQLite ELF files carrying `RUNPATH=/usr/local/lib`:

- `./prefix/lib/libsqlite3.so`
- `./prefix/lib/libsqlite3_python.so`

Both files have the same SHA-256:

`e8c9c26012244a175013d17188a65300abedb946bd959b5b59fc19b63dfb92b9`

The `_sqlite3` extension depends on `libsqlite3_python.so`. The SQLite library itself has dynamic dependencies only on `libm.so`, `libz.so`, `libdl.so`, and `libc.so`; all four are present in the Android API 24 system-library catalog. The audit found no unresolved SONAMEs.

## Root cause

The exact upstream CPython Android source-dependency recipe is [sqlite/build.sh at sqlite-3.53.4-0](https://github.com/beeware/cpython-android-source-deps/blob/sqlite-3.53.4-0/sqlite/build.sh#L47-L52). It runs:

```sh
./configure --host=$HOST --disable-static
...
make install prefix=$prefix
```

The configure step does not disable RPATH. The later `make install prefix=$prefix` changes the installation destination, but does not remove the RPATH already embedded during the link step.

The exact [SQLite 3.53.4 configure source](https://github.com/sqlite/sqlite/blob/version-3.53.4/autosetup/sqlite-config.tcl#L350) supports `--disable-rpath`. The SQLite project documents that the RPATH is calculated at configure time; changing `prefix` only at make-install time does not rewrite it. See the [SQLite packaging discussion](https://sqlite.org/forum/forumpost/ab8f15697a).

## Runtime impact

The absolute `/usr/local/lib` entry is stale build-path residue and should be removed. It is not, by itself, proof of a runtime loading failure.

Bionic's linker searches `LD_LIBRARY_PATH` first, then tries `DT_RUNPATH` and checks namespace accessibility, and finally searches the namespace's default library paths. Therefore, an inaccessible RUNPATH result can be rejected and the default search can still proceed. See the [Bionic linker search implementation](https://android.googlesource.com/platform/bionic/+/1243e215e1f54f6344243dd7714f14c8eb7f7c9f/linker/linker.cpp#L1051-L1081).

The reports mark these absolute paths as `review_required`; they are not silently classified as system paths or treated as resolved dependencies.

## Required remediation

The corrective change belongs in the upstream SQLite Android source-dependency build recipe, not in Frostwork's wheelhouse or by silently rewriting the official CPython runtime archive:

1. Pass `--disable-rpath` when configuring SQLite 3.53.4.
2. Rebuild and republish the SQLite Android dependency.
3. Rebuild the official CPython Android runtime archives that consume it.
4. Re-run the ELF audit and confirm both SQLite ELF files have no absolute RPATH/RUNPATH entries.
5. Verify loading and the SQLite import/query path on a physical ARM64 Android device.

Until the upstream runtime is rebuilt and the physical-device gate passes, the finding remains a release blocker.

## Remaining audit boundary

The absence of unresolved `DT_NEEDED` entries does not prove the absence of statically linked code. In particular, compiler-rt and other toolchain runtime objects still require separate symbol/source provenance analysis and license review.
