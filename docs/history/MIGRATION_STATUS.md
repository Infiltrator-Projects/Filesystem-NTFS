# NTFS Common V2 source consolidation

## Current implementation boundary

The same standalone `NTFS.so` serves Boot and the operating system through `infiltrator_filesystem_api_v2`. It exposes probe, mount, stat, list, read, create, write, remove, truncate, query, label retrieval, format, checking, allocation and extent mapping, planning, relocation, verification and bounded recovery. Boot supplies a read-only host. Formatting supports logical sectors of 512, 1024, 2048 and 4096 bytes and labels of up to 128 UTF-16 code units. The existing formatter and namespace writer incorporate licensed NTFS-3G code. No external NTFS runtime is loaded.

Relocation stages and verifies new copies, protects the native volume state and allocated clusters before changing FILE records, and retains old allocations until the new records are durable. Only an explicit exclusive recovery request can reconcile an interrupted reservation. Ordinary reads and writes remain blocked during recovery. The driver requires NTFS 3.1, the dirty flag alone, matching mirrored system records, an entirely empty native log, no hibernation file, and a complete allocation audit. Every surplus cluster must match a distinct live data or index cluster byte for byte. An unexplained dirty volume, a journal requiring replay, a torn record, unsupported attributes or an incomplete copy must be left for native system recovery.

The scan is bounded to 16,777,216 clusters, a 256 MiB master file table, a 256 MiB log, 64 KiB clusters and 262,144 surplus clusters. The test contract covers process exits following successful flushes. General Windows journal replay, physical power-loss guarantees, rename and full original-system compatibility remain unqualified.

## Historical reader qualification

The following earlier read-only status and BOOT limitations describe the documented historical revision, not current BOOT capability or a release prerequisite.

The production independent `/System/Filesystems/NTFS.so` exports the
canonical `infiltrator_filesystem_api_v2` and is the sole installed
filesystem module. The native hosted CORE and freestanding CORE are both
compiled from `native/ntfs_ro_v2.c`, and both use the source-owned,
read-only NTFS decoder; no separate NTFS-3G pathname or file-reader path
is permitted. Hosted DEFRAG.MAP now uses that same native MFT runlist
parser, rather than `module/ntfs_v2_map.c`. This retired, duplicate
decoder has been deleted. Hosted VOLUME.FORMAT remains the existing
source-owned formatter and is not advertised by the firmware reader.

The historical NTFS V1 adapters, workers, Linux NTFS3 source and
transactional defragmentation fixtures are not part of the installed
shared object. A checkout may retain historical source and test
fixtures; **they are not runtime ABI exports, installed kernel drivers
or fallbacks**. No `.ko` is distributed by the Common V2 package.
Common V2 DEFRAG.MAP provides real, bounded, read-only extent mapping,
not PLAN/EXECUTE/VERIFY/RECOVER; those write/recovery capabilities
remain unavailable until the format's native transactional engine is
migrated and interrupted writes are qualified.

The Common V2 formatter now creates genuine 512-, 1024-, 2048- and 4096-byte logical-sector NTFS volumes through the same internal NTFS.so format entrypoint. Separate CTests validate each volume's boot and backup sectors, on-disk geometry, native probe and mount. The independently exercised 4Kn case uses real 4096-byte logical-sector media, not 512-byte substitution. The real-media suite also exercises 512-byte and 4096-byte volume geometries with both host I/O transfer sizes and rejects MFT/update-sequence corruption.
The metadata reader honours the validated NTFS USA protected-unit count,
including 512-byte MST subrecords within a 4096-byte logical sector. It does
not substitute 512-byte media for the separate 4Kn coverage. The regression suite uses Common V2 to format disposable test media and an in-repository, source-built C fixture helper to populate files. No NTFS-3G command-line filesystem utility is required. The tested NTFS-3G-derived helper functions are embedded from pinned upstream source with attribution; the shipped NTFS.so no longer links to the NTFS-3G or FUSE shared libraries. Build tools, system runtime libraries and the upstream source licence remain distinct from external filesystem utility dependencies.

The repository's disposable real-media suite compares complete kernel
and initramfs file bytes through hosted and extracted freestanding
profiles on both 512 B and 4 KiB sector media; checks allocation map
bounds, paging, corrupt MFT records, dirty journal rejection, stale
handles and nonmutation; and independently tests duplicate FILE
attributes and truncated runlist denial.

The **version in the source tree is 1.0.23**, following the previously published 1.0.22. This source is not a verified release until the
exact-main GitHub Actions build, portable Debian package, aggressive
native RUN build and packaged-media tests all succeed and publish a
new immutable release. Neither profile is currently accepted by a
production BOOT Common V2 validator, because BOOT itself is not V2.
No BOOT source, ESP, firmware state or physical disks were altered.
