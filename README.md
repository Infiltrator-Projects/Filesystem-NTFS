# Filesystem-NTFS

## Mandatory original operating-system compatibility

**Modern implementation; original filesystem behaviour; complete native compatibility.** This is a binding engineering requirement for this provider, not a claim that qualification is already complete.

- The authoritative target is the original on-disk format and the original operating system(s) for each supported historical version and variant. Use original specifications, manuals, reference implementations and observed original-system behaviour; a modern driver or utility is an independent oracle, not a substitute for the original system.
- Media created or modified by the Common V2 provider must be recognised and usable by the original system, and original-system media must be usable by the provider. Verify bidirectional creation, reading, writing, modification, remounting and native checking/repair wherever applicable. For non-file formats, apply the equivalent native lifecycle and semantics.
- Preserve native signatures, structures, allocation rules, metadata, names, limits, feature flags, ordering, recovery semantics and variant boundaries. Implement every applicable original feature; do not invent unsupported features or silently substitute another format. Default to the original-compatible profile; later legitimate native variants must be explicitly selected where necessary.
- Better algorithms, caching, memory management, indexing, allocation and defragmentation are encouraged only when their externally observable behaviour and resulting media remain fully compatible. No private on-disk journals, reserved-field markers, proprietary extensions or modernised format semantics. Do not consume reserved space contrary to original rules.
- The production implementation remains the canonical Common V2 shared object; no kernel VFS/FUSE, external formatter or alternate production engine may substitute for it. External implementations may be used as independent test oracles only.
- Qualification must include original-system interoperability on genuine hardware or an authentic original OS running in emulation/virtualisation, including both media origins, native limits and variants, and applicable native recovery/maintenance. Record OS/version, exact source revision, geometry, operations, evidence and limitations. Modern-tool exchange, internal tests, packaging, and publication are separate evidence; none alone establishes original-system parity. Never weaken tests or report unsupported operations as successful.
- Treat any discovered incompatibility as a defect, even after a stable release. Keep implementation completion, original-system interoperability and release status distinct; explicitly record unverified scope and do not claim full compatibility before it is demonstrated.


## 1. Purpose and format scope

NTFS, including native NTFS 3.1 data-volume formatting. This repository owns the format-specific implementation of `NTFS.so` for InfiltratorOS.

## 2. On-disk architecture and invariants

Boot geometry, master file table, allocation bitmap, attributes and runlists define file and allocation ownership. Update-sequence fixups validate torn-write protection, including 512-byte subrecords within genuine 4Kn media. Resident data has no separate physical extent; sparse mappings contain logical gaps.

## 3. Common V2 implementation and capabilities

The same standalone `NTFS.so` serves Boot and the operating system through `infiltrator_filesystem_api_v2`. It exposes probe, mount, stat, list, read, create, write, remove, rename, truncate, query, label retrieval, format, checking, allocation and extent mapping, planning, relocation, verification and bounded recovery. Boot supplies a read-only host. Formatting supports logical sectors of 512, 1024, 2048 and 4096 bytes and labels of up to 128 UTF-16 code units. The existing formatter and namespace writer incorporate licensed NTFS-3G code. No external NTFS runtime is loaded.

Relocation stages and verifies new copies, protects the native volume state and allocated clusters before changing FILE records, and retains old allocations until the new records are durable. Only an explicit exclusive recovery request can reconcile an interrupted reservation. Ordinary reads and writes remain blocked during recovery. The driver requires NTFS 3.1, the dirty flag alone, matching mirrored system records, an entirely empty native log, no hibernation file, and a complete allocation audit. Every surplus cluster must match a distinct live data or index cluster byte for byte. An unexplained dirty volume, a journal requiring replay, a torn record, unsupported attributes or an incomplete copy must be left for native system recovery.

The scan is bounded to 16,777,216 clusters, a 256 MiB master file table, a 256 MiB log, 64 KiB clusters and 262,144 surplus clusters. The test contract covers process exits following successful flushes. General Windows journal replay, physical power-loss guarantees, rename and full original-system compatibility remain unqualified.

## 4. Integrity, mutation, allocation and recovery

Compressed, encrypted and reparse-point files are outside the documented physical-map contract. Formatting leaves unallocated sectors untouched; full writable namespace, relocation, recovery and physical-media crash safety are separate qualifications. For destructive operations, require the applicable exclusive writable host, durability contract and format-specific validation. Never silently substitute a kernel or FUSE driver or treat a rejected or unavailable operation as success. Preserve original disk-format semantics; relocation and recovery are separate from ordinary file I/O.

## 5. Build, installation and release

The target installation is `/System/Filesystems/NTFS.so` and `/System/Resources/Documentation/Filesystem-NTFS.pdf`. The project release policy is a portable amd64 DEB and a CPU-native source-first RUN, with GitHub's automatic source archive; do not treat this policy statement as verification of the current installer payload. The release workflow is the authoritative executable build and package specification. Historical adapters and test artifacts are not additional production filesystem authorities.

## 6. Qualification and limitations

[Recorded qualification workflow](https://github.com/Infiltrator-Projects/Filesystem-NTFS/actions/runs/45526878687) · [Current workflows](https://github.com/Infiltrator-Projects/Filesystem-NTFS/actions?query=branch%3Amain). A successful workflow establishes the tested scope only, not complete original-format parity, physical-media crash safety, or production BOOT/kernel integration. Use disposable images for destructive qualification.

## 7. Technical references and provenance

- [Provider implementation](module/ntfs_v2_probe.c)
- [Native design or source provenance](native/filesystems/ntfs/DESIGN.md)
- [Migration and source history](MIGRATION_STATUS.md)
- [Original-format reference source](docs/NTFS.pdfstreams) and [PDF](docs/NTFS.pdf)
- [Project philosophy](docs/PHILOSOPHY.md)
- [Common ABI](https://github.com/Infiltrator-Projects/Libraries)

The original-format reference and historical migration notes describe different evidence from the current production provider. When descriptions disagree, the current exported descriptor, implementation, executable tests and exact-revision release evidence take precedence.

The [engineering reference](docs/NTFS-TECHNICAL-REFERENCE.md) adds field-level original-format guidance. The earlier manual is retained as a historical appendix in the PDF.

### Native installation boundary

The released RUN executes the revision-pinned shell packager. Compilation and packaging use `/Temporary`; no Python interpreter, profiling workload, functional test executable or test-media creation runs during installation. Native optimisation retains `-O3`, native CPU tuning and LTO; PGO is disabled because it requires execution of a training workload. CI separately qualifies the actual package and provider. The existing Python qualification tools are development-only.

The offline writer supports regular-file rename, truncate and removal within the supported update profile. Release qualification exercises these operations on both installed builds with 512-byte and 4096-byte logical sectors.

Rename accepts single-link regular files and refuses an existing destination. It adds a native filename and index entry and flushes before removing the original. A failure between those operations can leave two names on a dirty volume. Atomic Windows journal replay is outside this profile.
