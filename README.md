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

The hosted descriptor exposes native CORE probe, mount/unmount, stat, list, read, create, write, remove and truncate; VOLUME query, label retrieval, format and allocation checks, plus ALLOCATION mapping and DEFRAG map, plan, execute and verify. Native hosted mutations use the integrated writer under exclusive durable ownership; firmware remains read-only. For eligible files, relocation stages and compares the replacement bytes before changing file records. Planning may use a read-only host. Execution needs an exclusive durable host and leaves the dirty flag set if publication is interrupted. This profile does not offer rename or general recovery. Format accepts 512, 1024, 2048 and 4096-byte logical sectors and up to 128 UTF-16 label code units. The formatter integrates adapted NTFS-3G source into the same SO, not a separately installed FUSE library. Formatting is serialised against mounted readers. Firmware reader qualification is distinct from production BOOT acceptance. The canonical entry point is `infiltrator_filesystem_api_v2`. Consumers must negotiate the actual profile and operation masks and use bounded, partition-relative host I/O. A source-level callback does not by itself establish that every format variant or host profile is qualified.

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
