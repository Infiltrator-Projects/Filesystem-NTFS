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

## C++20 Common V2 provider 1.0.60

One freestanding amd64 ELF exports only `infiltrator_filesystem_api_v2`. Boot uses the same `NTFS.so` with a read-only host. The hosted module uses the V2 host for memory, transfers, entropy, time and barriers. It requires no other provider, C++ runtime, kernel mount, FUSE process or external formatter.

The [Common V2 specification](docs/FILESYSTEM_COMMON_ABI_V2.md) and unmodified public header are pinned to [Libraries 40229eeab443](https://github.com/Infiltrator-Projects/Libraries/tree/40229eeab44333eb49039826aca43e6e70e5259b). The partition extension remains in this driver. The build checks inputs against [the recorded digests](tools/contracts.sha256).

## Operation contract

| Group | Operations |
| --- | --- |
| CORE | Probe, mount, unmount, stat, enumerate, read, create, write, remove, rename, truncate |
| VOLUME | Query, get or set label, sync, check, limited repair, scrub, trim and format |
| STREAMS | List, read, write and remove named DATA attributes |
| METADATA | Four native timestamps at 100 ns precision, hard links, symbolic link and junction targets, file flags and storage conversion |
| ALLOCATION | Partition-relative ranges, including partial pages |
| DEFRAG | Map, plan, execute, verify, release and recover |
| FORMAT_PROFILE | Default geometry, layout and format variant |
| Partition descriptor suffix | Plan a slot and write the GPT, both tables and protective MBR |

The host selects and confirms the device and must independently establish exclusive unmounted ownership before any write. Each slot planner checks its own filesystem geometry. The GPT writer accepts a mixed layout, writes the backup first and verifies it before changing the primary. Formatting is separate.

The registry issues opaque session and plan tokens. A non-blocking gate prevents reentrant changes, including a callback attempting to unmount its own session. Up to 32 read-only sessions may coexist. A writer excludes other sessions in the module. Consumers must negotiate groups and respect error returns. Optional features without capability bits are unavailable.

### NTFS 3.1

The reader checks boot geometry, file and index update sequences, attribute limits, duplicate singleton attributes, UTF-16 names and runlists. A resident value can span a protected 512-byte boundary. The mapping operation locates the corresponding bytes in the update sequence array. Sparse reads return zeroes. Mounted records are bounded by 256 MiB and the volume bitmap by 512 MiB.

Formatting accepts 512, 1024, 2048 and 4096-byte logical sectors, a label of up to 128 UTF-16 code units and host entropy for the serial number. The profile retains the previous 8 MiB to 256 TiB format bounds. A sparse sector host exercises the 256 TiB boundary with 4 KiB sectors and 64 KiB clusters. Windows tests use smaller media. Full-size Windows volumes remain unqualified. The writer requires NTFS 3.1 with power-of-two clusters from 512 bytes to 64 KiB, at least as large as the logical sector, at most 4,294,967,295 clusters, records no larger than 4 KiB, matching critical mirrors and either a blank native log or a supported clean LFS 1.1 checkpoint. It supports files, nested directories, empty directory removal and moves of files and directories and multiple hard links to regular files. Links share DATA, named streams and one FILE reference. Removing or renaming a name preserves the others. A file releases its clusters only at the last unlink. A growing link set can use extension records. Renaming or deleting paired legacy DOS names is unsupported. Moves refuse existing destinations and directory cycles. Each component may contain up to 255 UTF-16 units. Named streams use the separate STREAMS group, with case comparisons from the volume's uppercase table. Each new stream header and its mapping pairs must fit in one FILE record. The default unnamed stream remains accessible through CORE. Metadata updates preserve unselected fields and reject timestamps that are not multiples of 100 ns. The driver can create, read, edit and decompress LZNT1 files, including named DATA streams. The supported compression geometry is 16 clusters of up to 4 KiB per unit. Rewriting stages the complete stream and needs enough free clusters and base record space. For existing nonresident sparse files the driver preserves holes and stages only modified clusters and partial tails. A write that spans a hole allocates space for the written bytes. Truncation releases the discarded ranges and extending a sparse stream leaves the gap unallocated. AES-256 EFS requires AES-NI and an authorised Common V2 credential source. Other files can be edited on volumes containing encrypted data without obtaining a credential for those files.

### EFS credentials and coverage

Read the native encrypted-key envelope through METADATA get_xattr with system.ntfs_efsinfo. For a regular file, change only FILE_ATTRIBUTE_ENCRYPTED (0x4000) in the metadata attributes mask to convert all its DATA streams together. The credential scope is efs-aes256/ followed by the volume serial and the FILE reference, each written as sixteen lowercase hexadecimal digits, separated by a slash. For IFS_FS_CREDENTIAL_NEW the trusted host supplies a fresh 32-byte AES file key followed by its complete, certificate-wrapped native $EFS attribute. For IFS_FS_CREDENTIAL_AUTH the host must authenticate the user, resolve the same attribute and supply the authorised key followed by that exact attribute. The driver compares the envelope, applies 512-byte sector encryption and clears its temporary key buffers. It never accepts a certificate private key. The host is responsible for the key and envelope matching. The file data cipher alone does not authenticate the key.

Writes stage replacement clusters. Encryption clears previous live plain clusters before releasing them. It cannot guarantee erasure of earlier free-space copies or device snapshots. The current conversion path requires a single FILE record, uncompressed non-sparse data, up to 64 KiB of envelope data and a contiguous staging extent per stream. EFS directory policies, certificate enrolment and older ciphers remain outside this implementation. The OpenSSL test checks ciphertext against a separate implementation with a synthetic credential envelope. The Windows test checks retention of an existing encrypted file when its EFS service is available. A Windows certificate-backed conversion round trip remains unqualified.

METADATA symlink creates relative and drive-qualified file links. The system.ntfs_reparse_data property reads the native reparse buffer. On an empty file or directory it can install a validated Windows symbolic link or a directory junction. Insertion and removal update the $Extend/$Reparse index. METADATA readlink returns the UTF-8 encoding of the native substitute name for a Windows symbolic link or mount point. It preserves relative names, backslashes and NT path prefixes. The driver does not follow the target. It rejects traversal through directory links and leaves other reparse tags uninterpreted. Windows creates a relative file link and a junction on both volumes. Both driver builds check their native targets before editing nearby files. NTFS-3G provides an independent Unicode test with a distinct display name.

Use METADATA with the attributes mask to change the native read-only, hidden, system, archive and not-content-indexed bits. Clear a read-only flag separately before writing. The compressed bit (0x800) converts the main data and named streams. The sparse bit (0x200) makes the main stream sparse and skips whole zero clusters. Clearing either storage flag materialises ordinary data. A new file can be marked before writing. The driver preserves the shared file identity across hard links and refreshes each parent index. It rejects simultaneous compression and sparse requests, directory storage conversions and changes to unsupported bits. Existing sparse named streams retain their mapping on normal writes.

Directory editing packs 4 KiB INDX pages from the leaves up. It promotes actual separator entries, keeps all leaves at one depth and builds the allocation bitmap from the page count. The builder accepts up to 16,384 keys and 4,096 pages subject to memory, free space and FILE record capacity. It still needs a contiguous staging extent. The deep directory test inserts 536 names of 230 characters out of order, edits and reopens the tree and verifies the names in order. An independent parser checks every branch and page against NTFS-3G output. The Windows job enumerates the directory, reads a file, inserts and removes another name and runs CHKDSK.

The driver resolves resident and external attribute lists on user files. It checks each type, UTF-16 name, FILE sequence, instance, base reference and VCN range before exposing the file. It can add, grow and remove named streams, resize the unnamed stream, rename, hard-link and unlink listed files. New lists and their FILE extension records are allocated as needed and released when the attributes fit the base record again. A list is limited to 256 KiB. Defrag can relocate the external streams of a listed file across FILE extensions. Mapping pairs are rewritten in their original slots, preserving each instance number and VCN range. Resident attributes of a listed record stay resident. The relocation plan fails if replacement mappings cannot fit. Recovery checks all physical extents before releasing a reservation. User directories can grow and repack a listed $I30 index while keeping named streams. These edits require sufficient free MFT slots and staging space. For a listed $MFT, the driver follows the data runlists in VCN order and reads each continuation only from the already mapped prefix. The MFT allocation bitmap can be in an extension record. Offline edits can reuse existing slots across these segments. Extending a listed MFT and opening other listed system records below record 16 remain unsupported.

METADATA get_acl and set_acl exchange a complete self-relative Windows security descriptor of up to 64 KiB. Owner, group, DACL, SACL and ACE order are preserved. The driver checks component bounds and SID sizes. It maintains the mirrored $SDS data and the $SII and $SDH indexes for shared descriptors. Existing legacy descriptors are kept in their own attribute. Editing a shared descriptor selects a matching ID or creates a new one so unrelated files keep their permissions. The host is responsible for authorisation. New files and directories inherit applicable access and audit entries from their parent. The writer handles object and container inheritance, inherit-only and no-propagate flags, generic file rights, and creator owner/group substitution. The create ABI supplies no Windows token, so the volume's default descriptor (ID 257) supplies owner, group and fallback ACLs. Compound and inherited-object GUID restrictions require native creation. Setting a descriptor does not recursively replace existing descendants' ACLs. Shared descriptor changes require staging space for $SDS and its indexes.

On clean writable mounts the driver checks the critical mirror and the first 8 KiB of the native log. The first edit or relocation plan checks hibernation state, log state and cluster ownership before writing. A blank-log volume must have an entirely blank journal, including its tail. For a Windows checkpoint both 4 KiB protected restart pages must agree on the clean NTFS client, LSN, version, size and layout. Offline edits preserve the log contents and the volume flags. An inconsistent checkpoint blocks write access. A supported active checkpoint allows explicit recovery only. A dirty mount runs the full recovery audit immediately. The driver loads the native uppercase table at first lookup and defers unused trailing MFT slots until reuse. New or extended file data is staged before its FILE reference changes. A fixed-length write inside initialised external data uses the audited mapping directly. The record update sequence advances with each rewrite. Neither writes nor cross-directory renames are atomic transactions.

Explicit repair and defrag recovery can replay sequential transactions after an empty LFS 1.1 checkpoint. The driver checks page groups, log sequences, restart copies, fixups, tail pages, MFT mapping, allocation ownership and before and after data. It accepts up to 64 pages and 512 equal-length resident data updates to ordinary user files. The log can wrap, transactions can reuse slots and updates can overlap. Recovery checks the history against each FILE's on-disk log sequence number, redoes committed work and undoes an unfinished final transaction. It flushes the recovered records before writing and verifying a new checkpoint and its replicas. Other log versions, records split across pages, interleaved transactions, nonempty restart tables, independent volume dirty flags and structural changes require native recovery. An interrupted checkpoint replacement may also require Windows recovery.

Defrag policy 10 can move a small resident value into its own cluster and leave the next cluster free. The driver can also compact fragmented user directory indexes. It plans named and unnamed data together, reserves separate growth gaps and replaces the FILE record once for all its streams. For compressed and sparse streams the plan packs physically allocated clusters together in logical order. It preserves the virtual positions of holes and compressed unit tails without recompression. An encrypted stream can be moved as opaque clusters without exposing its plaintext. A stream with no allocated data needs no move. Recovery compares every surplus cluster against a distinct live copy, including padded resident values. The driver checks mirror agreement, log state and allocation before reconciling reservations. Dirty state without this evidence is refused. Recovery is bounded to 262,144 surplus clusters.

The interoperability test covers reads, writes, independent stream exchange and defrag across 13 sector and cluster size combinations with NTFS-3G. The separate mapped-stream test runs against eight cluster sizes for sparse files and four for compressed files. Each case tests a failed flush on both sides of a FILE record change. It then compares the full contents using an independent reader. The tools and headers from NTFS-3G are test-only. With ntfs-3g, ntfs-3g-dev and Python 3 installed, run `bash tests/mapped.sh build/NTFS.so`. The default formatter continues to use 4 KiB clusters on small volumes.

The [format data provenance](docs/provenance/README.md) describes the static system tables.

## Volume maintenance

Scrub checks native metadata, then reads the full partition in bounded transfers. It stops on the first read or structure error. Ordinary file data has no general content checksum, so a successful scan cannot establish that its bytes have never changed.

Repair verifies a clean volume without writing. On a supported interrupted relocation it uses the same ownership reconstruction as defrag recovery, then rechecks the result. Unsupported dirty states still require native recovery. Both operations take flags 0. Resize is unavailable.

Trim requires the host discard callback, an exclusive durable session and a newly audited allocation map that agrees with the mounted map. It rounds the requested range inward to whole physical sectors, skips live and reserved storage and respects the host transfer limit. A discard failure or cancellation can leave a partially trimmed range. The tests use only disposable memory and do not issue hardware discards.

## Interruption and growth

Defrag policy 0 requests contiguous data. Policy 10 requests adjacent free growth space rounded up to at least one public allocation unit per nonempty file. The extra gap stays out of other planned destinations and remains free after commit. Later filesystem activity can consume it. Verification checks the new layout, free space and native ownership.

A failed host write can leave partial data. Stop using a faulted session, unmount, preserve the image and inspect a fresh copy. Recovery is an explicit maintenance operation for supported interruption states. There is no private on-disk marker, journal or recovery file.

## Offline build and qualification

Use GCC with C++20 support, GNU Make, binutils and Bash on amd64 Linux. Debian packaging also uses dpkg and xz. Sanitizers and PDF authoring tools are development-only. Builds use the reviewed [PDF](docs/NTFS.pdf). Its editable opening page is [GUIDE.svg](docs/GUIDE.svg). The previous technical reference follows with the original pagination. The [format notes](docs/NTFS-TECHNICAL-REFERENCE.md) and [historical material](docs/history/README.md) are separate from this build's implementation limits.

```
make
make check
make PROFILE=aggressive check
make sanitise
make packages
make run
make -s benchmark BASELINE=/absolute/path/to/released/NTFS.so > comparison.csv
make -s exchange BASELINE=/absolute/path/to/released/NTFS.so
```

Tests use disposable images. Each driver edits the other version's image during the exchange test. The benchmark alternates execution order and checks bytes after a fresh mount. Its memory host counts barriers and excludes physical storage latency. The combined rows include mount plus first create, read-only mount plus the first 64 KiB read, and a defrag session from mount through the initial map, relocation and unmount. As an optional fourth argument after the two module paths and format ID, the benchmark executable accepts an earlier build path to run all six orderings of three drivers.

The portable DEB installs only `/System/Filesystems/NTFS.so` and `/System/Resources/Documentation/Filesystem-NTFS.pdf`. The offline RUN from make run produces a CPU-native DEB offline with native tuning and link-time optimisation. It uses a writable /Temporary when available and otherwise a disposable temporary directory. It performs no installation, profiling, functional tests or media creation. The package tests run separately under an isolated dpkg root.

### GitHub releases

A push to main runs qualification before the release job publishes a portable DEB and a native installer RUN. The release installer fetches the exact Git revision, builds the package and uses dpkg to install and verify it. Use the following command to build without installing.

~~~sh
bash filesystem-ntfs-1.0.60-native-installer.run --profile aggressive --build-only --output packages
~~~

The release installer requires Git, the build tools listed above and a writable /Temporary directory. The offline runner is available separately through make run. Neither installer runs filesystem operations.

## Signed UEFI boot tests

The freestanding amd64 target uses the base instruction set for portable builds. The module explicitly disables the build host’s default CET code generation because Boot rejects the extra GNU property segment. The build checks for that segment after linking. The existing RELRO, non-executable stack and immediate binding options remain in force.

The release workflow extracts this revision's portable DEB and tests its single driver with the [pinned BOOT loader](https://github.com/Infiltrator-Projects/Boot/tree/81c8f77bf41bf36a36dcf314245d27d1740d4639). Each job uses a fresh QEMU guest and disposable OVMF variables. The test creates a filesystem, writes a signed EFI payload, boots it and requires successful exit from Boot Services. A second boot loads a distribution kernel and RAM disk from the filesystem and checks the kernel release and early userspace result. Both tests verify Common V2 selection and compare the data volume byte for byte afterwards.

The matrix covers 512 and 4096-byte logical sectors. Check the two signed boot jobs for the exact commit. These tests do not mount the volume as the kernel's root filesystem. They do not install packages or enrol keys on a user's computer.

## Qualification still required

Use disposable images only. The Windows job attaches temporary fixed virtual disks, reads and modifies the provider's data, creates another volume with the Windows formatter and runs CHKDSK. Windows and the provider create hard links on separate images. Both Linux builds rename, write and remove individual names and edit the returned files, named stream, compressed data and sparse file. Windows writes through one surviving name and checks the other. The sparse test rewrites across a cluster boundary, shrinks and extends the file, and checks that discarded data remains zero. Both the compressed and sparse tests request a growth gap, verify the relocated data and check that another compaction moves no further bytes. They also check rejection of altered checkpoints and compare the log before and after edits. Windows also creates a file with 32 named streams. The driver edits the main stream and the last named stream, then Windows checks all 32. Windows reads back the portable edits, verifies both driver-created storage modes, appends data to a compressed named stream and runs CHKDSK again. Check the workflow result for the specific revision. The return path injects controlled updates into a Windows checkpoint, including two transactions on successive pages and across a circular wrap. It checks rollback, replay, refusal of damaged and changed records and a second recovery. Windows reads the recovered value. This does not qualify arbitrary crash logs. The hosted ELF test uses Boot's Common V2 loader. Physical firmware boot, kernel root mounting, full native repair, genuine power interruption and the full range of variants remain unverified.
