# Filesystem ABI V2 — exclusive system contract

**Only Common V2 exists.** No historical API, compatibility export,
fallback, alias, function-table shim or dependency on any prior ABI may
be shipped by Libraries, its filesystem providers, or its consumers.
A future V3 will replace V2 in a clean break, not inherit an implicit
fallback. This is an engineering rule, not a recommendation.

Canonical source: `include/infiltratr/filesystem_module_v2.h`.
Sole entry: `infiltrator_filesystem_api_v2()`.
All public descriptors and structures are version 2; group revision is
`IFS_FS_GROUP_ABI_V2`. A module **must** export a valid CORE group with
a real PROBE callback. All other callbacks and capabilities are optional
and must represent code that actually works on qualified media.

## System boundaries

A provider is the single authoritative implementation of its on-disk
format. Its `.so` owns probing, mounting, directory and file operations,
creation, formatting, verification, repair, relocation, metadata, streams
and snapshots where supported. Optional implementations are expressed by
missing capability bits and NULL callbacks—not simulated by consumers.
The same source may be built for more than one verified execution profile,
but no profile is implied just because a common header compiled.

The host supplies partition-relative bounded I/O, exact physical/logical
sector geometry, allocation, durable barriers and optional service hooks
in `IfsFsHostRuntimeV2`. Providers that cannot identify raw media without external geometry may consume a bounded, explicitly provider-scoped `options_data` descriptor via `ifs_fs_host_options_v2`. Consumers transport this data unchanged; only the named provider parses and validates it. An optional provider-scoped credential callback supplies existing or new secrets on demand via `ifs_fs_host_credential_v2`. No credentials are logged or returned by discovery. Both fields are size-negotiated V2 suffixes; shorter V2 hosts remain valid and do not supply these services. The host obtains real exclusive unmounted
device ownership before writing: the descriptor flags alone never prove
exclusivity. Every callback must guard bounds and mount lifetimes. The
format must never be guessed, and no external formatter or userspace
proxy may stand in for provider-owned filesystem logic.

**CORE group:** probe; mount/unmount; stat; directory entry; read/write;
create/remove/rename/truncate. Mount operations are absent for volumes
without a file namespace (e.g. Swap).

**VOLUME group:** query, label, sync, resize, check, repair, scrub, trim
and format. Format requires independently qualified exclusive access.

**HANDLES, METADATA, DEFRAG, STREAMS, SNAPSHOTS:** optional groups,
each versioned separately. Defragmenter plans and moves via the provider's
relocation engine; consumers do not interpret filesystem block allocation.

## Consumers

Files, Filesystems, Defragmenter, Boot and Kernel discover only the
Common V2 export. The loader inspects only an authenticated, already
open binary and rejects an invalid, absent, incomplete or mismatched V2
descriptor. There is no alternate search path and no silent downgrade.

The Kernel still needs actual in-kernel ELF loading, memory/relocation
and symbol policy, VFS glue and pre-root bootstrap qualification before
any installed `.so` can be treated as a bootable root driver. Boot must
independently prove its firmware loader and read-only device integration.
Neither may claim a native execution profile from a desktop-only test.

## Qualification and release

A provider cannot be called complete merely because the descriptor
compiles. It must pass on-media positive and hostile fixtures for each
advertised operation, fault and durability tests for writes, exact
architectural and execution-profile checks and consumer integration.
A release must have no historical ABI exports or fallback code.

**This specification describes the strict intended architecture.**
The independent repository migrations must still be qualified before
deployed software can safely replace an older release.

## Sector-aligned host reads

`ifs_fs_host_read_bytes_v2` reads arbitrary metadata byte ranges using
only complete, aligned host logical-sector transfers within the authenticated
partition. The callback never receives a request larger than its advertised
maximum transfer. Any sub-sector read uses host-owned scratch memory;
failed reads return an error and must not be treated as a valid signature.

`ifs_fs_host_write_bytes_v2` maps byte ranges to bounded, aligned host writes;
partial sectors use a read/modify/write buffer. It requires an exclusive,
durable writable host. The caller must serialize overlapping operations. It
does not flush automatically, and a failure can leave a prefix written, so the
filesystem must use its transaction and recovery rules and request its own
durability barriers.

An optional `random_bytes` callback follows the original V2 host structure.
Its availability is determined by `structure_bytes` and a non-null callback;
hosts without it remain valid. The callback must return all requested bytes or
an error. Providers requiring unique or unpredictable IDs must fail if entropy
is unavailable, rather than substituting a timestamp or other weak value.
Providers should use this helper for metadata at offsets such as 1024 on
4K-logical-sector media instead of directly calling `read_at(1024, 512)`.
The helper adds no platform or previous-ABI dependency.


### Offline volume operations

The optional VOLUME tail in `infiltratr/filesystem_media_v2.h` exposes inspection, allocation runs, label updates, resizing, validation, repair, retirement of bad storage units and discard. An older client uses the unchanged format-capable VOLUME prefix. A newer client checks `ifs_fs_volume_media_v2` and the separate media capabilities before invoking an operation. No file namespace is required.

The target contains the existing V2 host and an optional provider format variant. A zero variant requests recognition. A historical format with ambiguous on-disk encoding may require an explicit producer variant for inspection or mutation. Labels have explicit byte lengths. An absent free-space flag means the storage format or host could not establish live free space. Cursors and physical ranges are partition-relative bytes. All mutation needs a verified exclusive, durable host lease. Retirement is idempotent and trim may touch only proven available space. A module can refuse an operation on a particular format revision. Cancellation before mutation returns `IFS_FS_BUSY`.

An offline provider with a mutable volume UUID may expose the size-negotiated identity suffix. Obtain it with `ifs_fs_volume_identity_v2`. Supply exactly sixteen UUID bytes in display order and an exclusive writable target. A provider may accept sixteen zero bytes to clear the identity. An earlier V2 consumer can still use the complete original offline operation table.

The optional format-profile suffix in `filesystem_format_choices_v2.h` enumerates provider-owned format variants, native geometry, display names, accepted request flags and expected probe results. Enumeration ends at `IFS_FS_END`. The default profile and its operation mask retain their V2 layout. Clients can request a read scan for defective allocation units only for choices that advertise `IFS_FS_FORMAT_SCAN_BAD_UNITS`.

`IfsFsMetadataV2.mask` uses the `IFS_FS_METADATA_*` field-presence bits. A
getter advertises only native fields it filled. A setter changes precisely the
selected fields and rejects bits it does not understand. Times are signed Unix
epoch nanoseconds at the interface and are range-checked when converted to a
format with coarser or narrower native timestamps.

### Optional native format parameters

`ifs_fs_format_options_v2` negotiates a size-checked extension of the existing format-choice table. The provider advertises support for an explicit inode count and/or a native filesystem name independent of the volume label. `IfsFsFormatRequestV2` retains the variant and flags; zero count or NULL name selects defaults. Invalid or unsupported parameters must fail before any media write. The original V2 volume formatter and format-choice prefix remain unchanged, so earlier providers and consumers continue to interoperate. No format-specific flag packing is required.

The optional `ifs_fs_volume_name_v2` suffix exposes mounted native filesystem-name get/set operations independently of the volume label and UUID. It requires the original mounted V2 lifecycle and volume query; offline media and UUID callbacks may be absent. The caller supplies a bounded string buffer and receives the actual name length. A setter must reject unsupported names before writing. The unchanged V2 prefix remains valid for older clients.

### Optional legacy name encoding

`IfsFsHostRuntimeV2.legacy_codepage` is an optional structure suffix, independent of host capability flags. A zero or absent field requests the native provider default. A nonzero numeric IBM/Microsoft code page selects the legacy encoding on formats that support it. UTF-8 remains the only Common path and returned-name encoding. Filesystems that do not store legacy byte-encoded names need not interpret this option. Providers with a legacy encoding must reject an unsupported explicit page before mounting or formatting; the page is not inferred from user locale or written to a format that lacks an encoding identifier. The entropy-only and original host prefixes remain valid.

Optional mounted inode accounting (`ifs_fs_volume_inodes_v2`) reports total and available native inode slots, including allocated root and open-but-unlinked inodes in total. Optional `ifs_fs_handle_append_v2` resolves EOF and writes within one provider operation gate, returning the actual starting byte offset and written count; errors must not report success. Neither extension alters the base V2 prefix or changes positional pwrite semantics. Unsupported providers return no negotiated extension.
