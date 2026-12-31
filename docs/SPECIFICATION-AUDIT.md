# NTFS specification audit

Reviewed 31 December 2026. **Full original-system compatibility remains open.** Common V2 is the interface. The format, its native implementations and their recovery behaviour determine these requirements.

| Evidence | Rows | Interpretation |
|---|---:|---|
| Native | 21 | The named operating system exercised this specific case in an exchange suite. Wider configurations remain separate. |
| Tested | 68 | Implementation with a reproducible fixture, independent utility or local regression. Native equivalence is unproven. |
| Partial | 39 | Only some cases work or qualification is incomplete. The result column identifies the gap. |
| Open | 4 | A function or an entire qualification target is missing. The nearest relevant path is given for review. |
| Total | 132 | Counts describe this inventory. They are neither weighted estimates nor an exhaustive count of OS behaviours. |

Rows have stable IDs within each section. Each statement applies only to the cases named. A test link identifies the procedure or the nearest implementation boundary. For new cases, require the corresponding job to finish on the exact source tree before counting an operating-system result. A green build by itself changes no classification.

### Reference set and evidence

The original targets under review are 1.2 for Windows NT 4.0, 3.0 for Windows 2000 and 3.1 from Windows XP onward. Earlier variants and later extensions are recorded separately. [Microsoft's NTFS overview](https://learn.microsoft.com/en-us/windows-server/storage/file-server/ntfs-overview), [historical description](https://learn.microsoft.com/en-us/troubleshoot/windows-client/backup-and-storage/fat-hpfs-and-ntfs-file-systems) and [functionality comparison](https://learn.microsoft.com/en-us/windows/win32/fileio/filesystem-functionality-comparison) set the behavioural scope. The public references do not specify every historical formatter, log transition or undocumented OS policy. This inventory cannot certify every original implementation.

[MS-FSCC §5.2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/a82e9105-2405-4e37-b2c3-28c773902d85) lists attribute types. [§5.3](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/b04c3bd0-79dc-4e58-b8ed-74f19fc2ea0a) lists reserved files. Both lists are covered below, including obsolete names. Field references use [Master File Table](https://learn.microsoft.com/en-us/windows/win32/devnotes/master-file-table), [FILE_RECORD_SEGMENT_HEADER](https://learn.microsoft.com/en-us/windows/win32/devnotes/file-record-segment-header) and [ATTRIBUTE_RECORD_HEADER](https://learn.microsoft.com/en-us/windows/win32/devnotes/attribute-record-header). The annotations distinguish production code from substitutes used only for testing.

[Baseline run 52746712910](https://github.com/Infiltrator-Projects/Filesystem-NTFS/actions/runs/52746712910) used [af136a4](https://github.com/Infiltrator-Projects/Filesystem-NTFS/commit/af136a443bbd65885f59200376009f8bd824167d). Current Windows evidence is Windows Server 2025 with disposable fixed virtual disks. It can upgrade the format. A native result in that environment does not qualify NT 4.0, Windows 2000 or XP. [Run 52753015161](https://github.com/Infiltrator-Projects/Filesystem-NTFS/actions/runs/52753015161) at [757d268](https://github.com/Infiltrator-Projects/Filesystem-NTFS/commit/757d268c34ff030e0aa62b5561cb22c9273de7b7) verified all 64 object ID bytes on both migrated disks with Windows. CHKDSK accepted all four returned images. Cross-checks using NTFS-3G and constructed checkpoint records are classified separately. [Table provenance](provenance/README.md) identifies the embedded format data.

## Version selection, historical variants and OS acceptance

Track the version in $Volume independently of the size and update sequence fields of every individual FILE. Original creation, mutation and repair require the matching OS on both media origins.

| ID | Evidence | Required behaviour | Audit result and remaining boundary | Code or test |
|---|---|---|---|---|
| V-01 | Partial | NTFS 1.0 and 1.1 | Selector 11 formats NT 3.1 media. A PCem NT 3.1 VHD passed a logged size repair and a full offline exchange. NTFS 1.0 creation, other active log shapes and original guest testing remain open. | [volume.hpp](../src/volume.hpp), [format.hpp](../src/format.hpp), [early-windows.hpp](../tests/early-windows.hpp), [HISTORICAL-MEDIA.md](../docs/HISTORICAL-MEDIA.md) |
| V-02 | Tested | NTFS 1.2 fresh format | Selector 12 creates short FILE headers, a 48-byte standard value, per-file security and the historical slot layout. | [format.hpp](../src/format.hpp), [historical.hpp](../tests/historical.hpp) |
| V-03 | Tested | NTFS 1.2 clean writes | Preserve the volume version, old attributes and fixups across links, streams and MFT growth in the exercised layouts. | [historical.hpp](../tests/historical.hpp), [historical-exchange.sh](../tests/historical-exchange.sh) |
| V-04 | Tested | NTFS 1.2 feature boundaries | Do not interpret type 0x40 as an object ID or enable 3.x sparse, reparse and EFS creation on this profile. | [format.hpp](../src/format.hpp), [historical.hpp](../tests/historical.hpp), [objects.hpp](../tests/objects.hpp) |
| V-05 | Partial | NT 4.0 original qualification | Archived NT 4.0 Terminal Server volume passed provider edits, cold reopen and cleanup. NT 4.0 returning the edits and checking both format origins remains open. | [HISTORICAL-MEDIA.md](../docs/HISTORICAL-MEDIA.md), [vhd-exchange.cpp](../tests/vhd-exchange.cpp) |
| V-06 | Tested | NTFS 3.0 fresh format | Selector 30 creates offset-42 records and shared metadata without the later uppercase information stream. | [format.hpp](../src/format.hpp), [historical.hpp](../tests/historical.hpp) |
| V-07 | Tested | NTFS 3.0 clean writes | Exercise FILE growth, named data, hard links and security. Check version retention on cold reopen. | [historical.hpp](../tests/historical.hpp), [historical-exchange.sh](../tests/historical-exchange.sh) |
| V-08 | Partial | Windows 2000 original qualification | Windows 2000 Advanced Server SP4 reference volume passes seven overlay mounts, file and stream writes, links, rename, truncation, cleanup and checks. Original guest edits and CHKDSK remain open. | [HISTORICAL-MEDIA.md](../docs/HISTORICAL-MEDIA.md), [vhd-exchange.cpp](../tests/vhd-exchange.cpp), [early-windows.hpp](../tests/early-windows.hpp) |
| V-09 | Partial | Historical system tables | Full case and attribute tables match the four NT 3.1 through Windows 2000 samples. System descriptors and NT 3.x boot layout have regression tests. Other OS builds, root policies and boot programs remain unqualified. | [historical_case.hpp](../src/historical_case.hpp), [historical_acl.hpp](../src/historical_acl.hpp), [early-windows.hpp](../tests/early-windows.hpp) |
| V-10 | Native | 3.1 current guest exchange | Windows and provider formats are each written in both directions, cold-opened and checked with CHKDSK. | [windows-vhd.ps1](../tests/windows-vhd.ps1), [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| V-11 | Partial | First 3.1 implementations | Archived XP SP2 and Server 2003 SP1 disks passed overlay edits, cold reads and cleanup. Original OS return and CHKDSK remain open. | [HISTORICAL-MEDIA.md](../docs/HISTORICAL-MEDIA.md), [vhd-exchange.cpp](../tests/vhd-exchange.cpp) |
| V-12 | Native | Windows migration from 1.2 | Exercise current Windows conversion to 3.1 with older user records retained below the new allocation floor. | [windows-exchange.cpp](../tests/windows-exchange.cpp), [windows-vhd.ps1](../tests/windows-vhd.ps1) |
| V-13 | Native | Windows edits on 3.0 | Exercise current Windows edits with a retained 3.0 version and mixed header lengths. Check both styles after MFT growth. | [windows-exchange.cpp](../tests/windows-exchange.cpp), [windows-vhd.ps1](../tests/windows-vhd.ps1) |
| V-14 | Tested | Invalid mixtures | Reject incorrect physical file numbers and mixtures missing native checkpoint evidence before writing. | [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| V-15 | Partial | In-place format conversion | Preserve Windows upgrades. Explicitly migrate the NT 4.0 case table for later Windows after checking all stored names and index keys. Roll back on returned I/O errors. The full volume revision conversion still uses Windows. | [case_upgrade.hpp](../src/case_upgrade.hpp), [early-windows.hpp](../tests/early-windows.hpp), [windows-exchange.cpp](../tests/windows-exchange.cpp) |

## Boot record, volume geometry and limits

Use the Microsoft overview sections on size and file names and the volume structures described by [NTFS technical references](https://flatcap.github.io/linux-ntfs/ntfs/). A virtual upper-bound test does not imply a full-size Windows deployment.

| ID | Evidence | Required behaviour | Audit result and remaining boundary | Code or test |
|---|---|---|---|---|
| G-01 | Tested | Boot parameter block | Check OEM identifier, sector fields, power-of-two cluster geometry, volume size, record encoding and terminal signature. | [volume.hpp](../src/volume.hpp), [test_probe.c](../tests/test_probe.c) |
| G-02 | Tested | MFT location and mirror | Bound the primary and mirror cluster addresses and derive FILE record spans before reading the tables. | [volume.hpp](../src/volume.hpp), [mirror.hpp](../tests/mirror.hpp) |
| G-03 | Native | $Boot and alternate sector | Current Windows mounts the generated volume and checks the formatted layout. No native Windows installation is implied. | [format.hpp](../src/format.hpp), [windows-vhd.ps1](../tests/windows-vhd.ps1) |
| G-04 | Tested | Backup boot recovery | Recover a zeroed primary or secondary and seven single-field failures at the last sector or the verified NT 3.x midpoint. Reject stale competitors and valid copies that disagree. Test write and flush interrupts and byte-exact cold recovery. | [boot_recovery.hpp](../src/boot_recovery.hpp), [boot-recovery.hpp](../tests/boot-recovery.hpp), [early-windows.hpp](../tests/early-windows.hpp) |
| G-05 | Tested | Sector choices | Format and reopen 512, 1024, 2048 and 4096-byte sectors. Exercise repair across all four sizes. | [historical.hpp](../tests/historical.hpp), [mirror.hpp](../tests/mirror.hpp) |
| G-06 | Tested | Cluster variants | Cross-check 13 sector and cluster combinations with NTFS-3G, covering supported clusters from 512 through 65536 bytes. | [native-clusters.cpp](../tests/native-clusters.cpp), [native-clusters.sh](../tests/native-clusters.sh) |
| G-07 | Native | Larger clusters | Windows Server 2025 read, edited and checked volumes with 8 KB, 64 KB, 128 KB and 2 MB units from both formatters in run 52795968743. Both builds reopened them. The 8 PB address-space fixture is synthetic. | [format.hpp](../src/format.hpp), [relocation.hpp](../src/relocation.hpp), [large-units.cpp](../tests/large-units.cpp), [windows-vhd.ps1](../tests/windows-vhd.ps1), [resize.hpp](../tests/resize.hpp), [limits.cpp](../tests/limits.cpp) |
| G-08 | Tested | Upper and lower format boundary | The 3.1 format profile spans 8 MB to 8 PB in binary units. Sparse-host tests exercise 256 TB and 8 PB with 4,294,967,295 clusters, and reject the next sector. Earlier formats retain the 256 TB bound. | [limits.cpp](../tests/limits.cpp), [format.hpp](../src/format.hpp) |
| G-09 | Partial | Mounting large filesystems | Mounted FILE storage is capped at 256 MB and the volume bitmap at 512 MB. Current tests cannot establish unrestricted native capacity. | [volume.hpp](../src/volume.hpp) |
| G-10 | Partial | File size and fragmentation limits | The implementation is constrained by memory, mapping pairs, record and list sizes. Full Windows maximum file size and fragmentation tests remain open. | [streams.hpp](../src/streams.hpp), [lists.hpp](../src/lists.hpp) |
| G-11 | Tested | $Volume and $VOLUME_NAME | Validate UTF-16 label size through 128 units and preserve native serial identity on label changes. | [format.hpp](../src/format.hpp), [test_contract.cpp](../tests/test_contract.cpp) |
| G-12 | Tested | $VOLUME_INFORMATION | Read major and minor revisions, preserve recognised state bits and refuse unsupported states before editing. | [volume.hpp](../src/volume.hpp), [historical.hpp](../tests/historical.hpp) |
| G-13 | Partial | Booting Windows | The signed EFI payload and distribution kernel test exercises the provider read path. Native Windows system-disk boot and recovery remain unqualified. | [uefi.sh](../tests/uefi.sh) |
| G-14 | Tested | Primary boot repair | Revalidate a matching end-of-volume copy, $Boot mapping, MFT, mirror, journal and allocation. Test seven fields and two interrupted recoveries on all three versions and four sector sizes. | [boot-recovery.hpp](../tests/boot-recovery.hpp), [windows-exchange.cpp](../tests/windows-exchange.cpp) |

## Metadata files and FILE record layout

Cover the master table, reserved files and attribute record fields from MS-FSCC and the three Microsoft record descriptions. Extension catalogues have separate rows below.

| ID | Evidence | Required behaviour | Audit result and remaining boundary | Code or test |
|---|---|---|---|---|
| M-01 | Native | $MFT base records | Open, edit, grow and return the table to current Windows. Check active slot and sequence references. | [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| M-02 | Tested | $MFT bitmap | Reserve and reuse FILE slots, retain native sequence numbers and grow the bitmap on supported media. | [writer.hpp](../src/writer.hpp), [mft-list.cpp](../tests/mft-list.cpp) |
| M-03 | Native | $MFT continuation | Use the reserved continuation record and return generated MFT test disks to Windows. | [mft-list.cpp](../tests/mft-list.cpp), [windows-vhd.ps1](../tests/windows-vhd.ps1) |
| M-04 | Tested | External MFT list growth | Stage the replacement list before retiring the old mapping. Cold retry after interruption and check the reserved slot. | [mft-list.cpp](../tests/mft-list.cpp) |
| M-05 | Partial | Unrestricted MFT growth | A free reserved record, suitable bitmap segment and staging space are still required. Padded nonstandard mappings are refused. | [writer.hpp](../src/writer.hpp), [mft-list.cpp](../tests/mft-list.cpp) |
| M-06 | Tested | $MFTMirr repair | Repair damaged backup sectors only with a verified primary, repeat the evidence check and interrupt each transfer and flush. | [mirror.hpp](../tests/mirror.hpp) |
| M-07 | Partial | Primary MFT reconstruction | Restore torn primary records 0 through 3 from the verified mirror when the protected header and all surviving payloads agree. Lost headers, unmirrored records and missing MFT extents remain open. | [relocation.hpp](../src/relocation.hpp), [volume.hpp](../src/volume.hpp), [mirror.hpp](../tests/mirror.hpp), [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| M-08 | Tested | FILE fixups | Restore every protected sector tail before parsing. Regenerate update sequences on save, including data crossing a protected word. | [records.hpp](../src/records.hpp), [continuations.hpp](../tests/continuations.hpp) |
| M-09 | Tested | Short-header references | Derive the physical number for old records and protect the bytes occupied by the sequence array during output. | [records.hpp](../src/records.hpp), [historical.hpp](../tests/historical.hpp) |
| M-10 | Tested | Resident attribute header | Validate length, instance, name location and content offsets in record bounds. Reject invalid singleton combinations. | [records.hpp](../src/records.hpp), [test_contract.cpp](../tests/test_contract.cpp) |
| M-11 | Tested | Nonresident header | Check VCN ranges, logical, initialised and allocated sizes, mapping-pair offsets and volume bounds. | [records.hpp](../src/records.hpp), [continuations.hpp](../tests/continuations.hpp) |
| M-12 | Tested | Mapping pairs | Process variable-length runs, signed relative positions, holes and physical extent changes across continuations. | [continuations.hpp](../tests/continuations.hpp), [mapped.sh](../tests/mapped.sh) |
| M-13 | Tested | $ATTRIBUTE_LIST identity | Verify type, UTF-16 name, base reference, sequence, instance and VCN continuity across resident and nonresident lists. | [lists.hpp](../src/lists.hpp), [listed.cpp](../tests/listed.cpp) |
| M-14 | Tested | User extension records | Create and remove extension records as named streams change. Preserve links and data on collapse to the base record. | [listed.cpp](../tests/listed.cpp), [listed-recovery.cpp](../tests/listed-recovery.cpp) |
| M-15 | Partial | List and system-file scope | Lists are bounded at 256 KB. Listed system records below 16 other than the supported MFT case remain unsupported. | [lists.hpp](../src/lists.hpp) |
| M-16 | Tested | $AttrDef | Write checked-in attribute definitions and select the legacy adjustments on 1.2. This tests the generated layouts only. | [format.hpp](../src/format.hpp), [historical.hpp](../tests/historical.hpp) |
| M-17 | Partial | $BadClus and bad-cluster accounting | Scan free clusters on request, isolate sector failures and require matching repeat scans before reserving clusters in $BadClus and $Bitmap. Preserve existing runs across resize. Live hot fixing and recovery of unreadable user data remain open. | [defects.hpp](../src/defects.hpp), [resize.hpp](../src/resize.hpp), [bad-clusters.hpp](../tests/bad-clusters.hpp), [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| M-18 | Tested | $Bitmap volume ownership | Compare every live claim with the cluster map and reject duplications. Handle the partially used final byte. | [relocation.hpp](../src/relocation.hpp), [test_contract.cpp](../tests/test_contract.cpp) |
| M-19 | Tested | $BITMAP attribute | Update the MFT and supported index allocation bitmaps when records or INDX pages change. | [writer.hpp](../src/writer.hpp), [index.hpp](../src/index.hpp) |
| M-20 | Native | Root directory and $Extend | Use the native root and extension catalogue. Protect reserved records during user writes and mixed-header expansion. | [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| M-21 | Partial | $VOLUME_VERSION and $SYMBOLIC_LINK | Read the 8-byte version and preserve opaque legacy link data across edits. Distinguish 1.x types 0x40 and 0xc0 from 3.x object IDs and reparse points. Original link semantics are unverified. | [legacy values](../src/legacy_attrs.hpp), [synthetic records](../tests/legacy_attrs.hpp) |
| M-22 | Partial | $PROPERTY_SET | Read, replace and remove an existing unnamed 0xf0 value on legacy user files. Exercise synthetic records and cold reopen. No invented formatter entry, semantic decoder or original-system exchange. | [values](../src/legacy_attrs.hpp), [fixtures](../tests/legacy_attrs.hpp) |

## Directory indexes, naming and links

Cover $FILE_NAME, $UpCase, $INDEX_ROOT and $INDEX_ALLOCATION. Distinguish physical names, DOS aliases, links and path parsing.

| ID | Evidence | Required behaviour | Audit result and remaining boundary | Code or test |
|---|---|---|---|---|
| D-01 | Native | $FILE_NAME and parent reference | Keep names and parent references consistent after creating, moving and deleting entries on return volumes. | [windows-exchange.cpp](../tests/windows-exchange.cpp), [windows-vhd.ps1](../tests/windows-vhd.ps1) |
| D-02 | Tested | $UpCase and name ordering | Use the complete on-volume 65536-entry mapping for case comparison. Exercise collisions and preserved spelling. | [volume.hpp](../src/volume.hpp), [native_metadata.hpp](../tests/native_metadata.hpp) |
| D-03 | Partial | Unicode and case-sensitive directories | UTF-8 and UTF-16 conversion supports supplementary characters. Native per-directory case sensitivity and all POSIX-only names remain unqualified. | [base.hpp](../src/base.hpp), [volume.hpp](../src/volume.hpp) |
| D-04 | Partial | Path and component limits | The provider advertises 255 UTF-16 units per component. Namespace prefixes, trailing dots, reserved Win32 names and long path policy require full OS testing. | [base.hpp](../src/base.hpp), [provider.cpp](../src/provider.cpp) |
| D-05 | Tested | $INDEX_ROOT | Construct resident roots, collate keys and promote actual separators into internal nodes. | [index.hpp](../src/index.hpp), [deep.cpp](../tests/deep.cpp) |
| D-06 | Tested | $INDEX_ALLOCATION | Pack 4096-byte INDX pages, retain balanced leaf depth, validate fixups and exercise split allocation runs. | [deep.cpp](../tests/deep.cpp), [deep.sh](../tests/deep.sh) |
| D-07 | Tested | Index shrink | Rebuild parent entries and reclaim surplus pages as keys disappear. Check ordered walks after changes. | [deep.py](../tests/deep.py), [deep.cpp](../tests/deep.cpp) |
| D-08 | Tested | Index limits | Grow the key storage, page plan and allocation bitmap from the disk and host limits. Check 32,768 maximal names and 5,464 pages, nonresident bitmap, edits and cold reopen. Preserve per-directory pages of 512 through 65,536 bytes at each power of two. The MFT and available host resources still limit scale. | [index.hpp](../src/index.hpp), [writer.hpp](../src/writer.hpp), [large-index.cpp](../tests/large-index.cpp), [deep.sh](../tests/deep.sh) |
| D-09 | Native | Hard-link identity | Mutations through one name remain visible through other aliases and named streams on both sides of a Windows exchange. | [windows-exchange.cpp](../tests/windows-exchange.cpp), [windows-vhd.ps1](../tests/windows-vhd.ps1) |
| D-10 | Partial | Link ceiling and open deletion | Local open handles block unlink through any hard link. Renames and writes retain the same identity. Windows share-delete, pending deletion, every link boundary and replacement remain open. | [writer.hpp](../src/writer.hpp), [handles.hpp](../src/handles.hpp), [handles.hpp](../tests/handles.hpp) |
| D-11 | Native | 8.3 and paired names | Verify explicit aliases, shared long and short names and retention after linked edits on current Windows. | [windows-exchange.cpp](../tests/windows-exchange.cpp), [windows-vhd.ps1](../tests/windows-vhd.ps1) |
| D-12 | Partial | DOS alias generation | Optional combined or paired 8.3 generation, numbered and checksum collisions, explicit OEM aliases, linked moves and alias deletion. Fifteen single-byte OEM pages have explicit alias tests. Best-fit mappings, double-byte pages and full policy equivalence remain open. | [shortnames.hpp](../src/shortnames.hpp), [writer.hpp](../src/writer.hpp), [shortnames.hpp](../tests/shortnames.hpp), [windows-vhd.ps1](../tests/windows-vhd.ps1) |
| D-13 | Tested | Directory operations | Create nested paths, reject nonempty removal and cycles, and update both parents in moves. | [test_contract.cpp](../tests/test_contract.cpp), [writer.hpp](../src/writer.hpp) |
| D-14 | Tested | Lookup by native identifier | Open live user files and directories by sequence-qualified 64-bit reference and 3.x object ID. Verify the directory link, reject stale slots and retain handles across moves. ID locators are private to this provider. Full Win32 namespace policy is tracked by D-04. | [handles.hpp](../src/handles.hpp), [object_id.hpp](../src/object_id.hpp), [handles.hpp](../tests/handles.hpp), [windows-vhd.ps1](../tests/windows-vhd.ps1) |

## File attributes, streams and storage

Compare MS-FSCC §5.2 and the Windows functionality table sections on allocation and compression. Verify both the payload and its representation after reopening.

| ID | Evidence | Required behaviour | Audit result and remaining boundary | Code or test |
|---|---|---|---|---|
| A-01 | Native | $DATA resident and external | Windows reads provider-created files and writes to them. Return checks include data, directory metadata and stream identity. | [windows-vhd.ps1](../tests/windows-vhd.ps1), [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| A-02 | Native | Named $DATA | Create, replace and append named streams from both sides. Reopen them by name independently of the unnamed stream. | [windows-vhd.ps1](../tests/windows-vhd.ps1), [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| A-03 | Tested | Stream enumeration and deletion | List and remove streams on files with extension records. Collapse an unneeded list and release storage. | [listed.cpp](../tests/listed.cpp), [streams.hpp](../src/streams.hpp) |
| A-04 | Tested | End of file and valid data | Read unwritten tails as zero, grow and truncate across storage changes and check payload after reopen. | [test_contract.cpp](../tests/test_contract.cpp), [replay.hpp](../tests/replay.hpp) |
| A-05 | Partial | Preallocation and valid-data controls | Reserve and shrink dense allocation independently of EOF. Read the valid-data length and zero resident, external, sparse, compressed and listed data. Privileged valid-data changes and full native Windows qualification remain open. | [provider.cpp](../src/provider.cpp), [writer.hpp](../src/writer.hpp), [pack.hpp](../src/pack.hpp), [space.hpp](../tests/space.hpp) |
| A-06 | Native | Sparse data | Verify zero gaps, allocated ranges, attribute changes and native return reads on the supported profile. | [windows-vhd.ps1](../tests/windows-vhd.ps1), [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| A-07 | Tested | Sparse geometry | Exercise eight allocation sizes, holes at run boundaries and interrupted remapping before comparing independent output. | [sparse.cpp](../tests/sparse.cpp), [mapped.sh](../tests/mapped.sh) |
| A-08 | Native | LZNT1 files | Read and change compressed data and streams. Check the results with Windows and compare decompressed contents. | [windows-vhd.ps1](../tests/windows-vhd.ps1), [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| A-09 | Tested | Compression units | Cover independent compressed, partial and uncompressed units and four cluster sizes, including interrupted remapping. | [compression.cpp](../tests/compression.cpp), [mapped.sh](../tests/mapped.sh) |
| A-10 | Native | Directory compression inheritance | Exercise changes to directory policy, new files and subdirectories and retained policies on Windows return. | [windows-vhd.ps1](../tests/windows-vhd.ps1), [encoding.hpp](../tests/encoding.hpp) |
| A-11 | Partial | Combined stream policies | Reject incompatible requests. Full mixed sparse, partial compression and fragmented stream edge cases remain unqualified. | [streams.hpp](../src/streams.hpp), [compression.hpp](../src/compression.hpp) |
| A-12 | Tested | $STANDARD_INFORMATION times | Read and set four timestamps at 100 ns precision. Check timestamp replay independently of other resident fields. | [test_contract.cpp](../tests/test_contract.cpp), [replay.hpp](../tests/replay.hpp) |
| A-13 | Partial | Time and file flags | Set read-only, hidden, system, archive and not-content-indexed bits. Native delayed access time and all other attributes remain unqualified. | [native_metadata.hpp](../src/native_metadata.hpp), [writer.hpp](../src/writer.hpp) |
| A-14 | Native | $EA and $EA_INFORMATION | Exchange native EA records and summary data using Windows EA operations, including provider-origin and guest-origin files. | [windows-vhd.ps1](../tests/windows-vhd.ps1), [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| A-15 | Partial | EA boundary behaviour | Selective ASCII and fifteen OEM page updates, removal, duplicate and 65536-byte boundary checks. Other OEM pages and the full system policy remain open. | [native_metadata.hpp](../src/native_metadata.hpp), [native_metadata.hpp](../tests/native_metadata.hpp), [shortnames.hpp](../tests/shortnames.hpp), [windows-vhd.ps1](../tests/windows-vhd.ps1) |

## Object identity and reparse points

Use [FILE_OBJECTID_BUFFER](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ns-winioctl-file_objectid_buffer), [MS-FSA object creation](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/63dff554-eabf-4c95-88ac-112523b04c06) and the [object index layout](https://flatcap.github.io/linux-ntfs/ntfs/files/objid.html). The public control and the on-disk record have different sizes.

| ID | Evidence | Required behaviour | Audit result and remaining boundary | Code or test |
|---|---|---|---|---|
| O-01 | Tested | $OBJECT_ID | Store exactly 16 identity bytes on an eligible 3.x file or directory. Read all 64 bytes through the metadata interface. | [object_id.hpp](../src/object_id.hpp), [objects.hpp](../tests/objects.hpp) |
| O-02 | Tested | $Extend/$ObjId and $O | Collate four unsigned words and store a sequence-qualified reference plus the 48-byte extended value. Split and collapse the index. | [object_id.hpp](../src/object_id.hpp), [catalogs.hpp](../src/catalogs.hpp) |
| O-03 | Tested | Set and collision behaviour | Refuse an existing association or duplicate key before changing storage. Support explicit removal and reuse. | [objects.hpp](../tests/objects.hpp) |
| O-04 | Tested | Extended tracking information | Change just the extended field. The independent implementation reads it back with 60 other keys in a multi-page index. | [object-fixture.c](../tests/object-fixture.c), [object-exchange.cpp](../tests/object-exchange.cpp) |
| O-05 | Tested | Identity lifecycle | Keep the identity across rename and non-final unlink. Retire it on last unlink, including files with extension records. | [objects.hpp](../tests/objects.hpp), [expansion.hpp](../src/expansion.hpp) |
| O-06 | Tested | Stale sequence rejection | Check both directions against live attributes. Reject a stale FILE reference on lookup, deletion and volume check with no writes. | [objects.hpp](../tests/objects.hpp), [object_id.hpp](../src/object_id.hpp) |
| O-07 | Native | Current Windows object exchange | Use a Windows-created ID, verify it through a renamed alias and require Windows to retrieve the new 64-byte provider buffer on return. | [windows-vhd.ps1](../tests/windows-vhd.ps1), [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| O-08 | Partial | Create or get and tracking service | Generate or reuse object IDs, retain birth fields, detect collisions and respect hard links. Cross-volume tracking, reconciliation after partial index writes and the distributed tracking service remain open. | [object_id.hpp](../src/object_id.hpp), [objects.hpp](../tests/objects.hpp), [windows-exchange.cpp](../tests/windows-exchange.cpp), [windows-vhd.ps1](../tests/windows-vhd.ps1) |
| O-09 | Native | $REPARSE_POINT and $Extend/$Reparse | Exchange relative file links and junctions. Keep the native tag and index consistent with the file reference. | [windows-vhd.ps1](../tests/windows-vhd.ps1), [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| O-10 | Tested | Link path encoding | Compare substitute and display names with different offsets, Unicode surrogate pairs and drive-qualified targets. | [reparse.cpp](../tests/reparse.cpp), [reparse-fixture.c](../tests/reparse-fixture.c) |
| O-11 | Tested | Reparse index growth | Exercise creation, rename and removal in an index spanning many keys. Reopen and verify targets. | [reparse.cpp](../tests/reparse.cpp), [catalogs.hpp](../src/catalogs.hpp) |
| O-12 | Partial | Other tags and link traversal | Only supported tags are interpreted for edits. Generic reparse handlers, provider traversal and namespace redirection are not complete. | [catalogs.hpp](../src/catalogs.hpp), [volume.hpp](../src/volume.hpp) |

## Descriptors, access control and encrypted data

Cover MS-FSCC security and utility attributes. Host identity and credentials are inputs to the filesystem. The module does not load a separate filesystem or cryptography library.

| ID | Evidence | Required behaviour | Audit result and remaining boundary | Code or test |
|---|---|---|---|---|
| S-01 | Tested | $SECURITY_DESCRIPTOR | Read and retain legacy per-file self-relative descriptors on 1.2. Verify the owner, group and access control components. | [historical.hpp](../tests/historical.hpp), [security.cpp](../tests/security.cpp) |
| S-02 | Tested | $Secure and $SDS | Maintain both descriptor copies, use an existing matching ID where possible and protect unrelated files. | [security.cpp](../tests/security.cpp), [security.hpp](../src/security.hpp) |
| S-03 | Tested | $SII and $SDH | Maintain the security-ID and hash indexes and check their ordering after descriptor changes. | [security.cpp](../tests/security.cpp), [catalogs.hpp](../src/catalogs.hpp) |
| S-04 | Tested | Descriptor representation | Accept bounded self-relative descriptors up to 64 KB. Check component lengths, identifiers and ACE order. | [security.hpp](../src/security.hpp), [security.hpp](../tests/security.hpp) |
| S-05 | Tested | DACL and SACL inheritance | Exercise file and directory propagation, inherit-only, no-propagate, generic rights and creator substitution. | [inherit.hpp](../src/inherit.hpp), [security.hpp](../tests/security.hpp) |
| S-06 | Partial | Special inheritance rules | Compound and inherited-object GUID restrictions and complete recursive replacement are not implemented. | [inherit.hpp](../src/inherit.hpp) |
| S-07 | Partial | Token-dependent creation | Mount-scoped creator owner, group and fallback ACLs. Exercise multiple generations of placeholder SID substitution with quotas. Effective token privileges, impersonation and access checks remain host-dependent. | [inheritance](../src/inherit.hpp), [lease](../src/provider.cpp), [tests](../tests/creator.hpp) |
| S-08 | Native | $LOGGED_UTILITY_STREAM and $EFS | Windows opens a newly encrypted provider file with its matching certificate and appends data. Preserve native envelopes during unrelated edits. | [windows-efs.cpp](../tests/windows-efs.cpp), [windows-efs.ps1](../tests/windows-efs.ps1) |
| S-09 | Tested | EFS multi-stream conversion | Check conversion of named and unnamed data, fragmented runs, attribute lists and refusal without matching host credentials. | [efs.cpp](../tests/efs.cpp), [efs.hpp](../src/efs.hpp) |
| S-10 | Partial | Earlier EFS formats | The import path supports selected historical data with authorised host credentials. Native legacy creation and original releases still need qualification. | [efs_legacy.hpp](../src/efs_legacy.hpp), [efs.cpp](../tests/efs.cpp) |
| S-11 | Partial | EFS policy and certificates | The host supplies authenticated file keys and native envelopes. Full Windows certificate management, directory policy and recovery-agent workflows remain outside the implemented provider. | [efs.hpp](../src/efs.hpp) |

## Logging and recovery

The NTFS metadata log, the user-visible change journal and transactional NTFS are separate. The replay harness injects controlled records after a Windows checkpoint. These cases do not demonstrate general recovery after an uncontrolled Windows crash.

| ID | Evidence | Required behaviour | Audit result and remaining boundary | Code or test |
|---|---|---|---|---|
| L-01 | Native | $LogFile clean exchange | Windows initialises the log. Ordinary offline edits preserve the returned clean checkpoint and allow remount and CHKDSK. | [windows-exchange.cpp](../tests/windows-exchange.cpp), [windows-vhd.ps1](../tests/windows-vhd.ps1) |
| L-02 | Tested | Restart validation | Check both restart pages, client geometry, matching evidence and fixups. Suppress read-only access to pending changes. | [relocation.hpp](../src/relocation.hpp), [replay.hpp](../tests/replay.hpp) |
| L-03 | Tested | LFS 1.1 transaction walk | Check page groups, logical addresses, previous and undo chains, circular wrap and split records after an empty checkpoint. | [log_replay.hpp](../src/log_replay.hpp), [replay.hpp](../tests/replay.hpp) |
| L-04 | Tested | LFS 2.0 page banks | Validate mirrored tails and logical page positions. Recover only proven damaged pages and reject competing copies. | [replay.hpp](../tests/replay.hpp) |
| L-05 | Tested | Multi-page records | Test three pages including a continuation-only middle page with redo, undo and cold retry. | [continuations.hpp](../tests/continuations.hpp) |
| L-06 | Tested | Transaction concurrency | Exercise independent committed and uncommitted updates and disjoint ranges in one FILE. Reject unsupported overlaps. | [replay.hpp](../tests/replay.hpp) |
| L-07 | Tested | Resident updates | Redo or undo named attribute creation, deletion, suffix append and truncate on uniform long records. Check before and after bytes. | [replay.hpp](../tests/replay.hpp) |
| L-08 | Tested | Size and timestamp updates | Check limited nonresident sizes with zero extension and updates to the four standard time fields. | [replay.hpp](../tests/replay.hpp) |
| L-09 | Tested | Mixed-header LFS 1.1 | Apply bounded, equal-size resident changes on short and long FILE records from two Windows-returned media origins. Test six interrupted barriers per image. | [replay.hpp](../tests/replay.hpp), [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| L-10 | Partial | Older log layouts | Recover an NT 3.1 committed size update, recognise the NT 4.0 closed checkpoint and verify a Windows 2000 active metadata checkpoint on archived media. Other NT 3.x active logs and mixed LFS 2.0 remain outstanding. | [log_v10.hpp](../src/log_v10.hpp), [log_v10.hpp](../tests/log_v10.hpp), [checkpoint.hpp](../src/checkpoint.hpp), [HISTORICAL-MEDIA.md](../docs/HISTORICAL-MEDIA.md) |
| L-11 | Tested | Checkpoint restart idempotence | Flush FILE changes first, publish replacement checkpoints then restart copies and repeat after individual barrier failures. | [replay.hpp](../tests/replay.hpp) |
| L-12 | Partial | General replay coverage | Nonempty restart tables, arbitrary open-attribute state, allocation bitmap and general index operations, conflicting history and independent dirty flags remain unsupported. | [log_replay.hpp](../src/log_replay.hpp) |
| L-13 | Open | Full native write-ahead log generation | The offline writer uses staged updates and barriers. It does not emit the native transaction history for arbitrary foreground changes. | [writer.hpp](../src/writer.hpp) |
| L-14 | Partial | Arbitrary crash recovery | No complete original-OS power-loss corpus for every operation. A rejected log cannot be classified as successful recovery. | [relocation.hpp](../src/relocation.hpp), [replay.hpp](../tests/replay.hpp) |
| L-15 | Partial | $Extend/$UsnJrnl | Create, query, append V2 records with file USNs, enumerate by cursor, trim sparse pages, resize and delete. Cold tests on 3.0 and 3.1 at both sector sizes. Windows read the provider journal, appended native records and passed CHKDSK on both origins. General fragmented journals, V4, all native reason accumulation and crash recovery remain open. | [usn.hpp](../src/usn.hpp), [lifecycle](../tests/usn.hpp), [exchange](../tests/usn-exchange.cpp), [Windows](../tests/windows-vhd.ps1) |
| L-16 | Open | $TXF_DATA and transaction manager | No general TxF implementation for $RmMetadata, $Tops, $Txf or $TxfLog and no transaction enlistment. | [volume.hpp](../src/volume.hpp) |

## Administration, space management and repair

Use the Windows functionality table sections on limits and quotas and [change journals](https://learn.microsoft.com/en-us/windows/win32/fileio/change-journals). Directory-level server quotas, VSS orchestration and redirector behaviour are distinct from the volume structures.

| ID | Evidence | Required behaviour | Audit result and remaining boundary | Code or test |
|---|---|---|---|---|
| Q-01 | Partial | $Extend/$Quota catalogue | Read, validate and rebuild the paired $O and $Q version 2 indexes. Test SID allocation and growth into external pages. Windows changed quotas on both volume origins and accepted the returned edits. Mixed legacy records and pending deletion state still require native maintenance. | [quotas.hpp](../src/quotas.hpp), [catalogs.hpp](../src/catalogs.hpp) |
| Q-02 | Partial | Per-user quotas | Reconcile owner SID, record and stream charges. Track or enforce defaults and per-owner limits. Test thresholds, ACL transfers, named data, links and denial. Live warning delivery, native rebuild states and arbitrary historical conversions remain unqualified. | [tests](../tests/quotas.hpp), [exchange](../tests/quota-exchange.cpp) |
| Q-03 | Open | $Config, $Delete, $Repair and $Repair.log | No Windows self-healing or repair-queue implementation for these additional reserved names. | [volume.hpp](../src/volume.hpp) |
| Q-04 | Tested | Allocation enumeration | Report partition-relative used and free ranges and map resident, sparse and remote extents. | [maintenance.hpp](../tests/maintenance.hpp), [test_contract.cpp](../tests/test_contract.cpp) |
| Q-05 | Tested | Relocation and free-space policy | Exercise contiguous placement and a free growth gap, verify contents before publication and recheck after remount. | [move_extents.hpp](../src/move_extents.hpp), [test_contract.cpp](../tests/test_contract.cpp) |
| Q-06 | Tested | Fragmented and listed files | Repack supported mapping pairs without losing extension identity and compare independently after moving the data. | [listed-recovery.cpp](../tests/listed-recovery.cpp), [native-clusters.cpp](../tests/native-clusters.cpp) |
| Q-07 | Partial | Relocation recovery | Reclaim only a unique byte-matched surplus allocation with proven ownership. Ambiguity and arbitrary partial writes remain unresolved. | [relocation.hpp](../src/relocation.hpp), [process-exits.cpp](../tests/process-exits.cpp) |
| Q-08 | Tested | Scrub, trim and synchronisation | Use host barriers and a freshly audited free map for discard. Scrub checks structure and readability, without a general data checksum. | [maintenance.hpp](../tests/maintenance.hpp) |
| Q-09 | Partial | Native file-system check | Mirror, object association and ownership checks are implemented. General CHKDSK-equivalent recovery for lost clusters, orphan records, indexes and security descriptors is outstanding. | [relocation.hpp](../src/relocation.hpp) |
| Q-10 | Partial | Volume expansion and shrink | Grow and shrink offline, move the allocation map, MFT mirror and clean log when needed, resize the bad-cluster stream and update the root index and both boot copies. Move user DATA, named streams and directory indexes below the new boundary. Check sparse and compressed data, aliases, rollback and a cold mount with the smaller host window. Other system attributes, fragmented destinations, online changes and power failure recovery remain open. | [resize.hpp](../src/resize.hpp), [resize.hpp](../tests/resize.hpp), [windows-exchange.cpp](../tests/windows-exchange.cpp) |
| Q-11 | Partial | Online operating-system semantics | Positioned handles and directory cursors work within a mounted session. Offline exclusive writes cannot establish native cache, oplock, share-mode, mapping or concurrent open semantics. | [provider.cpp](../src/provider.cpp), [handles.hpp](../src/handles.hpp), [handles.hpp](../tests/handles.hpp) |
| Q-12 | Open | Physical system qualification | No complete original Windows system boot, real firmware or physical power-loss qualification across all revisions. | [uefi.sh](../tests/uefi.sh) |
| Q-13 | Tested | Partition boundaries | Verify host GPT planning and backup-before-primary publication separately from the original NTFS structures. | [gpt.hpp](../src/gpt.hpp), [test_contract.cpp](../tests/test_contract.cpp) |

## Reproducing the assessment

Run `make check` and `make PROFILE=aggressive check` in separate build trees. The [release workflow](../.github/workflows/native-release.yml) records the guest jobs, input production, return checks and package comparison. Use its checkout SHA and job logs together. The [ledger check](../tests/check-audit.sh) verifies unique IDs, row counts, classifications and local evidence paths. It cannot establish semantic conformance.

The production [Makefile](../Makefile) compiles freestanding C++20 using repository headers and compiler intrinsics. The [ELF check](../tests/check-single-driver.sh) inspects the single provider. [Package checks](../tests/packages.sh) exercise both profiles. The [release installer](../packaging/bootstrap.in) carries source and a digest. Its build is compared byte-for-byte with the native DEB while Git and download commands are blocked. These checks are outside the feature counts. Building needs the toolchain. Packaging and installation need the local shell and packaging utilities. Emulators, guest systems and reference tools are test equipment only.

For each unresolved row retain the native input, expected bytes or behaviour, the observed failure and a minimal reproducer. Promote it only after both media origins, clean reopen and the applicable native consistency check succeed. A supported refusal protects the disk but does not implement the missing operation.
