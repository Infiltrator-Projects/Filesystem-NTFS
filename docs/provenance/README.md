# Origin of the NTFS tables

The previous format engine incorporated NTFS-3G revision [78414d93613532fd82f3a82aba5d4a1c32898781](https://github.com/tuxera/ntfs-3g/tree/78414d93613532fd82f3a82aba5d4a1c32898781/ntfsprogs). AUTHORS and COPYING preserve the upstream credit and licence.

The data in [native_tables.hpp](../../src/native_tables.hpp) comes from an empty NTFS 3.1 volume made by the released 1.0.42 provider. It contains attribute definitions, security descriptors, initial security and quota indexes, empty index roots and the uppercase mapping. The quota creation time is normalised. A compact list of nonidentity ranges reconstructs the uppercase table. The C++ provider creates the boot record, file records, runlists, directory indexes, allocation maps and mirrors for each volume.

The optional extraction script expects a trusted blank 64 MiB fixture formatted with 512-byte sectors by 1.0.42 and a contiguous initial MFT. It is a development tool.

~~~sh
python3 docs/provenance/extract.py blank.img > build/extracted.hpp
cmp src/native_tables.hpp build/extracted.hpp
~~~

The build uses the checked-in data. There is no bundled NTFS-3G executable, shared library, disk image or runtime helper.
