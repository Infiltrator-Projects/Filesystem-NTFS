# Historical NTFS volume checks

The following dynamic VHDs were read as data on 31 December 2026. The operating system labels identify the archive descriptions. The driver read the volume revisions independently. The SHA-256 values identify the exact unpacked VHD bytes. The test does not download, execute or bundle any of the systems.

| Archive item | Selector | Test passed | SHA-256 |
|---|---:|---|---|
| [NT 3.1](https://archive.org/details/winnt31vhd) | 11 | guard | `9bbde1b7f677a200208674d8068add8ce387fc90fa0daffda670ed7722120911` |
| [NT 3.1 PCem disk](https://archive.org/details/162-mb-stable-on-pcem-winnt-3.1-seagate-st-3195-a-2th-w-94-copy-2-copy) | 11 | recover | `cf105f0bdaa2188b865613d2d9ff7110f04a3d2571a44cf0aa5e5a264e7d8f62` |
| [NT 3.51](https://archive.org/details/winnt351vhd) | 12 | guard | `1e793721cc6c7ee2fff1336394fc2c582f947880b750dc14e1a5278452c601e3` |
| [NT 4.0 Terminal Server](https://archive.org/details/4.00gb-windows-nt-4.0-terminal-vhd) | 12 | exchange | `bb8a7f73c84ca2737b2210132675a5d768ce1b13ca1df02fcc3b59eb53c4ca33` |
| [Windows 2000 Advanced Server SP4](https://archive.org/details/Windows2000VHDCollection) | 30 | exchange | `25422709c15d537c8b114d693a1a5a3d20cb923440d44aa8685ccb509bc6072d` |
| [XP SP2](https://archive.org/details/virtual-box-xp) | 1 | exchange | `09762f7d6c3bff109f6072954d0fa5d9ee86f8f7c9c839c08f6b73e3e1da1088` |
| [Server 2003 Standard x64 SP1](https://archive.org/details/virtual-box-std) | 1 | exchange | `987bfc9bbd90b775b9e81c6595b683162b19506795ed7197cf820d85e809f65b` |

## Reproduction

Run `make build/vhd-exchange`. Then run `build/vhd-exchange build/NTFS.so image.vhd 12 exchange` for the NT 4.0 disk. Use the corresponding file, selector and test from the table for each other row.

The optional [test host](../tests/vhd-exchange.cpp) opens a regular file read-only and checks both VHD metadata checksums, sector presence and partition bounds. Its private sector map survives unmount and is discarded on exit. It requires the first MBR partition to have type 07. It has no role in building, loading or operating the provider.

* **exchange** checks the original volume before writing. It creates a new file, writes 32,771 patterned bytes, adds an alternate stream and a hard link, renames the first name and checks both names and both streams after closing the volume. It removes one link, truncates the survivor to 73 bytes, reopens and compares its content, removes it and checks the empty result. Each of seven mounts ends with a filesystem check and a host allocation check.
* **guard** requires a successful probe and an explicit unsupported result for both read-only and writable sessions with no sectors written or allocations outstanding. The two guard samples have active LFS 1.0 clients. The final pages still contain metadata operations beyond their checkpoints. Passing this test does not establish normal access to these two disks.
* **recover** requires a blocked read-only mount and an exclusive repair lease with no writes until repair. One LFS 1.0 SetNewAttributeSizes transaction advances valid data from 4,096 to 20,480 bytes. Its allocation and EOF stay fixed. The [recovery routine](../src/log_v10.hpp) checks both restart pages, the ordered records, the open-attribute, name and dirty tables, the entire MFT page mapping and its FILE before and after images. Each of four write and four flush interruptions must reach exactly the uninterrupted sector overlay after reopening. The test then runs the same seven-mount exchange. An independent [generated case](../tests/log_v10.hpp) covers both restart orders and 18 inconsistent states. This is one specific transaction shape. An original NT 3.1 guest has yet to check the resulting checkpoint.
* **Windows 2000** has two different 48-byte restart areas. The current checkpoint resides in a protected tail copy. The only intervening records dump the open-attribute table and its names. The [reader](../src/checkpoint.hpp) verifies the split dump against both pages and scans for newer activity. The [fixture](../tests/checkpoint.hpp) reverses the restart and tail order, then tests fourteen inconsistent states in both mount modes. See [the documented LFS page layout](https://flatcap.github.io/linux-ntfs/ntfs/files/logfile.html).

## Implementation evidence

The [regular tests](../tests/early-windows.hpp) compare full $UpCase and $AttrDef stream fingerprints with the four 1.x and 3.0 disks above. They check the legacy system descriptor layout, NT 3.x and NT 4.0 root access lists, MFT growth, directory growth, data integrity, rename and remount. Unused ACL bytes are zeroed. The observed security settings are examples from installed systems. Policies may differ by installation.

NT 3.x counts the backup inside $Boot. The provider proves the two runs, mirror adjacency and layout, and refuses competing backup candidates before repair. See [Microsoft KB 153973](https://ftp.zx.net.nz/pub/Patches/ftp.microsoft.com/MISC/KB/en-us/153/973.HTM) and [NTFS data runs](https://code.googlesource.com/linux/torvalds/linux/%2B/8abc1c8badc11c859bb4ba43211611347e59c55c/fs/ntfs/runlist.c). NT 4.0 uses the older signed offset to LCN -1 for sparse runs. A clean NT 4.0 log requires matching restart pages, a closed client and an empty checkpoint. None of these cases authorises clearing a live log.

These are one-way media and provider tests. No archived system was booted or asked to run CHKDSK. Return exchanges, creation under the original formatters and recovery under each original system remain outstanding.
