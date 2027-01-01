# SPDX-License-Identifier: GPL-3.0-or-later
# Fixed VHDs are created inside the disposable Windows job. Resolve the
# disk object from each attached image and check the one partition by extent.
param(
    [switch]$VerifyReturn,
    [string]$Only = '',
    [string]$PhaseFile = '',
    [ValidateSet('all','native','provider','earlier','units','units-8192','units-65536','units-131072','units-2097152','journal','quota')][string]$Group = 'all'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module Storage -ErrorAction Stop
# The test uses Windows' EA syscalls so a named DATA stream cannot pass
# in place of an actual NTFS extended attribute.
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
// Read only three aligned pages of a sparse file. Buffered I/O can retain
// the mapping for a multi-petabyte section during virtual disk removal.
public static class NativeSparse {
    const int Page = 4096;
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,
        IntPtr security,uint mode,uint flags,IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool GetFileSizeEx(SafeFileHandle handle,out long length);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool SetFilePointerEx(SafeFileHandle handle,long distance,out long position,uint origin);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool ReadFile(SafeFileHandle handle,IntPtr address,uint length,out uint read,IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool WriteFile(SafeFileHandle handle,IntPtr address,uint length,out uint sent,IntPtr overlapped);
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool FlushFileBuffers(SafeFileHandle handle);
    static void Require(bool ok,string operation) {
        if (!ok) throw new IOException(operation+" failed, Windows error "+Marshal.GetLastWin32Error());
    }
    static void Seek(SafeFileHandle handle,long offset) {
        long position;
        Require(SetFilePointerEx(handle,offset,out position,0),"Sparse seek");
        if (position!=offset) throw new IOException("Unexpected sparse file position");
    }
    static void Verify(SafeFileHandle handle,IntPtr page,long offset,int index,string expected) {
        Seek(handle,offset);
        uint count;
        Require(ReadFile(handle,page,Page,out count,IntPtr.Zero),"Sparse read");
        if (count!=Page) throw new IOException("Short sparse read");
        for (int i=0;i<Page;i++) {
            byte value = i>=index && i<index+expected.Length ? (byte)expected[i-index] : (byte)0;
            if (Marshal.ReadByte(page,i)!=value) throw new IOException("Sparse byte differs at "+(offset+i));
        }
    }
    public static void Check(string path,long limit,int unit) {
        // OPEN_EXISTING, FILE_FLAG_NO_BUFFERING and FILE_FLAG_WRITE_THROUGH.
        using (var file=CreateFileW(path,0xc0000000u,0,IntPtr.Zero,3,0xa0000000u,IntPtr.Zero)) {
            Require(!file.IsInvalid,"Open sparse file at length "+limit);
            long length;
            Require(GetFileSizeEx(file,out length),"Sparse size");
            if (length!=limit) throw new IOException("Sparse size "+length+" expected "+limit);
            IntPtr buffer=Marshal.AllocHGlobal(Page*2);
            try {
                IntPtr page=new IntPtr((buffer.ToInt64()+Page-1)&~(Page-1L));
                Verify(file,page,0,0,"start");
                Verify(file,page,limit-unit-Page,0,"");
                Verify(file,page,limit-Page,Page-3,"end");
                for (int i=0;i<3;i++) Marshal.WriteByte(page,Page-3+i,(byte)"END"[i]);
                Seek(file,limit-Page);
                uint count;
                Require(WriteFile(file,page,Page,out count,IntPtr.Zero),"Sparse write");
                if (count!=Page) throw new IOException("Short sparse write");
                Require(FlushFileBuffers(file),"Flush sparse file");
                Verify(file,page,limit-Page,Page-3,"END");
            } finally { Marshal.FreeHGlobal(buffer); }
        }
    }
}
public static class NativeLongPath {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern SafeFileHandle CreateFileW(string path,uint access,uint share,
        IntPtr security,uint mode,uint flags,IntPtr template);
    [StructLayout(LayoutKind.Sequential)]
    private struct Name { public ushort Length, Capacity; public IntPtr Data; }
    [StructLayout(LayoutKind.Sequential)]
    private struct Attributes {
        public uint Length;
        public IntPtr Root, FileName;
        public uint Flags;
        public IntPtr Security, Quality;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct StatusBlock { public IntPtr Status; public UIntPtr Information; }
    [DllImport("ntdll.dll")]
    private static extern int NtOpenFile(out IntPtr file,uint access,ref Attributes attributes,
        out StatusBlock status,uint share,uint options);
    private static void Expect(SafeFileHandle handle,string value) {
        using (var file=new FileStream(handle,FileAccess.Read))
        using (var reader=new StreamReader(file)) {
            if (reader.ReadToEnd()!=value) throw new IOException("Wrong long-path content");
        }
    }
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern bool MoveFileW(string oldName,string newName);
    public static void Check(string drive) {
        string parent = @"\\?\" + drive;
        string part = @"\" + new string('p',255);
        for (int i=0;i<127;i++) parent+=part;
        string leaf=new string('v',247);
        string path=parent+@"\"+leaf;
        string control=parent+@"\"+new string('a',185);
        if (path.Length!=32766 || control.Length!=32704) throw new IOException("Unexpected drive prefix");
        using (var shorter=CreateFileW(control,0x80000000,7,IntPtr.Zero,3,0,IntPtr.Zero)) {
            if (shorter.IsInvalid) throw new IOException("32704-unit open failed " + Marshal.GetLastWin32Error());
            Expect(shorter,"drive");
        }
        // Expansion of a drive prefix can consume the last units of
        // the absolute path. Always check the actual full-length file
        // again through its parent, including on systems accepting both.
        using (var direct=CreateFileW(path,0x80000000,7,IntPtr.Zero,3,0,IntPtr.Zero)) {
            int error=Marshal.GetLastWin32Error();
            if (!direct.IsInvalid) Expect(direct,"limit");
            else if (error!=123 && error!=206) throw new IOException("32766-unit open failed " + error);
            Console.WriteLine("32766-unit absolute open result " + (direct.IsInvalid ? error : 0));
        }
        CheckRelative(parent,leaf,true);
        // The kernel can also account for the full path on a relative
        // open. Rename just one ancestor on this disposable test image.
        // Do not replace, copy or truncate the original file.
        string root=@"\\?\" + drive;
        if (!MoveFileW(root+part,root+@"\p"))
            throw new IOException("Ancestor rename failed " + Marshal.GetLastWin32Error());
        parent=root+@"\p"+parent.Substring(root.Length+part.Length);
        string moved=parent+@"\"+leaf;
        if (moved.Length!=32512) throw new IOException("Unexpected renamed path length");
        using (var opened=CreateFileW(moved,0x80000000,7,IntPtr.Zero,3,0,IntPtr.Zero)) {
            if (opened.IsInvalid) throw new IOException("Read after rename failed " + Marshal.GetLastWin32Error());
            Expect(opened,"limit");
        }
        CheckRelative(parent,leaf,false);
    }
    private static void CheckRelative(string parent,string leaf,bool atLimit) {
        using (var dir=CreateFileW(parent,0x80000000,7,IntPtr.Zero,3,0x02000000,IntPtr.Zero)) {
            if (dir.IsInvalid) throw new IOException("Directory open failed " + Marshal.GetLastWin32Error());
            var name=new Name();
            name.Length=(ushort)(leaf.Length*2);
            name.Capacity=(ushort)(name.Length+2);
            var attr=new Attributes();
            attr.Length=(uint)Marshal.SizeOf(typeof(Attributes));
            attr.Root=dir.DangerousGetHandle();
            attr.Flags=0x40;
            try {
                name.Data=Marshal.StringToHGlobalUni(leaf);
                attr.FileName=Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Name)));
                Marshal.StructureToPtr(name,attr.FileName,false);
                IntPtr raw;
                StatusBlock status;
                int result=NtOpenFile(out raw,0x120089,ref attr,out status,7,0x60);
                if (atLimit) {
                    Console.WriteLine("32766-unit parent-relative result " + result.ToString("X8"));
                    if (unchecked((uint)result)==0xc0000033u) return; // STATUS_OBJECT_NAME_INVALID
                }
                if (result!=0) throw new IOException("Relative open failed " + result.ToString("X8"));
                using (var handle=new SafeFileHandle(raw,true)) Expect(handle,"limit");
            } finally {
                Marshal.FreeHGlobal(attr.FileName);
                Marshal.FreeHGlobal(name.Data);
                GC.KeepAlive(dir);
            }
        }
    }
}
public static class NativeEA {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern bool MoveFileExW(string source,string target,uint flags);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern bool CreateHardLinkW(string link,string target,IntPtr unused);
    // Observe replacement through the native volume's change journal.
    public static void Replace(string drive) {
        foreach(string kind in new[]{"last","linked","open"}) {
            string a=drive+@"\source-"+kind,b=drive+@"\target-"+kind,link=drive+@"\survivor";
            File.WriteAllBytes(a,new byte[]{65});
            File.WriteAllBytes(b,new byte[]{66});
            if(kind=="linked"&&!CreateHardLinkW(link,b,IntPtr.Zero))
                throw new IOException("Hard link setup "+Marshal.GetLastWin32Error());
            using(var old=kind=="open"?new FileStream(b,FileMode.Open,FileAccess.Read,
                       FileShare.ReadWrite|FileShare.Delete):null) {
                bool moved=MoveFileExW(a,b,1);
                int error=moved?0:Marshal.GetLastWin32Error();
                Console.WriteLine("Windows MoveFileEx {0} moved={1} error={2}",kind,moved,error);
                if(old!=null?(moved||error!=5):!moved)
                    throw new IOException("Unexpected replacement result "+error);
                if(File.Exists(a)==moved||File.ReadAllBytes(b)[0]!=(moved?65:66)||
                   (kind=="linked"&&File.ReadAllBytes(link)[0]!=66)||
                   (old!=null&&old.ReadByte()!=66))
                    throw new IOException("Replacement changed the wrong stream");
            }
        }
    }
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool DeviceIoControl(SafeFileHandle file, uint code, IntPtr input,
        uint inputLength, [Out] byte[] output, uint capacity, out uint actual, IntPtr asyncState);
    [DllImport("kernel32.dll", SetLastError=true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle file, [Out] byte[] info);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern SafeFileHandle CreateFileW(string path,uint access,uint share,
        IntPtr security,uint mode,uint flags,IntPtr template);
    // Ask the Windows driver to decode the edited on-disk record.
    public static void CheckRanges(string drive,int unit) {
        UInt64 id;
        using (var s=File.OpenRead(drive+@"\ranges.bin")) {
            var info=new byte[52];
            if (!GetFileInformationByHandle(s.SafeFileHandle,info)) throw new IOException("Range file identity");
            id=((UInt64)BitConverter.ToUInt32(info,44)<<32)|BitConverter.ToUInt32(info,48);
            s.Position=3*unit-2;
            if (s.Length!=8388608+unit+3 || s.ReadByte()!=0 || s.ReadByte()!=97 ||
                s.ReadByte()!=98 || s.ReadByte()!=99 || s.ReadByte()!=0)
                throw new IOException("Wrong cross-unit overwrite");
            s.Position=8388608;
            for (int k=0;k<unit-1;k++)
                if(s.ReadByte()!=0x65)throw new IOException("Incorrect extent data");
            if(s.ReadByte()!=97 || s.ReadByte()!=98 || s.ReadByte()!=99 ||
                s.ReadByte()!=100 || s.ReadByte()!=-1)throw new IOException("Incorrect mixed extension");
        }
        using (var vol=CreateFileW(@"\\.\"+drive,0x80000000,3,IntPtr.Zero,3,0,IntPtr.Zero)) {
            if (vol.IsInvalid) throw new IOException("Open range volume " + Marshal.GetLastWin32Error());
            uint actual;
            var state=new byte[80];
            if (!DeviceIoControl(vol,0x900f4,IntPtr.Zero,0,state,80,out actual,IntPtr.Zero) ||
                actual<80) throw new IOException("Range query unavailable");
            Console.WriteLine("Windows reports {0}-byte units and threshold {1}",
                BitConverter.ToUInt64(state,64),BitConverter.ToUInt64(state,72));
            if ((BitConverter.ToUInt32(state,60)&1)==0 ||
                BitConverter.ToUInt64(state,64)!=(ulong)unit || BitConverter.ToUInt64(state,72)!=(unit==65536?1048576UL:2097152UL))
                throw new IOException("Range tracking policy not preserved " + Marshal.GetLastWin32Error());
            var input=Marshal.AllocHGlobal(48);
            try {
                bool overwritten=false,extended=false,mixed=false;
                var records=new byte[65536];
                var cursor=BitConverter.ToInt64(state,8);
                Marshal.WriteInt32(input,8,-1);
                Marshal.WriteInt32(input,12,0);
                Marshal.WriteInt64(input,16,0);
                Marshal.WriteInt64(input,24,0);
                Marshal.WriteInt64(input,32,BitConverter.ToInt64(state,0));
                Marshal.WriteInt16(input,40,2);
                Marshal.WriteInt16(input,42,4);
                Marshal.WriteInt32(input,44,0);
                for(int page=0;page<32 && cursor<BitConverter.ToInt64(state,16);page++) {
                    Marshal.WriteInt64(input,0,cursor);
                    if (!DeviceIoControl(vol,0x900bb,input,48,records,(uint)records.Length,out actual,IntPtr.Zero) ||
                        actual<8 || BitConverter.ToInt64(records,0)<=cursor)
                        throw new IOException("Read Windows change journal " + Marshal.GetLastWin32Error());
                    cursor=BitConverter.ToInt64(records,0);
                    for(int i=8;i<actual;) {
                        if (i+8>actual) throw new IOException("Short journal header");
                        int size=BitConverter.ToInt32(records,i);
                        if (size<8 || size>actual-i) throw new IOException("Short journal entry");
                        if (BitConverter.ToUInt16(records,i+4)==4 && size==80 &&
                            BitConverter.ToUInt64(records,i+8)==id &&
                            BitConverter.ToUInt64(records,i+16)==0 &&
                            BitConverter.ToUInt16(records,i+60)==1 &&
                            BitConverter.ToUInt16(records,i+62)==16 &&
                            BitConverter.ToInt64(records,i+72)==2*unit) {
                            uint reason=BitConverter.ToUInt32(records,i+48);
                            long start=BitConverter.ToInt64(records,i+64);
                            if ((reason&1)!=0 && start==2*unit) overwritten=true;
                            if ((reason&3)==2 && start==8388608) extended=true;
                            if ((reason&3)==3 && start==8388608) mixed=true;
                            if (overwritten&&extended&&mixed) return;
                        }
                        i+=size;
                    }
                }
                throw new IOException("Missing provider V4 extent in Windows journal");
            } finally { Marshal.FreeHGlobal(input); }
        }
    }
    // FSCTL_USN_TRACK_MODIFIED_RANGES on this test's disposable VHD.
    public static void EnableRanges(string drive,int unit) {
        using (var vol=CreateFileW(@"\\.\"+drive,0xc0000000,3,IntPtr.Zero,3,0,IntPtr.Zero)) {
            if (vol.IsInvalid) throw new IOException("Open test volume " + Marshal.GetLastWin32Error());
            var input=Marshal.AllocHGlobal(24);
            try {
                Marshal.WriteInt64(input,0,1);
                Marshal.WriteInt64(input,8,unit);
                Marshal.WriteInt64(input,16,16*unit);
                uint actual;
                if (!DeviceIoControl(vol,0x902f4,input,24,new byte[8],8,out actual,IntPtr.Zero))
                    throw new IOException("Enable range tracking " + Marshal.GetLastWin32Error());
            } finally { Marshal.FreeHGlobal(input); }
        }
    }
    public static void VerifyLx(string path) {
        // Read the point itself. Windows does not need to run a WSL guest.
        using (var file=CreateFileW(path,0,7,IntPtr.Zero,3,0x00200000,IntPtr.Zero)) {
            var data=new byte[16384];
            uint n;
            if (file.IsInvalid || !DeviceIoControl(file,0x900a8,IntPtr.Zero,0,data,16384,out n,IntPtr.Zero))
                throw new IOException("FSCTL_GET_REPARSE_POINT " + path + " " + Marshal.GetLastWin32Error());
            if (n<=12 || BitConverter.ToUInt32(data,0)!=0xa000001d ||
                BitConverter.ToUInt16(data,4)!=n-8 || BitConverter.ToUInt32(data,8)!=2 ||
                new System.Text.UTF8Encoding(false,true).GetString(data,12,(int)n-12)!="../folder/na\u00efve/\U0001f600")
                throw new IOException("Incorrect LX target on " + path);
        }
    }
    public static ulong FileReference(string path) {
        using (var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) {
            // BY_HANDLE_FILE_INFORMATION ends with nFileIndexHigh, nFileIndexLow.
            var info = new byte[52];
            if (!GetFileInformationByHandle(file.SafeFileHandle, info))
                throw new IOException("GetFileInformationByHandle failed on " + path);
            return ((ulong)BitConverter.ToUInt32(info,44)<<32) | BitConverter.ToUInt32(info,48);
        }
    }
    public static byte[] ObjectId(string path) {
        using (var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) {
            var result = new byte[64];
            uint actual;
            if (!DeviceIoControl(file.SafeFileHandle, 0x9009c, IntPtr.Zero, 0, result,
                                 64, out actual, IntPtr.Zero) || actual != 64)
                throw new IOException("FSCTL_GET_OBJECT_ID failed on " + path + " " + Marshal.GetLastWin32Error());
            return result;
        }
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct IOStatus { public IntPtr Status; public UIntPtr Information; }
    [DllImport("ntdll.dll")]
    private static extern int NtSetEaFile(SafeFileHandle file, out IOStatus status,
                                          byte[] data, uint length);
    [DllImport("ntdll.dll")]
    private static extern int NtQueryEaFile(SafeFileHandle file, out IOStatus status,
        [Out] byte[] data, uint length, byte single, IntPtr names,
        uint nameBytes, IntPtr index, byte restart);
    public static void Exchange(string file, bool create) {
        using (var s = File.Open(file,FileMode.Open,FileAccess.ReadWrite,FileShare.Read)) {
            IOStatus status;
            byte[] entry = {0,0,0,0,0,7,4,0,80,82,79,74,69,67,84,0,87,73,78,83};
            if (create) {
                int set = NtSetEaFile(s.SafeFileHandle,out status,entry,20);
                if (set != 0) throw new IOException("NtSetEaFile " + set.ToString("X"));
            } else {
                entry[16]=33;entry[17]=0;entry[18]=128;entry[19]=255;
            }
            var result = new byte[4096];
            int rc = NtQueryEaFile(s.SafeFileHandle,out status,result,4096,1,IntPtr.Zero,0,IntPtr.Zero,1);
            if (rc != 0 || status.Information.ToUInt64()!=20)
                throw new IOException("NtQueryEaFile " + rc.ToString("X"));
            for(int i=4;i<20;i++) if(result[i]!=entry[i])
                throw new IOException("Invalid PROJECT attribute at offset "+i+" on "+file);
        }
    }
}
'@
$work = Join-Path $env:RUNNER_TEMP ([guid]::NewGuid().ToString())
New-Item -Path $work -ItemType Directory | Out-Null
$bytes = 128MB
[System.Environment]::OSVersion.VersionString
$failed = $false
$hasEfs = $false
$sizes = @(4096,8192,65536,131072,2097152)
$kinds = @(
    if ($Group -in 'all','native') { 'native' }
    if ($Group -in 'all','provider') { 'provider'; 'mft-512'; 'mft-full-512'; 'mft-external-512' }
    if ($Group -in 'all','earlier') { 'early-30'; 'early-12' }
    if ($Group -in 'all','journal') { 'journal'; 'journal-native'; 'ranges'; 'ranges-wide' }
    if ($Group -in 'all','quota') { 'quota'; 'quota-native'; 'quota-shapes' }
    foreach ($size in $sizes) {
        if ($Group -in 'all','units',"units-$size" -or ($Group -eq 'units-8192' -and $size -eq 4096)) { "reference-$size"; "large-$size" }
    }
    if ($Group -in 'all','native') { 'efs' }
)
if ($Only) {
    if (($Group -notlike 'units-*' -and $Group -notin 'journal','earlier','quota','provider') -or
        $Only -notin $kinds -or !$PhaseFile -or $VerifyReturn) {
        throw 'Invalid isolated Windows image'
    }
    $kinds = @($Only)
}
if (!$kinds.Count) { throw "No test images selected for $Group" }
if ($VerifyReturn) {
    if ($Group -ne 'all') { throw 'Return verification requires the full exchange' }
    $kinds = @('native','provider','early-30','early-12','quota','quota-native','quota-shapes','quota-shapes-native','journal','journal-native','ranges','ranges-native','ranges-wide','ranges-wide-native')
    foreach ($unit in $sizes) { $kinds += "boundary-$unit" }
}
foreach ($kind in $kinds) {
    if ($kind -eq 'efs') {
        if (!$hasEfs) { Write-Output 'No Windows EFS fixture. Certificate check not run.'; continue }
        & ./tests/windows-efs.ps1 -Work $work
    }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    Write-Output "Creating disposable $kind VHD"
    $check = $null
    $start = if ($kind -match '^(large|reference|boundary)-') { 2MB } else { 1MB }
    $image = Join-Path $work "$kind.vhd"
    $script = Join-Path $work 'create.txt'
    @("create vdisk file=`"$image`" maximum=132 type=fixed",'exit') | Set-Content -LiteralPath $script -Encoding ascii
    diskpart.exe /s $script
    if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $image).Length -lt (130MB+512)) { throw 'VHD creation failed' }
    $file = [IO.File]::Open($image,'Open','ReadWrite','None')
    try {
        $mbr = [byte[]]::new(512)
        [BitConverter]::GetBytes([int](Get-Random -Minimum 1 -Maximum 2147483647)).CopyTo($mbr,440)
        $mbr[450] = 7
        [BitConverter]::GetBytes([int]($start/512)).CopyTo($mbr,454)
        [BitConverter]::GetBytes([int]($bytes/512)).CopyTo($mbr,458)
        $mbr[510] = 85
        $mbr[511] = 170
        $file.Write($mbr,0,512)
        if ($VerifyReturn -or ($kind -notin 'native','journal-native','quota-native','quota-shapes','ranges','ranges-wide' -and $kind -notlike 'reference-*')) {
            $inputName = if ($VerifyReturn) { "media/$kind-edited.img" } else { "media/$kind.img" }
            if ($kind -eq 'efs') { $inputName = Join-Path $work 'efs.img' }
            $inputFile = (Resolve-Path -LiteralPath $inputName).Path
            if ((Get-Item -LiteralPath $inputFile).Length -ne $bytes) { throw 'Bad size' }
            $file.Position = $start
            $src = [IO.File]::OpenRead($inputFile)
            try { $src.CopyTo($file) } finally { $src.Dispose() }
        }
        $file.Flush($true)
    } finally { $file.Dispose() }
    Write-Output "Mounting $kind VHD"
    $attached = Mount-DiskImage -ImagePath $image -StorageType VHD -Access ReadWrite -PassThru
    try {
        $disk = @($attached | Get-Disk)
        if ($disk.Count -ne 1 -or $disk[0].IsSystem -or $disk[0].IsBoot -or $disk[0].Size -gt 133MB -or $disk[0].Size -lt 130MB) {
            throw 'VHD identity mismatch'
        }
        $part = @($disk[0] | Get-Partition)
        if ($part.Count -ne 1 -or $part[0].Offset -ne $start -or $part[0].Size -ne $bytes -or $part[0].IsBoot -or $part[0].IsSystem) {
            throw 'Unexpected VHD layout'
        }
        $part = $part[0]
        if ($kind -like 'reference-*') {
            $allocation = [int]$kind.Substring(10)
            Write-Output "Formatting $kind at $allocation bytes per cluster"
            Format-Volume -Partition $part -FileSystem NTFS -AllocationUnitSize $allocation -NewFileSystemLabel REFERENCE -Force -Confirm:$false | Out-Null
        }
        if (!$VerifyReturn -and $kind -in 'native','journal-native','quota-native','quota-shapes','ranges','ranges-wide') {
            Format-Volume -Partition $part -FileSystem NTFS -AllocationUnitSize 4096 -NewFileSystemLabel NATIVE -Force -Confirm:$false | Out-Null
        }
        if (![char]::IsLetter($part.DriveLetter)) {
            $part | Add-PartitionAccessPath -AssignDriveLetter
        }
        $letter = ($disk[0] | Get-Partition).DriveLetter
        $check = Get-Partition -DriveLetter $letter
        if ($check.DiskNumber -ne $disk[0].Number -or $check.Offset -ne $start) { throw 'Drive mismatch' }
        $drive = "$letter`:"
        if ($PhaseFile) { [IO.File]::WriteAllText($PhaseFile,'volume verification') }
        $path = "$drive\lab\proof.bin"
        $stream = "$path`:test"
        $packed = "$drive\lab\packed"
        $sparse = "$drive\lab\sparse"
        $ascii = [Text.Encoding]::ASCII
        $source = "$drive\lab\source"
        $aliasPath = "$drive\alias"
        $pattern = 'abcdefgh' * 24576
        if ($kind -eq 'provider') {
            if ([IO.File]::ReadAllText("$drive\bootstrap") -cne 'initial' -or
                [IO.File]::ReadAllText("$drive\bootstrap:origin") -cne 'ntfs') {
                throw 'Windows could not read transactions on a provider-initialised log'
            }
            Write-Output 'Windows verified the first two transactions from the initial LFS 1.1 checkpoint'
            $retained = "$drive\lab\shrunk.txt"
            if ([IO.File]::ReadAllText($retained) -cne ('S' * 32768) -or
                [IO.File]::ReadAllText("$retained`:proof") -cne ('P' * 32768)) {
                throw 'Windows could not read both streams relocated during shrink'
            }
            Write-Output 'Windows verified both streams relocated during NTFS shrink'
        }
        if ($VerifyReturn -and $kind -in 'quota-shapes','quota-shapes-native') {
            foreach ($dir in 'sensitive','sensitive\child','active','switch','ordinary') {
                $result = fsutil.exe file queryCaseSensitiveInfo "$drive\$dir"
                $expected = if ($dir -in 'switch','ordinary') { 'disabled' } else { 'enabled' }
                if ($LASTEXITCODE -ne 0 -or ($result -join ' ') -notmatch "is $expected") {
                    throw "Case policy for $dir on $kind differs from $expected. $result"
                }
            }
            foreach ($pair in @(
                @('sensitive\Case','A'), @('sensitive\case','B'),
                @('active\Name','C'), @('active\NAME','D'),
                @('ordinary\single','E'), @('ordinary\alias','A'),
                @('sensitive\child\é','F'), @('sensitive\child\É','G'))) {
                $path = Join-Path "$drive\" $pair[0]
                if ([IO.File]::ReadAllText($path) -cne $pair[1]) { throw "Case lookup failed for $path" }
            }
            foreach ($sample in 'external','second:large') {
                $raw = [IO.File]::ReadAllBytes("$drive\$sample")
                if ($raw.Length -ne 8193 -or $raw[0] -ne 67 -or $raw[-1] -ne 67) {
                    throw "Quota data differs on $sample"
                }
            }
            fsutil.exe quota query $drive
            if ($LASTEXITCODE -ne 0) { throw "Windows rejected quota edits on $kind" }
            Write-Output "Windows verified directory policies, exact case pairs and charged streams on $kind"
        } elseif ($kind -eq 'quota-shapes') {
            # Keep the reference set separate from the two write exchanges.
            fsutil.exe quota track $drive
            if ($LASTEXITCODE -ne 0) { throw 'Could not enable quota sampling' }
            foreach ($length in 0,6,511,1023,1025,4095,4096,4097,8193,65537) {
                $sample = "$drive\size-$length"
                [IO.File]::WriteAllBytes($sample,[byte[]]::new($length))
                if ((Get-Item -LiteralPath $sample).Length -ne $length) { throw 'Quota file length' }
            }
            [IO.File]::WriteAllBytes("$drive\streams",[byte[]]::new(17))
            [IO.File]::WriteAllBytes("$drive\streams:small",[byte[]]::new(19))
            [IO.File]::WriteAllBytes("$drive\streams:large",[byte[]]::new(8193))
            [IO.File]::WriteAllBytes("$drive\hole",[byte[]]::new(17))
            fsutil.exe sparse setflag "$drive\hole"
            if ($LASTEXITCODE -ne 0) { throw 'Sparse quota sample' }
            $handle = [IO.File]::Open("$drive\hole",'Open','Write','None')
            try {
                $handle.Position = 524288
                $handle.WriteByte(77)
                $handle.Flush($true)
            } finally { $handle.Dispose() }
            [IO.File]::WriteAllText("$drive\repeat",$pattern)
            compact.exe /C /F /Q "$drive\repeat"
            if ($LASTEXITCODE -ne 0) { throw 'Compressed quota sample' }
            [void][IO.Directory]::CreateDirectory("$drive\ordinary")
            [void][IO.Directory]::CreateDirectory("$drive\sensitive")
            fsutil.exe file setCaseSensitiveInfo "$drive\sensitive" enable
            if ($LASTEXITCODE -ne 0) { throw 'Could not set native directory policy' }
            fsutil.exe file queryCaseSensitiveInfo "$drive\sensitive"
            if ($LASTEXITCODE -ne 0) { throw 'Directory policy readback' }
            Write-Output 'Native per-directory case fixture enabled'
            fsutil.exe quota query $drive
            if ($LASTEXITCODE -ne 0) { throw 'Quota sample query failed' }
        } elseif ($kind -in 'quota','quota-native') {
            if (!$VerifyReturn) {
                if ($kind -eq 'quota-native') {
                    fsutil.exe quota track $drive
                    if ($LASTEXITCODE -ne 0) { throw 'Could not enable native quota tracking' }
                } elseif ([IO.File]::ReadAllText("$drive\from-provider.txt") -cne 'quota') {
                    throw 'Incorrect quota fixture'
                }
                $account = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
                fsutil.exe quota modify $drive 5242880 10485760 $account
                if ($LASTEXITCODE -ne 0) { throw 'Could not set the Windows per-user limit' }
                [IO.File]::WriteAllText("$drive\from-windows.txt",'native')
            } elseif ([IO.File]::ReadAllText("$drive\from-linux.txt") -cne 'reopen') {
                throw 'Incorrect offline edit under quota tracking'
            }
            fsutil.exe quota query $drive
            if ($LASTEXITCODE -ne 0) { throw "Windows rejected $kind quota metadata" }
            Write-Output "Native quota exchange succeeded on $kind"
        } elseif ($VerifyReturn -and $kind -in 'ranges','ranges-native','ranges-wide','ranges-wide-native') {
            # Windows rounds this request to 256 KiB on the test volume.
            $unit = if ($kind -like 'ranges-wide*') { 262144 } else { 65536 }
            [NativeEA]::CheckRanges($drive,$unit)
            Write-Output "Windows verified USN overwrite, pure and mixed extensions, file identity and $unit-byte range policy on $kind"
        } elseif ($kind -in 'ranges','ranges-wide') {
            fsutil.exe usn createjournal m=8388608 a=1048576 $drive
            if ($LASTEXITCODE -ne 0) { throw 'Native range journal creation failed' }
            $unit = if ($kind -eq 'ranges-wide') { 131072 } else { 65536 }
            [NativeEA]::EnableRanges($drive,$unit)
            # Capture the Windows reason and extent for one buffered
            # write crossing an existing end of file on the same disk.
            $probe = "$drive\cross.bin"
            [IO.File]::WriteAllBytes($probe,[byte[]]::new(8MB))
            $stream = [IO.File]::Open($probe,'Open','Write','None')
            try {
                $stream.Position = 8MB - 2
                $stream.Write([byte[]](97,98,99,100),0,4)
                $stream.Flush($true)
            } finally { $stream.Dispose() }
            $path = "$drive\ranges.bin"
            [IO.File]::WriteAllBytes($path,[byte[]]::new(8MB))
            $stream = [IO.File]::Open($path,'Open','Write','None')
            try {
                foreach ($pos in @(131072,4194304,7340032)) {
                    $stream.Position = $pos
                    $stream.WriteByte(88)
                }
                $stream.Flush($true)
            } finally { $stream.Dispose() }
            fsutil.exe usn queryjournal $drive
            if ($LASTEXITCODE -ne 0) { throw 'Native range query failed' }
            Write-Output 'Windows generated a range-tracked USN journal on the test volume'
        } elseif ($kind -in 'journal','journal-native') {
            if (!$VerifyReturn -and $kind -eq 'journal-native') {
                fsutil.exe usn createjournal m=8388608 a=1048576 $drive
                if ($LASTEXITCODE -ne 0) { throw 'Windows journal creation failed' }
            }
            fsutil.exe usn queryjournal $drive
            if ($LASTEXITCODE -ne 0) { throw "Windows rejected the USN header on $kind" }
            if ($kind -eq 'journal') {
                $entries = fsutil.exe usn readjournal $drive csv
                if ($LASTEXITCODE -ne 0 -or !($entries -match 'from-provider\.txt')) {
                    throw 'Windows could not enumerate provider USN records'
                }
                if ([IO.File]::ReadAllText("$drive\from-provider.txt") -cne 'provider') {
                    throw 'Journalled file data mismatch'
                }
            }
            if ($VerifyReturn) {
                $file = "$drive\journal-edited.txt"
                if ([IO.File]::ReadAllText($file) -cne 'return') { throw 'Wrong offline journal file' }
                $acl = Get-Acl -LiteralPath $file
                if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-18' -or
                    $acl.GetGroup([System.Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-545') {
                    throw 'Incorrect creator owner or primary group'
                }
                $entries = fsutil.exe usn readjournal $drive csv
                if ($LASTEXITCODE -ne 0 -or !($entries -match 'journal-edited\.txt')) {
                    throw 'Windows did not find the offline appended USN record'
                }
                foreach ($pair in @('bb-last','bb-linked','left')) {
                    $expected = if ($pair -eq 'left') { 'B' } else { 'A' }
                    if ([IO.File]::ReadAllText("$drive\$pair") -cne $expected -or
                        !($entries -match $pair)) { throw "Missing replacement or history on $pair" }
                }
                if ([IO.File]::Exists("$drive\aa-last") -or [IO.File]::Exists("$drive\aa-linked")) {
                    throw 'Replaced source is still visible'
                }
                Write-Output "Windows verified creator SIDs, both replacements and offline USN append on $kind"
            } else {
                [NativeEA]::Replace($drive)
                [IO.File]::WriteAllText("$drive\from-windows.txt",'changes')
            }
            $entries = fsutil.exe usn readjournal $drive csv
            if ($LASTEXITCODE -ne 0 -or !($entries -match 'from-windows\.txt')) {
                throw 'Windows did not journal the new file'
            }
            Write-Output "Native USN journal exchange succeeded on $kind"
        } elseif ($kind -like 'large-*' -or $kind -like 'reference-*' -or $kind -like 'boundary-*') {
            $unit = [int]($kind.Split('-')[1])
            fsutil.exe fsinfo ntfsinfo $drive
            $actualUnit = (Get-Volume -DriveLetter $letter).AllocationUnitSize
            if ($LASTEXITCODE -ne 0 -or $actualUnit -ne $unit) { throw "Windows reported $actualUnit for $kind" }
            if ($kind -notlike 'reference-*') {
                $limit = ([int64]$unit * [int64][uint32]::MaxValue) -band (-65536L)
                $testFile = "$drive\last-virtual-cluster"
                if (!([IO.File]::GetAttributes($testFile) -band [IO.FileAttributes]::SparseFile)) {
                    throw "Expected a sparse file on $kind"
                }
                [NativeSparse]::Check($testFile,$limit,$unit)
                Write-Output "Windows read and updated the final virtual cluster at length $limit on $kind"
            }
            if ($kind -like 'reference-*') {
                $sampleFile = [IO.File]::Open("$drive\wide",'CreateNew','Write','None')
                try {
                    $sampleFile.Position = $unit-2
                    $sampleFile.Write($ascii.GetBytes('abcd'),0,4)
                    $sampleFile.Flush($true)
                } finally { $sampleFile.Dispose() }
            }
            $streamFile = [IO.File]::Open("$drive\wide",'Open','ReadWrite','None')
            try {
                $streamFile.Position = $unit-3
                $sample = [byte[]]::new(5)
                if ($streamFile.Read($sample,0,5) -ne 5 -or $sample[0] -ne 0 -or
                    $ascii.GetString($sample,1,4) -cne $(if ($VerifyReturn) { 'WXYZ' } else { 'abcd' })) {
                    throw "Boundary read failed for $kind"
                }
                $streamFile.Position = $unit-2
                $streamFile.Write($ascii.GetBytes('WXYZ'),0,4)
                $streamFile.Flush($true)
            } finally { $streamFile.Dispose() }
            Write-Output "Windows verified and edited $kind"
        } elseif ($VerifyReturn -and $kind -in 'early-12','early-30') {
            $primary = if ($kind -eq 'early-30') { 'verified' } else { 'checked!' }
            $linked = if ($kind -eq 'early-12') { 'verified' } else { 'joined' }
            if ([IO.File]::ReadAllText($path) -cne $primary -or
                [IO.File]::ReadAllText($stream) -cne 'mixed' -or
                [IO.File]::ReadAllText($source) -cne 'edited' -or
                [IO.File]::ReadAllText("$drive\renamed") -cne 'edited' -or
                [IO.File]::ReadAllText("$drive\lab\f-54") -cne 'grown' -or
                [IO.File]::ReadAllText("$drive\new-link") -cne $linked -or
                [IO.File]::Exists($aliasPath)) { throw "Mixed FILE edits failed on $kind" }
            $refBytes = [IO.File]::ReadAllBytes("$drive\lab\reference")
            if ($refBytes.Length -ne 8 -or [BitConverter]::ToUInt64($refBytes,0) -ne
                [NativeEA]::FileReference("$drive\lab\f-54")) { throw "Native FILE reference mismatch on $kind" }
            Write-Output "Windows verified the sequence-qualified FILE reference on $kind"
            $autoId = [NativeEA]::ObjectId("$drive\lab\f-54")
            if (($autoId[7] -band 240) -ne 64 -or ($autoId[8] -band 192) -ne 128) { throw "GUID layout on $kind" }
            for ($i = 0; $i -lt 16; $i++) {
                if ($autoId[$i] -ne $autoId[32+$i] -or $autoId[48+$i] -ne 0) { throw "Birth object mismatch on $kind" }
            }
            Write-Output "Windows verified generated object and birth fields on $kind"
            $createdId = [NativeEA]::ObjectId("$drive\new-link")
            for ($i = 0; $i -lt 64; $i++) {
                if ($createdId[$i] -ne ($i + 1)) { throw "Object ID mismatch on $kind at byte $i" }
            }
            if ([Convert]::ToBase64String([NativeEA]::ObjectId("$drive\renamed")) -cne
                [Convert]::ToBase64String([NativeEA]::ObjectId($source))) { throw "Lost object on $kind" }
            Write-Output "Windows verified native and driver object IDs through hard links on $kind"
            [IO.File]::AppendAllText("$drive\new-link",'-native',$ascii)
            if ([IO.File]::ReadAllText("$drive\lab\new") -cne ($linked+'-native')) {
                throw "New hard link lost on $kind"
            }
        } elseif ($kind -in 'early-12','early-30') {
            # The current Windows driver can change the NTFS version.
            # Check the files before and after writing and record the
            # on-disk version returned to the Linux verification job.
            fsutil.exe fsinfo ntfsinfo $drive
            if ($LASTEXITCODE -ne 0) { throw "Unable to inspect $kind" }
            if ([IO.File]::ReadAllText($path) -cne 'provider' -or
                [IO.File]::ReadAllText($stream) -cne 'named' -or
                [IO.File]::ReadAllText($aliasPath) -cne 'source') { throw "Initial data mismatch on $kind" }
            [IO.File]::WriteAllText($path,'windows!',$ascii)
            [IO.File]::WriteAllText($stream,'reply',$ascii)
            [IO.File]::WriteAllText($aliasPath,'native',$ascii)
            fsutil.exe objectid create $source
            if ($LASTEXITCODE -ne 0) { throw "Windows object creation failed on $kind" }
            if ([IO.File]::ReadAllText($source) -cne 'native' -or
                [IO.File]::ReadAllText($path) -cne 'windows!' -or
                [IO.File]::ReadAllText($stream) -cne 'reply') { throw "Windows edit mismatch on $kind" }
        } elseif ($kind -eq 'efs') {
            $converted = "$drive\efs-new"
            $expected = ('ABCDEFGHIJKLMNOPQRSTUVWXYZ' * 41).Substring(0,1041).Remove(510,8).Insert(510,'boundary')
            if (!([IO.File]::GetAttributes($converted) -band [IO.FileAttributes]::Encrypted)) { throw 'EFS flag lost' }
            if ([IO.File]::ReadAllText($converted) -cne $expected) { throw 'Windows EFS data mismatch' }
            [IO.File]::AppendAllText($converted,'-Windows')
            if ([IO.File]::ReadAllText($converted) -cne ($expected+'-Windows')) { throw 'Windows EFS append failed' }
            if ([IO.File]::ReadAllText("$drive\efs-native") -cne 'Windows EFS disposable fixture') { throw 'Fixture changed' }
            Write-Output 'Windows EFS verified a fresh certificate-wrapped provider file and native append'
            for ($j = 0; $j -lt 40; ++$j) {
                $streamName = $converted + (':side-{0:D2}' -f $j)
                $wanted = ('ABCDEFGHIJKLMNOPQRSTUVWXYZ' * 24).Substring($j,543)
                if ($j -eq 39) { $wanted = $wanted.Remove(509,5).Insert(509,'cross') }
                if ([IO.File]::ReadAllText($streamName) -cne $wanted) { throw "EFS stream mismatch on $j" }
            }
            [IO.File]::AppendAllText($streamName,'-Windows')
            if ([IO.File]::ReadAllText($streamName) -cne ($wanted+'-Windows')) { throw 'EFS stream append failed' }
            Write-Output 'Windows verified 40 encrypted named streams and appended across FILE extensions'
            foreach ($folder in "$drive\efs-folder\nested","$drive\efs-policy") {
                $child = "$folder\inherited"
                $fa = [IO.File]::GetAttributes($folder)
                $ca = [IO.File]::GetAttributes($child)
                Write-Output "Checking $folder ($fa) and child ($ca)"
                if (!($fa -band [IO.FileAttributes]::Encrypted)) { throw "Folder policy missing on $folder" }
                if (!($ca -band [IO.FileAttributes]::Encrypted)) { throw "Missing encrypted flag on $child" }
                $actual = [IO.File]::ReadAllText($child)
                if ($actual -cne $expected) { throw "EFS content mismatch on $child ($($actual.Length) characters)" }
                [IO.File]::AppendAllText($child,'-Windows')
                if ([IO.File]::ReadAllText($child) -cne ($expected+'-Windows')) { throw 'Inherited append failed' }
                [IO.File]::WriteAllText("$folder\windows-child",'native')
                if (!([IO.File]::GetAttributes("$folder\windows-child") -band [IO.FileAttributes]::Encrypted)) {
                    throw 'Windows did not inherit the directory policy'
                }
            }
            Write-Output 'Windows verified EFS inheritance from both Windows and provider directories'
        } elseif ($kind -in 'mft-512','mft-full-512','mft-external-512') {
            $testPath = "$drive\split-table"
            if ([IO.File]::ReadAllText($testPath) -cne 'segmented') { throw 'Listed MFT read failed' }
            [IO.File]::WriteAllText($testPath,'windows')
            if ([IO.File]::ReadAllText($testPath) -cne 'windows') { throw 'Listed MFT write failed' }
            $grown = "$drive\expanded-114"
            if ([IO.File]::ReadAllText($grown) -cne 'expanded-114') { throw 'Expanded MFT read failed' }
            [IO.File]::WriteAllText($grown,'grown')
            if ([IO.File]::ReadAllText($grown) -cne 'grown') { throw 'Expanded MFT write failed' }
            Write-Output 'Windows read and wrote the original and newly allocated MFT segments'
        } elseif ($VerifyReturn) {
            if ([IO.File]::ReadAllText("$drive\ALIASG~1\LONGFI~1.TXT") -cne '1' -or
                [IO.File]::ReadAllText("$drive\ALIASG~1\LO1796~1.TXT") -cne '5' -or
                [IO.File]::ReadAllText("$drive\ALIASG~1\LO279A~2.TXT") -cne '6') {
                throw "Generated short names on $kind opened the wrong file"
            }
            [IO.File]::AppendAllText("$drive\ALIASG~1\LO279A~2.TXT",'!')
            if ([IO.File]::ReadAllText("$drive\Alias generation\Long File Name 6.txt") -cne '6!') {
                throw "Alias write did not update the long name on $kind"
            }
            Write-Output "Windows verified generated short names and collisions on $kind"
            if ([IO.File]::ReadAllText("$drive\QUARTE~1.TXT") -cne 'April' -or
                [IO.File]::ReadAllText("$drive\DRAFTS~1\test") -cne 'ok' -or
                [IO.File]::Exists("$drive\REVIEW~1.TXT")) { throw 'DOS namespace mismatch' }
            [IO.File]::AppendAllText("$drive\QUARTE~1.TXT",' report')
            if ([IO.File]::ReadAllText("$drive\Quarterly report.txt") -cne 'April report') {
                throw 'Short name write did not reach the long name'
            }
            Write-Output "Windows verified provider-created file and directory aliases on $kind"
            [NativeEA]::Exchange("$drive\Quarterly report.txt",$false)
            [NativeEA]::Exchange("$drive\ea-windows",$false)
            Write-Output "Windows verified both origins of PROJECT extended attributes on $kind"
            if ([IO.File]::ReadAllText("$drive\ledger") -cne 'journal.' -or
                [IO.File]::ReadAllText("$drive\ledger:detail") -cne 'recorded') {
                throw "Native foreground transaction mismatch on $kind"
            }
            if ([IO.File]::ReadAllText("$drive\ledger:born") -cne 'logged-stream' -or
                (Get-Item -LiteralPath "$drive\ledger" -Stream * | Where-Object { $_.Stream -eq 'retired' })) {
                throw "Logged stream creation, extension or removal mismatch on $kind"
            }
            Write-Output "Windows verified logged unnamed and named stream overwrites on $kind"
            foreach ($loggedPath in @("$drive\box\logfile", "$drive\links\alias")) {
                if ([IO.File]::ReadAllText($loggedPath) -cne 'abc-logged' -or
                    [IO.File]::ReadAllText("${loggedPath}:keep") -cne 'kept' -or
                    (Get-Item -LiteralPath $loggedPath).Length -ne 10) {
                    throw "Windows observed inconsistent logged sizes on $kind at $loggedPath"
                }
                $loggedParent = Split-Path -Parent $loggedPath
                $loggedRows = @(Get-ChildItem -LiteralPath $loggedParent | Where-Object { $_.FullName -ieq $loggedPath })
                if ($loggedRows.Count -ne 1 -or $loggedRows[0].Length -ne 10) {
                    throw "Directory index length mismatch on $kind at $loggedPath"
                }
            }
            Write-Output "Windows verified logged growth, truncation, both directory indexes and named data on $kind"
            foreach ($reservedPath in @("$drive\storage\bulk", "$drive\aliases\second")) {
                $reservedBytes = [IO.File]::ReadAllBytes($reservedPath)
                $reservedParent = Split-Path -Parent $reservedPath
                $reservedRows = @(Get-ChildItem -LiteralPath $reservedParent | Where-Object { $_.FullName -ieq $reservedPath })
                if ($reservedRows.Count -ne 1 -or $reservedRows[0].Length -ne 29001 -or
                    $reservedBytes.Length -ne 29001 -or [IO.File]::ReadAllText("${reservedPath}:check") -cne 'side') {
                    throw "Nonresident length or stream mismatch on $kind at $reservedPath"
                }
                for ($pos = 0; $pos -lt $reservedBytes.Length; $pos++) {
                    $expectedByte = if ($pos -lt 4097) { 0x51 } else { 0 }
                    if ($reservedBytes[$pos] -ne $expectedByte) {
                        throw "Incorrect nonresident data on $kind at $reservedPath offset $pos"
                    }
                }
            }
            Write-Output "Windows verified preallocated truncation, zero regrowth and both directory entries on $kind"
            if ([IO.File]::ReadAllText("$drive\pending\Long Delete Name.txt") -cne 'safe' -or
                (Test-Path -LiteralPath "$drive\shifted\Long Delete Name.txt") -or
                (Test-Path -LiteralPath "$drive\shifted\LONGDE~1.TXT") -or
                (Test-Path -LiteralPath "$drive\retire\copy")) {
                throw "Windows found an incorrect pending-delete result on $kind"
            }
            if ([IO.Directory]::GetFiles("$drive\ceiling").Length -ne 1024 -or
                (Test-Path -LiteralPath "$drive\ceiling\excess") -or
                (Test-Path -LiteralPath "$drive\ceiling\n0512") -or
                [IO.File]::ReadAllText("$drive\ceiling\first") -cne 'alias') {
                throw "Hard-link count or contents mismatch on $kind"
            }
            [IO.File]::WriteAllBytes("$drive\ceiling\last", [Text.Encoding]::ASCII.GetBytes("proof"))
            foreach ($linkedName in @("first","n0001","n1023")) {
                if ([IO.File]::ReadAllText("$drive\ceiling\$linkedName") -cne 'proof') {
                    throw "Hard-link update failed on $kind through $linkedName"
                }
            }
            $restoredName = "$drive\recovered\kept"
            if ([IO.File]::ReadAllText($restoredName) -cne 'survived' -or
                ![IO.File]::Exists("$drive\recovered\a") -or ![IO.File]::Exists("$drive\recovered\z")) {
                throw "Recovered resident index is incomplete on $kind"
            }
            [IO.File]::WriteAllText($restoredName, 'reopened')
            if ([IO.File]::ReadAllText($restoredName) -cne 'reopened') { throw 'Recovered file write failed' }
            [NativeLongPath]::Check($drive)
            Write-Output "Windows verified 32704 absolute units and read the same 32766-unit file at 32512 after ancestor rename on $kind"
            $boundaryName = ([string][char]0x6587 * 253) + [char]::ConvertFromUtf32(0x1f30f)
            if ($boundaryName.Length -ne 255 -or [IO.File]::ReadAllText("\\?\$drive\names\$boundaryName") -cne 'edge') {
                throw "Wrong 255-unit component on $kind"
            }
            foreach ($alias in @("control","companion")) {
                $flags = [int][IO.File]::GetAttributes("$drive\names\$alias")
                if (($flags -band 0x1100) -ne 0x1100) { throw "Temporary or offline flag missing on $alias" }
            }
            [IO.File]::SetAttributes("$drive\names\control", [IO.FileAttributes]::Archive)
            if ([IO.File]::ReadAllText("$drive\names\companion") -cne 'flags') { throw 'Flag update changed file content' }
            if ([IO.File]::ReadAllText("$drive\point-live") -cne 'target' -or
                [IO.File]::ReadAllText("$drive\point-plain") -cne 'ordinary' -or
                [IO.File]::ReadAllText("$drive\opaque-renamed") -cne 'back' -or
                ![IO.File]::Exists("$drive\point-dir\normal")) { throw "Reparse conversion failed on $kind" }
            foreach ($name in @('point-live','point-plain','point-dir','opaque-renamed')) {
                $attrs = [int][IO.File]::GetAttributes("$drive\$name")
                if ((($attrs -band 0x400) -ne 0) -ne ($name -eq 'point-live')) {
                    throw "Reparse attribute mismatch on $kind $name"
                }
            }
            [IO.File]::AppendAllText("$drive\point-plain","!")
            if ([IO.File]::ReadAllText("$drive\point-plain") -cne 'ordinary!') { throw 'Write after detach failed' }
            $restored = [NativeEA]::ObjectId("$drive\oid-restore")
            for ($i = 0; $i -lt 64; $i++) {
                if ($restored[$i] -ne (160 + $i)) { throw "Restored object mismatch on $kind at $i" }
            }
            if ([IO.File]::ReadAllText("$drive\oid-restore") -cne 'stored') { throw "Recovered data on $kind" }
            Write-Output "Windows verified the repaired identity and all 48 tracking bytes on $kind"
            [NativeEA]::VerifyLx("$drive\lx-link")
            Write-Output "Windows verified WSL v2 UTF-8 bytes with FSCTL_GET_REPARSE_POINT on $kind"
            Write-Output "Windows verified reparse retargeting, detach and ordinary writes on $kind"
            Write-Output "Windows verified recovered index key, 255 UTF-16 units, temporary and offline flags on $kind"
            Write-Output "Windows verified deferred deletion, the replacement and 1024 live links on $kind"
            foreach ($clockName in 'clock-new','clock-alias') {
                $observed = [IO.File]::GetLastAccessTimeUtc("$drive\$clockName").ToFileTimeUtc()
                if ($observed -ne 134044736000000009L) { throw "Access time on $kind $clockName was $observed" }
            }
            Write-Output "Windows verified delayed access time on both names on $kind"
            if ([IO.File]::ReadAllText("$drive\replayed") -cne 'verified-and-expanded' -or
                [IO.File]::ReadAllText("$drive\replayed:more") -cne 'stream') {
                throw "NTFS recovery mismatch on $kind"
            }
            if ([IO.File]::ReadAllText("$drive\parallel") -cne 'finished') { throw 'Second transaction mismatch' }
            $resized = [IO.File]::ReadAllBytes("$drive\parallel:bulk")
            if ($resized.Length -ne 6087 -or $resized[5002] -ne 120 -or
                ($resized[5003..6086] | Where-Object { $_ -ne 0 })) {
                throw 'Invalid NTFS valid-data boundary after recovery'
            }
            Write-Output "Windows verified both interleaved transactions on $kind"
            if ([IO.File]::ReadAllText("$drive\paired\result") -cne 'done' -or
                [IO.File]::ReadAllText("$drive\unrelated") -cne 'done' -or
                [IO.File]::Exists("$drive\paired\NORMAL~1.TXT") -or
                [IO.File]::Exists("$drive\paired\Normal document.txt")) {
                throw 'Win32 and DOS link pair was not renamed as one file'
            }
            $nested = "$drive\packed-dir\nested"
            foreach ($child in "$nested\second","$drive\windows-packed\provider",$nested) {
                if (!([IO.File]::GetAttributes($child) -band [IO.FileAttributes]::Compressed)) {
                    throw "Missing compression on $child"
                }
            }
            if (([IO.File]::GetAttributes("$nested\first") -band [IO.FileAttributes]::Compressed) -or
                ([IO.File]::GetAttributes("$drive\packed-dir") -band [IO.FileAttributes]::Compressed) -or
                [IO.File]::ReadAllText("$nested\second") -cne ('abcd1234' * 24576) -or
                [IO.File]::ReadAllText("$nested\second:side") -cne 'child' -or
                [IO.File]::ReadAllText("$drive\windows-packed\provider") -cne 'inherited') {
                throw 'Incorrect directory compression inheritance'
            }
            [IO.File]::WriteAllText("$nested\windows",'Windows')
            if (!([IO.File]::GetAttributes("$nested\windows") -band [IO.FileAttributes]::Compressed)) {
                throw 'Windows did not inherit compression'
            }
            Write-Output 'Windows verified both directory compression policies and inherited contents'
            $series = "$drive\series"
            if ([IO.File]::ReadAllText($series) -cne 'done' -or
                [IO.File]::ReadAllText("$drive\adjacent") -cne 'fresh') { throw 'Listed file edit failed' }
            for ($j = 0; $j -lt 32; ++$j) {
                $key = 'side{0:D2}' -f $j
                $expected = if ($j -eq 31) { 'edited-31' } else { 'native-{0:D2}' -f $j }
                if ([IO.File]::ReadAllText($series + ':' + $key) -cne $expected) {
                    throw "Attribute list mismatch on $key"
                }
            }
            $secret = "$drive\efs-native"
            if ([IO.File]::Exists($secret)) {
                if (!([IO.File]::GetAttributes($secret) -band [IO.FileAttributes]::Encrypted)) {
                    throw 'Encrypted file lost its EFS flag'
                }
                Write-Output "Windows verified retained EFS flag on $kind"
            }
            if ([IO.File]::ReadAllText("$drive\parent-b\result") -cne 'inside' -or
                [IO.File]::ReadAllText("$drive\parent-a\second") -cne 'inside' -or
                [IO.File]::Exists("$drive\parent-a\data38")) {
                throw "Listed directory move or hard link failed on $kind"
            }
            foreach ($dir in 'parent-a','parent-b') {
                foreach ($id in 0..71) {
                    $key = 'child{0:D2}' -f $id
                    $stored = Get-Content -LiteralPath "$drive\$dir" -Stream $key -Raw
                    if ($stored -cne $key) { throw "Lost stream $key on $dir in $kind" }
                }
                [IO.File]::WriteAllText("$drive\$dir\windows-test",'ok')
                [IO.File]::Delete("$drive\$dir\windows-test")
            }
            Write-Output "Windows verified both listed directory indexes and 144 streams on $kind"
            $inherited = Get-Acl -LiteralPath "$drive\permissions\sub\test"
            $rights = $inherited.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
            $once = Get-Acl -LiteralPath "$drive\permissions\once\test"
            $stopped = $once.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
            if ($inherited.AreAccessRulesProtected -or
                !$rights.Where({$_.IsInherited -and $_.IdentityReference.Value -eq 'S-1-1-0' -and [int]$_.FileSystemRights -eq 0x120089}) -or
                $stopped.Where({$_.IdentityReference.Value -eq 'S-1-1-0'}) -or
                [IO.File]::ReadAllText("$drive\permissions\sub\test") -cne 'inherited') {
                throw "Inherited permissions mismatch on $kind"
            }
            Write-Output "Windows verified file-only inheritance, generic read and no-propagate on $kind"
            $descriptor = Get-Acl -LiteralPath "$drive\acl-alias"
            $permissions = $descriptor.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
            if (!$descriptor.AreAccessRulesProtected -or
                $descriptor.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544' -or
                $permissions.Count -ne 3 -or
                !$permissions.Where({$_.IdentityReference.Value -eq 'S-1-1-0' -and [int]$_.FileSystemRights -eq 0x1200a9}) -or
                [IO.File]::ReadAllText("$drive\acl-test") -cne 'rights') {
                throw 'Protected descriptor through second hard link failed'
            }
            Write-Output "Windows verified protected ACL, owner and access through hard link on $kind"
            $more = [IO.File]::ReadAllBytes("$drive\adjacent" + ':more47')
            if ($more.Length -ne 8196 -or $ascii.GetString($more,8192,4) -cne 'last' -or
                $more[8191] -ne 0 -or [IO.File]::Exists("$drive\adjacent" + ':more02')) {
                throw 'Driver attribute list growth or shrink failed'
            }
            [IO.File]::WriteAllText("$drive\adjacent" + ':more48','windows')
            Write-Output "Windows verified 32 named streams and provider list growth on $kind"
            if ([IO.File]::ReadAllText("$drive\new-link") -cne 'updated!' -or
                [IO.File]::ReadAllText("$drive\relative") -cne 'updated!' -or
                !([IO.File]::GetAttributes("$drive\provider-junction") -band [IO.FileAttributes]::ReparsePoint) -or
                !([IO.File]::GetAttributes("$drive\junction") -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Windows link round trip failed'
            }
            Write-Output "Windows verified relative symlink and retained junction on $kind"
            $tree = "$drive\tree"
            $files = [IO.Directory]::GetFiles($tree)
            if ($files.Length -ne 536) { throw 'Wrong directory count' }
            [Array]::Sort($files,[StringComparer]::Ordinal)
            for ($j = 0; $j -lt 536; ++$j) {
                if ([IO.Path]::GetFileName($files[$j]) -cne $j.ToString().PadLeft(230,'0')) {
                    throw "Index name mismatch at $j"
                }
            }
            if ([IO.File]::ReadAllText($files[511]) -cne 'branch') { throw 'Deep lookup failed' }
            [IO.File]::WriteAllText("$tree\inserted",'branch')
            if ([IO.File]::ReadAllText("$tree\inserted") -cne 'branch') { throw 'Deep insertion failed' }
            [IO.File]::Delete("$tree\inserted")
            Write-Output "Windows verified 536 long names and an insertion on $kind"
            $third = "$drive\lab\third"
            $final = "$drive\lab\final"
            if ([IO.File]::Exists($source) -or [IO.File]::Exists($aliasPath) -or
                [IO.File]::ReadAllText($third) -cne 'provider' -or
                [IO.File]::ReadAllText($final) -cne 'provider') { throw 'Link changes were lost' }
            [IO.File]::WriteAllText($third,'shared')
            if ([IO.File]::ReadAllText($final) -cne 'shared') { throw 'Names do not share a record' }
            Write-Output "Windows verified hard links on $kind"
            $encoded = "$drive\encoded"
            $holes = "$drive\holes"
            $side = $encoded + ':side'
            $sideData = ('a' * 131072).Remove(65534,4).Insert(65534,'abcd')
            if (!([IO.File]::GetAttributes($encoded) -band [IO.FileAttributes]::Compressed) -or
                [IO.File]::ReadAllText($encoded) -cne ('abcd1234' * 24576) -or
                [IO.File]::ReadAllText($side) -cne $sideData) { throw 'New compression or stream failed' }
            $zeros = [byte[]]::new(327680)
            $ascii.GetBytes('left').CopyTo($zeros,0)
            $ascii.GetBytes('right').CopyTo($zeros,327675)
            if (!([IO.File]::GetAttributes($holes) -band [IO.FileAttributes]::SparseFile) -or
                ![System.Linq.Enumerable]::SequenceEqual[byte]($zeros,[IO.File]::ReadAllBytes($holes))) {
                throw 'New sparse file or gap failed'
            }
            [IO.File]::AppendAllText($side,'end')
            if ([IO.File]::ReadAllText($side) -cne ($sideData+'end')) { throw 'Named stream append failed' }
            Write-Output "Windows verified driver-created compressed and sparse files on $kind"
            $want = [byte[]]::new(458752)
            $ascii.GetBytes('head').CopyTo($want,0)
            $ascii.GetBytes('abcd').CopyTo($want,131070)
            $ascii.GetBytes('last').CopyTo($want,458748)
            if (![System.Linq.Enumerable]::SequenceEqual[byte]($want,[IO.File]::ReadAllBytes($sparse)) -or
                !([IO.File]::GetAttributes($sparse) -band [IO.FileAttributes]::SparseFile)) {
                throw 'Sparse data or attribute mismatch'
            }
            $expected = $pattern.Remove(65532,9).Insert(65532,'boundary!')
            if ([IO.File]::ReadAllText($packed) -cne $expected -or
                !([IO.File]::GetAttributes($packed) -band [IO.FileAttributes]::Compressed)) {
                throw 'Compressed data failed to round trip'
            }
            if ([IO.File]::ReadAllText($path) -cne 'updated!' -or
                [IO.File]::ReadAllText($stream) -cne 'again' -or
                [IO.File]::ReadAllText("$drive\lab\test.txt") -cne 'native') {
                throw 'Windows rejected the offline edits'
            }
        } else {
            if ($kind -eq 'provider') {
                if ([IO.File]::ReadAllText($path) -cne 'provider' -or [IO.File]::ReadAllText($stream) -cne 'named') {
                    throw 'Windows read failed'
                }
            } else {
                New-Item -ItemType Directory -Path "$drive\lab" | Out-Null
            }
            if ($kind -eq 'native') {
                [IO.File]::WriteAllText($source,'source')
                New-Item -ItemType HardLink -Path $aliasPath -Target $source | Out-Null
            }
            if ([IO.File]::ReadAllText($aliasPath) -cne 'source') { throw 'Missing link' }
            [IO.File]::WriteAllText($aliasPath,'native')
            if ([IO.File]::ReadAllText($source) -cne 'native') { throw 'Windows link write failed' }
            [IO.File]::WriteAllText("$drive\ea-windows",'EA')
            [NativeEA]::Exchange("$drive\ea-windows",$true)
            $series = "$drive\series"
            [IO.File]::WriteAllText($series,'main')
            for ($j = 0; $j -lt 32; ++$j) {
                [IO.File]::WriteAllText($series + (':side{0:D2}' -f $j),('native-{0:D2}' -f $j))
            }
            [IO.File]::WriteAllText($path,'windows!')
            cmd.exe /d /c mklink "$drive\relative" "lab\proof.bin"
            if ($LASTEXITCODE -ne 0) { throw 'Cannot create the relative symlink' }
            New-Item -ItemType Junction -Path "$drive\junction" -Target "$drive\lab" | Out-Null
            if ([IO.File]::ReadAllText("$drive\relative") -cne 'windows!' -or
                [IO.File]::ReadAllText("$drive\junction\proof.bin") -cne 'windows!') {
                throw 'Windows did not resolve the test links'
            }
            $secret = "$drive\efs-native"
            [IO.File]::WriteAllText($secret,'Windows EFS disposable fixture')
            try {
                [IO.File]::Encrypt($secret)
            } catch {
                if (($_.Exception.GetBaseException().HResult -band 65535) -notin 50,6000,6004,6015) { throw }
                Write-Output "EFS service unavailable on this Windows runner"
                [IO.File]::Delete($secret)
            }
            if ([IO.File]::Exists($secret)) {
                if (!([IO.File]::GetAttributes($secret) -band [IO.FileAttributes]::Encrypted) -or
                    [IO.File]::ReadAllText($secret) -cne 'Windows EFS disposable fixture') { throw 'EFS fixture failed' }
                if ($kind -eq 'native') {
                    $folder = "$drive\efs-folder"
                    [IO.Directory]::CreateDirectory($folder) | Out-Null
                    [IO.File]::Encrypt($folder)
                    if (!([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::Encrypted)) {
                        throw 'Windows did not set the directory policy'
                    }
                    $hasEfs = $true
                }
                Write-Output "Windows created an encrypted file on $kind"
            }
            [IO.File]::WriteAllText($stream,'reply')
            [IO.File]::WriteAllBytes($sparse,$ascii.GetBytes('head'))
            fsutil.exe sparse setflag $sparse
            if ($LASTEXITCODE -ne 0) { throw 'Unable to mark test file sparse' }
            $file = [IO.File]::Open($sparse,'Open','Write','None')
            try {
                $file.Position = 327676
                $file.Write($ascii.GetBytes('tail'),0,4)
                $file.Flush($true)
            } finally { $file.Dispose() }
            [IO.File]::WriteAllText($packed,$pattern)
            $winPacked = "$drive\windows-packed"
            [void][IO.Directory]::CreateDirectory($winPacked)
            compact.exe /C /F /Q $winPacked
            if ($LASTEXITCODE -ne 0 -or !([IO.File]::GetAttributes($winPacked) -band [IO.FileAttributes]::Compressed)) {
                throw 'Windows could not set the directory compression policy'
            }
            compact.exe /C /F /Q $packed
            if ($LASTEXITCODE -ne 0 -or !([IO.File]::GetAttributes($packed) -band [IO.FileAttributes]::Compressed)) {
                throw 'Windows could not create the compressed fixture'
            }
            if ([IO.File]::ReadAllText($path) -cne 'windows!' -or [IO.File]::ReadAllText($stream) -cne 'reply') { throw 'Windows update failed' }
        }
        if ($PhaseFile) { [IO.File]::WriteAllText($PhaseFile,'CHKDSK') }
        Write-Output "Running read-only CHKDSK on $kind"
        chkdsk.exe $drive
        if ($LASTEXITCODE -ne 0) {
            Write-Output "CHKDSK failed for $kind with code $LASTEXITCODE"
            $failed = $true
        } else { Write-Output "Windows checked $kind" }
    } catch {
        # Preserve each independent size result. Any failure still fails the job.
        if ($kind -notmatch '^(large|reference)-') { throw }
        Write-Output "Qualification failure for $kind - $_"
        if ($check -and $check.DiskNumber -eq $disk[0].Number -and $drive -eq "$letter`:") {
            # Native read-only diagnosis of this specific disposable partition.
            chkdsk.exe $drive
        }
        $failed = $true
    } finally {
        if ($PhaseFile) { [IO.File]::WriteAllText($PhaseFile,'dismount') }
        Dismount-DiskImage -ImagePath $image | Out-Null
        Write-Output ("{0} detached after {1:F1}s" -f $kind,$timer.Elapsed.TotalSeconds)
    }
    if ($VerifyReturn -or $kind -in 'mft-512','mft-full-512','mft-external-512','efs') { continue }
    $src = [IO.File]::OpenRead($image)
    try {
        $src.Position = $start
        $out = [IO.File]::Open((Join-Path $PWD "media/$kind-return.img"),'CreateNew','Write','None')
        try {
            $chunk = [byte[]]::new(1MB)
            for ($left = $bytes; $left -gt 0; $left -= $chunk.Length) {
                $src.ReadExactly($chunk,0,$chunk.Length)
                $out.Write($chunk,0,$chunk.Length)
            }
        } finally { $out.Dispose() }
    } finally { $src.Dispose() }
}
if (!$VerifyReturn) {
    foreach ($kind in $kinds) {
        if ($kind -in 'mft-512','mft-full-512','mft-external-512','efs') { continue }
        if ((Get-Item -LiteralPath "media/$kind-return.img").Length -ne $bytes) {
            throw "Incomplete return image for $kind"
        }
    }
}
if ($failed) { throw 'Windows found an inconsistent image' }
