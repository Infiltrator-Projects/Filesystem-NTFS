# SPDX-License-Identifier: GPL-3.0-or-later
# Run only on the private, disposable Windows VHD test fixture. Use
# the public recipient metadata created by File.Encrypt in this job.
# Neither private certificates nor a file key leave the runner.
param([string]$Work)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$lib = Join-Path $Work 'efs-host.dll'
$compiler = (Get-Command g++.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
& $compiler -std=c++20 -O1 -shared -static -DSANITISE -Iinclude -Imodule tests/windows-efs.cpp src/provider.cpp -o $lib
if ($LASTEXITCODE -ne 0) { throw 'Could not build the memory-only test host' }
Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;
public static class EfsTestHost {
    [DllImport(@"$lib", CallingConvention=CallingConvention.Cdecl)]
    public static extern int exercise([In, Out] byte[] image, uint length,
        [In, Out] byte[] answer, uint bytes, int create);
}
"@
$volume = [IO.File]::ReadAllBytes((Resolve-Path 'media/native-return.img').Path)
$meta = [byte[]]::new(65536)
$size = [EfsTestHost]::exercise($volume,$volume.Length,$meta,$meta.Length,0)
if ($size -lt 84 -or $size -gt 65536) { throw "EFS recipient fixture unavailable ($size)" }
function Get-EfsWord([int]$at) {
    if ($at -lt 0 -or $at -gt ($size-4)) { throw 'EFS field exceeds the native envelope' }
    return [BitConverter]::ToUInt32($meta,$at)
}
$ddf = Get-EfsWord 64
if ((Get-EfsWord 0) -ne $size -or (Get-EfsWord 8) -ne 2 -or (Get-EfsWord 68) -or
    $ddf -lt 84 -or (Get-EfsWord $ddf) -ne 1) { throw 'Expected a single disposable EFS recipient' }
$field = $ddf+4
$credential = $field+(Get-EfsWord ($field+4))
$keySize = Get-EfsWord ($field+8)
$keyAt = $field+(Get-EfsWord ($field+12))
if ((Get-EfsWord ($field+16)) -or (Get-EfsWord ($credential+8)) -ne 3 -or
    ($keyAt+$keySize) -gt $size) { throw 'Expected an RSA certificate recipient' }
$certData = $credential+(Get-EfsWord ($credential+16))
$offset = $certData+(Get-EfsWord ($certData+4))
if ((Get-EfsWord $certData) -ne 20 -or ($offset+20) -gt $keyAt) { throw 'Bad certificate reference' }
$thumbprint = [Convert]::ToHexString($meta,$offset,20)
$recipient = Get-Item -LiteralPath "Cert:\CurrentUser\My\$thumbprint" -ErrorAction Stop
$rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($recipient)
if (!$rsa -or $rsa.KeySize -lt 2048 -or $rsa.KeySize/8 -ne $keySize) { throw 'Invalid EFS public key' }
# MS-EFSR 2.2.2.1.5. Generate a distinct key for each new file.
$plain = [byte[]]::new(48)
$answer = [byte[]]::new(32+$size)
try {
    [BitConverter]::GetBytes([uint32]32).CopyTo($plain,0)
    [BitConverter]::GetBytes([uint32]256).CopyTo($plain,4)
    [BitConverter]::GetBytes([uint32]0x6610).CopyTo($plain,8)
    foreach ($mode in 1,2,3,4,5) {
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($plain,16,32) } finally { $rng.Dispose() }
        $encrypted = $rsa.Encrypt($plain,[Security.Cryptography.RSAEncryptionPadding]::Pkcs1)
        if ($encrypted.Length -ne $keySize) { throw 'Wrapped key size mismatch' }
        [Array]::Reverse($encrypted)
        $encrypted.CopyTo($meta,$keyAt)
        [Array]::Copy($plain,16,$answer,0,32)
        [Array]::Copy($meta,0,$answer,32,$size)
        $result = [EfsTestHost]::exercise($volume,$volume.Length,$answer,$answer.Length,$mode)
        if ($result -ne 0) { throw "Test host mode $mode failed ($result)" }
    }
} finally {
    [Array]::Clear($plain,0,$plain.Length)
    [Array]::Clear($answer,0,$answer.Length)
    $rsa.Dispose()
    $recipient.Dispose()
}
[IO.File]::WriteAllBytes((Join-Path $Work 'efs.img'),$volume)
