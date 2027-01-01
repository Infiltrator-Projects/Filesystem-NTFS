# SPDX-License-Identifier: GPL-3.0-or-later
# Bound each storage-management process. A hung VHD setup must not
# consume the whole Actions job or hide the name of the affected image.
param([Parameter(Mandatory)][ValidateSet('journal','earlier','quota','provider','units-8192','units-65536','units-131072','units-2097152')][string]$Group)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Keep the native volume and its dependent EFS fixture in one process.
# These other groups have independent VHDs, each with a unique work directory.
$kinds = switch ($Group) {
    'journal' { 'journal'; 'journal-native'; 'ranges'; 'ranges-wide' }
    'units-8192' { 'reference-4096'; 'large-4096'; 'reference-8192'; 'large-8192' }
    'earlier' { 'early-30'; 'early-12' }
    'quota' { 'quota'; 'quota-native'; 'quota-shapes' }
    'provider' { 'provider'; 'mft-512'; 'mft-full-512'; 'mft-external-512' }
    default {
        $unit = $Group.Substring(6)
        "reference-$unit"; "large-$unit"
    }
}
foreach ($kind in $kinds) {
    $phase = Join-Path $env:RUNNER_TEMP ("ntfs-" + [guid]::NewGuid().ToString('N'))
    try {
        for ($attempt=1; $attempt -le 2; $attempt++) {
            [IO.File]::WriteAllText($phase,'setup')
            Write-Output "Starting $kind on attempt $attempt"
            $argsList = @('-NoLogo','-NonInteractive','-NoProfile','-File','tests/windows-vhd.ps1',
                '-Group',$Group,'-Only',$kind,'-PhaseFile',('"' + $phase + '"'))
            $proc = Start-Process -FilePath (Join-Path $PSHOME 'pwsh.exe') -ArgumentList $argsList -PassThru -NoNewWindow
            $done = $proc.WaitForExit(90000)
            if (!$done -and $kind -eq 'large-2097152' -and [IO.File]::ReadAllText($phase) -eq 'dismount') {
                Write-Output "Waiting for Windows to release the 2 MiB cluster VHD"
                $done = $proc.WaitForExit(180000)
            }
            if ($done) {
                if ($proc.ExitCode -ne 0) { throw "$kind failed with code $($proc.ExitCode)" }
                # The three MFT fixtures are checked on Windows only.
                if ($kind -notin 'mft-512','mft-full-512','mft-external-512' -and
                    (Get-Item -LiteralPath "media/$kind-return.img").Length -ne 128MB) {
                    throw "Missing or incomplete $kind exchange"
                }
                break
            }
            $proc.Kill($true)
            if (!$proc.WaitForExit(10000)) { throw "Could not terminate timed out $kind worker" }
            $state = [IO.File]::ReadAllText($phase)
            # Never retry an assertion, completed setup, CHKDSK or a failed exit.
            if ($state -ne 'setup' -or $attempt -eq 2) { throw "$kind timed out during $state" }
            Write-Warning "Timed out while preparing $kind. Retrying once on a new disposable disk."
        }
    } finally { Remove-Item -LiteralPath $phase -ErrorAction SilentlyContinue }
}
