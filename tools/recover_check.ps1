# Deleted files on real drives: makes virtual disks (R:) with NTFS, exFAT and FAT32, fills them,
# deletes from them, and has Rattib bring the files back, byte for byte, reading the drive the
# way it does on somebody's computer. Windows, as administrator. Only the virtual disks are
# written to; for the length of the check, Windows does not tell drives what was deleted (TRIM).
#
#   pwsh tools/recover_check.ps1
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$work = Join-Path ([IO.Path]::GetTempPath()) "rattib-check-$PID"
New-Item -ItemType Directory $work | Out-Null
$env:RATTIB_SAMPLES = Join-Path $work 'samples'

# (built once: cargo would build everything again for each check)
$tests = cargo test --release --no-run --message-format=json | ForEach-Object { ConvertFrom-Json $_ } |
    Where-Object { $_.executable -and $_.target.name -eq 'rattib' -and $_.profile.test } | Select-Object -Last 1 -ExpandProperty executable
if (-not $tests) { throw 'the tests could not be built' }

function Invoke-Check([string]$test) {
    & $tests $test --ignored --nocapture --test-threads=1 | Tee-Object -Variable said | Out-Host
    if ($LASTEXITCODE -or -not ($said -match '1 passed')) { throw "$test failed" }
}

# what to search, by name (1) or only by contents (0), deep (1) or quick (0)
function Test-Recovery([string]$what, [string]$look, [string]$names, [string]$deep) {
    Write-Host "::group::$what ($look), names=$names deep=$deep"
    $env:RATTIB_LOOK = $look; $env:RATTIB_WANT = $env:RATTIB_SAMPLES; $env:RATTIB_NAMES = $names; $env:RATTIB_DEEP = $deep
    Invoke-Check live_recover
    Write-Host '::endgroup::'
}

function Invoke-DiskPart([string[]]$lines) {
    $script = Join-Path $work 'diskpart.txt'
    Set-Content -Path $script -Value $lines -Encoding ascii
    diskpart /s $script
    if ($LASTEXITCODE) { throw 'diskpart failed' }
}

function New-Drive([string]$fs) {
    $vhd = Join-Path $work "$fs.vhd"
    Invoke-DiskPart "create vdisk file=`"$vhd`" maximum=1500 type=expandable", "select vdisk file=`"$vhd`"", 'attach vdisk', 'create partition primary', "format fs=$fs label=RATTIB quick", 'assign letter=R'
    if ($fs -eq 'fat32') {
        # Windows wipes half of the number of a file's first cluster when it deletes it there.
        # That shows from cluster 65,536 on, so this puts everything else behind that
        $f = [IO.File]::Create('R:\filler.bin')
        $f.SetLength(300MB)
        $f.Close()
    }
    # the same files once more: these stay, so the deleted ones are not alone
    New-Item -ItemType Directory 'R:\keep' | Out-Null
    Copy-Item -Recurse (Join-Path $env:RATTIB_SAMPLES 'Users') 'R:\keep'
}

function Copy-Samples {
    Copy-Item -Recurse -Force (Join-Path $env:RATTIB_SAMPLES 'Users') 'R:\'
    Write-VolumeCache R
}

function Remove-Samples {
    Remove-Item -Recurse -Force 'R:\Users'
    Write-VolumeCache R
}

fsutil behavior set DisableDeleteNotify 1
try {
    Invoke-Check live_samples
    foreach ($fs in 'ntfs', 'exfat', 'fat32') {
        New-Drive $fs
        Invoke-Check places_here

        Copy-Samples
        Remove-Samples
        Test-Recovery "$fs, deleted" 'vol:R' 1 0
        Test-Recovery "$fs, deleted" 'vol:R' 0 1

        if ($fs -eq 'ntfs') {
            # a restore point is made, then the files are deleted and overwritten: only the copy has them
            Copy-Samples
            $made = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = 'R:\'; Context = 'ClientAccessible' }
            if ($made.ReturnValue -eq 0) {
                Remove-Samples
                cipher /w:R:\ | Out-Null
                Test-Recovery "$fs, overwritten, with a restore point" 'vol:R' 1 0
                Get-CimInstance Win32_ShadowCopy | Where-Object ID -EQ $made.ShadowID | Remove-CimInstance
            } else {
                Write-Host "::notice::no restore point could be made here ($($made.ReturnValue)), so that was not checked"
            }
        }

        # the partition itself is deleted, with the files still on it
        Copy-Samples
        $disk = (Get-Partition -DriveLetter R).DiskNumber
        Invoke-DiskPart "select disk $disk", 'select partition 1', 'delete partition override'
        Test-Recovery "$fs, partition deleted" "disk:$disk" 1 1
        Invoke-DiskPart "select vdisk file=`"$(Join-Path $work "$fs.vhd")`"", 'detach vdisk'
    }
    Write-Host 'every deleted file came back'
} finally {
    fsutil behavior set DisableDeleteNotify 0
    Get-ChildItem $work -Filter *.vhd | ForEach-Object { Dismount-DiskImage -ImagePath $_.FullName -ErrorAction SilentlyContinue | Out-Null }
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
