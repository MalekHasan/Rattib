# The security check against a real Windows server: switches on the OpenSSH server that is part
# of Windows and has Rattib sign in to this very computer and check it, once with cmd.exe and
# once with PowerShell behind the connection, and once as a user without administrator rights.
# Each time it also stops a check halfway and breaks the connection under another. Nothing of it
# may be left afterwards, in any folder or still running.
#
# Windows, as administrator. It changes the SSH settings of the computer and adds a user, and
# takes both back at the end: for a CI runner, or a machine that is not yours to keep.
#
#   pwsh tools/guard_check.ps1
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
$keys = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
$shell = 'HKLM:\SOFTWARE\OpenSSH'
if ((Test-Path $keys) -or (Get-ItemProperty $shell -ErrorAction SilentlyContinue).DefaultShell) {
    throw 'this computer has SSH settings of its own, and they would not survive this'
}
$work = Join-Path ([IO.Path]::GetTempPath()) "rattib-guard-$PID"
New-Item -ItemType Directory $work | Out-Null

# (built once: cargo would build everything again for each check)
$tests = cargo test --release --no-run --message-format=json | ForEach-Object { ConvertFrom-Json $_ } |
    Where-Object { $_.executable -and $_.target.name -eq 'rattib' -and $_.profile.test } | Select-Object -Last 1 -ExpandProperty executable
if (-not $tests) { throw 'the tests could not be built' }

# whether the check should end up with administrator rights (1) or not (0), and look for missing updates too (1)
function Test-Server([string]$what, [string]$user, [string]$password, [string]$root, [string]$deep) {
    Write-Host "::group::$what"
    $env:RATTIB_GUARD_SSH = "$user@127.0.0.1:22"; $env:RATTIB_GUARD_KEY = "$work\key"; $env:RATTIB_GUARD_PASSWORD = $password
    $env:RATTIB_GUARD_ROOT = $root; $env:RATTIB_GUARD_DEEP = $deep
    & $tests guard_live --ignored --nocapture --test-threads=1 | Tee-Object -Variable said | Out-Host
    if ($LASTEXITCODE -or -not ($said -match '3 passed')) {
        Get-WinEvent -LogName OpenSSH/Operational -MaxEvents 30 -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "sshd: $($_.Message)" }
        throw "$what failed"
    }
    Write-Host '::endgroup::'
}

# (the newest versions of Windows Server have it installed, but not running)
if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) {
    Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' | Out-Null
}
Start-Service sshd # (its first start makes the host keys and the settings)
# (a name with a space: what starts ServerGuard cannot have one in it)
$plain = 'rattib guard'
try {
    ssh-keygen -q -t ed25519 -N '' -f "$work\key"
    if ($LASTEXITCODE) { throw 'no key was made' }
    # (sshd takes no list of keys that anybody else may write to)
    Copy-Item "$work\key.pub" $keys
    icacls $keys /inheritance:r /grant '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null
    if ($LASTEXITCODE) { throw 'icacls failed' }
    Test-Server 'administrator, cmd.exe' $env:USERNAME '' 1 1

    if (-not (Test-Path $shell)) { New-Item $shell | Out-Null }
    New-ItemProperty $shell DefaultShell -Value "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" | Out-Null
    Test-Server 'administrator, PowerShell' $env:USERNAME '' 1 0
    Remove-ItemProperty $shell DefaultShell

    $password = -join ((1..24 | ForEach-Object { [char](Get-Random -Minimum 97 -Maximum 122) }) + 'A9!')
    New-LocalUser $plain -Password (ConvertTo-SecureString $password -AsPlainText -Force) | Out-Null
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $plain
    # (since Windows Server 2025, SSH is for administrators and for this group)
    if (Get-LocalGroup 'OpenSSH Users' -ErrorAction SilentlyContinue) { Add-LocalGroupMember 'OpenSSH Users' -Member $plain }
    Test-Server 'ordinary user' $plain $password 0 1

    # (that user cannot look into the folder that all users share)
    $left = Get-ChildItem "$env:SystemRoot\Temp", "$env:SystemDrive\Users\*\AppData\Local\Temp" -ErrorAction SilentlyContinue |
        Where-Object Name -Match '^(rattib-check|serverguard)-'
    if ($left) { throw "left behind: $left" }
    Write-Host 'the security check works, and leaves nothing behind'
} finally {
    Stop-Service sshd
    Remove-Item -Force $keys -ErrorAction SilentlyContinue
    Remove-ItemProperty $shell DefaultShell -ErrorAction SilentlyContinue
    Get-CimInstance Win32_UserProfile | Where-Object LocalPath -Like "*\$plain" | Remove-CimInstance -ErrorAction SilentlyContinue
    Remove-LocalUser $plain -ErrorAction SilentlyContinue
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}
