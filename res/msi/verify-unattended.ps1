param([Parameter(Mandatory)][string]$MsiPath)

$ErrorActionPreference = 'Stop'
$msi = (Resolve-Path -LiteralPath $MsiPath).Path
$serviceName = 'remote.msk.sh'
$registryPath = 'HKLM:\SOFTWARE\remote.msk.sh\Enrollment'
$profiles = @(
    "$env:WINDIR\ServiceProfiles\LocalService\AppData\Roaming\remote.msk.sh",
    "$env:WINDIR\System32\config\systemprofile\AppData\Roaming\remote.msk.sh"
)

function Invoke-Installer([string]$Operation) {
    $process = Start-Process -FilePath 'msiexec.exe' -ArgumentList "$Operation `"$msi`" /qn /norestart" -PassThru -Wait
    if ($process.ExitCode -notin @(0, 3010)) {
        throw "msiexec $Operation exited with code $($process.ExitCode)"
    }
}

try {
    Invoke-Installer '/i'
    $service = Get-Service -Name $serviceName
    if ($service.Status -ne 'Running' -or $service.StartType -ne 'Automatic') {
        throw 'msiexec /qn did not start an automatic service'
    }
    $credential = Get-ItemPropertyValue -Path $registryPath -Name 'BootstrapPassword'
    if ($credential -isnot [byte[]] -or $credential.Length -lt 32) {
        throw 'The LocalSystem service did not provision an encrypted bootstrap password'
    }
    $config = $profiles |
        ForEach-Object { Join-Path $_ 'config\remote.msk.sh.toml' } |
        Where-Object { Test-Path -LiteralPath $_ } |
        Select-Object -First 1
    if (-not $config) { throw 'The LocalSystem configuration is missing' }
    $before = [regex]::Match((Get-Content -Raw -LiteralPath $config), '(?m)^password\s*=\s*"([^"]+)"').Groups[1].Value
    if (-not $before) { throw 'The permanent password verifier is missing' }

    $deadline = (Get-Date).AddMinutes(3)
    do {
        $logs = @($profiles | ForEach-Object {
            $logPath = Join-Path $_ 'log\server'
            if (Test-Path -LiteralPath $logPath) {
                Get-ChildItem -LiteralPath $logPath -Recurse -File
            }
        })
        $registered = $logs.Count -gt 0 -and (Select-String -Path $logs.FullName -SimpleMatch 'sysinfo updated' -Quiet)
        if (-not $registered) { Start-Sleep -Seconds 2 }
    } until ($registered -or (Get-Date) -ge $deadline)
    if (-not $registered) { throw 'The installed host did not receive a registration acknowledgement from remote.msk.sh' }

    Restart-Service -Name $serviceName
    $after = [regex]::Match((Get-Content -Raw -LiteralPath $config), '(?m)^password\s*=\s*"([^"]+)"').Groups[1].Value
    if ($after -cne $before) { throw 'Restart changed the device password' }
    Write-Output 'Silent installation, automatic service, stable password and server registration verified.'
}
finally {
    if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
        Invoke-Installer '/x'
        if (Get-Service -Name $serviceName -ErrorAction SilentlyContinue) {
            throw 'The silent uninstall did not remove the service'
        }
    }
}
