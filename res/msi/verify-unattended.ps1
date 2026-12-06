param([Parameter(Mandatory)][string]$MsiPath, [switch]$VerifyRotation)

$ErrorActionPreference = 'Stop'
$msi = (Resolve-Path -LiteralPath $MsiPath).Path
$serviceName = 'RemoteMSK'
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

function Get-PasswordVerifier([string]$ConfigPath) {
    $value = & python -c "import sys,tomllib; print(tomllib.load(open(sys.argv[1], 'rb')).get('password', ''))" $ConfigPath
    if ($LASTEXITCODE -ne 0) { throw 'Unable to parse the installed configuration' }
    return $value
}

function Test-ServerLog([string]$Message) {
    $files = @($profiles | ForEach-Object {
        $logPath = Join-Path $_ 'log\server'
        if (Test-Path -LiteralPath $logPath) {
            Get-ChildItem -LiteralPath $logPath -Recurse -File
        }
    })
    return $files.Count -gt 0 -and (Select-String -Path $files.FullName -SimpleMatch $Message -Quiet)
}

try {
    Invoke-Installer '/i'
    $service = Get-Service -Name $serviceName
    if ($service.Status -ne 'Running' -or $service.StartType -ne 'Automatic') {
        throw 'msiexec /qn did not start an automatic service'
    }
    if ($service.Name -cne $serviceName -or $service.DisplayName -cne 'remote.msk.sh') {
        throw 'The Windows service name or display name is incorrect'
    }
    $startup = [Environment]::GetFolderPath('CommonStartup')
    if (-not (Test-Path -LiteralPath (Join-Path $startup 'remote.msk.sh Tray.lnk'))) {
        throw 'The normal tray shortcut is missing from the all-users Startup folder'
    }

    $credential = Get-ItemPropertyValue -Path $registryPath -Name 'BootstrapPassword'
    if ($credential -isnot [byte[]] -or $credential.Length -lt 32) {
        throw 'The LocalSystem service did not provision an encrypted bootstrap password'
    }
    foreach ($profilePath in $profiles) {
        $config = Join-Path $profilePath 'config\remote.msk.sh.toml'
        if (Test-Path -LiteralPath $config) {
            $before = Get-PasswordVerifier $config
            if ($before) { break }
        }
    }
    if (-not $before) { throw 'The permanent password verifier is missing' }

    $deadline = (Get-Date).AddMinutes(3)
    do {
        $registered = (Test-ServerLog 'sysinfo updated') -and (Test-ServerLog 'Managed password check-in accepted')
        if (-not $registered) { Start-Sleep -Seconds 2 }
    } until ($registered -or (Get-Date) -ge $deadline)
    if (-not $registered) { throw 'The installed host did not receive a registration acknowledgement from remote.msk.sh' }

    if ($VerifyRotation) {
        $deviceId = & python -c "import sys,tomllib; print(tomllib.load(open(sys.argv[1], 'rb')).get('id', ''))" $config
        Write-Output "Waiting for password rotation on the Windows test PC ${deviceId}."
        $deadline = (Get-Date).AddMinutes(8)
        do {
            $rotated = Test-ServerLog 'Managed password rotation applied'
            if (-not $rotated) { Start-Sleep -Seconds 2 }
        } until ($rotated -or (Get-Date) -ge $deadline)
        if (-not $rotated) { throw 'The installed host did not apply the queued rotation' }
        $rotatedVerifier = Get-PasswordVerifier $config
        if (-not $rotatedVerifier -or $rotatedVerifier -ceq $before) {
            throw 'The server-issued rotation did not change the stored password verifier'
        }
        $before = $rotatedVerifier
        Start-Sleep -Seconds 20
        Write-Output 'Server-issued rotation changed the stored Windows password.'
    }

    Restart-Service -Name $serviceName
    $after = Get-PasswordVerifier $config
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
