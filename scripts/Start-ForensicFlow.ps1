[CmdletBinding()]
param(
    [ValidateSet('Web', 'App')][string]$Mode = 'Web',
    [ValidateRange(1024, 65535)][int]$Port = $(if ($env:FORENSICFLOW_PORT) { [int]$env:FORENSICFLOW_PORT } else { 8765 }),
    [switch]$NoOpen
)
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$Frontend = Join-Path $Root 'frontend'
$Dist = Join-Path $Frontend 'dist'
$Data = if (-not $env:FORENSICFLOW_DATA_DIR) { Join-Path $Root 'data' }
elseif ([IO.Path]::IsPathRooted($env:FORENSICFLOW_DATA_DIR)) { $env:FORENSICFLOW_DATA_DIR }
else { Join-Path $Root $env:FORENSICFLOW_DATA_DIR }
$Data = [IO.Path]::GetFullPath($Data)
$Runtime = Join-Path $Data 'launcher'
$Url = "http://127.0.0.1:$Port/"

function Get-ContentHash([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($algorithm.ComputeHash($stream)).Replace('-', '') }
    finally { $stream.Dispose(); $algorithm.Dispose() }
}

$Hasher = [System.Security.Cryptography.SHA256]::Create()
try {
    $Identity = if ($Data -eq (Join-Path $Root 'data')) { $Root } else { "$Root|$Data" }
    $Identity = $Identity.ToLowerInvariant()
    $Instance = [BitConverter]::ToString($Hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($Identity))).Replace('-', '')
} finally { $Hasher.Dispose() }

function Get-ServerStatus {
    try {
        $status = Invoke-RestMethod -Uri "${Url}api/launcher" -TimeoutSec 2
        if ($status.instance -eq $Instance) { return $status }
    } catch { return $null }
}

function Test-Server {
    $status = Get-ServerStatus
    return ($status.login -eq $true)
}

function Find-AppBrowser {
    foreach ($name in @('msedge.exe', 'chrome.exe')) {
        $registered = Get-Command $name -ErrorAction SilentlyContinue
        if ($registered) { return $registered.Source }
        $relative = if ($name -eq 'msedge.exe') { 'Microsoft\Edge\Application\msedge.exe' } else { 'Google\Chrome\Application\chrome.exe' }
        foreach ($base in @(${env:ProgramFiles(x86)}, $env:ProgramFiles, $env:LOCALAPPDATA)) {
            if ($base) {
                $candidate = Join-Path $base $relative
                if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
            }
        }
    }
    throw 'Install Microsoft Edge or Google Chrome to open FORENSICFLOW in an application window.'
}

$Mutex = New-Object System.Threading.Mutex($false, "Local\FORENSICFLOW-$Port")
$Locked = $false
try {
    if (-not $NoOpen -and $Mode -eq 'App') { $Browser = Find-AppBrowser }
    try { $Locked = $Mutex.WaitOne([TimeSpan]::FromMinutes(3)) }
    catch [System.Threading.AbandonedMutexException] { $Locked = $true }
    if (-not $Locked) { throw 'Another launcher is still starting FORENSICFLOW. Try again shortly.' }
    $existing = Get-ServerStatus
    if ($existing -and -not $existing.login) {
        throw "An older FORENSICFLOW server is running on port $Port (PID $($existing.pid)). Stop it after its active work finishes, then launch again."
    }
    if (-not (Test-Server)) {
        $probe = New-Object System.Net.Sockets.TcpClient
        try {
            $connection = $probe.ConnectAsync('127.0.0.1', $Port)
            if ($connection.Wait(500) -and $probe.Connected) { throw "Port $Port is already used by another application." }
        } catch [System.AggregateException] {
            if ($connection.Exception.InnerException.SocketErrorCode -ne 'ConnectionRefused') { throw }
        } finally { $probe.Dispose() }

        New-Item -ItemType Directory -Path $Runtime -Force | Out-Null
        $Python = Join-Path $Root '.venv\Scripts\python.exe'
        if (-not (Test-Path -LiteralPath $Python)) {
            $Bootstrap = Get-Command python.exe -ErrorAction SilentlyContinue
            if (-not $Bootstrap) { throw 'Install Python 3.11 or newer and add it to PATH.' }
            & $Bootstrap.Source -m venv (Join-Path $Root '.venv')
            if ($LASTEXITCODE) { throw 'Could not create the Python environment.' }
        }
        & $Python -c 'import sys; sys.exit(sys.version_info < (3, 11))'
        if ($LASTEXITCODE) { throw 'FORENSICFLOW requires Python 3.11 or newer.' }

        $Requirements = Join-Path $Root 'backend\requirements.txt'
        $RequirementsHash = Get-ContentHash $Requirements
        $PythonStamp = Join-Path $Root '.venv\.forensicflow-requirements'
        $InstalledRequirements = Get-Content -LiteralPath $PythonStamp -ErrorAction SilentlyContinue
        if ($RequirementsHash -ne $InstalledRequirements) {
            & $Python -m pip --disable-pip-version-check install -r $Requirements
            if ($LASTEXITCODE) { throw 'Python dependency installation failed. Check the output above.' }
            Set-Content -LiteralPath $PythonStamp -Value $RequirementsHash
        }

        $Npm = Get-Command npm.cmd -ErrorAction SilentlyContinue
        if (-not $Npm) { throw 'Install a supported Node.js release with npm and add it to PATH.' }
        $LockHash = Get-ContentHash (Join-Path $Frontend 'package-lock.json')
        $NodeStamp = Join-Path $Frontend 'node_modules\.forensicflow-lock'
        if ($LockHash -ne (Get-Content -LiteralPath $NodeStamp -ErrorAction SilentlyContinue)) {
            & $Npm.Source --prefix $Frontend ci --prefer-offline --no-audit --no-fund
            if ($LASTEXITCODE) { throw 'Frontend dependency installation failed. Check the output above.' }
            Set-Content -LiteralPath $NodeStamp -Value $LockHash
        }
        & $Npm.Source --prefix $Frontend run build
        if ($LASTEXITCODE) { throw 'Frontend build failed. Check the output above.' }

        $env:FORENSICFLOW_FRONTEND_DIR = $Dist
        $env:FORENSICFLOW_DATA_DIR = $Data
        $env:FORENSICFLOW_LAUNCHER_ID = $Instance
        $Server = Start-Process -FilePath $Python -WorkingDirectory $Root -WindowStyle Hidden -PassThru `
            -ArgumentList @('-m','uvicorn','app.main:app','--app-dir','backend','--host','127.0.0.1','--port',"$Port",'--no-access-log') `
            -RedirectStandardOutput (Join-Path $Runtime "server-$Port.log") `
            -RedirectStandardError (Join-Path $Runtime "server-$Port-error.log")
        for ($attempt = 0; $attempt -lt 40; $attempt++) {
            if (Test-Server) { break }
            if ($Server.HasExited) { break }
            Start-Sleep -Milliseconds 250
        }
        if (-not (Test-Server)) {
            if (-not $Server.HasExited) { Stop-Process -Id $Server.Id }
            throw "The local server did not start. See $Runtime\server-$Port-error.log."
        }
    }
    Write-Host "FORENSICFLOW is ready at $Url"
    if (-not $NoOpen) {
        if ($Mode -eq 'Web') { Start-Process $Url }
        else {
            $Profile = Join-Path $Runtime "app-profile-$Port"
            Start-Process -FilePath $Browser -ArgumentList @("--app=$Url", ('--user-data-dir="' + $Profile + '"'), '--no-first-run')
        }
    }
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
} finally {
    if ($Locked) { $Mutex.ReleaseMutex() }
    $Mutex.Dispose()
}
