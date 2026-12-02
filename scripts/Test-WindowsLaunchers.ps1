$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$Workspace = Join-Path ([IO.Path]::GetTempPath()) ("forensicflow-smoke-" + [guid]::NewGuid().ToString('N'))
$Reservation = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$Reservation.Start()
$Port = $Reservation.LocalEndpoint.Port
$Reservation.Stop()
$Url = "http://127.0.0.1:$Port"
$OriginalDataDir = $env:FORENSICFLOW_DATA_DIR
$OriginalPort = $env:FORENSICFLOW_PORT
$Started = $null
try {
    $env:FORENSICFLOW_DATA_DIR = $Workspace
    $env:FORENSICFLOW_PORT = "$Port"
    & (Join-Path $Root 'FORENSICFLOW-Web.bat') -NoOpen
    if ($LASTEXITCODE -ne 0) { throw 'Web launcher failed.' }
    $Started = Invoke-RestMethod -Uri "$Url/api/launcher" -TimeoutSec 5
    if (-not $Started.instance -or -not $Started.pid) { throw 'The launched service did not identify its process.' }
    & (Join-Path $Root 'FORENSICFLOW-App.bat') -NoOpen
    if ($LASTEXITCODE -ne 0) { throw 'App launcher failed.' }
    $Current = Invoke-RestMethod -Uri "$Url/api/launcher" -TimeoutSec 5
    if ($Current.instance -ne $Started.instance -or $Current.pid -ne $Started.pid) {
        throw 'The second launcher did not reuse the service.'
    }
    & (Join-Path $Root '.venv\Scripts\python.exe') (Join-Path $PSScriptRoot 'smoke.py') --url $Url
    if ($LASTEXITCODE -ne 0) { throw 'The smoke test failed.' }
} finally {
    $env:FORENSICFLOW_DATA_DIR = $OriginalDataDir
    $env:FORENSICFLOW_PORT = $OriginalPort
    $Status = try { Invoke-RestMethod -Uri "$Url/api/launcher" -TimeoutSec 2 } catch { $null }
    if ($Started.pid -and $Status.instance -eq $Started.instance -and $Status.pid -eq $Started.pid) {
        $Server = Get-Process -Id $Started.pid -ErrorAction SilentlyContinue
        if ($Server -and $Server.ProcessName -eq 'python') {
            Stop-Process -InputObject $Server
            if (-not $Server.WaitForExit(8000)) { throw 'The smoke server is still running.' }
        }
    }
    if (Test-Path -LiteralPath $Workspace) {
        $Folder = Get-Item -LiteralPath $Workspace
        if ($Folder.FullName -ne $Workspace -or ($Folder.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected smoke test directory.'
        }
        if (Get-ChildItem -LiteralPath $Folder.FullName -Recurse -Force -Attributes ReparsePoint) {
            throw 'Unexpected link in the smoke test directory.'
        }
        for ($Attempt = 0; $Attempt -lt 10; $Attempt++) {
            try {
                Remove-Item -LiteralPath $Folder.FullName -Recurse -Force
                break
            } catch [IO.IOException] {
                if ($Attempt -eq 9) { throw }
                Start-Sleep -Milliseconds 250
            }
        }
    }
}
