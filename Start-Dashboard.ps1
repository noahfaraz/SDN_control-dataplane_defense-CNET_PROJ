param(
    [string]$Distro = 'SDN-Ubuntu-20.04',
    [ValidateRange(1024, 65535)][int]$Port = 8088,
    [switch]$NoAutostart
)
$ErrorActionPreference = 'Stop'
$linuxProject = (& wsl.exe -d $Distro --exec wslpath -a $PSScriptRoot)
if ($LASTEXITCODE -ne 0) { throw "Cannot access the existing Ubuntu lab: $Distro" }
$linuxProject = $linuxProject.Trim()
$automatic = if ($NoAutostart) { '' } else { ' --autostart' }
# Only the validated integer port and a fixed flag enter shell code. Paths use --cd.
$command = "sudo service openvswitch-switch start && exec sudo /opt/sdn-lab/venv/bin/python -B -m lab.dashboard --port $Port$automatic"
$browserJob = Start-Job -ArgumentList $Port -ScriptBlock {
    param($dashboardPort)
    $url = "http://localhost:$dashboardPort"
    for ($attempt = 0; $attempt -lt 90; $attempt++) {
        try {
            $response = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 1
            if ($response.StatusCode -eq 200) { Start-Process $url; return }
        } catch { }
        Start-Sleep -Seconds 1
    }
}
Write-Host "Starting the existing WSL lab. Enter your Ubuntu sudo password if prompted."
Write-Host "Dashboard: http://localhost:$Port . Keep this terminal open. Ctrl+C stops it cleanly."
try {
    & wsl.exe -d $Distro --cd $linuxProject --exec /bin/bash -lc $command
} finally {
    Stop-Job -Job $browserJob -ErrorAction SilentlyContinue
    Remove-Job -Job $browserJob -Force -ErrorAction SilentlyContinue
}
