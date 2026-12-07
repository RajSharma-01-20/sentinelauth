$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

function Get-DockerEngineVersion {
    # PowerShell 5.1 can turn native stderr into a terminating error when the
    # caller sets ErrorActionPreference=Stop. A stopped Docker engine is an
    # expected startup condition, so handle that check without aborting.
    $previousPreference = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $version = docker info --format "{{.ServerVersion}}" 2>$null
        if ($LASTEXITCODE -eq 0) { return ($version -join "") }
        return $null
    } finally {
        $ErrorActionPreference = $previousPreference
    }
}

try {
    if (-not (Test-Path ".env")) {
        throw "Missing .env. Copy .env.example to .env and set the demo passwords first."
    }
    if (-not (Test-Path "keys/jwt_private.pem")) {
        throw "Missing signing key. Run scripts/generate_keys.ps1 first."
    }

    $dockerVersion = Get-DockerEngineVersion
    if (-not $dockerVersion) {
        $previousPreference = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        docker desktop start --detach 2>$null
        $startExitCode = $LASTEXITCODE
        $ErrorActionPreference = $previousPreference
        if ($startExitCode -ne 0) {
            $dockerDesktop = "${env:ProgramFiles}\Docker\Docker\Docker Desktop.exe"
            if (-not (Test-Path $dockerDesktop)) {
                throw "Docker Desktop was not found. Install and start Docker Desktop, then run this script again."
            }
            Start-Process -FilePath $dockerDesktop -WindowStyle Hidden
        }
        $dockerDeadline = (Get-Date).AddMinutes(2)
        while ((Get-Date) -lt $dockerDeadline) {
            Start-Sleep -Seconds 3
            $dockerVersion = Get-DockerEngineVersion
            if ($dockerVersion) { break }
        }
        if (-not $dockerVersion) {
            throw "Docker Desktop did not become ready within two minutes. Start it manually and retry."
        }
    }
    Write-Host "Docker Engine $dockerVersion is ready."

    docker compose -f docker-compose.yml -f docker-compose.local.yml up --build -d
    if ($LASTEXITCODE -ne 0) {
        throw "SentinelAuth did not start successfully. Check the Docker output above."
    }

    $deadline = (Get-Date).AddMinutes(2)
    $ready = $false
    while ((Get-Date) -lt $deadline) {
        try {
            $response = Invoke-WebRequest -Uri "http://localhost:8080/readyz" -UseBasicParsing -TimeoutSec 5
            if ($response.StatusCode -eq 200) {
                $ready = $true
                break
            }
        } catch {
            Start-Sleep -Seconds 3
        }
    }

    if (-not $ready) {
        docker compose -f docker-compose.yml -f docker-compose.local.yml ps
        throw "The app did not become ready within two minutes. Review the container status above."
    }

    Start-Process "http://localhost:8080"
    Write-Host "SentinelAuth is ready at http://localhost:8080"
    Write-Host "Demo tenant: acme-kk | Admin: admin@acme.co.jp"
    Write-Host "Use the DEMO_PASSWORD value from your local .env file."
} finally {
    Pop-Location
}
