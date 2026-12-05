# scripts/install.ps1
$ErrorActionPreference = "Stop"
$AppName = "mcp-proxy"
$GitHubRepo = "TheAICompanyLabs/mcp-proxy-open-source"
$InstallDir = if ($env:RCF_INSTALL_DIR) { $env:RCF_INSTALL_DIR } else { "C:\mcp-proxy" }

Write-Host "Installing Universal MCP Proxy for Windows..."

$Version = $env:RCF_VERSION
if (-not $Version) {
    $ApiUrl = "https://api.github.com/repos/$GitHubRepo/releases/latest"
    $Release = Invoke-RestMethod -Uri $ApiUrl
    $Version = $Release.tag_name
}

if (-not $Version) {
    Write-Error "Failed to resolve release version."
    exit 1
}

$FileName = "$AppName-windows-amd64.exe.zip"
$BaseUrl = "https://github.com/$GitHubRepo/releases/download/$Version"
$TmpDir = Join-Path $env:TEMP ("rcf-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $FileName
    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"

    Write-Host "-> Downloading $Version ($FileName) and SHA256SUMS.txt..."
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$FileName" -OutFile $ArchivePath
    Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath

    Write-Host "-> Verifying SHA-256 integrity..."
    $SumLine = Get-Content $SumsPath | Where-Object { $_ -match ("\s+" + [regex]::Escape($FileName) + "$") } | Select-Object -First 1
    if (-not $SumLine) {
        throw "Checksum entry missing for $FileName in SHA256SUMS.txt (fail-closed)."
    }
    $ExpectedSha = ($SumLine -split "\s+")[0].ToLower()
    $ActualSha = (Get-FileHash -Algorithm SHA256 -Path $ArchivePath).Hash.ToLower()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA-256 verification FAILED for $FileName (got $ActualSha, expected $ExpectedSha)."
    }
    Write-Host "-> SHA-256 verified OK ($ActualSha)"

    if (-not (Test-Path -Path $InstallDir)) {
        New-Item -ItemType Directory -Path $InstallDir | Out-Null
    }

    Write-Host "-> Extracting to $InstallDir..."
    Expand-Archive -Path $ArchivePath -DestinationPath $InstallDir -Force

    $ExtractedFile = Join-Path $InstallDir "$AppName-windows-amd64.exe"
    $FinalBinary = Join-Path $InstallDir "$AppName.exe"
    if (Test-Path -Path $FinalBinary) {
        Remove-Item -Path $FinalBinary -Force
    }
    if (Test-Path -Path $ExtractedFile) {
        Rename-Item -Path $ExtractedFile -NewName "$AppName.exe" -Force
    }
    Unblock-File -Path $FinalBinary -ErrorAction SilentlyContinue

    Write-Host "Installation complete! Installed $Version to $FinalBinary"
    Write-Host "Note: On Windows 11 hosts with Smart App Control in strict enforcement mode, unsigned downloaded binaries may be blocked; build locally with: CGO_ENABLED=0 go build -trimpath -o mcp-proxy.exe ."
} finally {
    if (Test-Path -Path $TmpDir) {
        Remove-Item -Recurse -Force $TmpDir
    }
}
