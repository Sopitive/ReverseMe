#requires -version 5.1
<#
.SYNOPSIS
  One-shot setup: a local, offline reverse-engineering workflow using opencode +
  reverseme + two local llama.cpp models (a tool-calling model for the actual
  work, a tiny CPU-only model dedicated to opencode's context compaction).

.DESCRIPTION
  Installs (idempotently -- safe to re-run):
    - opencode (standalone binary, if not already on PATH)
    - llama.cpp (CUDA build if an NVIDIA GPU is detected, else CPU build)
    - two GGUF models: a ~30B MoE tool-calling model, and a tiny 1.5B model
      used only for compaction (so compaction stays fast and never competes
      with the main model for GPU memory)
    - reverseme itself, from a zip you already have (this script never
      downloads reverseme -- it is not publicly distributed, see -ReversemeZip)
  Then writes opencode's global config (provider blocks, MCP server, the
  compaction-model override) and two launcher scripts for the llama.cpp
  servers.

  Everything lands under -InstallDir (default: %LOCALAPPDATA%\ReverseMeRE).
  Nothing is installed system-wide except opencode's own PATH entry (user-level).

.PARAMETER ReversemeZip
  Path to a reverseme-<version>-windows-x64.zip. Defaults to the newest such
  zip sitting next to this script. There is no public download for this --
  get it from whoever gave you this script.

.PARAMETER InstallDir
  Where everything is installed. Default: $env:LOCALAPPDATA\ReverseMeRE

.PARAMETER Cpu
  Force the CPU-only llama.cpp build even if an NVIDIA GPU is detected.

.PARAMETER SkipModels
  Skip downloading the two GGUF model files (use if you already placed them
  in <InstallDir>\models yourself, with the same filenames this script uses).

.EXAMPLE
  .\setup-opencode-windows.ps1
  .\setup-opencode-windows.ps1 -ReversemeZip C:\Downloads\reverseme-0.2.12-windows-x64.zip
#>
param(
    [string]$ReversemeZip,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "ReverseMeRE"),
    [switch]$Cpu,
    [switch]$SkipModels,
    [string]$MainModelUrl = "https://huggingface.co/unsloth/Qwen3-Coder-30B-A3B-Instruct-GGUF/resolve/main/Qwen3-Coder-30B-A3B-Instruct-Q4_K_M.gguf",
    [string]$CompactModelUrl = "https://huggingface.co/Qwen/Qwen2.5-1.5B-Instruct-GGUF/resolve/main/qwen2.5-1.5b-instruct-q4_k_m.gguf"
)

$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"   # Invoke-WebRequest is painfully slow with the default progress bar

function Write-Step($msg) { Write-Host "`n=== $msg" -ForegroundColor Cyan }
function Write-Info($msg) { Write-Host "    $msg" -ForegroundColor Gray }
function Write-Warn2($msg) { Write-Host "    WARNING: $msg" -ForegroundColor Yellow }

# ---- 0. reverseme zip -------------------------------------------------------
Write-Step "Locating reverseme"
if (-not $ReversemeZip) {
    $candidate = Get-ChildItem -Path $PSScriptRoot -Filter "reverseme-*-windows-x64.zip" -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($candidate) { $ReversemeZip = $candidate.FullName }
}
if (-not $ReversemeZip -or -not (Test-Path $ReversemeZip)) {
    throw "No reverseme-*-windows-x64.zip found. Pass -ReversemeZip <path>. " +
          "This script never downloads reverseme -- it isn't publicly distributed; get the zip from whoever gave you this script."
}
Write-Info "Using $ReversemeZip"

$dirs = @{
    Root     = $InstallDir
    Reverseme = Join-Path $InstallDir "reverseme"
    Llama    = Join-Path $InstallDir "llama"
    Models   = Join-Path $InstallDir "models"
    Opencode = Join-Path $InstallDir "opencode"
    Docs     = Join-Path $InstallDir "docs"
}
$dirs.Values | ForEach-Object { New-Item -ItemType Directory -Force -Path $_ | Out-Null }

# ---- 1. extract reverseme ---------------------------------------------------
Write-Step "Extracting reverseme"
Expand-Archive -Path $ReversemeZip -DestinationPath $dirs.Reverseme -Force
$reversemeExe = Get-ChildItem -Path $dirs.Reverseme -Filter "reverseme.exe" -Recurse | Select-Object -First 1
if (-not $reversemeExe) { throw "reverseme.exe not found inside $ReversemeZip -- is this really a reverseme Windows package?" }
Write-Info "reverseme.exe -> $($reversemeExe.FullName)"

$agentDoc = Get-ChildItem -Path $dirs.Reverseme -Filter "OPENCODE.md" -Recurse | Select-Object -First 1
if ($agentDoc) {
    Copy-Item $agentDoc.FullName (Join-Path $dirs.Docs "OPENCODE.md") -Force
} else {
    Write-Warn2 "docs/OPENCODE.md not found in the zip (older reverseme build?) -- opencode will run without the RE-agent instructions file."
}

# ---- 2. GPU detection + llama.cpp -------------------------------------------
Write-Step "Detecting GPU"
$hasNvidia = $false
if (-not $Cpu) {
    $gpu = Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match "NVIDIA" } | Select-Object -First 1
    if ($gpu) { $hasNvidia = $true; Write-Info "Found: $($gpu.Name) -- will use the CUDA build" }
    else { Write-Info "No NVIDIA GPU detected -- will use the CPU build" }
} else {
    Write-Info "-Cpu passed -- forcing the CPU build"
}

Write-Step "Finding the newest llama.cpp Windows release"
# NOTE: llama.cpp's GitHub-marked "latest" release is sometimes just a nightly
# tag with no real binaries attached, so this walks releases newest-first and
# picks the first one that actually has the assets it needs, not releases/latest.
$llamaAssets = $null
$llamaTag = $null
foreach ($rel in Invoke-RestMethod "https://api.github.com/repos/ggml-org/llama.cpp/releases?per_page=10") {
    $want = if ($hasNvidia) { "bin-win-cuda-12.4-x64.zip" } else { "bin-win-cpu-x64.zip" }
    $main = $rel.assets | Where-Object { $_.name -like "llama-*-$want" } | Select-Object -First 1
    if ($main) {
        $llamaAssets = @{ Main = $main }
        if ($hasNvidia) {
            $llamaAssets.Cudart = $rel.assets | Where-Object { $_.name -eq "cudart-llama-bin-win-cuda-12.4-x64.zip" } | Select-Object -First 1
        }
        $llamaTag = $rel.tag_name
        break
    }
}
if (-not $llamaAssets) { throw "Could not find a usable llama.cpp Windows release asset (checked the 10 newest releases)." }
Write-Info "llama.cpp $llamaTag : $($llamaAssets.Main.name)"

$llamaZip = Join-Path $env:TEMP $llamaAssets.Main.name
if (-not (Test-Path (Join-Path $dirs.Llama "llama-server.exe"))) {
    Write-Info "Downloading $($llamaAssets.Main.name) ($([math]::Round($llamaAssets.Main.size/1MB))MB)..."
    Invoke-WebRequest -Uri $llamaAssets.Main.browser_download_url -OutFile $llamaZip
    Expand-Archive -Path $llamaZip -DestinationPath $dirs.Llama -Force
    if ($llamaAssets.Cudart) {
        $cudartZip = Join-Path $env:TEMP $llamaAssets.Cudart.name
        Write-Info "Downloading $($llamaAssets.Cudart.name) (CUDA runtime DLLs)..."
        Invoke-WebRequest -Uri $llamaAssets.Cudart.browser_download_url -OutFile $cudartZip
        Expand-Archive -Path $cudartZip -DestinationPath $dirs.Llama -Force
    }
} else {
    Write-Info "llama-server.exe already present -- skipping download"
}
# both zips can extract into a nested build\bin\ -- flatten so llama-server.exe is directly in $dirs.Llama
$nested = Get-ChildItem -Path $dirs.Llama -Filter "llama-server.exe" -Recurse | Select-Object -First 1
if ($nested -and $nested.DirectoryName -ne $dirs.Llama) {
    Get-ChildItem -Path $nested.DirectoryName -File | Move-Item -Destination $dirs.Llama -Force
}

# ---- 3. models ---------------------------------------------------------------
$mainModelPath = Join-Path $dirs.Models "Qwen3-Coder-30B-A3B-Instruct-Q4_K_M.gguf"
$compactModelPath = Join-Path $dirs.Models "Qwen2.5-1.5B-Instruct-Q4_K_M.gguf"
if (-not $SkipModels) {
    Write-Step "Downloading models (this is the slow part -- ~18GB + ~1GB)"
    if (-not (Test-Path $mainModelPath)) {
        Write-Info "Main model: Qwen3-Coder-30B-A3B-Instruct-Q4_K_M.gguf"
        Invoke-WebRequest -Uri $MainModelUrl -OutFile $mainModelPath
    } else { Write-Info "Main model already present -- skipping" }
    if (-not (Test-Path $compactModelPath)) {
        Write-Info "Compaction model: Qwen2.5-1.5B-Instruct-Q4_K_M.gguf"
        Invoke-WebRequest -Uri $CompactModelUrl -OutFile $compactModelPath
    } else { Write-Info "Compaction model already present -- skipping" }
} else {
    Write-Step "Skipping model download (-SkipModels)"
    foreach ($p in @($mainModelPath, $compactModelPath)) {
        if (-not (Test-Path $p)) { Write-Warn2 "$p does not exist and -SkipModels was passed -- place it there yourself." }
    }
}

# ---- 4. opencode ---------------------------------------------------------------
Write-Step "Checking for opencode"
$opencodeCmd = Get-Command opencode -ErrorAction SilentlyContinue
if ($opencodeCmd) {
    $opencodeExe = $opencodeCmd.Source
    Write-Info "Already on PATH: $opencodeExe"
} else {
    Write-Info "Not found -- downloading the standalone build"
    $ocZip = Join-Path $env:TEMP "opencode-windows-x64.zip"
    Invoke-WebRequest -Uri "https://github.com/anomalyco/opencode/releases/latest/download/opencode-windows-x64.zip" -OutFile $ocZip
    Expand-Archive -Path $ocZip -DestinationPath $dirs.Opencode -Force
    $opencodeExeFile = Get-ChildItem -Path $dirs.Opencode -Filter "*.exe" -Recurse | Select-Object -First 1
    if (-not $opencodeExeFile) { throw "No .exe found inside the opencode zip -- its release layout may have changed." }
    $opencodeExe = $opencodeExeFile.FullName
    # user-level PATH, so future shells (and future runs of this script) see it without elevation
    $userPath = [Environment]::GetEnvironmentVariable("PATH", "User")
    $exeDir = Split-Path $opencodeExe -Parent
    if ($userPath -notlike "*$exeDir*") {
        [Environment]::SetEnvironmentVariable("PATH", "$userPath;$exeDir", "User")
        $env:PATH = "$env:PATH;$exeDir"
    }
    Write-Info "Installed: $opencodeExe (added to your user PATH -- open a new terminal to use the bare 'opencode' command)"
}

# ---- 5. launcher scripts for the two llama.cpp servers -----------------------
Write-Step "Writing server launcher scripts"
$llamaServerExe = Join-Path $dirs.Llama "llama-server.exe"

$mainLauncher = @"
# Main tool-calling model. -ngl auto lets llama.cpp fit as many layers onto
# your GPU as fit in VRAM at this context size; on CPU-only installs this
# still works, just slower.
& "$llamaServerExe" -m "$mainModelPath" -c 32768 -ngl auto --flash-attn on --jinja --port 8080
"@
Set-Content -Path (Join-Path $InstallDir "start-main.ps1") -Value $mainLauncher -Encoding UTF8

$compactLauncher = @"
# Tiny, CPU-only model used ONLY for opencode's context compaction (see
# opencode.json's agents.compaction.model). Deliberately -ngl 0: it never
# touches the GPU, so it can't contend with the main model's VRAM, and a
# 1.5B model is fast enough on CPU alone for the one-shot "summarize this"
# job compaction actually needs.
& "$llamaServerExe" -m "$compactModelPath" -c 16384 -ngl 0 --jinja --port 8081
"@
Set-Content -Path (Join-Path $InstallDir "start-compact.ps1") -Value $compactLauncher -Encoding UTF8

$startAll = @"
# Starts both llama.cpp servers as background jobs and leaves them running.
# Run this once per login before using opencode; Ctrl+C here does NOT stop
# them (they're background jobs) -- use stop-servers.ps1 for that.
Start-Job -Name ReversemeMainModel -ScriptBlock { & "$InstallDir\start-main.ps1" } | Out-Null
Start-Job -Name ReversemeCompactModel -ScriptBlock { & "$InstallDir\start-compact.ps1" } | Out-Null
Write-Host "Started. Check 'Get-Job' / 'Receive-Job -Name ReversemeMainModel' for status."
Write-Host "Main model:      http://127.0.0.1:8080  (may take 10-30s to finish loading)"
Write-Host "Compaction model: http://127.0.0.1:8081  (loads in ~1s, CPU-only)"
"@
Set-Content -Path (Join-Path $InstallDir "start-servers.ps1") -Value $startAll -Encoding UTF8

$stopAll = @"
Get-Job -Name ReversemeMainModel,ReversemeCompactModel -ErrorAction SilentlyContinue | Stop-Job -PassThru | Remove-Job
Write-Host "Stopped."
"@
Set-Content -Path (Join-Path $InstallDir "stop-servers.ps1") -Value $stopAll -Encoding UTF8
Write-Info "Wrote start-servers.ps1 / stop-servers.ps1 / start-main.ps1 / start-compact.ps1 in $InstallDir"

# ---- 6. opencode config --------------------------------------------------------
Write-Step "Locating opencode's config directory"
$pathsOutput = & $opencodeExe debug paths 2>$null
$configLine = $pathsOutput | Where-Object { $_ -match "^config\s+" }
if (-not $configLine) { throw "'opencode debug paths' didn't report a config line -- opencode may have changed its CLI. Output was:`n$pathsOutput" }
$configDir = ($configLine -split "\s+", 2)[1].Trim()
New-Item -ItemType Directory -Force -Path $configDir | Out-Null
$configPath = Join-Path $configDir "opencode.json"
Write-Info "Config: $configPath"

if (Test-Path $configPath) {
    $backup = "$configPath.bak-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
    Copy-Item $configPath $backup
    Write-Warn2 "An opencode.json already existed -- backed it up to $backup before overwriting."
}

# paths need forward slashes / escaped backslashes to be valid JSON string content either way;
# ConvertTo-Json handles the escaping, so build this as a real object, not a hand-written string.
$config = [ordered]@{
    '$schema' = "https://opencode.ai/config.json"
    provider  = [ordered]@{
        "local-qwen" = [ordered]@{
            npm     = "@ai-sdk/openai-compatible"
            name    = "Local Qwen"
            options = [ordered]@{ baseURL = "http://127.0.0.1:8080/v1"; apiKey = "local" }
            models  = [ordered]@{
                "$mainModelPath" = [ordered]@{
                    name         = "Qwen3-Coder-30B-A3B-Instruct"
                    limit        = [ordered]@{ context = 32768; output = 4096 }
                    capabilities = [ordered]@{ tools = $true; input = @("text"); output = @("text") }
                }
            }
        }
        "local-qwen-compact" = [ordered]@{
            npm     = "@ai-sdk/openai-compatible"
            name    = "Local Qwen (compaction)"
            options = [ordered]@{ baseURL = "http://127.0.0.1:8081/v1"; apiKey = "local" }
            models  = [ordered]@{
                "$compactModelPath" = [ordered]@{
                    name         = "Qwen2.5-1.5B-Instruct (compaction only)"
                    limit        = [ordered]@{ context = 16384; output = 2048 }
                    capabilities = [ordered]@{ tools = $false; input = @("text"); output = @("text") }
                }
            }
        }
    }
    model  = "local-qwen/$mainModelPath"
    agents = [ordered]@{ compaction = [ordered]@{ model = "local-qwen-compact/$compactModelPath" } }
    mcp    = [ordered]@{
        reverseme = [ordered]@{
            type    = "local"
            command = @($reversemeExe.FullName, "mcp", "--lean")
            enabled = $true
            timeout = 300000
        }
    }
}
if (Test-Path (Join-Path $dirs.Docs "OPENCODE.md")) {
    $config["instructions"] = @((Join-Path $dirs.Docs "OPENCODE.md"))
}

$config | ConvertTo-Json -Depth 10 | Set-Content -Path $configPath -Encoding UTF8
Write-Info "Wrote $configPath"

# ---- 7. smoke test ----------------------------------------------------------
Write-Step "Starting servers for a smoke test"
& (Join-Path $InstallDir "start-servers.ps1") | Out-Null
$deadline = (Get-Date).AddSeconds(60)
$mainUp = $false
while ((Get-Date) -lt $deadline) {
    try {
        Invoke-RestMethod "http://127.0.0.1:8080/v1/models" -TimeoutSec 2 | Out-Null
        $mainUp = $true
        break
    } catch { Start-Sleep -Seconds 2 }
}
if (-not $mainUp) {
    Write-Warn2 "Main model server didn't come up within 60s -- check 'Receive-Job -Name ReversemeMainModel'. It may just need more time on first load."
} else {
    Write-Info "Main model server is up."
}

try {
    $mcpStatus = & $opencodeExe mcp list 2>&1
    Write-Info "opencode mcp list: $mcpStatus"
} catch {
    Write-Warn2 "Couldn't run 'opencode mcp list': $_"
}

Write-Step "Done"
Write-Host @"
Installed to: $InstallDir

Each time you want to use this:
  1. $InstallDir\start-servers.ps1     (once per login; leaves two background jobs running)
  2. opencode run --standalone --auto "your reverse-engineering question"
     (--standalone matters: without it, opencode run depends on a background
     daemon that may not be running yet and can hang silently waiting for one.)

To stop the model servers: $InstallDir\stop-servers.ps1
"@ -ForegroundColor Green
