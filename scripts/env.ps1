# CleanC 开发环境激活脚本 (PowerShell)
# 优先复用本机 D:\CleanC\.toolchain 便携式 Go + Wails 环境，并将所有编译与模块缓存重定向到 D 盘，避免占用 C 盘空间。

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$ToolchainRoot = Join-Path $ProjectRoot ".toolchain"

if (Test-Path (Join-Path $ToolchainRoot "go\bin\go.exe")) {
    $env:GOROOT = Join-Path $ToolchainRoot "go"
    $env:PATH = "$($env:GOROOT)\bin;$env:PATH"
}

$env:GOPATH = Join-Path $ToolchainRoot "gopath"
$env:GOMODCACHE = Join-Path $ToolchainRoot "gopath\pkg\mod"
$env:GOCACHE = Join-Path $ToolchainRoot "gocache"
$env:GOTMPDIR = Join-Path $ToolchainRoot "tmp"
$env:npm_config_cache = Join-Path $ToolchainRoot "npm-cache"
$env:GOPROXY = "https://goproxy.cn,direct"

New-Item -ItemType Directory -Force -Path $env:GOPATH, $env:GOMODCACHE, $env:GOCACHE, $env:GOTMPDIR, $env:npm_config_cache | Out-Null
$env:PATH = "$($env:GOPATH)\bin;$env:PATH"

Write-Host "[CleanC Env] Go: $(go version)" -ForegroundColor Green
if (Get-Command wails -ErrorAction SilentlyContinue) {
    Write-Host "[CleanC Env] Wails: $(wails version | Select-Object -First 1)" -ForegroundColor Green
}
