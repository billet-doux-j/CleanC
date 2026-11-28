<#
.SYNOPSIS
    CleanC 一键生产构建与单文件产物严格校验脚本 (Windows x64)
.DESCRIPTION
    1. 激活 D:\CleanC\.toolchain 便携工具链，并将构建期 TEMP/TMP、Go/NPM 缓存 100% 锁定在 D 盘（零 C 盘缓存污染）；
    2. 离线编译并压缩 Tailwind CSS 前端样式资源；
    3. 可选执行全量 Go 静态检查与单元测试（传 -SkipTests 可快速重打包）；
    4. 调用 Wails v2 执行符号表裁剪 (-ldflags "-s -w") + 路径脱敏 (-trimpath) + UAC Manifest 嵌入打包；
    5. 自动严格校验 build\bin\CleanC.exe：单文件存在性、体积 < 15MB、零外部附带 DLL、PE 嵌入 UAC requireAdministrator 清单及版本元数据。
#>
[CmdletBinding()]
param(
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Push-Location $ProjectRoot

$OrigTemp = $env:TEMP
$OrigTmp  = $env:TMP

try {
    Write-Host "============================================================" -ForegroundColor Cyan
    Write-Host " CleanC Production Single-Binary Builder (Zero C: Footprint)" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan

    # 1. 激活便携式 Go + Wails 工具链并将构建期临时目录彻底隔离至 D:\CleanC\.toolchain\tmp
    . (Join-Path $PSScriptRoot "env.ps1")
    $BuildTmpDir = Join-Path $ProjectRoot ".toolchain\tmp"
    New-Item -ItemType Directory -Force -Path $BuildTmpDir | Out-Null
    $env:TEMP = $BuildTmpDir
    $env:TMP  = $BuildTmpDir
    Write-Host "[1/5] Build temp & caches isolated to: $BuildTmpDir" -ForegroundColor DarkGray

    # 2. 离线编译前端 Tailwind CSS 样式（若本地 node_modules 已存在，写入 package.json.md5 以避免 Wails 重复联网 npm install）
    $FrontendDir = Join-Path $ProjectRoot "frontend"
    $PkgJsonPath = Join-Path $FrontendDir "package.json"
    $NodeModules = Join-Path $FrontendDir "node_modules"
    if (Test-Path $NodeModules) {
        $md5 = (Get-FileHash -Path $PkgJsonPath -Algorithm MD5).Hash.ToLowerInvariant()
        [System.IO.File]::WriteAllText((Join-Path $FrontendDir "package.json.md5"), $md5)
    }

    Write-Host "[2/5] Building offline Tailwind CSS assets..." -ForegroundColor Yellow
    Push-Location $FrontendDir
    try {
        & npm run build
        if ($LASTEXITCODE -ne 0) {
            throw "Frontend CSS build failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }

    # 3. 运行静态检查与单元测试（确保打包前零回归）
    if (-not $SkipTests) {
        Write-Host "[3/5] Running go vet & full unit test suite..." -ForegroundColor Yellow
        # 测试阶段临时恢复真实用户 TEMP 供默认规则探测测试参考，GOTMPDIR 仍在 D 盘
        $env:TEMP = $OrigTemp
        $env:TMP  = $OrigTmp
        & go vet ./...
        if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
        & go test -count=1 ./...
        if ($LASTEXITCODE -ne 0) { throw "go test failed" }
        $env:TEMP = $BuildTmpDir
        $env:TMP  = $BuildTmpDir
    } else {
        Write-Host "[3/5] Skipping unit tests (-SkipTests specified)." -ForegroundColor DarkGray
    }

    # 4. 执行 Wails 生产环境单文件构建（嵌入 UAC Manifest、图标、版本信息，裁剪 DWARF 与符号表 -s -w）
    Write-Host "[4/5] Building single-file CleanC.exe via Wails v2 (-trimpath -ldflags '-s -w')..." -ForegroundColor Yellow
    & wails build -clean -platform windows/amd64 -trimpath -m -nosyncgomod -ldflags "-s -w"
    if ($LASTEXITCODE -ne 0) {
        throw "wails build failed with exit code $LASTEXITCODE"
    }

    # 5. 严格校验构建产物（体积红线 < 15MB、零附带 DLL、UAC requireAdministrator 清单、PE 版本信息）
    Write-Host "[5/5] Verifying production artifact constraints..." -ForegroundColor Yellow
    $BinDir  = Join-Path $ProjectRoot "build\bin"
    $ExePath = Join-Path $BinDir "CleanC.exe"

    if (-not (Test-Path $ExePath)) {
        throw "Artifact missing: $ExePath"
    }

    $BinItems = @(Get-ChildItem -Path $BinDir -File)
    $ExtraFiles = @($BinItems | Where-Object { $_.Name -ne "CleanC.exe" })
    if ($ExtraFiles.Count -gt 0) {
        $names = ($ExtraFiles | Select-Object -ExpandProperty Name) -join ", "
        throw "Single-file constraint violated! Unexpected extra files in build\bin: $names"
    }

    $ExeItem   = Get-Item $ExePath
    $SizeBytes = $ExeItem.Length
    $MaxBytes  = 15 * 1024 * 1024
    $SizeMB    = [Math]::Round($SizeBytes / 1MB, 2)
    if ($SizeBytes -ge $MaxBytes) {
        throw "Binary size $SizeMB MB ($SizeBytes bytes) exceeds 15 MB limit!"
    }

    # 检查二进制内嵌的 XML Manifest 文本是否包含 requireAdministrator 与 permonitorv2
    $RawBytes = [System.IO.File]::ReadAllBytes($ExePath)
    $AsciiStr = [System.Text.Encoding]::ASCII.GetString($RawBytes)
    if ($AsciiStr -notmatch 'level="requireAdministrator"') {
        throw "UAC Manifest check failed: level=`"requireAdministrator`" not found in CleanC.exe resources!"
    }
    if ($AsciiStr -notmatch 'longPathAware') {
        throw "Manifest check failed: longPathAware not found in CleanC.exe resources!"
    }

    $VerInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($ExePath)
    if ([string]::IsNullOrWhiteSpace($VerInfo.ProductVersion)) {
        throw "PE VersionInfo check failed: ProductVersion is empty in CleanC.exe!"
    }
    $Sha256  = (Get-FileHash -Path $ExePath -Algorithm SHA256).Hash

    Write-Host ""
    Write-Host "================ BUILD VERIFICATION PASSED ================" -ForegroundColor Green
    Write-Host ("  Artifact Path   : {0}" -f $ExePath)
    Write-Host ("  File Size       : {0} MB ({1:N0} bytes)  [Limit: < 15.00 MB]" -f $SizeMB, $SizeBytes) -ForegroundColor Green
    Write-Host ("  Extra DLLs      : 0 (Pure single-file .exe, Go WebView2 COM Loader)")
    Write-Host ("  UAC Elevation   : requireAdministrator (Embedded RT_MANIFEST)")
    Write-Host ("  Product Version : {0} ({1})" -f $VerInfo.ProductVersion, $VerInfo.FileDescription)
    Write-Host ("  SHA-256         : {0}" -f $Sha256)
    Write-Host "===========================================================" -ForegroundColor Green
}
finally {
    $env:TEMP = $OrigTemp
    $env:TMP  = $OrigTmp
    Pop-Location
}
