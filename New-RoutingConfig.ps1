#Requires -Version 5.1
<#
.SYNOPSIS
Create a per-machine ProxiFyre example OUTSIDE the checkout.
No services, drivers, proxy settings or existing files are changed.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $TelegramDirectory = (Join-Path $env:APPDATA 'Telegram Desktop'),
    [string] $CodexLocation,
    [switch] $IncludeModrinth,
    [string] $ModrinthDirectory = (Join-Path $env:LOCALAPPDATA 'Modrinth App')
)
$ErrorActionPreference = 'Stop'
if (-not $CodexLocation) {
    $package = Get-AppxPackage -Name 'OpenAI.Codex' |
        Where-Object PackageFamilyName -eq 'OpenAI.Codex_2p2nqsd0c76g0' |
        Select-Object -First 1
    if (-not $package -or -not $package.InstallLocation) {
        throw 'Codex MSIX package not found. Use -CodexLocation with the package directory.'
    }
    $CodexLocation = $package.InstallLocation
}

$packageDir = Get-Item -LiteralPath $CodexLocation -Force
$tgDir = Get-Item -LiteralPath $TelegramDirectory -Force
if (-not $packageDir.PSIsContainer -or $packageDir.Name -notlike 'OpenAI.Codex_*__2p2nqsd0c76g0') {
    throw 'Expected an OpenAI.Codex package directory.'
}
$hasClient = (Test-Path -LiteralPath (Join-Path $packageDir.FullName 'app\ChatGPT.exe') -PathType Leaf) -or
             (Test-Path -LiteralPath (Join-Path $packageDir.FullName 'app\Codex.exe') -PathType Leaf)
if (-not $hasClient) { throw 'No supported executable in the Codex package.' }
$telegram = Join-Path $tgDir.FullName 'Telegram.exe'
if (-not $tgDir.PSIsContainer -or -not (Test-Path -LiteralPath $telegram -PathType Leaf)) {
    throw 'Telegram Desktop not found. Use -TelegramDirectory to specify the installed folder.'
}
$pattern = Join-Path $packageDir.Parent.FullName 'OpenAI.Codex_*__2p2nqsd0c76g0\app\**'
$appNames = @($pattern, $telegram)
$updater = Join-Path $tgDir.FullName 'Updater.exe'
if (Test-Path -LiteralPath $updater -PathType Leaf) { $appNames += $updater }
if ($IncludeModrinth) {
    # Match the native launcher only. Never add Java or the shared WebView2 runtime.
    $launcher = Get-Item -LiteralPath (Join-Path $ModrinthDirectory 'Modrinth App.exe') -Force
    if ($launcher.PSIsContainer) { throw 'Expected a Modrinth App.exe file.' }
    $appNames += $launcher.FullName
}

$config = [ordered]@{
    logLevel = 'Error'
    bypassLan = $true
    proxies = @([ordered]@{
        id = 'codex-telegram-gateway'
        appNames = $appNames
        socks5ProxyEndpoint = '127.0.0.1:28763'
        socks5Transport = 'TCP'
        supportedProtocols = @('TCP', 'UDP')
        supportedAddressFamilies = @('IPv4', 'IPv6')
    })
    excludes = @()
}
$dir = Join-Path $env:LOCALAPPDATA 'CodexTelegramGateway'
$file = Join-Path $dir 'app-config.example.json'
if (Test-Path -LiteralPath $file) {
    throw 'Example already exists. Review it and rename it before regenerating.'
}
if ($PSCmdlet.ShouldProcess($file, 'Create a local ProxiFyre example')) {
    $null = [IO.Directory]::CreateDirectory($dir)
    $utf8 = [Text.UTF8Encoding]::new($false)
    $bytes = $utf8.GetBytes(($config | ConvertTo-Json -Depth 8))
    $stream = [IO.File]::Open($file, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
    Write-Output $file
}
