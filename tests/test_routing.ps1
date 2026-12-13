#Requires -Version 5.1
# Offline integration test: only creates dummy files under a unique temporary directory.
$ErrorActionPreference = 'Stop'
$repo = Split-Path $PSScriptRoot -Parent
$generate = Join-Path $repo 'New-RoutingConfig.ps1'
$webview = Join-Path $repo 'Set-ModrinthWebView.ps1'
$original = $env:LOCALAPPDATA
$root = Join-Path ([IO.Path]::GetTempPath()) ('ctg-check-' + [guid]::NewGuid().ToString('N'))
$created = @()
$folders = @()
try {
    $env:LOCALAPPDATA = $root
    $package = Join-Path $root 'OpenAI.Codex_0.0.0.0_x64__2p2nqsd0c76g0'
    $bin = Join-Path $package 'app'
    $tg = Join-Path $root 'Telegram Desktop'
    $mod = Join-Path $root 'Modrinth App'
    $output = Join-Path $root 'CodexTelegramGateway'
    $file = Join-Path $output 'app-config.example.json'
    foreach ($d in @($root, $package, $bin, $tg, $mod)) {
        $null = [IO.Directory]::CreateDirectory($d)
        $folders = @($d) + $folders
    }
    $launcher = Join-Path $mod 'Modrinth App.exe'
    foreach ($item in @((Join-Path $bin 'Codex.exe'), (Join-Path $tg 'Telegram.exe'),
                         (Join-Path $tg 'Updater.exe'), $launcher)) {
        [IO.File]::Open($item, 'CreateNew', 'Write').Close()
        $created += $item
    }
    $params = @{ CodexLocation = $package; TelegramDirectory = $tg }
    $folders = @($output) + $folders
    $created += $file
    foreach ($include in @($false, $true)) {
        $null = & $generate @params -IncludeModrinth:$include
        $config = [IO.File]::ReadAllText($file) | ConvertFrom-Json
        $rule = $config.proxies[0]
        if ($rule.socks5ProxyEndpoint -ne '127.0.0.1:28763' -or
            $rule.includeChildren -or !$config.bypassLan -or
            ($rule.appNames -contains $launcher) -ne $include -or
            $rule.appNames.Count -ne (3 + [int]$include) -or
            @($rule.appNames | Where-Object { $_ -match '(javaw?|msedgewebview2)\.exe$' }).Count) {
            throw 'Unexpected routing scope.'
        }
        $refused = $false
        try { $null = & $generate @params } catch { $refused = $_.Exception.Message -like 'Example already exists*' }
        if (!$refused) { throw 'Existing local configuration was not protected.' }
        [IO.File]::Delete($file)
    }
    $errors = $null
    $null = [Management.Automation.Language.Parser]::ParseFile($webview, [ref]$null, [ref]$errors)
    if ($errors.Count) { throw 'WebView2 script failed to parse.' }
    Write-Output 'Routing tests passed.'
} finally {
    $env:LOCALAPPDATA = $original
    foreach ($f in $created) { if ([IO.File]::Exists($f)) { [IO.File]::Delete($f) } }
    foreach ($d in $folders) { if ([IO.Directory]::Exists($d)) { [IO.Directory]::Delete($d, $false) } }
}
