#Requires -Version 5.1
<#
.SYNOPSIS
Route only Modrinth's WebView2 traffic to the local SOCKS5 gateway.
Run as the intended Windows user. Does not stop the launcher or install software.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Enable', 'Disable')]
    [string] $Mode
)
$ErrorActionPreference = 'Stop'
$path = 'Software\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments'
$names = @('Modrinth App.exe', 'ModrinthApp')
$flags = '--proxy-server=socks5://127.0.0.1:28763 --disable-quic --force-webrtc-ip-handling-policy=disable_non_proxied_udp --dns-prefetch-disable'
$user = [Microsoft.Win32.Registry]::CurrentUser
$machine = [Microsoft.Win32.Registry]::LocalMachine
$enable = $Mode -eq 'Enable'
$changes = @()

foreach ($root in @($machine, $user)) {
    if (!$enable -and $root -eq $machine) { continue }
    $read = $root.OpenSubKey($path)
    try {
        $existing = if ($read) { @($read.GetValueNames()) }
        if ($enable -and $existing -contains '*') {
            throw 'An existing wildcard WebView2 policy needs manual review.'
        }
        foreach ($name in $names) {
            $present = $existing -contains $name
            if ($root -eq $machine) {
                if ($present) { throw 'A machine policy controls Modrinth. No changes made.' }
                continue
            }
            if ($present -and ($read.GetValueKind($name) -ne 'String' -or
                $read.GetValue($name) -cne $flags)) {
                throw 'An existing WebView2 entry differs. No changes made.'
            }
            if ($enable -ne $present) { $changes += $name }
        }
    } finally { if ($read) { $read.Close() } }
}
if (!$changes.Count) { Write-Output 'Already configured; nothing to change.'; return }
if (!$PSCmdlet.ShouldProcess("HKCU\$path (Modrinth only)", "$Mode SOCKS5 for WebView2")) { return }
if ($enable -and !(Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort 28763 -State Listen -ErrorAction SilentlyContinue)) {
    throw 'Start and verify the gateway before enabling WebView2 routing.'
}
$key = if ($enable) { $user.CreateSubKey($path) } else { $user.OpenSubKey($path, $true) }
if (!$key) { throw 'Cannot open the current-user WebView2 policy for writing.' }
$done = @()
try {
    foreach ($name in $changes) {
        if ($enable) {
            if ($key.GetValueNames() -contains $name) { throw 'Policy changed during setup.' }
            $key.SetValue($name, $flags, [Microsoft.Win32.RegistryValueKind]::String)
        } else {
            if ($key.GetValue($name) -cne $flags) { throw 'Policy changed during removal.' }
            $key.DeleteValue($name)
        }
        $done += $name
        if (($enable -and $key.GetValue($name) -cne $flags) -or
            (!$enable -and $key.GetValueNames() -contains $name)) { throw 'Policy verification failed.' }
    }
    $key.Flush()
} catch {
    foreach ($name in $done) {
        if ($enable -and $key.GetValue($name) -ceq $flags) { $key.DeleteValue($name, $false) }
        if (!$enable -and $key.GetValueNames() -notcontains $name) {
            $key.SetValue($name, $flags, [Microsoft.Win32.RegistryValueKind]::String)
        }
    }
    throw
} finally { $key.Close() }
Write-Output 'Done. Fully quit Modrinth App and reopen it for the change to take effect.'
