#Requires -Version 5.1
<#
.SYNOPSIS
Register an optional, non-elevated logon task for this copy of gateway.py.
Does not start or replace a running gateway or modify ProxiFyre.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $Python = (Get-Command python.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
)
$ErrorActionPreference = 'Stop'
$taskName = 'Codex Telegram Gateway'
$script = (Get-Item -LiteralPath (Join-Path $PSScriptRoot 'gateway.py')).FullName
$pythonw = Join-Path (Split-Path -LiteralPath (Get-Item -LiteralPath $Python).FullName) 'pythonw.exe'
if (-not (Test-Path -LiteralPath $pythonw -PathType Leaf)) { throw 'pythonw.exe not found next to Python.' }
$state = Join-Path $env:LOCALAPPDATA 'CodexTelegramGateway\subscription.dpapi'
if (-not (Test-Path -LiteralPath $state -PathType Leaf)) { throw 'Run prepare first under this Windows account.' }
if (Get-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction SilentlyContinue) {
    throw 'A task with this name already exists. No changes were made.'
}
if (Get-NetTCPConnection -LocalPort 28763 -State Listen -ErrorAction SilentlyContinue) {
    throw 'Port 28763 is in use. Stop any previous instance before registration.'
}
$user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$action = New-ScheduledTaskAction -Execute $pythonw -Argument ('-B "' + $script + '" serve') -WorkingDirectory $PSScriptRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit ([timespan]::Zero) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
    -RestartCount 10 -RestartInterval ([timespan]::FromMinutes(1))
if ($PSCmdlet.ShouldProcess($taskName, 'Register an at-logon gateway task for the current user')) {
    Register-ScheduledTask -TaskName $taskName -TaskPath '\' -Action $action `
        -Trigger $trigger -Settings $settings -Principal $principal
}
