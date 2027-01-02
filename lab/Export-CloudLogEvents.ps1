<#  Export-CloudLogEvents.ps1 — run on the Windows VM AFTER the Atomic tests.
    Exports Sysmon + Security + PowerShell events for a time window to CloudLog-ready JSON (one object per event,
    flattened EventData so CommandLine / Image / TargetObject / DestinationIp are top-level fields).
    Usage:  .\Export-CloudLogEvents.ps1 -Since "2026-10-10 14:00" -Out .\lab-events.json
#>
param([string]$Since = (Get-Date).AddHours(-2).ToString("s"), [string]$Out = ".\lab-events.json")
$start = Get-Date $Since
$channels = @("Microsoft-Windows-Sysmon/Operational", "Security", "Microsoft-Windows-PowerShell/Operational")
$all = foreach ($ch in $channels) {
  try { Get-WinEvent -FilterHashtable @{ LogName = $ch; StartTime = $start } -ErrorAction Stop } catch { Write-Warning "no events in $ch ($($_.Exception.Message))" }
}
$rows = foreach ($e in $all) {
  $o = [ordered]@{ timestamp = $e.TimeCreated.ToUniversalTime().ToString("o"); event_id = $e.Id; channel = $e.LogName; computer_name = $e.MachineName; provider = $e.ProviderName; level = $e.LevelDisplayName }
  try { $x = [xml]$e.ToXml(); foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $o[$d.Name] = [string]$d.'#text' } } } catch {}
  if (-not $o.Contains("message")) { $o["message"] = ($e.Message -split "`n")[0] }
  [pscustomobject]$o
}
$rows | ConvertTo-Json -Depth 4 -Compress | Set-Content -Path $Out -Encoding UTF8
Write-Host ("exported {0} events from {1} channels -> {2}" -f $rows.Count, $channels.Count, $Out)
