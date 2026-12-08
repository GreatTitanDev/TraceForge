$ErrorActionPreference = "Stop"


$logName = "Microsoft-Windows-Sysmon/Operational"
$outputPath = "C:\TraceForge\evidence\sysmon-export.json"

$startTime = (Get-Date).AddMinutes(-20)

$eventsIds = $(1, 2, 3, 5, 11, 12, 13, 14, 22)

Write-Host "Exporting Sysmon events from $logName to $outputPath"

$events = @(
    Get-WinEvent -FilterHashtable @{
        LogName = $logName
        StartTime = $startTime
        Id = $eventsIds
    } -ErrorAction SilentlyContinue |
    Sort-Object TimeCreated -Descending
)
