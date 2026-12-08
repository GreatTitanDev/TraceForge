
$ErrorActionPreference = "Stop"

$logName = "Microsoft-Windows-Sysmon/Operational"
$outputPath = "C:\TraceForge\evidence\sysmon-export.json"

#samller collection window
$startTime = (Get-Date).AddMinutes(-5)

#limited events to only 300 events
$maxEvents = 300

$eventIds = @(1, 3, 5, 11, 12, 13, 14, 22)

Write-Host "[*] Querying recent Sysmon events..."

$events = @(
    Get-WinEvent -FilterHashtable @{
        LogName = $logName
        Id = $eventIds
        StartTime = $startTime
    } -MaxEvents $maxEvents -ErrorAction SilentlyContinue
)

Write-Host "[*] Retrieved $($events.Count) events."
Write-Host "[*] Converting events to XML..."

$records = @(
    foreach ($event in $events) {
        [PSCustomObject]@{
            TimeCreatedUtc = $event.TimeCreated.ToUniversalTime().ToString("o")
            EventId        = $event.Id
            RecordId       = $event.RecordId
            ProviderName   = $event.ProviderName
            MachineName    = $event.MachineName
            RawXml         = $event.ToXml()
        }
    }
)

if ($records.Count -eq 0) {
    throw "No matching Sysmon events found."
}

Write-Host "[*] Writing JSON evidence..."

$records |
    ConvertTo-Json -Depth 5 |
    Set-Content -Path $outputPath -Encoding UTF8

Write-Host "[+] Export complete."
Write-Host "[+] Records: $($records.Count)"
Write-Host "[+] Output: $outputPath"