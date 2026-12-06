# SPDX-License-Identifier: AGPL-3.0-only
# Receive the ospab.os kernel log sent by `netconsole <this PC's IP>` (UDP, port 6666).
# Prints it and appends it to netconsole-<date>.log in the current directory.
#
#   powershell -ExecutionPolicy Bypass -File tools\netconsole.ps1 [-Port 6666] [-LogDir .]
#
# Windows Firewall must allow inbound UDP on the port; on the first run Windows may ask.
# Or, as administrator:
#   New-NetFirewallRule -DisplayName "ospab netconsole" -Direction Inbound -Protocol UDP -LocalPort 6666 -Action Allow
# Linux / macOS: nc -klu 6666
param([int]$Port = 6666, [string]$LogDir = ".")

$file = Join-Path $LogDir ("netconsole-" + (Get-Date -Format "yyyy-MM-dd_HH-mm-ss") + ".log")
$udp = New-Object System.Net.Sockets.UdpClient($Port)
# The boot log arrives as a fast burst: a large socket buffer keeps it while the file is written.
$udp.Client.ReceiveBufferSize = 4MB
$from = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
$utf8 = New-Object System.Text.UTF8Encoding($false)
$ips = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" }).IPAddress -join ", "
Write-Host "Listening on UDP $Port (this PC: $ips). Log file: $file. Ctrl+C stops."
try {
    while ($true) {
        $bytes = $udp.Receive([ref]$from)
        $text = $utf8.GetString($bytes)
        [Console]::Write($text)
        [System.IO.File]::AppendAllText($file, $text, $utf8)
    }
} finally {
    $udp.Close()
}
