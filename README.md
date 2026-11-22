# Portable DHCP Server

A single-file DHCP server with a GUI for Windows 10/11. Uses only built-in PowerShell 5.1 and WinForms — nothing to install.

## Run
Put both files in the same folder and double-click `Start-DhcpServer.bat` (accept the admin prompt).

## Features
- Pick the interface to serve on; pool, mask, gateway, DNS and lease time default from it
- Start / Stop the service (adds a firewall rule for UDP 67)
- **Leases** tab: IP, MAC, hostname, state, expiry, countdown (right-click to delete)
- **Hosts** tab: every device seen, with MAC, IP, vendor class, last message and packet count
- **Log** tab: every request and reply
- Handles DISCOVER/REQUEST/DECLINE/RELEASE/INFORM and relayed requests; leases persist in `dhcp-leases.json`

## Notes
- Give the serving adapter a static IP; keep the pool in its subnet.
- If port 67 is busy, another DHCP service (e.g. Internet Connection Sharing) is running.
