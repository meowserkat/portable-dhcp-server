# Portable DHCP Server

A single-file DHCP server with a GUI for Windows 10/11. Uses only built-in PowerShell 5.1 and WinForms — nothing to install.

## Run
Put both files in the same folder and double-click `Start-DhcpServer.bat` (accept the admin prompt).

## Features
- Pick the interface to serve on (none is picked for you); pool, mask, gateway, DNS and lease time default from it
- Start / Stop the service (while running, a firewall rule allows UDP 67 for this program on the chosen interface; Stop removes it)
- **Leases** tab: IP, MAC, hostname, state, expiry, countdown (right-click to delete)
- **Hosts** tab: every device seen, with MAC, IP, vendor class, last message and packet count
- **Log** tab: every request and reply
- Handles DISCOVER/REQUEST/DECLINE/RELEASE/INFORM and relayed requests (from relays in the pool's or interface's subnet); leases persist in `dhcp-leases.json`

## Test
No admin rights or network needed:

```
powershell -NoProfile -STA -ExecutionPolicy Bypass -File Test-DhcpServer.ps1
```

## Notes
- The pool is limited to 4096 addresses and the lease time to one year.
- If saved leases can't be read, a copy is kept as `dhcp-leases.json.bad` and the Log tab says so.
- Give the serving adapter a static IP; keep the pool in its subnet.
- If port 67 is busy, another DHCP service (e.g. Internet Connection Sharing) is running.
- The server, gateway, DNS, network and broadcast addresses are never leased, even if they fall inside the pool.
- The Hosts tab keeps the latest 1,000 devices and the Log tab the latest 200,000 characters or so.
- DHCP has no authentication: a device on the network can still fake many MAC addresses and lease the whole pool. Use it on networks you trust.
- The script runs as administrator, so keep it in a folder other users of the PC can't edit.
