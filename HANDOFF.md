# Portable DHCP Server handoff

> Moved to `meowserkat/portable-dhcp-server`. The project is now the repository root; any `portable-dhcp-server/` paths and `claude-projects` references below are from before the move.

Written 2026-12-26 from the "DHCP Server" project chat. [README.md](README.md) covers running it and its features.
This file covers why it is built this way, what has been checked, and what's left.

**Goal:** a DHCP server for Windows 10/11 with a GUI, which runs on a stock install with nothing added.
**Repo:** `meowserkat/portable-dhcp-server` (public).

| File | Role |
|---|---|
| `DhcpServer.ps1` | The whole app: UI, packet handling, leases, firewall rule |
| `Start-DhcpServer.bat` | Double-click launcher |
| `README.md` | Usage and limits |
| `Test-DhcpServer.ps1` | Checks of the script's functions, no admin or network needed |
| `dhcp-leases.json` | Created next to the script at runtime; ignored by git |

## Current status

- All work is on `main`: the original build (`0af438b`, 2026-11-22) and eight security fixes (PR 25 of the old `claude-projects` repository, since deleted, merged 2026-12-24).
- **It has never been reported as run on Windows.** PR 25's Windows checklist was still unticked when this was written.
- **Checked on Linux** (PowerShell 7, stand-in socket, the script's real functions): DECLINE ownership, reply targets, reserved addresses, hostname cleaning, Hosts and log caps, and reuse of unanswered offers. The script parses without errors.
- **Only read, never run:** the window, launcher and admin prompt, firewall rule, binding port 67, and staying responsive in a flood.
- **2026-12-27 audit fixes:** `Test-DhcpServer.ps1` passes on Windows PowerShell 5.1. It covers address and mask checks, DISCOVER and RELEASE on a live lease, lease saving and the list selection. The Start checks, firewall changes, UTC display and scroll position are not covered.

## Architecture decisions

- **PowerShell 5.1 and WinForms**, because both ship with Windows. Don't add modules, dependencies or installers.
- **One script, one thread.** A 100 ms UI timer reads the socket, handling at most 50 packets or about 50 ms per tick so a flood can't lock the window.
- **Runs as administrator** to manage the firewall rule and bind port 67. The script elevates itself and starts `powershell.exe` by full path, so a planted copy isn't run.
- **Binds only the chosen interface's IP, exclusively.** Start fails if another program holds port 67 there.
- **The firewall rule is temporary:** this program and interface only, added on Start and removed on Stop or close.
- **Leases are keyed by MAC**, so a returning device normally gets its old address. They are saved at most once a second while running, and at once on Stop.
- **The network is untrusted:** only the holder can decline an address; relays outside the served subnets are ignored; the server, gateway, DNS, network and broadcast addresses are never leased.
- **Behavior to keep:** opens stopped, interface picker, Start/Stop locks the settings, Leases/Hosts/Log tabs, saved leases.
- **A Mac or Linux version** would go in separate files and leave the Windows version alone.

## Next steps

1. **Test on Windows 10/11**, on an isolated network with no other DHCP server. Give the adapter a static IP first.
   - [ ] Double-click `Start-DhcpServer.bat` and accept the prompt. The window opens with the server stopped.
   - [ ] Press Start. The settings lock, and this shows the chosen interface in an admin PowerShell:
     `Get-NetFirewallRule -DisplayName 'Portable DHCP Server' | Get-NetFirewallInterfaceFilter`
   - [ ] Connect a client. It gets an address, and `dhcp-leases.json` updates within about a second.
   - [ ] Run `ipconfig /release`, then `ipconfig /renew` on the client. Both appear in the Log tab.
   - [ ] Press Stop. The settings unlock and the firewall rule is gone.
   - [ ] Start again, then close the window. The rule is gone, and the leases are listed on reopening.
   - [ ] With Internet Connection Sharing using port 67, Start shows "Could not bind".
2. **Fix whatever that turns up**, then update the status here and in the README.
## Known limit

DHCP has no authentication. A device that fakes many MAC addresses and completes each request can still lease the whole pool, so use this on networks you trust.
