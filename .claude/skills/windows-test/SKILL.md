---
name: windows-test
description: Walk the user through the manual Windows test of the DHCP server and record the results.
disable-model-invocation: true
---

Guide the user through the manual test in `HANDOFF.md` ("Next steps"). The user does the clicking and cabling; you explain, check and record.

1. Run `Test-DhcpServer.ps1` first. Stop if it fails.
2. Safety, before anyone presses Start: the adapter must be on an isolated network with no other DHCP server. List adapters with `Get-NetIPConfiguration`; any adapter with a default gateway is on a live network, so tell the user not to pick it. Never press Start or change adapter settings yourself.
3. Give the user the command to set a static IP on the isolated adapter, and the commands to undo it afterwards.
4. Go through the checklist in `HANDOFF.md` one item at a time. Add these, which the tests don't cover:
   - No adapter is selected when the app opens.
   - A selected lease stays selected past a refresh, and Delete lease stays deleted after a restart.
   - Start rejects address `192.168.1` and mask `255.0.255.0`.
5. Record only what the user reports. Tick passed items in `HANDOFF.md`, note failures under "Current status", and leave untried items unticked. The repo is public: keep real device names, MAC and IP addresses out.
