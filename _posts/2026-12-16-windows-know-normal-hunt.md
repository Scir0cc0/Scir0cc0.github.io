---
layout: post
title: "Know normal, find evil: hunting my own Windows workstation"
date: 2026-12-16
categories: [writeups, roppers]
tags: [threat-hunting, windows, wireshark, sysinternals, process-explorer, powershell, living-off-the-land]
excerpt: >-
  I hunted my own daily-driver Windows PC for suspicious network and process activity. The scariest
  finding, a hidden PowerShell process holding a reverse SSH tunnel, turned out to be mine. Proving
  that, step by step, was the real lesson.
---

**Course:** Hopper's Roppers, Technical Security Fundamentals, Defense Against the Dark Arts: Windows Network Threat Hunting and Windows Process Hunting
**Environment:** my everyday Windows 11 workstation
**Tools:** PowerShell, GlassWire, Wireshark, Sysinternals Process Explorer
**Focus:** baselining normal, network-to-process attribution, living-off-the-land detection

> This was a hunt on my own machine. Addresses, hostnames and my username are removed from text and blurred in screenshots.

## Summary

The lesson's motto is "know normal, find evil", and Windows makes that hard: a healthy PC is full of
background chatter that looks like malware. I baselined my own workstation's connections, traced a
GlassWire alert to its packets, ran an hour-long undirected capture, and walked the process tree in
Process Explorer. Nothing turned out to be malicious, but the first thing I found looked exactly like an
attacker's reverse tunnel. Proving it was benign took the same steps as proving it was evil, and that's the point.

## The finding that looked like an attacker

My first move was a baseline: every established connection, mapped to the program that owns it.

```powershell
Get-NetTCPConnection -State Established |
  Select-Object RemoteAddress,RemotePort,OwningProcess,
    @{n='Process';e={(Get-Process -Id $_.OwningProcess).ProcessName}}
```

Browsers, sync clients and Defender all made sense. One line didn't: `ssh` connected out on port 22.
Its command line made it worse:

```text
ssh.exe -i <keyfile> -R 27123:localhost:27123 <user>@<host> -N -o ServerAliveInterval=30 -o ExitOnForwardFailure=yes
```

`-R` is a **remote port forward**: it opens a port on the far machine that tunnels back into *this* PC's
localhost. That's an outbound connection built so something can come back in, the same shape as the
reverse shell I'd hunted on Linux. Its parent was worse still:

```text
powershell.exe -WindowStyle Hidden -NonInteractive -ExecutionPolicy Bypass -File <path>\vault-tunnel.ps1
```

A hidden window, no prompts, and script-safety checks switched off. On a stranger's machine I'd escalate this immediately.

### Proving what it was

Suspicious technique isn't proof of malicious intent. The verdict has to come from evidence:

| Question | How I checked | Answer |
|---|---|---|
| What starts it? | `Get-ScheduledTask` filtered on the script name | A scheduled task I had created myself |
| Who's the parent? | Process Explorer tree | `services.exe → svchost.exe` (Task Scheduler) `→ powershell.exe → ssh.exe` |
| Are the binaries genuine? | Process Explorer with **Verify Image Signatures** | PowerShell and OpenSSH from System32, all signed by Microsoft |
| What does it expose? | `Get-NetTCPConnection -LocalPort 27123 -State Listen` | Nothing was listening, so the tunnel led nowhere |
| Where does it go? | The SSH destination | Another machine I own, with my key |

![Process Explorer tree: services, svchost, hidden powershell and ssh](/assets/img/posts/windows-know-normal/pe-tree.png)
*The parent chain is what a legitimate scheduled task looks like. If explorer.exe, an Office app or a browser had been PowerShell's parent, this would be a very different story.*

**Verdict: benign and self-owned.** Hygiene note: an always-on tunnel into localhost is an open door the
moment anything starts listening on that port, so it gets disabled when I'm not using it.

This is why "living off the land" works for attackers. Every binary in that chain is signed by Microsoft.
**Signatures and paths all pass. The parent chain and the command line are what tell the story.**

## Directed hunt: a GlassWire alert, traced to its packets

GlassWire (monitor-only, firewall off so it wouldn't change the traffic) flagged **MakerBot Software**
sending to the network broadcast address. Not a browser, not HTTPS: a good candidate.

In Wireshark, filtering on the broadcast address showed a 24-byte UDP packet from port 12309
to port 12307, with a readable payload:

```text
{"command": "broadcast"}
```

![Wireshark: the MakerBot discovery broadcast and its JSON payload](/assets/img/posts/windows-know-normal/wireshark-broadcast.png)

- **To whom:** every device on my local network. Port 12307 is MakerBot's printer-discovery port.
- **How often:** every 100 seconds, like clockwork, with no reply, because no MakerBot printer is on my network.
- **Which process:** `Get-NetUDPEndpoint -LocalPort 12309` named **conveyor-svc**, MakerBot's background service. It was bound to four interfaces (Wi-Fi, two WSL/Hyper-V virtual switches and my VPN), so it shouted into every network the PC touches.

**Verdict:** harmless but pointless. It sends no personal data, but it runs 24/7 for a printer that isn't there.

![GlassWire's app list: the ChatGPT desktop app appears as Codex and OpenAI.Codex, MakerBot as MakerBot Software](/assets/img/posts/windows-know-normal/glasswire-apps.png)

## Undirected hunt: an hour of "idle"

With browsers, chat and trading apps closed, I captured for about an hour on both the Wi-Fi adapter and
the VPN adapter, then ranked conversations by bytes (Statistics → Conversations).

- **Top talker:** my PC to my WireGuard VPN exit node, about 27 MB. Every internet connection rides inside that tunnel, so **from the Wi-Fi side, an hour of activity looks like one encrypted conversation with one local device.** Only the capture on the VPN adapter showed who I was really talking to.
- **Inside the tunnel:** the Claude desktop app, ChatGPT and Telegram. **I never opened ChatGPT**, which auto-starts in the system tray and still moved about 8 MB. Telegram's window was closed, but its X button minimizes to the tray by default. **"Closed" isn't the same as "not running".**
- **Local noise:** SSDP and mDNS discovery, plus another device on my network scanning for TP-Link Kasa smart plugs and LIFX bulbs. Normal home-network chatter.

## A detour worth keeping: the hash that didn't match

Installing Process Explorer through `winget` failed. It still failed a day later:

```text
Installer hash does not match.
```

![winget refusing an installer whose hash didn't match](/assets/img/posts/windows-know-normal/winget-hash.png)

The likely cause is harmless (Microsoft updates the Sysinternals zip at a fixed URL, so winget's catalog
lags behind), but a hash mismatch is also exactly what a tampered download looks like. So I didn't
override it (and from an admin shell, winget won't let you). I downloaded from Microsoft's Sysinternals site and checked the signature myself:

```powershell
Get-AuthenticodeSignature .\procexp64.exe | Format-List Status,SignerCertificate
```

`Status: Valid`, signed by Microsoft Corporation. The same check Process Explorer then ran on every process on the box.

## What normal looks like (and what wouldn't)

From the SANS *Hunt Evil* poster, applied to what I saw:

| Process | Normal | Red flag |
|---|---|---|
| `svchost.exe` | Parent `services.exe`, in System32, signed by Microsoft, runs as a system account | Any other parent, path or signer, or a misspelled name |
| `powershell.exe` | Started by you, or by Task Scheduler for a task you know | Started by Office, a browser or a PDF reader, especially hidden with `-Bypass` or `-EncodedCommand` |
| `ssh.exe` | System32\OpenSSH, connecting to hosts you own | `-R` or `-D` tunnels to unknown hosts, started from a scheduled task you didn't create |

## Takeaways

- **Know normal first.** Half this hunt was learning what my own PC does when I'm not touching it.
- **Technique isn't intent.** Hidden PowerShell with a bypass flag and a reverse tunnel was benign *because of* its owner, parent, destination and signature, not in spite of them.
- **Attribute every connection to a process.** Packets tell you what, the socket table tells you who, and the process tree tells you why.
- **Where you capture decides what you see.** A VPN hides everything behind one encrypted flow unless you capture on the host.
- **Verify, don't override.** A failed hash check is a feature.
