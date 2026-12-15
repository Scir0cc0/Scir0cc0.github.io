---
layout: post
title: "Hunting a Linux backdoor: caught on the wire, confirmed on the host"
date: 2026-12-15
categories: [writeups, roppers]
tags: [threat-hunting, incident-response, linux, reverse-shell, persistence, cron, suid, journald, tcpdump]
excerpt: >-
  I planted a root reverse shell with cron persistence on my own Linux lab box, then hunted it twice:
  first from the network side with tcpdump and lsof, then from the host side with history, file
  timestamps, a SUID sweep and the systemd journal. The attacker's cleanup failed, and the logs told the whole story.
---

**Course:** Hopper's Roppers, Technical Security Fundamentals, Defense Against the Dark Arts: Linux Network Hunting Lab and Linux Process Hunting Lab
**Environment:** my own headless Kali Linux lab machine, worked entirely over SSH
**Focus:** threat hunting, reverse shell detection, Linux persistence, log analysis, alert triage

> Everything here happened on my own lab machine, against a backdoor I planted myself. Account names are the lab's; my admin account is shown as `<admin>`.

## Summary

An attacker with an admin account's credentials created a new sudo-capable user, compiled a small C
reverse shell, made it SUID root, and scheduled it in root's crontab to call home every five minutes.
They then tried to erase their shell history. I found it in two passes. On the network side, a
process with its input and output wired to a TCP socket gave the shell away, and a packet capture
recovered the attacker's entire session in cleartext. On the host side, with no network commands at
all, the SUID binary, the crontab and the systemd journal rebuilt the intrusion minute by minute. The
history wipe failed, and the journal would have exposed everything even if it hadn't.

## The backdoor

| Artifact | Detail |
|---|---|
| Rogue account | `backdooruser`, UID 1002, added to the `sudo` group |
| Malware | `/usr/bin/mal`, 16 KB, `-rwsr-xr-x root:root` (SUID root, anyone can run it) |
| What it does | Connects to port 1337 on the loopback interface, calls `setgid(0)`/`setuid(0)`, then `execve("/bin/sh")` with stdin, stdout and stderr on the socket |
| SHA-256 | `7a81f46a220335818424057c0489625893086b4e5091e020bb40f11aba1e621d` |
| Persistence | Root crontab: `*/5 * * * * /bin/mal` |
| Anti-forensics | `cat /dev/null > ~/.bash_history` (it didn't work, see below) |

## Attack chain

| Step | What happened | ATT&CK technique |
|---|---|---|
| 1. Access | Attacker uses an existing admin account's credentials | T1078.003 Valid Accounts: Local Accounts |
| 2. Account | Creates `backdooruser` and adds it to `sudo` | T1136.001 Create Local Account, T1098 Account Manipulation |
| 3. Build | Writes a C reverse shell and compiles it on the box | T1027.004 Compile After Delivery |
| 4. Privilege | Sets the SUID bit on the root-owned binary | T1548.001 Setuid and Setgid |
| 5. Persistence | Appends the binary to root's crontab, every 5 minutes | T1053.003 Scheduled Task/Job: Cron |
| 6. Cleanup | Empties `~/.bash_history` | T1070.003 Clear Command History |
| 7. C2 | Raw TCP shell to port 1337, no encryption | T1095 Non-Application Layer Protocol, T1059.004 Unix Shell |
| 8. Discovery | `whoami`, `uname -a`, `cat /etc/passwd` through the shell | T1033, T1082, T1087.001 |
| 9. Tool transfer | `wget` pulls a file from an external web server | T1105 Ingress Tool Transfer |

## Part 1: Caught on the wire

The lab originally calls for Wireshark, but my lab box runs headless, so I used the command-line
equivalents: `tcpdump` to capture and `tshark` to read.

### The process that gave itself away

```
sudo netstat -antp | grep 1337
sudo lsof -i :1337
```

`netstat` showed two established connections on port 1337: a listener (`nc`) and a process called
`sh`. `lsof` showed the important part: the `sh` process was **running as root**, and its file
descriptors 0, 1 and 2 (stdin, stdout and stderr) all pointed at the TCP socket. A normal shell's
standard streams point at a terminal like `/dev/pts/0`. A shell whose input and output are a network
socket is the signature of a reverse shell.

It also showed up as `sh`, not `mal`. The binary called `execve("/bin/sh")`, which replaces the
running program, so hunting by file name would have missed it. Hunting by **behavior** found it.

### Reading the attacker's session

```
sudo tcpdump -i lo -w hunt.pcap port 1337
tshark -r hunt.pcap -q -z follow,tcp,ascii,0
```

Because the shell had no encryption, following the TCP stream printed every command and its output:
`whoami` returned `root`, `uname -a` fingerprinted the kernel, `cat /etc/passwd` dumped the account
list back to the attacker, and `wget` downloaded a 51 KB file from an outside web server.

### Where you look decides what you see

The shell talked over **loopback**, so its packets never left the machine. A network sensor sitting
between my workstation and the lab box would have seen nothing, because there was nothing on the
wire to see. The only places to catch it were on the host itself: `netstat`/`lsof`, or a capture on
the `lo` interface. That's the case for host telemetry (EDR, host logs) alongside network monitoring.

## Part 2: Confirmed on the host

The second lab's rule: the network team has flagged weird traffic, now prove the compromise from the
host using **no network commands**.

### 1. Shell history

`history` on the admin account wasn't cleared. It showed `adduser backdooruser`, `usermod -aG sudo`,
a C file written with a heredoc, `sudo gcc ... -o /bin/mal`, `chmod u+s`, and then `rm ~/mal.c`.
Deleting the source while keeping the binary is a small anti-forensics move. What it **didn't** show
was any `crontab` command, which pointed to a second session.

### 2. Recently changed files

```
sudo find /usr/bin /usr/sbin /etc /home /var/spool/cron -type f \( -mtime -1 -o -ctime -1 \) -ls 2>/dev/null
```

(The command printed in the lesson, `find / -mtime -o -ctime -7`, is malformed.) This was noisy,
because the OS had been installed the day before and nearly every file had a fresh ctime. A recent-
changes search only works well against a stable system or a baseline. The signal was still there:

- `/etc/passwd-`, `/etc/shadow`, `/etc/group-` changed at 09:51, the moment the account was created
- `/home/backdooruser/mal.c` at 09:56: the attacker deleted one copy of the source but **forgot this one**
- `/home/backdooruser/.sudo_as_admin_successful` at 09:57: created the first time an account uses sudo
- `/var/spool/cron/crontabs/root` at 10:00
- `backdooruser`'s `.bash_history` at 10:02, **857 bytes, not empty**

One more: the file the attacker downloaded showed an mtime from 2019, because `wget` stamps files with
the server's date. Judged by mtime alone it looked five years old. Its ctime showed it arrived during
the incident. That's why I checked both: mtime can be faked, ctime can't be set back from userland.

### 3. The history wipe that wasn't

I read the new account's history as root (`sudo cat /home/backdooruser/.bash_history`) rather than
switching into the suspect account, which would add a login record and write to the evidence. It held
the full build, the SUID step, the cron install, and, at the very end:

```
cat /dev/null > ~/.bash_history
exit
```

Bash keeps a session's history in memory and writes it to the file **when the shell exits**. The
attacker emptied the file, exited, and bash immediately wrote the whole session back, including the
wipe command. (`unset HISTFILE` or killing the shell would have worked. This didn't.)

There was another catch in that history: the leftover `mal.c` had no `setuid(0)` call, yet the live
binary gave a root shell. The binary had been rebuilt later. **Recovered source isn't proof of what a
binary does.**

### 4. Persistence and the SUID sweep

```
sudo crontab -l
sudo find / -xdev -perm -4000 -user root -type f -ls 2>/dev/null
dpkg -S /usr/bin/mal
```

Root's crontab held `*/5 * * * * /bin/mal`. The SUID sweep returned about 50 binaries, almost all
legitimate. `/usr/bin/mal` stood out on three counts: a modification date during the incident while
everything else carried package-release dates, a 16 KB size typical of a hand-compiled program, and an
unknown name with root SUID that anyone could run. `dpkg -S` settled it: `passwd` belongs to the
`passwd` package, `/usr/bin/mal` belongs to **no package**. Something a person put there.

### 5. Letting the binary testify

```
strings /usr/bin/mal | grep -E "127|/bin/sh|setuid|setgid|connect|dup2|execve"
sha256sum /usr/bin/mal
```

`strings` showed it imports `setgid`, `setuid`, `connect`, `dup2` and `execve`, and contains the
loopback address and `/bin/sh`. That's a reverse shell that deliberately takes root, recorded with
its hash.

### 6. The journal

The lesson says to read `/var/log/syslog`. On current Kali (like Debian 12 and later) that file
doesn't exist, because logs live only in the systemd journal:

```
sudo journalctl --since "2026-12-15 09:45" --until "2026-12-15 10:30" --no-pager | grep -E "useradd|usermod|sudo|crontab|CRON"
```

That one query rebuilt the intrusion:

| Time | Journal entry (trimmed) | Meaning |
|---|---|---|
| 09:51:49 | `<admin> : COMMAND=/usr/sbin/adduser backdooruser` | Rogue account created from the admin account |
| 09:53:05 | `<admin> : COMMAND=/usr/sbin/usermod -aG sudo backdooruser` | Given admin rights |
| 09:57:34 | `backdooruser : COMMAND=/usr/bin/gcc /home/backdooruser/mal.c -o /bin/mal` | Malware compiled |
| 09:58:52 | `backdooruser : COMMAND=/usr/bin/chmod u+s /bin/mal` | Made SUID root |
| 10:00:28 | `crontab: (root) REPLACE (root)` | Persistence installed |
| 10:05:01 | `CRON: (root) CMD (/bin/mal)` | First scheduled run, then every 5 minutes |
| 10:10 to 10:15 | `<admin> : COMMAND=/usr/bin/gcc ... -o /bin/mal`, `chmod u+s /bin/mal` | Binary swapped for the root-granting version |

sudo logs who ran what, from which directory, with the full command line, and an ordinary user
can't edit the journal. **Even if the history wipe had worked, these lines would still be here.**

One detail I didn't expect: `backdooruser`'s sudo sessions were logged as opened by the *admin*
account. Linux keeps the original login identity (the login UID) through `su`, so the journal
quietly recorded who was really driving the new account.

### 7. The rootkit scanner

```
sudo rkhunter --check --sk --rwo
```

I predicted rkhunter would miss everything. I was half right. It flagged the new account in
`/etc/passwd` and its addition to the `sudo` group, because it keeps a baseline of those files and
reports differences. It did **not** flag `/usr/bin/mal`: rkhunter checks a fixed list of system
commands and known rootkit signatures, and a new custom binary is on neither. It also raised six
warnings that turned out to be normal system noise (a Perl script mistaken for a replaced binary,
desktop shared memory, hidden Java preference folders). Sorting those out by hand was its own lesson
in alert triage.

## What a defender would see

| Stage | Log source | What it looks like |
|---|---|---|
| Account created | journal (sudo, useradd) | `useradd: new user: name=backdooruser` |
| Privilege granted | journal (usermod) | `add 'backdooruser' to group 'sudo'` |
| Malware built | journal (sudo) | `COMMAND=/usr/bin/gcc ... -o /bin/mal` |
| SUID set | journal (sudo); file integrity monitoring | `COMMAND=/usr/bin/chmod u+s /bin/mal`; new SUID file not owned by a package |
| Persistence | journal (crontab, CRON) | `(root) REPLACE (root)`, then `(root) CMD (/bin/mal)` every 5 min |
| C2 | host sockets; packet capture | Root `sh` with stdio on a TCP socket; cleartext commands on port 1337 |
| Baseline drift | rkhunter | New user in passwd, new member of `sudo` |

## Fixes, in priority order

1. **Contain:** remove the cron entry, preserve and then delete the binary, kill its shell, lock and remove the rogue account.
2. **Treat the admin account as compromised:** reset its password, review its SSH `authorized_keys`, review who can sudo.
3. **Scope:** sweep for other unowned SUID files, every user's crontab, `/etc/cron.d`, systemd timers and services.
4. **Centralize logs:** ship the journal off the box so an attacker with root can't erase it.
5. **Alert on the cheap signals:** new accounts, `sudo` group changes, crontab `REPLACE`, new SUID files, and processes whose stdio is a socket.

## Takeaways

- **Detect by behavior, not by name.** The shell showed up as `sh`, and an attacker can name a binary anything.
- **Network and host visibility cover each other's blind spots.** Loopback C2 never touched the wire.
- **Logs outlive cleanup.** The history wipe failed, and the journal would have told the story even if it had worked.
- **Corroborate.** Every key finding showed up in at least two independent sources: history, file timestamps, crontab, journal.
- **Scanners are a starting point.** rkhunter caught the account but missed the malware, and half its output was noise.
