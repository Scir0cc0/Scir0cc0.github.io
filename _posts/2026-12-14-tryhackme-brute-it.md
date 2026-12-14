---
layout: post
title: "TryHackMe Brute It: four weak secrets, one root shell"
date: 2026-12-14
categories: [writeups, tryhackme]
tags: [passwords, brute-force, hydra, john, privilege-escalation, sudo]
excerpt: >-
  A web login, an SSH key passphrase and a root password all fell to the same public wordlist.
  Here is how the chain worked, and what a defender would have seen and fixed at each step.
---

**Course:** Hopper's Roppers, Technical Security Fundamentals, Passwords: Cracking Passwords
**Room:** [TryHackMe: Brute It](https://tryhackme.com/room/bruteit) (easy)
**Focus:** online brute force, offline cracking, sudo misconfiguration

> No flags, room answers, or recovered passwords in this post. If you want them, do the room.

## Summary

The box was compromised through a chain of four weak secrets. A username leaked in page source,
the admin login had no rate limiting, an SSH private key was exposed in the admin panel with a
weak passphrase, and a sudo rule let a normal user read any file as root. Every password in the
chain was in `rockyou.txt`. No single control failure was catastrophic on its own; together they
gave full root.

## Attack chain

| Step | What I did | ATT&CK technique |
|---|---|---|
| 1. Recon | Service scan and web directory brute force | T1595 Active Scanning |
| 2. Web login | Username from an HTML comment, password brute forced with Hydra | T1110.001 Password Guessing |
| 3. Foothold | Admin panel exposed a user's SSH private key; cracked its passphrase offline | T1552.004 Private Keys, T1110.002 Password Cracking |
| 4. Privilege escalation | `sudo -l` showed a NOPASSWD rule for `/bin/cat` | T1548.003 Sudo and Sudo Caching |
| 5. Credential access | Read `/etc/shadow` as root and cracked the root hash offline | T1003.008 /etc/passwd and /etc/shadow |

### 1. Recon

`nmap -sV -sC` showed two services, SSH and an Apache web server. `gobuster dir` with a common
wordlist found an `/admin` path.

**Why it worked:** an admin login on the same public interface as the main site, at a
guessable path.

### 2. Online brute force of the admin login

The `/admin` page source had an HTML comment naming the admin user. With a known username, the
only unknown was the password. The form returned the same fixed error string on every failure and
never slowed down or locked out, so Hydra could run the whole wordlist:

```
hydra -l <user> -P rockyou.txt <TARGET_IP> http-post-form "/admin/:user=^USER^&pass=^PASS^:<failure string>"
```

**Why it worked:** a leaked username, no lockout, no rate limit, no MFA, and a password from a
public wordlist.

### 3. SSH key with a weak passphrase

Behind the login, the admin panel exposed a user's RSA private key. The key was
passphrase-protected, which only matters if the passphrase is strong. `ssh2john` turned it into
a hash John the Ripper could attack offline, and the passphrase was in `rockyou.txt`.

**Why it worked:** a private key stored where a web user could reach it, and a passphrase that
was really just another dictionary word.

### 4. Privilege escalation through sudo

`sudo -l` showed the user could run `/bin/cat` as root without a password. `cat` is listed on
[GTFOBins](https://gtfobins.github.io/gtfobins/cat/): with sudo it reads any file on the system.

### 5. Root password from /etc/shadow

Reading `/etc/shadow` as root gave the root hash (`$6$`, sha512crypt). Offline cracking with John
and the same wordlist recovered it. Offline cracking can't be rate-limited, so only the strength
of the password matters.

## What a defender would see

| Stage | Log source | What it looks like |
|---|---|---|
| Directory brute force | Apache `access.log` | Hundreds of 404s from one IP in seconds, often with a scanner user agent |
| Login brute force | Apache `access.log` | A burst of `POST /admin/` from one IP, all with the same response size |
| SSH with the stolen key | `/var/log/auth.log` | `Accepted publickey for <user>` from an IP that user has never logged in from |
| Sudo abuse | `/var/log/auth.log` | `sudo: <user> : ... COMMAND=/bin/cat /etc/shadow` |

The sudo line is the highest-fidelity alert here. A normal user reading `/etc/shadow` through
sudo has almost no legitimate explanation.

## Fixes, in priority order

1. **Remove the sudo rule** or scope it to the exact files needed. Audit every sudo rule against
   GTFOBins.
2. **Protect the login:** lockout or rate limiting, MFA, and move admin interfaces off the public
   site (VPN or allowlist).
3. **Never store private keys in a web app.** Rotate the exposed key.
4. **Password policy that rejects known-breached passwords** (NIST SP 800-63B), for web users,
   key passphrases and local accounts alike.
5. **Strip comments and hints from production HTML.**

## Takeaways

- Every secret in this chain was in a public wordlist. Length and uniqueness are the real
  control; complexity rules don't help if the result is still in `rockyou.txt`.
- Online attacks can be slowed by the defender. Offline attacks (the SSH key and the shadow
  hash) can't, so once a hash or key leaks, password strength is the only thing left.
- A passphrase on a key is defense in depth, not a fix for exposing the key.
- Small misconfigurations chain. Fixing any one of steps 2 to 4 would have stopped root.
