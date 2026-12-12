# Exegol: CTF Writeups

> Step-by-step writeups for the boot-to-root machines of the Epitech **Exegol** security module, from first scan to root shell.

![Writeups](https://img.shields.io/badge/writeups-41-blue)
![Format](https://img.shields.io/badge/format-Markdown-000000?logo=markdown)
![Language](https://img.shields.io/badge/written%20in-French-informational)
![Target](https://img.shields.io/badge/targets-Linux-FCC624?logo=linux&logoColor=black)
![Toolkit](https://img.shields.io/badge/toolkit-Kali%20%2F%20Exegol-557C94?logo=kalilinux&logoColor=white)

---

## Overview

This repository collects our team's writeups for the CTF machines of the Exegol module (Epitech, third year). Each lab machine has two flags:

- **`user.txt`**: initial foothold, covered in `<challenge>.md`
- **`root.txt`**: privilege escalation, covered in `<challenge>_2.md`

The writeups cover web exploitation, injection, fuzzing, cracking, steganography, reverse engineering and Linux privilege escalation. Difficulty goes from *easy* to *insane*, worth up to 2500 points each.

> **Note:** the writeups themselves are written in **French**.

## Features

Most writeups follow the same template:

- **Header card**: category, difficulty and points, target host, goal (`user.txt` / `root.txt`) and prerequisites from part 1
- **Exploitation chain summary**: an ASCII tree showing every step from recon to flag
- **Techniques used** and **Tools used**: a short list of the techniques and tools involved
- **Detailed walkthrough**: commands, outputs, dead ends and the decoys that were ruled out
- Some writeups also end with **remediation** advice (for example *Too Far Gone #2*)

## Writeup index

| # | Challenge | Flag | Category | Difficulty | Key technique |
|---|-----------|------|----------|------------|---------------|
| 1 | [Around the World](aroundtheworld.md) | user | Reverse / web logic | Hard (1997) | Race condition on a gold transfer API, then `eval()` RCE in Node.js |
| 2 | [Around the World #2](aroundtheworld_2.md) | root | Reverse / privesc | Medium/Hard | SUID `jukebox` binary used as an arbitrary root file write |
| 3 | [Batman's Secret](batmans_secret.md) | user | Pwn / injection | Easy | Anonymous FTP source leak, hardcoded password and OS command injection |
| 4 | [Batman's Secret #2](batmans_secret_2.md) | user + root | Pwn / injection / privesc | Easy | `sudo` Python with kept `PYTHONPATH`, hijacking the `re` module |
| 5 | [Celeste Mountain](celeste_mountain.md) | user | Fuzzing | Hard (2000) | SMB enumeration, ZIP cracking, CeWL wordlist and Cuppa CMS LFI |
| 6 | [Celeste Mountain #2](celeste_mountain_2.md) | root | Privesc | Hard (2000) | Root cron script replaced through a writable home directory |
| 7 | [Chosen Undead](chosen_undead.md) | user | Reverse / crypto | Hard | Reversing an ELF auth service (repeating-key XOR credentials) |
| 8 | [Chosen Undead #2](chosen_undead_2.md) | root | Reverse / privesc | Hard | Shared library hijack of `libsouls.so` through a SUID `ldconfig` |
| 9 | [Daemon Slayer](daemon_slayer.md) | user | Web | Medium | SQLi auth bypass, PHP upload webshell and cron script takeover |
| 10 | [Daemon Slayer 2](daemon_slayer_2.md) | user + root | Web | Medium (1500) | Same foothold, then a full user-to-root escalation chain |
| 11 | [Fun With Functional](fun_with_functional.md) | user | Web / injection | Easy (984) | Uploaded Haskell compiled and run by the server (RCE via `System.Process`) |
| 12 | [Fun With Functional #2](fun_with_functional_2.md) | root | Web / RCE / privesc | n/a | Leaked SSH key, then `sudo flask run` app auto-discovery for root |
| 13 | [Grandline](grandline.md) | user | Fuzzing | Medium (1422) | Exposed `.git` (git-dumper), leaked API key and username fuzzing |
| 14 | [Grandline #2](grandline_2.md) | root | Privesc | Medium (1481) | `sudo wc --files0-from` to read `/etc/shadow`, then `sudo chown` |
| 15 | [H4ck3rz](h4ck3rz.md) | user | Fuzzing | Easy (844) | `robots.txt` leak, command injection with keyword filter bypass (`awk`) |
| 16 | [H4ck3rz #2](h4ck3rz_2.md) | root | Privesc | Easy (1000) | Renamed SUID bash run with `-p` |
| 17 | [Jormungandr](jormungandr.md) | user | Reverse | Medium (1410) | Binary-encoded Python pickle and a corrupted `.pyc` service |
| 18 | [Jormungandr #2](jormungandr_2.md) | root | Reverse / privesc | Medium (1460) | PyInstaller extraction, then `pickle.loads` deserialization RCE as root |
| 19 | [Marvel vs DC](marvel_vs_dc_writeup.md) | user | Injection | Medium | PHP LFI escalated to RCE with a PHP filter chain |
| 20 | [Marvel vs DC (v2)](marvel_vs_dc_v2.md) | user + root | Injection | Medium | LFI to RCE, then `sudo file -f` arbitrary read (GTFOBins) |
| 21 | [Mefferts](mefferts.md) | user | Cracking | Medium (1500) | Swapped ports, layered encodings, steghide and SSH brute force |
| 22 | [Mefferts #2](mefferts_2.md) | root | Cracking / privesc | Medium (1452) | SUID `strings` used as a root file read |
| 23 | [Musa Troglodytarum](musa_troglodytarum.md) | user | Cracking | Easy (1000) | Hidden directories, FTP brute force and whitespace steganography |
| 24 | [Musa Troglodytarum #2](musa_troglodytarum_2.md) | root | Privesc | Easy (1000) | CVE-2019-14287 (`sudo -u#-1`) with a `vi` shell escape |
| 25 | [Patience](patience.md) | user | n/a | Hard | PHP webshell, then a password leaked in an SSH auth log |
| 26 | [Silence](silence.md) | user | Fuzzing | Medium (1490) | Directory fuzzing, leaked PGP private key and decrypted credentials |
| 27 | [Silence #2](silence_2.md) | root | Privesc | Medium (1494) | SSH tunnel to a local SMB share to overwrite a root cron script |
| 28 | [Too Far Gone](too_far_gone.md) | user | Injection | Insane (2500) | Writable rsync module, UNION SQLi and `LOAD_FILE()` |
| 29 | [Too Far Gone #2](too_far_gone_2.md) | root | Web / post-exploitation | Insane (2500) | `tcpdump` capability to sniff loopback creds, then a targeted brute force |
| 30 | [Toss a Coin](toss_a_coin.md) | user | Fuzzing | Easy (936) | Character-by-character path fuzzing and a hidden HTML element |
| 31 | [Toss a Coin #2](toss_a_coin_2.md) | root | Privesc | Easy (1000) | Python library hijack, `PATH` hijack on a SUID binary, `sudo perl` |
| 32 | [Trickster](trickster.md) | user | Cracking | Hard (1999) | Basic Auth fuzzing, command injection in `find`, SSH over loopback |
| 33 | [Trickster #2](trickster_2.md) | root | Privesc | Hard (1999) | `!secure_path` sudo rule with a `PATH` hijack of `pkill` |
| 34 | [Viridian City](viridian_city.md) | user | Cracking | Medium (1494) | WordPress xmlrpc brute force with a custom wordlist, plugin reverse shell |
| 35 | [Viridian City #2](viridian_city_2.md) | root | Privesc | Medium (1494) | stegseek on a JPEG, then nmap option injection via sudo |
| 36 | [Woodlands](woodlands.md) | user | Web + cracking | Hard (2000) | `X-Forwarded-For` bypass and cracking an encrypted SSH key with John |
| 37 | [Woodlands #2](woodlands_2.md) | root | Privesc | Hard (2000) | World-writable `/etc/hosts` used to hijack a root `curl \| bash` cron |
| 38 | [Year 5739](year_5739.md) | user | Web / injection | Easy (997) | Python `eval()` injection in a Flask `?calc=` parameter |
| 39 | [Year 5739 #2](year_5739_2.md) | root | Web / privesc | Easy (1000) | Malicious `setup.py` via `sudo pip`, then a `PYTHONPATH` hijack |
| 40 | [Yer a Wizard](yer_a_wizard.md) | user | Cracking | Easy (1000) | Anonymous FTP with a decoy file in a `...` directory |
| 41 | [Yer a Wizard #2](yer_a_wizard_2.md) | root | Privesc | Easy (1000) | Group-readable SSH key, then `sudo aspell` file read (GTFOBins) |

## Tech stack

The writeups are plain Markdown and need no build step. Across the writeups, the tools and techniques include:

| Area | Tools / techniques |
|------|--------------------|
| Recon & fuzzing | `nmap`, `ffuf`, `gobuster`, `wpscan`, `CeWL`, `git-dumper`, SMB / FTP / rsync enumeration |
| Web exploitation | SQL injection, LFI / RFI, PHP filter chains, command injection, `eval()` injection, file upload webshells, race conditions |
| Cracking & stego | John the Ripper, Hydra, `steghide`, `stegseek`, GPG, layered base64 / base32 / hex decoding |
| Reverse engineering | `readelf`, `objdump`, `ltrace`, `pickletools`, `pyinstxtractor`, `uncompyle6` |
| Privilege escalation | `sudo` misconfigurations, GTFOBins, SUID binaries, cron hijacking, `PATH` / `PYTHONPATH` / library hijacking, Linux capabilities, CVE-2019-14287 |

## Project structure

```
exegol/
├── README.md
├── <challenge>.md      # part 1: foothold, user.txt
└── <challenge>_2.md    # part 2: privilege escalation, root.txt
```

The two exceptions are `patience.md`, which has only one part, and Marvel vs DC, which has two versions of the same writeup (`marvel_vs_dc_writeup.md` and `marvel_vs_dc_v2.md`).

## Getting started

### Prerequisites

- Git
- Any Markdown viewer (GitHub, VS Code, Obsidian, ...)

### Clone

```bash
git clone https://github.com/mathis091/exegol.git
cd exegol
```

There is nothing to install or run. Open any `.md` file, or use the index above.

## Usage

- **Browse by category:** use the index table to find writeups on a topic (for example every `Privesc` entry).
- **Follow a full box:** read `<challenge>.md` and then `<challenge>_2.md`. Part 2 always starts from the shell obtained in part 1.
- **Quick refresher:** each writeup opens with a one-screen exploitation chain, for example:

```
Accès initial : zoro (SSH, cf. Grandline #1)
  └─> sudo -l  →  (root) NOPASSWD: /usr/bin/wc
        └─> wc --files0-from  = lecture de fichier arbitraire en root (GTFOBins)
              └─> ...  →  root.txt
```

- **Search across writeups:**

```bash
grep -l "GTFOBins" *.md        # writeups that use a GTFOBins technique
grep -l "Catégorie :\*\* privesc" *.md
```

> All targets (`10.10.0.x`) were lab machines inside the school's isolated CTF network. Only use these techniques on systems you are authorized to test.

## Screenshots

This repository contains only text writeups, so there is no visual output to show. The exploitation-chain trees at the top of each writeup give a visual summary of every box.

## Team

Contributors, from the git history:

- **mathis091** (Mathis Monnin)
- **Kilian**
- Commits authored as **PC Portable**

## Context

This is a school project from **Epitech Montpellier** (Bachelor, promo 2028). It was written for the third-year security module *Exegol*, where students root a series of vulnerable machines and document each attack chain. The work was done between September and October 2026.
