# MySecure — Mac Health Center

MySecure is a free, open-source **security and maintenance** app for macOS. It scans your Mac and explains everything it finds in plain words: what was found, why it matters, and what you can do. You always make the decision.

> **Status:** early (0.x). It is built and tested on Apple-silicon Macs running current macOS.

## Why it exists

Strong, free, open-source tools for Mac security and maintenance already exist: Apple's XProtect, Cisco's ClamAV, Objective-See's LuLu and BlockBlock, Lynis… But each is a separate program, many run on the command line, and their results are written for specialists.

MySecure does not replace these tools. It **brings them together**:

- It runs the tools for you and checks that they stay switched on.
- It shows their results in one window, in English or Turkish, in plain language.
- It states clearly **which tool found each finding, and why**.
- If a finding worries you, it can **check whether the risk is real**.

It is not a commercial product. It only uses well-known, trusted, open-source tools.

## What it does not do

To set the right expectations:

- **It is not a real-time antivirus.** It scans when you start a scan. Continuous background protection comes from Apple's own XProtect and, if installed, LuLu, BlockBlock and OverSight; MySecure checks that they are running.
- **It does not touch the operating system.** It never edits macOS or app files, never strips language files, never tweaks system settings. When it recommends a setting it shows Apple's own menu path, and you make the change.
- **It never deletes anything on its own.** Every action asks for your approval.
- **It sends none of your data anywhere.** No cloud scanning, no account, no telemetry.

## How to use it

1. **Scan.** **Quick Scan** (a few minutes) or **Deep Scan** (more folders, longer) at the top right. After the first scan, clean files are remembered, so later scans are much faster.
2. **Read the overview.** You get a health score from 0 to 100 and four cards. The cards are clickable:
   - **Critical / High** and **To review** → open the **All Findings** page at that severity.
   - **Space you can free** → the Junk Files page.
   - **Free disk** → the Disk Map.
3. **Review the findings.** **All Findings** shows everything in one list, grouped by section, with filters and search. Click a finding to see its details, advice and the available actions.
4. **Not sure? Investigate.** Findings about a file or app have an **"Is it really a risk? Investigate"** button (see below).
5. **Decide.** The options are: **Show in Finder**, **Quarantine**, **Move to Trash**, **Disable** (startup items), **Update**, or **Ignore**. An ignored finding is not shown again and does not affect the score; to bring ignored findings back, click "N ignored" at the bottom of the sidebar.

## "Is it really a risk?" investigation

When a scan says "risky", it is not always dangerous. For example, an app that updates itself can look like its bundle was modified. The investigation explains **why the finding appeared** and re-checks the following on the spot:

| Check | What it looks at |
|---|---|
| Location | A normal place, or a hidden or temporary folder |
| Signature | Who signed it (developer name and ID), Apple, or unsigned |
| Apple approval | Gatekeeper and notarization; whether the certificate was revoked |
| Bundle integrity | Whether **program code** was added after signing, or only caches/data changed |
| Origin | App Store, Homebrew or the internet; which app downloaded it and from where |
| Age | How long it has been on this Mac |
| Rescan | The file is scanned again with Apple XProtect, ClamAV and (if installed) YARA-Forge |
| Running state | Whether it is running now and connected to the network |
| SHA-256 hash | You can look it up **yourself** on a site like VirusTotal |

It ends with one of three verdicts:

- **No real risk found:** It was just a warning. The checks came back clean; you can ignore it.
- **Caution:** No clear sign of malware, but some points are suspicious. If you know its source, you can ignore it.
- **Signs of a real risk:** For example, an Apple signature matched or the certificate was revoked. Quarantine is recommended.

The investigation is **fully offline.** No AI and no server is asked; only tools on this Mac are used.

## What it checks

| Area | What it checks |
|---|---|
| Malware | Several independent layers (see [How we scan](#how-we-scan)) |
| Startup items | LaunchAgents/Daemons: signature and location, known adware names, crontab, shell startup files |
| Processes & network | Unsigned or oddly located processes, ports open to the network |
| Browser & network | Chromium and Safari extensions and their permissions, `/etc/hosts`, system proxy |
| System security | SIP, Gatekeeper, FileVault, firewall, automatic updates, XProtect version, profiles, remote access, privacy permissions (screen recording, input monitoring, accessibility), system extensions and kexts, Lynis hardening audit |
| All findings | Everything above in one list, with severity filters and search |
| Junk files | Caches, logs, developer caches (Xcode, npm, pip, pnpm…), in-app caches, old installers, large files, leftovers of removed apps |
| Updates | Homebrew packages, App Store apps, macOS. Update one, a selection, or all |
| Live processes | Every running process with a suspicion level from 1 (Apple system) to 5 (dangerous), refreshed every 5 s |
| Protection Center | The status of each integrated tool, LuLu rules review, keyboard-listener (keylogger) check |
| Applications | Uninstall apps together with their settings, caches and support files |
| Maintenance tools | Verify disk, flush DNS, repair "Open With", reset Quick Look, reindex Spotlight, delete Time Machine local snapshots |
| Privacy | Browser history and cookies (cleaned only while the browser is closed). Safari and macOS records are report-only |
| Disk map | The biggest folders in your home folder and `~/Library` |
| Stealth watch | An optional observer that compares how the Mac behaves when nobody is watching (see below) |

## How we scan

No antivirus catches everything, so MySecure combines independent sources. The Malware page has a **"How we scan"** panel that lists each layer with its developer, license, what it finds, what it misses and its current version. Every finding is labeled with the layer that found it.

| Layer | By | What it finds | Limits |
|---|---|---|---|
| Apple XProtect signatures | Apple | Your files are scanned with Apple's Mac-specific YARA rules | Threats Apple has not written a rule for yet |
| Apple XProtect Remediator | Apple | Results of Apple's own background scanners, read from the system log | Report only; MySecure cannot start these scans |
| ClamAV | Cisco Talos (GPL-2.0) | Millions of known signatures for Mac, Windows, Linux, documents and archives | Can lag behind on new Mac threats; packers cause false alarms |
| YARA-Forge (optional) | YARA HQ community | Threat-hunting rules collected from many open sources | Pattern rules, more false alarms, so matches are shown as "suspicious" |
| Signature and notarization | Apple `codesign` / `spctl` | Apps with broken or revoked signatures, or with code added after signing | Validly signed but malicious apps (Apple revokes these) |
| Privacy permissions | macOS permission records (TCC) | Apps that can record the screen, read the keyboard or control the Mac; unsigned ones are flagged | Needs Full Disk Access |
| Startup items and processes | MySecure | Programs that start themselves, processes running from odd places, known adware names | Attacks that leave no trace on disk |
| Download history | macOS quarantine records | Programs downloaded over plain `http` or from a raw IP address | Files fetched outside the browser may not be recorded |

**Which folders are scanned?**

- **Quick scan:**
  - Downloads and Desktop (files from the last 90 days)
  - `/Users/Shared`, `/private/tmp`
  - `~/Library/LaunchAgents` and the programs that startup items launch
- **Deep scan:** Everything in the quick scan, plus Documents, `~/Library/Application Support`, `/Applications` and `~/Applications`. All files in Downloads and Desktop are scanned, not just recent ones.

**YARA-Forge** is downloaded only when you click **Download** on the Malware page:
- File: `yara-forge-rules-core.zip` (~2 MB), from the official [YARA-Forge releases](https://github.com/YARAHQ/yara-forge/releases).
- The rules are stored in `~/.mysecure/rules` and compiled on this Mac.
- Rules under the Elastic License 2.0 are left out, because that license is not open source.

## How the health score works

The score starts at 100. Every finding that is not just informational lowers it:

| Severity | Points off |
|---|---|
| Critical | 25 |
| High | 12 |
| Medium | 5 |
| Low | 1 (all low findings together cost at most 10) |

Limits keep a single area from wiping out the score:
- Each area can take off at most 45 points.
- Updates can take off at most 15.
- Modified app bundles can take off at most 10. A revoked certificate is not capped; it counts in full.

Junk files do not affect the score. Neither do findings you ignore.

## Privacy and network use

- **Scanning, investigation and all analysis happen on this Mac.** Your files, file hashes and personal details are never sent anywhere.
- The UI is served on `127.0.0.1` only and protected by a token that changes on every launch, so other websites cannot reach it.
- MySecure goes online only in these cases. All of them **download** signatures or updates:

| When | What happens |
|---|---|
| "Update ClamAV signatures" | `freshclam` downloads virus signatures from Cisco's servers |
| YARA-Forge "Download" / "Update" | The rule pack is downloaded from GitHub |
| The Updates section during a scan | `brew outdated`, `mas outdated` and `softwareupdate -l` may ask their own servers what is out of date |
| "Update" buttons | Homebrew and the App Store download the update |

- When admin rights are needed, **macOS shows its own password dialog**. MySecure never sees your password.

## Install

Requirements:
- macOS 13 or later
- Python 3
- Xcode Command Line Tools (`xcode-select --install`)

```bash
git clone https://github.com/dontbefunny/MySecure.git
cd MySecure
./tools/make_signing_cert.sh   # once: a local signing certificate (see below)
./build_app.sh                 # builds MySecure.app
open MySecure.app
```

You can also run it without building: `python3 run.py` opens the UI in your browser.

### Recommended tools

MySecure works without them, but each one adds a layer. Install them with Homebrew:

```bash
brew install clamav yara lynis mas && freshclam
brew install --cask lulu blockblock oversight
```

| Tool | Role | License |
|---|---|---|
| [ClamAV](https://github.com/Cisco-Talos/clamav) | Virus signature scanning | GPL-2.0 |
| [YARA](https://github.com/VirusTotal/yara) | Scanning with Apple XProtect and YARA-Forge rules | BSD-3 |
| [YARA-Forge](https://github.com/YARAHQ/yara-forge) | Community YARA rules, downloaded on request (optional) | Per rule source; Elastic License rules excluded |
| [Lynis](https://github.com/CISOfy/lynis) | System hardening audit | GPL-3.0 |
| [LuLu](https://github.com/objective-see/LuLu) | Outgoing firewall | GPL-3.0 |
| [BlockBlock](https://github.com/objective-see/BlockBlock) | Real-time startup-item monitor | GPL-3.0 |
| [OverSight](https://github.com/objective-see/OverSight) | Camera and microphone alerts | GPL-3.0 |
| [mas](https://github.com/mas-cli/mas) | App Store updates | MIT |
| [Pearcleaner](https://github.com/alienator88/Pearcleaner) | Deep app removal (optional) | Apache-2.0 |
| [Stats](https://github.com/exelban/stats) | Menu bar system monitor (optional) | MIT |
| [GrandPerspective](https://sourceforge.net/projects/grandperspectiv/) | Visual disk map (optional) | GPL-2.0 |
| [DNSMonitor](https://github.com/objective-see/DNSMonitor) | DNS query log (optional) | GPL-3.0 |
| [KnockKnock](https://github.com/objective-see/KnockKnock) | Startup-item inventory (optional) | GPL-3.0 |
| [RansomWhere](https://github.com/objective-see/RansomWhere) | Stops programs that start encrypting your files (optional) | GPL-3.0 |
| [WhatsYourSign](https://github.com/objective-see/WhatsYourSign) | Shows any file's signature from the Finder context menu (optional) | GPL-3.0 |
| [Santa](https://github.com/northpolesec/santa) | Advanced: controls which programs may run; monitor mode by default (optional) | Apache-2.0 |
| [Latest](https://github.com/mangerlahn/Latest) | Finds updates for apps installed outside Homebrew and the App Store (optional) | GPL-3.0 |
| [Czkawka](https://github.com/qarmin/czkawka) | Finds duplicate files, similar photos, empty folders and broken files (optional) | MIT |
| [KeePassXC](https://github.com/keepassxreboot/keepassxc) | Offline password manager (optional) | GPL-3.0 |
| [Cryptomator](https://github.com/cryptomator/cryptomator) | Encrypts cloud folders before upload (optional) | GPL-3.0 |
| [Vorta](https://github.com/borgbase/vorta) | Encrypted, versioned backups with BorgBackup (optional) | GPL-3.0 |
| [Secretive](https://github.com/maxgoedjen/secretive) | Keeps SSH keys in the Secure Enclave, for developers (optional) | MIT |

**How tools are picked.** Every tool in the Protection Center is open source, actively developed on GitHub, widely used by the community and installable with Homebrew. Each one adds something MySecure does not do itself, rather than duplicating it. MySecure never installs anything on its own: it copies the install command, and you run it in Terminal.

MySecure also uses macOS's own tools: `codesign`, `spctl`, `log`, `systemextensionsctl`, `kmutil`, `softwareupdate`, `diskutil`, `tmutil` and others.

MySecure only runs these tools as separate programs; it does not include their code. The keyboard-listener check uses the method from [ReiKey](https://github.com/objective-see/ReiKey). The Objective-See tools are developed by Patrick Wardle and the Objective-See Foundation.

### Signing and macOS permissions

macOS remembers privacy permissions (such as Full Disk Access) by an app's signature. An ad-hoc signed build gets a new identity on every build, so macOS asks again each time.

`tools/make_signing_cert.sh` solves this. It creates a self-signed certificate named "MySecure Local Signing" in your login keychain, valid for 10 years. `build_app.sh` uses it automatically, so the permissions you give stay across rebuilds.

That certificate is for your own Mac only. A copy you give to someone else still shows a Gatekeeper warning; signed and notarized release builds need an Apple Developer ID. To remove the certificate:

```bash
security delete-identity -c "MySecure Local Signing"
```

To see privacy permissions, browser data and every junk location, turn on MySecure in **System Settings › Privacy & Security › Full Disk Access**. MySecure works without it and tells you what it could not read.

## Stealth watch (optional)

Some malware goes quiet when it sees Activity Monitor or a security tool. The `stealth/` folder contains a small Swift helper that you install under a name you choose, so malware cannot recognize it by name.

Every 30 minutes, at a random time, the helper runs for about 10 seconds. It records processes, CPU and memory, TCP connections and startup items, then exits. It never connects to the internet.

MySecure then compares the "quiet" snapshots with the "watched" ones and looks for:
- programs that run only when nobody is looking,
- programs that slow down when watched,
- connections made only when quiet,
- startup items that come and go.

The helper is signed locally, so it has no Apple approval; MySecure recognizes it as its own component and does not treat it as a threat.

```bash
./stealth/install.sh     # install (asks for a name)
./stealth/uninstall.sh   # remove completely
```

## Language

The UI is available in **English** and **Turkish**. Use the switch at the bottom of the sidebar. The default follows your macOS language.

Turkish is the source language. Translations live in [`ui/i18n/en.json`](ui/i18n/en.json). Each key is the Turkish text, and `{}` stands for a value, for example `"{} dosya" → "{} files"`. In English mode, any Turkish text that has no translation yet is written to `~/.mysecure/i18n_missing.txt`, which makes gaps easy to find. To add a language, copy `en.json` to `<code>.json`, translate it, and add the code to `LANGS` in `mysecure/util.py` and to the sidebar switch in `ui/index.html`.

## Data

Everything is kept in `~/.mysecure/`:

| What | Where |
|---|---|
| Last report and score history | `last_report.json`, `history.json` |
| Ignored findings | `ignored.json` |
| Quarantined files | `quarantine/` |
| Scan and signature caches | `scan_cache.json`, `sigcheck.json` |
| YARA-Forge rules | `rules/` |
| Settings | `settings.json` |

Delete that folder to reset MySecure.

## Project layout

```
app/MySecureApp.swift   native window (WKWebView) that starts the engine
mysecure/               Python engine (standard library only)
  scanner.py            scan sections and health score
  deepcheck.py          permissions, XProtect Remediator, signature integrity, download history, YARA-Forge
  investigate.py        the "Is it really a risk?" investigation
  server.py             local API (127.0.0.1, token-protected)
ui/                     HTML/CSS/JS interface and translations
stealth/                optional hidden observer (Swift) + install scripts
tools/                  helper scripts (signing certificate)
build_app.sh            builds MySecure.app
```

## License

[MIT](LICENSE). The integrated tools keep their own licenses.
