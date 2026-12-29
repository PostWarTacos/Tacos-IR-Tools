# Tacos-IR-Tools

PowerShell scripts for offline incident response triage of KAPE collections and evidence shares. All scripts are interactive, read-only against evidence, and do not require administrator rights. Each script has a comment block at the top with full details.


## Quick start

Run Setup-IRToolkit.ps1 from any PowerShell prompt. It builds the IR directory and downloads Tacos-IR-Tools, Sysinternals, Zimmerman tools, and portable Notepad++, Trilium Notes, forhunt-viewer, Hindsight, and Wireshark. No git or administrator rights required. The command runs in a child process so the script's `exit` calls and preference changes do not affect your session.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/PostWarTacos/Tacos-IR-Tools/main/Setup-IRToolkit.ps1 | iex"
```


## Table of contents

- [Useful IR websites](#useful-ir-websites)
- [Useful IR software](#useful-ir-software)
- [Script list](#script-list)
- [Conventions](#conventions)
- [Requirements](#requirements)
- [Script details](#script-details)
  - [Setup-IRToolkit.ps1](#setup-irtoolkitps1)
  - [IOCPipeline.ps1](#iocpipelineps1)
  - [KAPE_CSV_Triage.ps1](#kape_csv_triageps1)
  - [KAPE_Timeline_Merge.ps1](#kape_timeline_mergeps1)
  - [PersistenceSummary.ps1](#persistencesummaryps1)
  - [MultiFileSearch.ps1](#multifilesearchps1)
  - [MultiHashSearch.ps1](#multihashsearchps1)
  - [MultiStringSearch.ps1](#multistringsearchps1)
  - [SearchForIPs.ps1](#searchforipsps1)
  - [PullDownloads.ps1](#pulldownloadsps1)
  - [ReadRegistryPol.ps1](#readregistrypolps1)
  - [DefangDoc.ps1](#defangdocps1)
- [Usage](#usage)
- [License](#license)


## Useful IR websites

### Malware analysis and threat intelligence

| Site | Description |
|---|---|
| [ANY.RUN Sandbox](https://app.any.run) | Interactive online malware analysis sandbox for files and URLs. |
| [ANY.RUN Threat Intelligence Lookup](https://intelligence.any.run/analysis/lookup) | Search sandbox-derived indicators (IPs, domains, hashes, and more) for threat context. |
| [Hybrid Analysis](https://hybrid-analysis.com) | Free online malware sandbox and report search. |
| [VirusTotal](https://www.virustotal.com/gui/home/upload) | Scan files, URLs, and hashes against many antivirus engines and reputation sources. |
| [abuse.ch](https://abuse.ch/) | Free community threat intelligence platforms (MalwareBazaar, URLhaus, ThreatFox, YARAify) with a single hunting search across them. |
| [MalwareBazaar](https://bazaar.abuse.ch/) | Malware sample sharing and hash lookup from abuse.ch. |
| [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | List of vulnerabilities known to be exploited in the wild, useful for patch prioritization. |

### Reference and knowledge bases

| Site | Description |
|---|---|
| [MITRE ATT&CK](https://attack.mitre.org/) | Knowledge base of adversary tactics and techniques based on real-world observations. |
| [Windows Security Log Encyclopedia](https://www.ultimatewindowssecurity.com/securitylog/encyclopedia/default.aspx) | Look up Windows security event IDs, including Sysmon events. |

### Decoding and data conversion

| Site | Description |
|---|---|
| [CyberChef](https://gchq.github.io/CyberChef/) | Browser-based tool for decoding, decrypting, parsing, and converting data. Runs locally in the browser. |

### Ports and network checks

| Site | Description |
|---|---|
| [Port Check Tool](https://www.portchecktool.com) | Check whether a TCP port is open on a host. |
| [SpeedGuide Ports Database](https://www.speedguide.net/ports.php) | Look up which services and malware use a given port number. |


## Useful IR software

Portable means the tool runs from a folder without an installer. "Third-party" means only an unofficial portable package exists. "Partial" means it ships as a zip but still needs something installed on the host.

### Collection and triage

| Software | Use | Portable | Inlcuded in Setup Script |
|---|---|---|---|
| KAPE | Windows triage collector. Gathers forensic artifacts (event logs, registry hives, prefetch, browser history) and runs parsing modules against them. | Yes | No |
| Velociraptor | Open-source endpoint agent platform. Runs VQL queries and hunts to collect evidence across many hosts. | Yes (single binary) | No |
| Sysinternals Suite | Live-system inspection: Autoruns, Process Explorer, Procmon, TCPView, Sigcheck, and others. | Yes | Yes |

### Artifact parsing

| Software | Use | Portable | Inlcuded in Setup Script |
|---|---|---|---|
| Eric Zimmerman tools | Parsers for MFT, event logs, registry, prefetch, LNK, Amcache, and Shimcache. Output feeds the CSV scripts in this repo. | Yes | Yes |
| Hindsight | Parses Chromium-based browser artifacts (history, downloads, cookies, cache) into a timeline. | Yes (standalone EXEs) | Yes |
| Autopsy | Free disk forensics suite with a plugin framework for file system analysis and artifact parsing. | No (Windows MSI installer) | No |

### Memory forensics

| Software | Use | Portable | Inlcuded in Setup Script |
|---|---|---|---|
| Magnet DumpIt | Captures a live memory image from Windows and Linux hosts. | Yes | No |
| Volatility 3 | Python framework for analyzing memory images (processes, network connections, injected code, and more). | No (needs a Python environment) | No |

### Imaging and mounting

| Software | Use | Portable | Inlcuded in Setup Script |
|---|---|---|---|
| FTK Imager | Forensic imaging, plus quick viewing of file systems and forensic images. | Yes (FTK Imager Lite) | No |
| Arsenal Image Mounter | Mounts raw, forensic, and virtual machine disk images as complete disks in Windows. Useful for pointing PersistenceSummary.ps1 at a mounted image root. | Partial (zip, but needs a driver) | No |

### Timeline and CSV analysis

| Software | Use | Portable | Inlcuded in Setup Script |
|---|---|---|---|
| Timeline Explorer | Filter, group, and sort large parsed CSV output (part of the Zimmerman suite). | Yes | Yes |
| forhunt-viewer | Fast viewer for multi-GB timeline CSVs, EVTX, and $MFT, with Excel-style filters and built-in Sigma detection. | Yes | Yes |

### Network analysis

| Software | Use | Portable | Inlcuded in Setup Script |
|---|---|---|---|
| Wireshark | GUI packet capture and protocol analysis. Setup installs the PortableApps package; live capture needs Npcap on the host. | Partial (PortableApps package, needs Npcap to capture) | Yes |
| tcpdump | CLI packet capture. | No (Linux and macOS tool) | No |
| Zeek | Passive network monitor that turns traffic into structured logs. | No (service install) | No |

### Log aggregation

| Software | Use | Portable | Inlcuded in Setup Script |
|---|---|---|---|
| ELK Stack | Elasticsearch, Logstash, and Kibana for ingesting, searching, and visualizing logs at scale. | No (server stack) | No |

### Notes and documentation

| Software | Use | Portable | Inlcuded in Setup Script |
|---|---|---|---|
| Trilium Notes | Hierarchical note-taking with a portable launcher. | Yes | Yes |
| CherryTree | Hierarchical note-taking. | Third-party (PortableApps package) | No |
| Obsidian | Markdown note-taking with linked notes. | Third-party (unofficial) | No |

### Code Editors

| Software | Use | Portable | Inlcuded in Setup Script |
|---|---|---|---|
| Notepad++ | Text and script viewer and editor. | Yes | Yes |

## Script list

| Script | Purpose | Main output |
|---|---|---|
| Setup-IRToolkit.ps1 | Build the IR folders and download the IR toolset | _IR and _IR-Tools folders |
| IOCPipeline.ps1 | Run one mixed IOC list through the search scripts | ioc_hits.csv, ioc_summary.csv |
| KAPE_CSV_Triage.ps1 | Triage EvtxECmd and RECmd CSVs inside a UTC time window | MsiEvents.csv, Reg4657.csv, SysmonReg.csv, OtherEvents.csv, RegKeysModified.csv, UninstallInWindow.csv, KAPE_Triage_Summary.csv |
| KAPE_Timeline_Merge.ps1 | Merge KAPE-parsed CSVs into one sorted UTC timeline | Merged_Timeline.csv, Identity_Map.csv |
| PersistenceSummary.ps1 | Offline persistence and execution-evidence summary from raw volume files | Persistence_Summary.csv, Persistence_Flagged.csv, Persistence_Counts.csv |
| MultiFileSearch.ps1 | Multi-threaded filename search (substring, exact, wildcard, regex) | filename_matches_<pattern>.csv |
| MultiHashSearch.ps1 | Multi-threaded search for files matching a list of known hashes | hash_matches.csv, hash_matches_by_hash.csv |
| MultiStringSearch.ps1 | Multi-threaded findstr-style content search, including binaries | findstr_matches_<string>.csv |
| SearchForIPs.ps1 | Extract external IPv4 addresses from CSVs | external_ips_summary.csv, external_ips_detail.csv, external_ips_skipped.csv |
| PullDownloads.ps1 | Merge BrowserDownloadsView CSVs from many scans into one timeline | WebBrowser_Downloads.csv |
| ReadRegistryPol.ps1 | Parse GPO Registry.pol (PReg) files and flag high-signal entries | RegistryPol_Forensics.csv |
| DefangDoc.ps1 | Defang IPs, URLs, domains, and emails in a document | <name>_defanged.docx or .txt |


## Conventions

- Each script prompts with `Read-Host` and shows a default in brackets. Press Enter to accept it.
- Default input folder: "$env:USERPROFILE\_IR\KAPES". Default output folder: "$env:USERPROFILE\_IR\out".
- Quotes pasted from Explorer are stripped automatically.
- Where an output folder prompt accepts `none`, no CSV is written (console or pipeline output only).
- Evidence files are opened with `FileAccess.Read` and shared access. Unreadable files are counted, not fatal.
- Timestamps are normalized to UTC.


## Requirements

- Windows with PowerShell 5.1 or later.
- Input from KAPE module output where noted (EvtxECmd, RECmd, MFTECmd, PECmd, LECmd, AmcacheParser, NirSoft BrowserDownloadsView).
- PersistenceSummary.ps1 needs RECmd, AmcacheParser, and AppCompatCacheParser from the Zimmerman tools. Setup-IRToolkit.ps1 downloads them.
- Zimmerman .NET 10 builds need the .NET 10 Desktop Runtime.
- Wireshark live capture needs Npcap installed on the host. Setup-IRToolkit.ps1 does not install it.
- `Out-GridView` is optional (ReadRegistryPol.ps1) and unavailable on Server Core.


## Script details

### Setup-IRToolkit.ps1

Creates the IR working folder and tools folder, then downloads the selected tool sets: Tacos-IR-Tools, Sysinternals Suite, Zimmerman tools, and portable Notepad++, Trilium Notes, forhunt-viewer, Hindsight, and Wireshark. Downloads retry up to 3 times. GitHub release assets are checked against their published SHA256 digest. The Wireshark PortableApps installer has no published digest and shows a short wizard. Git is not required.

### IOCPipeline.ps1

Sorts a mixed IOC file (IP, hash, filename, domain, string) and sends each type to the matching search script: SearchForIPs, MultiHashSearch, MultiFileSearch, or MultiStringSearch. Defanged IOCs are refanged first, and a prefix (`ip:`, `hash:`, `file:`, `domain:`, `string:`) forces a type. Produces one consolidated hit report and a per-IOC summary. The search scripts must be in the same folder.

### KAPE_CSV_Triage.ps1

Reads EvtxECmd and RECmd CSVs only. No mounting or hive loading. Filters MSI install events, registry-change events, a watch-list of other event IDs, and registry keys modified inside a UTC window. Writes per-host counts to KAPE_Triage_Summary.csv.

### KAPE_Timeline_Merge.ps1

Merges MFTECmd, EvtxECmd, PECmd, LECmd, Amcache, and browser history CSVs into one sorted UTC timeline for a single computer or a group. Hostname and IP are resolved per KAPE folder from RECmd output, EvtxECmd, folder names, or an optional identity map CSV.

### PersistenceSummary.ps1

Builds one scored persistence table per host from the raw files of a Windows volume (KAPE collection, mounted image, or C:\ copy). Covers autorun keys, services, scheduled tasks, startup folders, WMI subscriptions, AppData executables, Amcache, and Shimcache. Rows are flagged for unsigned binaries, user-writable paths, recent activity, LOLBins, encoded commands, and remote content. Hives are copied before parsing so evidence is never modified.

### MultiFileSearch.ps1

Multi-threaded filename search with substring, exact, wildcard, and regex modes. Optional SHA256 of matches. Matching is case-insensitive.

### MultiHashSearch.ps1

Searches a tree for files whose hash is in a list (one per line, `#` for comments). Algorithm is auto-detected by hex length (MD5 through SHA512). Writes all matches plus a one-row-per-hash rollup.

### MultiStringSearch.ps1

Findstr-style content search across text and binary files. Binary files are scanned as ISO-8859-1 and UTF-16LE. Hits record a line number and snippet, or a byte offset for binaries.

### SearchForIPs.ps1

Extracts external IPv4 addresses from every CSV under the input folder. Private, loopback, link-local, multicast, reserved, and broadcast ranges are dropped. Version-like strings go to a separate skipped file.

### PullDownloads.ps1

Merges `BrowserDownloadsView*.csv` files from many KAPE scans into one UTC timeline, newest first. Downloaded files captured by KAPE are hashed in place (SHA256 and SHA1). Option to keep only successful downloads.

### ReadRegistryPol.ps1

Parses GPO Registry.pol (PReg) files, single or recursive, and tags high-signal entries: Defender tampering, WDAC, firewall, persistence, remote access, credential and UAC policy. GPO GUID and Machine/User scope are inferred from the path.

### DefangDoc.ps1

Defangs external IPv4 addresses, URLs, domains (including `*.` wildcards), and emails in a .docx, .txt, .md, .csv, or .log file. DOCX input yields a DOCX copy with formatting preserved and hyperlinks removed. Optional switches: `-DefangScheme`, `-DefangAt`, `-IncludePrivate`, `-Quiet`.


## Usage

```powershell
cd <repo folder>
.\KAPE_CSV_Triage.ps1
```

If execution policy blocks the script:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\KAPE_CSV_Triage.ps1
```


## License

MIT. See [LICENSE](LICENSE).
