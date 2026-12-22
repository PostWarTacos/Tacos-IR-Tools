# Tacos-IR-Tools

## Quick start

Run Setup-IRToolkit.ps1 from any PowerShell prompt. It builds the IR directory and downloads Tacos-IR-Tools, SysInternals, and Zimmerman tools. No git or administrator rights required. The command runs in a child process so the script's `exit` calls and preference changes do not affect your session.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/PostWarTacos/Tacos-IR-Tools/main/Setup-IRToolkit.ps1 | iex"
```

PowerShell scripts for offline incident response triage of KAPE collections and evidence shares. All scripts are interactive, read-only against evidence, and do not require administrator rights.

## Conventions

- Each script prompts with `Read-Host` and shows a default in brackets. Press Enter to accept it.
- Default input folder: "$env:USERPROFILE\_IR\KAPES". Default output folder: "$env:USERPROFILE\_IR\out".
- Quotes pasted from Explorer are stripped automatically.
- Where an output folder prompt accepts `none`, no CSV is written (console or pipeline output only).
- Evidence files are opened with `FileAccess.Read` and shared access. Unreadable files are counted, not fatal.
- Timestamps are normalized to UTC.

## Requirements

- Windows with PowerShell 5.1 or later.
- Input from KAPE module output where noted (EvtxECmd, RECmd, NirSoft BrowserDownloadsView).
- `Out-GridView` is optional (ReadRegistryPol.ps1) and unavailable on Server Core.

## Scripts

| Script | Purpose | Main output |
|---|---|---|
| KAPE_CSV_Triage.ps1 | Triage EvtxECmd and RECmd CSVs inside a UTC time window | MsiEvents.csv, Reg4657.csv, SysmonReg.csv, OtherEvents.csv, RegKeysModified.csv, UninstallInWindow.csv, KAPE_Triage_Summary.csv |
| MultiFileSearch.ps1 | Multi-threaded filename search (substring, exact, wildcard, regex) | filename_matches_<pattern>.csv |
| MultiHashSearch.ps1 | Multi-threaded search for files matching a list of known hashes | hash_matches.csv, hash_matches_by_hash.csv |
| MultiStringSearch.ps1 | Multi-threaded findstr-style content search, including binaries | findstr_matches_<string>.csv |
| PullDownloads.ps1 | Merge BrowserDownloadsView CSVs from many scans into one timeline | WebBrowser_Downloads.csv |
| ReadRegistryPol.ps1 | Parse GPO Registry.pol (PReg) files and flag high-signal entries | RegistryPol_Forensics.csv |
| SearchForIPs.ps1 | Extract external IPv4 addresses from CSVs | external_ips_summary.csv, external_ips_detail.csv, external_ips_skipped.csv |

## KAPE_CSV_Triage.ps1

Reads only CSVs under the input folder. No mounting or hive loading. CSVs are classified by header: EvtxECmd (`EventId` + `PayloadData1`) or RECmd (`KeyPath` + `LastWriteTimestamp`).

Prompts: input folder, output folder, host depth (folder levels naming the host when a CSV lacks a Computer column), UTC window start and end.

Outputs:

- MsiEvents.csv: MsiInstaller events (11707, 11708, 11724, 11725, 1033, 1034, 1022, 1035, 1036, 1040, 1042).
- Reg4657.csv: Security 4657/4663 events against `\REGISTRY\` objects.
- SysmonReg.csv: Sysmon 12/13/14 registry events.
- OtherEvents.csv: watch-list events across Security (logon, account, service, task, log clear), System, TaskScheduler, PowerShell, Defender, RDP (RemoteConnectionManager, LocalSessionManager), WMI-Activity, and Sysmon.
- RegKeysModified.csv and UninstallInWindow.csv: registry keys last written in the window, and the `CurrentVersion\Uninstall` subset.
- KAPE_Triage_Summary.csv: per-host counts.
- Step.log and Transcript_*.txt.

## MultiFileSearch.ps1

Prompts: pattern, input folder, output folder, exact match, regex, match full path, include directories, SHA256 for matches, max console hits, threads, max depth, skip reparse points.

- Strategy order: regex (if enabled), wildcard (pattern contains `*` or `?`), exact, then substring.
- Matching is case-insensitive.
- Traversal uses a runspace pool with a shared directory queue.
- Optional SHA256 runs after traversal.
- Output columns: Name, FullName, DirectoryName, EntryType, Extension, SizeBytes, SHA256, Attributes, CreationTimeUtc, LastWriteUtc, LastAccessUtc.

## MultiHashSearch.ps1

Prompts: hash list file (default `D:\IR\hashes.txt`), input folder, output folder, algorithm, threads, skip reparse points, max file size in MB.

- Hash list: one hash per line, `#` for comments.
- Algorithm `Auto` detects MD5, SHA1, SHA256, SHA384, or SHA512 by hex length. Mixed lengths are supported. Files are hashed once per algorithm in use.
- Host is the first folder under the input root.
- hash_matches_by_hash.csv gives one row per hash with hit count, hosts, and locations.

## MultiStringSearch.ps1

Prompts: search string, input folder, output folder, include filter, excluded extensions, regex, skip binaries, max hits per file, max console hits, snippet length, threads, skip reparse points, max file size in MB.

- Text files: line-by-line with BOM detection. Hits record line number and a context snippet.
- Binary files (null byte in first 4 KB, or a single-line file over 4 MB): scanned in 1 MB chunks with overlap. Searched as ISO-8859-1 and UTF-16LE at both byte alignments. Hits record byte offset.
- A binary hit is reported once per encoding view it appears in.

## PullDownloads.ps1

Reads `BrowserDownloadsView*.csv` from `module_output\WebBrowsers` 1 to 3 levels below the input root.

- Host label comes from the scan folder. User comes from the profile path.
- Start, end, and server-modified times are converted to UTC.
- If a downloaded file was also captured by KAPE (`target_output`, `tout`, or `Targets`), it is hashed in place (SHA256 and SHA1).
- Rows are sorted newest first. Option: keep only `Succeeded` downloads.

## ReadRegistryPol.ps1

Accepts a single Registry.pol file or a folder searched recursively for `*.pol`. Each file is SHA256-hashed, validated against the PReg header (signature `PReg`, version 1), and parsed record by record.

Triage flags: `DEFENDER_TAMPER`, `WDAC_CI_POLICY`, `FIREWALL_POLICY`, `PERSISTENCE_EXEC`, `REMOTE_ACCESS`, `CRED_UAC_POLICY`, `LOGON_BANNER_NOTE`, `GPO_DIRECTIVE`.

GPO GUID and Machine/User scope are inferred from the file path. Results can open in Out-GridView.

## SearchForIPs.ps1

Scans every `*.csv` under the input folder for IPv4 addresses.

- Dropped: private, loopback, link-local, "this network", multicast/reserved (224-255), and broadcast ranges.
- Version-like matches (for example `v1.2.3.4`, `build 10.0.1.5`) go to external_ips_skipped.csv instead of the hits.
- Limits: IPv4 only. Saved line text is truncated to 300 characters.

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
