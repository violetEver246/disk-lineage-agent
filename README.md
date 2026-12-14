# Disk Lineage Agent

**English** · [简体中文](README.zh-CN.md)　|　Windows 10 / 11 x64 · MIT · Local by default

**Installed an app on D: but losing space on C:?** Compare scans, see which folders grew and check which app may own them. You can investigate without moving a file or enabling AI.

**[Try online demo (no download)](https://violetEver246.github.io/disk-lineage-agent/?lang=en)** · **[Download for Windows x64 (portable ZIP)](https://github.com/violetEver246/disk-lineage-agent/releases/latest/download/DiskLineageAgent-Windows-x64.zip)** · [Release notes and SHA-256](https://github.com/violetEver246/disk-lineage-agent/releases/latest) · [Report an issue](https://github.com/violetEver246/disk-lineage-agent/issues/new/choose)

[中文下载指南](README.zh-CN.md) · 解压后双击 DiskLineageAgent.exe，点击「快速扫描」。默认本地运行，无需安装 Python。

Extract the ZIP to its own writable folder, launch DiskLineageAgent.exe and select **Quick Scan**. The executable is unsigned. Check the source and published checksum before running it.

![Illustrative data. Two quick scans show an editor folder growing on C while the application is installed on D.](docs/images/overview-en.svg)

## What do you want to find out?

| Question | Open | What to check |
| --- | --- | --- |
| What grew since yesterday? | Space changes | Compare two scans in the same mode. Drive totals and directory changes are separate. |
| Why does one app use two drives? | Software footprint | Search by app or publisher. Expand the estimate to inspect individual paths. |
| Can I remove this folder? | Locate or Deep Inspect | Check references and contents. Keep uncertain items marked Pending. |
| Are these copies identical? | Cross-Drive Duplicates | Verify SHA-256 and confirm both paths are not required. |

[What changed in 0.2.0](CHANGELOG.md) · [Report a misclassification](https://github.com/violetEver246/disk-lineage-agent/issues/new?template=01-bug.yml) · [Share feedback](https://github.com/violetEver246/disk-lineage-agent/issues/new?template=02-feedback.yml)

## First run

Extract the x64 ZIP to a dedicated writable directory and run DiskLineageAgent.exe. The UI runs on loopback, starting at port 8765. Use the tray icon to reopen the console and its context menu to exit. Closing the browser leaves the service running. No automatic startup changes are made.

Run Quick Scan twice to compare space usage. Full Scan removes the main traversal limits and indexes large files. Expand Software footprint to search applications and export a private JSON inventory. The Chinese guide contains additional operating instructions. Some dialogs are still in Chinese.

Before upgrading, exit the old process and back up the entire folder. Try the new version separately. To retain history, copy the complete data directory and config.json while both versions are stopped. Rescan and rebuild duplicate results after upgrading.

## Scope and safeguards

- Space history retains 60 scan observations. Comparisons use the last two scans of the same mode and show up to 12 directory changes measured without truncation on both occasions. New or missing paths are excluded. Logical lengths, compression, hard links and access restrictions can affect estimates.
- Scans focus on common system and user directories and fixed data drives. Guardian polls direct children of configured folders and checks installed applications. It can miss nested or short-lived changes. Rescan periodically.
- Duplicate checking covers common user folders and non-C fixed drives. It skips hard links, reparse points and selected development and system paths. A full SHA-256 comparison is repeated before recycling a duplicate. Applications may still depend on both paths.
- Scanning and watching do not automatically remove files. Review every proposed change. A confirmation plan expires after five minutes and is single-use. Shell recycling has no direct-delete fallback. Recycled files can still occupy disk space. Recovery depends on Windows settings and capacity.
- Back up important content and close applications before migration. File data is verified with SHA-256. Directories use NTFS junctions. A moved file changes its location. Avoid synchronized, actively written or permission-sensitive data. Metadata and application behavior may differ. If a transfer is interrupted, inspect source, destination, audit records and any .__migrate_bak__ directory before retrying. Never delete the target of a live junction.
- Manual AI inspection shares path names, child names, sizes and related locations with the configured provider. Optional download analysis requires separate consent and can send the file name, size, origin host and preferred drive. Provider charges may apply. Keys entered in the UI are held in memory. Keep inventory exports, config, databases and reports private.

## Development

~~~powershell
python main.py
python main.py scan --full
python main.py watch
python main.py query --events
python -X utf8 -m unittest discover -v -b
.\build_exe.ps1
~~~

Build with uv and PyInstaller. The release script uses a file allowlist for versioned source and executable archives and emits SHA-256 checksums. MIT license.
