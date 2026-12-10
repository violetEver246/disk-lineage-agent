# Disk Lineage Agent

**English** | [简体中文](README.zh-CN.md)

> **Stop guessing what's safe to delete on Windows.**  
> A **zero-dependency, 0-token background monitoring, evidence-driven** Windows full-disk file lifecycle manager, smart cache/version cleaner, and visual NTFS junction migrator.

![Dashboard Overview](docs/screenshots/dashboard.png)

## Why Disk Lineage Agent?

Traditional Windows disk tools only solve half the problem:
- **Disk analyzers (WizTree / SpaceSniffer)** show *what* uses space, but never explain *what it is, whether it's still used across drives, or what breaks if you delete it*.
- **Blunt cleaners** only touch temp/browser folders and fail on `AppData`, multi-version JDK/SDKs, AI/dev caches, and cross-drive software dependencies.

**Disk Lineage Agent** takes an evidence-graph approach:
1. **4D Cross-Drive Evidence Graph**: Probes 2 levels deep inside folders (detecting `bin`/`runtimes`/`.exe`), cross-references Windows Registry, Start Menu, environment variables (`JAVA_HOME`, `PATH`), running processes, and horizontally links `C:` caches with `D:` software.
2. **Presumption of Innocence + `Pending` Protection Pool**: Unknown folders and ad-hoc user-created files are silently tagged **`Pending`** (0 tokens, never eligible for batch deletion).
3. **Clear "Delete Impact" Before Every Action**: Every item explains in plain language what happens if deleted. All deletions go strictly to the **Windows Recycle Bin** (`SHFileOperationW`).
4. **0-Token 24/7 Sentinel + On-Demand AI Deep Inspect**: Background monitoring costs **0 tokens**. An LLM (Alibaba Bailian / DeepSeek / OpenAI / local Ollama) is only invoked on demand when you click **Deep Inspect** on an ambiguous folder.

---

## Key Features

- **Zero External Dependencies & Bilingual UI**: Pure Python 3.12+ standard library + SQLite. Built-in **EN / 中文** toggle and Light / Dark theme.
- **7-Class Smart Annotation System**: `System Core` / `Active App` / `Rebuildable Cache` / `Orphan Residue` / `Installer` / `User Asset` / `Pending`. Manual tags lock automatically against future scans.
- **Multi-Version & Sub-Cache Surgical Cleanup**: Automatically detects redundant coexisting versions (e.g., multiple JDKs in `.jdks` vs active `JAVA_HOME`) and rebuildable sub-caches (`DXCache`, `Cache`) right on the main card list.
- **Full Exact Baseline Scan + Space Reconciliation**: Parallel no-truncation baseline scan (including `C:\Windows`, hidden `hiberfil.sys`/`pagefile.sys`, Large Files >200MB with game-asset filter) with per-drive space reconciliation.
- **Visual Lossless Migration (`mklink /J`)**: Built-in visual folder browser (pick drives directly, browse folders, create new folders) for transparent NTFS junction migration of directories and safe moving of single files.
- **Fast 3-Stage Cross-Drive Duplicate Finder**: Exact size → 64KB head/tail hash → full SHA-256 verification to catch duplicate large files across `C:` and `D:`.
- **24/7 0-Token Triple Sentinel**: Watches `Downloads` (debounce + NTFS `Zone.Identifier` URL provenance + cache advice), `Desktop`/`Documents` (silent `Pending` tagging), and Registry install/uninstall events.

![Visual Migration Picker](docs/screenshots/migrate.png)

---

## Quick Start

### Option A: Standalone Windows `.exe` (No Python Required)
1. Download `DiskLineageAgent-Windows-x64.zip` from the **Releases** page and extract it.
2. **Double-click `DiskLineageAgent.exe`** — the local Web Console opens automatically with a 3-step guide and one-click **24h Guardian** toggle.

### Option B: Run from Source (Python 3.12+, Zero Dependencies)
```powershell
git clone https://github.com/violetEver246/disk-lineage-agent.git
cd disk-lineage-agent

# Launches the Web Console automatically (auto-selects free port)
python main.py
```

### Optional: Enable AI "Deep Inspect"
Click **⚙️ AI Settings** in the top-right corner of the Web Console to pick a preset (**Alibaba Bailian `qwen-plus`**, **DeepSeek**, or **local Ollama**). API keys entered in the UI stay strictly in memory and are never written to `config.json`.

---

## Safety & Privacy Guarantees
- **Recycle Bin Only**: Uses native Windows `SHFileOperationW` (`FOF_ALLOWUNDO`) — never permanently shreds files.
- **Hard Guardrails**: System folders, env-referenced subpaths, `User Asset`, and `Pending` items are blocked from batch cleanup at the code level.
- **100% Local Data**: `data/lineage.db` and `reports/` are excluded by `.gitignore`.

## Roadmap
- [ ] System tray minimization (hide console window while 24h Guardian runs)
- [ ] One-click "New PC Migration Checklist" export from SQLite lineage DB
- [ ] Optional Everything CLI integration for instant 100% NTFS MFT sizing

## License
[MIT](LICENSE)
