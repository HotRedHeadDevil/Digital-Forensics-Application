# ForensicAutoCLI

Automated tool for preliminary forensic data analysis - disk images, memory dumps and logs.

## ✨ Features

- 🔍 **Disk Image Analysis** - Performs basic disk image analysis using `pytsk3`
- 💾 **Memory Dump Analysis** - Analyzes selected Windows/Linux memory artifacts using Volatility 3
- 📁 **Recursive Traversal** - Extracts metadata from all files and directories
- 🔒 **YARA Scanning** - Scans the content of all files with own and public YARA rule sets
- 🧠 **System Intelligence** - Extracts OS information, user profiles, command history, and selected suspicious patterns
- 📊 **Log Analysis** - Analyses Linux authentication logs
- 🪟 **Windows Eventlogs** - Analyses the Windows Security log
- 🌐 **Network Intelligence** - Extracts network-related events and identifies potential brute-force patterns
- ⏱️ **Brute-force detection with a time window** - failed logins from one source are counted within a 10-minute window
- 🔐 **Login Tracking** - Summarizes successful/failed logins, SSH connections, and sudo commands
- 📊 **Multiple Output Formats** - JSON, CSV, and table formats
- 🔧 **Configurable** - Custom YARA rules, verbosity levels

## Prerequisites

Before installing, ensure you have the following:

### Required Software

- Python 3.10, 3.11, or 3.12
- uv (Python project and dependency manager)

### Disk Space

- Installation: ~500 MB for virtual environment and dependencies
- Additional: Space for your forensic images and analysis results (varies by usage)

### RAM

- Minimum: 4 GB
- Recommended: 8 GB or more (especially for memory dump analysis)

## Installation

From the project directory, synchronize the environment from `pyproject.toml` and
`uv.lock` by running this command:

```bash
uv sync
```

`uv sync` creates the local `.venv` directory and installs the pinned dependencies.
The environment does not need to be activated manually when using `uv run`.

## 🚀 Usage

### Disk Analysis

The disk analyzer uses `pytsk3` to open the image, detect a partition table or
filesystem, and recursively extract file and directory metadata. YARA scanning is an
optional step that can be skipped with `--quick`. Supported image and filesystem
formats depend on the installed `pytsk3`/The Sleuth Kit build and should be
verified with representative test images.

```bash
# Full disk analysis (with YARA scanning)
uv run python main.py disk image.dd

# Quick analysis without YARA
uv run python main.py disk image.dd --quick

# Custom YARA rules
uv run python main.py disk image.dd --yara-rules custom/rules.yar

# Custom rules folder (every .yar/.yara file inside is loaded)
uv run python main.py disk image.dd --yara-rules custom_rules/

# Different output formats
uv run python main.py disk image.dd --output json
uv run python main.py disk image.dd --output csv
uv run python main.py disk image.dd --output table
```

### Memory Analysis

Memory analysis uses Volatility 3 and currently targets selected Windows and
Linux memory artifacts. The available results depend on the detected operating
system and the Volatility plugins that can be run for the image. Windows
analysis includes system information (Windows version from `windows.info`; for Linux the kernel version is found by scanning the dump for the kernel banner; `Information not found` is printed when it is missing), processes (including processes that already
exited), network connections, and command lines and console history.

```bash
# Analyze memory dump (auto-detect OS)
uv run python main.py memory dump.vmem

# Specify OS type
uv run python main.py memory dump.vmem --os-type windows
uv run python main.py memory dump.vmem --os-type linux

# Different output formats
uv run python main.py memory dump.vmem --output json
uv run python main.py memory dump.vmem --output csv
uv run python main.py memory dump.vmem --output table
```

### Eventlog Analysis

The eventlog command analyses the Windows Security log (logins, failed logins, logoffs).
Other logs (System, Application) are only read and counted; supporting them is a future extension.

```bash
# Analyze Windows Security log
uv run python main.py eventlog Security.evtx

# Output formats
uv run python main.py eventlog Security.evtx --output json
uv run python main.py eventlog Security.evtx --output csv
uv run python main.py eventlog Security.evtx --output table
```

### Text Log Analysis (Linux)

The text log command analyses authentication log `auth.log`. Other logs are only read and counted; supporting them is a future extension.

```bash
# Analyze authentication log
uv run python main.py logs auth.log

# Output formats
uv run python main.py logs auth.log --output json
uv run python main.py logs auth.log --output csv
uv run python main.py logs auth.log --output table
```

### Verbosity Levels

```bash
# Minimal output (results only)
uv run python main.py disk image.dd

# Info messages (analysis progress)
uv run python main.py -v disk image.dd

# Debug messages (detailed information about each file)
uv run python main.py -vv disk image.dd
```

## 📁 Project Structure

```
ForensicAutoCLI
├── main.py                 # CLI interface (Click)
├── disk_analyzer.py        # Main disk analysis orchestrator
├── memory_analyzer.py      # Memory dump analysis (Volatility 3)
├── suspicious_commands_rules.py  # Shared rules for suspicious commands (memory + disk)
├── filesystem_parser.py    # File system parsing
├── system_intelligence.py  # OS detection, user profiles, command history
├── log_analyzer.py         # Log file analysis (auth.log, Security.evtx)
├── yara_scanner.py         # YARA scanning engine
├── analysis_status.py      # Tracks which parts of an analysis failed or were incomplete
├── output_formatter.py     # Output formatting (JSON, CSV, table)
├── validators.py           # Input validation
└── rules/
    ├── my_rules.yar       # Own YARA rules (specific test markers)
    └── external/          # Rules downloaded from public repositories (e.g. Find_malware.yar)
```

### Adding public YARA rules

By default the whole `rules/` folder is loaded: every `.yar`/`.yara` file in it (also in
subfolders) is compiled in its own namespace. To use a published rule set, download the
file into `rules/external/`; no code change is needed.
