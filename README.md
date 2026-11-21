# ForensicAutoCLI

Automated tool for preliminary forensic data analysis - disk images and memory dumps.

## ✨ Features

- 🔍 **Disk Image Analysis** - Performs basic disk image analysis using `pytsk3`
- 💾 **Memory Dump Analysis** - Analyzes selected Windows/Linux memory artifacts using Volatility 3
- 📁 **Recursive Traversal** - Extracts metadata from all files and directories
- 🔒 **YARA Scanning** - Scans the content of all files with own and public YARA rule sets
- 🧠 **System Intelligence** - Extracts OS information, user profiles, command history, and selected suspicious patterns
- 📊 **Log Analysis** - Parses supported authentication and system logs and summarizes login and IP frequency
- 🪟 **Windows Eventlogs** - Parses selected Security and System event records
- 🌐 **Network Intelligence** - Extracts network-related events and identifies potential brute-force patterns
- ⏱️ **Brute-force detection with a time window** - failed logins from one source (IP, or the local machine when an event has no remote address) are counted within a 10-minute window: 3+ attempts = warning, 5+ = critical (same thresholds for Linux logs and EVTX; constants `BRUTE_FORCE_*` in `log_analyzer.py`). 3 failed attempts on a privileged account (admin, administrator, root) within the window are critical from any source. Sources that fail on 2+ different days without ever forming a burst get an info-level notice (`repeated_failed_logins`). For Windows Security logs, successful logons/logoffs of built-in system accounts (SYSTEM, LOCAL/NETWORK SERVICE, DWM-n, UMFD-n, machine accounts) are only counted (`System/service logons (excluded)`), failed logons of the same accounts are always kept; the table output shows failed attempts grouped by user, IP and reason. The section SECURITY ALERTS is always shown; when nothing is found it says "No security alerts were found."
- 🔐 **Login Tracking** - Summarizes successful/failed logins, SSH connections, and sudo commands
- ⚡ **Quick Mode** - Analysis without YARA scanning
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
filesystem, and recursively extract file and directory metadata. YARA scanning
(all files, including shell history files) is an
optional step that can be skipped with `--quick`. Supported image and filesystem
formats depend on the installed `pytsk3`/The Sleuth Kit build and should be
verified with representative test images.

For Windows images the hostname and OS version are read from the registry hives
(`SOFTWARE`, `SYSTEM`) with `python-registry` (run `uv sync` after updating).
If a value cannot be found, the output prints `Information not found`.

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

#### Is the analysis complete?

Every part of the disk analysis (filesystem scan, system intelligence, command history,
YARA scan) reports whether it ran completely. The result contains
`analysis_status`, and the table output starts with an **ANALYSIS COMPLETENESS** section.
An empty list of findings is only meaningful when the part that produces it is `[OK]`.

| Status      | Meaning                                                                         |
| ----------- | ------------------------------------------------------------------------------- |
| `[OK]`      | The part ran and covered everything it is designed to cover                     |
| `[PARTIAL]` | It ran, but some input was skipped, cut at a size limit or unreadable           |
| `[FAILED]`  | It hit an error (e.g. YARA rules do not compile) and produced no usable result  |
| `[NOT RUN]` | It could not start (e.g. the filesystem could not be opened, OS not recognised) |
| `[SKIPPED]` | Left out on purpose (`--quick`); does not make the analysis incomplete          |

The top-level `status` is `completed` only when nothing is partial, failed or not run;
otherwise it is `completed_with_warnings` (or `error` when the filesystem cannot be read).
With `--output csv` the problems are written to stderr so that stdout stays valid CSV.

### Memory Analysis

Memory analysis uses Volatility 3 and currently targets selected Windows and
Linux memory artifacts. The available results depend on the detected operating
system and the Volatility plugins that can be run for the image. Windows
analysis includes system information (Windows version from `windows.info`; for Linux the kernel version is found by scanning the dump for the kernel banner; `Information not found` is printed when it is missing), processes (including processes that already
exited), network connections, and command lines and console history. Linux analysis includes processes, a process tree, network
sockets, loaded kernel modules, and recovered Bash history when the required
kernel symbols and memory structures are available. Recovered Bash commands
are checked for suspicious patterns such as reverse shells, download-and-execute
pipelines, history removal, credential-file access, persistence, and dangerous
permission or file operations. Findings are available in the
`suspicious_command_findings` result and include the command, reason, and
severity. Individual Linux plugin
failures are reported in the `plugin_errors` result while the remaining
plugins continue to run.

#### Result status: failed vs. clean analysis

The memory summary never reports a failed analysis as a clean one. The
`status` field has three values:

| status      | meaning                                                                                                                                                                                                       |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `completed` | Every Volatility plugin ran. Zero findings really means nothing matched.                                                                                                                                      |
| `partial`   | Some plugins failed. Counts for the affected sections are `null` / "NOT ANALYSED" (not `0`) and listed in `sections_not_analysed`.                                                                            |
| `error`     | No plugin could run (e.g. wrong `--os-type`, `UnsatisfiedException`, missing symbols). No results are reported, `os_mismatch_warning` and `next_step` explain what to try, and the command exits with code 1. |

`plugin_summary` shows how many plugins succeeded, failed or were skipped, and
`plugin_errors` lists every failure with its reason.

The table output starts with an `ANALYSIS COMPLETENESS` section that lists every part
of the analysis (process list, network connections, command history, ...) with its
status. Limits of a particular run, such as console history not being supported for the
Windows version in the dump, are printed as a note under the suspicious commands.
Suspicious processes are listed with children directly below their parent; threads and
handles of processes that already exited are shown as `-`. Suspicious network
connections include the protocol and the connection state.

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

The log type is read from the records (their channel), with the file name as a
fallback, so a renamed file is still recognised; only the Security log is analysed,
other logs are only counted. Like the disk and memory analyses, the result reports which parts were
complete (`Event log file`, `Event records`, `Event analysis`): records that could not be
parsed, damaged or missing chunks (truncated copy), and a log that was not analysed are
shown as `[PARTIAL]` / `[NOT RUN]` and the status is `completed_with_warnings`. A file that
is not an EVTX log ends with `Status: error` and the reason.

### Text Log Analysis (Linux)

The text log command supports the authentication and system log patterns
implemented in `log_analyzer.py`, such as `auth.log` and `syslog`.

```bash
# Analyze authentication log
uv run python main.py logs auth.log

# Analyze system log
uv run python main.py logs syslog

# Output formats
uv run python main.py logs auth.log --output json
uv run python main.py logs auth.log --output csv
uv run python main.py logs auth.log --output table
```

The log type is taken from the file name (`auth.log`/`secure`, `syslog`/`messages`);
when the name says nothing, it is recognised from the lines (sshd/sudo/PAM lines mean an
authentication log, other syslog-format lines a system log). Other logs (for example
`kern.log` or `access.log`) are only counted and reported as
`[NOT RUN] Log analysis`. Lines that look like a login or sudo event but do not match the
expected format, and lines with invalid characters, are reported under `Log lines` as
`[PARTIAL]` with examples. Binary, gzip-compressed and empty files end with
`Status: error` and the reason. With `--output csv` the problems are written to stderr.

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
├── log_analyzer.py         # Log file analysis (auth.log, syslog)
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
file into `rules/external/`; no code change is needed. A file that does not compile
(e.g. a rule set that needs external variables such as `filename`) is skipped and reported
as `[PARTIAL]` under `YARA scan`. Rules without `severity` metadata are reported as `high` (public rule sets mostly describe malware).
Rules are not restricted to any folder: every file of the image is scanned.
Note: files are scanned in 32 MB blocks, so rules using `filesize` or header offsets are
reliable only for files up to 32 MB.
