# suspicious_commands_rules.py - rules for suspicious commands
#
# One shared rule set for the memory and disk modules: Linux rules (SUSPICIOUS_COMMAND_RULES),
# Windows rules (WINDOWS_COMMAND_RULES), matching of a single command and merging of
# repeated findings into unique ones.

import re

SUSPICIOUS_COMMAND_RULES = (
    (
        re.compile(r"(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b", re.IGNORECASE),
        "Downloads content and pipes it straight into a shell",
        "high",
    ),
    (
        re.compile(r"\b(?:nc|ncat|netcat)\b.*(?:\s-e|\s-e\s*/|\s-c\s+)", re.IGNORECASE),
        "Possible reverse shell via netcat",
        "high",
    ),
    (
        re.compile(r"\brm\s+(?:-[^\n]*f[^\n]*r|-[^\n]*r[^\n]*f)\s+/(?:\s|$)", re.IGNORECASE),
        "Recursive deletion from the filesystem root (rm -rf /)",
        "critical",
    ),
    (
        re.compile(r"\bchmod\s+(?:-R\s+)?(?:[2467][0-7]{3}\b|[ugoa]*\+s\b)", re.IGNORECASE),
        "Permission change that enables privilege escalation (setuid/setgid)",
        "high",
    ),
    (
        re.compile(r"\b(?:history\s+-c|unset\s+HISTFILE|export\s+HISTFILE\s*=\s*/dev/null|shred\b[^\n]*history)", re.IGNORECASE),
        "Attempt to clear or suppress command history",
        "high",
    ),
    (
        re.compile(r"\b(?:cat|less|more|grep)\b[^\n]*/etc/shadow\b", re.IGNORECASE),
        "Access to the password hash file (/etc/shadow)",
        "high",
    ),
    (
        re.compile(r"\b(?:crontab\s+-[ei]|systemctl\s+(?:enable|start))|>>?\s*\S*(?:\.bashrc|\.profile|\.bash_profile|\.zshrc|/var/spool/cron|/etc/cron)", re.IGNORECASE),
        "Possible persistence via cron, systemd or login scripts",
        "medium",
    ),
    (
        re.compile(r"\b(?:python|python3|perl|ruby|php)\s+(?:-c|-e)\b", re.IGNORECASE),
        "Inline script run from the command line",
        "medium",
    ),
    (
        re.compile(r"\b(?:curl|wget)\b[^\n]*(?:/tmp|/var/tmp|/dev/shm)\b", re.IGNORECASE),
        "File downloaded into a temporary or shared directory",
        "medium",
    ),
    (
        re.compile(r"/dev/tcp/|\bbash\s+-i\b|\bsocat\b[^\n]*\bexec:", re.IGNORECASE),
        "Possible reverse shell",
        "high",
    ),
    (
        re.compile(r"\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:ba)?sh\b", re.IGNORECASE),
        "Decoded content piped into a shell",
        "high",
    ),
    (
        re.compile(r"\b(?:cat|less|more|grep)\b[^\n]*(?:/etc/passwd|\bpassword\b|credentials)", re.IGNORECASE),
        "Search or read of credentials",
        "medium",
    ),
    (
        re.compile(r"\b(?:curl|wget)\b[^\n]*\s(?:-d|--data\S*|-F|-T|--upload-file|--post-file)\s+@", re.IGNORECASE),
        "File sent to a remote server",
        "high",
    ),
    (
        re.compile(r"\b(?:curl|wget)\b[^\n]*\.(?:sh|py|pl|elf|bin|exe|ps1)\b", re.IGNORECASE),
        "Script or program downloaded from the internet",
        "medium",
    ),
    (
        re.compile(r"\b(?:nc|ncat|netcat)\s+(?:-\w*l\w*)", re.IGNORECASE),
        "Network listener opened with netcat",
        "high",
    ),
    (
        re.compile(r"\b(?:base64|xxd|openssl\s+enc)\b[^\n]*(?:/etc/shadow|/etc/passwd|id_rsa)", re.IGNORECASE),
        "Sensitive file encoded or encrypted",
        "high",
    ),
    (
        re.compile(r"\brm\s+(?:-[a-z]*\s+)*-[a-z]*[rf][a-z]*\s+(?:-[a-z]+\s+)*/(?:var/log|etc|boot|usr|bin|home|root)\b", re.IGNORECASE),
        "Recursive deletion of system, home or log directories",
        "high",
    ),
    (
        re.compile(r"\bdd\s+if=/dev/(?:sd|nvme|vd|hd)\w*|\bmkfs(?:\.\w+)?\s+/dev/", re.IGNORECASE),
        "Raw disk copy or filesystem creation on a device",
        "medium",
    ),
    (
        re.compile(r"\bpkexec\b", re.IGNORECASE),
        "Privilege escalation via pkexec",
        "medium",
    ),
    (
        re.compile(r"\balias\b[^\n]*--hide", re.IGNORECASE),
        "Alias that hides files from listings",
        "medium",
    ),
    (
        re.compile(r"\bopenssl\s+enc\b|\bdocker\s+run\b[^\n]*--privileged", re.IGNORECASE),
        "File encryption or privileged container started",
        "medium",
    ),
    (
        re.compile(r"\bchmod\s+(?:-R\s+)?0?777\b", re.IGNORECASE),
        "World-writable permissions set",
        "low",
    ),
)


# Program started from a folder where users and downloads land (not a system folder)
USER_WRITABLE_REASON = "Program started from Desktop, Downloads or a temp folder"
USER_WRITABLE_PATH_RE = re.compile(
    r"^\W*[a-z]:\\(?:users\\[^\\]+\\(?:desktop|downloads|appdata\\local\\temp)|windows\\temp|users\\public)\\",
    re.IGNORECASE,
)

WINDOWS_COMMAND_RULES = (
    (
        re.compile(r"\bpowershell(?:\.exe)?\b.*\s-(?:e|en|enc|enco|encodedcommand)\b", re.IGNORECASE),
        "PowerShell with an encoded command",
        "high",
    ),
    (
        re.compile(r"\b(?:iex|invoke-expression|invoke-webrequest|iwr)\b|downloadstring|downloadfile|net\.webclient", re.IGNORECASE),
        "PowerShell downloads or runs content from the internet",
        "high",
    ),
    (
        re.compile(r"\bpowershell(?:\.exe)?\b.*-(?:w|windowstyle)\s+hidden", re.IGNORECASE),
        "PowerShell with a hidden window",
        "medium",
    ),
    (
        re.compile(r"\bcertutil(?:\.exe)?\b.*-(?:urlcache|decode|encode)", re.IGNORECASE),
        "certutil used to download or decode a file",
        "high",
    ),
    (
        re.compile(r"\bbitsadmin(?:\.exe)?\b.*/transfer", re.IGNORECASE),
        "File download via BITS",
        "high",
    ),
    (
        re.compile(r"\b(?:mshta|regsvr32|rundll32)(?:\.exe)?\b.*(?:https?://|javascript:|scrobj)", re.IGNORECASE),
        "Remote script run through a system tool (mshta/regsvr32/rundll32)",
        "high",
    ),
    (
        re.compile(r"\bnet1?(?:\.exe)?\s+(?:user\b.*\s/add\b|localgroup\s+administrators\b.*\s/add\b)", re.IGNORECASE),
        "User account created or added to administrators",
        "high",
    ),
    (
        re.compile(r"\bvssadmin(?:\.exe)?\b.*delete\s+shadows|\bwbadmin(?:\.exe)?\b.*delete|\bbcdedit(?:\.exe)?\b.*recoveryenabled\s+no", re.IGNORECASE),
        "Backups or shadow copies deleted",
        "critical",
    ),
    (
        re.compile(r"\bwevtutil(?:\.exe)?\b.*\bcl\b|\bclear-eventlog\b", re.IGNORECASE),
        "Event logs cleared",
        "high",
    ),
    (
        re.compile(r"\bschtasks(?:\.exe)?\b.*\s/create\b", re.IGNORECASE),
        "Scheduled task created (persistence)",
        "medium",
    ),
    (
        re.compile(r"\breg(?:\.exe)?\s+add\b.*\\run(?:once)?\b", re.IGNORECASE),
        "Run registry key modified (persistence)",
        "medium",
    ),
    (
        re.compile(r"\bmimikatz|sekurlsa|\bprocdump\b.*lsass|comsvcs\.dll.*minidump", re.IGNORECASE),
        "Credential dumping tool",
        "critical",
    ),
    (
        re.compile(r"\bnc(?:at)?(?:\.exe)?\b.*\s-e\b", re.IGNORECASE),
        "Possible reverse shell via netcat",
        "high",
    ),
    (
        re.compile(r"\bwmic(?:\.exe)?\b.*process\s+call\s+create", re.IGNORECASE),
        "Process started via WMI",
        "medium",
    ),
    (
        re.compile(r"\bicacls\b.*\s/grant\s+everyone:f\b.*\s/t\b", re.IGNORECASE),
        "Full access granted to everyone recursively (icacls Everyone:F)",
        "high",
    ),
    (
        re.compile(r"Start-Process\b[^\n]*(?:-Verb\s+RunAs|-WindowStyle\s+Hidden)", re.IGNORECASE),
        "Program started elevated or with a hidden window",
        "medium",
    ),
    (
        re.compile(r"\b(?:curl|iwr|invoke-webrequest|invoke-restmethod|irm)\b[^\n]*-(?:Method\s+(?:POST|PUT)|Body\b)", re.IGNORECASE),
        "Data sent to a remote server",
        "high",
    ),
    (
        re.compile(r"\breg(?:\.exe)?\s+query\b[^\n]*password|Select-String\b[^\n]*password|\b(?:type|cat|more)\b[^\n]*password", re.IGNORECASE),
        "Search or read of credentials",
        "medium",
    ),
    (
        re.compile(r"\bGet-Credential\b|ConvertTo-SecureString\b[^\n]*-AsPlainText", re.IGNORECASE),
        "Credential handling in plain text",
        "medium",
    ),
    (
        re.compile(r"\breg(?:\.exe)?\s+delete\b[^\n]*\\run\b|Set-ItemProperty\b[^\n]*(?:HKLM|CurrentControlSet\\Services)", re.IGNORECASE),
        "Registry persistence or service configuration changed",
        "medium",
    ),
    (
        re.compile(r"\bdocker\s+run\b[^\n]*--privileged", re.IGNORECASE),
        "Privileged container started",
        "medium",
    ),
    (
        re.compile(r"-ExecutionPolicy\s+Bypass|\bFromBase64String\b", re.IGNORECASE),
        "PowerShell policy bypass or Base64 decoding",
        "medium",
    ),
    (
        re.compile(r"\bpsexec(?:\.exe)?\b|\bEnter-PSSession\b|\bInvoke-Command\b[^\n]*-ComputerName", re.IGNORECASE),
        "Remote execution on another machine",
        "medium",
    ),
    (
        USER_WRITABLE_PATH_RE,
        USER_WRITABLE_REASON,
        "medium",
    ),
)


def analyze_shell_command(command, rules=SUSPICIOUS_COMMAND_RULES):
    """Return suspicious-command findings for one command (Linux rules by default)."""
    command = command.strip()
    findings = []
    for pattern, reason, severity in rules:
        if pattern.search(command):
            findings.append({"reason": reason, "severity": severity})
    return findings


_SEVERITY_ORDER = {'critical': 3, 'high': 2, 'medium': 1, 'low': 0}


def group_suspicious_commands(findings):
    """Collapse duplicate suspicious-command records into unique findings.

    The Volatility bash plugin returns the same history line several times
    (once per heap copy and once per bash process), and one command can match
    several rules. Records are grouped by the normalized command text; each
    group keeps every reason, the highest severity, the PIDs, the distinct
    timestamps and the number of raw records it replaces.

    Args:
        findings: list of dicts with command, reason, severity, pid, time

    Returns:
        list: unique findings sorted by severity (highest first), then by
        first-seen time
    """
    groups = {}
    for item in findings:
        command = ' '.join(str(item.get('command', '')).split())
        group = groups.setdefault(command, {
            'type': 'command',
            'command': command,
            'reasons': [],
            'severity': 'low',
            'pids': [],
            'processes': [],
            'times': [],
            'sources': [],
            '_hits': 0,
            '_pid_times': {},
        })
        reason = item.get('reason')
        if reason and reason not in group['reasons']:
            group['reasons'].append(reason)
        severity = item.get('severity', 'low')
        if _SEVERITY_ORDER.get(severity, 0) > _SEVERITY_ORDER.get(group['severity'], 0):
            group['severity'] = severity
        pid = item.get('pid')
        if pid not in (None, '') and pid not in group['pids']:
            group['pids'].append(pid)
        process = item.get('process')
        if process and process not in group['processes']:
            group['processes'].append(process)
        time = item.get('time')
        if time not in (None, '') and str(time) not in group['times']:
            group['times'].append(str(time))
        source = item.get('source')
        if source and source not in group['sources']:
            group['sources'].append(source)
        group['_hits'] += 1
        key = (pid, str(time) if time not in (None, '') else '')
        group['_pid_times'][key] = group['_pid_times'].get(key, 0) + 1

    result = []
    for group in groups.values():
        hits = group.pop('_hits')
        # One command matching N rules produced N records per history line.
        n_reasons = max(1, len(group['reasons']))
        group['found_records'] = max(1, hits // n_reasons)
        # Per-PID breakdown. The same history entry can be found several times in the
        # memory of one process, so records with the same PID and the same timestamp
        # are counted once. Without a timestamp (Windows) repeated records cannot be
        # told apart from commands that were really entered twice, so they are kept.
        by_pid = {}
        for (pid, time), count in group.pop('_pid_times').items():
            found = max(1, count // n_reasons)
            by_pid.setdefault(pid, []).append(
                {'time': time, 'count': 1 if time else found, 'found': found}
            )
        group['records'] = sum(e['count'] for entries in by_pid.values() for e in entries)
        group['by_pid'] = [
            {'pid': pid, 'times': sorted(entries, key=lambda e: e['time'])}
            for pid, entries in sorted(by_pid.items(), key=lambda kv: str(kv[0]))
        ]
        group['pids'].sort(key=str)
        group['times'].sort()
        group['reason'] = '; '.join(group['reasons'])
        result.append(group)

    result.sort(key=lambda g: (-_SEVERITY_ORDER.get(g['severity'], 0),
                               g['times'][0] if g['times'] else '',
                               g['command']))
    return result