# output_formatter.py - Output formatting for various formats

import json
import csv
import io
from datetime import datetime


def _translate_windows_status_code(code):
    """Translate Windows security status codes to readable messages.
    
    Args:
        code: Status code string (e.g., '%%2310')
        
    Returns:
        str: Human-readable description
    """
    status_codes = {
        '%%2310': 'Account disabled',
        '%%2311': 'Account expired',
        '%%2312': 'Account locked out',
        '%%2313': 'Account restriction',
        '0xC000006D': 'Bad username or password',
        '0xC000006A': 'Wrong password',
        '0xC0000064': 'User does not exist',
        '0xC000006E': 'Account restriction',
        '0xC000006F': 'Invalid logon hours',
        '0xC0000070': 'Workstation restriction',
        '0xC0000071': 'Password expired',
        '0xC0000072': 'Account disabled',
        '0xC0000193': 'Account expired',
        '0xC0000234': 'Account locked out',
        '0xC0000371': 'Local account restriction',
        '0xC000015B': 'Logon type not granted',
        '0xC0000380': 'Wrong PIN'
    }
    
    # Return translated message if found, otherwise return original code
    text = str(code)
    if text.startswith('Status:'):
        text = text[len('Status:'):].strip()
    normalized = text.upper().replace('0X', '0x', 1) if text.lower().startswith('0x') else text
    normalized = '0x' + normalized[2:].upper() if normalized.startswith('0x') else normalized
    return status_codes.get(normalized, code)


def format_json(data):
    """Format data as JSON string.
    
    Args:
        data: Dictionary to format
        
    Returns:
        str: Formatted JSON string
    """
    return json.dumps(data, indent=4)


def format_csv(data):
    """Format data as CSV string.

    CSV export is inherently record-oriented, and the three analysis types
    this tool produces have very different shapes, so each gets its own
    exporter rather than forcing everything through one fixed schema.

    Args:
        data: Dictionary containing analysis results

    Returns:
        str: CSV formatted string
    """
    analysis_type = data.get('analysis_type')

    if analysis_type == 'memory_dump':
        return _format_csv_memory(data)

    if analysis_type in ('event_log', 'text_log'):
        return _format_csv_login_events(data)

    return _format_csv_disk_image(data, analysis_type)


def _format_csv_disk_image(data, analysis_type):
    """Format disk-image file/directory listing as CSV.

    Args:
        data: Dictionary containing disk-image analysis results
        analysis_type: The analysis_type value from data, used only to
            produce a clearer message if there's nothing to export

    Returns:
        str: CSV formatted string
    """
    if 'results' not in data or not data['results']:
        return (f"No results to export as CSV for analysis type "
                f"'{analysis_type or 'unknown'}'. Try --output json or --output table instead.")

    # Extract file/directory entries
    results = data['results']

    # Define CSV columns
    fieldnames = ['name', 'path', 'type', 'size', 'inode', 'm_time', 'a_time', 'c_time', 'e_time', 'yara_matches']

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction='ignore')
    writer.writeheader()
    
    for item in results:
        row = item.copy()
        # Convert yara_matches list to comma-separated string
        if 'yara_matches' in row:
            row['yara_matches'] = ', '.join(row['yara_matches'])
        writer.writerow(row)
    
    return output.getvalue()


def _format_csv_memory(data):
    """Format memory-dump process list as CSV.

    Network connections and loaded modules have a different shape (and
    much wider column set) than processes, so they're intentionally left
    out here - use --output json for those.

    Args:
        data: Dictionary containing memory-dump analysis results

    Returns:
        str: CSV formatted string
    """
    if data.get('status') == 'error':
        return (f"Memory analysis FAILED - nothing to export. "
                f"{data.get('error') or ''} Use --output table or json for details.").strip()
    processes = data.get('processes', [])
    if not processes and 'processes' in (data.get('sections_not_analysed') or []):
        return ("The process list could not be analysed (plugin failed), so there is "
                "nothing to export. Use --output json for the plugin errors.")
    if not processes:
        return "No processes to export as CSV. Try --output json for full details (including network connections and loaded modules)."

    fieldnames = ['pid', 'ppid', 'name', 'threads', 'handles']

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction='ignore')
    writer.writeheader()

    for proc in processes:
        writer.writerow(proc)

    return output.getvalue()


def _format_csv_login_events(data):
    """Format login events from event_log/text_log analysis as a flat CSV.

    Successful and failed logins are combined into one table with a
    'status' column, since analysts usually want to sort/filter across
    both together (e.g. by IP or user).

    Args:
        data: Dictionary containing event_log or text_log analysis results

    Returns:
        str: CSV formatted string
    """
    if data.get('status') == 'error':
        return (f"Analysis FAILED - nothing to export. {data.get('error') or ''} "
                f"Use --output table or json for details.").strip()
    login_events = data.get('login_events', {})
    details = login_events.get('details', {}) if isinstance(login_events, dict) else {}

    rows = []
    for event in details.get('successful_logins', []):
        row = dict(event)
        row['status'] = 'success'
        rows.append(row)
    for event in details.get('failed_logins', []):
        row = dict(event)
        row['status'] = 'failed'
        rows.append(row)

    if not rows:
        return "No login events to export as CSV. Try --output json for full details."

    fieldnames = ['status']
    for row in rows:
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fieldnames, extrasaction='ignore')
    writer.writeheader()
    writer.writerows(rows)

    return output.getvalue()


_SEVERITY_RANK = {'critical': 3, 'high': 2, 'medium': 1, 'low': 0}


def _format_command_findings(findings):
    """Render suspicious commands, one block per unique command.

    Accepts both grouped findings (with pids/times/records) and raw
    per-record findings; raw ones are grouped here so duplicates never
    reach the output.
    """
    if findings and 'pids' not in findings[0]:
        from suspicious_commands_rules import group_suspicious_commands
        findings = group_suspicious_commands(findings)

    lines = ["-" * 110, "SUSPICIOUS COMMANDS", "-" * 110]

    for f in sorted(findings, key=lambda f: -_SEVERITY_RANK.get(f.get('severity'), 0)):
        lines.append(f"[{f.get('severity', 'unknown').upper()}] {f.get('command', '')}")
        reasons = f.get('reasons') or [f.get('reason', '')]
        for reason in reasons:
            lines.append(f"    Reason : {reason}")
        lines.append(f"    Records: {f.get('records', 1)}")
        if f.get('sources'):
            lines.append(f"    Source : {'; '.join(f['sources'])}")
        if f.get('by_pid'):
            for entry in f['by_pid']:
                parts = [(f"{t['time']} ({t['count']}x)" if t['count'] > 1 else t['time'])
                         if t['time'] else f"{t['count']}x"
                         for t in entry['times']]
                lines.append(f"    PID {str(entry['pid']):<6}: " + parts[0])
                for part in parts[1:]:
                    lines.append(f"    {'':<10}  {part}")
        else:
            pids = ', '.join(str(p) for p in f.get('pids', [])) or '?'
            lines.append(f"    PIDs   : {pids}")
            for i, t in enumerate(f.get('times', [])):
                lines.append(f"    {'Times' if i == 0 else '':<7}: {t}")
        lines.append("")
    return lines


def _format_plugin_errors(data):
    errors = data.get('plugin_errors') or []
    if not errors:
        return []
    lines = ["-" * 110, "PLUGIN ERRORS", "-" * 110]
    for e in errors:
        lines.append(f"  {e.get('plugin', '?')}: {e.get('error', '')}")
    lines.append("")
    return lines


def _fmt_count(value):
    """Counts are None when the section was not analysed (distinct from 0)."""
    return "NOT ANALYSED" if value is None else str(value)


def _count_or_not_analysed(data, key, section):
    """Length of a list in the result, or NOT ANALYSED when its plugin failed (not 0)."""
    if _not_analysed(data, section):
        return _fmt_count(None)
    return str(len(data.get(key, [])))


def _not_analysed(data, section):
    return section in (data.get('sections_not_analysed') or [])


def _format_analysis_problem(data):
    """Banner + details explaining why the result must not be read as clean."""
    lines = []
    if data.get('status_message'):
        lines.append(data['status_message'])
    summary = data.get('plugin_summary') or {}
    if summary:
        lines.append(f"Plugins: {summary.get('succeeded', 0)} succeeded, "
                     f"{summary.get('failed', 0)} failed, {summary.get('skipped', 0)} skipped")
    if data.get('os_mismatch_warning'):
        lines.append(f"Possible OS/symbol mismatch: {data['os_mismatch_warning']}")
    if data.get('next_step'):
        lines.append(f"Next step: {data['next_step']}")
    return lines


def _order_by_parent(processes):
    """Order suspicious processes so that every child follows its parent.

    Returns (process, depth) pairs. A process whose parent is not in the list
    starts a new group; groups and siblings are ordered by PID.
    """
    by_pid = {p.get('pid'): p for p in processes}
    children = {}
    roots = []
    for proc in processes:
        parent = proc.get('ppid')
        if parent in by_pid and parent != proc.get('pid'):
            children.setdefault(parent, []).append(proc)
        else:
            roots.append(proc)
    ordered, seen = [], set()

    def visit(proc, depth):
        if id(proc) in seen:
            return
        seen.add(id(proc))
        ordered.append((proc, depth))
        for child in sorted(children.get(proc.get('pid'), []), key=lambda p: p.get('pid') or 0):
            visit(child, depth + 1)

    for proc in sorted(roots, key=lambda p: p.get('pid') or 0):
        visit(proc, 0)
    for proc in processes:  # parent loops (A -> B -> A) have no root; keep them anyway
        visit(proc, 0)
    return ordered


def _proc_count(proc, key):
    """Thread/handle count; '-' when unknown or when the process already exited (psscan reports 0)."""
    value = proc.get(key)
    if value is None or (value == 0 and proc.get('exited')):
        return '-'
    return str(value)


def format_memory_table(data):
    """Format memory dump analysis as ASCII table.
    
    Args:
        data: Dictionary containing memory analysis results
        
    Returns:
        str: ASCII table formatted string
    """
    output = []
    
    # Print summary section
    output.append("=" * 110)
    output.append("MEMORY DUMP ANALYSIS SUMMARY")
    output.append("=" * 110)
    output.append(f"Input File: {data.get('input_file', 'N/A')}")
    if data.get('file_size_mb') is not None:
        output.append(f"File Size: {data['file_size_mb']:.2f} MB")
    if data.get('status') != 'error':
        output.append(f"OS Type: {data.get('os_type', 'Unknown').upper()}")
    output.append(f"Status: {data.get('status', 'N/A')}")
    
    if data.get('status') == 'error':
        output.append("")
        output.append("ANALYSIS FAILED")
        output.append("-" * 110)
        summary = data.get('plugin_summary') or {}
        if summary:
            output.append(f"Plugins: {summary.get('succeeded', 0)} succeeded, "
                          f"{summary.get('failed', 0)} failed, {summary.get('skipped', 0)} skipped")
        if data.get('os_mismatch_warning'):
            output.append(f"Possible OS/symbol mismatch: {data['os_mismatch_warning']}")
        if data.get('next_step'):
            output.append(f"Next step: {data['next_step']}")
        if not summary and data.get('error'):
            output.append(f"Error: {data['error']}")
        output.append("")
        output.append("=" * 110)
        return '\n'.join(output)

    if data.get('status') == 'partial':
        output.append("")
        output.append("WARNING: ANALYSIS INCOMPLETE - empty sections may mean 'not analysed', not 'nothing found'")
        output.append("-" * 110)
        output.extend(_format_analysis_problem(data))
        output.append("-" * 110)
        output.append("")

    # Check for OS mismatch warning (partial results only; errors printed above)
    if data.get('status') != 'partial' and data.get('os_mismatch_warning'):
        output.append("")
        output.append("WARNING: POSSIBLE OS TYPE MISMATCH")
        output.append("-" * 110)
        output.append(f"   {data['os_mismatch_warning']}")
        output.append("-" * 110)
        output.append("")

    output.append("")
    output.extend(_format_analysis_status(data))

    os_info = data.get('os_info') or {}
    if data.get('os_type', '').lower() == 'linux':
        output.append(f"Kernel Version: {os_info.get('summary') or NOT_FOUND}")
    else:
        output.append(f"OS Version: {os_info.get('summary') or NOT_FOUND}")
    output.append(f"Total Processes: {_fmt_count(data.get('process_count', 0))}")
    output.append(f"Network Connections: {_fmt_count(data.get('network_connections', 0))}")
    if data.get('os_type', '').lower() == 'linux':
        output.append(f"Process Tree Entries: {_count_or_not_analysed(data, 'process_tree', 'process_tree')}")
        output.append(f"Kernel Modules: {_count_or_not_analysed(data, 'kernel_modules', 'modules')}")
        output.append(f"Shell History Entries: {_count_or_not_analysed(data, 'shell_history', 'commands')}")
    else:
        output.append(f"Command History Entries: {_count_or_not_analysed(data, 'shell_history', 'commands')}")
    output.append("")
    
    # Print suspicious findings if any
    findings = data.get('suspicious_findings') or []
    command_findings = [f for f in findings if f.get('type') == 'command']
    other_findings = [f for f in findings if f.get('type') != 'command']

    output.append("-" * 110)
    output.append("SUSPICIOUS NETWORK CONNECTIONS")
    output.append("-" * 110)
    if other_findings:
        # Create a PID to process name mapping
        pid_to_name = {p.get('pid'): p.get('name', 'Unknown') for p in data.get('processes', [])}

        for item in other_findings[:20]:
            item_type = item.get('type', 'unknown').upper()
            if item_type == 'NETWORK':
                pid = item.get('pid', '?')
                process_name = pid_to_name.get(pid) or item.get('owner') or 'Unknown'
                connection = ', '.join(str(x) for x in (item.get('protocol'), item.get('state')) if x)
                connection = f" [{connection}]" if connection else ""
                output.append(f"  [{item_type}] PID {pid} ({process_name}) -> {item.get('remote', '?')}{connection} - {item.get('reason', '')}")
            else:
                output.append(f"  [{item_type}] {item.get('reason', 'Unknown')}")

        if len(other_findings) > 20:
            output.append(f"  ... and {len(other_findings) - 20} more")
    elif _not_analysed(data, 'network'):
        output.append("  NOT ANALYSED - the network plugin failed (see PLUGIN ERRORS below).")
    else:
        output.append("  No suspicious network connections found.")
    output.append("")

    if command_findings:
        output.extend(_format_command_findings(command_findings))
    else:
        message = ("  NOT ANALYSED - the command-history plugin failed (see PLUGIN ERRORS below)."
                   if _not_analysed(data, 'commands') else "  No suspicious commands found.")
        output.extend(["-" * 110, "SUSPICIOUS COMMANDS", "-" * 110, message, ""])
    for note in data.get('notes') or []:
        output.append(f"  Note: {note}")
    if data.get('notes'):
        output.append("")

    # Print suspicious processes if any
    if data.get('suspicious') and len(data['suspicious']) > 0:
        output.append("-" * 110)
        output.append("SUSPICIOUS PROCESSES")
        output.append("-" * 110)
        
        linux_proc = data.get('os_type', '').lower() == 'linux'
        header = f"{'PID':<8} {'PPID':<8} {'Name':<30}"
        if not linux_proc:
            header += f" {'Threads':<10} {'Handles':<10}"
        header += " Reason"
        output.append(header)
        output.append("-" * 110)

        for proc, depth in _order_by_parent(data['suspicious'])[:20]:  # Limit to first 20
            name = ('  ' * depth + str(proc.get('name', 'Unknown')))[:29]
            row = f"{proc.get('pid') or 0:<8} {proc.get('ppid') or 0:<8} {name:<30}"
            if not linux_proc:
                row += f" {_proc_count(proc, 'threads'):<10} {_proc_count(proc, 'handles'):<10}"
            row += " " + "; ".join(proc.get('reasons', []))
            output.append(row)

        if len(data['suspicious']) > 20:
            output.append(f"\n... and {len(data['suspicious']) - 20} more suspicious processes")
        output.append("")
    
    output.extend(_format_plugin_errors(data))

    output.append("=" * 110)
    
    return '\n'.join(output)


def _log_type_note(data):
    """Tells when the log type was recognised from the content, not from the file name."""
    return " (recognised from the content)" if data.get('log_type_source') == 'content' else ""


def _log_failure_lines(data):
    """Error output of the eventlog and logs commands: status and reason only (nothing was analysed)."""
    return [
        f"Status: {data.get('status', 'error')}",
        "",
        "ANALYSIS FAILED",
        "-" * 110,
        f"Error: {data.get('error') or 'Unknown error'}",
        "",
        "=" * 110,
    ]



_HIDDEN_INFO_ALERTS = ('failed_login_summary',)   # repeats counts already shown in the summary


def _visible_info_alerts(alerts):
    return [a for a in alerts.get('info', []) if a.get('type') not in _HIDDEN_INFO_ALERTS]


def _short_time(value):
    """2026-11-12 15:14:46.530905+00:00 -> 2026-11-12 15:14:46"""
    text = str(value).replace('T', ' ')
    return text[:19]


def _failed_reason_text(attempt):
    """Short reason of a failed logon.

    "Account restriction" is a generic status; when Windows recorded a more specific
    sub status (e.g. account disabled), that is shown instead. The raw sub status
    stays available in the JSON output.
    """
    text = _translate_windows_status_code(attempt.get('failure_reason', '-'))
    sub = attempt.get('sub_status')
    if sub and text == 'Account restriction':
        specific = _translate_windows_status_code(sub)
        if specific != sub:
            return specific
    return text


def _group_failed_logins(failed):
    """Group failed attempts by (user, IP, reason): count, first and last time."""
    groups = {}
    for a in failed:
        key = (a.get('user', 'Unknown'), a.get('ip_address') or 'local', _failed_reason_text(a))
        t = str(a.get('timestamp', ''))
        g = groups.setdefault(key, {'count': 0, 'first': t, 'last': t})
        g['count'] += 1
        g['first'] = min(g['first'], t)
        g['last'] = max(g['last'], t)
    return sorted(groups.items(), key=lambda kv: (-kv[1]['count'], kv[1]['first']))


def _format_failed_logins_grouped(failed):
    lines = ["", "FAILED LOGIN ATTEMPTS (grouped by user, IP address and reason):"]
    lines.append(f"{'User':<17} {'IP Address':<15} {'Reason':<36} {'Count':<5} {'First':<16} {'Last':<16}")
    lines.append("-" * 110)
    groups = _group_failed_logins(failed)
    for (user, ip, reason), g in groups[:15]:
        if user.startswith('unknown account'):
            user = 'unknown account'
        lines.append(f"{user[:16]:<17} {ip[:14]:<15} {reason[:36]:<36} {g['count']:<5} "
                     f"{_short_time(g['first'])[:16]:<16} {_short_time(g['last'])[:16]:<16}")
    if len(groups) > 15:
        lines.append(f"\n... and {len(groups) - 15} more groups")
    lines.append("")
    return lines


def format_eventlog_table(data):
    """Format event log analysis as ASCII table.
    
    Args:
        data: Dictionary containing event log analysis results
        
    Returns:
        str: ASCII table formatted string
    """
    output = []
    
    # Print summary section
    output.append("=" * 110)
    output.append("EVENT LOG ANALYSIS SUMMARY")
    output.append("=" * 110)
    output.append(f"Input File: {data.get('input_file', 'N/A')}")
    if data.get('status') == 'error':
        return '\n'.join(output + _log_failure_lines(data))
    output.append(f"Log Type: {data.get('log_type', 'Unknown')}{_log_type_note(data)}")
    output.append(f"File Size: {data.get('file_size_mb', 0):.2f} MB")
    output.append(f"Status: {data.get('status', 'N/A')}")
    output.append(f"Total Events: {data.get('total_events', 0):,}")
    output.append(f"Events Parsed: {data.get('events_parsed', 0):,}")
    output.append("")
    output.extend(_format_analysis_status(data))
    
    # Print security alerts if any
    if 'security_alerts' in data:
        alerts = data['security_alerts']
        critical_count = alerts.get('critical_count', 0)
        warning_count = alerts.get('warning_count', 0)
        info_count = alerts.get('info_count', 0)
        
        output.append("-" * 110)
        output.append("SECURITY ALERTS")
        output.append("-" * 110)
        notices = _visible_info_alerts(alerts)
        if critical_count == 0 and warning_count == 0 and not notices:
            output.append("No security alerts were found.")
            output.append("")
        else:
            output.append(f"Critical Alerts: {critical_count}")
            output.append(f"Warnings: {warning_count}")
            output.append(f"Notices: {len(notices)}")
            output.append("")
            
            # Show critical alerts
            if alerts.get('critical'):
                output.append("CRITICAL:")
                for alert in alerts['critical']:
                    output.append(f"  [!] {alert.get('type', 'unknown').upper()}: {alert.get('message', '')}")
                    if 'details' in alert:
                        details = alert['details']
                        for key, value in details.items():
                            if isinstance(value, list):
                                value = ', '.join(str(v) for v in value)
                            output.append(f"      {key}: {value}")
                output.append("")
            
            # Show warnings
            if alerts.get('warnings'):
                output.append("WARNINGS:")
                for alert in alerts['warnings'][:10]:  # Limit to 10
                    output.append(f"  [WARNING] {alert.get('type', 'unknown').upper()}: {alert.get('message', '')}")
                    if 'details' in alert:
                        details = alert['details']
                        for key, value in list(details.items())[:8]:  # Limit details
                            if isinstance(value, list):
                                value = ', '.join(str(v) for v in value[:3])
                            output.append(f"      {key}: {value}")
                if len(alerts.get('warnings', [])) > 10:
                    output.append(f"  ... and {len(alerts['warnings']) - 10} more warnings")
                output.append("")

            # Show notices (info level)
            if notices:
                output.append("NOTICES:")
                for alert in notices[:10]:
                    output.append(f"  [INFO] {alert.get('type', 'unknown').upper()}: {alert.get('message', '')}")
                    for key, value in list(alert.get('details', {}).items())[:8]:
                        if isinstance(value, list):
                            value = ', '.join(str(v) for v in value[:5])
                        output.append(f"      {key}: {value}")
                if len(notices) > 10:
                    output.append(f"  ... and {len(notices) - 10} more notices")
                output.append("")
    
    # Print login events summary if any
    if 'login_events' in data:
        login = data['login_events']
        output.append("-" * 110)
        output.append("LOGIN EVENTS SUMMARY")
        output.append("-" * 110)
        output.append(f"Successful Logins: {login.get('successful_logins', 0)}")
        output.append(f"Failed Logins: {login.get('failed_logins', 0)}")
        output.append(f"Logoffs: {login.get('logoffs', 0)}")
        output.append(f"System/service logons (excluded): {login.get('system_logons_excluded', 0)}")
        if login.get('system_logoffs_excluded'):
            output.append(f"System/service logoffs (excluded): {login['system_logoffs_excluded']}")
        output.append(f"Unique Users: {login.get('unique_users', 0)}")
        output.append(f"Unique IPs: {login.get('unique_ips', 0)}")
        output.append("")
        
        # Show top users
        if login.get('top_users'):
            output.append("")
            output.append("TOP USERS:")
            header = f"{'User':<50} {'Count':<10}"
            output.append(header)
            output.append("-" * 60)
            for user_info in login['top_users'][:10]:
                user = user_info.get('user', 'Unknown')[:49]
                count = user_info.get('count', 0)
                row = f"{user:<50} {count:<10}"
                output.append(row)
            output.append("-" * 60)
        
        # Show top IPs
        if login.get('top_ips'):
            output.append("")
            output.append("TOP SOURCE IP ADDRESSES:")
            header = f"{'IP Address':<50} {'Count':<10}"
            output.append(header)
            output.append("-" * 60)
            for ip_info in login['top_ips'][:10]:
                ip = ip_info.get('ip', 'Unknown')[:49]
                count = ip_info.get('count', 0)
                row = f"{ip:<50} {count:<10}"
                output.append(row)
            output.append("-" * 60)
        
        # Show failed logins, grouped
        if login.get('details', {}).get('failed_logins'):
            output.extend(_format_failed_logins_grouped(login['details']['failed_logins']))
    
    output.append("=" * 110)
    output.append("TIP: Use --output json for complete details including all login events and timestamps")
    output.append("=" * 110)
    
    return '\n'.join(output)


def format_textlog_table(data):
    """Format text log analysis as ASCII table.
    
    Args:
        data: Dictionary containing text log analysis results
        
    Returns:
        str: ASCII table formatted string
    """
    output = []
    
    # Print summary section
    output.append("=" * 110)
    output.append("TEXT LOG ANALYSIS SUMMARY")
    output.append("=" * 110)
    output.append(f"Input File: {data.get('input_file', 'N/A')}")
    if data.get('status') == 'error':
        return '\n'.join(output + _log_failure_lines(data))
    output.append(f"Log Type: {data.get('log_type', 'Unknown').upper()}{_log_type_note(data)}")
    output.append(f"File Size: {data.get('file_size_mb', 0):.2f} MB")
    output.append(f"Status: {data.get('status', 'N/A')}")
    output.append(f"Total Lines: {data.get('total_lines', 0):,}")
    output.append(f"Lines Parsed: {data.get('lines_parsed', 0):,}")
    output.append("")
    output.extend(_format_analysis_status(data))
    
    # Print security alerts if any
    if 'security_alerts' in data:
        alerts = data['security_alerts']
        critical_count = alerts.get('critical_count', 0)
        warning_count = alerts.get('warning_count', 0)
        info_count = alerts.get('info_count', 0)
        
        output.append("-" * 110)
        output.append("SECURITY ALERTS")
        output.append("-" * 110)
        notices = _visible_info_alerts(alerts)
        if critical_count == 0 and warning_count == 0 and not notices:
            output.append("No security alerts were found.")
            output.append("")
        else:
            output.append(f"Critical Alerts: {critical_count}")
            output.append(f"Warnings: {warning_count}")
            output.append(f"Notices: {len(notices)}")
            output.append("")
            
            # Show critical alerts
            if alerts.get('critical'):
                output.append("CRITICAL:")
                for alert in alerts['critical']:
                    output.append(f"  [!] {alert.get('type', 'unknown').upper()}: {alert.get('message', '')}")
                    if 'details' in alert:
                        details = alert['details']
                        for key, value in details.items():
                            if isinstance(value, list):
                                value = ', '.join(str(v) for v in value[:5])
                            output.append(f"      {key}: {value}")
                output.append("")
            
            # Show warnings
            if alerts.get('warnings'):
                output.append("WARNINGS:")
                for alert in alerts['warnings'][:10]:
                    output.append(f"  [WARNING] {alert.get('type', 'unknown').upper()}: {alert.get('message', '')}")
                    if 'details' in alert:
                        details = alert['details']
                        for key, value in list(details.items())[:8]:
                            if isinstance(value, list):
                                value = ', '.join(str(v) for v in value[:5])
                            output.append(f"      {key}: {value}")
                if len(alerts.get('warnings', [])) > 10:
                    output.append(f"  ... and {len(alerts['warnings']) - 10} more warnings")
                output.append("")

            # Show notices (info level)
            if notices:
                output.append("NOTICES:")
                for alert in notices[:10]:
                    output.append(f"  [INFO] {alert.get('type', 'unknown').upper()}: {alert.get('message', '')}")
                    for key, value in list(alert.get('details', {}).items())[:8]:
                        if isinstance(value, list):
                            value = ', '.join(str(v) for v in value[:5])
                        output.append(f"      {key}: {value}")
                if len(notices) > 10:
                    output.append(f"  ... and {len(notices) - 10} more notices")
                output.append("")
    
    # Print login events summary if any
    if 'login_events' in data:
        login = data['login_events']
        output.append("-" * 110)
        output.append("LOGIN EVENTS SUMMARY")
        output.append("-" * 110)
        output.append(f"Successful Logins: {login.get('successful_logins', 0)}")
        output.append(f"Failed Logins: {login.get('failed_logins', 0)}")
        output.append(f"Sudo Commands: {login.get('sudo_commands', 0)}")
        output.append(f"Unique Users: {login.get('unique_users', 0)}")
        output.append(f"Unique IPs: {login.get('unique_ips', 0)}")
        output.append("")
        
        # Show top users
        if login.get('top_users'):
            output.append("TOP USERS:")
            header = f"{'User':<30} {'Count':<10}"
            output.append(header)
            output.append("-" * 40)
            for user_info in login['top_users'][:10]:
                user = user_info.get('user', 'Unknown')[:29]
                count = user_info.get('count', 0)
                row = f"{user:<30} {count:<10}"
                output.append(row)
            output.append("-" * 40)
            output.append("")
        
        # Show top IPs
        if login.get('top_ips'):
            output.append("TOP SOURCE IPS:")
            header = f"{'IP Address':<30} {'Count':<10}"
            output.append(header)
            output.append("-" * 40)
            for ip_info in login['top_ips'][:10]:
                ip = ip_info.get('ip', 'Unknown')[:29]
                count = ip_info.get('count', 0)
                row = f"{ip:<30} {count:<10}"
                output.append(row)
            output.append("-" * 40)
            output.append("")
        
        # Show successful logins
        successful = login.get('details', {}).get('successful_logins')
        if successful:
            output.append("SUCCESSFUL LOGINS:")
            header = f"{'Service':<10} {'User':<20} {'IP Address':<20} {'Method':<20}"
            output.append(header)
            output.append("-" * 70)
            for entry in successful[:15]:
                output.append(f"{str(entry.get('service', 'ssh')).upper():<10} "
                              f"{entry.get('user', 'Unknown')[:19]:<20} "
                              f"{entry.get('ip_address', '-')[:19]:<20} "
                              f"{entry.get('method', '-')[:19]:<20}")
            output.append("-" * 70)
            if len(successful) > 15:
                output.append(f"... and {len(successful) - 15} more successful logins")
            output.append("")

        # Show recent failed logins
        if login.get('details', {}).get('failed_logins'):
            failed = login['details']['failed_logins']
            if failed:
                output.append("")
                output.append("FAILED LOGIN ATTEMPTS:")
                header = f"{'Service':<10} {'User':<20} {'IP Address':<20} {'Reason':<20}"
                output.append(header)
                output.append("-" * 70)
                for attempt in failed[:15]:
                    service = str(attempt.get('service', 'ssh')).upper()
                    user = attempt.get('user', 'Unknown')[:19]
                    ip = attempt.get('ip_address', '-')[:19]
                    reason = attempt.get('reason', '-')[:19]
                    row = f"{service:<10} {user:<20} {ip:<20} {reason:<20}"
                    output.append(row)
                output.append("-" * 70)
                if len(failed) > 15:
                    output.append(f"\n... and {len(failed) - 15} more failed attempts")
        
        # Show sample sudo commands
        if login.get('details', {}).get('sudo_commands'):
            sudo = login['details']['sudo_commands']
            if sudo:
                output.append("")
                output.append("SUDO COMMANDS:")
                header = f"{'User':<20} {'Command':<85}"
                output.append(header)
                output.append("-" * 110)
                for cmd in sudo[:10]:
                    user = cmd.get('user', 'Unknown')[:19]
                    command = cmd.get('command', '-')[:84]
                    row = f"{user:<20} {command:<85}"
                    output.append(row)
                if len(sudo) > 10:
                    output.append(f"\n... and {len(sudo) - 10} more sudo commands")
                output.append("")
    
    # Print syslog events if any
    if 'syslog_events' in data:
        sys_events = data['syslog_events']
        output.append("-" * 110)
        output.append("SYSTEM LOG EVENTS SUMMARY")
        output.append("-" * 110)
        output.append(f"Service Starts: {sys_events.get('service_starts', 0)}")
        output.append(f"Service Stops: {sys_events.get('service_stops', 0)}")
        output.append(f"Errors: {sys_events.get('errors', 0)}")
        output.append(f"Network Events: {sys_events.get('network_events', 0)}")
        output.append(f"Unique IPs: {sys_events.get('unique_ips', 0)}")
        output.append("")
        
        if sys_events.get('top_ips'):
            output.append("TOP IPs IN NETWORK EVENTS:")
            for ip in sys_events['top_ips'][:10]:
                output.append(f"  - {ip}")
            output.append("")
        
        if sys_events.get('sample_errors'):
            output.append("SAMPLE ERRORS:")
            for i, error in enumerate(sys_events['sample_errors'][:5], 1):
                output.append(f"  {i}. {error[:100]}...")
            output.append("")
    
    output.append("=" * 110)
    output.append("TIP: Use --output json for complete details including all log entries")
    output.append("=" * 110)
    
    return '\n'.join(output)


def _fmt_epoch(value):
    """Epoch seconds -> 'YYYY-MM-DD HH:MM:SS' (UTC); '-' when missing."""
    import datetime
    if not value:
        return '-'
    try:
        return datetime.datetime.fromtimestamp(int(value), datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')
    except (ValueError, OverflowError, OSError):
        return '-'


def _fmt_size(size_bytes):
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes / (1024 * 1024):.2f} MB"


def _section(title):
    return ["-" * 110, title, "-" * 110]


def _format_disk_command_history(data):
    sys_data = data.get('system_intelligence') or {}
    history = sys_data.get('command_history')
    if not history:
        return []
    analysis = sys_data.get('command_analysis', {})
    suspicious = analysis.get('suspicious_commands', [])
    out = _section(f"COMMAND HISTORY ANALYSIS")
    out.append(f"Users with history: {len(history)}   Total commands: {analysis.get('total_commands', 0)}")
    for user, info in history.items():
        files = ', '.join(f"{f['filename']} ({f['command_count']})" for f in info['files'])
        out.append(f"  {user}: {info['total_commands']} commands  [{files}]")
    out.append("")

    out.append(f"SUSPICIOUS COMMANDS ({len(suspicious)} unique)")
    if not suspicious:
        out.append("  No suspicious commands found in the history files.")
    for item in suspicious:
        out.append(f"  [{item['severity'].upper()}] {item['command']}")
        out.append(f"      Reason: {item['reason']}")
        out.append(f"      Users : {', '.join(str(u) for u in item['users'])}   Occurrences: {item['records']}")
    out.append("")

    return out


_STAGE_STATUS_LABELS = {
    'ok': '[OK]',
    'partial': '[PARTIAL]',
    'failed': '[FAILED]',
    'not_run': '[NOT RUN]',
    'skipped': '[SKIPPED]',
}


def _format_analysis_status(data):
    """Section that tells which parts of the disk analysis are complete, partial or failed.

    Printed before the findings on purpose: an empty finding list is only meaningful
    when the part of the analysis that produces it ran completely.
    """
    info = data.get('analysis_status')
    if not info:
        return []
    overall = info.get('overall', 'complete')
    if overall == 'complete':
        verdict = "COMPLETE"
    elif data.get('status') == 'error':
        verdict = "FAILED - nothing was analysed"
    else:
        verdict = "INCOMPLETE - read the problems below"
    title = "ANALYSIS COMPLETENESS: " + verdict
    out = _section(title)
    for stage in info.get('stages', []):
        label = _STAGE_STATUS_LABELS.get(stage['status'], f"[{stage['status'].upper()}]")
        out.append(f"  {label:<10} {stage['name']}")
        if stage.get('reason'):
            out.append(f"             - {stage['reason']}")
        for problem in stage.get('problems', []):
            count = f" ({problem['count']}x)" if problem.get('count', 1) > 1 else ""
            out.append(f"             - {problem['message']}{count}")
            if problem.get('examples'):
                out.append(f"                 e.g. {'; '.join(problem['examples'])}")
    out.append("")
    return out


NOT_FOUND = "Information not found"
MAX_YARA_PATHS = 10  # paths listed per rule in the table


def _format_disk_yara(data):
    yara = data.get('yara_detection')
    if not yara:
        return []
    out = _section("YARA SCAN")
    out.append(f"Files scanned: {yara.get('total_files_scanned', 0)}   "
               f"Files with matches: {yara.get('files_with_matches', 0)}")
    out.append("")
    # Group by rule (finding type): one block per rule with the files it matched
    by_rule = {}
    for det in yara.get('detections', []):
        for rule in det['rules']:
            entry = by_rule.setdefault(rule['rule'], {'rule': rule, 'files': []})
            entry['files'].append(det['file'])
    if not by_rule:
        out.append("  No matches.")
        out.append("")
    order = {'critical': 3, 'high': 2, 'medium': 1, 'low': 0}
    for name, entry in sorted(by_rule.items(),
                              key=lambda kv: (-order.get(kv[1]['rule']['severity'], 0), kv[0])):
        rule = entry['rule']
        desc = f" - {rule['description']}" if rule['description'] else ""
        src = f"  [rules: {rule['source']}]" if rule.get('source') else ""
        out.append(f"[{rule['severity'].upper()}] {name}{desc} ({len(entry['files'])} file(s)){src}")
        shown = sorted(entry['files'])[:MAX_YARA_PATHS]
        for path in shown:
            out.append(f"    {path}")
        if len(entry['files']) > len(shown):
            out.append(f"    ... and {len(entry['files']) - len(shown)} more files (use --output json for the full list)")
        out.append("")
    return out


def format_table(data):
    """Format data as ASCII table.
    
    Args:
        data: Dictionary containing analysis results
        
    Returns:
        str: ASCII table formatted string
    """
    output = []
    
    # Check if it's memory dump analysis
    if data.get('analysis_type') == 'memory_dump':
        return format_memory_table(data)
    
    # Check if it's event log analysis
    if data.get('analysis_type') == 'event_log':
        return format_eventlog_table(data)
    
    # Check if it's text log analysis
    if data.get('analysis_type') == 'text_log':
        return format_textlog_table(data)
    
    # Print summary section
    output.append("=" * 110)
    output.append("FORENSIC ANALYSIS SUMMARY")
    output.append("=" * 110)
    output.append(f"Analysis Type: {data.get('analysis_type', 'N/A')}")
    output.append(f"Input File: {data.get('input_file', 'N/A')}")
    output.append(f"Status: {data.get('status', 'N/A')}")
    if data.get('status') == 'error':
        # Nothing was analysed: no size, counts or completeness overview, only the reason
        error = data.get('error') or next((r.get('error') for r in data.get('results', []) if isinstance(r, dict)), None)
        output.append("")
        output.append("ANALYSIS FAILED")
        output.append("-" * 110)
        output.append(f"Error: {error or 'Unknown error'}")
        output.append("")
        output.append("=" * 110)
        return '\n'.join(output)
    output.append(f"Total Size: {data.get('total_size', '0 bytes')}")
    output.append(f"Files: {data.get('files_scanned', 0)}")
    output.append(f"Directories: {data.get('directories_scanned', 0)}")
    output.append("")

    output.extend(_format_analysis_status(data))
    
    # Print system intelligence if available
    if 'system_intelligence' in data:
        sys_info = data['system_intelligence']
        output.append("-" * 110)
        output.append("SYSTEM INTELLIGENCE")
        output.append("-" * 110)
        output.append(f"OS Type: {sys_info.get('os_type', 'Unknown').upper()}")
        
        os_details = sys_info.get('os_info') or {}
        output.append(f"Hostname: {sys_info.get('hostname') or NOT_FOUND}")
        output.append(f"OS Name: {os_details.get('name') or NOT_FOUND}")
        output.append(f"OS Version: {os_details.get('version') or NOT_FOUND}")

        if sys_info.get('user_profiles'):
            users = sys_info['user_profiles']
            output.append(f"User Profiles: {len(users)} found")
            for user in users:
                output.append(f"  - {user}")
        else:
            output.append("User Profiles: None detected")
        
        output.append("")
    
    output.extend(_format_disk_command_history(data))
    output.extend(_format_disk_yara(data))

    output.append("=" * 110)
    
    return '\n'.join(output)


def format_output(data, format_type='json'):
    """Format data according to specified format.
    
    Args:
        data: Dictionary to format
        format_type: Output format ('json', 'csv', 'table')
        
    Returns:
        str: Formatted output string
    """
    formatters = {
        'json': format_json,
        'csv': format_csv,
        'table': format_table
    }
    
    formatter = formatters.get(format_type, format_json)
    return formatter(data)