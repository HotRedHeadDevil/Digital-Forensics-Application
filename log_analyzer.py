# log_analyzer.py - Log file analysis module for login attempts, network connections, and user activity

import logging
import re
import os
from datetime import datetime, timedelta, timezone
from collections import defaultdict, OrderedDict

from analysis_status import (AnalysisStatus, report_start, report_partial, report_failed,
                             report_not_run)

logger = logging.getLogger(__name__)

# One address (group 1 of a pattern that uses it): IPv4, or IPv6 (contains a colon)
_IP = r'(\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:.]+)'



# Brute force detection: failed attempts from one source within a time window
BRUTE_FORCE_WINDOW_MINUTES = 10
BRUTE_FORCE_WARNING = 3    # attempts within the window -> warning
BRUTE_FORCE_CRITICAL = 5   # attempts within the window -> critical

_ISO_TIME = re.compile(r'(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?')
_SYSLOG_TIME = re.compile(r'^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d:\d\d:\d\d)')
_MONTHS = {m: i for i, m in enumerate(
    ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'], 1)}


def _parse_iso_time(value):
    """ISO time ("2026-11-07 22:26:04.373325+00:00", "...T...Z") as naive UTC, or None."""
    m = _ISO_TIME.search(value or '')
    if not m:
        return None
    day, clock, frac, tz = m.groups()
    try:
        dt = datetime.fromisoformat(f"{day}T{clock}" + ((frac or '')[:7] if frac else ''))
    except ValueError:
        return None
    if tz and tz != 'Z':
        sign = 1 if tz[0] == '+' else -1
        digits = tz[1:].replace(':', '')
        dt -= sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
    return dt


def _line_time(line, state):
    """(raw text, ISO string) of the time at the start of a log line, or (None, None).

    The classic syslog format has no year: a placeholder year is used, which is
    raised by one when the month wraps around (December -> January). Only
    differences between times matter for the detection, so the year is not shown.
    """
    m = _SYSLOG_TIME.match(line)
    if m:
        mon, day, clock = m.groups()
        try:
            h, mi, sec = (int(x) for x in clock.split(':'))
            dt = datetime(state['year'], _MONTHS[mon], int(day), h, mi, sec)
            if state.get('prev') and dt < state['prev'] - timedelta(days=180):
                state['year'] += 1
                dt = dt.replace(year=state['year'])
        except (KeyError, ValueError):
            return None, None
        state['prev'] = dt
        return m.group(0), dt.isoformat()
    dt = _parse_iso_time(line[:40])
    if dt:
        return line[:19], dt.isoformat()
    return None, None


def _event_time(event):
    return _parse_iso_time(event.get('time') or '') or _parse_iso_time(event.get('timestamp') or '')


def _assess_attempts(events, warning=None, critical=None):
    """Densest burst of failed attempts: window of BRUTE_FORCE_WINDOW_MINUTES.

    Returns dict(level, count, first, last, users, timed) or None when below the
    warning threshold. Attempts without a readable time cannot be placed in a window;
    they are counted together (timed = False) so they are not silently ignored.
    """
    warning = BRUTE_FORCE_WARNING if warning is None else warning
    critical = BRUTE_FORCE_CRITICAL if critical is None else critical
    window = timedelta(minutes=BRUTE_FORCE_WINDOW_MINUTES)
    timed = sorted(((t, e) for e in events if (t := _event_time(e)) is not None),
                   key=lambda x: x[0])
    untimed = [e for e in events if _event_time(e) is None]

    best = None   # (count, events, timed)
    j = 0
    for i in range(len(timed)):
        while timed[i][0] - timed[j][0] > window:
            j += 1
        n = i - j + 1
        if best is None or n > best[0]:
            best = (n, [e for _, e in timed[j:i + 1]], True)
    if len(untimed) >= (best[0] if best else 0) and untimed:
        best = (len(untimed), untimed, False)
    if not best or best[0] < warning:
        return None

    count, burst, is_timed = best
    stamps = [e.get('timestamp', 'unknown') for e in burst]
    return {
        'level': 'critical' if count >= critical else 'warning',
        'count': count,
        'first': stamps[0], 'last': stamps[-1],
        'users': sorted(set(e.get('user', 'unknown') for e in burst)),
        'sources': sorted(set(e.get('ip_address') or 'local' for e in burst)),
        'timed': is_timed,
    }


def _attempt_alert(assessment, source_text, source_key):
    """Alert dict for a burst of failed attempts."""
    critical = assessment['level'] == 'critical'
    where = (f"within {BRUTE_FORCE_WINDOW_MINUTES} minutes" if assessment['timed']
             else "(time not available)")
    details = {
        'source': source_key,
        'targeted_users': assessment['users'],
        'attempt_count': assessment['count'],
        'time_window_minutes': BRUTE_FORCE_WINDOW_MINUTES if assessment['timed'] else None,
        'first_attempt': assessment['first'],
        'last_attempt': assessment['last'],
    }
    return {
        'type': 'brute_force_attempt' if critical else 'suspicious_login_attempts',
        'severity': 'critical' if critical else 'warning',
        'message': (f"{'Brute force attack detected' if critical else 'Suspicious login attempts'}: "
                    f"{assessment['count']} failed attempts {where} from {source_text}"),
        'details': details,
    }


EVENTLOG_STAGES = OrderedDict([
    ('file', 'Event log file'),
    ('records', 'Event records'),
    ('analysis', 'Event analysis'),
])

TEXTLOG_STAGES = OrderedDict([
    ('file', 'Log file'),
    ('lines', 'Log lines'),
    ('analysis', 'Log analysis'),
])

EVTX_MAGIC = b'ElfFile\x00'
_NS = '{http://schemas.microsoft.com/win/2004/08/events/event}'


_LOG_TYPE_SAMPLE = 2000   # lines (text log) or records (EVTX) inspected to recognise the log type

# Text log type from content: lines that belong to authentication (sshd, sudo, PAM) ...
_AUTH_LINE = re.compile(r'sshd\[\d+\]|\bsudo:|pam_unix|Failed password|Accepted (?:publickey|password)'
                        r'|session (?:opened|closed) for user')
# ... and lines in the syslog format (classic "Nov 20 10:00:01 host" or ISO timestamp)
_SYSLOG_LINE = re.compile(r'^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\s+\S+')


# Failed logons often carry no account name (e.g. wrong PIN at the lock screen)
UNKNOWN_ACCOUNT = 'unknown account (no name recorded by Windows)'

REPEATED_MIN_DAYS = 2      # failed attempts from one source on this many different days -> notice

_LOGON_TYPES = {
    '0': 'System', '2': 'Interactive', '3': 'Network', '4': 'Batch', '5': 'Service',
    '7': 'Unlock', '8': 'NetworkCleartext', '9': 'NewCredentials',
    '10': 'RemoteInteractive (RDP)', '11': 'CachedInteractive',
}

# Built-in accounts Windows creates for its own sessions and services
_SYSTEM_SIDS = ('S-1-5-18', 'S-1-5-19', 'S-1-5-20', 'S-1-5-7')    # SYSTEM, LOCAL/NETWORK SERVICE, ANONYMOUS LOGON
_SYSTEM_SID_PREFIXES = ('S-1-5-90-', 'S-1-5-96-')                  # DWM-n, UMFD-n
_SYSTEM_NAME = re.compile(r'^(?:DWM-\d+|UMFD-\d+)$', re.IGNORECASE)


def _is_system_account(name, domain, sid):
    """True for built-in system/service accounts (SYSTEM, LOCAL SERVICE, DWM-n, UMFD-n, machine$)."""
    if sid in _SYSTEM_SIDS or (sid or '').startswith(_SYSTEM_SID_PREFIXES):
        return True
    if _SYSTEM_NAME.match(name or '') or (name or '').endswith('$'):
        return True
    return (name or '') in ('SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE', 'ANONYMOUS LOGON')


def _repeated_attempts_alert(events, source_text, source_key):
    """Info alert when one source fails to log in on several different days.

    Complements the time-window rule: attempts spread over days never form a burst,
    but a source that keeps coming back is worth a look.
    """
    timed = sorted(((t, e) for e in events if (t := _event_time(e)) is not None),
                   key=lambda x: x[0])
    if len(timed) < BRUTE_FORCE_WARNING:
        return None
    days = {t.date() for t, _ in timed}
    if len(days) < REPEATED_MIN_DAYS:
        return None
    first, last = timed[0][1], timed[-1][1]
    return {
        'type': 'repeated_failed_logins',
        'severity': 'info',
        'message': (f"Repeated failed logins from {source_text}: {len(timed)} attempts "
                    f"on {len(days)} different days"),
        'details': {
            'source': source_key,
            'targeted_users': sorted(set(e.get('user', 'unknown') for _, e in timed)),
            'attempt_count': len(timed),
            'days': len(days),
            'first_attempt': first.get('timestamp', 'unknown'),
            'last_attempt': last.get('timestamp', 'unknown'),
        },
    }


PRIVILEGED_FAILED_CRITICAL = 3   # failed attempts on a privileged account (any source) -> critical
_PRIVILEGED_NAMES = ('administrator', 'admin', 'root')


def _is_privileged(user):
    return any(name in (user or '').lower() for name in _PRIVILEGED_NAMES)


def _privileged_attempt_alerts(failed_by_user, skip_users=()):
    """Critical alerts for failed attempts on privileged accounts.

    Attempts are counted per account across all sources within the time window, so
    an attacker who changes IP address between attempts is still caught.
    Returns (alerts, users that were reported).
    """
    alerts, reported = [], set()
    for user, events in failed_by_user.items():
        if user in skip_users or not _is_privileged(user):
            continue
        assessment = _assess_attempts(events, warning=PRIVILEGED_FAILED_CRITICAL)
        if not assessment:
            continue
        reported.add(user)
        timed = assessment['timed']
        alerts.append({
            'type': 'privileged_account_attempts',
            'severity': 'critical',
            'message': (f"Failed login attempts on privileged account '{user}': "
                        f"{assessment['count']} attempts "
                        f"{'within %d minutes' % BRUTE_FORCE_WINDOW_MINUTES if timed else '(time not available)'}"
                        f" from {len(assessment['sources'])} source(s)"),
            'details': {
                'source': ', '.join(assessment['sources']),
                'user': user,
                'attempt_count': assessment['count'],
                'time_window_minutes': BRUTE_FORCE_WINDOW_MINUTES if timed else None,
                'first_attempt': assessment['first'],
                'last_attempt': assessment['last'],
            },
        })
    return alerts, reported


def _evtx_channel(log, ET):
    """Channel (Security, System, ...) of the first readable record, or None."""
    seen = 0
    for chunk in log.chunks():
        try:
            for record in chunk.records():
                seen += 1
                try:
                    channel = ET.fromstring(record.xml()).find(f'.//{_NS}Channel')
                except Exception:
                    channel = None
                if channel is not None and channel.text:
                    return channel.text.strip()
                if seen >= _LOG_TYPE_SAMPLE:
                    return None
        except Exception:
            continue
    return None


def _detect_text_log_type(filepath):
    """Recognise a text log from its lines: 'authentication', 'system' or 'unknown'."""
    auth = syslog = lines = 0
    try:
        with open(filepath, 'r', errors='replace') as f:
            for raw in f:
                line = raw.strip()
                if not line:
                    continue
                lines += 1
                if _AUTH_LINE.search(line):
                    auth += 1
                if _SYSLOG_LINE.match(line):
                    syslog += 1
                if lines >= _LOG_TYPE_SAMPLE:
                    break
    except OSError:
        return 'unknown'
    if lines == 0 or syslog < lines * 0.5:
        return 'unknown'        # most lines are not in the syslog format
    if auth >= max(1, syslog * 0.3):
        return 'authentication'
    return 'system'


def _fail_file(status, result, message, stages_after):
    """The file cannot be analysed at all: the later stages could not start."""
    report_failed(status, 'file', message)
    for key in stages_after:
        report_not_run(status, key, "The file could not be read")
    result['error'] = message
    result['analysis_status'] = status.to_dict()
    return result


def parse_single_event_log(filepath):
    """Parse a standalone Windows Event Log file (.evtx).

    Every stage reports into an AnalysisStatus (result['analysis_status']), so records that
    were skipped or a damaged part of the file are visible in the output instead of
    only in the log.

    Args:
        filepath: Path to the .evtx file

    Returns:
        dict: Parsed event log data with statistics
    """
    status = AnalysisStatus(EVENTLOG_STAGES)
    result = {
        'log_type': 'unknown',
        'file_size_mb': 0,
        'total_events': 0,
        'events_parsed': 0
    }
    later = ['records', 'analysis']

    report_start(status, 'file')
    if not os.path.isfile(filepath):
        message = "A directory was given, not a file" if os.path.isdir(filepath) else f"File not found: {filepath}"
        return _fail_file(status, result, message, later)

    file_size_bytes = os.path.getsize(filepath)
    result['file_size_mb'] = round(file_size_bytes / (1024 * 1024), 2)
    if file_size_bytes == 0:
        return _fail_file(status, result, "The file is empty", later)

    try:
        with open(filepath, 'rb') as f:
            head = f.read(len(EVTX_MAGIC))
    except OSError as e:
        return _fail_file(status, result, f"The file cannot be read: {e}", later)
    if head != EVTX_MAGIC:
        return _fail_file(status, result,
                          "Not a Windows event log: the EVTX file header is missing", later)

    # Determine log type from filename
    filename = os.path.basename(filepath).lower()
    if 'security' in filename:
        result['log_type'] = 'Security'

    try:
        import Evtx.Evtx as evtx
        import xml.etree.ElementTree as ET
    except ImportError:
        logger.error("python-evtx library not installed. Install with: pip install python-evtx")
        return _fail_file(status, result,
                          "python-evtx is not installed (pip install python-evtx)", later)

    login_events = {
        'successful_logins': [],
        'failed_logins': [],
        'logoffs': [],
        'user_frequency': defaultdict(int),
        'ip_frequency': defaultdict(int),
        'logon_types': defaultdict(int),            # successful logins of real accounts, by type
        'system_logons_excluded': 0,                # built-in system/service accounts (not listed)
        'system_logoffs_excluded': 0,
        'system_accounts_excluded': defaultdict(int)
    }
    log_type = result['log_type']

    try:
        with evtx.Evtx(filepath) as log:
            report_start(status, 'records')
            channel = _evtx_channel(log, ET)
            if channel:
                if channel != log_type:
                    result['log_type_source'] = 'content'
                log_type = result['log_type'] = channel
            file_header = log.get_file_header()
            # python-evtx accepts only format 3.1; Windows 10/11 write 3.2
            header_ok = (file_header.check_magic()
                         and file_header.major_version() == 0x3
                         and file_header.minor_version() in (0x1, 0x2)
                         and file_header.header_chunk_size() == 0x1000
                         and file_header.checksum() == file_header.calculate_checksum())
            if not header_ok:
                report_partial(status, 'file',
                               "The file header failed its integrity check: the log may be damaged")

            chunks_read = 0
            for chunk_index, chunk in enumerate(log.chunks()):
                chunks_read += 1
                try:
                    expected = chunk.log_last_record_number() - chunk.log_first_record_number() + 1
                    chunk_ok = chunk.verify()
                    read_in_chunk = 0
                    for record in chunk.records():
                        read_in_chunk += 1
                        result['total_events'] += 1
                        try:
                            root = ET.fromstring(record.xml())
                            event_id_elem = root.find(f'.//{_NS}EventID')
                            if event_id_elem is None:
                                report_partial(status, 'records',
                                               "Records without an EventID were skipped",
                                               example=f"record {record.record_num()}")
                                continue
                            event_id = int(event_id_elem.text)
                            result['events_parsed'] += 1
                            if log_type == 'Security':
                                _collect_security_event(root, event_id, login_events)
                        except Exception as e:
                            logger.debug(f"Error parsing event record: {e}")
                            report_partial(status, 'records',
                                           "Records that could not be parsed were skipped",
                                           example=f"record {_record_number(record)}: {str(e)[:60]}")
                    if read_in_chunk < expected:
                        report_partial(status, 'records',
                                       "A chunk holds fewer readable records than its header "
                                       "declares (damaged records)",
                                       example=f"chunk {chunk_index}: {read_in_chunk} of {expected}",
                                       count=expected - read_in_chunk)
                    elif not chunk_ok:
                        report_partial(status, 'records',
                                       "A chunk failed its integrity check (checksum): "
                                       "its records may be damaged",
                                       example=f"chunk {chunk_index}")
                except Exception as e:
                    logger.debug(f"Error reading chunk {chunk_index}: {e}")
                    report_partial(status, 'records',
                                   "A chunk could not be read and was skipped",
                                   example=f"chunk {chunk_index}: {str(e)[:60]}")
            declared_chunks = file_header.chunk_count()
            if chunks_read < declared_chunks:
                report_partial(status, 'records',
                               "The file is shorter than its header declares (truncated copy?): "
                               "the missing chunks were not analysed",
                               example=f"{chunks_read} of {declared_chunks} chunks present",
                               count=declared_chunks - chunks_read)
    except Exception as e:
        logger.error(f"Error parsing event log {filepath}: {e}")
        report_failed(status, 'records', f"The log could not be read: {e}")
        report_not_run(status, 'analysis', "No records were read")
        result['error'] = f"Could not read the file as an EVTX log: {e}"
        result['analysis_status'] = status.to_dict()
        return result

    if result['total_events'] == 0:
        report_partial(status, 'records', "The log contains no records (empty or cleared log)")

    report_start(status, 'analysis')
    if log_type == 'Security':
        result['login_events'] = login_events
        result['security_alerts'] = _detect_security_threats(login_events)
    else:
        # Only the Security log is analysed so far; other logs are read and counted
        what = (f"This is the '{log_type}' log" if log_type != 'unknown'
                else "The log type was not recognised from the records or the file name")
        report_not_run(status, 'analysis',
                       f"Only the Security log is analysed ({what}): events were only counted")

    logger.info(f"Parsed {result['events_parsed']} out of {result['total_events']} events from {filepath}")
    result['analysis_status'] = status.to_dict()
    return result


def _record_number(record):
    try:
        return record.record_num()
    except Exception:
        return '?'


def _collect_security_event(root, event_id, login_events):
    """Sort one Security event (logon, failed logon, logoff) into login_events.

    Successful logons and logoffs of built-in system/service accounts are only counted
    (they are created by Windows itself, thousands of them in a full log); failed logons
    are always kept because they are evidence.
    """
    if event_id not in (4624, 4625, 4634, 4647):
        return
    event_data = _parse_login_event_xml(root, event_id)
    if not event_data:
        return
    system_account = event_data.pop('system_account', None)
    if system_account and event_id != 4625:
        if event_id == 4624:
            login_events['system_logons_excluded'] += 1
        else:
            login_events['system_logoffs_excluded'] += 1
        login_events['system_accounts_excluded'][system_account] += 1
        return
    if event_id in (4624, 4625):
        key = 'successful_logins' if event_id == 4624 else 'failed_logins'
        login_events[key].append(event_data)
        if event_id == 4624:
            ltype = event_data.get('logon_type', '')
            login_events['logon_types'][_LOGON_TYPES.get(ltype, f"Type {ltype}" if ltype else 'Unknown')] += 1
        if event_data.get('user'):
            login_events['user_frequency'][event_data['user']] += 1
        if event_data.get('ip_address') and event_data['ip_address'] not in ['-', '127.0.0.1', '::1']:
            login_events['ip_frequency'][event_data['ip_address']] += 1
    else:   # 4634, 4647: logoff
        login_events['logoffs'].append(event_data)


def _parse_login_event_xml(root, event_id):
    """Parse login event from XML root element.
    
    Args:
        root: XML ElementTree root element
        event_id: Event ID number
        
    Returns:
        dict: Parsed event data or None
    """
    # Errors are not caught here: the caller counts the record as unparsed and reports it
    # Extract timestamp
    timestamp_elem = root.find('.//{http://schemas.microsoft.com/win/2004/08/events/event}TimeCreated')
    timestamp = timestamp_elem.get('SystemTime') if timestamp_elem is not None else 'unknown'
    
    # Extract event data fields
    event_data = {}
    for data_elem in root.findall('.//{http://schemas.microsoft.com/win/2004/08/events/event}Data'):
        name = data_elem.get('Name')
        value = data_elem.text if data_elem.text else ''
        event_data[name] = value
    
    # Build result based on event type
    result = {
        'timestamp': timestamp,
        'event_id': event_id
    }
    
    # Extract user information
    target_user = event_data.get('TargetUserName', '')
    target_domain = event_data.get('TargetDomainName', '')
    if event_id != 4625 and target_user and _is_system_account(
            target_user, target_domain, event_data.get('TargetUserSid', '')):
        # Built-in account: the caller only counts it
        result['user'] = target_user
        result['system_account'] = f"{target_domain}\\{target_user}" if target_domain else target_user
        return result
    if target_user and target_user not in ['-', 'SYSTEM', 'ANONYMOUS LOGON']:
        if target_domain and target_domain not in ['-', 'NT AUTHORITY']:
            result['user'] = f"{target_domain}\\{target_user}"
        else:
            result['user'] = target_user
    
    # Extract IP address
    ip_address = event_data.get('IpAddress', '-')
    if ip_address and ip_address not in ['-', '127.0.0.1', '::1', '']:
        result['ip_address'] = ip_address
    
    # Add logon type for successful logins
    if event_id == 4624:
        logon_type = event_data.get('LogonType', '')
        if logon_type:
            result['logon_type'] = logon_type
    
    # Add failure reason for failed logins
    elif event_id == 4625:
        failure_reason = event_data.get('FailureReason', '')
        status = event_data.get('Status', '')
        if failure_reason and not failure_reason.startswith('%%'):
            result['failure_reason'] = failure_reason
        elif status:
            result['failure_reason'] = f"Status: {status}"
        sub_status = event_data.get('SubStatus', '')
        if sub_status and sub_status.lower() not in ('0x0', '0x00000000'):
            result['sub_status'] = sub_status
    
    # A failed logon is evidence even when Windows did not record the account name
    # (TargetUserName is "-"), so keep it instead of dropping it
    if event_id == 4625 and not result.get('user'):
        result['user'] = UNKNOWN_ACCOUNT
    if event_id == 4625 and event_data.get('LogonType'):
        result['logon_type'] = event_data['LogonType']

    return result if result.get('user') else None


def _note_unparsed(status, what, line):
    """A line that looked like a security event but did not match the expected format."""
    report_partial(status, 'lines', f"Lines that look like {what} but could not be parsed",
                   example=line[:110])


def parse_standalone_log(filepath):
    """Parse a standalone Linux/Unix text log file.

    Every stage reports into an AnalysisStatus (result['analysis_status']), so lines that
    could not be understood and logs that were only counted are visible in the output.

    Args:
        filepath: Path to the log file (auth.log, syslog, secure, etc.)

    Returns:
        dict: Parsed log data with statistics
    """
    status = AnalysisStatus(TEXTLOG_STAGES)
    result = {
        'log_type': 'unknown',
        'file_size_mb': 0,
        'total_lines': 0,
        'lines_parsed': 0
    }
    later = ['lines', 'analysis']

    report_start(status, 'file')
    if not os.path.isfile(filepath):
        message = "A directory was given, not a file" if os.path.isdir(filepath) else f"File not found: {filepath}"
        return _fail_file(status, result, message, later)

    file_size_bytes = os.path.getsize(filepath)
    result['file_size_mb'] = round(file_size_bytes / (1024 * 1024), 2)
    if file_size_bytes == 0:
        return _fail_file(status, result, "The file is empty", later)

    # A binary file (compressed rotated log, EVTX, disk image, ...) is not a text log
    try:
        with open(filepath, 'rb') as f:
            head = f.read(4096)
    except OSError as e:
        return _fail_file(status, result, f"The file cannot be read: {e}", later)
    if head[:2] == b'\x1f\x8b':
        return _fail_file(status, result,
                          "The file is gzip-compressed: decompress it first (gunzip)", later)
    if b'\x00' in head:
        return _fail_file(status, result,
                          "The file is binary, not a text log", later)

    # Determine log type from filename
    filename = os.path.basename(filepath).lower()
    if 'auth' in filename or 'secure' in filename:
        result['log_type'] = 'authentication'
    elif 'syslog' in filename or 'messages' in filename:
        result['log_type'] = 'system'
    elif 'kern' in filename:
        result['log_type'] = 'kernel'
    elif 'access' in filename:
        result['log_type'] = 'access'

    if result['log_type'] == 'unknown':
        detected = _detect_text_log_type(filepath)
        if detected != 'unknown':
            result['log_type'] = detected
            result['log_type_source'] = 'content'

    report_start(status, 'lines')
    try:
        login_events = {
            'successful_logins': [],
            'failed_logins': [],
            'ssh_connections': [],
            'sudo_commands': [],
            'user_frequency': defaultdict(int),
            'ip_frequency': defaultdict(int)
        }

        syslog_events = {
            'service_starts': [],
            'service_stops': [],
            'errors': [],
            'network_events': [],
            'ip_addresses': set()
        }

        # sshd writes "Invalid user X" once per connection and then a "Failed password for
        # invalid user X" line for every attempt. Connections that have the latter are
        # counted from those lines only, so each attempt is counted exactly once.
        invalid_pw_pids = set()
        if result['log_type'] == 'authentication':
            with open(filepath, 'r', errors='replace') as f:
                for raw in f:
                    m = re.search(r'sshd\[(\d+)\]:\s+Failed password for invalid user', raw)
                    if m:
                        invalid_pw_pids.add(m.group(1))

        time_state = {'year': 2000, 'prev': None}
        with open(filepath, 'r', errors='replace') as f:
            for line in f:
                result['total_lines'] += 1
                if '\ufffd' in line:
                    report_partial(status, 'lines',
                                   "Lines with characters that are not valid text "
                                   "(replaced while reading)", example=line.strip()[:110])
                line = line.strip()

                if not line:
                    continue

                result['lines_parsed'] += 1
                line_raw, line_iso = _line_time(line, time_state)

                # Parse authentication logs
                if result['log_type'] == 'authentication':
                    # SSH successful login
                    if 'Accepted' in line and ('publickey' in line or 'password' in line):
                        match = re.search(r'Accepted (?:publickey|password) for (\S+) from ' + _IP, line)
                        if match:
                            user, ip = match.groups()
                            login_events['successful_logins'].append({
                                'user': user,
                                'ip_address': ip,
                                'method': 'publickey' if 'publickey' in line else 'password',
                                'service': 'ssh',
                                'log_line': line
                            })
                            login_events['user_frequency'][user] += 1
                            login_events['ip_frequency'][ip] += 1
                        else:
                            _note_unparsed(status, "a successful login", line)

                    # SSH failed login
                    elif 'Failed password' in line or 'Invalid user' in line:
                        # Failed password for user
                        match = re.search(r'Failed password for (?:invalid user )?(\S+) from ' + _IP, line)
                        if match:
                            user, ip = match.groups()
                            login_events['failed_logins'].append({
                                'user': user,
                                'ip_address': ip,
                                'reason': 'failed_password',
                                'timestamp': line_raw or 'unknown',
                                'time': line_iso,
                                'invalid_user': 'for invalid user' in line,
                                'service': 'ssh',
                                'log_line': line
                            })
                            login_events['user_frequency'][user] += 1
                            login_events['ip_frequency'][ip] += 1
                        # Invalid user
                        elif 'Invalid user' in line:
                            match = re.search(r'sshd\[(\d+)\]:\s+Invalid user (\S+) from ' + _IP, line)
                            if match and match.group(1) in invalid_pw_pids:
                                pass   # its attempts are counted from the "Failed password" lines
                            elif match:
                                _, user, ip = match.groups()
                                login_events['failed_logins'].append({
                                    'user': user,
                                    'ip_address': ip,
                                    'reason': 'invalid_user',
                                    'timestamp': line_raw or 'unknown',
                                    'time': line_iso,
                                    'invalid_user': True,
                                    'service': 'ssh',
                                    'log_line': line
                                })
                                login_events['user_frequency'][user] += 1
                                login_events['ip_frequency'][ip] += 1
                            else:
                                _note_unparsed(status, "a failed login", line)
                        else:
                            _note_unparsed(status, "a failed login", line)

                    # SSH connections
                    elif 'Connection from' in line or 'Received disconnect' in line:
                        match = re.search(r'(?:Connection|disconnect) from ' + _IP, line)
                        if match:
                            ip = match.group(1)
                            login_events['ssh_connections'].append({
                                'ip_address': ip,
                                'log_line': line
                            })

                    # Sudo commands
                    elif 'sudo:' in line and 'COMMAND=' in line:
                        match = re.search(r'sudo:\s+(\S+)\s+:.*COMMAND=(.+)', line)
                        if match:
                            user, command = match.groups()
                            login_events['sudo_commands'].append({
                                'user': user,
                                'command': command.strip(),
                                'log_line': line
                            })
                        else:
                            _note_unparsed(status, "a sudo command", line)

                # Parse syslog/messages
                elif result['log_type'] == 'system':
                    # Service started
                    if 'started' in line.lower() or 'starting' in line.lower():
                        syslog_events['service_starts'].append(line)

                    # Service stopped
                    elif 'stopped' in line.lower() or 'stopping' in line.lower():
                        syslog_events['service_stops'].append(line)

                    # Errors
                    elif 'error' in line.lower() or 'fail' in line.lower():
                        syslog_events['errors'].append(line)

                    # Extract IP addresses
                    ip_matches = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', line)
                    for ip in ip_matches:
                        # Filter out invalid IPs
                        parts = ip.split('.')
                        if all(0 <= int(p) <= 255 for p in parts):
                            if ip not in ['0.0.0.0', '127.0.0.1', '255.255.255.255']:
                                syslog_events['ip_addresses'].add(ip)
                                syslog_events['network_events'].append({
                                    'ip': ip,
                                    'log_line': line
                                })
    except Exception as e:
        logger.error(f"Error parsing log file {filepath}: {e}")
        report_failed(status, 'lines', f"The log could not be read: {e}")
        report_not_run(status, 'analysis', "The lines could not be read")
        result['error'] = f"Could not read the log: {e}"
        result['analysis_status'] = status.to_dict()
        return result

    report_start(status, 'analysis')
    if result['log_type'] == 'authentication':
        result['login_events'] = login_events
        result['security_alerts'] = _detect_security_threats_textlog(login_events)

    elif result['log_type'] == 'system':
        syslog_events['ip_addresses'] = list(syslog_events['ip_addresses'])
        result['syslog_events'] = {
            'service_starts': len(syslog_events['service_starts']),
            'service_stops': len(syslog_events['service_stops']),
            'errors': len(syslog_events['errors']),
            'network_events': len(syslog_events['network_events']),
            'unique_ips': len(syslog_events['ip_addresses']),
            'top_ips': syslog_events['ip_addresses'][:20],
            'sample_errors': syslog_events['errors'][:10]
        }
    elif result['log_type'] == 'unknown':
        report_not_run(status, 'analysis',
                       "Log type not recognised from the file name or the lines (supported: "
                       "authentication logs such as auth.log, secure and system logs such as "
                       "syslog, messages): lines were only counted")
    else:
        report_not_run(status, 'analysis',
                       f"No analysis rules for {result['log_type']} logs: lines were only counted")

    logger.info(f"Parsed {result['lines_parsed']} out of {result['total_lines']} lines from {filepath}")
    result['analysis_status'] = status.to_dict()
    return result


def _detect_security_threats_textlog(login_events):
    """Detect security threats from text log login events.
    
    Args:
        login_events: Dictionary with login event data
        
    Returns:
        dict: Security alerts and warnings
    """
    alerts = {
        'critical': [],
        'warnings': [],
        'info': []
    }
    
    failed_logins = login_events.get('failed_logins', [])
    successful_logins = login_events.get('successful_logins', [])
    
    # Check for failed login attempts
    if failed_logins:
        # First, identify invalid user attempts
        invalid_users = [e for e in failed_logins
                         if e.get('invalid_user') or e.get('reason') == 'invalid_user']
        
        # Group by source IP; every attempt counts once (one failed_logins entry each)
        failed_by_ip = defaultdict(list)
        failed_by_user = defaultdict(list)
        for event in failed_logins:
            failed_by_ip[event.get('ip_address') or 'unknown'].append(event)
            failed_by_user[event.get('user', 'unknown')].append(event)

        # Privileged accounts (root, admin): 3 failed attempts from any IP are critical
        privileged_alerts, privileged_reported = _privileged_attempt_alerts(failed_by_user)
        alerts['critical'].extend(privileged_alerts)

        # Brute force: many failed attempts from one IP within the time window
        # (sources that only target already reported privileged accounts are skipped)
        for ip, events in failed_by_ip.items():
            if set(e.get('user', 'unknown') for e in events).issubset(privileged_reported):
                continue
            assessment = _assess_attempts(events)
            if assessment:
                text = f"IP {ip}" if ip != 'unknown' else "an unknown source"
                alert = _attempt_alert(assessment, text, ip)
                alerts['critical' if alert['severity'] == 'critical' else 'warnings'].append(alert)
            else:
                text = f"IP {ip}" if ip != 'unknown' else "an unknown source"
                repeated = _repeated_attempts_alert(events, text, ip)
                if repeated:
                    alerts['info'].append(repeated)

        # Check for invalid user attempts (reported separately)
        if invalid_users:
            alerts['warnings'].append({
                'type': 'invalid_user_attempts',
                'severity': 'warning',
                'message': f"Attempts to login with invalid usernames ({len(invalid_users)} attempts)",
                'details': {
                    'attempt_count': len(invalid_users),
                    'usernames': list(set(e.get('user', 'unknown') for e in invalid_users))[:10],
                    'source_ips': list(set(e.get('ip_address', '-') for e in invalid_users))
                }
            })
    
    # Check for root logins
    for event in successful_logins:
        if event.get('user') == 'root':
            alerts['warnings'].append({
                'type': 'root_login',
                'severity': 'warning',
                'message': f"Root user login from IP {event.get('ip_address', 'unknown')}",
                'details': {
                    'ip_address': event.get('ip_address', 'unknown'),
                    'method': event.get('method', 'unknown')
                }
            })
    
    # Summary info
    if failed_logins:
        alerts['info'].append({
            'type': 'failed_login_summary',
            'severity': 'info',
            'message': f"Total failed login attempts: {len(failed_logins)}",
            'details': {
                'total_attempts': len(failed_logins),
                'unique_users': len(set(e.get('user', 'unknown') for e in failed_logins)),
                'unique_ips': len(set(e.get('ip_address', '-') for e in failed_logins if e.get('ip_address') != '-'))
            }
        })
    
    return alerts


def _detect_security_threats(login_events):
    """Detect security threats from login events.
    
    Args:
        login_events: Dictionary with login event data
        
    Returns:
        dict: Security alerts and warnings
    """
    alerts = {
        'critical': [],
        'warnings': [],
        'info': []
    }
    
    failed_logins = login_events.get('failed_logins', [])
    successful_logins = login_events.get('successful_logins', [])
    
    # Check for failed login attempts
    if failed_logins:
        # Group by user
        failed_by_user = defaultdict(list)
        for event in failed_logins:
            user = event.get('user', 'unknown')
            failed_by_user[user].append(event)
        
        # Group by source: remote IP, or "local" when the event has no remote address
        # (interactive / local logons carry "-" or localhost)
        failed_by_ip = defaultdict(list)
        for event in failed_logins:
            failed_by_ip[event.get('ip_address') or 'local'].append(event)

        # Privileged accounts: 3 failed attempts from any source are critical
        privileged_alerts, privileged_reported = _privileged_attempt_alerts(failed_by_user)
        alerts['critical'].extend(privileged_alerts)

        # Brute force: many failed attempts from one source within the time window
        # (skip sources whose attempts all target already reported privileged accounts)
        for source, events in failed_by_ip.items():
            users_from_source = set(e.get('user', 'unknown') for e in events)
            if users_from_source.issubset(privileged_reported):
                continue
            assessment = _assess_attempts(events)
            if assessment:
                text = ("the local machine (no remote IP address)" if source == 'local'
                        else f"IP {source}")
                alert = _attempt_alert(assessment, text, source)
                alerts['critical' if alert['severity'] == 'critical' else 'warnings'].append(alert)
            else:
                text = ("the local machine (no remote IP address)" if source == 'local'
                        else f"IP {source}")
                repeated = _repeated_attempts_alert(events, text, source)
                if repeated:
                    alerts['info'].append(repeated)

    
    # Summary info
    if failed_logins:
        alerts['info'].append({
            'type': 'failed_login_summary',
            'severity': 'info',
            'message': f"Total failed login attempts: {len(failed_logins)}",
            'details': {
                'total_attempts': len(failed_logins),
                'unique_users': len(set(e.get('user', 'unknown') for e in failed_logins)),
                'unique_ips': len(set(e.get('ip_address', '-') for e in failed_logins if e.get('ip_address') not in ['-', '127.0.0.1', '::1']))
            }
        })
    
    return alerts