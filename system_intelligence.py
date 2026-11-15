# system_intelligence.py - Extract system information and user profiles from disk images

import pytsk3
import logging
import re
import posixpath
from analysis_status import report_start, report_partial, report_failed, report_not_run

logger = logging.getLogger(__name__)

MAX_HISTORY_READ = 1024 * 1024  # history files are read up to this size

# The root account has its home outside /home (it is not found as a user profile),
# but its shell history is one of the most interesting ones. Its files are read as user "root".
ROOT_HOME_PREFIX = '/root/'
# Windows: the SYSTEM account (services, scheduled tasks, PsExec) has its profile outside
# \Users. PowerShell run as SYSTEM writes its history there; it is read as user "SYSTEM".
SYSTEM_PROFILE_PREFIX = '/windows/system32/config/systemprofile/'
MAX_SYMLINK_DEPTH = 5


def _read_text_file(fs, path, limit, _depth=0):
    """Read the beginning of a text file; symbolic links are followed inside the image.

    The filesystem library does not follow links itself, and on a modern Linux many system
    files are links (for example /etc/os-release -> ../usr/lib/os-release). Reading the link
    would return the target path instead of the content.

    Returns:
        str, or '' for an empty file. Raises when the file cannot be opened or read.
    """
    file_obj = fs.open(path)
    meta = file_obj.info.meta
    if meta is not None and meta.type == pytsk3.TSK_FS_META_TYPE_LNK:
        if _depth >= MAX_SYMLINK_DEPTH:
            raise IOError(f"too many symbolic links at {path}")
        target = meta.link
        if isinstance(target, bytes):
            target = target.decode('utf-8', errors='ignore')
        if not target:
            raise IOError(f"symbolic link {path} has no readable target")
        if not target.startswith('/'):
            target = posixpath.join(posixpath.dirname(path), target)
        return _read_text_file(fs, posixpath.normpath(target), limit, _depth + 1)
    if meta is None or meta.size <= 0:
        return ''
    return file_obj.read_random(0, min(meta.size, limit)).decode('utf-8', errors='ignore')


def detect_os_type(fs):
    """Detect operating system type from filesystem structure.
    
    Args:
        fs: PyTSK3 FS_Info object
        
    Returns:
        str: OS type ('windows', 'linux', 'unknown')
    """
    try:
        # Check for Windows indicators
        try:
            fs.open("/Windows")
            return 'windows'
        except:
            pass
        
        try:
            fs.open("/WINDOWS")
            return 'windows'
        except:
            pass
        
        # NTFS is the Windows filesystem (also covers a volume without a Windows folder)
        try:
            if fs.info.ftype in (pytsk3.TSK_FS_TYPE_NTFS, pytsk3.TSK_FS_TYPE_NTFS_DETECT):
                return 'windows'
        except Exception:
            pass

        # Check for Linux indicators
        try:
            fs.open("/etc")
            return 'linux'
        except:
            pass
        
        try:
            fs.open("/bin")
            return 'linux'
        except:
            pass
            
        # A Users folder without any Linux layout points to a Windows data volume
        try:
            fs.open("/Users")
            return 'windows'
        except Exception:
            pass

    except Exception as e:
        logger.debug(f"Error detecting OS type: {e}")
    
    return 'unknown'


def extract_hostname_linux(fs):
    """Extract hostname from Linux/Unix filesystem.
    
    Args:
        fs: PyTSK3 FS_Info object
        
    Returns:
        str or None: Hostname if found
    """
    try:
        # Try /etc/hostname
        hostname = _read_text_file(fs, "/etc/hostname", 1024).strip()
        if hostname:
            logger.info(f"Found hostname: {hostname}")
            return hostname
    except Exception as e:
        logger.debug(f"Could not read /etc/hostname: {e}")
    
    return None


WINDOWS_SOFTWARE_HIVE = '/windows/system32/config/software'
WINDOWS_SYSTEM_HIVE = '/windows/system32/config/system'
MAX_HIVE_SIZE = 512 * 1024 * 1024   # registry hives are tens of MB; larger files are not read
HIVE_READ_BLOCK = 8 * 1024 * 1024


def _find_file(file_list, lowercase_path):
    """File entry whose path equals lowercase_path (case-insensitive), or None."""
    for item in file_list:
        if item['type'] == 'file' and item['path'].lower() == lowercase_path:
            return item
    return None


def _open_hive(fs, item):
    """Read a registry hive file from the image and open it with python-registry."""
    from Registry import Registry
    import io

    if item['size'] > MAX_HIVE_SIZE:
        raise IOError(f"hive is larger than {MAX_HIVE_SIZE // (1024 * 1024)} MB")
    fs_file = fs.open_meta(item['inode'])
    buffer = io.BytesIO()
    offset = 0
    while offset < item['size']:
        block = fs_file.read_random(offset, min(HIVE_READ_BLOCK, item['size'] - offset))
        if not block:
            raise IOError(f"hive could not be read at offset {offset}")
        buffer.write(block)
        offset += len(block)
    buffer.seek(0)
    return Registry.Registry(buffer)


def _reg_value(key, name):
    """Value of a registry value, or None when it does not exist."""
    try:
        return key.value(name).value()
    except Exception:
        return None


def extract_windows_system_info(fs, file_list, status=None):
    """Read the Windows version and computer name from the registry hives in the image.

    The version is stored in the SOFTWARE hive (Microsoft\\Windows NT\\CurrentVersion),
    the computer name in the SYSTEM hive (ControlSet\\Control\\ComputerName). Everything
    that cannot be read is reported, so that missing data is visible in the output.

    Returns:
        dict: {'hostname': str or None, 'os_info': {'name': ..., 'version': ...}}
    """
    info = {'hostname': None, 'os_info': {}}

    try:
        from Registry import Registry  # noqa: F401
    except ImportError:
        report_partial(status, 'system_intelligence',
                       "python-registry is not installed: Windows version and computer name were not "
                       "read (pip install python-registry)")
        return info

    software = _find_file(file_list, WINDOWS_SOFTWARE_HIVE)
    system = _find_file(file_list, WINDOWS_SYSTEM_HIVE)
    if not software and not system:
        report_partial(status, 'system_intelligence',
                       "Windows registry hives (SOFTWARE, SYSTEM) not found: Windows version and "
                       "computer name could not be determined")
        return info

    if software:
        try:
            current = _open_hive(fs, software).open(r"Microsoft\Windows NT\CurrentVersion")
            product = _reg_value(current, 'ProductName')
            build = _reg_value(current, 'CurrentBuild') or _reg_value(current, 'CurrentBuildNumber')
            display = _reg_value(current, 'DisplayVersion') or _reg_value(current, 'ReleaseId')
            ubr = _reg_value(current, 'UBR')
            # Windows 11 still reports "Windows 10" in ProductName; build 22000 and newer is Windows 11
            if product and build and str(build).isdigit() and int(build) >= 22000 and 'Windows 10' in product:
                product = product.replace('Windows 10', 'Windows 11')
            if product:
                info['os_info']['name'] = str(product)
            version_parts = []
            if display:
                version_parts.append(str(display))
            if build:
                version_parts.append(f"(build {build}.{ubr})" if ubr is not None else f"(build {build})")
            if version_parts:
                info['os_info']['version'] = ' '.join(version_parts)
        except Exception as e:
            logger.debug(f"Could not read the SOFTWARE hive: {e}")
            report_partial(status, 'system_intelligence',
                           "Windows version could not be read from the SOFTWARE registry hive",
                           example=f"{type(e).__name__}: {e}")
    else:
        report_partial(status, 'system_intelligence',
                       "SOFTWARE registry hive not found: Windows version could not be determined")

    if system:
        try:
            hive = _open_hive(fs, system)
            try:
                current_set = int(_reg_value(hive.open('Select'), 'Current') or 1)
            except Exception:
                current_set = 1
            name_key = hive.open(rf"ControlSet{current_set:03d}\Control\ComputerName\ComputerName")
            hostname = _reg_value(name_key, 'ComputerName')
            if hostname:
                info['hostname'] = str(hostname)
        except Exception as e:
            logger.debug(f"Could not read the SYSTEM hive: {e}")
            report_partial(status, 'system_intelligence',
                           "Computer name could not be read from the SYSTEM registry hive",
                           example=f"{type(e).__name__}: {e}")
    else:
        report_partial(status, 'system_intelligence',
                       "SYSTEM registry hive not found: computer name could not be determined")

    return info


def enumerate_user_profiles_windows(fs, file_list):
    """Enumerate Windows user profiles from Users directory.
    
    Args:
        fs: PyTSK3 FS_Info object
        file_list: List of file metadata dictionaries
        
    Returns:
        list: List of username strings
    """
    users = []
    
    # Find directories under /Users
    for item in file_list:
        if item['type'] == 'dir':
            path = item['path'].upper()
            
            # Check for /Users/username pattern
            if path.startswith('/USERS/') and path.count('/') == 2:
                username = item['name']
                
                # Skip system directories
                system_dirs = ['PUBLIC', 'DEFAULT', 'DEFAULT USER', 'ALL USERS']
                if username.upper() not in system_dirs:
                    users.append(username)
                    logger.info(f"Found Windows user profile: {username}")
    
    return sorted(set(users))


def enumerate_user_profiles_linux(fs, file_list):
    """Enumerate Linux user profiles from /home directory.
    
    Args:
        fs: PyTSK3 FS_Info object
        file_list: List of file metadata dictionaries
        
    Returns:
        list: List of username strings
    """
    users = []
    
    # Find directories under /home
    for item in file_list:
        if item['type'] == 'dir':
            path = item['path']
            
            # Check for /home/username pattern
            if path.startswith('/home/') and path.count('/') == 2:
                username = item['name']
                users.append(username)
                logger.info(f"Found Linux user profile: {username}")
    
    return sorted(set(users))


def extract_os_version_linux(fs):
    """Extract Linux OS version from /etc/os-release.
    
    Args:
        fs: PyTSK3 FS_Info object
        
    Returns:
        dict: OS information (name, version, etc.)
    """
    os_info = {}
    
    try:
        text = _read_text_file(fs, "/etc/os-release", 4096)
        if text:
            for line in text.split('\n'):
                if '=' in line:
                    key, value = line.split('=', 1)
                    value = value.strip().strip('"')
                    if key == 'NAME':
                        os_info['name'] = value
                    elif key == 'VERSION':
                        os_info['version'] = value
                    elif key == 'VERSION_ID':
                        os_info['version_id'] = value

            if os_info:
                logger.info(f"Found Linux OS info: {os_info.get('name', 'Unknown')}")
                return os_info
            
    except Exception as e:
        logger.debug(f"Could not read /etc/os-release: {e}")
    
    # Try alternative files
    try:
        text = _read_text_file(fs, "/etc/lsb-release", 4096)
        if text:
            for line in text.split('\n'):
                if 'DISTRIB_DESCRIPTION' in line and '=' in line:
                    value = line.split('=', 1)[1].strip().strip('"')
                    os_info['name'] = value
                    logger.info(f"Found Linux OS from lsb-release: {value}")
                    return os_info
    except Exception as e:
        logger.debug(f"Could not read /etc/lsb-release: {e}")
    
    return os_info


def extract_command_history(fs, file_list, os_type, user_profiles, status=None):
    """Extract command history from shell history files.

    Args:
        fs: PyTSK3 FS_Info object
        file_list: List of file metadata dictionaries
        os_type: Detected OS type
        user_profiles: List of user profile names
        status: Optional AnalysisStatus; receives a report for every history file
            that was skipped, cut or unreadable

    Returns:
        dict: Command history organized by user
    """
    history_data = {}
    report_start(status, 'command_history')

    # Define history file patterns based on OS
    if os_type == 'linux':
        history_files = ['.bash_history', '.zsh_history', '.history', '.sh_history']
        home_root = '/home'
    elif os_type == 'windows':
        # PowerShell history location
        history_files = ['ConsoleHost_history.txt']
        home_root = '/Users'
    else:
        report_not_run(status, 'command_history', f"Operating system not recognised ({os_type})")
        return history_data

    # Search for history files in user directories
    for item in file_list:
        if item['type'] != 'file':
            continue

        filename = item['name']
        path = item['path']

        # Check if this is a history file
        if filename not in history_files:
            continue

        # Determine which user this belongs to
        user = None
        for username in user_profiles:
            if os_type == 'windows':
                if f'/Users/{username}/' in path or f'/Users/{username}\\' in path:
                    user = username
                    break
            else:
                if f'{home_root}/{username}/' in path:
                    user = username
                    break

        if not user and os_type == 'linux' and path.startswith(ROOT_HOME_PREFIX):
            user = 'root'
        if not user and os_type == 'windows' and path.lower().startswith(SYSTEM_PROFILE_PREFIX):
            user = 'SYSTEM'

        if not user:
            report_partial(status, 'command_history',
                           "History file outside the known user profiles was not analysed",
                           example=path)
            continue

        # Read and parse the history file
        try:
            file_obj = fs.open(path)
            if file_obj and file_obj.info.meta.size > 0:
                # Read up to 1MB of history
                size_to_read = min(file_obj.info.meta.size, MAX_HISTORY_READ)
                if file_obj.info.meta.size > MAX_HISTORY_READ:
                    report_partial(status, 'command_history',
                                   "History file larger than 1 MB: only the first 1 MB was analysed "
                                   "(the newest commands are at the end of the file)",
                                   example=path)
                content = file_obj.read_random(0, size_to_read)
                text = content.decode('utf-8', errors='ignore')
                
                # Parse commands
                commands = []
                for line in text.split('\n'):
                    line = line.strip()
                    if line and not line.startswith('#'):
                        commands.append(line)
                
                if commands:
                    if user not in history_data:
                        history_data[user] = {
                            'windows': os_type == 'windows',
                            'files': [],
                            'commands': [],
                            'total_commands': 0
                        }
                    
                    history_data[user]['files'].append({
                        'path': path,
                        'filename': filename,
                        'command_count': len(commands)
                    })
                    history_data[user]['commands'].extend(commands)
                    history_data[user]['total_commands'] += len(commands)
                    
                    logger.info(f"Found {len(commands)} commands in {path}")
                    
        except Exception as e:
            logger.debug(f"Could not read history file {path}: {e}")
            report_partial(status, 'command_history',
                           "History file could not be read",
                           example=f"{path} ({e})")

    return history_data


def analyze_command_history(history_data):
    """Analyze command history with the same rules the memory analysis uses.

    Args:
        history_data: Command history organized by user

    Returns:
        dict: Analysis results. suspicious_commands is grouped by command
        (each entry lists reasons, severity and the users who ran it).
    """
    from suspicious_commands_rules import (SUSPICIOUS_COMMAND_RULES, WINDOWS_COMMAND_RULES,
                                           analyze_shell_command, group_suspicious_commands)

    analysis = {
        'total_users_with_history': len(history_data),
        'total_commands': 0,
        'suspicious_commands': [],
        'network_commands': [],
        'file_operations': [],
        'most_common': []
    }

    network_patterns = [
        r'\b(ssh|scp|ftp|telnet|nc|netcat)\b',
        r'\b(wget|curl)\b',
        r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'  # IP addresses
    ]
    file_op_patterns = [r'\b(rm|mv|cp|mkdir|touch|chmod|chown)\b']

    command_freq = {}
    findings = []

    for user, data in history_data.items():
        rules = WINDOWS_COMMAND_RULES if data.get('windows') else SUSPICIOUS_COMMAND_RULES
        for cmd in data['commands']:
            analysis['total_commands'] += 1

            cmd_name = cmd.split()[0] if cmd.split() else cmd
            command_freq[cmd_name] = command_freq.get(cmd_name, 0) + 1

            for finding in analyze_shell_command(cmd, rules):
                findings.append({
                    'command': cmd,
                    'reason': finding['reason'],
                    'severity': finding['severity'],
                    'pid': user,       # grouping key: who ran it
                })

            if any(re.search(p, cmd, re.IGNORECASE) for p in network_patterns):
                analysis['network_commands'].append({'user': user, 'command': cmd[:100]})
            if any(re.search(p, cmd, re.IGNORECASE) for p in file_op_patterns):
                analysis['file_operations'].append({'user': user, 'command': cmd[:100]})

    grouped = group_suspicious_commands(findings)
    for item in grouped:
        item['users'] = item.pop('pids')
        for key in ('processes', 'times', 'sources', 'by_pid'):
            item.pop(key, None)
    analysis['suspicious_commands'] = grouped

    sorted_commands = sorted(command_freq.items(), key=lambda x: x[1], reverse=True)
    analysis['most_common'] = [
        {'command': cmd, 'count': count}
        for cmd, count in sorted_commands[:10]
    ]

    return analysis


def _run_step(status, stage, description, func, default, *args):
    """Run one extraction step; a failure is reported and replaced by `default`.

    One failing step (for example an unreadable /etc/os-release) must not discard
    what the other steps found, and it must not stay hidden in the log only.
    """
    try:
        return func(*args)
    except Exception as e:
        logger.warning(f"{description} failed: {e}")
        report_failed(status, stage, f"{description} failed", example=f"{type(e).__name__}: {e}")
        return default


def extract_system_intelligence(fs, file_list, status=None):
    """Extract system information and user profiles from filesystem.

    Args:
        fs: PyTSK3 FS_Info object
        file_list: List of file metadata dictionaries
        status: Optional AnalysisStatus; receives a report for every item that
            could not be determined, so that missing data is visible in the output

    Returns:
        dict: System intelligence data
    """
    logger.info("Extracting system intelligence...")
    report_start(status, 'system_intelligence')

    intelligence = {
        'os_type': None,
        'hostname': None,
        'os_info': {},
        'user_profiles': [],
        'command_history': {},
        'command_analysis': {}
    }

    # Detect OS type
    os_type = detect_os_type(fs)
    intelligence['os_type'] = os_type
    logger.info(f"Detected OS type: {os_type}")

    # Extract OS-specific information
    if os_type == 'unknown':
        report_partial(status, 'system_intelligence',
                       "Operating system was not recognised: OS details, user profiles and "
                       "command history could not be extracted")
    elif os_type == 'linux':
        intelligence['hostname'] = _run_step(status, 'system_intelligence', "Reading the hostname",
                                             extract_hostname_linux, None, fs)
        intelligence['os_info'] = _run_step(status, 'system_intelligence', "Reading the OS version",
                                            extract_os_version_linux, {}, fs)
        intelligence['user_profiles'] = _run_step(status, 'system_intelligence', "Listing user profiles",
                                                  enumerate_user_profiles_linux, [], fs, file_list)

    elif os_type == 'windows':
        windows_info = _run_step(status, 'system_intelligence', "Reading the Windows registry",
                                 extract_windows_system_info, {'hostname': None, 'os_info': {}},
                                 fs, file_list, status)
        intelligence['hostname'] = windows_info['hostname']
        intelligence['os_info'] = windows_info['os_info']
        intelligence['user_profiles'] = _run_step(status, 'system_intelligence', "Listing user profiles",
                                                  enumerate_user_profiles_windows, [], fs, file_list)

    # Items that the code looked for but did not find (only reported for recognised systems)
    if os_type == 'linux':
        if not intelligence['hostname']:
            report_partial(status, 'system_intelligence', "Hostname not found (/etc/hostname missing or empty)")
        if not intelligence['os_info']:
            report_partial(status, 'system_intelligence',
                           "OS name and version not found (/etc/os-release or /etc/lsb-release)")
    if os_type != 'unknown' and not intelligence['user_profiles']:
        report_partial(status, 'system_intelligence', "No user profiles found")

    # Extract command history if users were found (on Linux also when only root exists,
    # on Windows also when only the SYSTEM profile has a history file)
    if intelligence['user_profiles'] or os_type in ('linux', 'windows'):
        logger.info("Extracting command history...")
        history_data = _run_step(status, 'command_history', "Reading command history",
                                 extract_command_history, {}, fs, file_list, os_type,
                                 intelligence['user_profiles'], status)
        intelligence['command_history'] = history_data

        if history_data:
            intelligence['command_analysis'] = _run_step(
                status, 'command_history', "Analysing command history for suspicious commands",
                analyze_command_history, {}, history_data)
            logger.info(f"Found command history for {len(history_data)} users")
    else:
        reason = ("Operating system not recognised" if os_type == 'unknown'
                  else "No user profiles found, so no history files were searched")
        report_not_run(status, 'command_history', reason)

    # Log summary
    logger.info(f"System intelligence summary: OS={os_type}, Users={len(intelligence['user_profiles'])}")
    
    return intelligence