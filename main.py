import click
import json
import os
import sys
import logging
from validators import validate_image_file, validate_yara_rules, validate_output_format
from output_formatter import format_output

logger = logging.getLogger(__name__)


def print_output(data, format_type='json'):
    """Prints data in structured format (JSON is default).
    """
    is_valid, error = validate_output_format(format_type)
    if not is_valid:
        logger.warning(f"{error}. Falling back to JSON output.")
        format_type = 'json'

    output = format_output(data, format_type)
    click.echo(output)

def _count_or_none(analysis_data, key, section):
    """Item count, or None when the section was not analysed.

    A plugin failure must not be reported as "0 found": 0 means the check ran
    and found nothing, None (null) means the check could not run.
    """
    if section in analysis_data.get('sections_not_analysed', []):
        return None
    return len(analysis_data.get(key, []))


def build_memory_summary(analysis_data, filepath):
    """Build the memory-analysis summary with an honest status.

    status is one of:
      completed - every plugin ran; zero findings really means zero findings
      partial   - some plugins failed; sections listed in sections_not_analysed
                  are unknown (null counts), not empty
      error     - the dump could not be analysed; no results are reported
    """
    status = analysis_data.get("status", "error" if "error" in analysis_data else "completed")

    if status == "error":
        summary = {
            "analysis_type": "memory_dump",
            "input_file": filepath,
            "file_size_mb": analysis_data.get('file_size_mb'),
            "os_forced": analysis_data.get('os_forced', False),
            "status": "error",
            "error": analysis_data.get("error") or analysis_data.get("status_message"),
        }
        for key in ('os_mismatch_warning', 'next_step', 'plugin_summary', 'plugin_errors',
                    'analysis_status'):
            if analysis_data.get(key):
                summary[key] = analysis_data[key]
        return summary

    net_stats = analysis_data.get('network_statistics', {})
    command_count = _count_or_none(analysis_data, 'suspicious_commands', 'commands')

    summary = {
        "analysis_type": "memory_dump",
        "input_file": filepath,
        "file_size_mb": analysis_data.get('file_size_mb', 0),
        "os_type": analysis_data.get('os_type', 'unknown'),
        "os_forced": analysis_data.get('os_forced', False),
        "os_info": analysis_data.get('os_info') or {},
        "system_time": analysis_data.get('system_time'),
        "status": status,
        "status_message": analysis_data.get('status_message'),
        "next_step": analysis_data.get('next_step'),
        "analysis_status": analysis_data.get('analysis_status'),
        "plugin_summary": analysis_data.get('plugin_summary', {}),
        "sections_not_analysed": analysis_data.get('sections_not_analysed', []),
        "process_count": _count_or_none(analysis_data, 'processes', 'processes'),
        "network_connections": _count_or_none(analysis_data, 'network_connections', 'network'),
        "network_statistics": net_stats,
        "suspicious_processes": len(analysis_data.get('suspicious_processes', [])),
        "suspicious_items": len(analysis_data.get('suspicious_items', [])),
        "suspicious_commands": command_count,
        "suspicious_command_records": (
            None if command_count is None
            else analysis_data.get('suspicious_command_records', 0)),
        "processes": analysis_data.get('processes', []),
        "process_tree": analysis_data.get('process_tree', []),
        "network": analysis_data.get('network_connections', []),
        "suspicious": analysis_data.get('suspicious_processes', []),
        "suspicious_findings": analysis_data.get('suspicious_items', []),
        "suspicious_command_findings": analysis_data.get('suspicious_commands', []),
        "kernel_modules": analysis_data.get('kernel_modules', []),
        "shell_history": analysis_data.get('shell_history', []),
        "plugin_errors": analysis_data.get('plugin_errors', []),
        "notes": analysis_data.get('notes', []),
        "hidden_processes": analysis_data.get('hidden_processes')
    }
    if analysis_data.get('os_mismatch_warning'):
        summary["os_mismatch_warning"] = analysis_data['os_mismatch_warning']
    return summary


@click.group()
@click.option('--verbose', '-v', count=True, 
              help='Increase output verbosity (-v: INFO, -vv: DEBUG)')
def cli(verbose):
    """ForensicAutoCLI: Automated tool for preliminary forensic data analysis."""
    if verbose == 0:
        log_level = logging.WARNING
    elif verbose == 1:
        log_level = logging.INFO
    else:
        log_level = logging.DEBUG
    
    logging.basicConfig(
        level=log_level,
        format='%(levelname)s: %(message)s',
        force=True
    )
    
    logger.debug(f"Logging level set to: {logging.getLevelName(log_level)}")

@cli.command()
@click.argument('filepath', type=click.Path(exists=True))
@click.option('--os-type', type=click.Choice(['windows', 'linux'], case_sensitive=False),
              help='Operating system type (auto-detected if not specified)')
@click.option('--output', '-o', type=click.Choice(['json', 'csv', 'table'], case_sensitive=False),
              default='json', help='Output format (default: json)')
def memory(filepath, os_type, output):
    """Analyzes memory dumps with Volatility 3.
    
    FILEPATH: Path to memory dump file (.raw, .mem, .dmp, .vmem, etc.)
    """
    try:
        from memory_analyzer import analyze_memory_dump
    except ImportError as e:
        click.echo(json.dumps({"error": f"Memory analysis is unavailable: {e}"}, indent=4), err=True)
        sys.exit(1)
    
    click.echo(f"Analyzing memory dump: {os.path.basename(filepath)}")
    
    # Analyze memory dump
    analysis_data = analyze_memory_dump(filepath, os_type=os_type.lower() if os_type else None)

    summary = build_memory_summary(analysis_data, filepath)
    print_output(summary, format_type=output)

    # CSV lists only processes, so problems of the analysis go to stderr
    if output.lower() == 'csv':
        _print_incomplete_warnings(summary.get('analysis_status'))

    # A failed analysis must be distinguishable from a clean one in scripts too
    if summary["status"] == "error":
        sys.exit(1)
    return

@cli.command()
@click.argument('filepath', type=click.Path(exists=True))
@click.option('--yara-rules', '-y', type=click.Path(exists=True), 
              help='YARA rules file or folder with rule files (default: the rules/ folder)')
@click.option('--quick', is_flag=True, 
              help='Quick mode - skip YARA scanning')
@click.option('--output', '-o', type=click.Choice(['json', 'csv', 'table'], case_sensitive=False),
              default='json', help='Output format (default: json)')
def disk(filepath, yara_rules, quick, output):
    """Analyzes disk images with pytsk3.
    
    FILEPATH: Path to a disk image readable by pytsk3.
    """
    try:
        from disk_analyzer import analyze_disk_image
    except ImportError as e:
        click.echo(json.dumps({"error": f"Disk analysis is unavailable: {e}. Make sure pytsk3 is installed (pip install pytsk3)."}, indent=4), err=True)
        return
    
    is_valid, error = validate_image_file(filepath)
    if not is_valid:
        click.echo(json.dumps({"error": error}, indent=4), err=True)
        return
    
    if yara_rules:
        is_valid, error = validate_yara_rules(yara_rules)
        if not is_valid:
            click.echo(json.dumps({"error": error}, indent=4), err=True)
            return
    
    click.echo(f"Analyzing disk image: {os.path.basename(filepath)}")
    
    analysis_data = analyze_disk_image(filepath, quick_mode=quick, yara_rules_path=yara_rules)
    
    analysis_status = analysis_data.pop('analysis_status', None)

    if "error" in analysis_data:
        summary = {
            "analysis_type": "disk_image",
            "input_file": filepath,
            "total_size_mb": "0.00",
            "files_scanned": 0,
            "directories_scanned": 0,
            "status": "error",
            "error": analysis_data["error"],
            "analysis_status": analysis_status,
            "results": [analysis_data]
        }
    else:
        file_list = analysis_data['results']
        total_files = analysis_data['files_scanned']
        total_dirs = analysis_data['directories_scanned']
        total_size = sum(f.get('size', 0) for f in file_list if f.get('type') == 'file')
        
        # Format size intelligently
        if total_size < 1024:
            size_display = f"{total_size} bytes"
        elif total_size < 1024*1024:
            size_display = f"{total_size/1024:.2f} KB"
        else:
            size_display = f"{total_size/(1024*1024):.2f} MB"
        
        summary = {
            "analysis_type": "disk_image",
            "input_file": filepath,
            "total_size": size_display,
            "files_scanned": total_files,
            "directories_scanned": total_dirs,
            # "completed" only when every part of the analysis covered all it should;
            # otherwise the details are in analysis_status
            "status": ("completed" if not analysis_status or analysis_status['overall'] == 'complete'
                       else "completed_with_warnings"),
            "analysis_status": analysis_status
        }
        
        # Add system intelligence if available
        if 'system_intelligence' in analysis_data:
            summary['system_intelligence'] = analysis_data['system_intelligence']
        
        # Add YARA detection summary at the top if available
        if 'yara_detection' in analysis_data:
            summary['yara_detection'] = analysis_data['yara_detection']
        
        # Add detailed results at the end
        summary['results'] = file_list

    print_output(summary, format_type=output)

    # CSV lists only files, so problems of the analysis go to stderr (stdout stays valid CSV)
    if output.lower() == 'csv':
        _print_incomplete_warnings(analysis_status, analysis_data.get('error'))


def _print_incomplete_warnings(analysis_status, error=None):
    """Write a short list of failed or incomplete analysis parts to stderr."""
    if error:
        click.echo(f"ERROR: {error}", err=True)
    if not analysis_status or analysis_status.get('overall') == 'complete':
        return
    click.echo("WARNING: the analysis is incomplete:", err=True)
    for stage in analysis_status['stages']:
        if stage['status'] in ('partial', 'failed', 'not_run'):
            click.echo(f"  [{stage['status'].upper()}] {stage['name']}", err=True)
            if stage.get('reason'):
                click.echo(f"      - {stage['reason']}", err=True)
            for problem in stage['problems']:
                click.echo(f"      - {problem['message']}", err=True)
    click.echo("Use --output json or --output table for the details.", err=True)


def _log_status(analysis_status):
    """Overall status of an eventlog/logs analysis: completed only when no part was left out."""
    if not analysis_status or analysis_status.get('overall') == 'complete':
        return "completed"
    return "completed_with_warnings"


@cli.command()
@click.argument('filepath', type=click.Path(exists=True))
@click.option('--output', '-o', type=click.Choice(['json', 'csv', 'table'], case_sensitive=False),
              default='json', help='Output format (default: json)')
def eventlog(filepath, output):
    """Parses selected Windows event records.
    
    FILEPATH: Path to eventlog file (Security.evtx)
    """
    click.echo(f"Analyzing eventlog: {os.path.basename(filepath)}")
    
    # Import eventlog parsing function
    from log_analyzer import parse_single_event_log
    
    # Parse the event log
    analysis_data = parse_single_event_log(filepath)
    analysis_status = analysis_data.pop('analysis_status', None)
    
    if "error" in analysis_data:
        summary = {
            "analysis_type": "event_log",
            "input_file": filepath,
            "status": "error",
            "error": analysis_data["error"],
            "analysis_status": analysis_status
        }
    else:
        log_type = analysis_data.get('log_type', 'unknown')
        
        summary = {
            "analysis_type": "event_log",
            "input_file": filepath,
            "log_type": log_type,
            "log_type_source": analysis_data.get('log_type_source', 'file name'),
            "file_size_mb": analysis_data.get('file_size_mb', 0),
            "status": _log_status(analysis_status),
            "analysis_status": analysis_status,
            "total_events": analysis_data.get('total_events', 0),
            "events_parsed": analysis_data.get('events_parsed', 0)
        }
        
        # Add security alerts first if available
        if 'security_alerts' in analysis_data:
            security_alerts = analysis_data['security_alerts']
            summary['security_alerts'] = {
                'critical_count': len(security_alerts.get('critical', [])),
                'warning_count': len(security_alerts.get('warnings', [])),
                'info_count': len(security_alerts.get('info', [])),
                'critical': security_alerts.get('critical', []),
                'warnings': security_alerts.get('warnings', []),
                'info': security_alerts.get('info', [])
            }
        
        # Add login events if this is a Security log
        if 'login_events' in analysis_data:
            login_events = analysis_data['login_events']
            summary['login_events'] = {
                'successful_logins': len(login_events.get('successful_logins', [])),
                'failed_logins': len(login_events.get('failed_logins', [])),
                'logoffs': len(login_events.get('logoffs', [])),
                'system_logons_excluded': login_events.get('system_logons_excluded', 0),
                'system_logoffs_excluded': login_events.get('system_logoffs_excluded', 0),
                'system_accounts_excluded': dict(login_events.get('system_accounts_excluded', {})),
                'logon_types': dict(sorted(login_events.get('logon_types', {}).items(),
                                           key=lambda x: x[1], reverse=True)),
                'unique_users': len(login_events.get('user_frequency', {})),
                'unique_ips': len(login_events.get('ip_frequency', {})),
                'top_users': sorted(
                    [{'user': u, 'count': c} for u, c in login_events.get('user_frequency', {}).items()],
                    key=lambda x: x['count'], reverse=True
                )[:10],
                'top_ips': sorted(
                    [{'ip': ip, 'count': c} for ip, c in login_events.get('ip_frequency', {}).items()],
                    key=lambda x: x['count'], reverse=True
                )[:10],
                'details': {
                    'successful_logins': login_events.get('successful_logins', []),
                    'failed_logins': login_events.get('failed_logins', []),
                    'logoffs': login_events.get('logoffs', [])
                }
            }
    
    print_output(summary, format_type=output)

    # CSV lists only login events, so problems of the analysis go to stderr
    if output.lower() == 'csv':
        _print_incomplete_warnings(analysis_status, analysis_data.get('error'))

@cli.command()
@click.argument('filepath', type=click.Path(exists=True))
@click.option('--output', '-o', type=click.Choice(['json', 'csv', 'table'], case_sensitive=False),
              default='json', help='Output format (default: json)')
def logs(filepath, output):
    """Parses supported Linux/Unix text logs.
    FILEPATH: Path to a log file (auth.log, syslog).
    """
    click.echo(f"Analyzing log file: {os.path.basename(filepath)}")
    
    # Import log parsing function
    from log_analyzer import parse_standalone_log
    
    # Parse the log file
    analysis_data = parse_standalone_log(filepath)
    analysis_status = analysis_data.pop('analysis_status', None)
    
    if "error" in analysis_data:
        summary = {
            "analysis_type": "text_log",
            "input_file": filepath,
            "status": "error",
            "error": analysis_data["error"],
            "analysis_status": analysis_status
        }
    else:
        log_type = analysis_data.get('log_type', 'unknown')
        
        summary = {
            "analysis_type": "text_log",
            "input_file": filepath,
            "log_type": log_type,
            "log_type_source": analysis_data.get('log_type_source', 'file name'),
            "file_size_mb": analysis_data.get('file_size_mb', 0),
            "status": _log_status(analysis_status),
            "analysis_status": analysis_status,
            "total_lines": analysis_data.get('total_lines', 0),
            "lines_parsed": analysis_data.get('lines_parsed', 0)
        }
        
        # Add security alerts first if available
        if 'security_alerts' in analysis_data:
            security_alerts = analysis_data['security_alerts']
            summary['security_alerts'] = {
                'critical_count': len(security_alerts.get('critical', [])),
                'warning_count': len(security_alerts.get('warnings', [])),
                'info_count': len(security_alerts.get('info', [])),
                'critical': security_alerts.get('critical', []),
                'warnings': security_alerts.get('warnings', []),
                'info': security_alerts.get('info', [])
            }
        
        # Add login events if this is an auth log
        if 'login_events' in analysis_data:
            login_events = analysis_data['login_events']
            summary['login_events'] = {
                'successful_logins': len(login_events.get('successful_logins', [])),
                'failed_logins': len(login_events.get('failed_logins', [])),
                'ssh_connections': len(login_events.get('ssh_connections', [])),
                'sudo_commands': len(login_events.get('sudo_commands', [])),
                'unique_users': len(login_events.get('user_frequency', {})),
                'unique_ips': len(login_events.get('ip_frequency', {})),
                'top_users': sorted(
                    [{'user': u, 'count': c} for u, c in login_events.get('user_frequency', {}).items()],
                    key=lambda x: x['count'], reverse=True
                )[:10],
                'top_ips': sorted(
                    [{'ip': ip, 'count': c} for ip, c in login_events.get('ip_frequency', {}).items()],
                    key=lambda x: x['count'], reverse=True
                )[:10],
                'details': {
                    'successful_logins': login_events.get('successful_logins', []),
                    'failed_logins': login_events.get('failed_logins', []),
                    'ssh_connections': login_events.get('ssh_connections', []),
                    'sudo_commands': login_events.get('sudo_commands', [])
                }
            }
        
        # Add syslog events if available
        if 'syslog_events' in analysis_data:
            summary['syslog_events'] = analysis_data['syslog_events']
    
    print_output(summary, format_type=output)

    # CSV lists only login events, so problems of the analysis go to stderr
    if output.lower() == 'csv':
        _print_incomplete_warnings(analysis_status, analysis_data.get('error'))

if __name__ == '__main__':
    cli()