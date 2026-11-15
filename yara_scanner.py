# yara_scanner.py - YARA scanning module

import os
import pytsk3
import logging
from analysis_status import report_start, report_partial, report_failed

logger = logging.getLogger(__name__)

try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    yara = None
    YARA_AVAILABLE = False

# Default: the whole rules folder. Every .yar/.yara file in it (also in subfolders) is loaded,
# so rules downloaded from public repositories only need to be copied there.
DEFAULT_YARA_RULES_PATH = 'rules'
YARA_EXTENSIONS = ('.yar', '.yara')
# Rules from public repositories usually describe malware and carry no severity metadata
DEFAULT_SEVERITY = 'high'
# Files are read and scanned in blocks, so even a multi-gigabyte file is scanned completely
# without loading it into memory at once. Consecutive blocks overlap, so a string that lies
# on a block boundary is still found.
SCAN_BLOCK_SIZE = 32 * 1024 * 1024  # 32 MB
SCAN_BLOCK_OVERLAP = 1024 * 1024    # 1 MB


def _find_rule_files(rules_path):
    """Returns the list of rule files: the file itself, or every rule file in a folder."""
    if os.path.isdir(rules_path):
        found = []
        for root, _dirs, files in os.walk(rules_path):
            for name in files:
                if name.lower().endswith(YARA_EXTENSIONS):
                    found.append(os.path.join(root, name))
        return sorted(found)
    return [rules_path]


def _namespace_for(path, rules_path):
    """Each file is compiled in its own namespace, so equal rule names in different files do not clash."""
    base = rules_path if os.path.isdir(rules_path) else os.path.dirname(rules_path)
    return os.path.relpath(path, base or '.').replace(os.sep, '/')


def compile_yara_rules(rules_path=None, status=None):
    """Compiles YARA rules from a file or from every rule file in a folder.

    A rule file that does not compile (for example a public rule set that needs external
    variables) is skipped and reported as a partial result; the other files are still used.

    Args:
        rules_path: Rules file or folder (None = use default folder)
        status: Optional AnalysisStatus; receives the reason when rules cannot be used

    Returns:
        yara.Rules object or None when no rule file could be used
    """
    if not YARA_AVAILABLE:
        logger.error("yara-python not installed. Run: pip install yara-python. Skipping YARA scanning.")
        report_failed(status, 'yara_scan',
                      "yara-python is not installed: no file was scanned (pip install yara-python)")
        return None

    if rules_path is None:
        rules_path = DEFAULT_YARA_RULES_PATH

    rule_files = _find_rule_files(rules_path)
    if not rule_files:
        report_failed(status, 'yara_scan',
                      "No YARA rule file (.yar, .yara) found: no file was scanned",
                      example=rules_path)
        return None

    usable = {}
    problems = []
    for path in rule_files:
        try:
            yara.compile(filepath=path)
            usable[_namespace_for(path, rules_path)] = path
        except Exception as e:
            logger.error(f"YARA rules in {path} could not be used: {e}")
            problems.append(f"{path}: {e}")

    if not usable:
        report_failed(status, 'yara_scan',
                      "YARA rules could not be compiled: no file was scanned",
                      example=problems[:3])
        return None
    try:
        yara_rules = yara.compile(filepaths=usable)
    except Exception as e:
        report_failed(status, 'yara_scan',
                      "YARA rules could not be loaded: no file was scanned",
                      example=f"{rules_path}: {e}")
        return None

    logger.info(f"YARA rules compiled from {len(usable)} file(s): {', '.join(sorted(usable))}")
    if problems:
        report_partial(status, 'yara_scan',
                       "Some YARA rule files could not be compiled and were skipped; "
                       "their rules did not take part in the scan",
                       example=problems[:3], count=len(problems))
    return yara_rules


def scan_file_content(yara_rules, file_content):
    """Scans file content with YARA rules.

    Args:
        yara_rules: Compiled YARA rules
        file_content: Binary file content

    Returns:
        list: List of yara Match objects, or None when the matching itself failed
        (an empty list means the file was scanned and nothing matched)
    """
    if not file_content or not yara_rules:
        return []
    try:
        return list(yara_rules.match(data=file_content))
    except Exception as e:
        logger.warning(f"Error during YARA match: {e}")
        return None


def scan_file(fs_file, file_size, yara_rules):
    """Scan the whole file with YARA, block by block.

    A rule that matches in any block is reported once. Raises when the file cannot be
    read or YARA fails, so that the caller counts the file as not scanned instead of clean.

    Returns:
        list of yara Match objects (one per matching rule)
    """
    matches = {}
    offset = 0
    while offset < file_size:
        length = min(SCAN_BLOCK_SIZE, file_size - offset)
        content = fs_file.read_random(offset, length)
        if not content:
            raise IOError(f"file content could not be read at offset {offset}")
        block_matches = scan_file_content(yara_rules, content)
        if block_matches is None:
            raise RuntimeError("YARA matching failed on this file")
        for match in block_matches:
            matches.setdefault(match.rule, match)
        if offset + length >= file_size:
            break
        offset += length - SCAN_BLOCK_OVERLAP
    return list(matches.values())


_SEVERITY_ORDER = {'critical': 3, 'high': 2, 'medium': 1, 'low': 0}


def scan_files(fs, file_list, yara_rules_path=None, status=None):
    """Scans list of files with YARA rules.

    Returns one entry per matching file with every rule that matched.

    Args:
        fs: PyTSK3 FS_Info object
        file_list: List of file metadata dictionaries
        yara_rules_path: Path to YARA rules
        status: Optional AnalysisStatus; receives a report for files that could not
            be read or scanned and for files that were scanned only in part

    Returns:
        tuple: (Updated file list with YARA results, YARA summary dict)
    """
    report_start(status, 'yara_scan')
    yara_rules = compile_yara_rules(yara_rules_path, status)
    if not yara_rules:
        logger.warning("YARA rules not compiled, skipping scan")
        return file_list, None

    logger.info("Starting YARA file scanning...")
    scanned_count = 0
    error_count = 0
    error_deleted_count = 0
    error_examples = []
    detections = []

    for item in file_list:
        if item['type'] == 'file' and item['size'] > 0:
            try:
                fs_file = fs.open_meta(item['inode'])
                matches = scan_file(fs_file, item['size'], yara_rules)
                scanned_count += 1

                rules = []
                for match in matches:
                    meta = match.meta or {}
                    rules.append({
                        'rule': match.rule,
                        'severity': str(meta.get('severity', DEFAULT_SEVERITY)).lower(),
                        # public rule sets often have no description: fall back to the rule's tags
                        'description': meta.get('description')
                                       or (f"Tags: {', '.join(match.tags)}" if match.tags else ''),
                        'source': match.namespace,
                    })

                if rules:
                    rules.sort(key=lambda r: -_SEVERITY_ORDER.get(r['severity'], 0))
                    item['yara_matches'] = [r['rule'] for r in rules]
                    detections.append({
                        'file': item['path'],
                        'size': item['size'],
                        'severity': rules[0]['severity'],
                        'rules': rules,
                    })
                    logger.info(f"YARA MATCH: {item['path']} -> {', '.join(item['yara_matches'])}")

            except Exception as e:
                item['yara_error'] = f"Error during YARA scan: {str(e)}"
                logger.warning(f"YARA error for {item['path']}: {e}")
                error_count += 1
                if item.get('deleted'):
                    error_deleted_count += 1
                if len(error_examples) < 3:
                    error_examples.append(f"{item['path']} ({e})")

    detections.sort(key=lambda d: (-_SEVERITY_ORDER.get(d['severity'], 0), d['file']))
    logger.info(f"YARA scan complete: {scanned_count} files, {len(detections)} with detections")

    if error_count:
        deleted_part = f", {error_deleted_count} of them deleted files" if error_deleted_count else ""
        report_partial(status, 'yara_scan',
                       f"Files that could not be read or scanned (not counted as scanned{deleted_part}); "
                       "a missing match in them means nothing",
                       example=error_examples, count=error_count)
    summary = {
        'total_files_scanned': scanned_count,
        'files_with_errors': error_count,
        'files_with_matches': len(detections),
        'total_detections': len(detections),
        'detections': detections,
    }

    return file_list, summary