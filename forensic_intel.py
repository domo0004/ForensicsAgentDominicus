"""Offline ATT&CK mappings, IOC matching, and evidence-linked report output."""

import ipaddress
import json
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from forensic_columns import column_key, columns, table_delimiter, table_rows


ATTACK_URL = 'https://attack.mitre.org/techniques/'
ATTACK = {
    'T1021': ('Remote Services', ('Lateral Movement',)),
    'T1021.001': ('Remote Services: Remote Desktop Protocol', ('Lateral Movement',)),
    'T1021.002': ('Remote Services: SMB/Windows Admin Shares', ('Lateral Movement',)),
    'T1053': ('Scheduled Task/Job', ('Execution', 'Persistence', 'Privilege Escalation')),
    'T1053.005': ('Scheduled Task/Job: Scheduled Task', ('Execution', 'Persistence', 'Privilege Escalation')),
    'T1059.001': ('Command and Scripting Interpreter: PowerShell', ('Execution',)),
    'T1078': ('Valid Accounts', ('Initial Access', 'Persistence', 'Privilege Escalation', 'Stealth')),
    'T1098.007': ('Account Manipulation: Additional Local or Domain Groups', ('Persistence', 'Privilege Escalation')),
    'T1110': ('Brute Force', ('Credential Access',)),
    'T1110.003': ('Brute Force: Password Spraying', ('Credential Access',)),
    'T1136': ('Create Account', ('Persistence',)),
    'T1543': ('Create or Modify System Process', ('Persistence', 'Privilege Escalation')),
    'T1543.003': ('Create or Modify System Process: Windows Service', ('Persistence', 'Privilege Escalation')),
    'T1547': ('Boot or Logon Autostart Execution', ('Persistence', 'Privilege Escalation')),
    'T1567': ('Exfiltration Over Web Service', ('Exfiltration',)),
    'T1567.002': ('Exfiltration Over Web Service: Exfiltration to Cloud Storage', ('Exfiltration',)),
    'T1685': ('Disable or Modify Tools', ('Defense Impairment',)),
    'T1685.005': ('Disable or Modify Tools: Clear Windows Event Logs', ('Defense Impairment',)),
}
RULE_TECHNIQUES = {
    'audit_log_cleared': ('T1685.005',),
    'account_created': ('T1136',),
    'local_admin_added': ('T1098.007',),
    'service_installed': ('T1543.003',),
    'scheduled_task_created': ('T1053.005',),
    'encoded_powershell': ('T1059.001',),
    'repeated_login_failures': ('T1110',),
    'possible_password_spray': ('T1110.003',),
    'login_after_failures': ('T1110', 'T1078'),
    'defender_protection_disabled': ('T1685',),
}
INVENTORY_TECHNIQUES = {'services': 'T1543', 'scheduled_tasks': 'T1053', 'startup_items': 'T1547'}
IOC_FIELDS = {
    'ip': {'ip', 'ips', 'ipaddress', 'ipaddresses', 'src_ip', 'source_ip', 'sourceip', 'sourceaddress', 'dst_ip', 'destinationip',
           'destination_ip', 'destinationaddress', 'remote_ip', 'remoteaddress', 'remoteip', 'clientip', 'clientaddress',
           'id.orig_h', 'id.resp_h', 'ipv4', 'ipv6', 'sourceipaddress', 'destinationipaddress', 'remoteipaddress',
           'clientipaddress', 'destip', 'destaddress', 'hosts', 'observedhosts', 'remotehosts', 'local_ip',
           'gateways', 'dns_servers', 'dhcp_server', 'next_hop', 'dns_answer', 'queryresults', 'remote_hostname'},
    'domain': {'domain', 'domains', 'domainnames', 'queryname', 'query_name', 'dns_query', 'destinationhostname',
               'sourcehostname', 'remote_domain', 'hostname', 'hostnames', 'dnsname', 'fqdn', 'requesthostname',
               'destination_domain', 'dst_domain', 'sni', 'hosts', 'observedhosts', 'remotehosts', 'dns_suffix',
               'dns_answer', 'queryresults', 'remote_hostname'},
    'sha256': {'sha256', 'file_sha256', 'sha256hash', 'sha256hashes'},
    'sha1': {'sha1', 'file_sha1', 'sha1hash', 'sha1hashes'},
    'md5': {'md5', 'file_md5', 'md5hash', 'md5hashes'},
}
IOC_FIELDS = {kind: {column_key(key) for key in keys} for kind, keys in IOC_FIELDS.items()}
HASH_LABELS = {'md5': 'MD5', 'sha1': 'SHA-1', 'sha256': 'SHA-256'}
HASH_SIZES = {'md5': 32, 'sha1': 40, 'sha256': 64}
HASH_BY_SIZE = {size: kind for kind, size in HASH_SIZES.items()}
IOC_TYPE = {'ipv4': 'ip', 'ipv6': 'ip', 'ipaddress': 'ip', 'domainname': 'domain',
            'fqdn': 'domain', 'hostname': 'domain', **{kind: kind for kind in IOC_FIELDS}}
SANDBOX_FIELDS = {
    'analysisstarttime': 'Analysis start time', 'threatscore0100': 'Threat score', 'antivirus': 'Antivirus %',
    'vxfamily': 'Reported family', 'tags': 'Tags', 'submitname': 'Submitted filename',
    'environmentid': 'Environment ID', 'environmentdescription': 'Environment', 'filetype': 'File type',
    'sizeinbytes': 'Size in bytes', 'report': 'Report reference', 'verdict': 'Feed verdict',
    'isurlanalysis': 'URL analysis flag', 'isreliable': 'Feed reliability flag',
    'vtdetect': 'VirusTotal detection count', 'mddetect': 'Detection count',
}
ACCOUNT_DOMAIN_FIELDS = ('targetdomainname', 'subjectdomainname', 'accountdomain', 'accountdomainname', 'userdomain')
ARTIFACT_FIELDS = {
    'Executable path': {'image', 'newprocessname', 'processname', 'parentprocessname', 'parentimage', 'imagepath',
                        'servicefilename', 'binarypath', 'imageloaded', 'applicationname', 'scriptname', 'process_path', 'application'},
    'File path': {'path', 'filename', 'filepath', 'targetfilename', 'originalfilename', 'sourcefile',
                  'destinationfile', 'sourcefilepath', 'targetfilepath', 'relativetargetname', 'log_path'},
    'Submitted filename': {'submitname', 'submittedfilename', 'samplename'},
    'Report reference': {'report', 'reportreference'},
    'SMB share': {'sharename'},
    'Registry path': {'targetobject', 'registrykey', 'registry_key', 'registrypath', 'registry_path', 'keyname'},
    'Object name': {'objectname', 'object_name'},
    'Service': {'servicename', 'service_name'},
    'Scheduled task': {'taskname', 'task_name'},
    'Task definition': {'taskcontent', 'taskxml'},
    'Command line': {'commandline', 'command_line', 'parentcommandline'},
    'Script text': {'scriptblocktext'},
    'Process ID': {'processid', 'process_id', 'newprocessid', 'parentprocessid', 'parent_process_id'},
    'Process GUID': {'processguid', 'parentprocessguid'},
    'Named pipe': {'pipename'},
    'URL': {'url', 'requesturl', 'targeturl', 'destinationurl'},
}
ARTIFACT_FIELDS = {kind: {column_key(key) for key in keys} for kind, keys in ARTIFACT_FIELDS.items()}
INVENTORY_ARTIFACTS = {'services': 'Service', 'scheduled_tasks': 'Scheduled task', 'startup_items': 'Startup entry',
                       'processes': 'Process', 'software': 'Installed software', 'network_adapters': 'Network adapter',
                       'network_activity': 'Network observation'}
DOMAIN_PATTERN = re.compile(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?')
MAX_INTEL_ROWS = 100_000
REVIEW_LABELS = ('Unverified', 'Detection rule match', 'Threat intelligence match')
UPLOADED = 'Uploaded file'
INVESTIGATION = 'Investigation'
RAW_INDICATOR = re.compile(
    r'(?<![\w.-])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32}|(?:[0-9a-f]{0,4}:){2,}[0-9a-f:.]*|(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{1,63})'
    r'(?![\w-]|\.[\w-])', re.IGNORECASE,
)
OBSERVED_HASHES = {
    'md4': ('MD4', 32), 'md5': ('MD5', 32), 'sha1': ('SHA-1', 40),
    'sha224': ('SHA-224', 56), 'sha256': ('SHA-256', 64), 'sha384': ('SHA-384', 96),
    'sha512': ('SHA-512', 128), 'sha512224': ('SHA-512/224', 56), 'sha512256': ('SHA-512/256', 64),
    'sha3224': ('SHA3-224', 56), 'sha3256': ('SHA3-256', 64), 'sha3384': ('SHA3-384', 96),
    'sha3512': ('SHA3-512', 128), 'ripemd160': ('RIPEMD-160', 40), 'whirlpool': ('Whirlpool', 128),
    'blake2b': ('BLAKE2b', 0), 'blake2s': ('BLAKE2s', 0), 'blake3': ('BLAKE3', 0),
    'shake128': ('SHAKE128', 0), 'shake256': ('SHAKE256', 0),
    'imphash': ('IMPHASH', 32), 'authentihash': ('Authentihash', 0), 'ntlm': ('NTLM', 32),
    'ssdeep': ('ssdeep', 0), 'tlsh': ('TLSH', 0), 'pehash': ('PEhash', 0),
    'ja3': ('JA3', 32), 'ja3s': ('JA3S', 32), 'ja4': ('JA4', 0),
    'crc32': ('CRC32', 8),
}
OBSERVED_HASH_FIELDS = {
    key: kind for kind in OBSERVED_HASHES for key in (kind, f'file{kind}', f'{kind}hash', f'{kind}hashes', f'hash{kind}')
}
GENERIC_HASH_FIELDS = {'hash', 'hashes', 'filehash', 'filehashes', 'hashvalue', 'digest', 'checksum'}
LABELED_HASH = re.compile(r'\b([a-z][a-z0-9_/-]{1,24})\s*[=:]\s*["\']?([^\s,",;|<>\[\]{}()\']+)', re.I)
OBSERVED_TOKEN = re.compile(
    r'(?<![\w.-])(?:[0-9a-f]{32,128}|(?:[0-9a-f]{0,4}:){2,}[0-9a-f:.]*|'
    r'(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{1,63})(?![\w-]|\.[\w-])', re.I,
)
TEXT_FIELDS = {'message', 'msg', 'raw', 'description', 'details', 'commandline', 'scriptblocktext',
               'parentcommandline', 'rawoutput'}
TEXT_FILE_SUFFIXES = {'exe', 'dll', 'sys', 'ps1', 'bat', 'cmd', 'vbs', 'js', 'json', 'log', 'txt', 'csv',
                      'evtx', 'xml', 'msi', 'zip', 'tmp', 'config', 'ini', 'dat', 'conf', 'pdf'}
TEXT_URL = re.compile(r'\bhttps?://[^\s<>"\']+', re.I)
OBSERVED_TYPES = {'ip': 'IP address', 'domain': 'Domain'}
OBSERVED_HOST_FIELDS = {'src', 'dst', 'source', 'destination', 'localendpoint', 'remoteendpoint',
                        'localaddr', 'foreignaddr', 'dnsanswers', 'answers', 'query', 'serverip', 'clienthost'}


def review_rank(rule):
    return 2 if rule == 'ioc_match' else 1


def source_origin(source):
    return INVESTIGATION if source.get('kind') in {'windows_event_log', 'windows_inventory'} else UPLOADED


def indicator_origin(item):
    if item['status'] == 'intel_match':
        return f'{UPLOADED} + {INVESTIGATION}'
    return UPLOADED if item['status'] == 'loaded' else INVESTIGATION


def techniques_for(rule, details):
    ids = RULE_TECHNIQUES.get(rule, ())
    if rule == 'lateral_multiple_hosts':
        ids = ('T1021.001',) if details['protocols'] == ['windows-remote-interactive'] else ('T1021',)
    if rule == 'lateral_remote_session':
        event_ids = {item['event_id'] for item in details['activity']}
        if details['protocol'] == 'windows-remote-interactive':
            ids = ('T1021.001',)
        elif event_ids & {'5140', '5145'}:
            ids = ('T1021.002',)
        else:
            ids = ('T1021',)
        ids += tuple(technique for event_id, technique in (
            ('4697', 'T1543.003'), ('4698', 'T1053.005'), ('1102', 'T1685.005')) if event_id in event_ids)
    if rule == 'possible_data_exfiltration':
        if details['cloud_upload']:
            ids = ('T1567.002',)
        elif details['web_upload']:
            ids = ('T1567',)
    if rule in {'inventory_added', 'inventory_changed'}:
        scope = details.get('scope')
        technique = INVENTORY_TECHNIQUES.get(scope)
        if rule == 'inventory_added' and scope == 'accounts':
            technique = 'T1136'
        if technique:
            ids = (technique,)
    return [{'id': code, 'name': ATTACK[code][0], 'tactics': list(ATTACK[code][1]),
             'url': ATTACK_URL + code.replace('.', '/') + '/', 'relation': 'consistent_with'} for code in ids]


def normalize_indicator(kind, value, *, include_local=False):
    if not isinstance(value, str):
        return None
    value = value.strip().lower().replace('[.]', '.')
    if kind == 'ip':
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return None
        ip = getattr(ip, 'ipv4_mapped', None) or ip
        if include_local or not (ip.is_unspecified or ip.is_loopback):
            return kind, str(ip).split('%', 1)[0]
    elif kind in HASH_SIZES and re.fullmatch(rf'[0-9a-f]{{{HASH_SIZES[kind]}}}', value):
        return kind, value
    elif kind == 'domain':
        try:
            domain = value.rstrip('.').encode('idna').decode('ascii')
        except UnicodeError:
            return None
        if len(domain) <= 253 and DOMAIN_PATTERN.fullmatch(domain) and not domain.rsplit('.', 1)[-1].isdigit():
            return kind, domain
    return None


def indicator_values(value):
    values = value if isinstance(value, (tuple, list)) else (value,)
    for item in values:
        if isinstance(item, str):
            yield from (token for token in re.split(r'[,;|\s]+', item.strip()) if token)


def infer_indicator(value, *, include_local=False):
    return (normalize_indicator('ip', value, include_local=include_local)
            or normalize_indicator(HASH_BY_SIZE.get(len(value.strip()), ''), value)
            or normalize_indicator('domain', value))


def observables(record, *, include_local=False):
    fields = columns(record)
    observed = {indicator for kind, keys in IOC_FIELDS.items() for key in keys & fields.keys()
                for token in indicator_values(fields[key])
                if (indicator := normalize_indicator(kind, token, include_local=include_local))}
    for key in ARTIFACT_FIELDS['URL'] & fields.keys():
        value = fields[key]
        if isinstance(value, str):
            try:
                host = urlsplit(value).hostname
            except ValueError:
                continue
            indicator = normalize_indicator('ip', host, include_local=include_local) or normalize_indicator('domain', host)
            if indicator:
                observed.add(indicator)
    hashes = fields.get('hashes')
    if isinstance(hashes, str):
        for algorithm, _, value in (entry.strip().partition('=') for entry in hashes.split(',')):
            if indicator := normalize_indicator(column_key(algorithm), value):
                observed.add(indicator)
    return observed


def matched_in_text(value, intelligence):
    if not intelligence:
        return set()
    body = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, separators=(',', ':'))
    matches = set()
    for match in RAW_INDICATOR.finditer(body.replace('[.]', '.')):
        token = match.group().rstrip('.')
        indicator = infer_indicator(token, include_local=True)
        if indicator in intelligence:
            matches.add(indicator)
    return matches


def analyst_observations(fields, indicators=(), *, inventory=None):
    fields = columns(fields)
    seen = observables(fields, include_local=True) | set(indicators)
    domains = {('Network domain', value) for kind, value in seen if kind == 'domain'}
    for key in ACCOUNT_DOMAIN_FIELDS:
        value = fields.get(key)
        if isinstance(value, str):
            domain = value.strip().casefold()
            if domain not in {'', '-', 'unknown', 'n/a', 'null'}:
                domains.add(('Account domain', domain))
    artifacts = {(kind, fields[key].strip()) for kind, keys in ARTIFACT_FIELDS.items() for key in keys & fields.keys()
                 if isinstance(fields[key], str) and fields[key].strip() not in {'', '-'}}
    artifacts.update(('Process ID', str(fields[key])) for key in ARTIFACT_FIELDS['Process ID'] & fields.keys()
                     if type(fields[key]) is int)
    artifacts.update((HASH_LABELS[kind], value) for kind, value in seen if kind in HASH_LABELS)
    if isinstance(value := fields.get('imphash'), str) and re.fullmatch(r'[0-9a-fA-F]{32}', value.strip()):
        artifacts.add(('IMPHASH', value.strip().lower()))
    hashes = fields.get('hashes')
    if isinstance(hashes, str):
        for entry in hashes.split(','):
            algorithm, _, value = entry.strip().lower().partition('=')
            if algorithm == 'imphash' and re.fullmatch(r'[0-9a-f]{32}', value):
                artifacts.add(('IMPHASH', value))
    name = fields.get('name')
    if inventory in INVENTORY_ARTIFACTS and isinstance(name, str) and name.strip():
        artifacts.add((INVENTORY_ARTIFACTS[inventory], name.strip()))
    return {
        'ip_addresses': sorted(value for kind, value in seen if kind == 'ip'),
        'domains': sorted(domains), 'artifacts': sorted(artifacts),
    }


def observed_hash(key, value):
    shape = OBSERVED_HASHES.get(OBSERVED_HASH_FIELDS.get(column_key(key)))
    value = value.strip()
    if not shape:
        return None
    name, length = shape
    if name == 'ssdeep':
        if re.fullmatch(r'\d+:[a-zA-Z0-9+/]{0,64}:[a-zA-Z0-9+/]{0,64}', value):
            return name, value
    elif name == 'TLSH':
        if re.fullmatch(r'(?:T1)?[0-9a-f]{70}', value, re.I):
            return name, value.upper()
    elif name == 'JA4':
        if re.fullmatch(r'[a-z0-9]{10}_[0-9a-f]{12}_[0-9a-f]{12}', value, re.I):
            return name, value.lower()
    elif (len(value) == length if length else 8 <= len(value) <= 512 and len(value) % 2 == 0):
        if re.fullmatch(r'[0-9a-f]+', value, re.I):
            return name, value.lower()
    return None


def unidentified_hash(value):
    if len(value) in {32, 40, 56, 64, 96, 128} and re.fullmatch(r'[0-9a-f]+', value, re.I):
        return f'{len(value) * 4}-bit hex digest', value.lower()
    return None


def observed_iocs(fields, raw, *, endpoint_host=''):
    """Read indicators from the record itself, independently of the loaded intelligence."""
    fields = columns(fields)
    found = {(OBSERVED_TYPES.get(kind, HASH_LABELS.get(kind)), value)
             for kind, value in observables(fields, include_local=True)}
    for key in ('host', 'computer', 'fqdn'):
        value = fields.get(key)
        if indicator := normalize_indicator('domain', value):
            found.add(('Domain', indicator[1]))
    if indicator := normalize_indicator('domain', endpoint_host):
        found.add(('Domain', indicator[1]))
    for key in OBSERVED_HOST_FIELDS & fields.keys():
        for token in indicator_values(fields[key]):
            indicator = infer_host(token)
            if not indicator and (':' in token or token.startswith('[')):
                try:
                    indicator = infer_host(urlsplit('//' + token).hostname)
                except ValueError:
                    continue
            if indicator:
                found.add((OBSERVED_TYPES[indicator[0]], indicator[1]))
    for key in ACCOUNT_DOMAIN_FIELDS:
        value = fields.get(key)
        if isinstance(value, str) and re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,252}', value.strip(), re.I):
            domain = value.strip().casefold()
            if domain not in {'unknown', 'null'}:
                found.add(('Domain' if '.' in domain else 'Account domain', domain))
    for key in fields.keys() & OBSERVED_HASH_FIELDS.keys():
        for value in indicator_values(fields[key]):
            if item := observed_hash(key, value):
                found.add(item)
    kind = fields.get('type') or fields.get('indicatortype') or fields.get('ioctype')
    if isinstance(kind, str):
        named_type = column_key(kind)
        for key in ('value', 'indicator', 'ioc', 'indicatorvalue', 'iocvalue'):
            for value in indicator_values(fields.get(key)):
                item = (unidentified_hash(value) if named_type in GENERIC_HASH_FIELDS else observed_hash(kind, value))
                if item:
                    found.add(item)
                if (network := IOC_TYPE.get(named_type)) in OBSERVED_TYPES:
                    if item := normalize_indicator(network, value, include_local=True):
                        found.add((OBSERVED_TYPES[network], item[1]))
    for key in GENERIC_HASH_FIELDS & fields.keys():
        values = fields[key]
        algorithm = fields.get('hashalgorithm') or fields.get('hashtype')
        if isinstance(values, dict):
            for algorithm, digests in values.items():
                if isinstance(algorithm, str):
                    for value in indicator_values(digests):
                        if item := observed_hash(algorithm, value):
                            found.add(item)
        else:
            for cell in values if isinstance(values, (tuple, list)) else (values,):
                if not isinstance(cell, str):
                    continue
                for value in indicator_values(cell):
                    item = observed_hash(algorithm, value) if isinstance(algorithm, str) else None
                    if item := item or unidentified_hash(value):
                        found.add(item)
                for match in LABELED_HASH.finditer(cell):
                    if item := observed_hash(*match.groups()):
                        found.add(item)
    texts = [fields[key] for key in TEXT_FIELDS & fields.keys() if isinstance(fields[key], str)]
    if isinstance(raw, str):
        texts.append(raw)
    for body in dict.fromkeys(texts):
        body = body.replace('[.]', '.')
        for match in TEXT_URL.finditer(body):
            try:
                indicator = infer_host(urlsplit(match[0].rstrip(').,;')).hostname)
            except ValueError:
                continue
            if indicator:
                found.add((OBSERVED_TYPES[indicator[0]], indicator[1]))
        labeled = set()
        for match in LABELED_HASH.finditer(body):
            if item := observed_hash(*match.groups()):
                found.add(item)
                labeled.add(item[1].casefold())
        for match in OBSERVED_TOKEN.finditer(body):
            token = match[0].rstrip('.')
            if item := normalize_indicator('ip', token, include_local=True):
                found.add(('IP address', item[1]))
            elif item := unidentified_hash(token):
                if token.casefold() not in labeled:
                    found.add(item)
            elif body[match.start() - 1:match.start()] != '\\' and token.rsplit('.', 1)[-1].casefold() not in TEXT_FILE_SUFFIXES:
                if item := normalize_indicator('domain', token):
                    found.add(('Domain', item[1]))
    labeled_values = {value for name, value in found if not name.endswith('-bit hex digest')}
    return sorted((name, value) for name, value in found
                  if not name.endswith('-bit hex digest') or value not in labeled_values)


def infer_host(value):
    return normalize_indicator('ip', value, include_local=True) or normalize_indicator('domain', value)


def intel_documents(content, suffix):
    if suffix == '.json':
        payload = json.loads(content)
        if isinstance(payload, dict):
            group = next((value for key, value in columns(payload).items()
                          if key in {'indicators', 'iocs', 'records', 'results', 'data'} and isinstance(value, list)), None)
            payload = group if group is not None else [payload]
        if not isinstance(payload, list):
            raise ValueError('IOC JSON needs an indicator object or an array of indicator rows.')
        yield from enumerate(payload, 1)
    elif suffix in {'.jsonl', '.ndjson'}:
        for number, line in enumerate(content.splitlines(), 1):
            if line.strip():
                try:
                    yield number, json.loads(line)
                except (ValueError, RecursionError):
                    yield number, None
    elif suffix in {'.csv', '.tsv', '.txt'}:
        delimiter = table_delimiter(content, '\t' if suffix == '.tsv' else ',')
        for start, _, row in table_rows(content, delimiter):
            yield start, row
    else:
        raise ValueError('Supported IOC list formats are CSV, TSV, JSON, JSONL, and NDJSON.')


def intel_rows(content, fallback_source, suffix='.csv'):
    for index, (line, row) in enumerate(intel_documents(content, suffix), 1):
        if index > MAX_INTEL_ROWS:
            raise ValueError(f'IOC list exceeded the {MAX_INTEL_ROWS:,}-row limit.')
        if not isinstance(row, dict):
            yield line, None, None, {}, False
            continue
        fields = columns(row)
        values = observables(row)
        kind = next((str(fields[key]) for key in ('type', 'indicatortype', 'ioctype') if fields.get(key)), '')
        cell = next((fields[key] for key in ('value', 'indicator', 'ioc', 'indicatorvalue', 'iocvalue')
                     if fields.get(key)), None)
        for value in indicator_values(cell):
            candidate = normalize_indicator(IOC_TYPE.get(column_key(kind), ''), value) if kind else infer_indicator(value)
            if candidate:
                values.add(candidate)
        source = str(fields.get('source') or fields.get('feed') or fallback_source).strip() or fallback_source
        context = {label: str(fields[key]).strip()[:500] for key, label in SANDBOX_FIELDS.items()
                   if key in fields and isinstance(fields[key], (str, int, float, bool)) and str(fields[key]).strip()}
        sandbox = 'verdict' in fields and bool({'analysisstarttime', 'threatscore0100', 'environmentid'} & fields.keys())
        if sandbox:
            context.update({f'Sample {HASH_LABELS[kind]}': value for kind, value in sorted(values) if kind in HASH_LABELS})
        if not values:
            yield line, None, None, {}, False
        for indicator in sorted(values):
            yield line, indicator, source[:200], context, sandbox


def feed_context_lines(entries):
    return [' · '.join((row['reference'], *(f'{key} {value}' for key, value in row['fields'].items()))) for row in entries]


def investigation_outputs(findings):
    techniques = {}
    indicators = {}
    timeline = []
    for finding in findings:
        finding_id = finding['id']
        attack_ids = [technique['id'] for technique in finding['mitre_attack']]
        origins = {ref['origin'] for ref in finding.get('evidence', ()) if ref.get('origin')}
        for technique in finding['mitre_attack']:
            techniques.setdefault(technique['id'], {**technique, 'finding_ids': []})['finding_ids'].append(finding_id)
        matched = {(row['type'], row['value']): row
                   for row in finding['details'].get('matched_indicators', ())}
        for observable in finding['observed_indicators']:
            key = observable['type'], observable['value']
            record = indicators.setdefault(key, {**observable, 'status': 'candidate', 'finding_ids': [],
                                               'attack_ids': set(), 'intel_sources': set(), 'evidence_origins': set()})
            record['finding_ids'].append(finding_id)
            record['attack_ids'].update(attack_ids)
            record['evidence_origins'].update(origins)
            if key in matched:
                match = matched[key]
                record['status'] = 'intel_match'
                record['intel_sources'].update(match['intel_sources'])
                if record.get('priority') != 'high':
                    record['priority'] = match.get('priority', finding['severity'])
                context = record.setdefault('feed_context', [])
                for row in match.get('feed_context', ()):
                    if len(context) < 8 and row not in context:
                        context.append(row)
        timeline.append({key: finding[key] for key in ('first_observed_utc', 'last_observed_utc', 'severity', 'host', 'description')}
                        | {'finding_id': finding_id, 'attack_ids': attack_ids})

    iocs = sorted(indicators.values(), key=lambda row: (row['status'] != 'intel_match', row['type'], row['value']))
    for row in iocs:
        row['attack_ids'] = sorted(row['attack_ids'])
        row['intel_sources'] = sorted(row['intel_sources'])
        row['evidence_origins'] = sorted(row['evidence_origins'])
    latest = datetime.max.replace(tzinfo=timezone.utc)
    timeline.sort(key=lambda item: datetime.fromisoformat(item['last_observed_utc']) if item['last_observed_utc'] else latest)
    return [techniques[key] for key in sorted(techniques)], iocs, timeline


def listed_intelligence(indicators, loaded, context, *, include_candidates=False):
    matches = {(item['type'], item['value']): item for item in indicators if item['status'] == 'intel_match'}
    for (kind, value), labels in loaded.items():
        key = kind, value
        active = context.get(key, [])
        if prior := matches.get(key):
            combined = list(prior.get('feed_context', ()))
            for entry in active:
                if entry not in combined:
                    combined.append(entry)
            matches[key] = {**prior, 'intel_sources': sorted(labels.union(prior['intel_sources'])),
                            'feed_context': combined}
        else:
            matches[key] = {'type': kind, 'value': value, 'status': 'loaded', 'finding_ids': [], 'attack_ids': [],
                            'intel_sources': sorted(labels), 'feed_context': active}
    if include_candidates:
        for item in indicators:
            matches.setdefault((item['type'], item['value']), item)
    order = {'intel_match': 0, 'loaded': 1, 'candidate': 2}
    return sorted(matches.values(), key=lambda item: (order[item['status']], item['type'], item['value']))


def write_report_json(report, stream):
    json.dump(report, stream, indent=2, allow_nan=False)
    stream.write('\n')
