"""Host identification, evidence coverage, and read-only web and Linux log triage."""

import ipaddress
import re
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone

from forensic_columns import columns
from forensic_tasks import check_cancel


PROFILES = {
    'auto': 'Automatic / broad triage',
    'web': 'Web server compromise',
    'identity': 'Account compromise',
    'malware': 'Malware and persistence',
    'lateral': 'Lateral movement',
    'exfiltration': 'Data exfiltration',
    'cloud': 'Cloud and containers',
    'application': 'Application or database',
}
PLATFORMS = ('Windows', 'Linux', 'macOS', 'BSD/Unix', 'Network OS', 'Other')
ROLES = ('Workstation', 'Server', 'Web server', 'Domain controller', 'Database server',
         'Mail server', 'Network device', 'Cloud or container')
CHECKS = {
    'identity': ('Authentication and account changes', 'Collect sign-in, directory, MFA, VPN and privilege-change logs.'),
    'windows': ('Windows event telemetry', 'Collect Security, System, Sysmon, PowerShell and relevant application events.'),
    'linux': ('Linux audit and system telemetry', 'Collect auditd, journal, auth, sudo and kernel logs and record the distribution version.'),
    'web': ('HTTP access', 'Collect web access logs from the origin, reverse proxy, CDN and load balancer.'),
    'web_errors': ('Web application, error and WAF logs', 'Collect application error, web server error and WAF logs for the incident window.'),
    'execution': ('Process and script execution', 'Collect process creation, parent process, command line and script activity.'),
    'persistence': ('Persistence and configuration', 'Collect services, scheduled tasks, startup entries, cron, systemd and configuration history.'),
    'endpoint': ('Endpoint protection', 'Collect EDR or antivirus alerts, protection state and response actions.'),
    'network': ('Network, DNS and remote access', 'Collect DNS, firewall, proxy, connection and remote-access logs.'),
    'transfer': ('File and data transfer', 'Collect egress flows with byte counts, upload logs and file access or DLP records.'),
    'files': ('Files, disk and integrity', 'Collect file metadata and hashes, filesystem journals, and read-only disk artifacts where available.'),
    'memory': ('Volatile memory', 'Acquire memory if appropriate and review processes, modules, command lines and sockets.'),
    'inventory': ('Host and software inventory', 'Collect the evidence host name, OS version/build, installed software and system configuration.'),
    'os_version': ('Operating system version', 'Collect the affected host’s product version and build from inventory or os-release.'),
    'timestamps': ('Timeline timestamps', 'Verify incident-window coverage, time zone, clock skew and source retention.'),
    'application': ('Application and database audit', 'Collect application, database query and access audit logs.'),
    'cloud': ('Cloud and container audit', 'Collect control-plane, identity, workload, container and storage access audit logs.'),
    'mail': ('Email and collaboration', 'Collect relevant sign-in, message trace, mailbox audit and gateway records.'),
}
PRIORITIES = {
    'web': ('web', 'web_errors', 'application', 'network', 'transfer', 'files'),
    'identity': ('identity', 'windows', 'linux', 'cloud', 'network'),
    'malware': ('execution', 'endpoint', 'persistence', 'files', 'memory'),
    'lateral': ('identity', 'network', 'execution', 'windows', 'linux'),
    'exfiltration': ('transfer', 'network', 'files', 'cloud', 'application'),
    'cloud': ('cloud', 'identity', 'application', 'transfer'),
    'application': ('application', 'web', 'web_errors', 'identity', 'transfer'),
}
ROLE_CHECKS = {
    'Web server': PRIORITIES['web'], 'Domain controller': PRIORITIES['identity'],
    'Database server': PRIORITIES['application'], 'Mail server': ('mail', 'identity'),
    'Network device': ('network', 'transfer'), 'Cloud or container': PRIORITIES['cloud'],
}
HTTP_METHODS = frozenset('GET HEAD POST PUT PATCH DELETE OPTIONS CONNECT TRACE PROPFIND MKCOL REPORT'.split())
ACCESS = re.compile(r'^(?P<client>\S+) \S+ (?P<user>\S+) \[(?P<stamp>[^\]]+)\] '
                    r'"(?P<method>[A-Z]+) (?P<target>\S+) HTTP/[0-9.]+" (?P<status>[1-5]\d\d) (?P<size>\d+|-)'
                    r'(?: |$)')
HTTP_DATE = re.compile(r'(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{4})')
MONTHS = {name: number for number, name in enumerate('jan feb mar apr may jun jul aug sep oct nov dec'.split(), 1)}
AUDIT = re.compile(r'^(?:node=(?P<host>\S+) )?type=(?P<kind>[A-Z_0-9]+) '
                   r'msg=audit\((?P<seconds>\d+(?:\.\d+)?):(?P<serial>\d+)\):(?P<body>.*)$')
AUDIT_FIELD = re.compile(r'\b(acct|addr|exe|res|success|op)=(?:"([^"]*)"|([^\s\'"]+))')
LINUX_DISTRO = re.compile(r'\b(?:linux|ubuntu|debian|fedora|centos|rhel|red hat|rocky|alma|alpine|suse|arch|oracle linux)\b', re.I)
WEB_PROVIDER = re.compile(r'\b(?:nginx|apache(?: httpd)?|iis|w3svc|httpd|microsoft-iis|modsecurity)\b', re.I)
SYSLOG = re.compile(r'^(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+|[A-Z][a-z]{2} +\d{1,2} \d\d:\d\d:\d\d) '
                    r'(?P<host>\S+) (?P<service>sudo|systemd|crond?|kernel|auditd|useradd|usermod|userdel)'
                    r'(?:\[\d+\])?: (?P<message>.*)$')
WEB_ERROR = re.compile(r'^\d{4}/\d{2}/\d{2} \d\d:\d\d:\d\d \[(?:error|crit|alert|emerg)\] \d+#\d+:')


def value(fields, *keys):
    for key in keys:
        item = fields.get(key)
        if isinstance(item, (str, int)) and not isinstance(item, bool):
            text = ''.join(char for char in str(item)[:180] if char.isprintable()).strip()
            if text.casefold() not in {'', '-', 'unknown', 'auto', 'n/a', 'null'}:
                return text
    return ''


def host_key(host):
    return host.casefold().rstrip('.')


def platform_name(name):
    if re.search(r'\bwindows\b', name, re.I):
        return 'Windows'
    if LINUX_DISTRO.search(name):
        return 'Linux'
    if re.search(r'\b(?:macos|darwin|mac os)\b', name, re.I):
        return 'macOS'
    if re.search(r'\b(?:bsd|freebsd|openbsd|solaris|aix|unix)\b', name, re.I):
        return 'BSD/Unix'
    return name if name in PLATFORMS else ''


def os_release(content):
    fields = {}
    for line in content.splitlines():
        key, sep, text = line.strip().partition('=')
        if sep and key in {'ID', 'NAME', 'PRETTY_NAME', 'VERSION', 'VERSION_ID', 'BUILD_ID'}:
            fields[key] = text.strip().strip('"\'')
    if not fields.keys() & {'ID', 'NAME', 'PRETTY_NAME'}:
        raise ValueError('No operating system identity fields were found in os-release.')
    return {'os_family': 'Linux', 'os_name': fields.get('PRETTY_NAME') or fields.get('NAME') or fields['ID'],
            'os_version': fields.get('VERSION_ID') or fields.get('VERSION'), 'os_build': fields.get('BUILD_ID')}


def web_text(line, *, focused=False):
    match = ACCESS.match(line)
    if not match and focused:
        name, _, request = line.partition(' ')
        if '.' in name and re.fullmatch(r'[A-Za-z0-9.-]{1,253}(?::\d{1,5})?', name):
            match = ACCESS.match(request)
    if not match and WEB_ERROR.match(line):
        return {'evidence_type': 'web_error', 'provider': 'nginx',
                'timestamp': line[:19].replace('/', '-').replace(' ', 'T')}
    if not match or match['method'] not in HTTP_METHODS:
        return None
    stamp = HTTP_DATE.fullmatch(match['stamp'])
    timestamp = ''
    if stamp and stamp[2].casefold() in MONTHS:
        timestamp = f'{stamp[3]}-{MONTHS[stamp[2].casefold()]:02d}-{stamp[1]}T{stamp[4]}{stamp[5]}'
    return {'evidence_type': 'http_access', 'timestamp': timestamp, 'src_ip': match['client'],
            'user': match['user'], 'method': match['method'], 'request_path': match['target'],
            'http_status': match['status'], 'response_bytes': match['size']}


def w3c_rows(content):
    """Parse selected W3C fields without presuming that every W3C log came from IIS."""
    headers, software = [], ''
    for number, line in enumerate(content.splitlines(), 1):
        check_cancel()
        if line.startswith('#Software:'):
            software = line.partition(':')[2].strip()[:180]
        elif line.startswith('#Fields:'):
            headers = line.partition(':')[2].split()
        elif line and not line.startswith('#'):
            values = line.split()
            if not headers or len(values) != len(headers):
                yield f'line {number}', line
                continue
            row = dict(zip(headers, values))
            row.update({'provider': software, '_source_text': line})
            if row.get('date') and row.get('time'):
                row['timestamp'] = f"{row['date']}T{row['time']}Z"
            yield f'line {number}', row


def linux_text(line):
    if match := AUDIT.match(line):
        fields = {key: quoted or plain for key, quoted, plain in AUDIT_FIELD.findall(match['body'])}
        try:
            stamp = datetime.fromtimestamp(float(match['seconds']), timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            stamp = ''
        return {'evidence_type': 'linux_audit', 'host': match['host'], 'timestamp': stamp,
                'audit_type': match['kind'], 'audit_serial': match['serial'], 'user': fields.get('acct'),
                'src_ip': fields.get('addr'), 'path': fields.get('exe'), 'audit_result': fields.get('res') or fields.get('success'),
                'audit_operation': fields.get('op', '')}
    if match := SYSLOG.match(line):
        return {'evidence_type': 'linux_syslog', **match.groupdict(), 'provider': match['service']}
    return None


def http_fields(fields):
    method = value(fields, 'csmethod', 'httpmethod', 'requestmethod', 'method').upper()
    status = value(fields, 'scstatus', 'httpstatus', 'statuscode', 'responsestatus', 'status')
    target = value(fields, 'csuristem', 'requestpath', 'uristem', 'requesturi', 'url', 'uri', 'path')
    if method in HTTP_METHODS and re.fullmatch(r'[1-5]\d\d', status) and target:
        return {'method': method, 'status': int(status), 'path': target.split('?', 1)[0],
                'ip': value(fields, 'cip', 'clientip', 'clientaddress', 'srcip', 'remoteaddr', 'remoteip')}
    return None


def structured_profile(data):
    if data.get('event_id') and data.get('channel'):
        return
    fields = columns(data)
    if value(fields, 'message'):
        # The full journal message is needed for markers near the end of an audit line.
        parsed = linux_text(fields['message']) if isinstance(fields['message'], str) else None
        if parsed:
            data.update({key: item for key, item in parsed.items() if item})
    if fields.get('hostname') and not data.get('host'):
        data['host'] = fields['hostname']
    if fields.get('syslogidentifier') or fields.get('bootid'):
        data['evidence_type'] = data.get('evidence_type') or 'linux_journal'
        if not data.get('timestamp') and (stamp := value(fields, 'realtimetimestamp')).isdigit():
            try:
                data['timestamp'] = datetime.fromtimestamp(int(stamp) / 1_000_000, timezone.utc).isoformat()
            except (OverflowError, OSError, ValueError):
                pass
    if web := http_fields(fields):
        data.update({'evidence_type': 'http_access', 'host': data.get('host') or value(fields, 'scomputername', 'serverhostname'),
                     'src_ip': web['ip'], 'request_path': web['path'], 'http_status': web['status'],
                     'user': data.get('user') or value(fields, 'csusername', 'remoteuser')})


def analyze_activity(case, ref, fields):
    if value(fields, 'evidencetype') == 'http_access' and (web := http_fields(fields)):
        if ref.timestamp and web['status'] in {401, 403}:
            try:
                address = str(ipaddress.ip_address(web['ip']))
            except ValueError:
                return
            case.web_denials.append((ref, address, web['path']))
    kind = value(fields, 'audittype')
    if kind == 'DAEMON_END':
        case.finding('linux_audit_stopped', 'medium', 'Linux audit recorded the audit daemon stopping.', ref)
    elif kind in {'ADD_USER', 'DEL_USER', 'ADD_GROUP', 'DEL_GROUP', 'USER_CHAUTHTOK'} and value(fields, 'auditresult') == 'success':
        case.finding('linux_identity_change', 'low', 'Linux audit recorded a successful account or group change.',
                     ref, details={'audit_type': kind})
    elif kind == 'CONFIG_CHANGE' and value(fields, 'auditresult') in {'success', 'yes', '1'}:
        case.finding('linux_audit_config_change', 'low', 'Linux audit recorded a successful audit configuration change.', ref)


def correlate_web(case):
    """Surface bursts of denials across distinct paths as triage leads."""
    windows = defaultdict(deque)
    interval = timedelta(minutes=case.args.auth_window_minutes)
    for ref, address, path in sorted(case.web_denials, key=lambda item: item[0].timestamp):
        check_cancel()
        key = (host_key(ref.host) or ref.source_id, address)
        window = windows[key]
        while window and window[0][0].timestamp < ref.timestamp - interval:
            window.popleft()
        window.append((ref, path))
        # Only retain a small bounded sample of each client's requests.
        if len(window) > 64:
            window.popleft()
        if len(window) >= case.args.auth_threshold and len({target for _, target in window}) >= 3:
            case.finding('web_access_denial_burst', 'medium',
                         'One client received repeated HTTP access denials across multiple paths.', *(item for item, _ in window),
                         details={'client_ip': address, 'requests': len(window), 'paths': sorted({target for _, target in window})})
            window.clear()


def record_profile(source, ref, fields, inventory):
    fields = columns(fields)
    hint = source.get('analyst_metadata', {})
    if hint.get('host') and host_key(hint['host']) != host_key(ref.host):
        hint = {}
    entries = source.setdefault('host_evidence', {})
    item = entries.setdefault(host_key(ref.host), {'host': ref.host, 'platforms': [], 'roles': [], 'versions': [],
                                                    'os_names': [], 'builds': [], 'records': 0, 'checks': Counter()})
    item['records'] += 1
    for nested in ('operatingsystem', 'os'):
        if isinstance(details := fields.get(nested), dict):
            details = columns(details)
            fields.setdefault('osname', value(details, 'name', 'caption', 'prettyname'))
            fields.setdefault('osversion', value(details, 'version', 'versionid'))
            fields.setdefault('osbuild', value(details, 'build', 'buildnumber'))
            fields.setdefault('osfamily', value(details, 'family', 'platform'))
    provider = value(fields, 'provider', 'syslogidentifier', 'service', 'source')
    channel = value(fields, 'channel', 'logname').casefold()
    event = value(fields, 'eventid', 'id')
    label = value(fields, 'evidencetype', 'logtype', 'category').casefold()
    kind = source['kind']
    os_name = value(fields, 'osname', 'operatingsystem', 'os', 'oscaption')
    platform = platform_name(value(fields, 'osfamily', 'platform') or os_name)
    platform_origin = 'Evidence' if platform else 'Inferred'
    if not platform:
        if (kind in {'windows_event_log', 'windows_inventory', 'windows_event_export', 'windows_event_xml'} or
                label == 'windows_event_csv' or
                ('windows' in provider.casefold() and (channel or WEB_PROVIDER.search(provider))) or
                'internet information services' in provider.casefold()):
            platform = 'Windows'
        elif label in {'linux_audit', 'linux_journal', 'linux_syslog'}:
            platform = 'Linux'
    declared_role = value(fields, 'hostrole', 'serverrole', 'servertype')
    role = next((role for role in ROLES if role.casefold() == declared_role.casefold()), '')
    role_origin = 'Evidence' if role else 'Inferred'
    web_provider = WEB_PROVIDER.search(provider) or 'internet information services' in provider.casefold()
    http = label == 'http_access'
    if fields.get('webserver') is True or inventory == 'services' and value(fields, 'name').casefold() == 'w3svc':
        entry = {'value': 'Web server', 'origin': 'Evidence'}
        if entry not in item['roles']:
            item['roles'].append(entry)
    if not role and (http or web_provider):
        role = 'Web server'
    for key, evidence, evidence_origin, analyst in (
        ('platforms', platform, platform_origin, hint.get('platform')), ('roles', role, role_origin, hint.get('role')),
        ('os_names', os_name, 'Evidence', None),
        ('versions', value(fields, 'osversion', 'operatingsystemversion'), 'Evidence', hint.get('version')),
        ('builds', value(fields, 'osbuild', 'osbuildnumber'), 'Evidence', None),
    ):
        if source['role'] == 'baseline':
            evidence_origin = 'Baseline' if evidence_origin == 'Evidence' else 'Baseline inference'
        for text, origin in ((evidence, evidence_origin), (analyst, 'Analyst')):
            entry = {'value': text, 'origin': origin}
            if text and entry not in item[key] and len(item[key]) < 16:
                item[key].append(entry)
    if source['role'] == 'baseline':
        return
    seen = {'timestamps'} if ref.timestamp is not None else set()
    if channel and (platform == 'Windows' or channel in {'security', 'system'}):
        seen.add('windows')
    if label in {'linux_audit', 'linux_journal', 'linux_syslog'}:
        seen.add('linux')
    if http:
        seen.add('web')
    if (web_provider and ('error' in label or 'waf' in label)
            or label in {'waf', 'web_error', 'web_error_log', 'application_error', 'modsecurity'}):
        seen.add('web_errors')
    if (label in {'ssh', 'authentication', 'sign_in', 'identity', 'vpn', 'kerberos'}
            or label in {'linux_syslog', 'linux_journal'} and provider.casefold() in {'sudo', 'sshd', 'useradd', 'usermod', 'userdel'}
            or value(fields, 'audittype') in {'USER_LOGIN', 'USER_AUTH', 'USER_ACCT', 'ADD_USER', 'DEL_USER', 'USER_CHAUTHTOK'}
            or channel == 'security' and event in {'4624', '4625', '4648', '4672', '4720', '4726', '4732', '4768', '4769'}):
        seen.add('identity')
    if (inventory == 'processes' or 'process' in label or value(fields, 'audittype') in {'EXECVE', 'USER_CMD'}
            or value(fields, 'newprocessname', 'scriptblocktext') or 'powershell' in channel
            or 'sysmon' in channel and event == '1'):
        seen.add('execution')
    if (inventory in {'services', 'scheduled_tasks', 'startup_items'} or label in {'cron', 'systemd', 'service', 'startup'}
            or label in {'linux_syslog', 'linux_journal'} and provider.casefold() in {'systemd', 'cron', 'crond'}
            or value(fields, 'taskname', 'servicename') or event in {'4698', '7045'} and bool(channel)):
        seen.add('persistence')
    if ('defender' in channel or label in {'edr', 'antivirus', 'malware_alert'}):
        seen.add('endpoint')
    if (inventory in {'network_activity', 'network_adapters'} or label in {'network', 'network_flow', 'dns', 'firewall', 'vpn'}
            or value(fields, 'queryname', 'destinationip', 'idresph') or channel == 'security' and event in {'5156', '5157'}):
        seen.add('network')
    if value(fields, 'bytessent', 'outboundbytes', 'origbytes') or label in {'file_transfer', 'dlp', 'upload'}:
        seen.update(('network', 'transfer'))
    if (label in {'file', 'file_integrity', 'filesystem', 'disk_artifact'} or value(fields, 'targetfilename', 'filepath', 'sha256')
            or value(fields, 'audittype') == 'PATH'):
        seen.add('files')
    if kind == 'memory_image':
        seen.add('memory')
    if inventory or os_name or value(fields, 'osversion') or label == 'host_inventory':
        seen.add('inventory')
    if value(fields, 'osversion', 'operatingsystemversion', 'osbuild', 'osbuildnumber'):
        seen.add('os_version')
    if label in {'database', 'database_audit', 'application', 'application_audit', 'application_error'}:
        seen.add('application')
    if label in {'cloud_audit', 'cloudtrail', 'kubernetes_audit', 'container_audit', 'azure_activity'} or value(fields, 'eventsource').endswith('.amazonaws.com'):
        seen.add('cloud')
    if label in {'email', 'email_audit', 'mailbox_audit', 'mail_trace', 'email_gateway'}:
        seen.add('mail')
    item['checks'].update(seen)


def investigation_profile(selection, sources):
    groups = {}
    for source in sources:
        check_cancel()
        for key, observation in source.get('host_evidence', {}).items():
            host = groups.setdefault(key or source['id'], {'host': observation['host'], 'sources': [], 'checks': {},
                                                           'roles': [], 'platforms': [], 'versions': [],
                                                           'os_names': [], 'builds': []})
            host['sources'].append(source['id'])
            for field in ('roles', 'platforms', 'versions', 'os_names', 'builds'):
                for item in observation[field]:
                    if item not in host[field]:
                        host[field].append(item)
            for check, count in observation['checks'].items():
                status = host['checks'].setdefault(check, {'records': 0, 'sources': [], 'partial': False})
                status['records'] += count
                status['sources'].append(source['id'])
                status['partial'] |= source.get('status') not in {None, 'complete'}
    rows = []
    hosts = list(groups.values())
    if not hosts:
        hosts = [{'host': '', 'sources': [], 'checks': {}, 'roles': [], 'platforms': [], 'versions': [],
                  'os_names': [], 'builds': []}]
    for host in hosts:
        platform = {item['value'] for item in host['platforms']}
        priorities = tuple(PRIORITIES.get(selection, ())) + tuple(
            check for item in host['roles'] for check in ROLE_CHECKS.get(item['value'], ()))
        priorities += tuple(key for name, key in (('Windows', 'windows'), ('Linux', 'linux')) if name in platform)
        planned = dict.fromkeys((*priorities, *CHECKS))
        for check in planned:
            title, next_step = CHECKS[check]
            entry = host['checks'].get(check, {})
            if (not entry and check not in priorities and platform and
                    (check == 'windows' and 'Windows' not in platform or check == 'linux' and 'Linux' not in platform)):
                continue
            state = 'Evidence needed'
            if entry:
                state = 'Evidence seen · source gaps' if entry['partial'] else 'Evidence seen'
            elif check == 'os_version' and any(item['origin'] == 'Analyst' for item in host['versions']):
                state = 'Analyst supplied'
            rows.append({'host': host['host'], 'scope_sources': host['sources'], 'check': title, 'state': state,
                         'priority': 'Focused' if check in priorities else 'Standard', 'records': entry.get('records', 0),
                         'sources': entry.get('sources', []), 'next_step': next_step})
    return {'selection': selection, 'name': PROFILES.get(selection, PROFILES['auto']),
            'hosts': list(groups.values()), 'coverage': rows}


def profile_values(host, *fields):
    return ' / '.join(dict.fromkeys(f"{entry['value']} ({entry['origin'].lower()})"
                                    for key in fields for entry in host[key]))
