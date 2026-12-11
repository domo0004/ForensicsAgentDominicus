"""Read-only Windows inventory and evidence attribution."""

import re
import subprocess
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import datetime
from itertools import chain
from pathlib import Path

from forensic_snapshots import EventXmlBuilder
from forensic_tasks import check_cancel
from forensic_windows import powershell_query


SECTIONS = {
    'hosts': ('Hosts', 'Host Inventory', (('host', 'Host name', 165), ('os_name', 'Operating system', 170),
                                         ('os_version', 'Version', 105), ('os_build', 'Build', 80),
                                         ('captured_utc', 'Observed UTC', 175),
                                         ('provenance', 'Evidence type', 180))),
    'network_adapters': ('Adapters', 'Network Adapters',
                         (('host', 'Host', 135), ('name', 'Adapter', 170), ('mac_address', 'MAC address', 155),
                          ('state', 'State', 100), ('description', 'Description', 200))),
    'network_activity': ('Network Activity', 'Network Activity',
                         (('network_category', 'Category', 125), ('name', 'Observation', 180),
                          ('local_endpoint', 'Local / Source', 145), ('remote_endpoint', 'Remote / Destination', 155),
                          ('process_name', 'Process', 105), ('state', 'State', 100),
                          ('captured_utc', 'Observed UTC', 155))),
    'software': ('Software', 'Installed Software',
                 (('name', 'Application', 155), ('version', 'Version', 76), ('publisher', 'Publisher', 125),
                  ('installed_utc', 'Install event UTC', 155), ('host', 'Host', 115),
                  ('install_date', 'Registry date', 115), ('signature_status', 'Signature', 105),
                  ('certificate_subject', 'Signer certificate', 185))),
    'scheduled_tasks': ('Tasks', 'Scheduled Tasks',
                        (('name', 'Task path', 175), ('created_utc', 'Creation event UTC', 155),
                         ('created_by', 'Created by', 135), ('host', 'Host', 115), ('registration_date', 'Registered date', 150),
                         ('author', 'Declared author', 130), ('run_as', 'Run as', 140), ('command_line', 'Action', 185))),
    'startup_items': ('Startup', 'Startup Entries',
                     (('name', 'Startup item', 145), ('command_line', 'Command or file', 200),
                      ('startup_location', 'Location', 155), ('host', 'Host', 115), ('binary_version', 'File version', 120),
                      ('signature_status', 'Signature', 100), ('certificate_subject', 'Signer certificate', 180))),
}
DETAIL_FIELDS = {
    'host': 'Host name', 'name': 'Item', 'version': 'Version', 'publisher': 'Declared publisher',
    'mac_address': 'MAC address', 'state': 'State', 'description': 'Description',
    'installed_utc': 'Installation audit time (UTC)', 'install_date': 'Registry install or service date',
    'created_utc': 'Creation audit time (UTC)', 'created_by': 'Creating account', 'author': 'Declared task author',
    'registration_date': 'Declared registration date', 'run_as': 'Run-as account', 'command_line': 'Command or action',
    'startup_location': 'Startup location', 'path': 'Path', 'installation_scope': 'Registration source',
    'binary_version': 'File version', 'signature_path': 'Signature checked on', 'signature_status': 'Signature status',
    'certificate_subject': 'Signer certificate subject', 'certificate_issuer': 'Certificate issuer',
    'certificate_thumbprint': 'Certificate thumbprint', 'certificate_not_before': 'Certificate valid from (UTC)',
    'certificate_not_after': 'Certificate valid through (UTC)', 'captured_utc': 'Observed (UTC)',
    'provenance': 'Evidence type', 'source_id': 'Source ID', 'location': 'Record location',
    'audit_reference': 'Audit evidence', 'os_family': 'OS family', 'os_name': 'Operating system',
    'os_version': 'OS version', 'os_build': 'OS build', 'host_role': 'Host role',
}
NETWORK_FIELDS = {
    'network_category': 'Network category', 'collector': 'Collector or channel', 'protocol': 'Protocol',
    'local_ip': 'Local or source IP', 'local_port': 'Local or source port',
    'remote_ip': 'Remote or destination IP', 'remote_port': 'Remote or destination port',
    'local_endpoint': 'Local or source endpoint', 'remote_endpoint': 'Remote or destination endpoint',
    'remote_hostname': 'Remote name', 'direction': 'Reported direction', 'process_id': 'Process ID',
    'process_name': 'Process name', 'process_path': 'Process path', 'connection_created': 'Connection creation (UTC)',
    'interface': 'Interface', 'interface_index': 'Interface index', 'ip_addresses': 'Interface IP addresses',
    'prefix_length': 'Prefix length', 'subnet_masks': 'Subnet masks', 'gateways': 'Gateways',
    'dns_servers': 'DNS servers', 'dns_suffix': 'DNS suffix', 'dns_query': 'DNS name', 'dns_answer': 'DNS answer',
    'record_type': 'DNS record type', 'ttl_seconds': 'DNS TTL (seconds)', 'dhcp_enabled': 'DHCP enabled',
    'dhcp_server': 'DHCP server', 'lease_start_utc': 'DHCP lease start (UTC)', 'lease_end_utc': 'DHCP lease end (UTC)',
    'destination_prefix': 'Destination prefix', 'next_hop': 'Next hop', 'route_metric': 'Route metric',
    'bytes_sent': 'Bytes sent', 'bytes_received': 'Bytes received', 'log_path': 'Firewall log path',
    'user': 'Account', 'event_id': 'Windows event ID', 'raw_output': 'Command output preview',
}
DETAIL_FIELDS.update(NETWORK_FIELDS)
METADATA_FIELDS = set(DETAIL_FIELDS) - {
    'host', 'captured_utc', 'provenance', 'source_id', 'location', 'audit_reference', 'installed_utc', 'created_utc', 'created_by',
}
AUDIT_CHANNELS = {'Security': {'4698'}, 'Application': {'1033'}}
CERTIFICATE_FIELDS = ('signature_path', 'signature_status', 'certificate_subject', 'certificate_issuer',
                      'certificate_thumbprint', 'certificate_not_before', 'certificate_not_after', 'binary_version')
EXPORT_FIELDS = {
    'hosts': ('host', 'os_name', 'os_version', 'os_build', 'captured_utc', 'provenance', 'os_family', 'host_role'),
    'network_adapters': ('host', 'name', 'mac_address', 'state', 'description', 'captured_utc', 'provenance'),
    'network_activity': ('network_category', 'name', 'host', 'captured_utc', 'state', 'local_endpoint', 'remote_endpoint',
                         'process_name', 'process_id', 'process_path', 'protocol', 'direction', 'collector', 'event_id',
                         'provenance', 'description', 'mac_address',
                         *(key for key in NETWORK_FIELDS if key not in {'network_category', 'local_endpoint', 'remote_endpoint',
                            'process_name', 'process_id', 'process_path', 'protocol', 'direction', 'collector', 'event_id'})),
    'software': ('host', 'name', 'version', 'publisher', 'installed_utc', 'install_date', 'installation_scope', 'path',
                 *CERTIFICATE_FIELDS, 'captured_utc', 'provenance'),
    'scheduled_tasks': ('host', 'name', 'created_utc', 'created_by', 'registration_date', 'author',
                        'run_as', 'state', 'command_line', 'path', 'captured_utc', 'provenance'),
    'startup_items': ('host', 'name', 'startup_location', 'command_line', 'path',
                      *CERTIFICATE_FIELDS, 'captured_utc', 'provenance'),
}


def collect_inventory():
    network, issue = None, ''
    try:
        network_script = Path(__file__).with_name('forensic_network.ps1').read_text(encoding='utf-8')
        network = powershell_query(network_script, {}, timeout=45)
        if (not isinstance(network, dict) or not isinstance(network.get('network_activity'), list)
                or not isinstance(network.get('issues'), list) or not network.get('host') or not network.get('captured_at')):
            raise ValueError('Windows returned an invalid network activity response.')
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        issue, network = f'Network activity: {exc}', None

    script = Path(__file__).with_name('forensic_inventory.ps1').read_text(encoding='utf-8')
    try:
        result = powershell_query(script, {}, timeout=120)
        if (not isinstance(result, dict) or not isinstance(result.get('inventory'), dict)
                or not isinstance(result.get('issues'), list)):
            raise ValueError('Windows returned an invalid inventory response.')
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        if network is None:
            raise
        result = {'host': network['host'], 'captured_at': network['captured_at'], 'inventory': {},
                  'issues': [f'Host inventory: {exc}']}
    if network is not None:
        result['inventory']['network_activity'] = [{**item, 'observed_at': network['captured_at']}
                                                   if isinstance(item, dict) else item for item in network['network_activity']]
        result['issues'].extend(network['issues'])
    elif issue:
        result['issues'].append(issue)
    return result


def text(value, limit=2048):
    return value.strip()[:limit] if isinstance(value, str) else ''


def mac(value):
    compact = re.sub(r'[-:.]', '', text(value))
    if re.fullmatch('[0-9a-fA-F]{12}', compact):
        return ':'.join(compact[index:index + 2].upper() for index in range(0, 12, 2))
    return text(value)


def iso_date(value):
    value = text(value)
    if re.fullmatch('[0-9]{8}', value):
        try:
            return datetime.strptime(value, '%Y%m%d').date().isoformat()
        except ValueError:
            pass
    return value


def inventory_item(kind, item, evidence, provenance='Inventory snapshot'):
    row = {key: text(item[key]) for key in METADATA_FIELDS & item.keys()}
    if kind == 'network_adapters':
        row['mac_address'] = mac(item.get('mac_address'))
    if kind == 'network_activity':
        for key in NETWORK_FIELDS.keys() & item.keys():
            value = item[key]
            row[key] = text(str(value)) if type(value) in {str, int, bool} else ''
        if row.get('mac_address'):
            row['mac_address'] = mac(row['mac_address'])
        row['local_endpoint'] = network_endpoint(row.get('local_ip'), row.get('local_port'))
        row['remote_endpoint'] = network_endpoint(row.get('remote_ip') or row.get('remote_hostname'), row.get('remote_port'))
        if row.get('raw_output') and len(item['raw_output']) > len(row['raw_output']):
            row['raw_output'] += '\n… Full command output is preserved in Logs Investigated.'
    if kind == 'software':
        row['install_date'] = iso_date(item.get('install_date'))
    if kind == 'scheduled_tasks':
        for key, value in task_definition(item.get('task_xml')).items():
            if value:
                row[key] = text(value)
        if not row.get('command_line'):
            row['command_line'] = row.get('path', '')
    if kind == 'startup_items' and not row.get('startup_location'):
        row['startup_location'] = text(item.get('location'))
    return {**row, 'kind': kind, 'host': evidence.host, 'captured_utc': utc_text(evidence.timestamp),
            'source_id': evidence.source_id, 'location': evidence.location or 'JSON root', 'provenance': provenance,
            '_time': evidence.timestamp}


def utc_text(value):
    return value.isoformat().replace('+00:00', 'Z') if value else ''


def network_endpoint(address, port):
    if not address:
        return ''
    if not port:
        return address
    return f'[{address}]:{port}' if ':' in address else f'{address}:{port}'


WFP_ACTIVITY = {'5152': 'Dropped packet', '5153': 'Dropped packet', '5154': 'Listening permitted',
                '5155': 'Listening blocked', '5156': 'Connection permitted', '5157': 'Connection blocked',
                '5158': 'Bind permitted', '5159': 'Bind blocked'}


def read_network_event(row, fields, evidence, group, event_id, transfer):
    def first(*keys):
        return next((text(str(fields[key]), 1000) for key in keys
                     if isinstance(fields.get(key), (str, int, bool)) and fields[key] not in ('', '-')), '')

    if group == 'sysmon' and event_id == '22':
        name = first('queryname', 'dns_query')
        details = {'name': name or 'DNS query', 'network_category': 'DNS query event', 'dns_query': name,
                   'dns_answer': first('queryresults'), 'state': first('querystatus')}
    elif (group == 'sysmon' and event_id == '3') or (group == 'security' and event_id in WFP_ACTIVITY):
        protocol = first('protocol')
        details = {'name': WFP_ACTIVITY.get(event_id, 'Network connection'),
                   'network_category': 'Filtering Platform event' if group == 'security' else 'Network connection event',
                   'protocol': {'6': 'TCP', '17': 'UDP', '1': 'ICMP', '58': 'ICMPv6'}.get(protocol, protocol.upper()),
                   'local_ip': first('sourceip', 'sourceaddress', 'src_ip'), 'local_port': first('sourceport', 'src_port'),
                   'remote_ip': first('destinationip', 'destaddress', 'destinationaddress', 'dst_ip'),
                   'remote_port': first('destinationport', 'destport', 'dst_port'),
                   'remote_hostname': first('destinationhostname', 'destination_domain'),
                   'direction': first('direction'), 'interface_index': first('interfaceindex'),
                   'state': WFP_ACTIVITY.get(event_id, ''), 'description': first('filterorigin', 'filterrtid')}
    elif transfer is not None:
        details = {'name': transfer.domain or transfer.destination_ip, 'network_category': 'Outbound transfer record',
                   'local_ip': transfer.source_ip, 'local_port': transfer.source_port,
                   'remote_ip': transfer.destination_ip, 'remote_port': transfer.port, 'remote_hostname': transfer.domain,
                   'bytes_sent': transfer.sent, 'bytes_received': transfer.received, 'direction': 'Outbound'}
    else:
        return None
    details.update(collector=text(row.get('channel')), event_id=event_id, process_id=first('processid'),
                   process_path=first('image', 'application', 'process_path'),
                   user=first('user', 'username', 'source_user'))
    return inventory_item('network_activity', details, evidence, 'Recorded telemetry')


def task_definition(value):
    if not isinstance(value, str) or len(value) > 256 * 1024:
        return {}
    try:
        root = ET.fromstring(value, parser=ET.XMLParser(target=EventXmlBuilder()))
    except (ValueError, ET.ParseError):
        return {}
    if root.tag.rsplit('}', 1)[-1] != 'Task':
        return {}
    namespaces = {'': root.tag[1:].split('}', 1)[0]} if root.tag.startswith('{') else {}
    commands = []
    for action in root.findall('Actions/Exec', namespaces):
        command = action.findtext('Command', '', namespaces)
        args = action.findtext('Arguments', '', namespaces)
        commands.append((command + ' ' + args).strip())
    return {'author': root.findtext('RegistrationInfo/Author', '', namespaces),
            'registration_date': root.findtext('RegistrationInfo/Date', '', namespaces),
            'run_as': (root.findtext('Principals/Principal/UserId', '', namespaces)
                       or root.findtext('Principals/Principal/GroupId', '', namespaces)),
            'command_line': ' | '.join(commands)}


def read_inventory_audit(row, fields, evidence, group, event_id):
    if not evidence.timestamp or not evidence.host:
        return None
    provider = text(row.get('provider') or row.get('ProviderName')).casefold()
    if group == 'security' and event_id == '4698' and provider in {'', 'microsoft-windows-security-auditing'}:
        task = text(fields.get('taskname'))
        if not task:
            return None
        account = text(fields.get('subjectusername'))
        domain = text(fields.get('subjectdomainname'))
        if domain and domain != '-' and account and account != '-':
            account = f'{domain}\\{account}'
        if not account or account == '-':
            account = text(fields.get('subjectusersid') or fields.get('subjectsid'))
        item = {'name': task, **task_definition(fields.get('taskcontent'))}
        result = inventory_item('scheduled_tasks', item, evidence, 'Security event 4698')
        return {**result, 'created_utc': utc_text(evidence.timestamp), 'created_by': account}
    channel = text(row.get('channel') or row.get('LogName')).casefold()
    if channel == 'application' and provider == 'msiinstaller' and event_id == '1033':
        params = row.get('event_parameters')
        if isinstance(params, list) and len(params) >= 4:
            name, version, _, status = params[:4]
            publisher = params[4] if len(params) >= 5 else ''
        else:
            name, version = fields.get('productname'), fields.get('productversion')
            status = fields.get('status', fields.get('installationstatus'))
            publisher = fields.get('manufacturer')
        if text(name) and (status == '0' or type(status) is int and status == 0):
            item = {'name': name, 'version': version, 'publisher': publisher}
            result = inventory_item('software', item, evidence, 'MsiInstaller event 1033')
            return {**result, 'installed_utc': utc_text(evidence.timestamp)}
    return None


def inventory_report(registered, audited, observed):
    result = {key: [] for key in SECTIONS}
    full_hosts = defaultdict(set)
    for row in chain(registered, audited, observed):
        host = row['host'].casefold().rstrip('.')
        if '.' in host:
            full_hosts[host.split('.', 1)[0]].add(host)

    def key(row):
        host = row['host'].casefold().rstrip('.')
        if '.' not in host and len(full_hosts[host]) == 1:
            host = next(iter(full_hosts[host]))
        name = row.get('name', '').casefold()
        if row['kind'] == 'scheduled_tasks':
            name = '\\' + name.replace('/', '\\').lstrip('\\')
        return host, row['kind'], name, row.get('version', '').casefold()

    events = defaultdict(list)
    unique_audits = {}
    for row in audited:
        check_cancel()
        entry_key = key(row)
        signature = entry_key, row['_time'], row.get('created_by', ''), row.get('publisher', '')
        if signature not in unique_audits:
            unique_audits[signature] = row
            events[entry_key].append(row)
    for entries in events.values():
        entries.sort(key=lambda item: item['_time'], reverse=True)
    linked = set()
    for item in registered:
        check_cancel()
        picked = dict(item)
        group = events.get(key(item), ())
        if item['kind'] in {'scheduled_tasks', 'software'}:
            for row in group:
                if item['_time'] and row['_time'] > item['_time']:
                    continue
                if item['kind'] == 'software' and (
                        not item.get('version') or row.get('publisher') and item.get('publisher')
                        and row['publisher'].casefold() != item['publisher'].casefold()):
                    continue
                for name in ('installed_utc', 'created_utc', 'created_by', 'author', 'registration_date', 'run_as'):
                    if row.get(name) and not picked.get(name):
                        picked[name] = row[name]
                picked['audit_reference'] = f"{row['source_id']} · {row['location']} · {row['provenance']}"
                linked.add((row['source_id'], row['location']))
                break
        result[item['kind']].append(picked)
    for row in unique_audits.values():
        if (row['source_id'], row['location']) not in linked:
            result[row['kind']].append(dict(row, state='Audit record'))
    seen = {key(row)[0] for row in result['hosts']}
    for row in chain(observed, audited):
        host = key(row)[0]
        if host not in seen:
            seen.add(host)
            result['hosts'].append({**row, 'kind': 'hosts', 'name': row['host']})
    for rows in result.values():
        for item in rows:
            item.pop('_time', None)
        rows.sort(key=lambda item: (item['host'].casefold(), item.get('name', '').casefold(), item['captured_utc']))
    return result
