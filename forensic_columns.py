"""Match evidence headers to known fields while retaining the original record."""

import csv
import io
import json
import re
from datetime import datetime


def column_key(value):
    return re.sub(r'[^a-z0-9]', '', value.casefold())


def columns(record):
    fields = {}
    for header, value in record.items():
        if isinstance(header, str):
            key = column_key(header)
            if fields.get(key) in (None, '', '-'):
                fields[key] = value
    return fields


def expand_columns(record, aliases):
    by_key = columns(record)
    mapped = dict(record)
    for field, keys in aliases.items():
        if mapped.get(field) not in (None, '', '-'):
            continue
        for key in keys:
            if (value := by_key.get(key)) not in (None, '', '-'):
                mapped[field] = value
                break
    return mapped


def field_aliases(groups):
    return {field: tuple(dict.fromkeys(column_key(alias) for alias in (field, *aliases)))
            for field, aliases in groups.items()}


EVENT_COLUMNS = field_aliases({
    'timestamp': ('Time Created', 'Time Generated', 'Datetime', 'Event Time', 'Event Timestamp', 'Timestamp UTC',
                  'UTC Time', 'Start Time', 'Analysis Start Time'),
    'host': ('Computer', 'Computer Name', 'Device Name', 'Machine Name', 'Host Name'),
    'channel': ('Log Name', 'Event Channel'),
    'provider': ('Provider Name', 'Event Provider'),
    'event_id': ('Id', 'Event Code', 'Event Identifier'),
    'record_id': ('Event Record ID', 'Record Number'),
    'event_data': ('Event Fields',),
    'user': ('User Name', 'Account', 'Actor', 'Initiating User'),
    'accountname': ('Account Name', 'Client User Name'),
    'source_user': ('Source User Name', 'Src User', 'Source Account'),
    'source_host': ('Source Host Name', 'Source Computer', 'Src Host'),
    'SubjectUserName': ('Subject User', 'Subject Account', 'Subject Account Name'),
    'TargetUserName': ('Target User', 'Target Account', 'Target Account Name'),
    'SubjectDomainName': ('Subject Domain',),
    'TargetDomainName': ('Target Domain',),
    'LogonType': ('Logon Type',),
    'TargetSid': ('Target Security ID',),
    'TargetLogonId': (), 'SubjectLogonId': (), 'TargetUserSid': (), 'SubjectUserSid': (),
    'IpAddress': ('Logon IP', 'Client IP'),
    'src_ip': ('Source IP Address', 'Source Address', 'Client IP Address'),
    'dst_ip': ('Destination IP Address', 'Destination Address', 'Dest IP', 'Remote IP Address'),
    'destination_domain': ('Destination Hostname', 'Destination Domain Name', 'Dest Domain', 'Remote Domain'),
    'bytes_sent': ('Bytes Out', 'Sent Bytes', 'Outbound Bytes'),
    'bytes_received': ('Bytes In', 'Received Bytes', 'Inbound Bytes'),
    'direction': ('Traffic Direction', 'Flow Direction'),
    'TaskName': ('Task Path', 'Scheduled Task'),
    'TaskContent': ('Task XML', 'Task Definition'),
    'ServiceName': (), 'ShareName': (),
    'Image': ('Executable Image',),
    'NewProcessName': ('New Process Image',),
    'CommandLine': ('Process Command Line',),
    'path': ('File Path', 'Executable Path'),
    'Status': ('Event Status',),
    'SubStatus': (),
})


def event_fields(record):
    system = expand_columns(record, EVENT_COLUMNS)
    data = system.get('event_data')
    if isinstance(data, str) and data.lstrip().startswith('{'):
        try:
            data = json.loads(data)
        except (ValueError, RecursionError):
            pass
    if isinstance(data, dict):
        merged = {**system, **expand_columns(data, EVENT_COLUMNS)}
        for key in ('timestamp', 'host', 'channel', 'provider', 'event_id', 'record_id'):
            if key in system:
                merged[key] = system[key]
        return merged
    return system


VIEWER_HEADERS = {'dateandtime', 'source', 'eventid', 'taskcategory'}
MESSAGE_HEADERS = {'message', 'eventmessage', 'description'}
VIEWER_CHANNELS = {
    'microsoft-windows-security-auditing': 'Security',
    'microsoft-windows-sysmon': 'Microsoft-Windows-Sysmon/Operational',
    'microsoft-windows-windows defender': 'Microsoft-Windows-Windows Defender/Operational',
    'service control manager': 'System',
}
VIEWER_ACTORS = {
    'subject': 'Subject', 'new logon': 'Target', 'account for which logon failed': 'Target',
    'account whose credentials were used': 'Target', 'new account': 'Target', 'target account': 'Target',
    'user': 'Target',
}
VIEWER_ACCOUNT_KEYS = {'security id': 'UserSid', 'account name': 'UserName', 'account domain': 'DomainName',
                       'logon id': 'LogonId', 'logon guid': 'LogonGuid'}
VIEWER_MESSAGE_FIELDS = {
    'logon type': 'LogonType', 'workstation name': 'WorkstationName',
    'source network address': 'IpAddress', 'source address': 'SourceAddress', 'network address': 'IpAddress',
    'source port': 'IpPort', 'port': 'IpPort', 'destination address': 'DestinationAddress',
    'destination port': 'DestinationPort', 'process id': 'ProcessId', 'caller process id': 'ProcessId',
    'process name': 'ProcessName', 'caller process name': 'ProcessName',
    'new process id': 'NewProcessId', 'new process name': 'NewProcessName',
    'creator process id': 'ParentProcessId', 'creator process name': 'ParentProcessName',
    'process command line': 'CommandLine', 'task name': 'TaskName', 'task content': 'TaskContent',
    'service name': 'ServiceName', 'service file name': 'ServiceFileName', 'share name': 'ShareName',
    'object name': 'ObjectName', 'object type': 'ObjectType', 'file path': 'FilePath', 'device id': 'DeviceId',
    'device name': 'DeviceName', 'status': 'Status', 'sub status': 'SubStatus', 'failure reason': 'FailureReason',
    'target server name': 'TargetServerName', 'authentication package': 'AuthenticationPackageName',
    'logon process': 'LogonProcessName', 'privileges': 'PrivilegeList', 'read operation': 'ReadOperation',
    'previous time': 'PreviousTime', 'new time': 'NewTime', 'application name': 'Application',
    'source name': 'EventSourceName', 'source id': 'EventSourceId',
    'original security descriptor': 'OldSd', 'new security descriptor': 'NewSd',
}
DISPLAY_TIME = re.compile(r'\d{1,2}/\d{1,2}/\d{4}\s+\d{1,2}:\d{2}:\d{2}\s+[AP]M', re.I)


def viewer_event_time(stamp):
    if DISPLAY_TIME.fullmatch(stamp):
        try:
            return datetime.strptime(stamp.upper(), '%m/%d/%Y %I:%M:%S %p').isoformat()
        except ValueError:
            return ''
    return stamp


def viewer_message_fields(message, event_id):
    parsed = {}
    section = 'subject'
    # Event Viewer repeats display names such as "Account Name" across sections.
    for line in message.splitlines():
        name, colon, content = line.strip().partition(':')
        if not colon:
            continue
        name, content = name.casefold(), content.strip()
        if not content:
            if not line[:1].isspace():
                section = name
            continue
        actor = VIEWER_ACTORS.get(section)
        if section == 'subject' and event_id == '4634':
            actor = 'Target'
        if actor and name in VIEWER_ACCOUNT_KEYS:
            parsed.setdefault(actor + VIEWER_ACCOUNT_KEYS[name], content)
        elif section in {'process information', 'process'} and name == 'name':
            parsed.setdefault('ProcessName', content)
        elif key := VIEWER_MESSAGE_FIELDS.get(name):
            parsed.setdefault(key, content)
    return parsed


def viewer_event_fields(record):
    fields = columns(record)
    if not VIEWER_HEADERS <= fields.keys():
        return None
    stamp = fields.get('dateandtime', '').strip()
    provider = fields.get('source', '').strip()
    event_id = fields.get('eventid', '').strip()
    message = next((fields[key] for key in ('message', 'eventmessage', 'description') if key in fields), '')
    normalized = event_fields(record)
    normalized.update({'timestamp': viewer_event_time(stamp), 'original_time': stamp,
                       'provider': provider, 'event_id': event_id, 'evidence_type': 'windows_event_csv'})
    if not normalized.get('channel'):
        normalized['channel'] = VIEWER_CHANNELS.get(provider.casefold(), '')
    if message and normalized['channel'].casefold() == 'security':
        parsed = viewer_message_fields(message, event_id)
        for key, value in parsed.items():
            normalized.setdefault(key, value)
        normalized['parsed_event_data'] = parsed
    return normalized


def viewer_record_text(record):
    data = record['data']
    lines = []
    message = ''
    for key, value in data.items():
        if column_key(key) in MESSAGE_HEADERS:
            message = str(value)
        else:
            lines.append(f'{key}  {value}')
    if fields := record.get('parsed_event_data'):
        lines.extend(['', 'Parsed event fields', *(f'{key}  {value}' for key, value in fields.items())])
    return '\n'.join(lines) + (f'\n\nOriginal event message\n{message}' if message else '')


def table_delimiter(content, default=','):
    choices = (default, *(mark for mark in (',', '\t', ';', '|') if mark != default))
    return max(choices, key=lambda mark: len(next(csv.reader(io.StringIO(content, newline=''), delimiter=mark), ())))


def table_rows(content, delimiter, *, event_viewer=False):
    reader = csv.reader(io.StringIO(content, newline=''), delimiter=delimiter, strict=True)
    headers = next(reader, [])
    keys = {column_key(field) for field in headers}
    viewer_message = event_viewer and VIEWER_HEADERS <= keys and not MESSAGE_HEADERS & keys
    if viewer_message and headers and not headers[-1].strip():
        headers[-1] = 'Message'
        viewer_message = False
    names = [field.strip().casefold() for field in headers]
    if not names or not all(names) or len(set(names)) != len(names):
        raise ValueError('The table requires unique, nonempty field names in the header.')
    while True:
        start = reader.line_num + 1
        try:
            cells = next(reader)
        except StopIteration:
            return
        if cells and any(cell.strip() for cell in cells):
            if viewer_message and len(cells) == len(headers) + 1:
                row = dict(zip((*headers, 'Message'), cells))
            else:
                row = dict(zip(headers, cells)) if len(headers) == len(cells) else None
            yield start, reader.line_num, row
