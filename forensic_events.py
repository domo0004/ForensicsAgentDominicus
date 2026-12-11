"""Summarize log events for the timeline and order them by their available clocks."""

from dataclasses import dataclass
from datetime import datetime, timedelta

from forensic_columns import columns


@dataclass(frozen=True)
class EventPeriod:
    clock: str
    start: datetime
    end: datetime

    def bounds(self):
        return (self.clock + self.start.isoformat(timespec='microseconds'),
                self.clock + self.end.isoformat(timespec='microseconds'))


def bucket_start(stamp, hourly):
    value = datetime.fromisoformat(stamp)
    return value.replace(hour=value.hour if hourly else 0, minute=0, second=0, microsecond=0)


def add_time(stamp, delta):
    try:
        return stamp + delta
    except OverflowError:
        return datetime.max if delta >= timedelta() else datetime.min


WINDOWS_SECURITY = {
    '4608': ('System activity', 'Windows startup'),
    '4616': ('System activity', 'System clock changed'),
    '4624': ('Authentication', 'Successful logon'),
    '4625': ('Authentication', 'Failed logon'),
    '4634': ('Authentication', 'Logoff'),
    '4647': ('Authentication', 'User-initiated logoff'),
    '4648': ('Authentication', 'Explicit credentials used'),
    '4672': ('Privileges', 'Special privileges assigned to a logon'),
    '4688': ('Process activity', 'Process started'),
    '4689': ('Process activity', 'Process exited'),
    '4697': ('Configuration', 'Service installed'),
    '4698': ('Configuration', 'Scheduled task created'),
    '4702': ('Configuration', 'Scheduled task updated'),
    '4719': ('Audit activity', 'System audit policy changed'),
    '4720': ('Account activity', 'User account created'),
    '4726': ('Account activity', 'User account deleted'),
    '4728': ('Account activity', 'Member added to a security group'),
    '4732': ('Account activity', 'Member added to a local security group'),
    '4768': ('Authentication', 'Kerberos ticket-granting ticket requested'),
    '4769': ('Authentication', 'Kerberos service ticket requested'),
    '4798': ('Account activity', 'User group membership enumerated'),
    '4799': ('Account activity', 'Local group membership enumerated'),
    '4904': ('Audit activity', 'Security event source registration attempted'),
    '4905': ('Audit activity', 'Security event source removal attempted'),
    '4907': ('Audit activity', 'Object auditing settings changed'),
    '5058': ('Cryptography', 'Key file operation'),
    '5061': ('Cryptography', 'Cryptographic operation'),
    '5140': ('File and share access', 'Network share accessed'),
    '5145': ('File and share access', 'Network share access checked'),
    '5379': ('Credential access', 'Credential Manager entries read'),
    '5382': ('Credential access', 'Vault credentials read'),
    '6416': ('Device activity', 'External device recognized'),
}
WINDOWS_SYSMON = {
    '1': ('Process activity', 'Process started'),
    '3': ('Network activity', 'Network connection recorded'),
    '5': ('Process activity', 'Process exited'),
    '11': ('File and share access', 'File created'),
    '22': ('Network activity', 'DNS query recorded'),
}
WINDOWS_SYSTEM = {
    '6005': ('System activity', 'Event Log service started'),
    '6006': ('System activity', 'Event Log service stopped'),
    '7036': ('System activity', 'Service state changed'),
    '7045': ('Configuration', 'Service installed'),
}
WINDOWS_CHANNELS = {'security': WINDOWS_SECURITY, 'system': WINDOWS_SYSTEM,
                    'microsoft-windows-sysmon/operational': WINDOWS_SYSMON}


def event_text(*values):
    for value in values:
        if isinstance(value, str) and value.strip():
            return ' '.join(value.strip()[:512].splitlines()[0].split())[:200]
    return ''


def describe_event(fields, payload, event_id):
    channel = event_text(fields.get('channel'))
    kind = fields.get('evidence_type')
    if match := WINDOWS_CHANNELS.get(channel.casefold(), {}).get(event_id):
        return match
    if channel.casefold() == 'security' and event_id in {'5152', '5153', '5154', '5155', '5156', '5157', '5158', '5159'}:
        return 'Network activity', 'Windows Filtering Platform event'
    if kind == 'ssh':
        return 'Authentication', 'SSH sign-in accepted' if fields.get('ssh_success') else 'SSH sign-in failed'
    if kind == 'http_access':
        method = event_text(fields.get('method')) or 'HTTP'
        path = event_text(fields.get('request_path')) or 'Request'
        return 'Web activity', f"{method} {path} · HTTP {fields.get('http_status', '')}".rstrip()
    if kind == 'linux_audit':
        code = event_text(fields.get('audit_type'))
        activity = ('Authentication' if code in {'USER_AUTH', 'USER_LOGIN', 'USER_ACCT'} else
                    'Process activity' if code in {'EXECVE', 'USER_CMD'} else 'Audit activity')
        return activity, f'Linux audit · {code}' if code else 'Linux audit event'

    names = columns(fields)
    category = event_text(names.get('taskcategory'), names.get('category'), names.get('evidencetype'))
    message = event_text(names.get('message'), names.get('eventmessage'), names.get('description'),
                         names.get('action'), names.get('operation'), names.get('eventname'), names.get('operationname'),
                         payload if not channel else None)
    if fields.get('bytes_sent') and not category:
        category = 'Network activity'
    return category or ('Windows event' if channel else 'Log activity'), (
        message or (f'{channel or "Event"} · {event_id}' if event_id else category or 'Recorded activity')
    )


def event_time(label):
    """Normalize a timestamp without assigning a time zone."""
    if not label or len(label) < 16 or label[10] not in 'T ':
        return ''
    try:
        stamp = datetime.fromisoformat(label)
    except ValueError:
        return ''
    return stamp.replace(tzinfo=None).isoformat(timespec='microseconds')


def event_order(timestamp, local_clock, source, attempt=0):
    if timestamp:
        return '0:' + event_time(timestamp)
    # Source IDs are numeric case-local labels, including in retained case exports.
    source_number = source[1:]
    group = f'{attempt:012d}:{source_number.zfill(10)}:'
    return ('1:' + group + local_clock) if local_clock else ('2:' + group)


def event_overview(counts, top, days):
    if not counts['events']:
        return 'No reviewed log events match this view.'
    events, sources = counts['events'], counts['sources']
    linked = counts['linked']
    status = f'{linked:,} linked to findings' if linked else 'No finding linked'
    lines = [f"{events:,} {'event' if events == 1 else 'events'} across "
             f"{sources:,} {'source' if sources == 1 else 'sources'} · {status}"]
    lines.append('Activity · ' + '  |  '.join(f"{row['event_activity']} {row['count']:,}" for row in top))
    if days:
        days = (f"{row['day']} ({'UTC' if row['clock'] == 'UTC' else row['clock'] + ' local'}) {row['count']:,}"
                for row in days)
        lines.append('Busiest days · ' + '  |  '.join(days))
    if counts['local_times'] or counts['undated']:
        lines.append(f"{counts['local_times']:,} source-local times · {counts['undated']:,} without a usable time")
    return '\n'.join(lines)
