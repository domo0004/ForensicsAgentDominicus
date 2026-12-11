"""Correlate Windows Security records for evidence of remote activity."""

import ipaddress
import re
from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import timedelta
from typing import TYPE_CHECKING

from forensic_tasks import check_cancel

if TYPE_CHECKING:
    from forensic_agent import Evidence


WINDOW_MINUTES = 15
WINDOW = timedelta(minutes=WINDOW_MINUTES)
MIN_TARGETS = 3
MAX_DESTINATION_REFS = 20
REMOTE_PROTOCOLS = {'windows-network', 'windows-remote-interactive'}
LATERAL_RULES = {'lateral_remote_session', 'lateral_multiple_hosts'}
ACTIVITIES = {'4697': 'service installed', '4698': 'scheduled task created',
              '1102': 'audit log cleared', '5140': 'administrative share accessed',
              '5145': 'administrative share access granted', '4634': 'session ended'}
SUPPLEMENTAL_IDS = {'4608', *ACTIVITIES}


def number(value):
    if type(value) is int:
        return value
    if not isinstance(value, str):
        return None
    value = value.strip()
    if re.fullmatch(r'0x[\da-f]{1,16}', value, re.IGNORECASE):
        return int(value, 16)
    if re.fullmatch('[0-9]{1,20}', value):
        return int(value)
    return None


def remote_session_id(value):
    session = number(value)
    return session if session is not None and 0 < session < 2**64 and session not in {0x3E4, 0x3E5, 0x3E7} else None


def identity(value):
    name = value.strip().casefold() if isinstance(value, str) else ''
    return '' if name in {'', '-', 'unknown', 'null', 'n/a'} else name


def host_key(host):
    return host.casefold().rstrip('.')


def event_order(event):
    return event.evidence.timestamp, number(event.record_id) or 0


def activity_text(details):
    if 'activity' in details:
        return ' | '.join(f"{entry['action']} ({entry['target']})" if entry['target'] else entry['action']
                          for entry in details['activity'])
    return f"Remote logons to {details['destination_count']:,} hosts"


@dataclass(frozen=True)
class SessionActivity:
    evidence: 'Evidence'
    event_id: str
    record_id: str
    session: int
    account: str
    sid: str
    source_ip: str = ''
    target: str = ''


def security_activity(fields, event_id, record_id, evidence):
    if event_id not in ACTIVITIES or not evidence.host or evidence.timestamp is None:
        return None
    prefix = 'target' if event_id == '4634' else 'subject'
    session = remote_session_id(fields.get(prefix + 'logonid'))
    if session is None:
        return None
    user = identity(fields.get(prefix + 'username'))
    domain = identity(fields.get(prefix + 'domainname'))
    sid = identity(fields.get(prefix + 'usersid'))
    account = f'{domain}\\{user}' if domain and user else user

    source_ip = ''
    target = ''
    if event_id in {'5140', '5145'}:
        # Both IDs can describe denied access. The success bit comes from the audit record.
        keywords = number(fields.get('keywords')) or 0
        if not keywords & 0x0020000000000000 or keywords & 0x0010000000000000:
            return None
        target = identity(fields.get('sharename')).replace('/', '\\').rsplit('\\', 1)[-1]
        if not re.fullmatch(r'(?:admin|[a-z])\$', target):
            return None
        try:
            address = ipaddress.ip_address(identity(fields.get('ipaddress') or fields.get('src_ip')))
            source_ip = str(getattr(address, 'ipv4_mapped', None) or address).split('%', 1)[0]
        except ValueError:
            return None
    elif event_id in {'4697', '4698'}:
        value = fields.get('servicename' if event_id == '4697' else 'taskname')
        target = value.strip()[:240] if isinstance(value, str) else ''
    return SessionActivity(evidence, event_id, record_id, session, account, sid, source_ip, target)


def same_identity(login, activity):
    if login.account_sid and activity.sid:
        return login.account_sid == activity.sid
    if not activity.account:
        return True
    if '\\' in activity.account and '\\' in login.user:
        return activity.account == login.user
    return activity.account.rsplit('\\', 1)[-1] == login.user.rsplit('\\', 1)[-1]


def report_session(case, login, actions):
    if not actions:
        return
    refs = (login.evidence, *(event.evidence for event in actions.values()))
    corroborated = any(case.prioritizes_indicator(indicator) for ref in refs for indicator in ref.indicators)
    severity = 'high' if '1102' in actions or corroborated else 'medium'
    case.finding('lateral_remote_session', severity,
                 'Possible lateral movement. A remote logon was followed by activity in the same Windows session.',
                 *refs, details={'account': login.user, 'source_ip': login.ip, 'destination_hosts': [login.evidence.host],
                                 'protocol': login.protocol, 'logon_id': hex(login.logon_id),
                                 'window_minutes': WINDOW_MINUTES, 'activity': [
                                     {'event_id': event.event_id, 'action': ACTIVITIES[event.event_id], 'target': event.target}
                                     for event in actions.values()
                                 ], 'intel_corroborated': corroborated})


def correlate_sessions(case, sessions):
    for (host, _), events in sessions.items():
        check_cancel()
        login = None
        actions = {}
        boots = case.windows_boots.get(host, ())
        for event in sorted(events, key=event_order):
            check_cancel()
            if not isinstance(event, SessionActivity):
                if login is not None:
                    report_session(case, login, actions)
                login, actions = event, {}
                continue
            if login is None or event_order(event) <= event_order(login):
                continue
            if event.evidence.timestamp == login.evidence.timestamp and not (
                    number(event.record_id) and number(login.record_id)):
                continue
            if event.evidence.timestamp - login.evidence.timestamp > WINDOW:
                continue
            boot_index = bisect_right(boots, login.evidence.timestamp)
            if boot_index < len(boots) and boots[boot_index] <= event.evidence.timestamp:
                continue
            if event.event_id == '4634':
                report_session(case, login, actions)
                login, actions = None, {}
            elif same_identity(login, event) and (
                    not event.source_ip or event.source_ip == login.ip and login.protocol == 'windows-network'):
                # One representative per activity keeps heavy audit channels from flooding the findings.
                kind = '5140' if event.event_id == '5145' else event.event_id
                actions.setdefault(kind, event)
        if login is not None:
            report_session(case, login, actions)


def cross_host_principal(login):
    user = login.user.rsplit('\\', 1)[-1]
    host = host_key(login.evidence.host)
    domain, _, _ = login.user.rpartition('\\')
    if not identity(user) or user.endswith('$') or user in {'anonymous logon', 'system', 'local service', 'network service'}:
        return ''
    if domain and domain in {host, host.split('.', 1)[0], '.', 'nt authority', 'builtin', 'workgroup'}:
        return ''
    address = ipaddress.ip_address(login.ip)
    if address.is_link_local or address.is_multicast:
        return ''
    if re.fullmatch(r's-1-5-21-(?:[0-9]+-){3}[0-9]+', login.account_sid):
        return login.account_sid
    return login.user if domain or '@' in user else ''


def correlate_multiple_hosts(case, grouped):
    for (_, ip), records in grouped.items():
        check_cancel()
        if len(records) < MIN_TARGETS:
            continue
        records.sort(key=event_order)
        # Short and fully qualified names for one computer should count as one destination.
        hosts = [host_key(row.evidence.host) for row in records]
        aliases = {}
        for name in hosts:
            if '.' in name:
                aliases.setdefault(name.split('.', 1)[0], name)
        hosts = [aliases.get(name, name) for name in hosts]
        counts = Counter()
        left = right = 0
        while left < len(records):
            check_cancel()
            start = records[left].evidence.timestamp
            while right < len(records) and records[right].evidence.timestamp - start <= WINDOW:
                counts[hosts[right]] += 1
                right += 1
            if len(counts) >= MIN_TARGETS:
                representatives = {}
                for index in range(left, right):
                    representatives.setdefault(hosts[index], records[index])
                    if len(representatives) >= MAX_DESTINATION_REFS:
                        break
                examples = list(representatives.values())
                protocols = sorted({row.protocol for row in examples})
                case.finding('lateral_multiple_hosts', 'medium',
                             'Possible lateral movement. One account logged on remotely to multiple hosts from the same address.',
                             *(row.evidence for row in examples),
                             details={'account': records[left].user, 'source_ip': ip,
                                      'destination_hosts': [row.evidence.host for row in examples],
                                      'destination_count': len(counts), 'protocols': protocols,
                                      'window_minutes': WINDOW_MINUTES})
                left = right
                counts.clear()
            else:
                counts[hosts[left]] -= 1
                if not counts[hosts[left]]:
                    del counts[hosts[left]]
                left += 1


def correlate_lateral_movement(case):
    sessions = defaultdict(list)
    grouped = defaultdict(list)
    seen = set()
    for login in case.logins:
        check_cancel()
        if not login.success or login.protocol not in REMOTE_PROTOCOLS:
            continue
        host = host_key(login.evidence.host)
        signature = host, event_order(login), login.logon_id, login.protocol, login.ip, login.user
        if signature in seen:
            continue
        seen.add(signature)
        if login.logon_id is not None:
            sessions[host, login.logon_id].append(login)
        if principal := cross_host_principal(login):
            grouped[principal, login.ip].append(login)
    for event in case.windows_activity:
        check_cancel()
        events = sessions.get((host_key(event.evidence.host), event.session))
        if events is not None:
            events.append(event)
    for boots in case.windows_boots.values():
        boots.sort()
    correlate_sessions(case, sessions)
    correlate_multiple_hosts(case, grouped)
