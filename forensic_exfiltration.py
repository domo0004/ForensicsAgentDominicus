"""Identify possible data exfiltration from recorded outbound transfers."""

import io
import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from forensic_intel import normalize_indicator
from forensic_tasks import check_cancel

if TYPE_CHECKING:
    from forensic_agent import Evidence


RULE = 'possible_data_exfiltration'
WINDOW_MINUTES = 15
WINDOW = timedelta(minutes=WINDOW_MINUTES)
MIN_BYTES = 100 * 1024 * 1024
MIN_SEND_RATIO = 3
MAX_REFERENCES = 40
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(value) for value in ('10.0.0.0/8', '172.16.0.0/12',
                                                                    '192.168.0.0/16', 'fc00::/7'))
BLOCKED = {'abort', 'aborted', 'block', 'blocked', 'deny', 'denied', 'drop', 'dropped', 'failed', 'failure',
           'reject', 'rejected', 'cancelled', 'canceled'}
INCOMPLETE = {'start', 'started', 'pending', 'interim', 'ongoing', 'in progress', 'session-start', 'session_start'}
SENSITIVE = {'confidential', 'highly confidential', 'restricted', 'secret', 'regulated', 'sensitive'}
DESTINATION_FIELDS = ('destinationip', 'dst_ip', 'destination_ip', 'destinationaddress', 'id.resp_h', 'remoteip')
SOURCE_FIELDS = ('sourceip', 'src_ip', 'source_ip', 'sourceaddress', 'id.orig_h', 'clientip')
DOMAIN_FIELDS = ('destination_domain', 'destinationhostname', 'destination_domain_name', 'dst_domain', 'sni')
SENT_FIELDS = ('sentbytes', 'sent_bytes', 'bytes_sent', 'outbound_bytes', 'out_bytes', 'orig_bytes',
               'request_body_bytes', 'requestbytes')
RECEIVED_FIELDS = ('receivedbytes', 'received_bytes', 'bytes_received', 'inbound_bytes', 'in_bytes', 'resp_bytes',
                   'response_body_bytes', 'responsebytes')


def first(fields, *keys):
    return next((fields[key] for key in keys if key in fields and fields[key] not in (None, '', '-')), None)


def label(value):
    return value.strip().casefold() if isinstance(value, str) else ''


def count(value):
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,19}', value.strip()):
        value = int(value)
    return value if type(value) is int and 0 <= value <= 2**63 - 1 else None


def address(value):
    if not isinstance(value, str):
        return None
    try:
        ip = ipaddress.ip_address(value.strip().split('%', 1)[0])
        return getattr(ip, 'ipv4_mapped', None) or ip
    except ValueError:
        return None


def destination_domain(value):
    item = normalize_indicator('domain', value)
    if item and item[1].rsplit('.', 1)[-1] not in {
            'local', 'internal', 'localhost', 'invalid', 'test', 'example', 'arpa', 'lan', 'corp', 'localdomain'}:
        return item[1]
    return ''


def network_timestamp(value):
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(float(value), timezone.utc)
        except (ValueError, OverflowError, OSError):
            pass
    return None


@dataclass(frozen=True)
class OutboundTransfer:
    evidence: 'Evidence'
    source_ip: str
    source_port: int | None
    destination_ip: str
    domain: str
    port: int | None
    sent: int
    received: int | None
    upload: bool
    classification: str
    web: bool
    cloud: bool
    flow_id: str


def outbound_transfer(fields, evidence):
    sent = count(first(fields, *SENT_FIELDS))
    if not sent:
        return None
    disposition = {label(fields.get(key)) for key in ('action', 'deviceaction', 'simplifieddeviceaction',
                                                      'status', 'outcome', 'phase')}
    if disposition & (BLOCKED | INCOMPLETE) or fields.get('local_resp') in (True, 'T', 'true', 'True'):
        return None
    direction = label(first(fields, 'direction', 'traffic_direction', 'flow_direction'))
    if direction and direction not in {'outbound', 'egress', 'out', 'outgoing'}:
        return None
    src = address(first(fields, *SOURCE_FIELDS))
    dst = address(first(fields, *DESTINATION_FIELDS))
    external = destination_domain(first(fields, *DOMAIN_FIELDS))
    url = first(fields, 'url', 'requesturl', 'destinationurl')
    if not external and isinstance(url, str):
        try:
            host = urlsplit(url).hostname
        except ValueError:
            host = None
        if dst is None:
            dst = address(host)
        external = destination_domain(host)
    if not src or src.is_loopback or src.is_unspecified or src.is_multicast:
        return None
    if dst is not None and (not dst.is_global or dst.is_multicast):
        return None
    if dst is None and not external:
        return None
    local_orig = fields.get('local_orig')
    if local_orig in (False, 'F', 'false', 'False'):
        return None
    if not direction and local_orig not in (True, 'T', 'true', 'True') and not any(src in net for net in PRIVATE_NETWORKS):
        return None
    if evidence.timestamp is None:
        evidence.timestamp = network_timestamp(fields.get('ts'))
    if evidence.timestamp is None:
        return None
    evidence.host = evidence.host or str(src)

    status = count(first(fields, 'http_status', 'httpstatus', 'status_code', 'statuscode', 'status'))
    if status is not None and 300 <= status <= 599:
        return None
    method = label(first(fields, 'http_method', 'requestmethod', 'method'))
    operation = label(first(fields, 'operation', 'action', 'activity'))
    successful_upload = (method in {'post', 'put', 'patch'} or operation in {'upload', 'fileuploaded', 'file_upload'}) and (
        status is not None and 200 <= status < 300 or bool(disposition & {'success', 'succeeded', 'completed', 'uploaded'}))
    classification = label(first(fields, 'classification', 'sensitivity', 'data_classification', 'dataclassification'))
    cloud = label(first(fields, 'destination_service', 'service_type')) in {'cloud storage', 'cloud_storage'}
    web = cloud or method in {'post', 'put', 'patch'} or label(first(fields, 'app_protocol', 'protocol')) in {'http', 'https'}
    port = count(first(fields, 'destinationport', 'dst_port', 'destination_port', 'id.resp_p'))
    source_port = count(first(fields, 'sourceport', 'src_port', 'source_port', 'id.orig_p'))
    raw_received = first(fields, *RECEIVED_FIELDS)
    received = count(raw_received)
    if raw_received is not None and received is None:
        return None
    uid = first(fields, 'uid', 'flow_uid') if 'id.orig_h' in fields else first(fields, 'flow_uid')
    return OutboundTransfer(evidence=evidence, source_ip=str(src), destination_ip=str(dst) if dst else '',
                            source_port=source_port if source_port and source_port <= 65535 else None,
                            domain=external, port=port if port and port <= 65535 else None, sent=sent, received=received,
                            upload=successful_upload, classification=classification if successful_upload else '',
                            web=web, cloud=cloud, flow_id=str(uid)[:200] if isinstance(uid, (int, str)) else '')


def zeek_conn_rows(content, max_line):
    fields = []
    for index, line in enumerate(io.StringIO(content), 1):
        check_cancel()
        if line.startswith('#fields\t'):
            fields = line.rstrip('\r\n').split('\t')[1:]
            if len(fields) != len(set(fields)) or not {'id.orig_h', 'id.resp_h', 'orig_bytes'} <= set(fields):
                raise ValueError('The Zeek log lacks the required connection fields.')
        elif line.strip() and not line.startswith('#'):
            values = line.rstrip('\r\n').split('\t') if len(line) <= max_line else []
            yield f'line {index}', dict(zip(fields, values)) if fields and len(values) == len(fields) else None


def format_bytes(value):
    amount = float(value)
    for unit in ('B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'):
        if amount < 1024 or unit == 'EiB':
            return f'{amount:,.0f} {unit}' if unit == 'B' else f'{amount:,.1f} {unit}'
        amount /= 1024


def record_signature(transfer):
    if transfer.flow_id:
        return transfer.source_ip, transfer.destination_ip, transfer.domain, transfer.flow_id
    return (transfer.source_ip, transfer.source_port, transfer.destination_ip, transfer.domain, transfer.port,
            transfer.evidence.timestamp,
            transfer.evidence.accounts, transfer.sent, transfer.received, transfer.upload, transfer.classification)


def emit(case, records, sent, received, sensitive):
    first = records[0]
    domains = sorted({row.domain for row in records if row.domain})
    ports = sorted({row.port for row in records if row.port})
    destinations = {('domain', domain) for domain in domains}
    if first.destination_ip:
        destinations.add(('ip', first.destination_ip))
    corroborated = any(case.prioritizes_indicator(indicator) for indicator in destinations)
    uploads = any(row.upload and row.web for row in records)
    cloud_upload = any(row.upload and row.cloud for row in records)
    extra = max(0, len(records) - MAX_REFERENCES)
    if extra:
        half = MAX_REFERENCES // 2
        cited = records[:half] + records[-half:]
        if sensitive and not any(row.classification in SENSITIVE for row in cited):
            cited[half - 1] = next(row for row in records if row.classification in SENSITIVE)
    else:
        cited = records
    description = ('Possible data exfiltration. A sensitive upload was recorded to an external destination.' if sensitive
                   else 'Possible data exfiltration. A large outbound transfer was recorded to an external destination.')
    details = {'source_ip': first.source_ip, 'destination': first.destination_ip or first.domain,
               'destination_ip': first.destination_ip, 'destination_domains': domains[:40], 'destination_ports': ports[:40],
               'account': ', '.join(sorted({name for row in records for name in row.evidence.accounts})[:20]),
               'bytes_sent': sent, 'bytes_received': received, 'transfer_records': len(records),
               'additional_records': extra, 'window_minutes': WINDOW_MINUTES, 'sensitive_upload': sensitive,
               'web_upload': uploads, 'cloud_upload': cloud_upload, 'intel_destination_match': corroborated}
    case.finding(RULE, 'high' if corroborated else 'medium', description,
                 *(row.evidence for row in cited), details=details)


def correlate_exfiltration(case):
    grouped = defaultdict(list)
    seen = set()
    for row in case.outbound_transfers:
        check_cancel()
        signature = record_signature(row)
        if signature not in seen:
            seen.add(signature)
            grouped[row.source_ip, row.destination_ip, row.domain].append(row)

    for records in grouped.values():
        records.sort(key=lambda item: item.evidence.timestamp)
        left = right = sent = received = unknown = sensitive = 0
        while left < len(records):
            check_cancel()
            start = records[left].evidence.timestamp
            while right < len(records) and records[right].evidence.timestamp - start <= WINDOW:
                row = records[right]
                sent += row.sent
                received += row.received or 0
                unknown += row.received is None
                sensitive += row.classification in SENSITIVE
                right += 1
            if sensitive or sent >= MIN_BYTES and (unknown or sent >= received * MIN_SEND_RATIO):
                emit(case, records[left:right], sent, None if unknown else received, bool(sensitive))
                left = right
                sent = received = unknown = sensitive = 0
                continue
            row = records[left]
            sent -= row.sent
            received -= row.received or 0
            unknown -= row.received is None
            sensitive -= row.classification in SENSITIVE
            left += 1
