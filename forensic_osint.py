"""Opt-in VirusTotal reputation lookups for candidate indicators."""

import http.client
import ipaddress
import json
from datetime import datetime, timezone

from forensic_intel import normalize_indicator
from forensic_tasks import check_cancel


PROVIDER = 'VirusTotal'
ENDPOINTS = {'ip': 'ip_addresses', 'domain': 'domains', 'sha256': 'files'}


def eligible(kind, value):
    if normalize_indicator(kind, value) != (kind, value):
        return False
    if kind == 'ip':
        address = ipaddress.ip_address(value)
        return address.is_global and not address.is_multicast
    if kind == 'domain':
        return value.rsplit('.', 1)[-1] not in {'local', 'localhost', 'internal', 'invalid', 'test', 'example', 'arpa'}
    return kind == 'sha256'


def lookup(key, kind, value):
    connection = http.client.HTTPSConnection('www.virustotal.com', timeout=5)
    try:
        endpoint = f'/api/v3/{ENDPOINTS[kind]}/{value}'
        connection.request('GET', endpoint, headers={'x-apikey': key, 'Accept': 'application/json'})
        response = connection.getresponse()
        if response.status != 200:
            return {
                401: 'access denied', 403: 'access denied', 404: 'no report', 429: 'quota reached',
            }.get(response.status, f'provider HTTP {response.status}'), {}
        body = response.read(2 * 1024 * 1024 + 1)
        if len(body) > 2 * 1024 * 1024:
            return 'response too large', {}
        attributes = json.loads(body)['data']['attributes']
        stats = attributes.get('last_analysis_stats') or {}
        facts = {field: stats[field] for field in ('malicious', 'suspicious', 'harmless', 'undetected')
                 if type(stats.get(field)) is int}
        if type(attributes.get('reputation')) is int:
            facts['reputation'] = attributes['reputation']
        for field in ('meaningful_name', 'country', 'as_owner'):
            if isinstance(attributes.get(field), str):
                facts[field] = attributes[field][:300]
        if type(attributes.get('last_analysis_date')) is int:
            facts['last analysis UTC'] = datetime.fromtimestamp(attributes['last_analysis_date'], timezone.utc).isoformat()
        return 'found', facts
    except (OSError, ValueError, OverflowError, TypeError, AttributeError, KeyError, http.client.HTTPException):
        return 'lookup failed', {}
    finally:
        connection.close()


def enrich(report, key, progress):
    if not key:
        return ''
    indicators = report['iocs']
    progress(f'Looking up {len(indicators):,} unique indicators with {PROVIDER}…')
    halted = None
    for index, item in enumerate(indicators, 1):
        check_cancel()
        kind, value = item['type'], item['value']
        if not eligible(kind, value):
            status, facts = 'local or unsupported indicator', {}
        elif halted:
            status, facts = halted, {}
        else:
            progress(f'{PROVIDER} lookup {index:,} of {len(indicators):,}…')
            status, facts = lookup(key, kind, value)
            if status in {'quota reached', 'access denied'}:
                halted = status
        item['osint'] = {'provider': PROVIDER, 'status': status, 'facts': facts,
                        'checked_utc': datetime.now(timezone.utc).isoformat()}
    return f'{PROVIDER} returned reports for {sum(item["osint"]["status"] == "found" for item in indicators):,} of ' \
           f'{len(indicators):,} indicators. See the OSINT Results worksheet or ask “Show IOCs”.'


def result_text(result):
    return ', '.join(f'{key.replace("_", " ")} {value}' for key, value in result.get('facts', {}).items())
