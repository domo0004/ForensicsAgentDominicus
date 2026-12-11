"""Retain completed desktop scans and reconcile their evidence identifiers."""

import json
import re
from collections import Counter, defaultdict
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from forensic_agent import Evidence, excerpt, prepare_case, report_for, utc
from forensic_exfiltration import RULE as EXFILTRATION_RULE
from forensic_intel import HASH_LABELS, investigation_outputs, matched_in_text, source_origin
from forensic_lateral import LATERAL_RULES
from forensic_profiles import investigation_profile
from forensic_tasks import check_cancel


SOURCE_REFERENCE = re.compile(r'^[SI]\d+(?=\s)')
SEVERITY_ORDER = {'high': 0, 'medium': 1, 'low': 2, 'info': 3}
MODULE_NAMES = {'evidence': 'File evidence', 'windows': 'Windows event logs',
                'inventory_scan': 'Windows inventory', 'parallel': 'Parallel Windows logs and inventory',
                'memory': 'Memory analysis', 'ioc_review': 'IOC review'}


def remap_label(value, mapping):
    return SOURCE_REFERENCE.sub(lambda match: mapping.get(match[0], match[0]), value, count=1)


@dataclass
class CompletedScan:
    module: str
    report: dict
    journal: object
    source_map: dict
    observed_utc: str


class CaseJournal:
    def __init__(self, scans):
        self.scans = scans

    def seek(self, position):
        if position != 0:
            raise ValueError('The investigation journal can only be rewound.')

    def __iter__(self):
        for record in self.records():
            yield json.dumps(record) + '\n'

    def records(self):
        for scan in self.scans:
            stream = (scan.journal.open(encoding='utf-8') if isinstance(scan.journal, Path)
                      else nullcontext(scan.journal))
            with stream as journal:
                journal.seek(0)
                for line in journal:
                    check_cancel()
                    record = json.loads(line)
                    record['source_id'] = scan.source_map[record['source_id']]
                    yield record


def review_iocs(args, scans, progress, advance, *, journal):
    case = prepare_case(args, progress, advance, journal)
    case.origin_by_source.update((source['id'], source.get('origin') or source_origin(source))
                                 for run in scans for source in run.report['sources'])
    total = sum(run.report['summary']['records_inspected'] for run in scans)
    known = {(ref['source_id'], ref['location'], item['type'], item['value'])
             for run in scans for finding in run.report['findings'] if finding['rule'] == 'ioc_match'
             for item in finding['details']['matched_indicators'] for ref in finding['evidence']}
    hash_types = {label: kind for kind, label in HASH_LABELS.items()}
    progress(f'Checking {total:,} collected records against {len(case.intel):,} loaded IOCs…')
    checked = 0
    for checked, row in enumerate(CaseJournal(scans).records(), 1):
        source, location = row['source_id'], row['location']
        structured = ({('ip', value) for value in row.get('ip_addresses', ())}
                      | {('domain', value) for kind, value in row.get('domains', ()) if kind == 'Network domain'}
                      | {(hash_types[kind], value) for kind, value in row.get('artifacts', ()) if kind in hash_types})
        indicators = structured & case.intel.keys() | matched_in_text(row['data'], case.intel)
        new = {(kind, value) for kind, value in indicators if (source, location, kind, value) not in known}
        if new:
            data = row['data']
            ref = Evidence(source, location, excerpt(data if isinstance(data, str) else json.dumps(data)),
                           utc(row['timestamp'], None) if row['timestamp'] else None, row['host'] or '',
                           accounts=tuple(row.get('accounts', ())))
            case.observe(ref, new)
        if checked % 128 == 0:
            advance(15 + 74 * checked // max(total, 1))
    report = report_for(case)
    report['summary']['ioc_records_checked'] = checked
    advance(90)
    return report


class CaseHistory:
    def __init__(self):
        self.scans = []

    def stage(self, module, report, journal):
        """Assign stable case IDs on a new scan without changing retained scans."""
        start_source = sum(len(run.report['sources']) for run in self.scans)
        start_intel = sum(len(run.report['threat_intelligence']['sources']) for run in self.scans)
        start_finding = sum(len(run.report['findings']) for run in self.scans)
        sources = {item['id']: f'S{index:04d}' for index, item in enumerate(report['sources'], start_source + 1)}
        intel = {item['id']: f'I{index:04d}' for index, item in enumerate(report['threat_intelligence']['sources'],
                                                                        start_intel + 1)}
        findings = {item['id']: f'F{index:04d}' for index, item in enumerate(report['findings'], start_finding + 1)}
        refs = sources if module != 'ioc_review' else {item['id']: item['id'] for run in self.scans
                                                       for item in run.report['sources']}
        scan_id = f'R{len(self.scans) + 1:04d}'
        for source in report['sources']:
            source['id'] = sources[source['id']]
            source['scan_id'] = scan_id
            source['scan_module'] = MODULE_NAMES[module]
        for source in report['threat_intelligence']['sources']:
            source['id'] = intel[source['id']]
        for finding in report['findings']:
            check_cancel()
            finding['id'] = findings[finding['id']]
            for ref in finding['evidence']:
                ref['source_id'] = refs[ref['source_id']]
            for item in finding['details'].get('matched_indicators', ()):
                item['intel_sources'] = [remap_label(label, intel) for label in item['intel_sources']]
                item['feed_context'] = [dict(row, reference=remap_label(row['reference'], intel))
                                        for row in item.get('feed_context', ())]
        for account in report['accounts']:
            account['source_ids'] = [sources[value] for value in account['source_ids']]
            account['finding_ids'] = [findings[value] for value in account['finding_ids']]
        for section in report.get('inventory', {}).values():
            for item in section:
                item['source_id'] = sources[item['source_id']]
                if item.get('audit_reference'):
                    item['audit_reference'] = remap_label(item['audit_reference'], sources)
        for issue in report['input_issues']:
            issue['source'] = sources.get(issue['source'], intel.get(issue['source'], issue['source']))
        report['scan_id'] = scan_id
        return CompletedScan(module, report, journal, sources, datetime.now(timezone.utc).isoformat())

    def close(self):
        for run in self.scans:
            if not isinstance(run.journal, Path):
                run.journal.close()
        self.scans.clear()


def combined_report(scans):
    sources, intel, findings, issues, metadata = [], [], [], [], []
    accounts, osint = {}, {}
    inventory, summary = defaultdict(list), Counter()
    partial = False
    for scan in scans:
        check_cancel()
        report = scan.report
        sources.extend(report['sources'])
        intel.extend(report['threat_intelligence']['sources'])
        findings.extend(report['findings'])
        issues.extend(report['input_issues'])
        partial |= report['status'] == 'partial'
        summary.update({key: value for key, value in report['summary'].items() if type(value) is int})
        metadata.append({'id': report['scan_id'], 'module': MODULE_NAMES[scan.module], 'completed_utc': scan.observed_utc,
                         'status': report['status'], 'records': report['summary'].get('ioc_records_checked',
                                                                                    report['summary']['records_inspected'])})
        for entry in report['accounts']:
            account = accounts.setdefault(entry['name'], {'records': 0, 'hosts': set(), 'source_ids': set(),
                                                          'finding_ids': set()})
            account['records'] += entry['records']
            for key in ('hosts', 'source_ids', 'finding_ids'):
                account[key].update(entry[key])
        for item in report['iocs']:
            if result := item.get('osint'):
                key = item['type'], item['value']
                if result['status'] == 'found' or osint.get(key, {}).get('status') != 'found':
                    osint[key] = result
        for key, rows in report.get('inventory', {}).items():
            inventory[key].extend(rows)

    for finding in findings:
        if finding['rule'] == 'ioc_match':
            for ref in finding['evidence']:
                for name in ref['accounts']:
                    if name in accounts:
                        accounts[name]['finding_ids'].add(finding['id'])

    findings.sort(key=lambda item: (SEVERITY_ORDER[item['severity']], item['last_observed_utc'] or '~'))
    techniques, indicators, timeline = investigation_outputs(findings)
    for item in indicators:
        if result := osint.get((item['type'], item['value'])):
            item['osint'] = result
    severity = Counter(item['severity'] for item in findings)
    selection = scans[-1].report['settings'].get('profile', 'auto')
    summary = dict(summary, sources_listed=len(sources), accounts_observed=len(accounts),
                   attack_techniques=len(techniques), iocs_listed=len(indicators),
                   ioc_matches=sum(item['status'] == 'intel_match' for item in indicators),
                   findings_by_severity={key: severity[key] for key in SEVERITY_ORDER},
                   lateral_movement_findings=sum(item['rule'] in LATERAL_RULES for item in findings),
                   exfiltration_findings=sum(item['rule'] == EXFILTRATION_RULE for item in findings))
    return {
        'schema': 'local-forensics-triage/v1', 'status': 'partial' if partial else 'complete',
        'summary': summary, 'settings': scans[-1].report['settings'],
        'scans': metadata, 'sources': sources, 'findings': findings, 'input_issues': issues,
        'threat_intelligence': {'sources': intel}, 'ai_assessment': {'status': 'disabled'},
        'mitre_attack': {'framework': 'MITRE ATT&CK Enterprise', 'techniques': techniques},
        'iocs': indicators, 'timeline': timeline, 'inventory': dict(inventory),
        'investigation_profile': investigation_profile(selection, sources),
        'accounts': [{'name': name, 'records': value['records'], 'hosts': sorted(value['hosts']),
                      'source_ids': sorted(value['source_ids']), 'finding_ids': sorted(value['finding_ids'])}
                     for name, value in sorted(accounts.items(), key=lambda item: (-item[1]['records'], item[0]))],
    }
