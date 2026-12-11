"""Desktop chat for the local forensic triage agent."""

import argparse
import os
import re
import sys
import threading
import tkinter as tk
from collections import deque
from contextlib import ExitStack, closing
from pathlib import Path
from queue import Empty, Queue
from tempfile import TemporaryDirectory
from time import monotonic
from tkinter import filedialog, messagebox, simpledialog, ttk

from forensic_agent import (
    LocalAnalyst, OllamaModel, offset, read_intel_catalog, triage_case, triage_inventory, triage_memory, triage_windows,
)
from forensic_case import CaseHistory, CaseJournal, combined_report, review_iocs
from forensic_activity_view import EventsTimeline
from forensic_dashboard import (
    ACCENT, BG, INPUT, PANEL, TEXT, VIEW_NAMES, EvidenceTable, InventoryTabs, chat_action, dark_text, style_dashboard,
)
from forensic_report import (
    EVENTS_TIMELINE_NAME, PDF_NAME, TIMELINE_NAME, WORKBOOK_NAME, evidence_timeline, write_event_interval,
    write_investigation, write_pdf, write_timeline,
)
from forensic_guidance import NEXT_STEPS, SPIKE_NEXT_STEPS, explain_finding
from forensic_elevation import collection_access
from forensic_exfiltration import RULE as EXFILTRATION_RULE, format_bytes
from forensic_events import event_overview
from forensic_integrity import IntegrityMonitor
from forensic_intel import REVIEW_LABELS, UPLOADED, feed_context_lines, indicator_origin, investigation_outputs, listed_intelligence
from forensic_inventory import DETAIL_FIELDS as INVENTORY_DETAILS
from forensic_lateral import LATERAL_RULES, activity_text
from forensic_osint import enrich, result_text
from forensic_profiles import PLATFORMS, PROFILES, ROLES, profile_values
from forensic_search import (
    COUNT_REQUEST, EVENT_ID, FINDINGS_REQUEST, NEXT_REQUEST, RECORD_ID, REVIEW_FILTER, REVIEW_SUMMARY, SOURCE_ID,
    EvidenceIndex, ScanEvidence,
    authentication_filter, excerpt_near, inventory_answer, live_message, query_terms, record_answer, record_time,
)
from forensic_tasks import InvestigationStopped, active_stop, check_cancel
from forensic_windows import is_administrator


FINDING_ID = re.compile(r'\b(?:F\d{4,}|L\d{4,}-\d{4,})\b', re.IGNORECASE)
SPIKE_CITATION = re.compile(r'\[(E\d{6,}|F\d{4,})\]')
AGENT_NAME = 'Dominicus'
EVIDENCE_QUESTION = re.compile(r'\b(?:evidence|sources?|citations?|excerpts?|records?)\b', re.IGNORECASE)
EVIDENCE_REQUEST = re.compile(r'^\s*(?:show|list) (?:the )?(?:evidence|sources?|citations?|excerpts?|records?)\b', re.IGNORECASE)
IOC_REQUEST = re.compile(r'^\s*(?:show|list) (?:me )?(?:the )?(?:iocs?\b|indicators\b)', re.IGNORECASE)
OBSERVED_IOC_REQUEST = re.compile(r'^\s*(?:show|list|what|which|count|how many)(?: me)?(?: are)?(?: the)? '
                                 r'(observed (?:iocs?|indicators)|(?:file |observed )?hashes)\b', re.I)
ATTACK_REQUEST = re.compile(r'^\s*(?:show|list|what is) (?:me )?(?:the )?(?:mitre\b|att&ck\b|techniques\b)', re.IGNORECASE)
EVENT_OVERVIEW_REQUEST = re.compile(r'^\s*(?:summarize|describe|overview of) (?:the )?(?:events?|activity) timeline\b', re.I)
FOLLOW_UP = re.compile(r'\b(?:it|this|that|those|them|there|more)\b', re.IGNORECASE)
CONTEXT_REQUEST = re.compile(r'^\s*(?:show|open|review) (?:me )?(?:the )?(?:evidence )?context (?:for |around )?(F\d{4,}|L\d{4,}-\d{4,})[?.!]*\s*$', re.I)
LIVE_FINDINGS_PAGE = 300
LIVE_REFRESH_SECONDS = 0.35
QUESTION_WORDS = set((
    'about after can check could did does explain find first how investigate more next please prior '
    'review should show step steps tell than that the them then there these this those verify was '
    'what when where which why will with would you'
).split())


class Conversation:
    def __init__(self):
        self.report = None
        self.analyst = None
        self.history = deque(maxlen=3)
        self.focus = ()
        self.record_focus = ()

    def close(self):
        if self.analyst is not None:
            self.analyst.close()
            self.analyst = None

    def scan(self, args, progress=lambda _: None, advance=lambda _: None, *, journal=None, publish=True):
        report = triage_case(argparse.Namespace(**{**vars(args), 'model': None}), progress, advance, journal=journal)
        return self.start_case(report, publish=publish)

    def scan_windows(self, args, progress, advance=lambda _: None, *, journal=None, publish=True):
        report = triage_windows(argparse.Namespace(**{**vars(args), 'model': None}), progress, advance, journal=journal)
        return self.start_case(report, live=True, publish=publish)

    def scan_parallel(self, args, progress, advance, *, journal, publish, inventory_progress):
        report = triage_windows(argparse.Namespace(**{**vars(args), 'model': None}), progress, advance,
                                journal=journal, inventory_progress=inventory_progress)
        return self.start_case(report, publish=publish)

    def scan_memory(self, args, progress, advance=lambda _: None, *, journal=None, publish=True):
        return self.start_case(triage_memory(args, progress, advance, journal=journal), publish=publish)

    def scan_inventory(self, args, progress, advance=lambda _: None, *, journal=None, publish=True):
        return self.start_case(triage_inventory(args, progress, advance, journal=journal), publish=publish)

    def start_case(self, report, *, live=False, publish=True):
        summary = report['summary']
        findings = report['findings']
        if live and summary['records_inspected']:
            opening = [f"Reviewed {summary['records_inspected']:,} Windows event records. Found {len(findings)} investigative leads."]
        elif live:
            opening = []
        else:
            opening = [f"Scanned {summary['records_inspected']} records across {summary['sources_listed']} listed sources. "
                       f'Found {len(findings)} investigative leads.']
        if report['status'] == 'partial' and live:
            opening.append('Windows coverage was partial. The channel messages above and the saved report describe the gaps.')
        elif report['status'] == 'partial':
            opening.append('The scan was partial. Review these input issues and rescan affected evidence.')
            paths = {source['id']: source['path'] for source in report['sources'] if source.get('path')}
            for issue in [item for item in report['input_issues'] if item['level'] == 'partial'][:3]:
                label = paths.get(issue['source'], issue['source'])
                opening.append(f"{label}\n{issue['message']}")
        if count := summary.get('lateral_movement_findings', 0):
            opening.append(f'Found {count:,} possible lateral-movement findings. Select Lateral movement to review them.')
        if count := summary.get('exfiltration_findings', 0):
            opening.append(f'Found {count:,} leads for possible data exfiltration. Select Data exfiltration to review the outbound activity.')
        inventory = report.get('inventory', {})
        if any(inventory.get(key) for key in ('network_adapters', 'software', 'scheduled_tasks', 'startup_items')):
            opening.append('The Inventory tab lists collected host details, adapters, software, scheduled tasks, and startup items.')
        if count := len(inventory.get('network_activity', ())):
            opening.append(f'Network Activity contains {count:,} observations for review.')
        if publish:
            self.report = report
            self.history.clear()
            selected = self.priorities(findings)
            self.focus = tuple(item['id'] for item in selected)
            opening.append(self.guidance(selected))
        return report, '\n\n'.join(opening)

    def attack_summary(self, report=None):
        techniques = (report or self.report)['mitre_attack']['techniques']
        intro = 'MITRE ATT&CK Enterprise catalogs adversary behaviors. Technique mappings help explain what each finding may represent.'
        if not techniques:
            return intro + '\nThe current findings have no technique mappings.'
        lines = [f"{entry['id']} · {entry['name']} ({', '.join(entry['tactics'])})" for entry in techniques]
        return '\n'.join([intro, *lines])

    def ioc_summary(self, report=None, *, iocs=None):
        if iocs is None:
            iocs = (report or self.report)['iocs']
        if not iocs:
            return 'The current findings contain no IP addresses, domains, or SHA-256 values for the IOC list.'
        lines = ['IOC list · intelligence matches and candidate observables']
        for item in iocs[:12]:
            status = {'intel_match': 'Intelligence match', 'loaded': 'Loaded', 'candidate': 'Candidate'}[item['status']]
            refs = ', '.join(item['finding_ids'][:5])
            lines.append(f"{status} · {item['type']} {item['value']}" + (f' · {refs}' if refs else ''))
            if result := item.get('osint'):
                facts = result_text(result)
                lines.append(f"{result['provider']} · {result['status']}" + (f' · {facts}' if facts else ''))
        if len(iocs) > 12:
            lines.append('Open Malicious IOCs for the complete loaded list and evidence matches.')
        return '\n'.join(lines)

    @staticmethod
    def priorities(findings):
        chosen = []
        seen = set()
        for item in findings:
            rule = item['rule']
            category = 'authentication' if rule in {'login_after_failures', 'repeated_login_failures'} else rule
            key = item['host'], category
            if key not in seen:
                seen.add(key)
                chosen.append(item)
                if len(chosen) == 3:
                    break
        return chosen

    def relevant(self, question, findings):
        by_id = {item['id']: item for item in findings}
        by_id.update((item['preview_id'], item) for item in findings if item.get('preview_id'))
        requested = tuple(dict.fromkeys(token.upper() for token in FINDING_ID.findall(question)))
        if requested:
            return [by_id[key] for key in requested if key in by_id], [key for key in requested if key not in by_id]
        terms = set(re.findall(r'[\w.:-]{3,}', question.casefold())) - QUESTION_WORDS
        scored = []
        for item in findings:
            accounts = {name for ref in item['evidence'] for name in ref.get('accounts', ())}
            searchable = ' '.join((item['rule'].replace('_', ' '), item['description'], item['host'] or '',
                                   ' '.join(accounts), ' '.join(map(str, item['details'].values())))).casefold()
            score = sum(term in searchable for term in terms)
            if score:
                scored.append((score, item))
        if scored:
            scored.sort(key=lambda match: match[0], reverse=True)
            return self.priorities(item for _, item in scored), []
        if self.focus and (FOLLOW_UP.search(question) or EVIDENCE_QUESTION.search(question)):
            return [by_id[key] for key in self.focus[:3] if key in by_id], []
        return (self.priorities(findings) if NEXT_REQUEST.search(question) else []), []

    def guidance(self, selected, *, show_evidence=False, report=None):
        report = report or self.report or {'sources': [], 'summary': {'records_inspected': 0}, 'status': 'partial'}
        if not selected:
            sources = report['sources']
            if not report['summary']['records_inspected'] and any(item.get('kind') == 'windows_event_log' for item in sources):
                if report['status'] == 'partial':
                    return ('The scan collected no usable Windows events. Address the channel messages above and select '
                            'Scan Windows logs again, or add a Windows event export for offline analysis.')
                return 'The available logs contained zero events matching the selected event IDs and time window.'
            return ('No leads matched the supported rules. Check that the evidence covers the affected hosts and '
                    'incident window. Review the input issues and collect or export missing logs before drawing conclusions.')
        files = {entry['id']: entry.get('channel') or Path(entry['path']).name for entry in report['sources']}
        sections = ['Rule-based next steps']
        for item in selected:
            host = f" on {item['host']}" if item['host'] and item['rule'] != 'lateral_multiple_hosts' else ''
            action = NEXT_STEPS.get(item['rule'], 'Verify the underlying records and compare with related telemetry.')
            lines = [f"[{item['id']}] {item['severity'].capitalize()} priority{host}", item['description'],
                     f'Why it fired · {explain_finding(item)}', action]
            if item['rule'] in LATERAL_RULES:
                details = item['details']
                lines[2:2] = [f"Source {details['source_ip']} → {', '.join(details['destination_hosts'])}",
                              f"Account {details['account']} · {activity_text(details)}"]
            elif item['rule'] == 'ioc_match':
                lines[2:2] = [f"Matched {indicator['type']} {indicator['value']}"
                              for indicator in item['details']['matched_indicators'][:6]]
            elif item['rule'] == EXFILTRATION_RULE:
                details = item['details']
                direction = f"{details['source_ip']} → {details['destination']}"
                volume = f"{format_bytes(details['bytes_sent'])} sent across {details['transfer_records']:,} records"
                if details['bytes_received'] is not None:
                    volume += f" · {format_bytes(details['bytes_received'])} received"
                lines[2:2] = [direction, volume]
                if details['destination_domains']:
                    lines.insert(4, 'Domains · ' + ', '.join(details['destination_domains']))
                if details['account']:
                    lines.insert(4, f"Account {details['account']}")
                if details['additional_records']:
                    lines.insert(4, f"{details['additional_records']:,} more contributing records are in Logs Investigated.")
            if item['mitre_attack']:
                lines.append('ATT&CK · ' + ', '.join(f"{entry['id']} {entry['name']}" for entry in item['mitre_attack']))
            refs = item['evidence']
            if show_evidence:
                shown = refs[:6]
            else:
                shown = refs[:1] + refs[-1:] if len(refs) > 1 else refs
            for ref in shown:
                file = files.get(ref['source_id'], ref['source_id'])
                if item['id'].startswith('L') and not item.get('retained_evidence'):
                    label = f"Live {ref['source_id']}"
                else:
                    label = f"{ref['source_id']} · {file}"
                lines.append(f"  {label} · {ref['location'] or 'JSON root'}")
                if show_evidence:
                    safe_excerpt = ''.join(char if char.isprintable() else ' ' for char in ref['excerpt'])
                    lines.append(f'    {safe_excerpt}')
            if len(shown) < len(refs) and show_evidence:
                lines.append(f'  See the saved report for {len(refs) - len(shown)} more cited records.')
            sections.append('\n'.join(lines))
        return '\n\n'.join(sections)

    def explain_spike(self, index, query, scope, clock, report, evidence, model_path=None):
        period = scope['period']
        count, prior, drivers, linked = index.spike_context(query, **scope)
        host = scope.get('host')
        where = 'all hosts' if host is None else (host or 'unknown host')
        if activity := scope.get('activity'):
            where += f' · {activity}'
        where = SPIKE_CITATION.sub(r'\1', where)
        lines = [f'Spike review · {period.start:%Y-%m-%d %H:%M} to {period.end:%Y-%m-%d %H:%M} · {clock}',
                 f"{count:,} charted events for {where}. The preceding interval recorded {prior:,} matching events."]
        if drivers:
            lines += ['', 'What drove it']
            for row in drivers:
                label = SPIKE_CITATION.sub(r'\1', row['event_summary'])
                code = f" · Event {row['event_id']}" if row['event_id'] else ''
                lines.append(f"• {row['count']:,} ({row['count'] / count:.1%}) · {label}{code} [E{row['record']:06d}]")
            if other := count - sum(row['count'] for row in drivers):
                lines.append(f'• {other:,} events across other activity')

        by_record = {(item['source_id'], item['location']): item['findings'] for item in evidence}
        detection_records = {}
        for row in linked:
            for finding_id in by_record.get((row['source'], row['location']), ()):
                detection_records.setdefault(finding_id, row['id'])
        related = [item for item in report['findings'] if item['id'] in detection_records]
        lines += ['', f'Related detections in this interval · {len(related):,}']
        for item in related[:5]:
            lines.append(f"• [{item['id']}] {item['severity'].capitalize()} · {item['description']} "
                         f"[E{detection_records[item['id']]:06d}]")
        if len(related) > 5:
            lines.append(f'{len(related) - 5:,} more linked detections are in the Evidence timeline.')

        next_steps = [NEXT_STEPS[item['rule']] for item in related[:2] if item['rule'] in NEXT_STEPS]
        if drivers:
            next_steps.append(SPIKE_NEXT_STEPS.get(drivers[0]['event_activity'],
                'Open the leading records and compare them with activity from the same host or source before and after the spike.'))
        if clock != 'UTC':
            next_steps.append('Confirm the UTC offset for this source before comparing the spike with other logs.')
        if not next_steps:
            next_steps.append('Confirm coverage for the selected interval and refresh the timeline after collecting more logs.')
        lines += ['', 'Recommended next checks', *(f'• {step}' for step in dict.fromkeys(next_steps))]
        if model_path and drivers:
            if self.analyst is None or self.analyst.model_path != model_path:
                self.close()
                self.analyst = LocalAnalyst(model_path)
            groups = [{'id': f"E{row['record']:06d}", 'summary': row['event_summary'],
                       'event_id': row['event_id'], 'events_of_this_type': row['count'],
                       'total_charted_events': count, 'preceding_interval_events': prior} for row in drivers]
            assessment = self.analyst.assess(
                'Suggest a short defensive verification step for this event spike. The evidence records contain event '
                'group counts and a representative record ID. Keep time proximity separate from causation.',
                related[:5], evidence=groups,
            )
            if assessment['status'] == 'ok' and assessment['notes']:
                lines += ['', 'Local model assessment']
                for note in assessment['notes']:
                    text = SPIKE_CITATION.sub(r'\1', note['assessment'])
                    lines.append(f'• {text} ' + ' '.join(f'[{ref}]' for ref in note['finding_ids']))
        return '\n'.join(lines)

    def ask(self, question, model_path=None, *, report=None, index=None, live=(), collecting=False):
        if index is not None and EVENT_OVERVIEW_REQUEST.search(question):
            return event_overview(*index.event_timeline_overview())
        observed = OBSERVED_IOC_REQUEST.search(question)
        if index is not None and observed:
            hashes = observed[1].casefold().endswith('hashes')
            count, rows = index.observed_ioc_page('hashes' if hashes else '', 0, 6)
            singular, plural = ('hash', 'hashes') if hashes else ('IOC', 'IOCs')
            answer = f'{count:,} unique observed {singular if count == 1 else plural}.'
            if not COUNT_REQUEST.search(question):
                answer += '\n' + '\n'.join(f"{row['kind']} · {row['value']} · {row['records']:,} records [E{row['id']:06d}]"
                                         for row in rows)
            return answer.strip()
        report = report or self.report or {
            'summary': {'records_inspected': 0}, 'inventory': {}, 'status': 'partial',
            'sources': [], 'findings': [], 'iocs': [], 'mitre_attack': {'techniques': []},
        }
        if live:
            report = {**report, 'findings': [*live, *report['findings']]}
            if IOC_REQUEST.search(question) or ATTACK_REQUEST.search(question):
                techniques, indicators, _ = investigation_outputs(live)
                known = {(item['type'], item['value']) for item in report['iocs']}
                attack_ids = {item['id'] for item in report['mitre_attack']['techniques']}
                report['iocs'] = [*report['iocs'], *(item for item in indicators if (item['type'], item['value']) not in known)]
                report['mitre_attack'] = {'techniques': [*report['mitre_attack']['techniques'],
                                                        *(item for item in techniques if item['id'] not in attack_ids)]}
        if IOC_REQUEST.search(question):
            return self.ioc_summary(report)
        if ATTACK_REQUEST.search(question):
            return self.attack_summary(report)
        if index is not None and REVIEW_SUMMARY.search(question):
            return index.review_summary()
        findings = report['findings']
        selected, unknown = self.relevant(question, findings)
        if unknown:
            return f"Finding {' / '.join(unknown)} was not found in this scan. Use an ID shown in the chat or saved report."
        selected_ids = tuple(item['id'] for item in selected)
        explicit_finding = FINDING_ID.search(question) is not None
        next_steps = NEXT_REQUEST.search(question) is not None
        rows = []
        fallback = ''
        if not explicit_finding and FINDINGS_REQUEST.search(question) and not next_steps:
            severity = re.search(r'\b(high|medium|low|info)(?:[- ](?:severity|priority))?\b', question, re.I)
            filtered = [item for item in findings if not severity or item['severity'] == severity[1].casefold()]
            qualifier = re.search(r'\b(?:for|on|about|related to)\s+(.+)', question, re.I)
            if qualifier:
                terms = query_terms(qualifier[1])
                filtered = [item for item in filtered if all(term in str(item).casefold() for term in terms)]
            selected = self.priorities(filtered)
            selected_ids = tuple(item['id'] for item in selected)
            label = f'{severity[1].lower()}-priority ' if severity else ''
            noun = 'finding' if len(filtered) == 1 else 'findings'
            fallback = f'{len(filtered):,} {label}{noun} in the evidence collected so far.'
            if selected and not COUNT_REQUEST.search(question):
                fallback += '\n\n' + self.guidance(selected, report=report)
        if not explicit_finding:
            if (not next_steps and not fallback
                    and not (EVENT_ID.search(question) or RECORD_ID.search(question) or REVIEW_FILTER.search(question))):
                fallback = inventory_answer(question, report) or ''
                if index is not None and not fallback:
                    fallback = index.observations(question) or ''
            if index is not None and not fallback:
                follow_records = self.record_focus if FOLLOW_UP.search(question) and not query_terms(question) else ()
                rows, count, terms = index.find(question, follow_ids=follow_records)
                if rows or (COUNT_REQUEST.search(question) and REVIEW_FILTER.search(question)):
                    fallback = record_answer(rows, count, terms, question)
                    self.record_focus = tuple(row['id'] for row in rows)
                    if next_steps:
                        references = {(row['source'], row['location']) for row in rows}
                        selected = self.priorities(
                            item for item in findings if any(
                                (('Live ' if item['id'].startswith('L') and not item.get('retained_evidence') else '') + ref['source_id'],
                                 ref['location'] or 'JSON root') in references for ref in item['evidence']))
                        selected_ids = tuple(item['id'] for item in selected)
                        if selected:
                            fallback += '\n\n' + self.guidance(selected, report=report)
                        elif any(row['event_id'] in {'4624', '4625'} for row in rows):
                            fallback += ('\n\nNext step · Compare successful and failed logons for these accounts and '
                                         'source addresses. Check logon type, destination host, and adjacent identity logs.')
                        else:
                            fallback += ('\n\nNext step · Compare the cited activity with the same host and account in '
                                         'adjacent records. Verify the timestamp, source, and whether the activity was authorized.')
                elif COUNT_REQUEST.search(question) and not (
                        terms or EVENT_ID.search(question) or RECORD_ID.search(question) or SOURCE_ID.search(question)
                        or authentication_filter(question)[1]):
                    fallback = f'{index.count_records():,} records reviewed and searchable so far.'
                elif (RECORD_ID.search(question) or EVENT_ID.search(question) or REVIEW_FILTER.search(question)
                      or authentication_filter(question)[1]):
                    fallback = 'No reviewable records match that reference in the collected evidence.'
        if not fallback and (selected or next_steps):
            fallback = self.guidance(selected, show_evidence=bool(EVIDENCE_QUESTION.search(question)), report=report)
        if not fallback:
            fallback = ('No matching finding or reviewed record was found. Try a hostname, account, event ID, '
                        'IP address, or an exact phrase in quotes.')
        answer, cited = fallback, selected_ids
        if (model_path and (selected or rows) and not EVIDENCE_REQUEST.search(question)
                and not COUNT_REQUEST.search(question)):
            if self.analyst is None or self.analyst.model_path != model_path:
                self.close()
                self.analyst = LocalAnalyst(model_path)
            options = {'history': list(self.history), 'focus': selected_ids}
            if rows:
                options['evidence'] = [{'id': f"E{row['id']:06d}", 'source': row['source'], 'location': row['location'],
                                        'host': row['host'], 'timestamp_utc': row['time'], 'event_id': row['event_id'],
                                        'review_status': REVIEW_LABELS[row['review']],
                                        'excerpt': excerpt_near(row['body'], query_terms(question), 500)} for row in rows[:5]]
            result = self.analyst.assess(question, selected if rows else findings, **options)
            if result['status'] == 'ok':
                notes = [f"{note['assessment']} [{', '.join(note['finding_ids'])}]" for note in result['notes']]
                if result['limitations']:
                    notes.append(f"Evidence gaps: {result['limitations']}")
                if notes:
                    answer = 'Local model assessment\n\n' + '\n\n'.join(notes) + '\n\n' + fallback
                    cited = tuple(dict.fromkeys(ref for note in result['notes'] for ref in note['finding_ids'])) or selected_ids
            elif result['status'] == 'error':
                answer = f"Local model unavailable: {result['error']}\n\n{fallback}"
        self.focus = cited
        self.history.append({'question': question, 'finding_ids': cited[:6]})
        if collecting:
            answer = 'Scan in progress · evidence collected so far\n\n' + answer
        return answer


class EvidenceDetails(simpledialog.Dialog):
    def __init__(self, parent, name, metadata):
        self.name = name
        self.metadata = metadata
        super().__init__(parent, title='Evidence host details')

    def body(self, frame):
        ttk.Label(frame, text=self.name, wraplength=350).grid(row=0, column=0, columnspan=2, pady=(0, 8))
        self.fields = {}
        for number, (key, label, choices) in enumerate((
            ('host', 'Host name', ()), ('role', 'Host role', ROLES),
            ('platform', 'Operating system', PLATFORMS), ('version', 'OS version or build', ()),
            ('utc_offset', 'Export UTC offset', ()),
        ), 1):
            value = tk.StringVar(frame, value=self.metadata.get(key, ''))
            self.fields[key] = value
            ttk.Label(frame, text=label).grid(row=number, column=0, sticky='w', padx=(0, 8), pady=4)
            control = (ttk.Combobox(frame, textvariable=value, values=('', *choices), state='readonly') if choices
                       else ttk.Entry(frame, textvariable=value))
            control.grid(row=number, column=1, sticky='ew', pady=4)
            if key == 'host':
                initial = control
        ttk.Label(frame, text='Leave unknown values blank. Enter an offset such as -05:00 for local export times. Rescan to apply.',
                  wraplength=350).grid(row=6, column=0, columnspan=2, sticky='w', pady=(8, 0))
        return initial

    def validate(self):
        if label := self.fields['utc_offset'].get().strip():
            try:
                offset(label)
            except argparse.ArgumentTypeError as exc:
                messagebox.showerror('Invalid UTC offset', str(exc), parent=self)
                return False
        return True

    def apply(self):
        self.result = {key: text for key, value in self.fields.items()
                       if (text := ''.join(char for char in value.get().strip()[:180] if char.isprintable()))}


class ChatWindow:
    def __init__(self, root, args):
        self.root = root
        self.args = args
        self.session = Conversation()
        self.case_history = CaseHistory()
        self.journal_folder = TemporaryDirectory(prefix='forensic-case-')
        self.evidence_index = EvidenceIndex()
        self.jobs = Queue()
        self.results = Queue()
        self.chat_jobs = Queue()
        self.chat_results = Queue()
        self.export_jobs = Queue()
        self.export_results = Queue()
        self.export_lock = threading.Lock()
        self.auto_stop = None
        self.pending_auto_export = None
        self.chat_busy = False
        self.pending_spike = None
        self.active_spike = None
        self.spike_in_progress = False
        self.scan_attempt = 0
        self.live_scan = None
        self.live_stamp = (0, 0)
        self.live_refresh_at = 0
        self.callback = None
        self.stop_request = None
        self.close_requested = False
        self.integrity_monitor = None
        self.collection_priority = threading.Event()
        self.parallel_recent = None
        self.memory_image = None
        self.osint_key = os.environ.get('FORENSIC_VT_API_KEY', '').strip() if args.osint else ''
        self.report = None
        self.export_folder = None
        self.timeline = []
        self.last_scan = None
        self.detection_window = None
        self.indicator_base = {}
        self.model_path = OllamaModel(args.ollama) if args.ollama else args.model
        self.sources = ([(path, 'Evidence') for path in args.inputs] + [(path, 'Baseline') for path in args.baseline]
                        + [(path, 'IOC list') for path in args.intel])
        self.intel_catalog = read_intel_catalog(args)
        self.evidence_metadata = dict(getattr(args, 'evidence_metadata', {}))
        self.windows_available = sys.platform == 'win32'

        self.root.title(AGENT_NAME)
        self.root.geometry(f'{min(1440, self.root.winfo_screenwidth() - 48)}x{min(850, self.root.winfo_screenheight() - 92)}')
        self.root.minsize(1000, 620)
        self.root.protocol('WM_DELETE_WINDOW', self.close)
        self.build()
        self.refresh_sources()
        self.set_model_label()
        self.append('Agent', 'Investigate evidence to populate Records and Observed IOCs. Upload an IOC list to populate Malicious IOCs. '
                    'Select Scan Windows logs to collect from this host.')
        self.load_indicators()
        if args.intel:
            self.describe_intel_import()
        self.update_controls()
        self.worker = threading.Thread(target=self.work, args=(self.jobs, self.results),
                                       daemon=True, name='forensic-chat-worker')
        self.worker.start()
        self.chat_worker = threading.Thread(target=self.work, args=(self.chat_jobs, self.chat_results, self.session),
                                            daemon=True, name='forensic-analyst-chat')
        self.chat_worker.start()
        self.export_worker = threading.Thread(target=self.work, args=(self.export_jobs, self.export_results),
                                              daemon=True, name='forensic-background-export')
        self.export_worker.start()
        if args.osint and not self.osint_key:
            self.root.after_idle(self.configure_osint)

    def build(self):
        style_dashboard(self.root)
        outer = ttk.Frame(self.root, padding=(18, 13))
        outer.pack(fill='both', expand=True)
        header = ttk.Frame(outer)
        header.pack(fill='x')
        logo = Path(__file__).with_name('dominicus-logo.png')
        if logo.is_file():
            artwork = tk.PhotoImage(master=self.root, file=logo)
            self.brand_logo = tk.PhotoImage(master=self.root)
            # Frame the supplied emblem for the header while preserving the original artwork on disk.
            self.brand_logo.tk.call(self.brand_logo, 'copy', artwork, '-from', 348, 130, 908, 765, '-subsample', 12, 12)
            ttk.Label(header, image=self.brand_logo).pack(side='left', padx=(0, 10))
            self.root.iconphoto(True, self.brand_logo)
        ttk.Label(header, text=AGENT_NAME, style='Title.TLabel').pack(side='left')
        self.evidence_flag = ttk.Label(header, style='EvidenceFlag.TLabel')
        self.evidence_flag.pack(side='right', padx=(8, 0))
        brand_rule = ttk.Frame(outer)
        brand_rule.pack(fill='x', pady=(2, 0))
        ttk.Frame(brand_rule, height=2, style='BrandBlue.TFrame').pack(side='left', fill='x', expand=True)
        ttk.Frame(brand_rule, height=2, style='BrandRed.TFrame').pack(side='left', fill='x', expand=True)

        metrics = ttk.Frame(outer)
        metrics.pack(fill='x', pady=(10, 8))
        self.metrics = {}
        for index, (key, name) in enumerate((('records', 'Records reviewed'), ('detections', 'Security detections'),
                                             ('accounts', 'Accounts observed'), ('indicators', 'Malicious IOCs'),
                                             ('attack', 'ATT&CK techniques'))):
            metrics.columnconfigure(index, weight=1, uniform='metric')
            card = ttk.Frame(metrics, style='Panel.TFrame', padding=(12, 6))
            card.grid(row=0, column=index, sticky='ew', padx=(0, 8 if index < 4 else 0))
            value = tk.StringVar(value='—')
            self.metrics[key] = value
            ttk.Label(card, text=name, style='Muted.TLabel').pack(anchor='w')
            ttk.Label(card, textvariable=value, style='Metric.TLabel').pack(anchor='w')
        progress_panel = ttk.Frame(outer)
        progress_panel.pack(fill='x', pady=(2, 10))
        ttk.Label(progress_panel, text='Investigation progress', style='Status.TLabel').pack(side='left')
        self.progress_value = tk.IntVar(value=0)
        self.progress_text = tk.StringVar(value='0%')
        ttk.Progressbar(progress_panel, maximum=100, variable=self.progress_value).pack(side='left', fill='x', expand=True, padx=10)
        ttk.Label(progress_panel, textvariable=self.progress_text, width=5, style='Status.TLabel').pack(side='left')

        panels = tk.PanedWindow(outer, orient='horizontal', bg=BG, sashwidth=9, sashpad=1, relief='flat', bd=0)
        case = ttk.Frame(panels, padding=10, width=220, style='Panel.TFrame')
        workspace = ttk.Frame(panels, width=680)
        chat = ttk.Frame(panels, padding=10, width=360, style='Panel.TFrame')
        panels.add(case, minsize=190, stretch='never')
        panels.add(workspace, minsize=440, stretch='always')
        panels.add(chat, width=345, minsize=310, stretch='never')
        self.build_sources(case)
        self.build_workspace(workspace)
        self.build_chat(chat)
        self.build_footer(outer)
        panels.pack(fill='both', expand=True)

    def build_sources(self, case):
        ttk.Label(case, text='Investigation type', style='Section.TLabel').pack(anchor='w', pady=(0, 5))
        self.profile = ttk.Combobox(case, values=tuple(PROFILES.values()), state='readonly')
        self.profile.set(PROFILES[getattr(self.args, 'profile', 'auto')])
        self.profile.pack(fill='x', pady=(0, 9))
        ttk.Label(case, text='Evidence sources', style='Section.TLabel').pack(anchor='w', pady=(0, 6))
        self.file_button = ttk.Button(case, text='Upload evidence…', command=self.add_files)
        self.intel_button = ttk.Button(case, text='Upload IOC list…', command=self.add_intel)
        self.snapshot_button = ttk.Button(case, text='Upload snapshot…', command=self.add_snapshots)
        for button in (self.file_button, self.intel_button, self.snapshot_button):
            button.pack(fill='x', pady=(0, 4))
        self.folder_button = ttk.Button(case, text='Evidence folder…', command=self.add_folder)
        self.snapshot_folder_button = ttk.Button(case, text='Snapshot folder…', command=self.add_snapshot_folder)
        self.baseline_button = ttk.Button(case, text='Add baseline…', command=self.add_baselines)
        for button in (self.folder_button, self.snapshot_folder_button, self.baseline_button):
            button.pack(fill='x', pady=(0, 4))

        evidence_list = ttk.Frame(case, style='Panel.TFrame')
        evidence_list.pack(fill='both', expand=True)
        self.evidence = tk.Listbox(evidence_list, width=20, height=8, selectmode='extended', exportselection=False,
                                   background=INPUT, foreground=TEXT, selectbackground='#22436B',
                                   selectforeground=TEXT, bd=0, highlightthickness=0, activestyle='none')
        scrollbar = ttk.Scrollbar(evidence_list, orient='vertical', command=self.evidence.yview)
        self.evidence.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y')
        self.evidence.pack(side='left', fill='both', expand=True)
        self.evidence.bind('<<ListboxSelect>>', lambda event: self.update_controls())
        source_actions = ttk.Frame(case, style='Panel.TFrame')
        source_actions.pack(fill='x', pady=6)
        self.details_button = ttk.Button(source_actions, text='Host details…', command=self.edit_evidence_details)
        self.details_button.pack(side='left')
        self.remove_button = ttk.Button(source_actions, text='Remove', command=self.remove_selected)
        self.remove_button.pack(side='right')

        ttk.Label(case, text='Local analyst', style='Section.TLabel').pack(anchor='w', pady=(9, 0))
        model_bar = ttk.Frame(case, style='Panel.TFrame')
        model_bar.pack(fill='x', pady=(5, 0))
        self.model_button = ttk.Button(model_bar, text='Choose GGUF…', command=self.choose_model)
        self.model_button.pack(side='left')
        self.ollama_button = ttk.Button(model_bar, text='Ollama…', command=self.choose_ollama)
        self.ollama_button.pack(side='left', padx=(4, 0))
        self.clear_model_button = ttk.Button(case, text='Clear model', command=self.clear_model)
        self.clear_model_button.pack(anchor='w', pady=(3, 0))
        self.model_label = ttk.Label(case, wraplength=195, style='Muted.TLabel')
        self.model_label.pack(anchor='w', pady=(2, 0))

    def build_workspace(self, workspace):
        self.tabs = ttk.Notebook(workspace)
        self.tabs.pack(fill='both', expand=True)
        self.compact_tabs = None
        views = {
            'profile': (('Priority', 78), ('Host or source', 151), ('Evidence review', 208), ('Status', 165), ('Records', 74)),
            'detections': (('ID', 72), ('Priority', 77), ('Host', 100), ('Detection', 300)),
            'lateral': (('ID', 64), ('Priority', 72), ('Source IP', 108), ('Destination', 168), ('Activity', 230)),
            'exfiltration': (('ID', 64), ('Priority', 72), ('Source IP', 115), ('Destination', 155), ('Bytes sent', 98),
                             ('Activity', 180)),
            'accounts': (('Account', 140), ('Records', 72), ('Hosts', 120), ('Related findings', 210)),
            'observed_iocs': (('Type', 109), ('Indicator', 260), ('Records', 65), ('Origin', 125), ('First record', 95)),
            'indicators': (('Type', 65), ('Indicator', 175), ('Status', 105), ('Related findings', 115), ('Feed verdict', 115),
                           ('Origin', 166)),
            'records': (('Record', 74), ('Timestamp', 185), ('Host', 105), ('Event', 59),
                        ('Review status', 144), ('Source and locator', 190), ('Origin', 125)),
            'attack': (('ID', 100), ('Tactics', 150), ('Findings', 72), ('Technique', 215)),
            'timeline': (('Timestamp UTC', 143), ('Priority', 75), ('Source', 70), ('Record', 178), ('Finding IDs', 142)),
        }
        self.tables = {}
        paged = {'records': self.records_page, 'observed_iocs': self.observed_iocs_page}
        for view, headers in views.items():
            chart = view if view in {'timeline', 'lateral', 'exfiltration'} else None
            drill_down = self.open_detection_context if view in {'detections', 'lateral', 'exfiltration'} else None
            if view == 'observed_iocs':
                drill_down = lambda item: self.open_indexed_record(item['id'])
            table = EvidenceTable(self.tabs, headers, lambda item, key=view: self.record_detail(key, item),
                                  chart=chart, open_reference=self.open_timeline_reference,
                                  fetch_page=paged.get(view), drill_down=drill_down,
                                  drill_label='Open record' if view == 'observed_iocs' else 'Drill down…')
            if view in {'records', 'indicators'}:
                columns = tuple(table.tree['columns'])
                table.tree.configure(displaycolumns=(columns[0], columns[-1], *columns[1:-1]))
            self.tables[view] = table
            self.tabs.add(table, text=VIEW_NAMES[view])
        inventory = InventoryTabs(self.tabs, lambda item: self.record_detail('inventory', item), self.open_inventory_record)
        self.tables['inventory'] = inventory
        self.tabs.insert(0, inventory, text=VIEW_NAMES['inventory'])
        self.tabs.insert(1, self.tables['records'])
        self.tabs.insert(2, self.tables['profile'])
        self.tabs.insert(3, self.tables['observed_iocs'])
        self.tabs.insert(4, self.tables['indicators'])
        events = EventsTimeline(self.tabs, self.evidence_index, lambda row: self.record_detail('events_timeline', row),
                                self.open_indexed_record, self.export_event_interval, self.request_spike_explanation)
        self.tables['events_timeline'] = events
        self.events_overview = events.overview
        self.tabs.insert(2, events, text=VIEW_NAMES['events_timeline'])
        self.tabs.select(self.tables['detections'])
        self.tabs.bind('<Configure>', self.resize_tabs)
        self.tabs.bind('<<NotebookTabChanged>>', lambda _: self.refresh_paged_views())

    def resize_tabs(self, event):
        compact = event.width < 760
        if self.compact_tabs == compact:
            return
        self.compact_tabs = compact
        labels = {'profile': 'Profile', 'observed_iocs': 'Seen IOCs', 'indicators': 'Mal. IOCs', 'lateral': 'Lateral',
                  'exfiltration': 'Exfiltration', 'timeline': 'Evidence', 'events_timeline': 'Events'}
        for name, table in self.tables.items():
            self.tabs.tab(table, text=labels.get(name, VIEW_NAMES[name]) if compact else VIEW_NAMES[name])

    def build_chat(self, chat):
        ttk.Label(chat, text='Actions', style='Section.TLabel').pack(anchor='w', pady=(0, 4))
        actions = ttk.Frame(chat, style='Panel.TFrame')
        actions.pack(fill='x', pady=(0, 10))
        actions.columnconfigure(0, weight=1, uniform='actions')
        actions.columnconfigure(1, weight=1, uniform='actions')
        self.action_buttons = {}
        for index, (caption, message) in enumerate((('View timeline', 'Show timeline'), ('Export timeline', 'Export timeline'),
                                                    ('Review next steps', 'What should I investigate next?'), ('Rescan', 'Rescan'),
                                                    ('Lateral movement', 'Show lateral movement'),
                                                    ('Data exfiltration', 'Show data exfiltration'))):
            button = ttk.Button(actions, text=caption, command=lambda text=message: self.handle_message(text))
            button.grid(row=index // 2, column=index % 2, sticky='ew', padx=(0, 4), pady=2)
            self.action_buttons[caption] = button
        ttk.Label(chat, text='Investigation chat', style='Section.TLabel').pack(anchor='w', pady=(0, 6))
        transcript = ttk.Frame(chat, style='Panel.TFrame')
        transcript.pack(fill='both', expand=True)
        self.log = tk.Text(transcript, wrap='word', width=1, height=10, padx=11, pady=8,
                           font=('Segoe UI', 10), state='disabled', undo=False)
        dark_text(self.log)
        scroll = ttk.Scrollbar(transcript, orient='vertical', command=self.log.yview)
        scroll.pack(side='right', fill='y')
        self.log.configure(yscrollcommand=scroll.set)
        self.log.pack(side='left', fill='both', expand=True)
        self.log.tag_configure('speaker', font=('Segoe UI', 10, 'bold'), foreground=ACCENT, spacing1=4, spacing3=4)
        self.log.tag_configure('responder', font=('Segoe UI', 10, 'bold'), foreground='#85BEFF', spacing1=4, spacing3=4)
        self.log.tag_configure('message', spacing2=3)
        self.log.tag_configure('spike-reference', foreground=ACCENT, underline=True)

        composer = ttk.Frame(chat, style='Panel.TFrame')
        composer.pack(fill='x', pady=(9, 0))
        self.message = ttk.Entry(composer)
        self.message.pack(side='left', fill='x', expand=True)
        self.message.bind('<Return>', self.send)
        self.send_button = ttk.Button(composer, text='Send', command=self.send, style='Accent.TButton')
        self.send_button.pack(side='right', padx=(8, 0))

    def build_footer(self, outer):
        footer = ttk.Frame(outer)
        footer.pack(side='bottom', fill='x')
        toolbar = ttk.Frame(footer)
        toolbar.pack(fill='x', pady=(10, 0))
        self.scan_button = ttk.Button(toolbar, text='Scan evidence', command=self.scan, style='Accent.TButton')
        self.scan_button.pack(side='left')
        self.windows_button = ttk.Button(toolbar, text='Scan Windows logs', command=self.scan_windows)
        if self.windows_available:
            self.windows_button.pack(side='left', padx=(8, 0))
        self.inventory_button = ttk.Button(toolbar, text='Check inventory', command=lambda: self.scan_windows(inventory=True))
        if self.windows_available:
            self.inventory_button.pack(side='left', padx=(8, 0))
        self.stop_button = ttk.Button(toolbar, text='Stop investigation', command=self.stop_investigation)
        self.stop_button.pack(side='left', padx=(8, 0))
        self.save_button = ttk.Button(toolbar, text='Save PDF…', command=self.save)
        self.save_button.pack(side='left', padx=(8, 0))
        self.export_button = ttk.Button(toolbar, text='Export findings…', command=self.export_findings)
        self.export_button.pack(side='left', padx=(8, 0))
        self.exports_button = ttk.Button(toolbar, text='Open exports', command=self.open_exports)
        if self.windows_available:
            self.exports_button.pack(side='left', padx=(8, 0))
        tools = ttk.Frame(footer)
        tools.pack(fill='x', pady=(6, 0))
        self.memory_button = ttk.Button(tools, text='Memory analyzer…', command=self.select_memory)
        self.memory_button.pack(side='left')
        self.ioc_scan_button = ttk.Button(tools, text='Scan records for IOCs', command=self.scan_iocs)
        self.ioc_scan_button.pack(side='left', padx=(8, 0))
        self.integrity_button = ttk.Button(tools, text='File integrity…', command=self.open_integrity)
        self.integrity_button.pack(side='left', padx=(8, 0))
        self.parallel_button = ttk.Button(tools, text='Parallel host scan', command=self.scan_parallel, style='Accent.TButton')
        if self.windows_available:
            self.parallel_button.pack(side='left', padx=(8, 0))
        self.osint_button = ttk.Button(tools, text='Disable OSINT' if self.osint_key else 'Enable OSINT…',
                                       command=self.configure_osint)
        self.osint_button.pack(side='left', padx=(8, 0))
        self.status = tk.StringVar(value='Ready to scan' if self.sources else 'Waiting for evidence')
        ttk.Label(tools, textvariable=self.status, style='Status.TLabel').pack(side='left', fill='x', padx=12)

    def append(self, speaker, message, *, spike_links=False):
        self.log.configure(state='normal')
        self.log.insert('end', f"{AGENT_NAME if speaker == 'Agent' else speaker}\n",
                        'responder' if speaker == 'You' else 'speaker')
        cursor = 0
        if spike_links:
            for match in SPIKE_CITATION.finditer(message):
                self.log.insert('end', message[cursor:match.start()], 'message')
                ref = match[1]
                tag = 'spike-' + ref
                self.log.insert('end', match[0], ('message', 'spike-reference', tag))
                self.log.tag_bind(tag, '<Button-1>', lambda _, reference=ref: self.open_spike_reference(reference))
                cursor = match.end()
        self.log.insert('end', message[cursor:] + '\n\n', 'message')
        self.log.configure(state='disabled')
        self.log.see('end')

    def open_spike_reference(self, reference):
        if reference.startswith('E'):
            self.open_indexed_record(int(reference[1:]))
        elif finding := next((item for item in (self.report or {}).get('findings', ()) if item['id'] == reference), None):
            self.open_detection_context(finding)

    def update_controls(self):
        busy = self.callback is not None
        self.profile.configure(state='disabled' if busy else 'readonly')
        for button in (self.file_button, self.folder_button, self.snapshot_button, self.snapshot_folder_button,
                       self.baseline_button, self.intel_button, self.model_button, self.memory_button, self.osint_button):
            button.configure(state='disabled' if busy else 'normal')
        self.model_button.configure(state='disabled' if busy or self.chat_busy else 'normal')
        self.ollama_button.configure(state='disabled' if busy or self.chat_busy else 'normal')
        stop = self.stop_request if busy else self.auto_stop
        can_stop = stop is not None and not stop.is_set()
        self.stop_button.configure(state='normal' if can_stop else 'disabled')
        self.remove_button.configure(state='normal' if not busy and self.evidence.curselection() else 'disabled')
        selected = self.evidence.curselection()
        self.details_button.configure(state='normal' if not busy and len(selected) == 1
                                      and self.sources[selected[0]][1] != 'IOC list' else 'disabled')
        self.clear_model_button.configure(state='normal' if not busy and not self.chat_busy and self.model_path else 'disabled')
        self.scan_button.configure(state='normal' if not busy and self.scan_args().inputs else 'disabled')
        self.windows_button.configure(state='normal' if not busy and self.windows_available else 'disabled')
        self.inventory_button.configure(state='normal' if not busy and self.windows_available else 'disabled')
        self.parallel_button.configure(state='normal' if not busy and self.windows_available else 'disabled')
        can_review_iocs = (not busy and self.intel_catalog.intel and self.report
                           and self.report['summary']['records_inspected'])
        self.ioc_scan_button.configure(state='normal' if can_review_iocs else 'disabled')
        self.exports_button.configure(state='normal' if not busy and self.export_folder is not None else 'disabled')
        for control in (self.message, self.send_button):
            control.configure(state='disabled' if self.chat_busy or (busy and self.live_scan is None) else 'normal')
        self.save_button.configure(state='normal' if not busy and self.report is not None else 'disabled')
        self.export_button.configure(state='normal' if not busy and self.report is not None else 'disabled')
        for caption, button in self.action_buttons.items():
            allowed = self.report is not None
            if caption == 'Rescan':
                allowed = self.last_scan is not None or bool(self.scan_args().inputs)
            if caption == 'Review next steps':
                allowed = (allowed or self.live_scan is not None) and not self.chat_busy
                available = not busy or self.live_scan is not None
            else:
                available = not busy
            button.configure(state='normal' if available and allowed else 'disabled')

    def refresh_sources(self):
        self.evidence.delete(0, 'end')
        for path, role in self.sources:
            hint = self.evidence_metadata.get(path.absolute(), {})
            suffix = f" · {next(iter(hint.values()))}" if hint else ''
            self.evidence.insert('end', f'{role}  {path.name or path}{suffix}')

    def edit_evidence_details(self):
        selected = self.evidence.curselection()
        if len(selected) != 1:
            return
        path, role = self.sources[selected[0]]
        if role == 'IOC list':
            return
        key = path.absolute()
        result = EvidenceDetails(self.root, path.name or str(path), self.evidence_metadata.get(key, {})).result
        if result is not None:
            self.evidence_metadata.pop(key, None)
            if result:
                self.evidence_metadata[key] = result
            self.change_sources()
            self.evidence.selection_set(selected[0])
            self.update_controls()
            self.status.set('Host details saved. Rescan evidence to update the profile.')

    def change_sources(self):
        self.refresh_sources()
        self.status.set('Evidence selection updated.' if self.sources or self.report else 'Waiting for evidence')
        self.update_controls()

    def add_paths(self, paths, role):
        known = {path.absolute() for path, _ in self.sources}
        added = []
        for path in map(Path, paths):
            if path.absolute() not in known:
                self.sources.append((path, role))
                known.add(path.absolute())
                added.append(path)
        if added:
            self.change_sources()
        return added

    def add_files(self):
        paths = filedialog.askopenfilenames(parent=self.root, title='Select evidence files')
        self.scan_imported(self.add_paths(paths, 'Evidence'))

    def add_folder(self):
        path = filedialog.askdirectory(parent=self.root, title='Select evidence folder', mustexist=True)
        if path:
            self.scan_imported(self.add_paths([path], 'Evidence'))

    def add_snapshots(self):
        self.import_snapshots(filedialog.askopenfilenames(parent=self.root, title='Select host snapshots or exported logs'))

    def add_snapshot_folder(self):
        path = filedialog.askdirectory(parent=self.root, title='Select an extracted or read-only mounted snapshot',
                                       mustexist=True)
        if path:
            self.import_snapshots([path])

    def import_snapshots(self, paths):
        if paths and self.callback is None:
            self.scan_imported(self.add_paths(paths, 'Snapshot'), baseline=True)

    def add_baselines(self):
        paths = filedialog.askopenfilenames(parent=self.root, title='Select earlier inventory files',
                                          filetypes=[('JSON inventories', '*.json')])
        self.add_paths(paths, 'Baseline')

    def add_intel(self):
        paths = filedialog.askopenfilenames(parent=self.root, title='Select IOC lists or sandbox reports',
                                          filetypes=[('IOC lists', ('*.csv', '*.tsv', '*.json', '*.jsonl', '*.ndjson'))])
        if paths:
            selected = {Path(path).absolute() for path in paths}
            self.sources = [(path, role) for path, role in self.sources if role == 'IOC list' or path.absolute() not in selected]
            self.add_paths(paths, 'IOC list')
            self.refresh_intel()

    def refresh_intel(self):
        args = self.scan_args()
        del args.intel_catalog

        def loaded(catalog):
            self.intel_catalog = catalog
            self.load_indicators()
            self.tabs.select(self.tables['indicators'])
            self.describe_intel_import()

        self.submit(lambda: read_intel_catalog(args), loaded, 'Loading IOC lists…')

    def describe_intel_import(self):
        count = len(self.intel_catalog.intel)
        self.status.set(f'{count:,} IOCs loaded')
        if count:
            self.append('Agent', f'{count:,} unique IOCs loaded into Malicious IOCs. Select Scan records for IOCs '
                        'to check collected records, or Scan Windows logs to check events on this host.')
        elif self.intel_catalog.intel_sources:
            self.append('Agent', 'No valid indicators were loaded. Use type and value fields or named columns such as '
                        'SHA-256, SHA-1, MD5, Hosts, Domains, and IP Address.')
        names = {entry['id']: Path(entry['path']).name for entry in self.intel_catalog.intel_sources}
        for issue in self.intel_catalog.issues[:5]:
            self.append('Agent', f"{names.get(issue['source'], issue['source'])} · {issue['message']}")

    def remove_selected(self):
        removed = set(self.evidence.curselection())
        if removed:
            refresh_intel = any(role == 'IOC list' for index, (_, role) in enumerate(self.sources) if index in removed)
            self.sources = [entry for index, entry in enumerate(self.sources) if index not in removed]
            existing = {path.absolute() for path, _ in self.sources}
            self.evidence_metadata = {key: item for key, item in self.evidence_metadata.items() if key in existing}
            self.change_sources()
            if refresh_intel:
                self.refresh_intel()

    def set_model_label(self):
        label = 'Evidence search and guidance'
        if self.model_path:
            backend = 'Ollama' if isinstance(self.model_path, OllamaModel) else 'Local GGUF'
            label = f'{backend} · {self.model_path.name}'
        self.model_label.configure(text=label)

    def choose_model(self):
        path = filedialog.askopenfilename(parent=self.root, title='Choose a local GGUF model', filetypes=[('GGUF models', '*.gguf')])
        if path:
            self.model_path = Path(path)
            self.set_model_label()
            self.update_controls()

    def choose_ollama(self):
        try:
            models = OllamaModel.available()
        except (ValueError, AttributeError, TypeError) as exc:
            self.append('Agent', str(exc))
            return
        if not models:
            self.append('Agent', 'Ollama has no installed local models available for selection.')
            return
        value = models[0]
        if len(models) > 1:
            value = simpledialog.askstring('Local Ollama model', '\n'.join(['Choose an installed model by name.', *models]),
                                           initialvalue=value, parent=self.root)
        if value is None:
            return
        if value.strip() not in models:
            self.append('Agent', 'Select one of the installed local Ollama models.')
            return
        self.model_path = OllamaModel(value.strip())
        self.set_model_label()
        self.update_controls()
        self.append('Agent', f'Ollama model selected · {self.model_path.name}. Ask a question about the investigation.')

    def clear_model(self):
        self.model_path = None
        self.set_model_label()
        self.submit(self.session.close, lambda _: self.status.set('Rule-based guidance ready'), 'Unloading model…')

    def scan_args(self):
        args = argparse.Namespace(**vars(self.args))
        args.profile = next((key for key, label in PROFILES.items() if label == self.profile.get()), 'auto')
        args.evidence_metadata = dict(self.evidence_metadata)
        args.inputs = [path for path, role in self.sources if role in {'Evidence', 'Snapshot'}]
        args.baseline = [path for path, role in self.sources if role == 'Baseline']
        args.intel = [path for path, role in self.sources if role == 'IOC list']
        args.intel_catalog = self.intel_catalog
        args.export_dir = args.export_dir or Path(__file__).resolve().parent / 'reports'
        return args

    def scan(self):
        args = self.scan_args()
        self.begin_scan(lambda: self.run_investigation(self.session.scan, args, 'evidence'), 'Scanning evidence…')

    def scan_imported(self, paths, *, baseline=False):
        if not paths:
            return
        args = self.scan_args()
        args.inputs = paths
        args.match_intel = False
        if not baseline:
            args.baseline = []
        self.tabs.select(self.tables['records'])
        self.begin_scan(lambda: self.run_investigation(self.session.scan, args, 'evidence'), 'Importing evidence…')

    def scan_iocs(self):
        if not self.intel_catalog.intel:
            self.append('Agent', 'Add a valid IOC list before scanning for indicators.')
            return
        if not self.report or not self.report['summary']['records_inspected']:
            self.append('Agent', 'Add evidence or scan Windows logs to collect records before reviewing IOCs.')
            return
        args = self.scan_args()
        args.model = None
        scans = tuple(self.case_history.scans)

        def match(args, progress, advance, *, journal, publish):
            report = review_iocs(args, scans, progress, advance, journal=journal)
            records = report['summary']['ioc_records_checked']
            leads = len(report['findings'])
            return report, f'Checked {records:,} collected records for IOCs. Added {leads:,} new record matches.'

        self.tabs.select(self.tables['indicators'])
        self.begin_scan(lambda: self.run_investigation(match, args, 'ioc_review'), 'Scanning collected records for IOCs…',
                        retained_refs=True)

    def select_memory(self):
        if self.callback is not None:
            return
        path = filedialog.askopenfilename(
            parent=self.root, title='Select an acquired Windows memory image',
            filetypes=[('Memory images', ('*.raw', '*.mem', '*.vmem', '*.dmp', '*.dump', '*.bin', '*.img')), ('All files', '*')],
        )
        if path:
            self.memory_image = Path(path)
            self.scan_memory()

    def scan_memory(self):
        args = self.scan_args()
        args.memory_image = self.memory_image
        self.begin_scan(lambda: self.run_investigation(self.session.scan_memory, args, 'memory'), 'Analyzing memory…')

    def open_integrity(self):
        if self.integrity_monitor is None or not self.integrity_monitor.window.winfo_exists():
            self.integrity_monitor = IntegrityMonitor(self.root, priority=self.collection_priority)
        else:
            self.integrity_monitor.window.lift()
        return self.integrity_monitor

    def configure_osint(self):
        if self.osint_key:
            self.osint_key = ''
            self.osint_button.configure(text='Enable OSINT…')
            self.append('Agent', 'VirusTotal lookups are disabled.')
            return
        value = simpledialog.askstring(
            'Enable VirusTotal lookups',
            'Send eligible IP addresses, domains, and SHA-256 values from findings to VirusTotal. '
            'Queried indicators may enter its shared dataset. Use this only for indicators approved for sharing.\n\nVirusTotal API key',
            show='*', parent=self.root,
        )
        if value and value.strip():
            self.osint_key = value.strip()
            self.osint_button.configure(text='Disable OSINT')
            self.append('Agent', 'VirusTotal lookups will run after evidence collection.')

    def scan_windows(self, *, inventory=False):
        if self.windows_available and self.callback is None:
            args = self.scan_args()
            owner = self.root.winfo_id()
            scan = self.session.scan_inventory if inventory else self.session.scan_windows
            module = 'inventory_scan' if inventory else 'windows'
            status = 'Checking Windows inventory…' if inventory else 'Scanning Windows event logs…'
            self.begin_scan(lambda: self.run_investigation(scan, args, module, owner=owner), status)

    def scan_parallel(self):
        if not self.windows_available or self.callback is not None:
            return
        args = self.scan_args()
        owner = self.root.winfo_id()

        def scan(args, progress, advance, *, journal, publish):
            return self.session.scan_parallel(args, progress, advance, journal=journal, publish=publish,
                                              inventory_progress=lambda message: self.note_progress(f'Inventory · {message}'))

        monitor = self.open_integrity()
        monitor.tabs.select(monitor.recent)
        self.begin_scan(lambda: self.run_investigation(scan, args, 'parallel', owner=owner),
                        'Collecting Windows logs and inventory in parallel…')
        if monitor.recent.run():
            self.parallel_recent = monitor.recent
            self.append('Agent', 'File activity is scanning local drives in its own window. It yields disk access while evidence is collected.')
        elif monitor.recent.writing:
            self.append('Agent', 'The existing file activity scan will continue alongside the Windows collectors.')
        else:
            self.append('Agent', 'Windows collection is running. Check the file activity window for the separate scan status.')

    def begin_scan(self, task, status, *, retained_refs=False):
        if self.callback is not None:
            return
        self.set_progress(0)
        stop = self.stop_request = threading.Event()
        self.collection_priority.set()
        self.scan_attempt += 1
        self.live_stamp = (0, 0)
        self.live_refresh_at = 0
        self.live_scan = ScanEvidence(self.evidence_index, self.scan_attempt,
                                      lambda finding: self.results.put(('finding', live_message(finding))),
                                      retained_refs=retained_refs)

        def execute():
            token = active_stop.set(stop)
            try:
                check_cancel()
                return task()
            finally:
                active_stop.reset(token)

        self.submit(execute, self.show_scan, status)

    def stop_investigation(self):
        if self.stop_request is not None and not self.stop_request.is_set():
            self.stop_request.set()
            if self.parallel_recent is not None:
                self.parallel_recent.stop.set()
            self.status.set('Stopping investigation…')
            self.append('Agent', 'Stop requested.')
            self.update_controls()
        elif self.callback is None and self.auto_stop is not None:
            self.pending_auto_export = None
            self.auto_stop.set()
            self.append('Agent', 'Stopping the background export. Completed findings remain available.')
            self.update_controls()

    def note_progress(self, message):
        self.results.put(('progress', message))

    def collect(self, scan, args, journal, owner):
        def progress(message):
            journal.flush()
            self.note_progress(message)

        def advance(percent):
            journal.flush()
            self.results.put(('percent', percent))

        with ExitStack() as stack:
            if owner is not None:
                try:
                    elevated = is_administrator()
                    if not elevated:
                        self.note_progress('Requesting Windows administrator access…')
                        elevated = stack.enter_context(collection_access(owner))
                except (OSError, AttributeError, ValueError) as exc:
                    elevated = False
                    self.note_progress(f'Administrator collection was unavailable. {exc}')
                self.note_progress('Windows administrator access is active for this scan.' if elevated
                                   else 'Collecting with your current Windows permissions.')
            return scan(args, progress, advance, journal=journal, publish=False)

    def run_investigation(self, scan, args, module, *, owner=None):
        live_scan = self.live_scan
        path = Path(self.journal_folder.name) / f'{live_scan.attempt}.jsonl'
        try:
            with path.open('x', encoding='utf-8') as journal, closing(live_scan.writer(journal)) as indexed:
                report, opening = self.collect(scan, args, indexed, owner)
                indexed.flush()
                check_cancel()
                osint_note = enrich(report, self.osint_key, self.note_progress)
                if osint_note:
                    opening += f'\n\n{osint_note}'
                new_scan = self.case_history.stage(module, report, path)
                pending = [*self.case_history.scans, new_scan]
                report = combined_report(pending)
                timeline = evidence_timeline(report)
                check_cancel()
                journal.flush()
                indexed.publish(new_scan)
            self.case_history.scans.append(new_scan)
            return report, opening, args.export_dir, timeline, new_scan
        except BaseException:
            self.evidence_index.discard(live_scan.attempt)
            path.unlink(missing_ok=True)
            raise

    def set_progress(self, percent):
        self.progress_value.set(percent)
        self.progress_text.set(f'{percent}%')

    def show_scan(self, result):
        self.report, opening, export_dir, self.timeline, scan = result
        self.export_folder = None
        self.last_scan = scan.module
        self.session.report = self.report
        selected = self.session.priorities(scan.report['findings'])
        if not self.chat_busy:
            promoted = {item['preview_id']: item['id'] for item in scan.report['findings'] if 'preview_id' in item}
            self.session.focus = (tuple(promoted.get(item, item) for item in self.session.focus)
                                  or tuple(item['id'] for item in selected))
        self.set_progress(100)
        self.load_workspace()
        self.append('Agent', opening)
        if scan.module != 'ioc_review':
            plan = self.report['investigation_profile']
            gaps = sum(row['state'] == 'Evidence needed' for row in plan['coverage'])
            self.append('Agent', f"{plan['name']} · {len(plan['hosts']):,} identified host or source groups. "
                        f"Investigation Profile shows {gaps:,} evidence gaps across those groups.")
        if selected or not self.report['findings']:
            self.append('Agent', self.session.guidance(selected))
        if len(self.case_history.scans) > 1:
            self.append('Agent', f'This dashboard now includes {len(self.case_history.scans):,} completed scans.')
        self.refresh_evidence_flag()
        status = 'Partial scan' if scan.report['status'] == 'partial' else 'Scan complete'
        if scan.report['status'] == 'partial' and not self.report['summary']['records_inspected']:
            self.status.set('Partial scan · no usable records')
        else:
            self.status.set(f"{status} · {len(self.report['findings'])} leads")
        if not self.close_requested:
            snapshot = (scan.report['scan_id'], export_dir, self.export_report(), tuple(self.case_history.scans), self.timeline)
            self.append('Agent', 'Preparing the investigation export in the background.')
            if self.auto_stop is None:
                self.start_auto_export(snapshot)
            else:
                self.pending_auto_export = snapshot
                self.auto_stop.set()
        self.update_controls()
        self.message.focus_set()

    def export_report(self):
        return {**self.report, 'loaded_iocs': self.intel_catalog.intel, 'loaded_ioc_context': self.intel_catalog.intel_context}

    def write_bundle(self, directory, report, scans, timeline):
        with self.export_lock:
            check_cancel()
            return write_investigation(directory, report, CaseJournal(scans), timeline=timeline)

    def start_auto_export(self, snapshot):
        scan_id, directory, report, scans, timeline = snapshot
        stop = self.auto_stop = threading.Event()

        def save():
            token = active_stop.set(stop)
            try:
                return self.write_bundle(directory, report, scans, timeline)
            except ImportError as exc:
                raise ValueError('Install the export dependencies with python -m pip install -r requirements.txt.') from exc
            finally:
                active_stop.reset(token)

        self.export_jobs.put(save)
        self.root.after(75, lambda: self.poll_auto_export(scan_id))

    def poll_auto_export(self, scan_id):
        try:
            event, payload = self.export_results.get_nowait()
        except Empty:
            self.root.after(75, lambda: self.poll_auto_export(scan_id))
            return
        self.auto_stop = None
        if not self.close_requested and self.report['scans'][-1]['id'] == scan_id:
            if event == 'done':
                if self.export_folder is None:
                    self.export_folder = payload
                self.append('Agent', f'Exports saved in {payload}\n{PDF_NAME}\n{WORKBOOK_NAME}\n{TIMELINE_NAME}')
            elif event == 'error':
                self.append('Agent', f'Export failed. {payload}\nThe findings are available in this window.')
                if self.callback is None and not self.chat_busy:
                    self.status.set('Scan complete · export failed')
        snapshot, self.pending_auto_export = self.pending_auto_export, None
        if snapshot is not None and not self.close_requested:
            self.start_auto_export(snapshot)
        self.update_controls()
        if self.close_requested:
            self.close()

    def refresh_evidence_flag(self):
        findings = len(self.report['findings']) if self.report else 0
        if findings:
            matches = self.report['summary']['ioc_matches']
            finding_label = 'finding' if findings == 1 else 'findings'
            match_label = 'match' if matches == 1 else 'matches'
            self.evidence_flag.configure(text=f'Evidence flagged · {findings} {finding_label} · {matches} IOC {match_label}')
        else:
            self.evidence_flag.configure(text='')

    def open_exports(self):
        if self.windows_available and self.export_folder is not None:
            try:
                os.startfile(self.export_folder)
            except OSError as exc:
                self.append('Agent', f'Could not open the export folder. {exc}')

    @staticmethod
    def compact(items, limit=8):
        return ', '.join(items[:limit]) + (f' (+{len(items) - limit:,} more)' if len(items) > limit else '')

    def listed_iocs(self):
        existing = self.report['iocs'] if self.report else ()
        return listed_intelligence(existing, self.intel_catalog.intel, self.intel_catalog.intel_context,
                                   include_candidates=True)

    def indicator_row(self, item):
        context = item.get('feed_context', ())
        verdicts = sorted({entry['fields']['Feed verdict'] for entry in context if 'Feed verdict' in entry['fields']})
        status = {'intel_match': 'Intel match', 'loaded': 'Loaded', 'candidate': 'Candidate'}[item['status']]
        values = (item['type'], item['value'], status, self.compact(item['finding_ids'], 5), self.compact(verdicts),
                  indicator_origin(item))
        search = ' '.join((*item['attack_ids'], *item['finding_ids'], *item['intel_sources'], *feed_context_lines(context)))
        return values, item, item.get('priority', ''), search

    def load_indicators(self):
        rows = [self.indicator_row(item) for item in self.listed_iocs()]
        self.indicator_base = {(row[1]['type'], row[1]['value']): row for row in rows}
        self.indicator_total = sum(row[1]['status'] != 'candidate' for row in rows)
        self.tables['indicators'].load(rows)
        self.metrics['indicators'].set(f'{self.indicator_total:,}')

    def preview_indicators(self, findings):
        _, observed, _ = investigation_outputs(findings)
        hidden, rows = [], []
        total = self.indicator_total
        order = {'candidate': 0, 'loaded': 1, 'intel_match': 2}
        for item in observed:
            if base := self.indicator_base.get((item['type'], item['value'])):
                prior = base[1]
                hidden.append(id(base))
                total -= prior['status'] != 'candidate'
                status = max((item['status'], prior['status']), key=order.get)
                item = {**prior, **item, 'status': status}
                for key in ('finding_ids', 'attack_ids', 'intel_sources', 'evidence_origins'):
                    item[key] = list(dict.fromkeys([*item.get(key, ()), *prior.get(key, ())]))
                if prior.get('priority') == 'high':
                    item['priority'] = 'high'
                context = list(prior.get('feed_context', ()))
                context.extend(entry for entry in item.get('feed_context', ()) if entry not in context)
                item['feed_context'] = context[:8]
            total += item['status'] != 'candidate'
            rows.append(self.indicator_row(item))
        self.tables['indicators'].preview(rows, hide=hidden)
        self.metrics['indicators'].set(f'{total:,}')

    def records_page(self, query, start, limit):
        count, records = self.evidence_index.records_page(query, start, limit)
        return count, [((f"E{row['id']:06d}", record_time(row), row['host'], row['event_id'], REVIEW_LABELS[row['review']],
                         f"{row['source']} · {row['location']}", row['origin'] or UPLOADED),
                        row, 'high' if row['review'] == 2 else '', '')
                       for row in records]

    def observed_iocs_page(self, query, start, limit):
        count, rows = self.evidence_index.observed_ioc_page(query, start, limit)
        return count, [((row['kind'], row['value'], f"{row['records']:,}",
                         ' + '.join(sorted(row['origins'].split(','))), f"E{row['id']:06d}"), row, '', '') for row in rows]

    def refresh_observed_iocs(self):
        table = self.tables['observed_iocs']
        if self.tabs.select() == str(table):
            table.filter(table.query.get(), preserve_view=True)

    def refresh_paged_views(self):
        self.refresh_observed_iocs()
        table = self.tables['events_timeline']
        if self.tabs.select() == str(table):
            table.refresh(len(self.case_history.scans))

    def load_finding_views(self, findings, *, live=False):
        def display(view, rows):
            table = self.tables[view]
            if live:
                table.preview(rows)
            else:
                table.load(rows)

        display('detections', [
            ((item['id'], item['severity'].upper(), item['host'] or '', item['description']), item, item['severity'],
             ' '.join({name for ref in item['evidence'] for name in ref.get('accounts', ())}
                      | {technique['id'] for technique in item['mitre_attack']}))
            for item in findings
        ])
        lateral = []
        for item in findings:
            if item['rule'] in LATERAL_RULES:
                details = item['details']
                lateral.append(((item['id'], item['severity'].upper(), details['source_ip'],
                                 self.compact(details['destination_hosts'], 3), activity_text(details)),
                                item, item['severity'], ' '.join((details['account'], *details['destination_hosts']))))
        display('lateral', lateral)
        exfiltration = []
        for item in findings:
            if item['rule'] == EXFILTRATION_RULE:
                details = item['details']
                activity = 'Sensitive upload' if details['sensitive_upload'] else 'Large outbound transfer'
                exfiltration.append(((item['id'], item['severity'].upper(), details['source_ip'], details['destination'],
                                      format_bytes(details['bytes_sent']), activity), item, item['severity'],
                                     ' '.join((details['account'], *details['destination_domains']))))
        table = self.tables['exfiltration']
        checked = self.report['summary'].get('outbound_transfer_records', 0) if self.report else 0
        table.empty_message = (f'No leads matched the rules across {checked:,} outbound transfer records.' if checked else
                               'Import firewall, proxy, or Zeek logs with outbound byte counts to check for data exfiltration.')
        display('exfiltration', exfiltration)

    def refresh_live_workspace(self):
        if self.live_scan is None or monotonic() < self.live_refresh_at:
            return
        self.live_refresh_at = monotonic() + LIVE_REFRESH_SECONDS
        records, count, recent = self.live_scan.preview(LIVE_FINDINGS_PAGE)
        previous_records, previous_findings = self.live_stamp
        self.live_stamp = records, count
        report = self.report or {'findings': [], 'summary': {'records_inspected': 0}}
        if records != previous_records:
            self.metrics['records'].set(f"{report['summary']['records_inspected'] + records:,}")
            self.refresh_observed_iocs()
        if records != previous_records or count != previous_findings:
            table = self.tables['records']
            table.filter(table.query.get(), preserve_view=True)
        if count != previous_findings:
            finding_rows = list(reversed(recent))
            self.metrics['detections'].set(f"{len(report['findings']) + count:,}")
            self.evidence_flag.configure(text=f'Evidence flagged · scan in progress · {count:,} live')
            self.load_finding_views(finding_rows, live=True)
            self.preview_indicators(finding_rows)

    def load_workspace(self):
        report = self.report
        summary = report['summary']
        for key, count in (('records', summary['records_inspected']), ('detections', len(report['findings'])),
                           ('accounts', summary['accounts_observed']), ('attack', summary['attack_techniques'])):
            self.metrics[key].set(f'{count:,}')
        self.load_finding_views(report['findings'])
        profile = report['investigation_profile']
        rows = []
        for host in profile['hosts']:
            label = host['host'] or ' / '.join(host['sources'])
            os_label = profile_values(host, 'platforms', 'os_names', 'versions', 'builds')
            role = profile_values(host, 'roles')
            rows.append((('Host', label, role or 'Role unknown', os_label or 'OS unknown', ''),
                         {'identity': host, 'focus': profile['name']}, '', ' '.join((role, os_label))))
        for check in profile['coverage']:
            label = check['host'] or ' / '.join(check['scope_sources']) or 'Case'
            rows.append(((check['priority'], label, check['check'], check['state'], f"{check['records']:,}"),
                         check, '', check['next_step']))
        self.tables['profile'].load(rows, preserve_view=True)
        self.tables['accounts'].load([
            ((item['name'], f"{item['records']:,}", self.compact(item['hosts'], 3), self.compact(item['finding_ids'], 5)),
             item, '', ' '.join(item['finding_ids'])) for item in report['accounts']
        ])
        self.load_indicators()
        records = self.tables['records']
        records.filter(records.query.get())
        self.refresh_paged_views()
        self.tables['attack'].load([
            ((item['id'], self.compact(item['tactics']), f"{len(item['finding_ids']):,}", item['name']),
             item, '', ' '.join(item['finding_ids'])) for item in report['mitre_attack']['techniques']
        ])
        self.tables['timeline'].load([
            ((item['timestamp_utc'] or 'Unavailable', item['severity'].upper(), item['source_id'], item['location'],
              self.compact(list(item['findings']), 5)), item, item['severity'],
             ' '.join((item['host'] or '', *item['accounts'], *item['findings'], *item['attack_ids'],
                       *item['matched_iocs'], item['excerpt']))) for item in self.timeline
        ])
        self.tables['inventory'].load(report.get('inventory', {}))

    def open_timeline_reference(self, ref):
        table = self.tables['timeline']
        location = ref['location'] or 'JSON root'
        table.filter('')
        for index, (_, row, _, _) in enumerate(table.filtered):
            if (row['source_id'], row['location']) == (ref['source_id'], location):
                self.tabs.select(table)
                table.select_index(index)
                break

    def record_detail(self, view, item):
        if view == 'events_timeline':
            return (f"{item['event_activity']} · {item['event_summary']}\n\n"
                    f"{self.record_detail('records', item)}")
        if view == 'profile':
            if host := item.get('identity'):
                groups = (('Host role', ('roles',)), ('Operating system', ('platforms', 'os_names')),
                          ('OS version', ('versions',)), ('Build', ('builds',)))
                return '\n'.join([item['focus'], host['host'] or 'Host name unavailable',
                                  *(f'{label}  {profile_values(host, *keys) or "Unknown"}' for label, keys in groups),
                                  'Sources  ' + ' / '.join(host['sources'])])
            return (f"{item['check']} · {item['state']}\n"
                    f"Supporting records  {item['records']:,}\nSources  {' / '.join(item['sources']) or 'Unavailable'}\n\n"
                    f"{item['next_step']}")
        if view == 'records':
            item = self.evidence_index.record_by_id(item['id'])
            if item is None:
                return 'This record is no longer available in the investigation.'
            body = ''.join(char if char.isprintable() or char in '\r\n\t' else ' ' for char in item['body'][:16_000])
            if len(item['body']) > 16_000:
                body += '\n… See Logs Investigated in the workbook for the complete record.'
            return (f"E{item['id']:06d} · {REVIEW_LABELS[item['review']]}\n"
                    f"{item['origin'] or UPLOADED} · {item['source']} · {item['label'] or ''} · {item['location']}\n"
                    f"{record_time(item) or 'Time unavailable'}  {item['host']}\n\n{body}")
        if view == 'observed_iocs':
            return (f"{item['kind']} · {item['value']}\n"
                    f"Observed in {item['records']:,} reviewed records\n"
                    f"First evidence record E{item['id']:06d}")
        if view in {'detections', 'lateral', 'exfiltration'}:
            return self.session.guidance([item], show_evidence=True)
        if view == 'accounts':
            return (f"{item['name']}\nObserved in {item['records']:,} reviewed records\n"
                    f"Hosts: {self.compact(item['hosts']) or 'Unavailable'}\nSources: {self.compact(item['source_ids'])}\n"
                    f"Related findings: {self.compact(item['finding_ids']) or 'None'}")
        if view == 'inventory':
            required = {'software': {'version', 'publisher', 'installed_utc', 'install_date', 'certificate_subject'},
                        'startup_items': {'binary_version', 'certificate_subject'},
                        'scheduled_tasks': {'created_utc', 'created_by', 'author', 'registration_date', 'run_as'},
                        'network_adapters': {'mac_address'}}
            fields = required.get(item['kind'], set())
            return '\n'.join(f"{label}  {item.get(key) or 'Unavailable'}" for key, label in INVENTORY_DETAILS.items()
                             if item.get(key) or key in fields)
        if view == 'indicators':
            status = {'intel_match': 'Intelligence match', 'loaded': 'Loaded indicator', 'candidate': 'Candidate indicator'}[item['status']]
            origins = item.get('evidence_origins', ())
            detail = (f"{item['type'].upper()}  {item['value']} · {status}\n"
                      f"Origin: {indicator_origin(item)}\n"
                      f"Intelligence: {self.compact(item['intel_sources'])}\n"
                      f"Findings: {self.compact(item['finding_ids']) or 'None'}\n"
                      f"ATT&CK: {self.compact(item['attack_ids']) or 'Unmapped'}")
            if origins:
                detail += '\nEvidence origins: ' + ', '.join(origins)
            if result := item.get('osint'):
                detail += f"\n{result['provider']} · {result['status']}\n{result_text(result)}"
            if context := item.get('feed_context'):
                detail += '\n\n' + '\n\n'.join(feed_context_lines(context))
            return detail
        if view == 'attack':
            return (f"{item['id']}  {item['name']}\nTactics: {self.compact(item['tactics'])}\n"
                    f"Findings: {self.compact(item['finding_ids'])}\n{item['url']}")
        return (f"{item['timestamp_utc'] or 'Time unavailable'}  {item['source_id']}  {item['location']}\n"
                f"Source: {item['source']}\nAccounts: {self.compact(item['accounts']) or 'None recorded'}\n"
                f"Findings: {self.compact(list(item['findings']))}\n\n{item['excerpt']}")

    def open_detection_context(self, finding):
        if self.detection_window is None or not self.detection_window.winfo_exists():
            self.detection_window = tk.Toplevel(self.root)
            self.detection_window.geometry('1040x650')
            self.detection_window.minsize(720, 430)
        dialog = self.detection_window
        dialog.title(f"Detection {finding['id']}")
        for child in dialog.winfo_children():
            child.destroy()
        summary = ttk.Frame(dialog, padding=12)
        summary.pack(fill='x')
        brief = f"{finding['id']} · {finding['severity'].capitalize()} priority · {finding['description']}"
        ttk.Label(summary, text=brief, style='Section.TLabel', wraplength=690).pack(anchor='w')
        ttk.Label(summary, text=explain_finding(finding), wraplength=690).pack(anchor='w', pady=(5, 0))
        ttk.Label(summary, text=NEXT_STEPS.get(finding['rule'], 'Verify the original records and surrounding activity.'),
                  wraplength=690, style='Muted.TLabel').pack(anchor='w', pady=(4, 0))
        ttk.Label(summary, text='Cited records support the detection. Before and after show nearby collected activity.',
                  style='Muted.TLabel', wraplength=690).pack(anchor='w', pady=(4, 0))
        ttk.Button(summary, text='Refresh context', command=lambda: self.open_detection_context(finding)).pack(anchor='w', pady=(5, 0))
        table = self.context_table = EvidenceTable(dialog, (
            ('Phase', 75), ('Time UTC', 166), ('Scope', 200), ('Event', 61), ('Record and source', 320),
        ), self.context_detail)
        table.pack(fill='both', expand=True)
        rows = []
        for label, order, before, refs, after in self.evidence_index.detection_context(finding):
            scope = f'{label} · {order}'
            for phase, entries in (('Before', before), ('Cited', refs), ('After', after)):
                for row in entries:
                    if phase == 'Cited':
                        source = f"Live {row['source_id']}" if row['attempt'] is not None else row['source_id']
                        values = (phase, row['timestamp_utc'] or '', scope, '', f"{source} · {row['location'] or 'JSON root'}")
                        rows.append((values, {'reference': row}, finding['severity'], row['excerpt']))
                    else:
                        values = (phase, row['time'], scope, row['event_id'],
                                  f"E{row['id']:06d} · {row['source']} · {row['location']}")
                        rows.append((values, {'id': row['id']}, '', row['label'] or ''))
        table.load(rows)
        if (cited := next((i for i, row in enumerate(rows) if row[0][0] == 'Cited'), None)) is not None:
            table.select_index(cited)
        dialog.lift()

    def context_detail(self, item):
        if 'id' in item:
            return self.record_detail('records', item)
        ref = item['reference']
        number = self.evidence_index.record_for_reference(ref)
        if number is not None:
            return self.record_detail('records', {'id': number})
        return f"{ref['source_id']} · {ref['location'] or 'JSON root'}\n{ref['excerpt']}"

    def open_inventory_record(self, item):
        number = self.evidence_index.record_for_reference(item)
        if number is not None:
            self.open_indexed_record(number)

    def open_indexed_record(self, number):
        table = self.tables['records']
        table.filter(f'E{number:06d}')
        self.tabs.select(table)
        selection = table.tree.get_children()
        if selection:
            table.tree.selection_set(selection[0])
            table.show_detail()

    def send(self, event=None):
        if self.chat_busy or (self.callback is not None and self.live_scan is None):
            return
        question = self.message.get().strip()
        if not question:
            return
        if len(question) > 500:
            self.status.set('Keep the question within 500 characters.')
            return
        self.message.delete(0, 'end')
        self.handle_message(question)

    def handle_message(self, question):
        if match := CONTEXT_REQUEST.fullmatch(question):
            self.append('You', question)
            findings = (self.report or {}).get('findings', [])
            if self.live_scan is not None:
                findings = [*self.live_scan.snapshot(), *findings]
            key = match[1].upper()
            if finding := next((item for item in findings if key in {item['id'], item.get('preview_id')}), None):
                self.open_detection_context(finding)
                self.append('Agent', f"[{finding['id']}] {explain_finding(finding)}")
            else:
                self.append('Agent', f'Finding {key} was not found in the collected evidence.')
            return
        action = chat_action(question)
        if (self.chat_busy and action is None) or (self.callback is not None and self.live_scan is None):
            return
        self.append('You', question)
        if action is not None:
            if action[0] in {'observed_iocs', 'events_timeline'} and self.live_scan is not None:
                self.run_action(*action)
                return
            if self.live_scan is None:
                self.run_action(*action)
                if (action[0] not in {'accounts', 'detections'} or action[1]
                        or not re.match(r'^(?:show|list)\b', question, re.I)):
                    return
            if action[0] not in self.tables:
                self.append('Agent', 'A scan is running. Ask about collected evidence or use Stop investigation.')
                return
        if self.chat_busy:
            return
        if self.report is None and self.live_scan is None:
            self.append('Agent', 'Start a scan to investigate evidence. Try “Scan Windows logs” or add an evidence file and ask “Scan evidence”.')
            return
        model_path = self.model_path
        report = self.report
        live = self.live_scan.snapshot() if self.live_scan is not None else ()
        collecting = self.live_scan is not None
        self.chat_busy = True
        if not collecting:
            self.status.set('Reviewing collected evidence…')
        self.update_controls()
        self.chat_jobs.put(lambda: self.session.ask(question, model_path, report=report, index=self.evidence_index,
                                                     live=live, collecting=collecting))
        self.root.after(40, self.poll_chat)

    def run_action(self, action, query):
        if action == 'rescan':
            action = self.last_scan or 'evidence'
        if action == 'windows':
            if self.windows_available:
                self.scan_windows()
            else:
                self.append('Agent', 'Live Windows logs are available on a Windows host. Add a local export to investigate it here.')
        elif action == 'parallel':
            if self.windows_available:
                self.scan_parallel()
            else:
                self.append('Agent', 'Parallel host scans are available on Windows.')
        elif action == 'evidence':
            if self.scan_args().inputs:
                self.scan()
            else:
                self.append('Agent', 'Add a log file, snapshot, or evidence folder before starting a file scan.')
        elif action == 'ioc_review':
            self.scan_iocs()
        elif action == 'memory':
            self.scan_memory()
        elif action == 'inventory_scan':
            if self.windows_available:
                self.scan_windows(inventory=True)
            else:
                self.append('Agent', 'Import a host inventory snapshot to review inventory from another system.')
        elif action == 'inventory_network':
            inventory = self.tables['inventory']
            view = inventory.tables['network_activity']
            self.tabs.select(inventory)
            inventory.tabs.select(view)
            count = view.filter(query)
            self.append('Agent', f'Opened Network Activity. {count:,} matching observations.' if count else
                        'No network activity matches this view. Check inventory or collect network event records.')
        elif action in self.tables:
            if self.report is None and action not in {'indicators', 'observed_iocs', 'records', 'events_timeline'}:
                self.append('Agent', 'Run an investigation to populate this view.')
                return
            table = self.tables[action]
            count = table.filter(query)
            self.tabs.select(table)
            label = 'indicators' if action == 'observed_iocs' else 'records'
            self.status.set(f'{VIEW_NAMES[action]} · {count:,} {label}')
            suffix = f' matching “{query}”' if query else ''
            self.append('Agent', f'Opened {VIEW_NAMES[action]}. The view contains {count:,} {label}{suffix}.')
            if action == 'indicators' and not query:
                self.append('Agent', self.session.ioc_summary(iocs=self.listed_iocs()))
        elif action == 'export_timeline':
            self.export_timeline()
        elif action == 'export_findings':
            self.export_findings()
        elif action == 'exports':
            if self.windows_available and self.export_folder is not None:
                self.open_exports()
            else:
                self.append('Agent', 'The case has no export folder available in this window.')

    def export_timeline(self):
        if self.report is None:
            self.append('Agent', 'Run an investigation before exporting its evidence timeline.')
            return
        export = self.export_folder / TIMELINE_NAME if self.export_folder else None
        if export is not None and export.is_file():
            self.append('Agent', f'Evidence timeline saved at {export}')
            return
        name = filedialog.asksaveasfilename(parent=self.root, title='Save evidence timeline', initialfile=TIMELINE_NAME,
                                            defaultextension='.csv', filetypes=[('CSV timeline', '*.csv')], confirmoverwrite=False)
        if name:
            output = Path(name)
            def saved(_):
                self.status.set(f'Saved {output.name}')
                self.append('Agent', f'Evidence timeline saved at {output}')
            self.submit(lambda: write_timeline(self.timeline, output), saved, 'Saving evidence timeline…')

    def request_spike_explanation(self, query, scope, clock):
        self.pending_spike = (query, scope, clock) if scope and self.report else None
        self.active_spike = None
        if not self.chat_busy and self.pending_spike is not None:
            self.start_spike_explanation()

    def start_spike_explanation(self):
        query, scope, clock = self.pending_spike
        self.pending_spike = None
        self.active_spike = True
        self.spike_in_progress = True
        self.chat_busy = True
        report, evidence, model_path = self.report, self.timeline, self.model_path
        if self.callback is None:
            self.status.set('Analyzing selected spike…')
        self.update_controls()
        self.chat_jobs.put(lambda: self.session.explain_spike(
            self.evidence_index, query, scope, clock, report, evidence, model_path))
        self.root.after(40, self.poll_chat)

    def poll_chat(self):
        try:
            event, message = self.chat_results.get_nowait()
        except Empty:
            self.root.after(40, self.poll_chat)
            return
        self.chat_busy = False
        spike = self.spike_in_progress
        self.spike_in_progress = False
        if not spike or self.active_spike:
            error = 'Could not explain the selected spike.' if spike else 'Could not answer the question.'
            self.append('Agent', message if event == 'done' else f'{error} {message}', spike_links=spike)
        self.active_spike = None
        if self.pending_spike is not None and not self.close_requested:
            self.start_spike_explanation()
            return
        if self.callback is None:
            self.status.set('Ready for a follow-up')
        self.update_controls()
        if not spike:
            self.message.focus_set()
        if self.close_requested and self.callback is None:
            self.close()

    def export_findings(self):
        if self.report is None:
            self.append('Agent', 'Run a scan before exporting findings.')
            return
        if self.callback is not None:
            return
        selected = filedialog.askdirectory(parent=self.root, title='Choose where to save the investigation',
                                           mustexist=True)
        if not selected:
            return
        report = self.export_report()
        timeline = self.timeline
        scans = tuple(self.case_history.scans)

        def saved(folder):
            self.export_folder = folder
            self.status.set('Findings exported')
            self.append('Agent', f'Saved the investigation in {folder}\n{PDF_NAME}\n{WORKBOOK_NAME}\n'
                        f'{TIMELINE_NAME}\n{EVENTS_TIMELINE_NAME}')

        self.submit(lambda: self.write_bundle(Path(selected), report, scans, timeline),
                    saved, 'Exporting findings…')

    def export_event_interval(self, needle, filters, clock):
        if self.callback is not None or self.report is None:
            self.append('Agent', 'Wait for the current operation to finish before exporting this spike.')
            return
        name = filedialog.asksaveasfilename(parent=self.root, title='Export selected event interval',
                                            initialfile='event-spike.csv', defaultextension='.csv',
                                            filetypes=[('CSV events', '*.csv')], confirmoverwrite=False)
        if name:
            path = Path(name)
            sources, evidence = self.report['sources'], self.timeline

            def saved(_):
                self.status.set(f'Saved {path.name}')
                self.append('Agent', f'Exported the selected event interval to {path}')

            self.submit(lambda: write_event_interval(self.evidence_index, needle, filters, clock, sources, evidence, path),
                        saved, 'Exporting event interval…')

    def save(self):
        name = filedialog.asksaveasfilename(parent=self.root, title='Save the executive report', initialfile=PDF_NAME,
                                            defaultextension='.pdf', filetypes=[('PDF reports', '*.pdf')],
                                            confirmoverwrite=False)
        if name:
            output = Path(name)
            report = self.report
            def save_pdf():
                with self.export_lock:
                    write_pdf(report, output)
            self.submit(save_pdf,
                        lambda _: self.status.set(f'Saved {output.name}'), 'Saving report…')

    def submit(self, task, callback, status):
        self.callback = callback
        self.status.set(status)
        self.update_controls()
        self.jobs.put(task)
        self.root.after(50, self.poll)

    @staticmethod
    def work(jobs, results, session=None):
        try:
            while (task := jobs.get()) is not None:
                try:
                    results.put(('done', task()))
                except InvestigationStopped:
                    results.put(('stopped', None))
                except Exception as exc:
                    results.put(('error', str(exc)))
                finally:
                    del task
        finally:
            if session is not None:
                session.close()

    def poll(self):
        for _ in range(100):
            try:
                event, result = self.results.get_nowait()
            except Empty:
                break
            if event == 'progress':
                self.append('Agent', result)
                continue
            if event == 'finding':
                self.evidence_flag.configure(text='Evidence flagged · scan in progress')
                self.append('Agent', result)
                continue
            if event == 'percent':
                self.set_progress(result)
                continue
            callback, self.callback = self.callback, None
            had_preview = self.live_scan is not None and self.live_stamp != (0, 0)
            self.stop_request = None
            self.live_scan = None
            self.collection_priority.clear()
            self.parallel_recent = None
            self.update_controls()
            if event == 'done':
                callback(result)
            elif event == 'stopped':
                message = ('Investigation stopped. Earlier results are still available.' if self.report else
                           'Investigation stopped. Incomplete exports were discarded.')
                self.append('Agent', message)
                self.status.set('Investigation stopped')
            else:
                self.append('Agent', f'Could not complete the request. {result}')
                self.status.set('Request failed')
            if event != 'done' and had_preview:
                if self.report:
                    self.load_workspace()
                else:
                    self.metrics['records'].set('0')
                    self.metrics['detections'].set('0')
                    self.load_finding_views([])
                    self.tables['records'].filter('')
                    self.load_indicators()
                    self.refresh_observed_iocs()
            self.refresh_evidence_flag()
            self.update_controls()
            if self.close_requested:
                self.close()
            return
        self.refresh_live_workspace()
        self.root.after(50, self.poll)

    def close(self):
        if self.callback is not None or self.chat_busy or self.auto_stop is not None:
            self.close_requested = True
            self.pending_auto_export = None
            if self.stop_request is not None:
                self.stop_investigation()
            if self.auto_stop is not None:
                self.auto_stop.set()
            return
        if self.integrity_monitor is not None and self.integrity_monitor.window.winfo_exists():
            self.integrity_monitor.close()
        self.jobs.put(None)
        self.chat_jobs.put(None)
        self.export_jobs.put(None)
        self.case_history.close()
        self.journal_folder.cleanup()
        self.evidence_index.close()
        self.root.destroy()


def launch(args):
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f'[forensic-agent] Could not open a desktop window: {exc}', file=sys.stderr)
        return 1
    ChatWindow(root, args)
    root.mainloop()
    return 0
