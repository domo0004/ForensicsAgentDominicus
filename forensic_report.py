"""Executive PDF and evidence workbook exports for a completed investigation."""

import csv
import json
import re
import sqlite3
from collections import defaultdict
from contextlib import closing, suppress
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from xml.sax.saxutils import escape

from forensic_guidance import NEXT_STEPS
from forensic_intel import REVIEW_LABELS, feed_context_lines, indicator_origin, listed_intelligence, review_rank, source_origin
from forensic_inventory import DETAIL_FIELDS as INVENTORY_DETAILS, EXPORT_FIELDS as INVENTORY_EXPORTS, SECTIONS as INVENTORY_SECTIONS
from forensic_exfiltration import RULE as EXFILTRATION_RULE, format_bytes
from forensic_events import event_order
from forensic_lateral import LATERAL_RULES, activity_text
from forensic_osint import result_text
from forensic_profiles import profile_values
from forensic_tasks import check_cancel


PDF_NAME = 'executive-report.pdf'
WORKBOOK_NAME = 'ioc-workbook.xlsx'
TIMELINE_NAME = 'evidence-timeline.csv'
EVENTS_TIMELINE_NAME = 'events-timeline.csv'
NAVY = '#233B50'
INK = '#263747'
MUTED = '#475D70'
XLSX_ROWS = 1_048_576
CELL_CHARS = 15_000


def safe_text(value):
    return re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]', '\ufffd', str(value))


def utc_label(value):
    return value.replace('T', ' ').removesuffix('Z') if value else 'Unavailable'


def evidence_timeline(report):
    sources = {item['id']: item for item in report['sources']}
    records = {}
    for finding in report['findings']:
        check_cancel()
        for ref in finding['evidence']:
            source = sources.get(ref['source_id'], {})
            key = ref['source_id'], ref['location']
            row = records.setdefault(key, {
                'timestamp_utc': ref['timestamp_utc'], 'source_id': ref['source_id'],
                'source': source.get('channel') or source.get('path') or '', 'source_sha256': source.get('sha256'),
                'location': ref['location'] or 'JSON root', 'host': ref['host'],
                'accounts': ref.get('accounts', ()), 'excerpt': ref['excerpt'],
                'findings': {}, 'attack_ids': set(), 'matched_iocs': set(),
            })
            row['findings'][finding['id']] = {'severity': finding['severity'], 'description': finding['description']}
            row['attack_ids'].update(entry['id'] for entry in finding['mitre_attack'])
            for item in finding['details'].get('matched_indicators', ()):
                row['matched_iocs'].add(f"{item['type']} {item['value']}")

    priority = {'high': 0, 'medium': 1, 'low': 2, 'info': 3}
    for row in records.values():
        row['attack_ids'] = sorted(row['attack_ids'])
        row['matched_iocs'] = sorted(row['matched_iocs'])
        row['severity'] = min((finding['severity'] for finding in row['findings'].values()), key=priority.get)
    latest = datetime.max.replace(tzinfo=timezone.utc)
    return sorted(records.values(), key=lambda item: datetime.fromisoformat(item['timestamp_utc'])
                  if item['timestamp_utc'] else latest)


def timeline_csv(timeline, stream):
    writer = csv.writer(stream)
    writer.writerow(('Timestamp UTC', 'Severity', 'Host', 'Observed accounts', 'Source ID', 'Source', 'Record locator',
                     'Finding IDs', 'Findings', 'ATT&CK IDs', 'Matched indicators', 'Evidence excerpt', 'Source SHA-256'))
    for row in timeline:
        check_cancel()
        fields = (row['timestamp_utc'], row['severity'], row['host'], ' | '.join(row['accounts']),
                  row['source_id'], row['source'], row['location'], ' | '.join(row['findings']),
                  ' | '.join(f"{key} {entry['description']}" for key, entry in row['findings'].items()),
                  ' | '.join(row['attack_ids']), ' | '.join(row['matched_iocs']), row['excerpt'], row['source_sha256'])
        csv_row(writer, fields)


def csv_row(writer, fields):
    cells = [safe_text(field) if field is not None else '' for field in fields]
    writer.writerow(["'" + cell if cell.lstrip().startswith(('=', '+', '-', '@')) else cell for cell in cells])


class EventsTimelineCsv:
    def __init__(self, database):
        self.database = database
        database.execute('''CREATE TABLE events (
            sort TEXT, utc TEXT, original_time TEXT, clock TEXT, activity TEXT, summary TEXT, event_id TEXT,
            host TEXT, accounts TEXT, source_id TEXT, source TEXT, location TEXT, origin TEXT, review TEXT
        )''')

    def append(self, record, label, origin):
        timestamp, local_time = record.get('timestamp'), record.get('event_local_time', '')
        clock = 'UTC' if timestamp else 'Source local' if local_time else 'Time unavailable'
        self.database.execute('INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)', (
            event_order(timestamp, local_time, record['source_id']), timestamp, record.get('original_time') or local_time,
            clock, record['event_activity'], record['event_summary'], record.get('event_id'), record.get('host'),
            ' | '.join(record.get('accounts', ())), record['source_id'], label, record['location'] or 'JSON root', origin,
            'No finding linked',
        ))

    def write(self, stream):
        writer = csv.writer(stream)
        writer.writerow(('Timestamp UTC', 'Original timestamp', 'Time basis', 'Activity', 'Event summary', 'Event ID',
                         'Host', 'Observed accounts', 'Source ID', 'Source', 'Record locator', 'Origin', 'Review status'))
        for row in self.database.execute('''SELECT utc,original_time,clock,activity,summary,event_id,host,accounts,
                                            source_id,source,location,origin,review FROM events ORDER BY sort,rowid'''):
            check_cancel()
            csv_row(writer, row)


def write_timeline(timeline, output):
    with output.open('x', encoding='utf-8-sig', newline='') as stream:
        try:
            timeline_csv(timeline, stream)
        except Exception:
            stream.close()
            with suppress(OSError):
                output.unlink()
            raise


def write_event_interval(index, needle, filters, clock, sources, evidence, output):
    period = filters['period']
    hashes = {source['id']: source.get('sha256') for source in sources}
    findings = {(item['source_id'], item['location']): ' | '.join(item['findings']) for item in evidence}
    with output.open('x', encoding='utf-8-sig', newline='') as stream:
        try:
            writer = csv.writer(stream)
            writer.writerow(('Interval start', 'Interval end (exclusive)', 'Interval clock', 'Record ID', 'Timestamp UTC',
                             'Original timestamp', 'Host', 'Activity', 'Event ID', 'Event summary', 'Observed accounts',
                             'Review status', 'Finding IDs', 'Source ID', 'Source', 'Record locator', 'Origin', 'Source SHA-256'))
            for row in index.event_interval_records(needle, **filters):
                check_cancel()
                accounts = json.loads(row['fields']).get('accounts', ())
                csv_row(writer, (
                    period.start.isoformat(), period.end.isoformat(), clock, f"E{row['id']:06d}", row['time'],
                    row['original_time'], row['host'], row['event_activity'], row['event_id'], row['event_summary'],
                    ' | '.join(accounts), REVIEW_LABELS[row['review']] if row['review'] else 'No finding linked',
                    findings.get((row['source'], row['location'])), row['source'], row['label'], row['location'],
                    row['origin'], hashes.get(row['source']),
                ))
        except BaseException:
            stream.close()
            with suppress(OSError):
                output.unlink()
            raise


def report_pdf(report, stream):
    import reportlab
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Paragraph, SimpleDocTemplate

    fonts = Path(reportlab.__file__).parent / 'fonts'
    pdfmetrics.registerFont(TTFont('Report Sans', str(fonts / 'Vera.ttf')))
    pdfmetrics.registerFont(TTFont('Report Sans Bold', str(fonts / 'VeraBd.ttf')))
    pdfmetrics.registerFontFamily('Report Sans', normal='Report Sans', bold='Report Sans Bold')
    regular = 'Report Sans'
    bold = 'Report Sans Bold'

    styles = {
        'title': ParagraphStyle('Title', fontName=bold, fontSize=27, leading=33,
                                textColor=colors.HexColor(NAVY), spaceAfter=11),
        'section': ParagraphStyle('Section', fontName=bold, fontSize=15, leading=19,
                                  textColor=colors.HexColor(NAVY), spaceBefore=14, spaceAfter=7, keepWithNext=True),
        'sub': ParagraphStyle('Sub', fontName=bold, fontSize=11, leading=14,
                              textColor=colors.HexColor(NAVY), spaceBefore=8, spaceAfter=4, keepWithNext=True),
        'body': ParagraphStyle('Body', fontName=regular, fontSize=10, leading=14,
                               textColor=colors.HexColor(INK), spaceAfter=6),
        'small': ParagraphStyle('Small', fontName=regular, fontSize=8.5, leading=11.5,
                                textColor=colors.HexColor(MUTED), spaceAfter=4),
    }

    def paragraph(value, style='body'):
        return Paragraph(escape(safe_text(value)).replace('\n', '<br/>'), styles[style])

    def page(canvas, document):
        check_cancel()
        width, height = document.pagesize
        canvas.setFillColor(colors.HexColor(NAVY))
        canvas.rect(0, height - 8, width, 8, fill=1, stroke=0)
        canvas.setStrokeColor(colors.HexColor('#C9D3DC'))
        canvas.line(44, 41, width - 44, 41)
        canvas.setFont(regular, 8)
        canvas.setFillColor(colors.HexColor(MUTED))
        canvas.drawString(44, 27, 'Forensic investigation')
        canvas.drawRightString(width - 44, 27, f'Page {document.page}')

    generated = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
    document = SimpleDocTemplate(stream, pagesize=letter, leftMargin=44, rightMargin=44, topMargin=42,
                                 bottomMargin=54, title='Executive investigation report')
    story = [paragraph('Executive investigation report', 'title'), paragraph(f'Generated {generated}', 'small')]

    high = [finding for finding in report['findings'] if finding['severity'] == 'high']
    high_ids = {finding['id'] for finding in high}

    story.append(paragraph('IOC list', 'section'))
    if not report['iocs']:
        story.append(paragraph('No indicators were associated with the findings.'))
    for item in report['iocs']:
        check_cancel()
        status = 'Intelligence match' if item['status'] == 'intel_match' else 'Candidate'
        details = f"{item['type'].upper()}   {item['value']}   {status}"
        result = item.get('osint')
        if result:
            details += f"   {result['provider']} {result['status']}"
            if facts := result_text(result):
                details += f' ({facts})'
        story.append(paragraph(details))

    story.append(paragraph('Recommendations', 'section'))
    if report['status'] == 'partial':
        story.append(paragraph('Review the workbook coverage gaps before making a containment decision.'))
    steps = dict.fromkeys(NEXT_STEPS.get(item['rule'], 'Verify the evidence and scope before making a containment decision.')
                          for item in high)
    if not high:
        story.append(paragraph('Corroborate any listed IOCs with original evidence and verify collection covers the affected systems.'))
    for step in steps:
        story.append(paragraph(step))

    story.append(paragraph('Potentially impacted users', 'section'))
    accounts = [(account['name'], sorted(high_ids.intersection(account['finding_ids'])))
                for account in report.get('accounts', ())]
    if not any(ids for _, ids in accounts):
        story.append(paragraph('No user accounts were linked to high-severity events.'))
    else:
        story.append(paragraph('These accounts appear in high-severity evidence. Verify each account’s role and impact.', 'small'))
        for name, ids in accounts:
            check_cancel()
            if ids:
                story.append(paragraph(f"{name}   {', '.join(ids)}"))

    story.append(paragraph('High-severity events', 'section'))
    if not high:
        story.append(paragraph('No events met the high-severity threshold.'))
    for finding in high:
        check_cancel()
        story.append(paragraph(f"{finding['id']}   {finding['description']}", 'sub'))
        observed = finding['last_observed_utc']
        host = finding['host'] or 'Host unavailable'
        time = utc_label(observed) + ' UTC' if observed else 'Time unavailable'
        attack = ', '.join(item['id'] for item in finding['mitre_attack'])
        detail = f"{host}  |  {time}" + (f'  |  ATT&CK {attack}' if attack else '')
        if finding['rule'] in LATERAL_RULES:
            movement = finding['details']
            detail += f"  |  Source {movement['source_ip']}  |  Account {movement['account']}"
        elif finding['rule'] == EXFILTRATION_RULE:
            transfer = finding['details']
            detail += (f"  |  {transfer['source_ip']} to {transfer['destination']}"
                       f"  |  {format_bytes(transfer['bytes_sent'])} sent")
        evidence = finding['evidence']
        if evidence:
            first = evidence[0]
            detail += f"  |  {first['source_id']} {first['location'] or 'JSON root'}"
        if len(evidence) > 1:
            detail += f'  |  {len(evidence) - 1} more references in workbook'
        story.append(paragraph(detail, 'small'))
    document.build(story, onFirstPage=page, onLaterPages=page)


def work_sheet(book, name, heading, context, headers, widths, formats):
    sheet = book.add_worksheet(name)
    sheet.hide_gridlines(2)
    sheet.set_column(0, 0, 2)
    sheet.set_landscape()
    sheet.fit_to_pages(1, 0)
    sheet.repeat_rows(0, 5)
    sheet.set_default_row(14)
    sheet.set_row(1, 22)
    sheet.set_row(5, 18)
    sheet.freeze_panes(6, 3)
    for index, width in enumerate(widths, 1):
        sheet.set_column(index, index, width, formats['body'])
    sheet.write_string(1, 1, heading, formats['title'])
    for index in range(2, len(headers) + 1):
        sheet.write_blank(1, index, None, formats['title'])
    sheet.write_string(2, 1, name, formats['body'])
    sheet.write_string(4, 1, context, formats['note'])
    sheet.write_row(5, 1, headers, formats['header'])
    return sheet


def worksheet_row(sheet, index, values, widths, formats):
    height = 14
    for column, (value, width) in enumerate(zip(values, widths), 1):
        if value is None or value == '':
            continue
        if isinstance(value, int):
            sheet.write_number(index, column, value, formats['body'])
            continue
        if isinstance(value, datetime):
            sheet.write_datetime(index, column, value, formats['date'])
            continue
        value = safe_text(value)
        sheet.write_string(index, column, value, formats['body'])
        approx_lines = sum(max(1, (len(line) + width - 2) // (width - 1)) for line in value.split('\n'))
        height = max(height, min(5, approx_lines) * 14)
    sheet.set_row(index, height)


class AnalystSheet:
    def __init__(self, book, name, context, headers, widths, formats):
        self.book = book
        self.name = name
        self.context = context
        self.headers = headers
        self.widths = widths
        self.formats = formats
        self.page = 0
        self.start_sheet()

    def start_sheet(self):
        self.page += 1
        name = self.name if self.page == 1 else f'{self.name} {self.page}'
        self.sheet = work_sheet(self.book, name, self.name, self.context, self.headers, self.widths, self.formats)
        self.index = 6

    def append(self, *values):
        if self.index == XLSX_ROWS:
            self.finish()
            self.start_sheet()
        worksheet_row(self.sheet, self.index, values, self.widths, self.formats)
        self.index += 1

    def finish(self):
        if self.index > 6:
            self.sheet.autofilter(5, 1, self.index - 1, len(self.headers))


def event_datetime(value):
    return datetime.fromisoformat(value).replace(tzinfo=None) if value else None


def workbook_records(journal):
    if records := getattr(journal, 'records', None):
        yield from records()
    else:
        journal.seek(0)
        for line in journal:
            check_cancel()
            yield json.loads(line)


def forensic_workbook(report, journal, stream, *, event_timeline=None):
    import xlsxwriter

    sources = {item['id']: item.get('channel') or item.get('path') for item in report['sources']}
    origins = {item['id']: item.get('origin') or source_origin(item) for item in report['sources']}
    by_record = defaultdict(list)
    review_by_record = defaultdict(int)
    for finding in report['findings']:
        check_cancel()
        rank = review_rank(finding['rule'])
        for ref in finding['evidence']:
            key = ref['source_id'], ref['location']
            ids = by_record[key]
            if finding['id'] not in ids:
                ids.append(finding['id'])
            review_by_record[key] = max(rank, review_by_record[key])

    with xlsxwriter.Workbook(stream, {'constant_memory': True, 'strings_to_formulas': False,
                                      'strings_to_urls': False, 'use_zip64': True}) as book:
        book.set_calc_mode('auto_except_tables')
        base = {'font_name': 'Helvetica Neue', 'font_size': 10, 'valign': 'vcenter', 'font_color': INK}
        formats = {
            'title': book.add_format({**base, 'font_size': 14, 'bold': True, 'font_color': NAVY,
                                      'bottom': 1, 'bottom_color': '#B9CDD8'}),
            'note': book.add_format({**base, 'italic': True, 'font_color': MUTED}),
            'header': book.add_format({**base, 'bold': True, 'align': 'center', 'bg_color': '#F2F2F2'}),
            'body': book.add_format({**base, 'text_wrap': True}),
            'date': book.add_format({**base, 'num_format': 'yyyy-mm-dd hh:mm:ss.000'}),
        }
        log_headers = ('Source ID', 'Source', 'Record locator', 'Timestamp (UTC)', 'Host', 'Event ID',
                       'Finding IDs', 'Part', 'Origin', 'Review status', 'Record data')
        log_widths = (12, 35, 28, 25, 22, 12, 24, 8, 19, 29, 72)
        logs = AnalystSheet(book, 'Logs Investigated', 'Record data continues by part when needed.',
                            log_headers, log_widths, formats)
        iocs = AnalystSheet(book, 'Malicious IOCs', 'Loaded indicators and matches observed in evidence.',
                            ('Type', 'Indicator', 'Status', 'Finding IDs', 'ATT&CK IDs', 'Intelligence sources', 'Feed context',
                             'Origin', 'Evidence origins'), (14, 57, 24, 29, 23, 53, 76, 30, 26), formats)
        reference_headers = ('Timestamp (UTC)', 'Host', 'Source ID', 'Source', 'Record locator', 'Finding IDs')
        reference_widths = (25, 25, 12, 41, 28, 26)
        observed = AnalystSheet(book, 'Observed IOCs', 'One row per indicator and reviewed record.',
                                ('Type', 'Indicator', 'Origin', *reference_headers),
                                (22, 68, 19, *reference_widths), formats)
        users = AnalystSheet(book, 'Users', 'Account observations across reviewed records.',
                             ('User or account', *reference_headers), (35, *reference_widths), formats)
        ips = AnalystSheet(book, 'IP Addresses', 'IP addresses observed in reviewed records.',
                           ('IP address', *reference_headers), (42, *reference_widths), formats)
        domains = AnalystSheet(book, 'Domains', 'Network and account domains observed in reviewed records.',
                               ('Domain', 'Kind', *reference_headers), (43, 20, *reference_widths), formats)
        artifacts = AnalystSheet(book, 'Artifacts', 'Artifacts recorded in evidence. Long values continue by part.',
                                 ('Artifact type', 'Artifact value', 'Part', *reference_headers),
                                 (22, 58, 8, *reference_widths), formats)
        coverage = AnalystSheet(book, 'Sources Reviewed', 'Reported records reflect channel discovery. Reviewed records reflect the scan window.',
                                ('Source ID', 'Source', 'Role', 'Channel type', 'Logging enabled', 'Reported records',
                                 'Reviewed records', 'Status', 'Window start (UTC)', 'Window end (UTC)', 'Coverage note', 'SHA-256',
                                 'Scan ID', 'Module'),
                                (12, 48, 15, 17, 18, 18, 18, 18, 25, 25, 60, 68, 13, 26), formats)
        record_count = 0
        for record in workbook_records(journal):
            record_count += 1
            source_id = record['source_id']
            location = record['location']
            refs = ', '.join(dict.fromkeys(by_record[source_id, location]))
            timestamp = event_datetime(record.get('timestamp'))
            label = sources.get(source_id)
            locator = location or 'JSON root'
            host = record.get('host')
            review = REVIEW_LABELS[review_by_record.get((source_id, location), 0)]
            reference = (timestamp, host, source_id, label, locator, refs)
            if event_timeline is not None and not refs and record.get('event_activity'):
                event_timeline.append(record, label, origins[source_id])
            payload = record['data']
            if not isinstance(payload, str):
                payload = json.dumps(payload, ensure_ascii=False, separators=(',', ': '))
            # A cell is limited to 32,767 UTF-16 units. A 15,000-character part also fits astral characters.
            for part, start in enumerate(range(0, max(len(payload), 1), CELL_CHARS), 1):
                logs.append(source_id, label, locator, timestamp, host, record.get('event_id'), refs, part,
                            origins[source_id], review,
                            payload[start:start + CELL_CHARS])
            for account in record.get('accounts', ()):
                users.append(account, *reference)
            for kind, value in record.get('observed_iocs', ()):
                observed.append(kind, value, origins[source_id], *reference)
            for ip in record.get('ip_addresses', ()):
                ips.append(ip, *reference)
            for category, domain in record.get('domains', ()):
                domains.append(domain, category, *reference)
            for kind, value in record.get('artifacts', ()):
                for part, start in enumerate(range(0, len(value), CELL_CHARS), 1):
                    artifacts.append(kind, value[start:start + CELL_CHARS], part, *reference)
        if record_count != report['summary']['records_inspected']:
            raise ValueError('The reviewed-record count did not reconcile with the worksheet journal.')
        for item in listed_intelligence(report['iocs'], report.get('loaded_iocs', {}), report.get('loaded_ioc_context', {})):
            check_cancel()
            for offset in range(0, max(1, len(item['finding_ids'])), 500):
                refs = ', '.join(item['finding_ids'][offset:offset + 500])
                status = 'Intelligence match' if item['status'] == 'intel_match' else 'Loaded'
                context = '\n'.join(feed_context_lines(item.get('feed_context', ())))
                if len(context) > CELL_CHARS:
                    context = context[:CELL_CHARS - 1] + '…'
                iocs.append(item['type'], item['value'], status, refs,
                            ', '.join(item['attack_ids']), ' / '.join(item['intel_sources']), context, indicator_origin(item),
                            ', '.join(item.get('evidence_origins', ())))
        for source in report['sources']:
            check_cancel()
            enabled = source.get('enabled')
            coverage.append(source['id'], sources[source['id']], source.get('role'), source.get('channel_type'),
                            'Yes' if enabled is True else 'No' if enabled is False else None,
                            source.get('reported_record_count'), source.get('records_read'), source.get('status'),
                            event_datetime(source.get('window_start_utc')), event_datetime(source.get('window_end_utc')),
                            source.get('issue'), source.get('sha256'), source.get('scan_id'), source.get('scan_module'))
        for sheet in (logs, iocs, observed, users, ips, domains, artifacts, coverage):
            sheet.finish()
        if report['findings']:
            findings = AnalystSheet(book, 'Findings', 'All priorities with links to the scanned evidence.',
                                    ('Finding ID', 'Priority', 'Host', 'First seen (UTC)', 'Last seen (UTC)',
                                     'Finding', 'ATT&CK IDs', 'Evidence references'),
                                    (13, 14, 24, 25, 25, 63, 23, 57), formats)
            for item in report['findings']:
                check_cancel()
                evidence = item['evidence']
                refs = ' | '.join(f"{ref['source_id']} {ref['location'] or 'JSON root'}" for ref in evidence[:25])
                if len(evidence) > 25:
                    refs += f' | {len(evidence) - 25:,} more references in the timeline'
                findings.append(item['id'], item['severity'], item['host'], event_datetime(item['first_observed_utc']),
                                event_datetime(item['last_observed_utc']), item['description'],
                                ', '.join(entry['id'] for entry in item['mitre_attack']), refs)
            findings.finish()
        inventory = report.get('inventory', {})
        for section, keys in INVENTORY_EXPORTS.items():
            items = inventory.get(section, ())
            if not items:
                continue
            _, heading, columns = INVENTORY_SECTIONS[section]
            keys = (*keys, 'source_id', 'location', 'audit_reference') if section in {'software', 'scheduled_tasks'} else (
                *keys, 'source_id', 'location')
            preferred = {key: max(18, width // 6) for key, _, width in columns}
            widths = tuple(preferred.get(key, 38) for key in keys)
            inventory_sheet = AnalystSheet(book, heading, 'Metadata and audit references captured during the investigation.',
                                           tuple(INVENTORY_DETAILS[key] for key in keys), widths, formats)
            for item in items:
                check_cancel()
                inventory_sheet.append(*(item.get(key) for key in keys))
            inventory_sheet.finish()
        lateral = [item for item in report['findings'] if item['rule'] in LATERAL_RULES]
        if lateral:
            movements = AnalystSheet(book, 'Lateral Movement', 'Investigative leads linked to Windows Security records.',
                                     ('Finding ID', 'Priority', 'First seen (UTC)', 'Last seen (UTC)', 'Source IP',
                                      'Account', 'Destination hosts', 'Activity', 'ATT&CK IDs', 'Evidence references'),
                                     (13, 13, 25, 25, 35, 32, 45, 49, 24, 58), formats)
            for item in lateral:
                check_cancel()
                details = item['details']
                refs = ' | '.join(f"{ref['source_id']} {ref['location'] or 'JSON root'}" for ref in item['evidence'])
                movements.append(item['id'], item['severity'], event_datetime(item['first_observed_utc']),
                                 event_datetime(item['last_observed_utc']), details['source_ip'], details['account'],
                                 ', '.join(details['destination_hosts']), activity_text(details),
                                 ', '.join(entry['id'] for entry in item['mitre_attack']), refs)
            movements.finish()
        exfiltration = [item for item in report['findings'] if item['rule'] == EXFILTRATION_RULE]
        if exfiltration:
            transfers = AnalystSheet(book, 'Data Exfiltration', 'Possible exfiltration based on outbound transfer records.',
                                     ('Finding ID', 'Priority', 'First seen (UTC)', 'Last seen (UTC)', 'Source IP',
                                      'Destination', 'Destination domains', 'Ports', 'Accounts', 'Bytes sent',
                                      'Bytes received', 'Transfer records', 'Activity', 'ATT&CK IDs', 'Evidence references'),
                                     (13, 13, 25, 25, 34, 38, 44, 20, 32, 18, 18, 18, 28, 20, 58), formats)
            for item in exfiltration:
                check_cancel()
                details = item['details']
                refs = ' | '.join(f"{ref['source_id']} {ref['location'] or 'JSON root'}" for ref in item['evidence'])
                if details['additional_records']:
                    refs += f" | {details['additional_records']:,} more records in Logs Investigated"
                bytes_sent, bytes_received = (str(value) if value is not None and value >= 10**15 else value
                                              for value in (details['bytes_sent'], details['bytes_received']))
                transfers.append(item['id'], item['severity'], event_datetime(item['first_observed_utc']),
                                 event_datetime(item['last_observed_utc']), details['source_ip'], details['destination'],
                                 ', '.join(details['destination_domains']), ', '.join(map(str, details['destination_ports'])),
                                 details['account'], bytes_sent, bytes_received, details['transfer_records'],
                                 'Sensitive upload' if details['sensitive_upload'] else 'Large outbound transfer',
                                 ', '.join(technique['id'] for technique in item['mitre_attack']), refs)
            transfers.finish()
        enriched = [item for item in report['iocs'] if 'osint' in item]
        if enriched:
            osint = AnalystSheet(book, 'OSINT Results', 'Provider reputation data for investigated indicators.',
                                 ('Type', 'Indicator', 'Provider', 'Lookup status', 'Checked (UTC)', 'Provider data'),
                                 (13, 55, 20, 25, 25, 62), formats)
            for item in enriched:
                check_cancel()
                result = item['osint']
                osint.append(item['type'], item['value'], result['provider'], result['status'],
                             event_datetime(result['checked_utc']), result_text(result))
            osint.finish()

        if profile := report.get('investigation_profile'):
            host_sheet = AnalystSheet(book, 'Evidence Hosts', 'Operating system and role values include their provenance.',
                                      ('Host', 'Role', 'Operating system', 'Version', 'Build', 'Source IDs'),
                                      (28, 30, 48, 29, 24, 49), formats)
            for host in profile['hosts']:
                check_cancel()
                host_sheet.append(host['host'] or 'Unknown',
                                  profile_values(host, 'roles')[:CELL_CHARS],
                                  profile_values(host, 'platforms', 'os_names')[:CELL_CHARS],
                                  profile_values(host, 'versions')[:CELL_CHARS],
                                  profile_values(host, 'builds')[:CELL_CHARS],
                                  ', '.join(host['sources']))
            host_sheet.finish()
            plan_sheet = AnalystSheet(book, 'Investigation Coverage',
                                      f"{profile['name']} · Evidence presence and collection gaps.",
                                      ('Host', 'Associated source IDs', 'Priority', 'Evidence review', 'Status',
                                       'Supporting records', 'Supporting source IDs', 'Follow-up evidence'),
                                      (26, 32, 14, 38, 29, 17, 32, 78), formats)
            for item in profile['coverage']:
                check_cancel()
                plan_sheet.append(item['host'] or 'Unknown', ', '.join(item['scope_sources']), item['priority'],
                                  item['check'], item['state'], item['records'], ', '.join(item['sources']), item['next_step'])
            plan_sheet.finish()


def write_pdf(report, output):
    with output.open('xb') as stream:
        try:
            report_pdf(report, stream)
        except Exception:
            stream.close()
            with suppress(OSError):
                output.unlink()
            raise


def write_investigation(directory, report, journal, *, timeline=None):
    check_cancel()
    directory = Path(directory).absolute()
    directory.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    bundle = directory / f'investigation-{timestamp}-{uuid4().hex[:12]}'
    bundle.mkdir()
    created = []
    try:
        with closing(sqlite3.connect('')) as events_database:
            events = EventsTimelineCsv(events_database)
            workbook_path = bundle / WORKBOOK_NAME
            with workbook_path.open('xb') as stream:
                created.append(workbook_path)
                forensic_workbook(report, journal, stream, event_timeline=events)
            check_cancel()
            events_path = bundle / EVENTS_TIMELINE_NAME
            with events_path.open('x', encoding='utf-8-sig', newline='') as stream:
                created.append(events_path)
                events.write(stream)
        check_cancel()
        pdf_path = bundle / PDF_NAME
        with pdf_path.open('xb') as stream:
            created.append(pdf_path)
            report_pdf(report, stream)
        check_cancel()
        timeline_path = bundle / TIMELINE_NAME
        with timeline_path.open('x', encoding='utf-8-sig', newline='') as stream:
            created.append(timeline_path)
            timeline_csv(evidence_timeline(report) if timeline is None else timeline, stream)
        check_cancel()
    except BaseException:
        for path in created:
            with suppress(OSError):
                path.unlink()
        with suppress(OSError):
            bundle.rmdir()
        raise
    return bundle
