"""Search reviewed records and present evidence citations in the desktop chat."""

import json
import re
import sqlite3
import threading
import time
from collections import defaultdict
from contextlib import closing
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from forensic_columns import viewer_record_text
from forensic_events import EventPeriod, add_time, bucket_start, event_order
from forensic_guidance import NEXT_STEPS
from forensic_intel import REVIEW_LABELS, UPLOADED, review_rank, source_origin


RESULT_LIMIT = 6
CONTEXT_LIMIT = 6
RECORD_JOIN = ' FROM records r LEFT JOIN sources s ON s.attempt=r.attempt AND s.source=r.source'
RECORD_COLUMNS = ('r.id, r.location, r.time, r.original_time, r.host, r.event_id, r.review, s.label, s.origin, '
                  "coalesce(s.case_id, 'Live ' || r.source) AS source")
WRITE_BATCH = 64
RECORD_ID = re.compile(r'\bE(\d{6,19})\b', re.IGNORECASE)
LIVE_ID = re.compile(r'\bL\d{4,}-\d{4,}\b', re.IGNORECASE)
EVENT_ID = re.compile(r'\bevents?(?:\s+id)?\s*[#:=]?\s*(\d{1,6})\b', re.IGNORECASE)
SOURCE_ID = re.compile(r'\bS\d{4,}\b', re.IGNORECASE)
COUNT_REQUEST = re.compile(r'\b(?:how many|count|number of)\b', re.IGNORECASE)
REVIEW_FILTER = re.compile(r'\b(?:(?P<unverified>unverified)|(?P<rule>detection rule match(?:es|ed)?|'
                           r'matched (?:a |the )?detection rule)|(?P<intel>threat intelligence match(?:es|ed)?|'
                           r'matched (?:the )?(?:loaded )?threat intelligence))\b', re.IGNORECASE)
REVIEW_SUMMARY = re.compile(r'^\s*(?:(?:show|summarize|list) (?:the )?)?review status\s*[?.]?\s*$|'
                            r'\bhow (?:do you (?:review|assess)|is) activity(?: assessed| reviewed)?\b', re.IGNORECASE)
NEXT_REQUEST = re.compile(r'\b(?:next steps?|recommend(?:ations?)?|prioriti[sz]e|what should (?:i|we) (?:check|do|investigate)|'
                          r'what (?:do|should) (?:i|we) (?:do|verify) next|where (?:do|should) (?:i|we) start)\b', re.IGNORECASE)
FINDINGS_REQUEST = re.compile(r'\b(?:what (?:have you found|did you find|has been found)|'
                              r'(?:show|list|count|how many|what(?: are)?|which|summarize)(?: me)?'
                              r'(?: the)?(?: (?:high|medium|low|info)(?:[- ](?:severity|priority))?)? (?:findings?|detections?)|'
                              r'findings? so far|current findings)\b', re.IGNORECASE)
AUTH_FAILURE = re.compile(r'\b(?:failed|unsuccessful)\s+(?:windows\s+|remote\s+)?(?:log[ -]?ons?|log[ -]?ins?|sign[ -]?ins?)\b',
                          re.IGNORECASE)
AUTH_SUCCESS = re.compile(r'\b(?:successful|accepted)\s+(?:windows\s+|remote\s+)?(?:log[ -]?ons?|log[ -]?ins?|sign[ -]?ins?)\b',
                          re.IGNORECASE)
OBSERVATIONS = {
    'accounts': re.compile(r'^\s*(?:which|what|show|list|how many|count)\b[^?]{0,38}?\b(?:user(?:name)?s|accounts)\b', re.I),
    'ip_addresses': re.compile(r'^\s*(?:which|what|show|list|how many|count)\b[^?]{0,38}?\b(?:ip addresses|ips)\b', re.I),
    'domains': re.compile(r'^\s*(?:which|what|show|list|how many|count)\b[^?]{0,38}?\b(?:domains|domain names)\b', re.I),
    'artifacts': re.compile(r'^\s*(?:which|what|show|list|how many|count)\b[^?]{0,38}?\bartifacts\b', re.I),
}
QUOTED = re.compile(r'"([^"]{1,160})"')
WORD = re.compile(r'[\w.\\:/@-]+')
STOP_WORDS = set((
    'a about address addresses after all an and any are as at before by can check collected contain containing could data '
    'did do does during evidence event events find for from get had has have here hosts how i id in is it list look logs '
    'many match matched me mention mentions of on or our please provide record records results review see show so some '
    'tell that the their there these this those to up us use used were what when where which who why with would you '
    'workbook reviewed investigate give case related current source sources activity surrounding more number count '
    'found recorded window windows explain observed identify seen associated details other happen happened happening'
).split())
INVENTORY_QUERIES = {
    'network_activity': re.compile(r'\b(?:network activity|network inventory|tcp connections?|udp endpoints?|'
                                   r'listening ports?|dns cache|dns quer(?:y|ies)|routes?|neighbor cache|firewall profiles?|'
                                   r'firewall events|smb sessions?|ipconfig|netstat)\b', re.I),
    'network_adapters': re.compile(r'\b(?:mac address(?:es)?|network adapters?)\b', re.I),
    'hosts': re.compile(r'\b(?:host ?names?|which hosts|what hosts)\b', re.I),
    'software': re.compile(r'\b(?:installed software|software inventory|installed applications?|software versions?|'
                           r'installed versions?|what version|certificate (?:for|of))\b', re.I),
    'scheduled_tasks': re.compile(r'\b(?:scheduled tasks?|task creation|who (?:made|created) (?:the )?task)\b', re.I),
    'startup_items': re.compile(r'\b(?:startup (?:items?|scripts?|applications?|entries)|start-up entries)\b', re.I),
}
INVENTORY_FIELDS = {
    'network_activity': ('host', 'network_category', 'name', 'state', 'local_endpoint', 'remote_endpoint',
                         'process_name', 'process_id', 'dns_query', 'dns_answer', 'captured_utc'),
    'hosts': ('host', 'captured_utc', 'provenance'),
    'network_adapters': ('host', 'name', 'mac_address', 'state'),
    'software': ('host', 'name', 'version', 'publisher', 'installed_utc', 'install_date', 'certificate_subject'),
    'scheduled_tasks': ('host', 'name', 'created_by', 'created_utc', 'author', 'registration_date', 'run_as'),
    'startup_items': ('host', 'name', 'command_line', 'startup_location', 'certificate_subject'),
}
NETWORK_QUERY_CATEGORIES = {
    'tcp connection': 'TCP connection', 'udp endpoint': 'UDP endpoint', 'listening port': 'TCP connection',
    'dns cache': 'DNS cache', 'dns query': 'DNS query event', 'dns queries': 'DNS query event',
    'route': 'Route', 'neighbor cache': 'Neighbor cache',
    'firewall profile': 'Firewall profile', 'firewall events': 'Filtering Platform event', 'smb session': 'SMB session',
    'ipconfig': 'Command output', 'netstat': 'Command output',
}


def clean(value, bound=1200):
    value = str(value)
    return ''.join(char if char.isprintable() else ' ' for char in value[:bound]).strip()


def sqlite_text(value):
    return str(value or '').encode('utf-8', errors='replace').decode('utf-8')


def record_time(row):
    if row['time']:
        return row['time']
    return f"{row['original_time']} (offset unknown)" if row['original_time'] else ''


def time_order(stamp):
    if not stamp:
        return ''
    return stamp if '.' in stamp else stamp[:-1] + '.000000Z'


def query_terms(question):
    quoted = [value.strip() for value in QUOTED.findall(question) if value.strip()]
    text = QUOTED.sub(' ', question)
    tokens = [token.strip('.,:/-').casefold() for token in WORD.findall(text)]
    terms = quoted + [token for token in tokens if token and token not in STOP_WORDS and len(token) >= 2]
    return list(dict.fromkeys(terms))[:8]


def fts_term(value):
    words = re.findall(r'\w+', value, flags=re.UNICODE)
    return '"' + ' '.join(words) + '"' if words else ''


def excerpt_near(content, terms, size=360):
    folded = content.casefold()
    positions = [folded.find(term.casefold()) for term in terms]
    start = max(0, min((position for position in positions if position >= 0), default=0) - size // 3)
    end = start + size
    return ('…' if start else '') + clean(content[start:end], size) + ('…' if end < len(content) else '')


def authentication_filter(question):
    if match := AUTH_FAILURE.search(question):
        return (question[:match.start()] + ' ' + question[match.end():],
                "(r.event_id='4625' OR (r.event_id='' AND lower(r.body) LIKE '%sshd%failed%'))")
    if match := AUTH_SUCCESS.search(question):
        return (question[:match.start()] + ' ' + question[match.end():],
                "(r.event_id='4624' OR (r.event_id='' AND lower(r.body) LIKE '%sshd%accepted%'))")
    return question, ''


class EvidenceIndex:
    def __init__(self):
        self.folder = TemporaryDirectory(prefix='forensic-evidence-')
        self.path = Path(self.folder.name) / 'records.sqlite'
        with closing(self.connect()) as database:
            database.execute('PRAGMA journal_mode=WAL')
            database.executescript('''
                CREATE TABLE records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, attempt INTEGER, source TEXT,
                    location TEXT, time TEXT, host TEXT, event_id TEXT, fields TEXT, body TEXT,
                    review INTEGER NOT NULL, host_key TEXT, moment TEXT, original_time TEXT,
                    event_activity TEXT, event_summary TEXT, event_sort TEXT
                );
                CREATE INDEX records_location ON records(attempt,source,location);
                CREATE INDEX records_source_order ON records(attempt,source,id);
                CREATE INDEX records_host_time ON records(host_key,moment,id) WHERE moment<>'';
                CREATE INDEX records_event ON records(event_id);
                CREATE INDEX event_timeline ON records(event_sort,id) WHERE review=0 AND event_activity<>'';
                CREATE INDEX flagged_moment ON records(moment,id) WHERE review>0;
                CREATE INDEX flagged_event_clock ON records(event_sort,id) WHERE review>0;
                CREATE TABLE sources (attempt INTEGER, source TEXT, case_id TEXT, label TEXT, origin TEXT,
                                      PRIMARY KEY(attempt, source));
                CREATE INDEX sources_case_id ON sources(case_id);
                CREATE TABLE observed_iocs (
                    kind TEXT, value TEXT, attempt INTEGER, origin TEXT, records INTEGER NOT NULL, first_record INTEGER,
                    PRIMARY KEY(kind, value, attempt, origin)
                ) WITHOUT ROWID;
                CREATE INDEX observed_iocs_attempt ON observed_iocs(attempt);
            ''')
            try:
                database.execute("CREATE VIRTUAL TABLE search USING fts5(text, tokenize='unicode61')")
                self.fts = True
            except sqlite3.OperationalError:
                self.fts = False

    def connect(self):
        database = sqlite3.connect(self.path, timeout=3)
        database.row_factory = sqlite3.Row
        return database

    def close(self):
        self.folder.cleanup()

    def count_records(self):
        with closing(self.connect()) as database:
            return database.execute('SELECT count(*) FROM records').fetchone()[0]

    def records_page(self, needle, start, limit):
        count_tables = ' FROM records r'
        where, parameters = '', ()
        if RECORD_ID.fullmatch(needle):
            where = ' WHERE r.id=?'
            parameters = (min(int(needle[1:]), 2**63 - 1),)
        elif match := EVENT_ID.fullmatch(needle):
            where, parameters = ' WHERE r.event_id=?', (match[1],)
        elif needle.casefold() in (labels := [label.casefold() for label in REVIEW_LABELS]):
            where = ' WHERE r.review=?'
            parameters = (labels.index(needle.casefold()),)
        elif needle:
            count_tables = RECORD_JOIN
            where = (" WHERE instr(lower(coalesce(s.case_id, 'Live ' || r.source) || ' ' || coalesce(s.label, '') || ' ' || "
                     "coalesce(s.origin, '') || ' ' || r.location || ' ' || "
                     "r.time || ' ' || r.host || ' ' || r.event_id || ' ' || r.fields || ' ' || r.body), lower(?)) > 0")
            parameters = (needle,)
        with closing(self.connect()) as database:
            database.execute('BEGIN')
            count = database.execute('SELECT count(*)' + count_tables + where, parameters).fetchone()[0]
            rows = database.execute('SELECT ' + RECORD_COLUMNS + RECORD_JOIN + where + ' ORDER BY r.id DESC LIMIT ? OFFSET ?',
                                    (*parameters, limit, start)).fetchall()
        return count, rows

    def record_by_id(self, number):
        with closing(self.connect()) as database:
            return database.execute('SELECT ' + RECORD_COLUMNS + ', substr(r.body,1,16001) AS body'
                                    + RECORD_JOIN + ' WHERE r.id=?', (number,)).fetchone()

    @staticmethod
    def event_timeline_filter(needle, *, host=None, activity=None, period=None, include_findings=False):
        query = RECORD_JOIN + " WHERE r.event_activity<>'' AND s.case_id IS NOT NULL"
        parameters = ()
        if not include_findings:
            query += ' AND r.review=0'
        if host is not None:
            query += ' AND r.host_key=?'
            parameters += (host,)
        if activity is not None:
            query += ' AND r.event_activity=?'
            parameters += (activity,)
        if period:
            query += ' AND r.event_sort>=? AND r.event_sort<?'
            parameters += period.bounds()
        if RECORD_ID.fullmatch(needle):
            return query + ' AND r.id=?', (*parameters, min(int(needle[1:]), 2**63 - 1))
        if match := EVENT_ID.fullmatch(needle):
            return query + ' AND r.event_id=?', (*parameters, match[1])
        if needle:
            query += (" AND instr(lower(r.event_activity || ' ' || r.event_summary || ' ' || r.host || ' ' || "
                      "r.event_id || ' ' || r.time || ' ' || r.original_time || ' ' || coalesce(s.case_id,'') || ' ' || "
                      "coalesce(s.label,'') || ' ' || r.event_sort || ' ' || r.fields),lower(?)) > 0")
            parameters += (needle,)
        return query, parameters

    def event_timeline_page(self, needle, start, limit, **filters):
        query, parameters = self.event_timeline_filter(needle, **filters)
        with closing(self.connect()) as database:
            database.execute('BEGIN')
            count = database.execute('SELECT count(*)' + query, parameters).fetchone()[0]
            rows = database.execute('SELECT ' + RECORD_COLUMNS + ',r.event_activity,r.event_summary' + query +
                                    ' ORDER BY r.event_sort,r.id LIMIT ? OFFSET ?', (*parameters, limit, start)).fetchall()
        return count, rows

    def event_timeline_overview(self, needle='', **filters):
        query, parameters = self.event_timeline_filter(needle, **filters)
        with closing(self.connect()) as database:
            database.execute('BEGIN')
            counts = database.execute("SELECT count(*) AS events,count(DISTINCT s.case_id) AS sources, "
                                      "count(CASE WHEN r.review>0 THEN 1 END) AS linked, "
                                      "count(CASE WHEN r.event_sort LIKE '1:%' THEN 1 END) AS local_times, "
                                      "count(CASE WHEN r.event_sort LIKE '2:%' THEN 1 END) AS undated" + query,
                                      parameters).fetchone()
            top = database.execute('SELECT r.event_activity,count(*) AS count' + query +
                                   ' GROUP BY r.event_activity ORDER BY count DESC,r.event_activity LIMIT 4',
                                   parameters).fetchall()
            days = database.execute("SELECT substr(r.event_sort,-26,10) AS day,"
                                    "CASE WHEN r.event_sort LIKE '1:%' THEN s.case_id ELSE 'UTC' END AS clock,"
                                    "count(*) AS count" + query + " AND r.event_sort NOT LIKE '2:%'"
                                    " GROUP BY clock,day ORDER BY count DESC,day,clock LIMIT 2", parameters).fetchall()
        return counts, top, days

    def event_timeline_facets(self):
        query, parameters = self.event_timeline_filter('')
        with closing(self.connect()) as database:
            hosts = database.execute('SELECT min(r.host) AS label,r.host_key' + query +
                                     ' GROUP BY r.host_key ORDER BY label COLLATE NOCASE', parameters).fetchall()
            types = database.execute('SELECT DISTINCT r.event_activity' + query +
                                     ' ORDER BY r.event_activity COLLATE NOCASE', parameters).fetchall()
        return hosts, [row[0] for row in types]

    def event_timeline_clocks(self, needle, **filters):
        query, parameters = self.event_timeline_filter(needle, **filters)
        with closing(self.connect()) as database:
            rows = database.execute("SELECT DISTINCT substr(r.event_sort,1,length(r.event_sort)-26) AS prefix,"
                                    " CASE WHEN r.event_sort<'1:' THEN 'UTC' ELSE s.case_id || ' local' END AS clock" +
                                    query + " AND r.event_sort>='0:' AND r.event_sort<'2:' ORDER BY prefix", parameters)
            return {row['clock']: row['prefix'] for row in rows}

    def event_timeline_buckets(self, needle, clock, hourly, *, anchor=None, forward=False, **filters):
        query, parameters = self.event_timeline_filter(needle, **filters)
        query += ' AND r.event_sort>=? AND r.event_sort<?'
        parameters += (clock, clock + '\uffff')
        step = timedelta(hours=1) if hourly else timedelta(days=1)
        width = 24 if hourly else 14
        with closing(self.connect()) as database:
            database.execute('BEGIN')
            if anchor is None:
                anchor = database.execute('SELECT max(r.event_sort)' + query, parameters).fetchone()[0]
                if anchor is None:
                    return [], None, None
                anchor = bucket_start(anchor[-26:], hourly)
            first = anchor if forward else add_time(anchor, -step * (width - 1))
            end = add_time(first, step * width)
            start_key, end_key = EventPeriod(clock, first, end).bounds()
            rows = database.execute('SELECT substr(r.event_sort,-26,?) AS bucket,count(*) AS count' + query +
                                    ' AND r.event_sort>=? AND r.event_sort<? GROUP BY bucket',
                                    (13 if hourly else 10, *parameters, start_key, end_key)).fetchall()
            previous = database.execute('SELECT max(r.event_sort)' + query + ' AND r.event_sort<?',
                                        (*parameters, start_key)).fetchone()[0]
            later = database.execute('SELECT min(r.event_sort)' + query + ' AND r.event_sort>=?',
                                     (*parameters, end_key)).fetchone()[0]
        volumes = {row['bucket']: row['count'] for row in rows}
        bins = []
        for index in range(width):
            start = add_time(first, step * index)
            if start >= end:
                break
            key = start.isoformat()[:13 if hourly else 10]
            bins.append((EventPeriod(clock, start, add_time(start, step)), volumes.get(key, 0)))
        return bins, bucket_start(previous[-26:], hourly) if previous else None, bucket_start(later[-26:], hourly) if later else None

    def event_interval_records(self, needle, **filters):
        query, parameters = self.event_timeline_filter(needle, **filters)
        with closing(self.connect()) as database:
            yield from database.execute('SELECT ' + RECORD_COLUMNS + ',r.event_activity,r.event_summary,r.fields' +
                                        query + ' ORDER BY r.event_sort,r.id', parameters)

    def spike_context(self, needle, period, host=None, activity=None):
        query, parameters = self.event_timeline_filter(needle, host=host, activity=activity, period=period)
        earlier = EventPeriod(period.clock, add_time(period.start, period.start - period.end), period.start)
        previous_query, previous_parameters = self.event_timeline_filter(
            needle, host=host, activity=activity, period=earlier)
        low, high = period.bounds()
        # UTC evidence may come from a timed artifact as well as an event record.
        clock = 'r.moment' if period.clock == '0:' else 'r.event_sort'
        if period.clock == '0:':
            low, high = low[2:] + 'Z', high[2:] + 'Z'
        detections = (RECORD_JOIN + " WHERE r.review>0 AND s.case_id IS NOT NULL AND "
                      + clock + '>=? AND ' + clock + '<?')
        detection_parameters = (low, high)
        if host is not None:
            detections += ' AND r.host_key=?'
            detection_parameters += (host,)
        with closing(self.connect()) as database:
            database.execute('BEGIN')
            total = database.execute('SELECT count(*)' + query, parameters).fetchone()[0]
            prior = database.execute('SELECT count(*)' + previous_query, previous_parameters).fetchone()[0]
            drivers = database.execute(
                'SELECT r.event_activity,r.event_summary,r.event_id,count(*) AS count,min(r.id) AS record' + query +
                ' GROUP BY r.event_activity,r.event_summary,r.event_id ORDER BY count DESC,record LIMIT 4', parameters
            ).fetchall()
            linked = database.execute('SELECT r.id,s.case_id AS source,r.location' + detections +
                                      ' ORDER BY r.review DESC,r.id', detection_parameters).fetchall()
        return total, prior, drivers, linked

    def observed_ioc_page(self, needle, start, limit):
        needle = needle.casefold()
        needle = {'ips': 'ip address', 'ip addresses': 'ip address', 'domains': 'domain'}.get(needle, needle)
        if needle in {'hash', 'hashes', 'digests'}:
            matches, params = " WHERE kind NOT IN ('IP address','Domain','Account domain')", ()
        elif needle in {'ipv4', 'ipv6'}:
            matches = " WHERE kind='IP address' AND (instr(value,':') > 0)=?"
            params = (needle == 'ipv6',)
        elif needle:
            matches = " WHERE instr(lower(kind || ' ' || value),?) > 0 OR lower(replace(kind,'-',''))=?"
            params = (needle, needle.replace('-', ''))
        else:
            matches, params = '', ()
        group = ' FROM observed_iocs' + matches + ' GROUP BY kind,value'
        with closing(self.connect()) as database:
            database.execute('BEGIN')
            count = database.execute('SELECT count(*) FROM (SELECT 1' + group + ')', params).fetchone()[0]
            rows = database.execute('SELECT kind, value, sum(records) AS records, min(first_record) AS id, '
                                    'group_concat(DISTINCT origin) AS origins' + group +
                                    ' ORDER BY kind,value LIMIT ? OFFSET ?', (*params, limit, start)).fetchall()
        return count, rows

    @staticmethod
    def reference_row(database, ref):
        fields = RECORD_COLUMNS + ', r.attempt, r.source AS local_source'
        location = sqlite_text(ref['location'] or 'JSON root')
        if ref.get('attempt') is not None:
            where = 'r.attempt=? AND r.source=? AND r.location=?'
            keys = ref['attempt'], ref['source_id'], location
        else:
            where = 's.case_id=? AND r.location=?'
            keys = ref['source_id'], location
        return database.execute('SELECT ' + fields + RECORD_JOIN + ' WHERE ' + where + ' ORDER BY r.id LIMIT 1',
                                keys).fetchone()

    def record_for_reference(self, ref):
        with closing(self.connect()) as database:
            row = self.reference_row(database, ref)
            return row['id'] if row else None

    def detection_context(self, finding):
        """Find nearest same-host events, plus source-order context for undated references."""
        attempt = None
        if finding['id'].startswith('L') and not finding.get('retained_evidence'):
            attempt = int(finding['id'][1:].partition('-')[0])
        by_host, by_source = defaultdict(list), defaultdict(list)
        for ref in finding['evidence']:
            ref = {**ref, 'attempt': attempt}
            if ref['host'] and ref['timestamp_utc']:
                by_host[ref['host'].strip().casefold().rstrip('.')].append(ref)
            else:
                by_source[ref['source_id']].append(ref)

        def neighbors(database, condition, keys, column, low, high):
            query = 'SELECT ' + RECORD_COLUMNS + RECORD_JOIN + ' WHERE ' + condition
            before = database.execute(query + f' AND {column}<? ORDER BY {column} DESC, r.id DESC LIMIT ?',
                                      (*keys, low, CONTEXT_LIMIT)).fetchall()
            after = database.execute(query + f' AND {column}>? ORDER BY {column}, r.id LIMIT ?',
                                     (*keys, high, CONTEXT_LIMIT)).fetchall()
            return list(reversed(before)), after

        groups = []
        prefix = 'Live ' if attempt is not None else ''
        cited_sources = {(prefix + ref['source_id'], ref['location'] or 'JSON root') for ref in finding['evidence']}
        with closing(self.connect()) as database:
            database.execute('BEGIN')
            for host, refs in by_host.items():
                refs.sort(key=lambda ref: time_order(ref['timestamp_utc']))
                before, after = neighbors(database, "r.host_key=? AND r.moment<>''", (host,), 'r.moment',
                                          time_order(refs[0]['timestamp_utc']), time_order(refs[-1]['timestamp_utc']))
                groups.append((refs[0]['host'], 'Time order', before, refs, after))
            for source, refs in by_source.items():
                anchors = [row for ref in refs if (row := self.reference_row(database, ref)) is not None]
                before, after = [], []
                if anchors:
                    first = min(anchors, key=lambda row: row['id'])
                    last = max(anchors, key=lambda row: row['id'])
                    before, after = neighbors(database, 'r.attempt=? AND r.source=?',
                                              (first['attempt'], first['local_source']), 'r.id', first['id'], last['id'])
                groups.append((f'Live {source}' if attempt is not None else source, 'Source order', before, refs, after))
        return [
            (label, order,
             [row for row in before if (row['source'], row['location']) not in cited_sources], refs,
             [row for row in after if (row['source'], row['location']) not in cited_sources])
            for label, order, before, refs, after in groups
        ]

    def review_summary(self):
        with closing(self.connect()) as database:
            counts = dict(database.execute('SELECT review,count(*) FROM records GROUP BY review'))
        return '\n'.join(['Review status across collected records',
                          *(f'{label} · {counts.get(rank, 0):,}' for rank, label in enumerate(REVIEW_LABELS)),
                          'Corroborate matches against the original record and surrounding activity.'])

    def find(self, question, *, follow_ids=()):
        ids = [min(int(value), 2**63 - 1) for value in RECORD_ID.findall(question)] or list(follow_ids)
        match_event = EVENT_ID.search(question)
        match_source = SOURCE_ID.search(question)
        event_id = match_event[1] if match_event else None
        source_id = match_source[0].upper() if match_source else None
        text, auth_filter = authentication_filter(SOURCE_ID.sub(' ', EVENT_ID.sub(' ', RECORD_ID.sub(' ', question))))
        review_match = REVIEW_FILTER.search(text)
        review = {'unverified': 0, 'rule': 1, 'intel': 2}[review_match.lastgroup] if review_match else None
        text = REVIEW_FILTER.sub(' ', text)
        text = NEXT_REQUEST.sub(' ', text)
        terms = query_terms(text)
        if not (ids or event_id or source_id or terms or auth_filter or review is not None):
            return [], 0, terms
        conditions, parameters = [], []
        columns = ('r.id, r.location, r.time, r.original_time, r.host, r.event_id, r.fields, r.body, r.review, '
                   "coalesce(s.case_id, 'Live ' || r.source) AS source, s.label, s.origin")
        join = ' FROM records r LEFT JOIN sources s ON s.attempt=r.attempt AND s.source=r.source'
        order = 'r.time DESC, r.id DESC'
        if ids:
            conditions.append('r.id IN (' + ','.join('?' for _ in ids) + ')')
            parameters.extend(ids)
        else:
            if event_id:
                conditions.append('r.event_id = ?')
                parameters.append(event_id)
            elif auth_filter:
                conditions.append(auth_filter)
            if source_id:
                conditions.append('s.case_id = ?')
                parameters.append(source_id)
            if review is not None:
                conditions.append('r.review = ?')
                parameters.append(review)
            if terms:
                phrases = [phrase for term in terms if (phrase := fts_term(term))]
                if self.fts and phrases:
                    join += ' JOIN search ON search.rowid=r.id'
                    conditions.append('search MATCH ?')
                    parameters.append(' AND '.join(phrases))
                    order = 'bm25(search), r.id DESC'
                else:
                    for term in terms:
                        conditions.append("instr(lower(r.host || ' ' || r.fields || ' ' || r.body), lower(?)) > 0")
                        parameters.append(term)
        clause = ' WHERE ' + ' AND '.join(conditions) if conditions else ''
        with closing(self.connect()) as database:
            database.execute('BEGIN')
            count = database.execute('SELECT count(*)' + join + clause, parameters).fetchone()[0]
            rows = database.execute('SELECT ' + columns + join + clause + f' ORDER BY {order} LIMIT ?',
                                    (*parameters, RESULT_LIMIT)).fetchall()
        return [dict(row) for row in rows], count, terms

    def observations(self, question):
        for field, pattern in OBSERVATIONS.items():
            match = pattern.search(question)
            if match:
                break
        else:
            return None
        text, auth_filter = authentication_filter(question[match.end():])
        terms = query_terms(text)
        match_phrases = [phrase for term in terms if (phrase := fts_term(term))]
        where = ''
        params = ()
        if terms:
            if self.fts and match_phrases:
                where = ' WHERE r.id IN (SELECT rowid FROM search WHERE search MATCH ?)'
                params = (' AND '.join(match_phrases),)
            else:
                where = ' WHERE ' + ' AND '.join(
                    "instr(lower(r.host || ' ' || r.fields || ' ' || r.body), lower(?)) > 0" for _ in terms)
                params = tuple(terms)
        if auth_filter:
            where += (' AND ' if where else ' WHERE ') + auth_filter
        value = "json_extract(j.value, '$[1]')" if field in {'domains', 'artifacts'} else 'j.value'
        with closing(self.connect()) as database:
            database.execute('BEGIN')
            group = (f" FROM records r JOIN json_each(r.fields, '$.{field}') AS j"
                     f' {where} GROUP BY {value}')
            count = database.execute('SELECT count(*) FROM (SELECT 1' + group + ')', params).fetchone()[0]
            if not count:
                return None
            rows = database.execute(f'SELECT {value} AS value, count(*) AS found, min(r.id) AS record'
                                    + group + ' ORDER BY found DESC, value COLLATE NOCASE LIMIT ?',
                                    (*params, RESULT_LIMIT)).fetchall()
        labels = {'accounts': ('account', 'accounts'), 'ip_addresses': ('IP address', 'IP addresses'),
                  'domains': ('domain', 'domains'), 'artifacts': ('artifact', 'artifacts')}
        noun = labels[field][count != 1]
        heading = f'{count:,} observed {noun}'
        if COUNT_REQUEST.search(question):
            return heading + '.'
        if count > len(rows):
            heading += f' · showing {len(rows)}'
        return '\n'.join([heading, *(f"{clean(row['value'], 170)} · {row['found']:,} records [E{row['record']:06d}]"
                                     for row in rows)])

    def discard(self, attempt):
        with closing(self.connect()) as database, database:
            if self.fts:
                database.execute('DELETE FROM search WHERE rowid IN (SELECT id FROM records WHERE attempt=?)', (attempt,))
            database.execute('DELETE FROM records WHERE attempt=?', (attempt,))
            database.execute('DELETE FROM sources WHERE attempt=?', (attempt,))
            database.execute('DELETE FROM observed_iocs WHERE attempt=?', (attempt,))


class ScanEvidence:
    """Own the live evidence previews and write each record to the journal and search index."""

    def __init__(self, index, attempt, notify, *, retained_refs=False):
        self.index = index
        self.attempt = attempt
        self.notify = notify
        self.retained_refs = retained_refs
        self.findings = []
        self.announced = set()
        self.notice_count = {'high': 0, 'medium': 0}
        self.records = 0
        self.lock = threading.Lock()

    def note(self, finding):
        with self.lock:
            preview_id = f'L{self.attempt:04d}-{len(self.findings) + 1:04d}'
            item = {**finding, 'id': preview_id, 'evidence': [dict(ref) for ref in finding['evidence'][:6]]}
            if self.retained_refs:
                item['retained_evidence'] = True
            self.findings.append(item)
        severity = item['severity']
        key = (severity, item['rule'], item['host'])
        if severity in self.notice_count and key not in self.announced and self.notice_count[severity] < 6:
            self.announced.add(key)
            self.notice_count[severity] += 1
            self.notify(item)
        return preview_id

    def snapshot(self):
        with self.lock:
            return tuple(self.findings)

    def preview(self, limit):
        with self.lock:
            return self.records, len(self.findings), self.findings[-limit:]

    def writer(self, journal):
        return IndexedJournal(self, journal)


class IndexedJournal:
    def __init__(self, scan, journal):
        self.scan = scan
        self.journal = journal
        self.database = scan.index.connect()
        self.database.execute('PRAGMA synchronous=NORMAL')
        self.pending = 0
        self.last_flush = 0
        self.pending_reviews = {}
        self.pending_iocs = {}
        self.records = 0

    def register_source(self, source):
        label = source.get('channel') or source.get('path') or ''
        self.database.execute('INSERT INTO sources VALUES (?,?,NULL,?,?)',
                              (self.scan.attempt, source['id'], sqlite_text(label), source['origin']))
        self.changed()

    def write_record(self, record):
        self.journal.write(json.dumps(record) + '\n')
        data = record['data']
        if 'parsed_event_data' in record and isinstance(data, dict):
            body = viewer_record_text(record)
        else:
            body = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False)
        keys = ('event_id', 'accounts', 'ip_addresses', 'domains', 'artifacts', 'inventory')
        fields = json.dumps({key: record.get(key) for key in keys if record.get(key)}, ensure_ascii=False)
        key = record['source_id'], sqlite_text(record['location'] or 'JSON root')
        values = (self.scan.attempt, *key, *(sqlite_text(value) for value in
                  (record['timestamp'], record['host'], record['event_id'], fields, body)))
        review = self.pending_reviews.pop(key, 0)
        activity = record.get('event_activity', '')
        local_time = record.get('event_local_time', '')
        sort = event_order(record['timestamp'], local_time, record['source_id'], self.scan.attempt) if activity else ''
        cursor = self.database.execute('''INSERT INTO records(attempt,source,location,time,host,event_id,fields,body,
                                                              review,host_key,moment,original_time,event_activity,event_summary,event_sort)
                                         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                                       (*values, review, values[4].strip().casefold().rstrip('.'), time_order(values[3]),
                                        sqlite_text(record.get('original_time') or local_time),
                                        sqlite_text(activity), sqlite_text(record.get('event_summary')), sort))
        for kind, value in record.get('observed_iocs', ()):
            key = kind, value, record.get('origin') or UPLOADED
            count, first = self.pending_iocs.get(key, (0, cursor.lastrowid))
            self.pending_iocs[key] = count + 1, first
        if self.scan.index.fts:
            searchable = ' '.join(values[1:])
            self.database.execute('INSERT INTO search(rowid,text) VALUES(?,?)', (cursor.lastrowid, searchable))
        self.records += 1
        self.changed()

    def changed(self):
        self.pending += 1
        if self.pending >= WRITE_BATCH or time.monotonic() - self.last_flush >= 0.2:
            self.flush()

    def note(self, finding):
        if self.scan.retained_refs:
            return self.scan.note(finding)
        rank = review_rank(finding['rule'])
        for ref in finding['evidence']:
            key = ref['source_id'], sqlite_text(ref['location'] or 'JSON root')
            updated = self.database.execute('''UPDATE records SET review=max(review,?)
                                               WHERE attempt=? AND source=? AND location=?''',
                                            (rank, self.scan.attempt, *key))
            if updated.rowcount:
                self.changed()
            else:
                self.pending_reviews[key] = max(rank, self.pending_reviews.get(key, 0))
        return self.scan.note(finding)

    def flush(self):
        if self.pending:
            if self.pending_iocs:
                self.database.executemany('''INSERT INTO observed_iocs VALUES (?,?,?,?,?,?)
                    ON CONFLICT(kind,value,attempt,origin) DO UPDATE SET records=records+excluded.records''',
                    ((kind, value, self.scan.attempt, origin, count, first)
                     for (kind, value, origin), (count, first) in self.pending_iocs.items()))
                self.pending_iocs.clear()
            self.database.commit()
            with self.scan.lock:
                self.scan.records = self.records
            self.pending = 0
            self.last_flush = time.monotonic()

    def publish(self, scan):
        sources = {item['id']: item for item in scan.report['sources']}
        self.database.executemany('''INSERT INTO sources VALUES (?,?,?,?,?)
                                     ON CONFLICT(attempt,source) DO UPDATE SET case_id=excluded.case_id''',
                                  ((self.scan.attempt, original, case_id,
                                    sqlite_text(sources[case_id].get('channel') or sources[case_id].get('path')),
                                    sources[case_id].get('origin') or source_origin(sources[case_id]))
                                   for original, case_id in scan.source_map.items()))
        if self.scan.retained_refs:
            self.database.executemany('''UPDATE records SET review=2 WHERE location=? AND (attempt,source) IN
                                        (SELECT attempt,source FROM sources WHERE case_id=?)''',
                                     ((sqlite_text(ref['location'] or 'JSON root'), ref['source_id'])
                                      for finding in scan.report['findings'] for ref in finding['evidence']))
        self.database.commit()

    def close(self):
        self.database.close()


def live_message(item):
    source = item['evidence'][0] if item['evidence'] else {}
    prefix = '' if item.get('retained_evidence') else 'Live '
    location = f"{prefix}{source.get('source_id', '')} · {source.get('location') or 'JSON root'}" if source else ''
    host = f" on {clean(item['host'], 120)}" if item.get('host') else ''
    guidance = NEXT_STEPS.get(item['rule'], 'Review the cited record and confirm its scope.')
    technique = ', '.join(entry['id'] for entry in item['mitre_attack'])
    references = f'{location} · ATT&CK {technique}' if technique else location
    return (f"[{item['id']}] {item['severity'].capitalize()} priority{host}\n"
            f"{item['description']}\n{references}\nNext step · {guidance}")


def record_answer(rows, count, terms, question):
    record_label = 'record' if count == 1 else 'records'
    heading = f'{count:,} matching evidence {record_label}'
    if COUNT_REQUEST.search(question):
        return f'{heading} in the records collected so far.'
    lines = [heading + (f' · showing {len(rows)}' if count > len(rows) else '')]
    for row in rows:
        label = f" · {clean(row['label'], 100)}" if row['label'] else ''
        facts = ' · '.join(value for value in (clean(record_time(row)), clean(row['host']),
                                               f"Event {row['event_id']}" if row['event_id'] else '',
                                               REVIEW_LABELS[row['review']], row['origin'] or UPLOADED) if value)
        lines.append(f"[E{row['id']:06d}] {row['source']}{label} · {clean(row['location'])}")
        if facts:
            lines.append(facts)
        lines.append(excerpt_near(row['body'], terms))
    return '\n'.join(lines)


def inventory_answer(question, report):
    for section, pattern in INVENTORY_QUERIES.items():
        if not (match := pattern.search(question)):
            continue
        terms = [term for term in query_terms(question[:match.start()] + ' ' + question[match.end():])
                 if term not in {'created', 'made', 'installed', 'version', 'versions', 'certificate', 'task', 'called', 'named'}]
        rows = report.get('inventory', {}).get(section, ())
        if section == 'network_activity':
            topic = match[0].lower()
            category = NETWORK_QUERY_CATEGORIES.get(topic) or NETWORK_QUERY_CATEGORIES.get(topic.removesuffix('s'))
            if category:
                rows = [row for row in rows if row.get('network_category') == category]
            if topic in {'ipconfig', 'netstat'}:
                rows = [row for row in rows if row.get('name', '').startswith(topic + ' ')]
            if topic.startswith('listening port'):
                rows = [row for row in rows if row.get('state', '').casefold() in {'listen', 'listening'}]
        matches = [row for row in rows if all(term in ' '.join(str(row.get(key, '')) for key in
                                                              INVENTORY_FIELDS[section]).casefold()
                                               for term in terms)]
        if not matches:
            return None
        record_label = 'record' if len(matches) == 1 else 'records'
        lines = [f'{len(matches):,} matching inventory {record_label}']
        if COUNT_REQUEST.search(question):
            return lines[0] + '.'
        for row in matches[:RESULT_LIMIT]:
            values = ' · '.join(f"{key.replace('_', ' ').capitalize()} {clean(row[key], 130)}"
                                for key in INVENTORY_FIELDS[section] if row.get(key))
            lines.append(f"{values} [{row['source_id']} · {row['location']}]")
            if row.get('audit_reference'):
                lines.append('Audit record · ' + clean(row['audit_reference']))
        return '\n'.join(lines)
    return None
