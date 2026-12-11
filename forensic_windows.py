"""Bounded, read-only queries against Windows Event Log channels and exports."""

import base64
import ctypes
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from contextvars import ContextVar
from ctypes import wintypes
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

from forensic_tasks import active_stop, run_command


WINDOW = timedelta(hours=24)
EVENT_LIMIT = 1000
MAX_WINDOWS_COLLECTORS = 4
EVENT_NS = {'': 'http://schemas.microsoft.com/win/2004/08/events/event'}
QUERY_TIMEOUT = 20
windows_query_backend = ContextVar('windows_query_backend', default=None)
DISCOVER_CHANNELS = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$channels = @{}
$issues = @()
try {
    foreach ($name in [System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession.GetLogNames()) {
        $channels[$name] = @{ name = $name; enabled = $null; record_count = $null; log_type = '' }
    }
} catch {
    $issues += $_.Exception.Message
}
try {
    Get-WinEvent -ListLog '*' -Force -ErrorAction SilentlyContinue | ForEach-Object {
        $channels[$_.LogName] = @{
            name = $_.LogName; enabled = $_.IsEnabled; record_count = $_.RecordCount; log_type = [string]$_.LogType
        }
    }
} catch {
    if ($channels.Count -eq 0) { $issues += $_.Exception.Message }
}
$result = @{ channels = @($channels.Values); issue = ($issues -join ' ') }
[Console]::WriteLine((ConvertTo-Json -InputObject $result -Depth 4 -Compress))
'''
EVENT_QUERY = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$request = ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd())
$result = @{
    status = 'complete'
    records = [Collections.Generic.List[string]]::new()
    seen = 0
    unreadable = 0
    issue = ''
}
try {
    $query = @{ MaxEvents = ([int]$request.limit + 1); ErrorAction = 'Stop' }
    if ($request.path) {
        $query.Path = [string]$request.path
    } else {
        $filters = @{ LogName = [string]$request.channel }
        if ($null -ne $request.start_ms) {
            $filters.StartTime = [DateTimeOffset]::FromUnixTimeMilliseconds([long]$request.start_ms).UtcDateTime
        }
        $filters.EndTime = [DateTimeOffset]::FromUnixTimeMilliseconds([long]$request.end_ms).UtcDateTime
        if ($null -ne $request.event_ids) { $filters.ID = [int[]]$request.event_ids }
        $query.FilterHashtable = $filters
    }
    if ($request.oldest) { $query.Oldest = $true }
    Get-WinEvent @query |
        ForEach-Object {
            $eventRecord = $_
            $result.seen++
            try {
                if ($result.seen -le $request.limit) {
                    $result.records.Add($eventRecord.ToXml())
                }
            } catch {
                $result.unreadable++
            } finally {
                $eventRecord.Dispose()
            }
        }
} catch {
    $errorId = $_.FullyQualifiedErrorId.Split(',')[0]
    if ($errorId -eq 'NoMatchingLogsFound' -or $_.Exception -is [System.Diagnostics.Eventing.Reader.EventLogNotFoundException]) {
        $result.status = 'missing'
        $result.issue = if ($request.path) { 'Windows could not open the event export.' } else { 'This event channel is unavailable on this host.' }
    } elseif ($_.Exception -is [UnauthorizedAccessException] -or $_.CategoryInfo.Category -eq 'PermissionDenied') {
        $result.status = 'access_denied'
        $result.issue = if ($request.path) { 'Windows denied access to the event export.' } else { 'Access denied. Use an account with permission to read this channel.' }
    } elseif ($errorId -ne 'NoMatchingEventsFound') {
        $result.status = 'error'
        $result.issue = $_.Exception.Message
    }
}
[Console]::WriteLine((ConvertTo-Json -InputObject $result -Depth 4 -Compress))
'''


def is_administrator():
    check = ctypes.WinDLL('shell32').IsUserAnAdmin
    check.argtypes = []
    check.restype = wintypes.BOOL
    return bool(check())


@dataclass
class ChannelRead:
    status: str = 'complete'
    events: list = field(default_factory=list)
    issue: str = ''


@dataclass(frozen=True)
class EventChannel:
    name: str
    enabled: bool | None = None
    record_count: int | None = None
    log_type: str = ''

    @property
    def oldest_first(self):
        return self.log_type.casefold() in {'analytic', 'analytical', 'debug'} or self.name.casefold().endswith(('/analytic', '/debug'))


def powershell_query(script, request, *, timeout=QUERY_TIMEOUT):
    backend = windows_query_backend.get()
    if backend is not None:
        return backend(script, request)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    system_directory = kernel.GetSystemDirectoryW
    system_directory.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    system_directory.restype = wintypes.UINT
    directory = ctypes.create_unicode_buffer(32768)
    length = system_directory(directory, len(directory))
    if not 0 < length < len(directory):
        raise ctypes.WinError(ctypes.get_last_error())
    executable = Path(directory.value) / 'WindowsPowerShell' / 'v1.0' / 'powershell.exe'
    command = base64.b64encode(script.encode('utf-16-le')).decode('ascii')
    args = [str(executable), '-NoProfile', '-NoLogo', '-NonInteractive', '-EncodedCommand', command]
    options = dict(input=json.dumps(request).encode('ascii'), timeout=timeout,
                   env={**os.environ, 'PSModulePath': str(executable.parent / 'Modules')},
                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    result = (run_command(args, **options) if active_stop.get() is not None
              else subprocess.run(args, capture_output=True, check=False, **options))
    if result.returncode:
        raise ValueError(f'Windows PowerShell exited with code {result.returncode}.')
    return json.loads(result.stdout)


def discover_event_channels():
    try:
        response = powershell_query(DISCOVER_CHANNELS, {})
        if not isinstance(response, dict) or not isinstance(response.get('channels'), list):
            raise ValueError('Windows returned an invalid channel inventory.')
        channels = {}
        for row in response['channels']:
            if not isinstance(row, dict) or not isinstance(row.get('name'), str) or not row['name'].strip():
                continue
            name = row['name']
            channels[name.casefold()] = EventChannel(name, row.get('enabled'), row.get('record_count'), row.get('log_type') or '')
        issue = response.get('issue') or ('' if channels else 'Windows returned no local event channels.')
        return list(channels.values()), issue
    except subprocess.TimeoutExpired:
        return [], f'Windows event channel discovery timed out after {QUERY_TIMEOUT} seconds.'
    except (OSError, ValueError, RecursionError) as exc:
        return [], f'Could not discover Windows event channels. {exc}'


def event_row(event, *, require_provenance=True):
    namespaces = EVENT_NS if event.tag.startswith('{') else {}
    system = event.find('System', namespaces)
    if system is None:
        raise ValueError('Missing event metadata.')
    time = system.find('TimeCreated', namespaces)
    provider = system.find('Provider', namespaces)
    row = {
        'timestamp': time.get('SystemTime') if time is not None else None,
        'host': system.findtext('Computer', '', namespaces),
        'channel': system.findtext('Channel', '', namespaces),
        'provider': provider.get('Name') if provider is not None else None,
        'event_id': system.findtext('EventID', '', namespaces),
        'record_id': system.findtext('EventRecordID', '', namespaces),
    }
    if (not row['event_id'].isdecimal()
            or require_provenance and (not all(row.values()) or not row['record_id'].isdecimal())):
        raise ValueError('Missing event provenance.')
    if keywords := system.findtext('Keywords', '', namespaces):
        row['keywords'] = keywords

    data = {element.get('Name'): element.text or ''
            for element in event.findall('EventData/Data', namespaces) if element.get('Name')}
    if row['event_id'] == '1033' and (row['provider'] or '').casefold() == 'msiinstaller':
        row['event_parameters'] = [element.text or '' for element in event.findall('EventData/Data', namespaces)]
    userdata = event.find('UserData', namespaces)
    if userdata is not None:
        for element in userdata.iter():
            if not len(element) and element.text:
                data.setdefault(element.tag.rsplit('}', 1)[-1], element.text)
    row['event_data'] = data
    return row


def parse_events(response, channel, event_ids, *, limit=None, oldest=False):
    limit = EVENT_LIMIT if limit is None else limit
    if not isinstance(response, dict):
        raise ValueError('Expected a Windows event query result object.')
    status = response.get('status')
    records = response.get('records')
    seen = response.get('seen')
    skipped = response.get('unreadable')
    issue = response.get('issue')
    if (status not in ('complete', 'missing', 'access_denied', 'error') or not isinstance(records, list)
            or not isinstance(seen, int) or seen < len(records) or not isinstance(skipped, int)
            or skipped < 0 or not isinstance(issue, str)):
        raise ValueError('Invalid Windows event query result metadata.')
    batch = ChannelRead(status)
    problems = [issue or 'Windows could not finish reading this channel.'] if status != 'complete' else []
    for index, record in enumerate(records[:limit], 1):
        try:
            row = event_row(ET.fromstring(record), require_provenance=channel is not None)
            if (channel is not None and row['channel'].casefold() != channel.casefold()
                    or event_ids is not None and row['event_id'] not in event_ids):
                raise ValueError('Unexpected channel or event ID.')
            row['event_xml'] = record
            if channel is None:
                row['export_index'] = index
            batch.events.append(row)
        except (ET.ParseError, TypeError, ValueError):
            skipped += 1
    if seen > limit:
        batch.status = 'limited' if status == 'complete' else 'partial'
        order = 'oldest' if oldest else 'newest'
        problems.append(f'The scan was limited to the {order} {limit:,} matching records.')
    elif batch.events and status != 'complete':
        batch.status = 'partial'
    if skipped:
        if batch.status == 'complete':
            batch.status = 'partial'
        noun = 'record' if skipped == 1 else 'records'
        problems.append(f'Skipped {skipped:,} unreadable or invalid {noun}.')
    batch.issue = ' '.join(problems)
    return batch


def query_channel(channel, event_ids, end, *, window=WINDOW, limit=None, oldest=False):
    limit = EVENT_LIMIT if limit is None else limit
    end_ms = int(end.timestamp() * 1000)
    request = {'channel': channel, 'event_ids': sorted(map(int, event_ids)) if event_ids is not None else None,
               'limit': limit, 'oldest': oldest, 'end_ms': end_ms}
    if window is not None:
        request['start_ms'] = end_ms - window // timedelta(milliseconds=1)
    return run_event_query(request, channel, event_ids, limit, oldest)


def query_event_file(path, limit):
    if sys.platform != 'win32':
        return ChannelRead('error', issue='Native event exports require Windows. Export these records to XML or JSON for this host.')
    oldest = path.suffix.casefold() in {'.evt', '.etl'}
    return run_event_query({'path': str(path.absolute()), 'limit': limit, 'oldest': oldest},
                           None, None, limit, oldest)


def run_event_query(request, channel, event_ids, limit, oldest):
    try:
        return parse_events(powershell_query(EVENT_QUERY, request), channel, event_ids, limit=limit, oldest=oldest)
    except subprocess.TimeoutExpired:
        return ChannelRead('error', issue=f'The Windows event query timed out after {QUERY_TIMEOUT} seconds.')
    except OSError as exc:
        return ChannelRead('error', issue=f'Could not start the Windows event query. {exc}')

    except (ValueError, RecursionError) as exc:
        return ChannelRead('error', issue=f'Could not read the Windows event query response. {exc}')
