"""Recognize and stream local evidence containers without unpacking them to disk."""

import bz2
import gzip
import lzma
import re
import stat
import tarfile
import xml.etree.ElementTree as ET
import zipfile
from contextlib import contextmanager, nullcontext
from pathlib import Path, PurePosixPath

from forensic_windows import event_row


TEXT_FORMATS = {'.csv', '.tsv', '.json', '.jsonl', '.ndjson', '.log', '.txt'}
NATIVE_EVENTS = {'.evtx', '.evt', '.etl'}
DISK_IMAGES = {
    '.vhd', '.vhdx', '.avhd', '.avhdx', '.vmdk', '.vdi', '.qcow', '.qcow2', '.vhdset',
    '.raw', '.img', '.dd', '.iso', '.dmg', '.sparseimage', '.aff', '.aff4', '.vma',
}
MEMORY_IMAGES = {'.mem', '.vmem', '.vmss', '.vmsn', '.vsav', '.dmp', '.dump', '.core', '.lime', '.sav'}
TAR_FORMATS = ('.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tbz', '.tbz2', '.tar.xz', '.txz', '.ova')
COMPRESSORS = {'.gz': gzip.GzipFile, '.bz2': bz2.BZ2File, '.xz': lzma.LZMAFile}
MAX_CONTAINER_BYTES = 512 * 1024 * 1024
MAX_CONTAINER_ENTRIES = 8192
CONTAINER_ERRORS = (zipfile.BadZipFile, tarfile.TarError, EOFError, lzma.LZMAError, ET.ParseError, RuntimeError)


def snapshot_kind(path):
    name = path.name.casefold()
    suffix = path.suffix.casefold()
    if name in {'os-release', 'os-release.txt'}:
        return 'os_release'
    if suffix in TEXT_FORMATS or re.fullmatch(r'(?:auth\.log|secure)(?:\.\d+)?', name):
        return 'text'
    if suffix == '.xml':
        return 'windows_event_xml'
    if suffix in NATIVE_EVENTS:
        return 'windows_event_export'
    if suffix == '.zip':
        return 'zip_archive'
    if name.endswith(TAR_FORMATS):
        return 'tar_archive'
    if suffix in COMPRESSORS:
        return 'compressed_file'
    if suffix in DISK_IMAGES or re.fullmatch(r'\.(?:e|ex|l|lx)\d{2}', suffix):
        return 'disk_image'
    if suffix in MEMORY_IMAGES:
        return 'memory_image'
    if suffix in {'.7z', '.rar', '.zst', '.lz4', '.wim', '.esd', '.ovf', '.xva', '.vbox', '.vmx'}:
        return 'external_container'
    return None


class BoundedReader:
    def __init__(self, stream, limit):
        self.stream = stream
        self.remaining = limit

    def read(self, size):
        data = self.stream.read(min(size, self.remaining + 1))
        if len(data) > self.remaining:
            raise ValueError('Archive exceeds the 512 MiB expanded read limit.')
        self.remaining -= len(data)
        return data


@contextmanager
def archive_entries(stream, path, kind):
    """Yield member metadata and openers while the container stream is open."""
    if kind == 'zip_archive':
        with zipfile.ZipFile(stream) as archive:
            yield ((item.filename, item.file_size, item.is_dir(),
                    stat.S_ISLNK(item.external_attr >> 16),
                    lambda item=item: archive.open(item))
                   for item in archive.infolist())
        return
    name = path.name.casefold()
    if name.endswith(('.tar.gz', '.tgz')):
        decoded = gzip.GzipFile(fileobj=stream)
    elif name.endswith(('.tar.bz2', '.tbz', '.tbz2')):
        decoded = bz2.BZ2File(stream)
    elif name.endswith(('.tar.xz', '.txz')):
        decoded = lzma.LZMAFile(stream)
    else:
        decoded = nullcontext(stream)
    with decoded as payload, tarfile.open(fileobj=BoundedReader(payload, MAX_CONTAINER_BYTES), mode='r|') as archive:
        yield ((item.name, item.size, item.isdir(), not item.isfile(), lambda item=item: archive.extractfile(item))
               for item in archive)


def compressed_content(stream, path, limit):
    factory = COMPRESSORS[path.suffix.casefold()]
    reader = factory(fileobj=stream) if factory is gzip.GzipFile else factory(stream)
    with reader:
        data = reader.read(limit + 1)
    if len(data) > limit:
        raise ValueError('Expanded file exceeds --max-file-mib. Export or split it before retrying.')
    return Path(path.stem), data


def safe_member(name):
    path = PurePosixPath(name.replace('\\', '/'))
    return bool(path.name and not path.is_absolute() and '..' not in path.parts and ':' not in path.parts[0])


class EventXmlBuilder(ET.TreeBuilder):
    def doctype(self, name, pubid, system):
        raise ValueError('Windows Event XML must not contain a document type declaration.')


def event_xml_rows(data, on_error):
    root = ET.fromstring(data, parser=ET.XMLParser(target=EventXmlBuilder()))
    event_tags = {'Event', '{http://schemas.microsoft.com/win/2004/08/events/event}Event'}
    found = False
    for index, event in enumerate((node for node in root.iter() if node.tag in event_tags), 1):
        found = True
        try:
            row = event_row(event, require_provenance=False)
        except ValueError as exc:
            on_error(f'XML event {index}: {exc}')
            continue
        row['event_xml'] = ET.tostring(event, encoding='unicode')
        location = f'XML event {index}'
        if row['record_id']:
            location += f" · Event record {row['record_id']}"
        yield location, row
    if not found:
        raise ValueError('No Windows Event records found in this XML export.')
