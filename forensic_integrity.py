"""Standalone system file activity scans and selected-path SHA-256 monitoring."""

import csv
import ctypes
import hashlib
import math
import os
import shutil
import stat
import sys
import threading
import tkinter as tk
from datetime import datetime, timezone
from pathlib import Path
from queue import Empty, Queue
from tempfile import TemporaryFile
from time import monotonic, time
from tkinter import filedialog, ttk


MAX_FILES = 20_000
INTERVAL_SECONDS = 30
PREVIEW_ROWS = 1000
ACTIVITY_HEADERS = ('Activity', 'Type', 'Created (UTC)', 'Modified (UTC)', 'Path')
SHARED_SCAN_BATCH = 32
SHARED_SCAN_PAUSE = 0.015


def reparse_point(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0))


def safe_path(path):
    return not reparse_point(path.lstat())


def system_roots():
    if sys.platform != 'win32':
        return (Path('/'),)
    kernel = ctypes.windll.kernel32
    kernel.GetDriveTypeW.argtypes = [ctypes.c_wchar_p]
    mask = kernel.GetLogicalDrives()
    if not mask:
        raise OSError('Windows could not enumerate local drives.')
    roots = (f'{chr(65 + index)}:\\' for index in range(26) if mask & 1 << index)
    return tuple(Path(root) for root in roots if kernel.GetDriveTypeW(root) == 3)


def file_times(info):
    created = getattr(info, 'st_birthtime', None)
    if created is None and sys.platform == 'win32':
        created = info.st_ctime
    return created, info.st_mtime


def utc_timestamp(value):
    if value is None:
        return ''
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
    except (ValueError, OSError, OverflowError):
        return ''


def scan_recent_activity(roots, since, until, stop, emit, progress, *, priority=None):
    counts = {'checked': 0, 'matched': 0, 'unreadable': 0, 'skipped': 0}
    last_update = 0
    steps = 0

    def yield_io():
        nonlocal steps
        if priority is not None and priority.is_set():
            steps += 1
            if steps == SHARED_SCAN_BATCH:
                steps = 0
                stop.wait(SHARED_SCAN_PAUSE)

    def visit(path, info, root_device):
        nonlocal last_update
        counts['checked'] += 1
        # Windows directory entries can report a zero device ID. Directory lstat checks it before descent.
        if reparse_point(info) or info.st_dev not in (0, root_device):
            counts['skipped'] += 1
            return False
        is_dir = stat.S_ISDIR(info.st_mode)
        if is_dir or stat.S_ISREG(info.st_mode):
            created, modified = file_times(info)
            new = created is not None and since <= created <= until
            changed = since <= modified <= until
            if new or changed:
                activity = 'Created and modified' if new and changed else 'Created' if new else 'Modified'
                emit((activity, 'Folder' if is_dir else 'File', utc_timestamp(created), utc_timestamp(modified), str(path)))
                counts['matched'] += 1
        if monotonic() - last_update >= 0.25:
            progress(root, counts.copy())
            last_update = monotonic()
        return is_dir

    for root in roots:
        if stop.is_set():
            break
        progress(root, counts.copy())
        try:
            info = root.lstat()
        except OSError:
            counts['unreadable'] += 1
            continue
        if not visit(root, info, info.st_dev):
            continue
        root_device = info.st_dev
        pending = [root]
        while pending and not stop.is_set():
            folder = pending.pop()
            yield_io()
            try:
                info = folder.lstat()
                if reparse_point(info) or info.st_dev != root_device:
                    counts['skipped'] += 1
                    continue
                with os.scandir(folder) as entries:
                    for entry in entries:
                        if stop.is_set():
                            break
                        yield_io()
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except OSError:
                            counts['unreadable'] += 1
                            continue
                        if visit(Path(entry.path), info, root_device):
                            pending.append(Path(entry.path))
            except OSError:
                counts['unreadable'] += 1
    return counts


def hash_file(path, stop):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        before = os.fstat(stream.fileno())
        while not stop.is_set():
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
        after = os.fstat(stream.fileno())
    if not os.path.samestat(after, path.lstat()) or (before.st_size, before.st_mtime_ns) != (
            after.st_size, after.st_mtime_ns):
        raise OSError('The file changed during hashing.')
    return digest.hexdigest()


def inventory(target, stop):
    current, uncertain = {}, set()

    def add(path):
        if stop.is_set():
            return
        if len(current) + len(uncertain) >= MAX_FILES:
            raise ValueError(f'Monitoring limit of {MAX_FILES:,} files reached. Select a smaller folder.')
        try:
            if safe_path(path) and stat.S_ISREG(path.lstat().st_mode):
                current[path] = hash_file(path, stop)
            else:
                uncertain.add(path)
        except OSError:
            uncertain.add(path)

    try:
        mode = target.lstat().st_mode
    except FileNotFoundError:
        return current, uncertain
    if not safe_path(target):
        raise ValueError('Select a regular file or directory outside linked or reparse-point paths.')
    if not stat.S_ISDIR(mode):
        add(target)
        return current, uncertain

    for folder, names, files in os.walk(target, onerror=lambda exc: uncertain.add(Path(exc.filename or target))):
        if stop.is_set():
            break
        parent = Path(folder)
        children = []
        for name in sorted(names):
            path = parent / name
            try:
                if safe_path(path):
                    children.append(name)
                else:
                    uncertain.add(path)
            except OSError:
                uncertain.add(path)
        names[:] = children
        for name in sorted(files):
            add(parent / name)
    return current, uncertain


def differences(baseline, current, uncertain):
    for path in sorted(baseline.keys() | current.keys()):
        old, new = baseline.get(path), current.get(path)
        if old == new:
            continue
        if new is None and any(parent in uncertain for parent in (path, *path.parents)):
            continue
        yield ('Added' if old is None else 'Missing' if new is None else 'Modified', str(path), old or '', new or '')


class RecentActivity(ttk.Frame):
    def __init__(self, parent, *, priority=None):
        super().__init__(parent, padding=12)
        self.stop = threading.Event()
        self.priority = priority
        self.lock = threading.Lock()
        self.closed = False
        self.writing = False
        self.poll_job = None
        self.spool = None
        self.results = Queue()
        bar = ttk.Frame(self)
        bar.pack(fill='x', pady=(0, 8))
        ttk.Label(bar, text='Lookback (hours)').pack(side='left', padx=(0, 6))
        self.hours = ttk.Entry(bar, width=8)
        self.hours.insert(0, '24')
        self.hours.pack(side='left', padx=(0, 8))
        self.start = ttk.Button(bar, text='Scan local drives', command=self.run)
        self.stop_button = ttk.Button(bar, text='Stop file scan', command=self.stop.set, state='disabled')
        self.save = ttk.Button(bar, text='Export activity…', command=self.export, state='disabled')
        for button in (self.start, self.stop_button, self.save):
            button.pack(side='left', padx=(0, 6))
        self.progress = ttk.Progressbar(self, mode='indeterminate')
        self.progress.pack(fill='x', pady=(0, 6))
        self.status = tk.StringVar(self, value='Scan local drives for recently created or modified files and folders.')
        ttk.Label(self, textvariable=self.status, wraplength=900).pack(fill='x', pady=(0, 7))
        grid = ttk.Frame(self)
        grid.pack(fill='both', expand=True)
        self.rows = ttk.Treeview(grid, columns=ACTIVITY_HEADERS, show='headings')
        for index, (column, width) in enumerate(zip(ACTIVITY_HEADERS, (140, 65, 163, 163, 550))):
            self.rows.heading(column, text=column)
            self.rows.column(column, width=width, stretch=index == len(ACTIVITY_HEADERS) - 1)
        vertical = ttk.Scrollbar(grid, orient='vertical', command=self.rows.yview)
        horizontal = ttk.Scrollbar(grid, orient='horizontal', command=self.rows.xview)
        self.rows.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.rows.grid(row=0, column=0, sticky='nsew')
        vertical.grid(row=0, column=1, sticky='ns')
        horizontal.grid(row=1, column=0, sticky='ew')
        grid.rowconfigure(0, weight=1)
        grid.columnconfigure(0, weight=1)

    def run(self):
        try:
            hours = float(self.hours.get())
            if not math.isfinite(hours * 3600) or hours <= 0:
                raise ValueError
        except ValueError:
            self.status.set('Enter a positive lookback in hours.')
            return False
        with self.lock:
            if self.writing:
                return False
            if self.spool:
                self.spool.close()
            try:
                self.spool = TemporaryFile(mode='w+t', encoding='utf-8', newline='')
            except OSError as exc:
                self.spool = None
                self.status.set(f'File activity scan could not start. {exc}')
                return False
            self.writing = True
        self.stop.clear()
        self.rows.delete(*self.rows.get_children())
        self.start.configure(state='disabled')
        self.hours.configure(state='disabled')
        self.save.configure(state='disabled')
        self.stop_button.configure(state='normal')
        self.progress.start()
        self.status.set('Discovering fixed local drives…')
        until = time()
        threading.Thread(target=self.collect, args=(until - hours * 3600, until),
                         daemon=True, name='forensic-recent-files').start()
        self.poll_job = self.after(100, self.poll)
        return True

    def collect(self, since, until):
        pending = []
        shown = 0
        writer = csv.writer(self.spool)

        def match(row):
            nonlocal shown
            writer.writerow(row)
            if shown < PREVIEW_ROWS:
                pending.append(row)
                shown += 1
                if len(pending) >= 64:
                    self.results.put(('rows', pending[:]))
                    pending.clear()

        def progress(root, counts):
            if pending:
                self.results.put(('rows', pending[:]))
                pending.clear()
            self.results.put(('progress', (str(root), counts)))

        try:
            roots = system_roots()
            if not roots:
                raise ValueError('No fixed local drives were available.')
            writer.writerow(ACTIVITY_HEADERS)
            counts = scan_recent_activity(roots, since, until, self.stop, match, progress, priority=self.priority)
            self.spool.flush()
            if pending:
                self.results.put(('rows', pending))
            finished = ('done', (roots, counts))
        except (OSError, ValueError) as exc:
            finished = ('error', str(exc))
        with self.lock:
            self.writing = False
            if self.closed:
                self.spool.close()
                self.spool = None
            else:
                self.results.put(finished)

    @staticmethod
    def coverage(counts):
        return (f"{counts['checked']:,} paths checked · {counts['matched']:,} matches · "
                f"{counts['unreadable']:,} unreadable entries or folders · {counts['skipped']:,} links or mount points skipped")

    def poll(self):
        self.poll_job = None
        for _ in range(40):
            try:
                event, payload = self.results.get_nowait()
            except Empty:
                break
            if event == 'rows':
                for row in payload:
                    self.rows.insert('', 'end', values=row)
            elif event == 'progress':
                root, counts = payload
                action = 'Stopping' if self.stop.is_set() else f'Scanning {root}'
                if not self.stop.is_set() and self.priority is not None and self.priority.is_set():
                    action += ' · sharing disk access with the investigation'
                self.status.set(f'{action} · {self.coverage(counts)}')
            else:
                self.progress.stop()
                self.start.configure(state='normal')
                self.hours.configure(state='normal')
                self.stop_button.configure(state='disabled')
                if event == 'error':
                    self.status.set(f'File activity scan failed. {payload}')
                else:
                    roots, counts = payload
                    action = 'Stopped · partial results' if self.stop.is_set() else 'Scan complete'
                    preview = f' · first {PREVIEW_ROWS:,} shown. Export for all matches.' if counts['matched'] > PREVIEW_ROWS else ''
                    self.status.set(f"{action} · {', '.join(map(str, roots))}\n{self.coverage(counts)}{preview}")
                    self.save.configure(state='normal')
                return
        self.poll_job = self.after(100, self.poll)

    def export(self):
        if self.spool is None or self.writing:
            return
        value = filedialog.asksaveasfilename(parent=self, title='Save recent file activity', defaultextension='.csv',
                                              initialfile='recent-file-activity.csv', filetypes=[('CSV', '*.csv')],
                                              confirmoverwrite=False)
        if not value:
            return
        path = Path(value)
        try:
            self.spool.seek(0)
            with path.open('x', encoding='utf-8-sig', newline='') as output:
                shutil.copyfileobj(self.spool, output)
            self.status.set(f'{self.status.get()}\nExported {path.name}')
        except OSError as exc:
            self.status.set(f'Could not export file activity. {exc}')

    def close(self):
        self.stop.set()
        if self.poll_job is not None:
            self.after_cancel(self.poll_job)
        with self.lock:
            self.closed = True
            if self.spool is not None and not self.writing:
                self.spool.close()
                self.spool = None


class IntegrityMonitor:
    def __init__(self, root, *, priority=None):
        self.window = tk.Toplevel(root)
        self.window.title('File integrity and activity')
        self.window.geometry('950x520')
        self.window.protocol('WM_DELETE_WINDOW', self.close)
        self.target = None
        self.stop = threading.Event()
        self.worker = None
        self.poll_job = None
        self.results = Queue()
        self.status = tk.StringVar(self.window, value='Select a file or folder to monitor.')
        self.path = tk.StringVar(self.window)

        tabs = self.tabs = ttk.Notebook(self.window)
        tabs.pack(fill='both', expand=True)
        self.recent = RecentActivity(tabs, priority=priority)
        tabs.add(self.recent, text='Recent system activity')
        panel = ttk.Frame(tabs, padding=12)
        tabs.add(panel, text='SHA-256 baseline monitor')
        tools = ttk.Frame(panel)
        tools.pack(fill='x')
        self.file = ttk.Button(tools, text='Choose file…', command=lambda: self.select(False))
        self.folder = ttk.Button(tools, text='Choose folder…', command=lambda: self.select(True))
        self.start = ttk.Button(tools, text='Start monitoring', command=self.run, state='disabled')
        self.stop_button = ttk.Button(tools, text='Stop monitoring', command=self.stop.set, state='disabled')
        for button in (self.file, self.folder, self.start, self.stop_button):
            button.pack(side='left', padx=(0, 5))
        ttk.Label(panel, textvariable=self.path, wraplength=790).pack(fill='x', pady=5)
        ttk.Label(panel, textvariable=self.status, wraplength=790).pack(fill='x', pady=5)
        grid = ttk.Frame(panel)
        grid.pack(fill='both', expand=True)
        headers = ('Change', 'File', 'Baseline SHA-256', 'Current SHA-256')
        self.rows = ttk.Treeview(grid, columns=headers, show='headings')
        for header, width in zip(headers, (80, 380, 460, 460)):
            self.rows.heading(header, text=header)
            self.rows.column(header, width=width)
        vertical = ttk.Scrollbar(grid, orient='vertical', command=self.rows.yview)
        horizontal = ttk.Scrollbar(grid, orient='horizontal', command=self.rows.xview)
        self.rows.configure(yscrollcommand=vertical.set, xscrollcommand=horizontal.set)
        self.rows.grid(row=0, column=0, sticky='nsew')
        vertical.grid(row=0, column=1, sticky='ns')
        horizontal.grid(row=1, column=0, sticky='ew')
        grid.rowconfigure(0, weight=1)
        grid.columnconfigure(0, weight=1)

    def select(self, folder):
        chooser = filedialog.askdirectory if folder else filedialog.askopenfilename
        value = chooser(parent=self.window)
        if value:
            self.target = Path(value).absolute()
            self.path.set(str(self.target))
            self.rows.delete(*self.rows.get_children())
            self.status.set('Start monitoring to capture the SHA-256 baseline.')
            self.start.configure(state='normal')

    def run(self):
        if self.target is None or self.worker is not None:
            return
        self.stop.clear()
        self.rows.delete(*self.rows.get_children())
        self.status.set('Hashing the selected files to create a baseline…')
        for button in (self.file, self.folder, self.start):
            button.configure(state='disabled')
        self.stop_button.configure(state='normal')
        self.worker = threading.Thread(target=self.monitor, args=(self.target, self.stop, self.results), daemon=True)
        self.worker.start()
        self.poll_job = self.window.after(150, self.poll)

    @staticmethod
    def monitor(target, stop, results):
        try:
            baseline, excluded = inventory(target, stop)
            results.put(('rows', ([], f'Baseline contains {len(baseline):,} files. '
                                      f'{len(excluded):,} paths could not be verified.')))
            while not stop.wait(INTERVAL_SECONDS):
                current, uncertain = inventory(target, stop)
                if stop.is_set():
                    break
                changes = list(differences(baseline, current, uncertain | excluded))
                results.put(('rows', (changes, f'{len(changes):,} changes against the baseline. '
                                               f'{len(uncertain):,} paths could not be verified.')))
            results.put(('finished', 'Monitoring stopped.'))
        except (OSError, ValueError) as exc:
            results.put(('finished', f'Monitoring stopped. {exc}'))

    def poll(self):
        self.poll_job = None
        try:
            while True:
                kind, payload = self.results.get_nowait()
                if kind == 'finished':
                    self.worker = None
                    self.status.set(payload)
                    for button in (self.file, self.folder, self.start):
                        button.configure(state='normal')
                    self.stop_button.configure(state='disabled')
                    return
                changes, message = payload
                self.status.set(f'{message} Checking every {INTERVAL_SECONDS} seconds.')
                self.rows.delete(*self.rows.get_children())
                for change in changes:
                    self.rows.insert('', 'end', values=change)
        except Empty:
            self.poll_job = self.window.after(150, self.poll)

    def close(self):
        self.stop.set()
        self.recent.close()
        if self.poll_job is not None:
            self.window.after_cancel(self.poll_job)
        self.window.destroy()
