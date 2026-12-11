"""Run fixed Windows collectors in an elevated worker without a second dashboard."""

import ctypes
import hmac
import json
import queue
import re
import secrets
import subprocess
import sys
import threading
import time
from contextlib import contextmanager, suppress
from ctypes import wintypes
from pathlib import Path

from forensic_tasks import InvestigationStopped, active_stop, check_cancel
from forensic_windows import DISCOVER_CHANNELS, EVENT_QUERY, MAX_WINDOWS_COLLECTORS, powershell_query, windows_query_backend


PIPE_PREFIX = r'\\.\pipe\LOCAL\forensic-agent-'
BUFFER_BYTES = 65536
MAX_RESPONSE = 128 * 1024 * 1024
CONNECT_SECONDS = 15
COLLECTOR_SLOTS = MAX_WINDOWS_COLLECTORS
REQUEST_ID_BYTES = 8
INVENTORY_SCRIPT = Path(__file__).with_name('forensic_inventory.ps1')
NETWORK_SCRIPT = Path(__file__).with_name('forensic_network.ps1')
QUERY_DEADLINES = {'inventory': 135, 'network': 55}


class ShellExecuteInfo(ctypes.Structure):
    _fields_ = [
        ('cbSize', wintypes.DWORD), ('fMask', wintypes.ULONG), ('hwnd', wintypes.HWND),
        ('lpVerb', wintypes.LPCWSTR), ('lpFile', wintypes.LPCWSTR), ('lpParameters', wintypes.LPCWSTR),
        ('lpDirectory', wintypes.LPCWSTR), ('nShow', ctypes.c_int), ('hInstApp', wintypes.HINSTANCE),
        ('lpIDList', ctypes.c_void_p), ('lpClass', wintypes.LPCWSTR), ('hkeyClass', wintypes.HKEY),
        ('dwHotKey', wintypes.DWORD), ('hIcon', wintypes.HANDLE), ('hProcess', wintypes.HANDLE),
    ]


def launch_worker(pipe, secret, owner):
    shell = ctypes.WinDLL('shell32', use_last_error=True)
    execute = shell.ShellExecuteExW
    execute.argtypes = [ctypes.POINTER(ShellExecuteInfo)]
    execute.restype = wintypes.BOOL
    settings = ShellExecuteInfo()
    settings.cbSize = ctypes.sizeof(settings)
    settings.fMask = 0x40 | 0x100 | 0x400  # Keep process handle, synchronous launch, suppress Shell error UI.
    settings.hwnd = owner
    settings.lpVerb = 'runas'
    python = Path(getattr(sys, '_base_executable', sys.executable)).resolve()
    console_free = python.with_name('pythonw.exe')
    settings.lpFile = str(console_free if console_free.is_file() else python)
    settings.lpParameters = subprocess.list2cmdline(['-E', '-B', str(Path(__file__).resolve()), pipe, secret.hex()])
    settings.lpDirectory = str(Path(__file__).resolve().parent)
    settings.nShow = 0  # SW_HIDE
    if not execute(ctypes.byref(settings)):
        error = ctypes.get_last_error()
        if error == 1223:  # ERROR_CANCELLED
            return None
        raise ctypes.WinError(error)
    if not settings.hProcess:
        raise OSError('Windows did not return a collector process handle.')
    return settings.hProcess


def verify_client(pipe_handle, process):
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    client_pid = kernel.GetNamedPipeClientProcessId
    client_pid.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
    client_pid.restype = wintypes.BOOL
    process_id = kernel.GetProcessId
    process_id.argtypes = [wintypes.HANDLE]
    process_id.restype = wintypes.DWORD
    pid = wintypes.ULONG()
    if not client_pid(pipe_handle, ctypes.byref(pid)) or pid.value != process_id(process):
        raise OSError('Windows reported an unexpected collector process.')


def wait_for_client(pipe_handle, process, deadline):
    import _winapi

    pending = _winapi.ConnectNamedPipe(pipe_handle, overlapped=True)
    try:
        while _winapi.WaitForSingleObject(pending.event, 100) != _winapi.WAIT_OBJECT_0:
            check_cancel()
            if time.monotonic() >= deadline or _winapi.WaitForSingleObject(process, 0) == _winapi.WAIT_OBJECT_0:
                raise OSError('The elevated collector did not connect.')
        _, error = pending.GetOverlappedResult(False)
        if error:
            raise ctypes.WinError(error)
    finally:
        pending.cancel()
        pending.GetOverlappedResult(True)


def read_message(connection, timeout, max_size):
    deadline = time.monotonic() + timeout
    while not connection.poll(0.1):
        check_cancel()
        if time.monotonic() >= deadline:
            raise OSError('Timed out waiting for the Windows collector.')
    check_cancel()
    return connection.recv_bytes(max_size)


class CollectorRequests:
    def __init__(self, connection):
        self.connection = connection
        self.lock = threading.Lock()
        self.closed = threading.Event()
        self.next_id = 0
        self.waiters = {}
        self.reader = threading.Thread(target=self.receive, daemon=True, name='forensic-elevated-responses')
        self.reader.start()

    def receive(self):
        try:
            while data := self.connection.recv_bytes(MAX_RESPONSE + REQUEST_ID_BYTES):
                if len(data) <= REQUEST_ID_BYTES:
                    break
                request_id = int.from_bytes(data[:REQUEST_ID_BYTES], 'big')
                with self.lock:
                    waiter = self.waiters.get(request_id)
                    if waiter is not None:
                        waiter.put_nowait(data[REQUEST_ID_BYTES:])
        except (EOFError, OSError, queue.Full):
            pass
        finally:
            self.closed.set()

    def query(self, operation, request):
        check_cancel()
        waiter = queue.Queue(maxsize=1)
        with self.lock:
            self.next_id += 1
            request_id = self.next_id
            self.waiters[request_id] = waiter
        try:
            with self.lock:
                self.connection.send_bytes(json.dumps({'id': request_id, 'operation': operation,
                                                       'request': request}).encode('utf-8'))
            deadline = time.monotonic() + QUERY_DEADLINES.get(operation, 30)
            while True:
                check_cancel()
                try:
                    response = json.loads(waiter.get(timeout=0.1))
                    break
                except queue.Empty:
                    if self.closed.is_set():
                        raise OSError('The elevated Windows collector disconnected.')
                    if time.monotonic() >= deadline:
                        raise OSError('Timed out waiting for the Windows collector.')
            check_cancel()
            if 'error' in response:
                raise OSError(response['error'])
            return response['result']
        finally:
            with self.lock:
                self.waiters.pop(request_id, None)


@contextmanager
def collection_access(owner=None):
    import _winapi
    from multiprocessing.connection import PipeConnection

    secret = secrets.token_bytes(32)
    address = PIPE_PREFIX + secrets.token_hex(16)
    handle = _winapi.CreateNamedPipe(
        address, _winapi.PIPE_ACCESS_DUPLEX | _winapi.FILE_FLAG_OVERLAPPED | _winapi.FILE_FLAG_FIRST_PIPE_INSTANCE,
        _winapi.PIPE_TYPE_MESSAGE | _winapi.PIPE_READMODE_MESSAGE | _winapi.PIPE_WAIT | 0x08,  # Reject remote clients.
        1, BUFFER_BYTES, BUFFER_BYTES, 0, _winapi.NULL,
    )
    process, transport = None, None
    try:
        with PipeConnection(handle) as connection:
            process = launch_worker(address, secret, owner)
            if process is None:
                yield False
                return
            wait_for_client(handle, process, time.monotonic() + CONNECT_SECONDS)
            verify_client(handle, process)
            if not hmac.compare_digest(read_message(connection, CONNECT_SECONDS, 32), secret):
                raise OSError('The elevated collector failed authentication.')
            connection.send_bytes(secret)
            inventory_script = INVENTORY_SCRIPT.read_text(encoding='utf-8')
            network_script = NETWORK_SCRIPT.read_text(encoding='utf-8')
            transport = CollectorRequests(connection)

            def query(script, request):
                if script == DISCOVER_CHANNELS:
                    operation = 'channels'
                elif script == EVENT_QUERY and 'path' not in request:
                    operation = 'events'
                elif script == inventory_script:
                    operation = 'inventory'
                elif script == network_script:
                    operation = 'network'
                else:
                    raise ValueError('This operation is outside the Windows collector scope.')
                return transport.query(operation, request)

            token = windows_query_backend.set(query)
            try:
                yield True
            finally:
                windows_query_backend.reset(token)
                with suppress(OSError):
                    connection.send_bytes(b'')
    finally:
        if process is not None:
            _winapi.WaitForSingleObject(process, 2000)
            _winapi.CloseHandle(process)
        if transport is not None:
            transport.reader.join(timeout=1)


def event_parameters(request):
    if not isinstance(request, dict) or set(request) - {'channel', 'event_ids', 'limit', 'oldest', 'start_ms', 'end_ms'}:
        raise ValueError('Unsupported Windows event options.')
    channel = request.get('channel')
    ids = request.get('event_ids')
    limit = request.get('limit')
    if (not isinstance(channel, str) or not 0 < len(channel) <= 2048
            or type(limit) is not int or not 1 <= limit <= 20_000 or type(request.get('oldest')) is not bool):
        raise ValueError('Invalid Windows event options.')
    if ids is not None and (not isinstance(ids, list) or len(ids) > 128
                            or any(type(item) is not int or not 0 <= item <= 65535 for item in ids)):
        raise ValueError('Invalid Windows event IDs.')
    for key in ('end_ms', 'start_ms'):
        if key == 'end_ms' or key in request:
            value = request.get(key)
            if type(value) is not int or not 0 <= value <= 253402300799999:
                raise ValueError('Invalid Windows event time.')
    return request


def perform(message):
    operation = message['operation']
    if operation == 'channels':
        return powershell_query(DISCOVER_CHANNELS, {})
    if operation == 'events':
        return powershell_query(EVENT_QUERY, event_parameters(message['request']))
    if operation == 'inventory':
        return powershell_query(INVENTORY_SCRIPT.read_text(encoding='utf-8'), {}, timeout=120)
    if operation == 'network':
        return powershell_query(NETWORK_SCRIPT.read_text(encoding='utf-8'), {}, timeout=45)
    raise ValueError('Unknown Windows collector operation.')


def serve(connection, secret):
    connection.send_bytes(secret)
    if not hmac.compare_digest(read_message(connection, CONNECT_SECONDS, 32), secret):
        return 1
    incoming = queue.Queue(maxsize=COLLECTOR_SLOTS)
    stop = threading.Event()
    send = threading.Lock()

    def collect():
        token = active_stop.set(stop)
        try:
            while not stop.is_set():
                try:
                    message = incoming.get(timeout=0.15)
                except queue.Empty:
                    continue
                try:
                    result = {'result': perform(message)}
                except InvestigationStopped:
                    return
                except (OSError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
                    result = {'error': str(exc)}
                prefix = message['id'].to_bytes(REQUEST_ID_BYTES, 'big')
                with send:
                    if not stop.is_set():
                        connection.send_bytes(prefix + json.dumps(result).encode('utf-8'))
        except OSError:
            stop.set()
        finally:
            active_stop.reset(token)

    workers = [threading.Thread(target=collect, daemon=True) for _ in range(COLLECTOR_SLOTS)]
    for worker in workers:
        worker.start()
    try:
        while not stop.is_set() and (data := connection.recv_bytes(BUFFER_BYTES)):
            message = json.loads(data)
            request_id = message.get('id') if isinstance(message, dict) else None
            if type(request_id) is not int or not 0 < request_id < 2**(8 * REQUEST_ID_BYTES):
                return 1
            incoming.put_nowait(message)
    except (OSError, EOFError, ValueError, queue.Full):
        pass
    finally:
        stop.set()
        for worker in workers:
            worker.join()
    return 0


def worker_main(argv):
    if len(argv) != 2 or not argv[0].startswith(PIPE_PREFIX):
        return 2
    suffix = argv[0][len(PIPE_PREFIX):]
    if not re.fullmatch(r'[a-f0-9]{32}', suffix) or not re.fullmatch(r'[a-f0-9]{64}', argv[1]):
        return 2
    import _winapi
    from multiprocessing.connection import PipeConnection

    try:
        _winapi.WaitNamedPipe(argv[0], CONNECT_SECONDS * 1000)
        flags = _winapi.FILE_FLAG_OVERLAPPED | 0x00100000 | 0x00010000  # SQOS identification, no impersonation.
        handle = _winapi.CreateFile(argv[0], _winapi.GENERIC_READ | _winapi.GENERIC_WRITE, 0,
                                    _winapi.NULL, _winapi.OPEN_EXISTING, flags, _winapi.NULL)
        with PipeConnection(handle) as connection:
            _winapi.SetNamedPipeHandleState(handle, _winapi.PIPE_READMODE_MESSAGE, None, None)
            return serve(connection, bytes.fromhex(argv[1]))
    except (OSError, EOFError):
        return 1


if __name__ == '__main__':
    raise SystemExit(worker_main(sys.argv[1:]))
