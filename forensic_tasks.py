"""Cancellation shared by investigation collectors and export writers."""

import os
import subprocess
import time
from contextvars import ContextVar


active_stop = ContextVar('investigation_stop', default=None)


class InvestigationStopped(Exception):
    pass


def check_cancel():
    stop = active_stop.get()
    if stop is not None and stop.is_set():
        raise InvestigationStopped()


def run_command(command, *, timeout, input=None, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                file_limit=None, **options):
    check_cancel()
    with subprocess.Popen(command, stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
                          stdout=stdout, stderr=stderr, **options) as child:
        deadline = time.monotonic() + timeout
        try:
            while True:
                check_cancel()
                if file_limit is not None and any(os.fstat(stream.fileno()).st_size > file_limit
                                                  for stream in (stdout, stderr)):
                    raise ValueError('Tool output exceeded the investigation size limit.')
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout)
                try:
                    output, errors = child.communicate(input=input, timeout=min(0.2, remaining))
                except subprocess.TimeoutExpired:
                    input = None
                    continue
                check_cancel()
                return subprocess.CompletedProcess(command, child.returncode, output, errors)
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate()
