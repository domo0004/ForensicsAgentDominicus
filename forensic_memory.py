"""Read-only artifact collection from an existing Windows memory image."""

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryFile

from forensic_tasks import run_command


PLUGINS = ('windows.pslist.PsList', 'windows.psscan.PsScan', 'windows.cmdline.CmdLine', 'windows.netscan.NetScan')
MAX_OUTPUT_BYTES = 64 * 1024 * 1024


def volatility_command():
    if importlib.util.find_spec('volatility3'):
        return [sys.executable, '-I', '-c', 'from volatility3 import cli; cli.main()']
    executable = shutil.which('vol.exe' if os.name == 'nt' else 'vol')
    if executable and Path(executable).is_absolute():
        executable = Path(executable).resolve()
        trusted = (Path(entry).resolve() for entry in os.get_exec_path() if Path(entry).is_absolute())
        if executable.parent in trusted:
            return [str(executable)]
    raise ValueError('Volatility 3 is required for memory analysis. Install volatility3 in the agent’s Python '
                     'environment. See the README for offline symbols.')


def memory_artifacts(command, image, plugin, cache):
    args = [*command, '--offline', '--cache-path', str(cache), '-q', '-r', 'json', '-f', str(image)]
    symbols = os.environ.get('FORENSIC_VOLATILITY_SYMBOLS')
    if symbols:
        args.extend(['-s', str(Path(symbols).absolute())])
    args.append(plugin)
    with TemporaryFile(mode='w+b') as output, TemporaryFile(mode='w+b') as errors:
        result = run_command(args, timeout=600, stdout=output, stderr=errors, file_limit=MAX_OUTPUT_BYTES,
                             creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if result.returncode:
            errors.seek(0)
            detail = errors.read(1200).decode(errors='replace').strip()
            guidance = 'Check the image type and matching local Windows symbols.'
            raise ValueError(f'Volatility exited with code {result.returncode}. {guidance} {detail}'.strip())
        if os.fstat(output.fileno()).st_size > MAX_OUTPUT_BYTES:
            raise ValueError('Volatility output exceeds the 64 MiB record limit.')
        output.seek(0)
        payload = json.load(output)
        if not isinstance(payload, list) or not all(isinstance(row, dict) for row in payload):
            raise ValueError('Volatility did not return a JSON artifact list.')
        return payload


def artifact_fields(row):
    return {'ProcessName': row.get('ImageFileName') or row.get('Process') or row.get('Owner'),
            'ProcessId': row.get('PID'), 'ParentProcessId': row.get('PPID'),
            'CommandLine': row.get('Args'), 'SourceAddress': row.get('LocalAddr'),
            'RemoteAddress': row.get('ForeignAddr')}
