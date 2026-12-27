#!/usr/bin/env python3
"""Measure a Linux release binary, not a Go test process. No external traffic."""

import hashlib
import http.client
import json
import os
import platform
import resource
import secrets
import socket
import statistics
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

MIB = 1024**2
REQUESTS = 1000


def run(home, *args, unlock=False, data=b''):
    env = {'HOME': str(home), 'PATH': os.defpath}
    with os.fdopen(os.memfd_create('password'), 'w+b') as password:
        fds = ()
        if unlock:
            password.write(master)
            password.seek(0)
            env['CLAVIGO_PASSWORD_FD'] = str(password.fileno())
            fds = (password.fileno(),)
        start = time.perf_counter_ns()
        subprocess.run([binary, *args], cwd=home, env=env, input=data, pass_fds=fds,
                       stdout=subprocess.PIPE, check=True, timeout=30)
        return (time.perf_counter_ns() - start) / 1e6


def broker(home):
    vault = home / '.clavigo'
    token = (vault / 'client').read_text().strip()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(str(vault / 'broker.sock'))
        pid, _, _ = struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        proc = Path('/proc') / str(pid)
        if not (proc / 'exe').samefile(binary):
            raise RuntimeError('unexpected broker executable')

        def rss():
            for line in (proc / 'smaps_rollup').read_text().splitlines():
                if line.startswith('Rss:'):
                    return int(line.split()[1]) * 1024
            raise RuntimeError('missing broker RSS')

        def ticks():
            fields = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
            return int(fields[11]) + int(fields[12])

        conn = http.client.HTTPConnection('localhost')
        conn.sock = sock
        conn.auto_open = False

        def request():
            start = time.perf_counter_ns()
            conn.request('GET', '/access', headers={'Authorization': 'Bearer ' + token})
            response = conn.getresponse()
            body = response.read()
            elapsed = (time.perf_counter_ns() - start) / 1e6
            if response.status != 200 or json.loads(body)['grants'] != []:
                raise RuntimeError('expected empty access list')
            return elapsed

        request()
        idle = rss()
        start = ticks()
        latency = [request() for _ in range(REQUESTS)]
        cpu = (ticks() - start) * 1000 / os.sysconf('SC_CLK_TCK')
        time.sleep(3)
        return dict(idle_bytes=idle, settled_bytes=rss(), cpu_ms=cpu, access_ms=latency)


def measure():
    with tempfile.TemporaryDirectory(prefix='clv-') as tmp:
        home = Path(tmp)
        run(home, '--version')  # Warm the executable cache.
        startup = [run(home, '--version') for _ in range(51)]
        run(home, 'init', unlock=True)
        run(home, 'server', 'resources', 'add', 'builds', 'https://ci.example.invalid',
            unlock=True, data=secrets.token_hex(32).encode())
        run(home, 'secrets', 'list', '--json', unlock=True)
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        listing = [run(home, 'secrets', 'list', '--json', unlock=True) for _ in range(15)]
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
        run(home, 'unlock', 'builds', unlock=True)
        try:
            stats = broker(home)
        finally:
            run(home, 'lock')
        return dict(startup_ms=startup, list_ms=listing, list_mean_cpu_ms=1000 * cpu / len(listing),
                    cli_peak_bytes=after.ru_maxrss * 1024, **stats)


if __name__ == '__main__':
    binary = Path(sys.argv[1]).resolve(strict=True)
    master = secrets.token_hex(32).encode()
    result = measure()
    result.update(method=1, revision=os.getenv('GITHUB_SHA'), tag=os.getenv('GITHUB_REF_NAME'),
                  machine=platform.machine(), kernel=platform.release(), cpus=len(os.sched_getaffinity(0)),
                  sha256=hashlib.sha256(binary.read_bytes()).hexdigest(), binary_bytes=binary.stat().st_size)
    median = statistics.median
    lines = [f"**Linux/{platform.machine()}** · {result['binary_bytes']/MIB:.2f} MiB executable · "
             f"{median(result['startup_ms']):.2f} ms startup · {median(result['list_ms']):.0f} ms authenticated list · "
             f"{result['cli_peak_bytes']/MIB:.1f} MiB CLI peak · "
             f"{result['idle_bytes']/MIB:.1f} → {result['settled_bytes']/MIB:.1f} MiB broker RSS · "
             f"{result['cpu_ms']:.0f} ms broker CPU per {REQUESTS:,} access checks."]
    if len(sys.argv) > 2:
        sizes = {}
        for path in sorted(Path(sys.argv[2]).glob('clavigo_*.tar.gz')):
            with tarfile.open(path) as archive:
                if path.name.endswith('_linux_amd64.tar.gz'):
                    with archive.extractfile('clavigo') as exe:
                        if hashlib.sha256(exe.read()).hexdigest() != result['sha256']:
                            raise RuntimeError('measured binary differs from the packaged binary')
                sizes[path.name] = {'binary_bytes': archive.getmember('clavigo').size,
                                    'archive_bytes': path.stat().st_size}
        if len(sizes) != 4:
            raise RuntimeError('expected four packaged targets')
        result['packages'] = sizes
        lines += ['', '| Package | Executable | Download |', '|---|---:|---:|']
        for name, size in sizes.items():
            lines.append(f"| `{name}` | {size['binary_bytes']/MIB:.2f} MiB | {size['archive_bytes']/MIB:.2f} MiB |")
    Path('footprint.json').write_text(json.dumps(result, indent=2) + '\n')
    print('\n'.join(lines))
